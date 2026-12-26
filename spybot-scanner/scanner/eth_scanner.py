from datetime import datetime, timezone
import socket
import ipaddress
import re
import ssl
import urllib.request
import xml.etree.ElementTree as ET
from scapy.all import ARP, Ether, srp, IP, UDP, TFTP, TFTP_RRQ, sr1
from mac_vendor_lookup import MacLookup, VendorNotFoundError
from concurrent.futures import ThreadPoolExecutor
from scanner.database import init_db, upsert_device
from scanner.gps_client import GpsClient

mac_lookup = MacLookup()

# =====================================================
#                   Configuration
# =====================================================

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    139: "NetBios",
    443: "HTTPS",
    445: "SMB (Windows)",
    3389: "RDP",
    8080: "HTTP-Alt",
    8843: "HTTPS-Alt",
    9100: "Printer",
    27017: "MongoDB"
}

# =====================================================
#               Scanning & Probe functions
# =====================================================

def probe_tftp(target_ip: str, filename: str = "probe.cfg", timeout: float = 1.5) -> dict | None:
    packet = IP(dst=target_ip) / UDP(dport=69) / TFTP() / TFTP_RRQ(filename=filename, mode="octet")
    reply = sr1(packet, timeout=timeout, verbose=0)

    if reply and reply.haslayer(UDP):
        raw_payload = bytes(reply[UDP].payload)
        if len(raw_payload) >= 2:
            opcode = int.from_bytes(raw_payload[:2], "big")
            if opcode == 3:
                return {"ip": target_ip, "tftp": "open", "status": "file_returned", "file": filename}
            elif opcode == 5:
                error_msg = raw_payload[4:].split(b"\x00")[0].decode(errors="ignore")
                return {"ip": target_ip, "tftp": "open", "status": "error_reply", "detail": error_msg}
            return None


def get_local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]


def discover_upnp(timeout=3):
    local_ip = get_local_ip()
    print(f"Sending SSDP discovery from {local_ip}...")
    ssdp_request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("utf-8")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.bind((local_ip, 0))
    sock.settimeout(timeout)
    sock.sendto(ssdp_request, ("239.255.255.250", 1900))

    upnp_devices = {}

    while True:
        try:
            data, addr = sock.recvfrom(4096)
            ip = addr[0]
            print(f" [SSDP REPLY] from {ip}")

            if ip in upnp_devices:
                continue

            response_text = data.decode("utf-8", errors="ignore")
            for line in response_text.splitlines():
                if line.upper().startswith("LOCATION:"):
                    xml_url = line.split(":", 1)[1].strip()
                    name = fetch_upnp_friendly_name(xml_url)
                    if name:
                        upnp_devices[ip] = name
                    break
        except socket.timeout:
            break
        except Exception as e:
            print(f" [SSDP ERROR] {e}")
            continue

    sock.close()
    return upnp_devices


def fetch_upnp_friendly_name(xml_url):
    try:
        with urllib.request.urlopen(xml_url, timeout=2) as response:
            xml_data = response.read()
            root = ET.fromstring(xml_data)

            for elem in root.iter():
                if "}" in elem.tag:
                    elem.tag = elem.tag.split("}", 1)[1]

            friendly = root.findtext(".//friendlyName", default="").strip()
            model = root.findtext(".//modelName", default="").strip()

            if friendly and model and model.lower() not in friendly.lower():
                return f"{friendly}({model})"
            return friendly or model or "Unknown"
    except Exception:
        return ""


def get_local_subnet():
    local_ip = get_local_ip()
    return str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "Unknown"


def get_vendor(mac):
    if not mac or len(mac) < 2:
        return "Unknown"
    if mac[1].upper() in ("2", "6", "A", "E"):
        return "Randomized MAC"
    try:
        return mac_lookup.lookup(mac)
    except (VendorNotFoundError, KeyError):
        return "Unknown / Randomized MAC"


def check_port(ip, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        if s.connect_ex((ip, port)) == 0:
            return f"{port} ({COMMON_PORTS[port]})"
        return None


def scan_ports(ip):
    open_ports = []
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(check_port, ip, port) for port in COMMON_PORTS]
        for future in futures:
            result = future.result()
            if result:
                open_ports.append(result)
    return open_ports


def scan_local_network(ip_range):
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=2, verbose=False)[0]

    devicesfound = []
    for sent, received in result:
        devicesfound.append({'ip': received.psrc, 'mac': received.hwsrc})

    return devicesfound


def grab_ssh_banner(ip, port=22):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            s.connect((ip, port))
            return s.recv(1024).decode(errors="ignore").strip()
    except Exception:
        return "No banner."


def grab_http_title(ip, port):
    protocol = "https" if port in (443, 8443) else "http"
    url = f"{protocol}://{ip}:{port}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=2, context=ctx) as response:
            html = response.read(4096).decode("utf-8", errors="ignore")
            match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            if match:
                return match.group(1).strip()
    except Exception:
        pass
    return ""


# =====================================================
#               Save Scan
# =====================================================

def save_device(device):
    now = datetime.now(timezone.utc).isoformat()
    data = {**device, "first_seen": now, "last_seen": now}
    upsert_device(data)


# =====================================================
#                         Main
# =====================================================

def main():
    init_db()
    fix = GpsClient.get_single_fix(timeout=2.0)
    if fix:
        print(f"[GPS] Fix acquired: {fix.lat:.5f}, {fix.lon:.5f} (mode {fix.mode}D)")
    else:
        print("[GPS] No active fix (saving LAN targets without coordinates).")

    subnet = get_local_subnet()
    upnp_map = discover_upnp(timeout=3)
    connected_devices = scan_local_network(subnet)

    print(f"{'IP Address':<16} {'Hostname':<19} {'UPnP Name':<30} {'Vendor':<40} {'Text Banner':<30} {'MAC Address':20} {'Open Ports'}")
    print("-" * 200)

    for scanned in connected_devices:
        ip = scanned["ip"]
        mac = scanned["mac"]

        hostname = get_hostname(ip)
        vendor = get_vendor(mac)
        ports = scan_ports(ip)
        ports_str = ", ".join(ports) if ports else "None"
        banner_cleaned = ""
        web_title = ""
        upnp_name = upnp_map.get(ip, "Unknown/None")

        if "22 (SSH)" in ports:
            banner = grab_ssh_banner(ip) or ""
            banner_cleaned = (banner.replace("SSH-2.0-", "").replace("OpenSSH_10.0p2", "").replace("OpenSSH_9.6p1", "").strip()[:30])

        for port, label in [(80, "80 (HTTP)"), (443, "443 (HTTPS)"), (8080, "8080 (HTTP-Alt)"), (8843, "8843 (HTTPS-Alt)")]:
            if label in ports and not web_title:
                web_title = grab_http_title(ip, port)

        if "69 (TFTP)" in ports:
            tftp_res = probe_tftp(ip)
            if tftp_res:
                print(f" [TFTP]{tftp_res}")

        device_record = {
            "ip": ip,
            "hostname": hostname,
            "vendor": vendor,
            "mac": mac,
            "ports": ports_str,
            "ssh_banner": banner_cleaned,
            "web_title": web_title,
            "upnp_name": upnp_name,
            "lat": fix.lat if fix else None,
            "lon": fix.lon if fix else None,
            "alt": fix.alt if fix else None,
            "gps_time": fix.gps_time if fix else None,
        }

        print(f"{ip:<16} {hostname:<19} {upnp_name:<30} {vendor:<40} {banner_cleaned:<30} {mac:<20} {ports_str}")
        save_device(device_record)


if __name__ == "__main__":
    main()
