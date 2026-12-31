from datetime import datetime, timezone
import hashlib
import socket
import struct
import ipaddress
import re
import ssl
import urllib.request
import xml.etree.ElementTree as ET
from scapy.all import (
    ARP, Ether, srp, IP, UDP, TFTP, TFTP_RRQ, sr1,
    DNS, DNSQR, DNSRR, DHCP, BOOTP, AsyncSniffer
)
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

MDNS_QUERIES = [
    "_services._dns-sd._udp.local",
    "_companion-link._tcp.local",
    "_airplay._tcp.local",
    "_googlecast._tcp.local",
    "_smb._tcp.local",
    "_ssh._tcp.local",
    "_ipp._tcp.local",
]

# Common DHCP Option 55 (Parameter Request List) OS signatures
DHCP_OPT55_SIGNATURES = {
    "1,121,3,6,15,108,114,119,252": "macOS/iOS",
    "1,121,3,6,15,114,119,252": "macOS/iOS",
    "1,3,6,15,119,252": "macOS/iOS",
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252": "Windows",
    "1,15,3,6,44,46,47,31,33,121,249,43": "Windows",
    "1,3,6,15,26,28,51,58,59,43": "Android",
    "1,33,3,6,15,28,51,58,59": "Android",
    "1,28,2,3,15,6,119,12,44,47,26,121,42": "Linux (dhclient)",
    "1,121,33,3,6,12,15,26,28,51,54,58,59,119": "Linux (dhcpcd)",
    "1,3,6,12,15,28,42": "Linux/Embedded",
}

# =====================================================
#     DHCP Passive Sniffer, mDNS & NetBIOS Discovery
# =====================================================

def _classify_dhcp_os(opt55: str, opt60: str) -> str:
    if opt55 in DHCP_OPT55_SIGNATURES:
        return DHCP_OPT55_SIGNATURES[opt55]
    low60 = opt60.lower()
    if "msft" in low60:
        return "Windows"
    if "android" in low60:
        return "Android"
    if "dhcpcd" in low60 or "udhcp" in low60:
        return "Linux/Embedded"
    if opt55:
        if "249" in opt55.split(","):
            return "Windows"
        if "108" in opt55.split(",") and "119" in opt55.split(","):
            return "macOS/iOS"
    return ""

def start_dhcp_sniffer() -> tuple[AsyncSniffer, dict]:
    """
    Passively capture DHCP Option 55 (Parameter Request List), Option 60 (Vendor Class),
    and Option 12 (Hostname) keyed by client MAC during the scan window.
    """
    dhcp_map: dict[str, dict] = {}

    def _on_dhcp(pkt):
        if not (pkt.haslayer(DHCP) and pkt.haslayer(BOOTP)):
            return
        chaddr = pkt[BOOTP].chaddr
        if not chaddr or len(chaddr) < 6:
            return
        mac = ":".join(f"{b:02x}" for b in chaddr[:6])

        opt55 = ""
        opt60 = ""
        hostname = ""

        for opt in pkt[DHCP].options:
            if not isinstance(opt, tuple) or len(opt) < 2:
                continue
            key, val = opt[0], opt[1]
            if key == "param_req_list":
                if isinstance(val, (bytes, bytearray)):
                    opt55 = ",".join(str(b) for b in val)
                elif isinstance(val, list):
                    opt55 = ",".join(str(int(b)) for b in val)
            elif key == "vendor_class_id":
                opt60 = val.decode("utf-8", errors="ignore").strip("\x00").strip() if isinstance(val, bytes) else str(val)
            elif key == "hostname":
                hostname = val.decode("utf-8", errors="ignore").strip("\x00").strip() if isinstance(val, bytes) else str(val)

        if opt55 or opt60 or hostname:
            existing = dhcp_map.get(mac, {})
            dhcp_map[mac] = {
                "opt55": opt55 or existing.get("opt55", ""),
                "opt60": opt60 or existing.get("opt60", ""),
                "hostname": hostname or existing.get("hostname", ""),
            }

    sniffer = AsyncSniffer(
        filter="udp and (port 67 or port 68)",
        prn=_on_dhcp,
        store=0
    )
    sniffer.start()
    return sniffer, dhcp_map

def _parse_dns_records(dns_layer, ip: str, mdns_map: dict):
    entry = mdns_map.setdefault(ip, {"services": set(), "hostname": "", "models": set()})

    for section in (dns_layer.an, dns_layer.ar):
        rr = section
        while isinstance(rr, DNSRR):
            rrname = rr.rrname.decode("utf-8", errors="ignore").rstrip(".") if isinstance(rr.rrname, bytes) else str(rr.rrname).rstrip(".")
            if rr.type == 12:  # PTR
                rdata = rr.rdata.decode("utf-8", errors="ignore").rstrip(".") if isinstance(rr.rdata, bytes) else str(rr.rdata).rstrip(".")
                for target in (rrname, rdata):
                    if "._tcp.local" in target or "._udp.local" in target:
                        parts = target.split(".")
                        for i in range(len(parts) - 2):
                            if parts[i].startswith("_") and parts[i + 1] in ("_tcp", "_udp") and parts[i] != "_services":
                                entry["services"].add(f"{parts[i]}.{parts[i + 1]}")
            elif rr.type == 33:  # SRV
                target = rr.target.decode("utf-8", errors="ignore").rstrip(".") if isinstance(rr.target, bytes) else str(rr.target).rstrip(".")
                if target.endswith(".local") and not entry["hostname"]:
                    entry["hostname"] = target
            elif rr.type == 16:  # TXT
                raw_txts = rr.rdata if isinstance(rr.rdata, list) else [rr.rdata]
                for item in raw_txts:
                    txt = item.decode("utf-8", errors="ignore") if isinstance(item, bytes) else str(item)
                    if txt.startswith(("am=", "md=", "model=", "ty=")):
                        val = txt.split("=", 1)[1].strip()
                        if val:
                            entry["models"].add(val)
            rr = rr.payload

def discover_mdns(timeout: float = 2.5) -> dict[str, dict]:
    """
    Join 224.0.0.251:5353 multicast group and send RFC 6762 QU (unicast-response)
    mDNS PTR queries so both multicast and unicast Zeroconf replies are captured.
    """
    local_ip = get_local_ip()
    mdns_map: dict[str, dict] = {}

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)

    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))

    try:
        sock.bind(("0.0.0.0", 5353))
        mreq = struct.pack("4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton(local_ip))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError:
        sock.bind((local_ip, 0))

    sock.settimeout(0.4)

    for qname in MDNS_QUERIES:
        # qclass=0x8001 sets the RFC 6762 QU (Unicast Response) bit
        pkt = bytes(DNS(rd=0, qd=DNSQR(qname=qname, qtype="PTR", qclass=0x8001)))
        try:
            sock.sendto(pkt, ("224.0.0.251", 5353))
        except Exception:
            pass

    deadline = datetime.now(timezone.utc).timestamp() + timeout
    while datetime.now(timezone.utc).timestamp() < deadline:
        try:
            data, addr = sock.recvfrom(4096)
            ip = addr[0]
            dns_pkt = DNS(data)
            _parse_dns_records(dns_pkt, ip, mdns_map)
        except socket.timeout:
            continue
        except Exception:
            continue

    try:
        mreq = struct.pack("4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton(local_ip))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, mreq)
    except Exception:
        pass
    sock.close()
    return mdns_map

def query_netbios_name(ip: str, timeout: float = 0.5) -> str:
    """Send a standard NBSTAT (UDP/137) wildcard query to resolve Windows/Samba hostnames."""
    nbstat_query = (
        b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(nbstat_query, (ip, 137))
            data, _ = s.recvfrom(1024)
            if len(data) >= 57:
                num_names = data[56]
                offset = 57
                for _ in range(num_names):
                    if len(data) < offset + 18:
                        break
                    raw_name = data[offset:offset + 15].decode("ascii", errors="ignore").strip()
                    suffix = data[offset + 15]
                    flags = int.from_bytes(data[offset + 16:offset + 18], "big")
                    # Unique (non-group) Workstation/Server name (suffix 0x00 or 0x20)
                    if not (flags & 0x8000) and suffix in (0x00, 0x20) and raw_name:
                        return raw_name
                    offset += 18
    except Exception:
        pass
    return ""

def compute_lan_fingerprint(
    dhcp_info: dict,
    mdns_info: dict,
    ports: list[str],
    upnp_name: str,
    ssh_banner: str,
) -> tuple[str, str]:
    """
    Build a deterministic 12-char SHA-256 fingerprint hash and human-readable trait
    summary from DHCP Option 55/60, mDNS services/models, and open TCP ports.
    """
    opt55 = dhcp_info.get("opt55", "")
    opt60 = dhcp_info.get("opt60", "")
    services = sorted(mdns_info.get("services", []))
    models = sorted(mdns_info.get("models", []))
    sorted_ports = sorted(ports)

    sig_parts = []
    if opt55:
        sig_parts.append(f"dhcp55:{opt55}")
    if opt60:
        sig_parts.append(f"dhcp60:{opt60}")
    if services:
        sig_parts.append(f"mdns:{','.join(services)}")
    if models:
        sig_parts.append(f"model:{','.join(models)}")
    if sorted_ports:
        sig_parts.append(f"ports:{','.join(sorted_ports)}")

    if not sig_parts:
        return "", ""

    fp_hash = hashlib.sha256("|".join(sig_parts).encode("utf-8")).hexdigest()[:12]

    os_guess = _classify_dhcp_os(opt55, opt60)
    if not os_guess:
        svc_joined = " ".join(services)
        if "_airplay" in svc_joined or "_companion-link" in svc_joined:
            os_guess = "Apple/Darwin"
        elif "_googlecast" in svc_joined:
            os_guess = "Cast/Android"
        elif "_ipp" in svc_joined or "9100 (Printer)" in sorted_ports:
            os_guess = "Printer/MFP"
        elif "445 (SMB (Windows))" in sorted_ports or "3389 (RDP)" in sorted_ports:
            os_guess = "Windows/SMB"
        elif "OpenSSH" in ssh_banner or "22 (SSH)" in sorted_ports:
            os_guess = "Linux/Unix"

    label_bits = []
    if os_guess:
        label_bits.append(os_guess)
    if models:
        label_bits.append(f"Model[{','.join(models[:2])}]")
    if services:
        short_svcs = [s.split(".")[0] for s in services[:3]]
        label_bits.append(f"mDNS[{','.join(short_svcs)}]")
    elif opt55:
        label_bits.append("DHCP-Opt55")
    if sorted_ports:
        label_bits.append(f"Ports:{len(sorted_ports)}")

    fp_label = " • ".join(label_bits) if label_bits else f"Traits:{len(sig_parts)}"
    return fp_hash, fp_label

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
    dhcp_sniffer, dhcp_map = start_dhcp_sniffer()

    try:
        fix = GpsClient.get_single_fix(timeout=2.0)
        if fix:
            print(f"[GPS] Fix acquired: {fix.lat:.5f}, {fix.lon:.5f} (mode {fix.mode}D)")
        else:
            print("[GPS] No active fix (saving LAN targets without coordinates).")

        subnet = get_local_subnet()
        upnp_map = discover_upnp(timeout=3)
        mdns_map = discover_mdns(timeout=2.5)
        connected_devices = scan_local_network(subnet)

        print(f"{'IP Address':<16} {'Hostname':<22} {'Vendor':<30} {'Fingerprint':<38} {'MAC Address':<18} {'Open Ports'}")
        print("-" * 180)

        for scanned in connected_devices:
            ip = scanned["ip"]
            mac = scanned["mac"].lower()

            dhcp_info = dhcp_map.get(mac, {})
            mdns_info = mdns_map.get(ip, {})

            hostname = get_hostname(ip)
            if hostname == "Unknown":
                hostname = (
                    mdns_info.get("hostname")
                    or dhcp_info.get("hostname")
                    or query_netbios_name(ip)
                    or "Unknown"
                )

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

            fp_hash, fp_label = compute_lan_fingerprint(
                dhcp_info=dhcp_info,
                mdns_info=mdns_info,
                ports=ports,
                upnp_name=upnp_name,
                ssh_banner=banner_cleaned,
            )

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
                "fp_hash": fp_hash,
                "fp_label": fp_label,
            }

            fp_disp = f"{fp_hash} ({fp_label})" if fp_hash else "None"
            print(f"{ip:<16} {hostname:<22} {vendor:<30} {fp_disp:<38} {mac:<18} {ports_str}")
            save_device(device_record)
    finally:
        dhcp_sniffer.stop()

if __name__ == "__main__":
    main()
