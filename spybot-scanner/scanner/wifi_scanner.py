import hashlib
import subprocess
import threading
import struct
from datetime import datetime, timezone
from scapy.all import sniff, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Elt
from mac_vendor_lookup import MacLookup, VendorNotFoundError
from scanner.database import init_db, upsert_wifi_sightings, insert_gps_track
from scanner.gps_client import GpsClient

IFACE = "wlan1"
FLUSH_INTERVAL = 60
TRACK_INTERVAL = 15  # Seconds between gps_track breadcrumbs while moving/fixed

AKM_WPA3 = {0x08, 0x09, 0x0B, 0x0C, 0x0D}
AKM_ENTERPRISE = {0x01, 0x03, 0x05, 0x0C, 0x0D}
AKM_PERSONAL = {0x02, 0x04, 0x06, 0x08, 0x09}

buffer_lock = threading.Lock()
ram_buffer = {}
hidden_aps = set()
resolved_aps = {}
stop_event = threading.Event()
stop_hopping = threading.Event()
mac_lookup = MacLookup()
gps = GpsClient()

CHANNELS = [
    1, 6, 11, 36, 40, 44, 48,
    1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13,
    1, 6, 11, 52, 56, 60, 64, 100, 104, 108, 112,
    1, 6, 11, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165
]


def channel_hopper(iface):
    while not stop_hopping.is_set():
        for ch in CHANNELS:
            if stop_hopping.is_set():
                break
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", str(ch)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            stop_event.wait(0.5)


def flush_buffer():
    global ram_buffer
    with buffer_lock:
        if not ram_buffer:
            return
        snapshot = ram_buffer
        ram_buffer = {}
    upsert_wifi_sightings(snapshot)
    print(f"[DB] Flushed {len(snapshot)} unique sightings to SQLite.")


def db_flusher():
    while not stop_event.is_set():
        stop_event.wait(FLUSH_INTERVAL)
        if not stop_event.is_set():
            flush_buffer()


def track_logger():
    while not stop_event.is_set():
        stop_event.wait(TRACK_INTERVAL)
        if stop_event.is_set():
            break
        fix = gps.get_fix()
        if fix is not None:
            now = datetime.now(timezone.utc).isoformat()
            insert_gps_track(
                timestamp=now,
                lat=fix.lat,
                lon=fix.lon,
                alt=fix.alt,
                speed=fix.speed,
                satellites=fix.satellites,
            )


def get_vendor_info(mac):
    if not mac or len(mac) < 2:
        return "Unknown"

    if mac[1].upper() in ("2", "6", "A", "E"):
        return "Randomized Mac"

    try:
        return mac_lookup.lookup(mac)
    except (VendorNotFoundError, KeyError):
        return "Unknown / Randomized MAC"


def compute_ie_fingerprint(pkt) -> tuple[str, str]:
    """
    Build a deterministic fingerprint hash and readable radio/vendor trait label
    from ordered 802.11 Information Elements (works for both AP beacons and Client probes).
    """
    ie_sequence = []
    vendor_ouis = []
    has_ht = False
    has_vht = False
    has_he = False  # Wi-Fi 6 (Element ID 255, Ext ID 35)

    for layer in pkt.iterpayloads():
        if not isinstance(layer, Dot11Elt):
            continue
        eid = layer.ID
        info = bytes(layer.info or b"")

        # Skip SSID (0), DS Parameter/Channel (3), TIM (5), and Country (7)
        if eid in (0, 3, 5, 7):
            continue

        if eid == 221 and len(info) >= 3:
            oui = info[:3].hex(":")
            vendor_ouis.append(oui)
            ie_sequence.append(f"221:{oui}")
        elif eid == 255 and len(info) >= 1:
            ext_id = info[0]
            if ext_id == 35:
                has_he = True
            ie_sequence.append(f"255:{ext_id}")
        elif eid in (45, 191, 127):
            if eid == 45:
                has_ht = True
            elif eid == 191:
                has_vht = True
            ie_sequence.append(f"{eid}:{info[:2].hex()}")
        else:
            ie_sequence.append(str(eid))

    if not ie_sequence:
        return "", ""

    raw_sig = "|".join(ie_sequence)
    fp_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:12]

    phy = "WiFi6" if has_he else ("WiFi5" if has_vht else ("WiFi4" if has_ht else "Legacy"))
    oui_tag = f" OUI[{','.join(dict.fromkeys(vendor_ouis))}]" if vendor_ouis else ""
    fp_label = f"{phy} • IEs:{len(ie_sequence)}{oui_tag}"

    return fp_hash, fp_label


def get_security(pkt):
    if pkt.haslayer(Dot11Beacon):
        cap = int(pkt[Dot11Beacon].cap)
    elif pkt.haslayer(Dot11ProbeResp):
        cap = int(pkt[Dot11ProbeResp].cap)
    else:
        return "N/A"

    has_privacy = bool(cap & 0x0010)
    crypto = set()
    auth_modes = set()
    pmf_status = None

    for layer in pkt.iterpayloads():
        if isinstance(layer, Dot11Elt):
            if layer.ID == 48:
                info = layer.info
                if len(info) >= 8:
                    offset = 6
                    pairwise_count = struct.unpack_from("<H", info, offset)[0]
                    offset += 2 + (4 * pairwise_count)

                    if len(info) >= offset + 2:
                        akm_count = struct.unpack_from("<H", info, offset)[0]
                        offset += 2

                        for _ in range(akm_count):
                            if len(info) >= offset + 4:
                                oui = info[offset:offset + 3]
                                suite_type = info[offset + 3]
                                if oui == b"\x00\x0f\xac":
                                    crypto.add("WPA3" if suite_type in AKM_WPA3 else "WPA2")
                                    if suite_type in AKM_ENTERPRISE:
                                        auth_modes.add("Enterprise")
                                    elif suite_type in AKM_PERSONAL:
                                        auth_modes.add("Personal")
                                offset += 4

                        if len(info) >= offset + 2:
                            rsn_cap = struct.unpack_from("<H", info, offset)[0]
                            mfpr = bool(rsn_cap & 0x0040)
                            mfpc = bool(rsn_cap & 0x0080)

                            if mfpr:
                                pmf_status = "PMF:Req"
                            elif mfpc:
                                pmf_status = "PMF:Opt"
                            else:
                                pmf_status = "PMF:Off"
                if not crypto:
                    crypto.add("WPA2")

            elif layer.ID == 221 and layer.info.startswith(b"\x00P\xf2\x01"):
                crypto.add("WPA")

    if not crypto:
        return "WEP" if has_privacy else "Open"

    sec_label = "/".join(sorted(crypto))
    if auth_modes:
        sec_label = f"{sec_label}-{'/'.join(sorted(auth_modes))}"
    if pmf_status:
        return f"{sec_label} ({pmf_status})"
    return sec_label


def _rssi_weight(rssi) -> float:
    val = float(rssi) if rssi is not None else -85.0
    val = max(-105.0, min(-20.0, val))  # Clamp extreme outliers
    return 10.0 ** (val / 20.0)


def _update_entry_with_fix(entry, rssi, fix):
    if rssi is not None:
        entry["rssi"] = rssi
        prev_best = entry.get("best_rssi")
        if prev_best is None or rssi >= prev_best:
            entry["best_rssi"] = rssi

    if fix is not None:
        w = _rssi_weight(rssi)
        entry["sum_w"] = entry.get("sum_w", 0.0) + w
        entry["sum_w_lat"] = entry.get("sum_w_lat", 0.0) + (w * fix.lat)
        entry["sum_w_lon"] = entry.get("sum_w_lon", 0.0) + (w * fix.lon)
        entry["lat"] = entry["sum_w_lat"] / entry["sum_w"]
        entry["lon"] = entry["sum_w_lon"] / entry["sum_w"]
        entry["alt"] = fix.alt
        entry["gps_time"] = fix.gps_time


def handle_pkt(pkt):
    is_beacon = pkt.haslayer(Dot11Beacon)
    is_probe_resp = pkt.haslayer(Dot11ProbeResp)
    is_probe_req = pkt.haslayer(Dot11ProbeReq)

    if not (is_beacon or is_probe_resp or is_probe_req):
        return

    mac = pkt[Dot11].addr2
    if not mac:
        return

    now = datetime.now(timezone.utc).isoformat()
    is_ap = is_beacon or is_probe_resp
    kind = "AP" if is_ap else "Client"

    ssid_elt = pkt.getlayer(Dot11Elt, ID=0)
    raw_ssid = ssid_elt.info.decode("utf-8", errors="ignore").strip("\x00").strip() if ssid_elt else ""
    ssid = raw_ssid if raw_ssid else ("<Hidden>" if is_ap else "<Wildcard>")

    security = get_security(pkt) if is_ap else "N/A"
    fp_hash, fp_label = compute_ie_fingerprint(pkt)
    rssi = getattr(pkt, "dBm_AntSignal", None)
    fix = gps.get_fix()

    with buffer_lock:
        if is_ap:
            if ssid == "<Hidden>":
                if mac in resolved_aps:
                    ssid = resolved_aps[mac]
                else:
                    hidden_aps.add(mac)
            elif mac in hidden_aps and is_probe_resp:
                resolved_aps[mac] = ssid
                hidden_key = ("AP", mac, "<Hidden>")
                key = (kind, mac, ssid)
                if hidden_key in ram_buffer:
                    old_entry = ram_buffer.pop(hidden_key)
                    old_entry["security"] = security
                    if fp_hash:
                        old_entry["fp_hash"] = fp_hash
                        old_entry["fp_label"] = fp_label
                    old_entry["last"] = now
                    old_entry["count"] += 1
                    _update_entry_with_fix(old_entry, rssi, fix)
                    ram_buffer[key] = old_entry
                    print(f"[UNCOVERED] {mac} ({old_entry['vendor']}) | {ssid} [{security}] | {rssi} dBm")
                    return

        key = (kind, mac, ssid)
        if key in ram_buffer:
            entry = ram_buffer[key]
            entry["last"] = now
            entry["count"] += 1
            if is_ap:
                entry["security"] = security
            if fp_hash and not entry.get("fp_hash"):
                entry["fp_hash"] = fp_hash
                entry["fp_label"] = fp_label
            _update_entry_with_fix(entry, rssi, fix)
            return

    vendor = get_vendor_info(mac)
    sec_tag = f" [{security}]" if is_ap else (f" [{fp_hash} | {fp_label}]" if fp_hash else "")
    gps_tag = f" @ {fix.lat:.5f},{fix.lon:.5f}" if fix else ""
    prefix = "[UNCOVERED]" if (is_ap and mac in hidden_aps and ssid != "<Hidden>") else f"[{kind}]"
    print(f"{prefix} {mac} ({vendor}) | {ssid}{sec_tag} | {rssi if rssi is not None else 'N/A'} dBm{gps_tag}")

    init_w = _rssi_weight(rssi) if fix else 0.0
    new_entry = {
        "vendor": vendor,
        "security": security,
        "rssi": rssi,
        "best_rssi": rssi,
        "sum_w": init_w,
        "sum_w_lat": init_w * fix.lat if fix else 0.0,
        "sum_w_lon": init_w * fix.lon if fix else 0.0,
        "lat": fix.lat if fix else None,
        "lon": fix.lon if fix else None,
        "alt": fix.alt if fix else None,
        "gps_time": fix.gps_time if fix else None,
        "fp_hash": fp_hash,
        "fp_label": fp_label,
        "first": now,
        "last": now,
        "count": 1,
    }

    with buffer_lock:
        if key not in ram_buffer:
            ram_buffer[key] = new_entry


if __name__ == "__main__":
    init_db()
    gps.start()
    threading.Thread(target=channel_hopper, args=(IFACE,), daemon=True).start()
    threading.Thread(target=db_flusher, daemon=True).start()
    threading.Thread(target=track_logger, daemon=True).start()

    print(f"Sniffing on {IFACE} with GPS telemetry... Press Ctrl+C to stop.")

    try:
        sniff(
            iface=IFACE,
            prn=handle_pkt,
            filter="type mgt subtype beacon or type mgt subtype probe-req or type mgt subtype probe-resp",
            store=0
        )
    except KeyboardInterrupt:
        print("\nStopping scanner and flushing remaining RAM buffer...")
        stop_hopping.set()
        stop_event.set()
        gps.stop()
        flush_buffer()
