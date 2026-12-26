import asyncio
import hashlib
import signal
import threading
from datetime import datetime, timezone
from bleak import BleakScanner
from mac_vendor_lookup import MacLookup, VendorNotFoundError
from scanner.database import init_db, upsert_ble_sightings
from scanner.gps_client import GpsClient

ADAPTER = "hci0"
FLUSH_INTERVAL = 60

SIG_COMPANIES = {
    0x004C: "Apple, Inc.",
    0x0006: "Microsoft",
    0x0075: "Samsung Electronics",
    0x00E0: "Google",
    0x0087: "Garmin International",
    0x0059: "Nordic Semiconductor",
    0x0310: "Tile, Inc.",
    0x0157: "Anhui Huami (Amazfit/Xiaomi)",
    0x038F: "Xiaomi Inc.",
    0x012D: "Sony Corporation",
    0x009E: "Bose Corporation",
    0x000F: "Broadcom",
    0x000D: "Texas Instruments",
}

APPLE_CONTINUITY_TYPES = {
    0x02: "Apple iBeacon",
    0x05: "Apple AirDrop",
    0x07: "Apple AirPods / Beats",
    0x09: "Apple AirPlay Target",
    0x0C: "Apple Handoff",
    0x10: "Apple Nearby Info (iOS)",
    0x12: "Apple Find My / AirTag",
}

SERVICE_UUID_HINTS = {
    "0000fe2c-0000-1000-8000-00805f9b34fb": "Google Fast Pair",
    "0000feed-0000-1000-8000-00805f9b34fb": "Tile Tracker",
    "0000fd6f-0000-1000-8000-00805f9b34fb": "Exposure Notification",
    "0000180d-0000-1000-8000-00805f9b34fb": "Heart Rate Sensor",
    "00001812-0000-1000-8000-00805f9b34fb": "BLE HID (Keyboard/Mouse)",
}

buffer_lock = threading.Lock()
ram_buffer = {}
mac_lookup = MacLookup()
gps = GpsClient()


def _rssi_weight(rssi) -> float:
    val = float(rssi) if rssi is not None else -85.0
    val = max(-105.0, min(-20.0, val))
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


def classify_ble(mac: str, adv) -> tuple[str, str, int | None, str, str]:
    """
    Returns (vendor, device_type, company_id, fp_hash, fp_label) from BLE advertisement data.
    """
    mfg_data = adv.manufacturer_data or {}
    service_uuids = sorted(u.lower() for u in (adv.service_uuids or []))
    service_data = adv.service_data or {}

    company_id = next(iter(mfg_data.keys()), None)
    vendor = SIG_COMPANIES.get(company_id, "Unknown")
    device_type = "BLE Beacon"

    # Decode Apple Continuity TLV subtypes
    if 0x004C in mfg_data:
        payload = bytes(mfg_data[0x004C])
        if payload:
            subtype = payload[0]
            device_type = APPLE_CONTINUITY_TYPES.get(subtype, f"Apple Continuity (0x{subtype:02x})")
    elif company_id in SIG_COMPANIES:
        device_type = f"{SIG_COMPANIES[company_id]} BLE"

    # Check well-known 16-bit Service UUIDs
    for uuid in service_uuids:
        if uuid in SERVICE_UUID_HINTS:
            device_type = SERVICE_UUID_HINTS[uuid]
            break

    # Fall back to OUI lookup only for public/non-random BLE addresses
    if vendor == "Unknown" and mac and len(mac) >= 2 and mac[1].upper() not in ("2", "6", "A", "E", "4", "5", "7"):
        try:
            vendor = mac_lookup.lookup(mac)
        except (VendorNotFoundError, KeyError):
            vendor = "Randomized BLE MAC"
    elif vendor == "Unknown":
        vendor = "Randomized BLE MAC"

    # Build advertisement structure fingerprint (excluding rotating MAC/random key bytes)
    sig_parts = []
    if company_id is not None:
        raw = bytes(mfg_data[company_id])
        prefix = f"{raw[0]:02x}:{len(raw)}" if raw else "0"
        sig_parts.append(f"mfg:{company_id:04x}:{prefix}")
    if service_uuids:
        sig_parts.append("uuids:" + ",".join(u[4:8] for u in service_uuids))
    if service_data:
        sig_parts.append("sdata:" + ",".join(sorted(k[4:8].lower() for k in service_data.keys())))
    if adv.tx_power is not None:
        sig_parts.append(f"tx:{adv.tx_power}")

    if not sig_parts:
        return vendor, device_type, company_id, "", ""

    raw_sig = "|".join(sig_parts)
    fp_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:12]
    fp_label = f"{device_type} • {' '.join(sig_parts[:2])}"
    return vendor, device_type, company_id, fp_hash, fp_label


def detection_callback(device, adv):
    mac = device.address
    if not mac:
        return

    now = datetime.now(timezone.utc).isoformat()
    rssi = adv.rssi
    local_name = (adv.local_name or device.name or "").strip() or "Unknown"
    vendor, device_type, company_id, fp_hash, fp_label = classify_ble(mac, adv)
    fix = gps.get_fix()

    with buffer_lock:
        if mac in ram_buffer:
            entry = ram_buffer[mac]
            entry["last"] = now
            entry["count"] += 1
            if local_name != "Unknown":
                entry["name"] = local_name
            if device_type != "BLE Beacon":
                entry["device_type"] = device_type
            if fp_hash and not entry.get("fp_hash"):
                entry["fp_hash"] = fp_hash
                entry["fp_label"] = fp_label
            _update_entry_with_fix(entry, rssi, fix)
            return

    gps_tag = f" @ {fix.lat:.5f},{fix.lon:.5f}" if fix else ""
    print(f"[BLE] {mac} ({vendor}) | {local_name} [{device_type}] | {rssi} dBm{gps_tag}")

    init_w = _rssi_weight(rssi) if fix else 0.0
    new_entry = {
        "name": local_name,
        "vendor": vendor,
        "device_type": device_type,
        "company_id": company_id,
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
        if mac not in ram_buffer:
            ram_buffer[mac] = new_entry


def flush_buffer():
    global ram_buffer
    with buffer_lock:
        if not ram_buffer:
            return
        snapshot = ram_buffer
        ram_buffer = {}
    upsert_ble_sightings(snapshot)
    print(f"[BLE-DB] Flushed {len(snapshot)} BLE devices to SQLite.")


async def run_scanner():
    init_db()
    gps.start()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    scanner = BleakScanner(detection_callback=detection_callback, bluez={"adapter": ADAPTER})
    await scanner.start()
    print(f"Passive BLE scan active on {ADAPTER}... Press Ctrl+C to stop.")

    try:
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=FLUSH_INTERVAL)
            except asyncio.TimeoutError:
                flush_buffer()
    finally:
        print("\nStopping BLE scanner and flushing remaining buffer...")
        await scanner.stop()
        gps.stop()
        flush_buffer()


if __name__ == "__main__":
    asyncio.run(run_scanner())
