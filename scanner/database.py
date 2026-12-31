from pathlib import Path
import sqlite3

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "scans.db"


def get_connection():
    DEFAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DEFAULT_DB_PATH, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                mac TEXT,
                ip TEXT,
                hostname TEXT,
                vendor TEXT,
                ports TEXT,
                ssh_banner TEXT,
                web_title TEXT,
                upnp_name TEXT,
                first_seen TEXT,
                last_seen TEXT,
                PRIMARY KEY (mac, ip)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS wifi_sightings (
                kind TEXT,
                mac TEXT,
                ssid TEXT,
                vendor TEXT,
                security TEXT,
                rssi INTEGER,
                first_seen TEXT,
                last_seen TEXT,
                count INTEGER DEFAULT 1,
                PRIMARY KEY (kind, mac, ssid)
            )
        """)

        cols = {row[1] for row in conn.execute("PRAGMA table_info(wifi_sightings)")}
        if "security" not in cols:
            conn.execute("ALTER TABLE wifi_sightings ADD COLUMN security TEXT")

        migrate_gps_schema(conn)
        migrate_fingerprint_schema(conn)
        migrate_ble_schema(conn)


def migrate_gps_schema(conn):
    cur = conn.cursor()

    wifi_cols = {row[1] for row in cur.execute("PRAGMA table_info(wifi_sightings)")}
    dev_cols = {row[1] for row in cur.execute("PRAGMA table_info(devices)")}

    for col, col_type in [
        ("lat", "REAL"),
        ("lon", "REAL"),
        ("alt", "REAL"),
        ("gps_time", "TEXT"),
        ("best_rssi", "INTEGER"),
        ("sum_w", "REAL"),
        ("sum_w_lat", "REAL"),
        ("sum_w_lon", "REAL"),
    ]:
        if col not in wifi_cols:
            cur.execute(f"ALTER TABLE wifi_sightings ADD COLUMN {col} {col_type}")

    for col, col_type in [
        ("lat", "REAL"),
        ("lon", "REAL"),
        ("alt", "REAL"),
        ("gps_time", "TEXT"),
        ("best_rssi", "INTEGER"),
        ("sum_w", "REAL"),
        ("sum_w_lat", "REAL"),
        ("sum_w_lon", "REAL"),
    ]:
        if col not in dev_cols:
            cur.execute(f"ALTER TABLE devices ADD COLUMN {col} {col_type}")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS gps_track (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            lat REAL NOT NULL,
            lon REAL NOT NULL,
            alt REAL,
            speed REAL,
            satellites INTEGER
        )
    """)
    conn.commit()


def migrate_fingerprint_schema(conn):
    cur = conn.cursor()

    wifi_cols = {row[1] for row in cur.execute("PRAGMA table_info(wifi_sightings)")}
    dev_cols = {row[1] for row in cur.execute("PRAGMA table_info(devices)")}

    for col, col_type in [("fp_hash", "TEXT"), ("fp_label", "TEXT")]:
        if col not in wifi_cols:
            cur.execute(f"ALTER TABLE wifi_sightings ADD COLUMN {col} {col_type}")
        if col not in dev_cols:
            cur.execute(f"ALTER TABLE devices ADD COLUMN {col} {col_type}")

    cur.execute("CREATE INDEX IF NOT EXISTS idx_wifi_fp_hash ON wifi_sightings(kind, fp_hash)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_devices_fp_hash ON devices(fp_hash)")
    conn.commit()


def migrate_ble_schema(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ble_sightings (
            mac TEXT PRIMARY KEY,
            name TEXT,
            vendor TEXT,
            device_type TEXT,
            company_id INTEGER,
            rssi INTEGER,
            best_rssi INTEGER,
            lat REAL,
            lon REAL,
            alt REAL,
            gps_time TEXT,
            sum_w REAL,
            sum_w_lat REAL,
            sum_w_lon REAL,
            fp_hash TEXT,
            fp_label TEXT,
            first_seen TEXT,
            last_seen TEXT,
            count INTEGER DEFAULT 1
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ble_fp_hash ON ble_sightings(fp_hash)")
    conn.commit()


def upsert_wifi_sightings(buffer_snapshot):
    if not buffer_snapshot:
        return
    with get_connection() as conn:
        for (kind, mac, ssid), data in buffer_snapshot.items():
            if kind == "AP" and ssid != "<Hidden>":
                hidden_row = conn.execute(
                    """
                    SELECT first_seen, count, best_rssi, lat, lon, alt, gps_time
                    FROM wifi_sightings
                    WHERE kind = 'AP' AND mac = ? AND ssid = '<Hidden>'
                    """,
                    (mac,)
                ).fetchone()
                if hidden_row:
                    old_first, old_count, old_best, old_lat, old_lon, old_alt, old_gps_time = hidden_row
                    if old_first and old_first < data["first"]:
                        data["first"] = old_first
                    data["count"] += old_count

                    new_best = data.get("best_rssi")
                    if old_best is not None and (new_best is None or old_best > new_best):
                        data["best_rssi"] = old_best
                        if old_lat is not None and old_lon is not None:
                            data["lat"] = old_lat
                            data["lon"] = old_lon
                            data["alt"] = old_alt
                            data["gps_time"] = old_gps_time
                    elif data.get("lat") is None and old_lat is not None:
                        data["lat"] = old_lat
                        data["lon"] = old_lon
                        data["alt"] = old_alt
                        data["gps_time"] = old_gps_time

                    conn.execute(
                        "DELETE FROM wifi_sightings WHERE kind = 'AP' AND mac = ? AND ssid = '<Hidden>'",
                        (mac,)
                    )

        conn.executemany("""
            INSERT INTO wifi_sightings (
                kind, mac, ssid, vendor, security, rssi, best_rssi,
                lat, lon, alt, gps_time, sum_w, sum_w_lat, sum_w_lon,
                fp_hash, fp_label, first_seen, last_seen, count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(kind, mac, ssid) DO UPDATE SET
                rssi = COALESCE(excluded.rssi, wifi_sightings.rssi),
                security = CASE
                    WHEN wifi_sightings.security LIKE '%[CLEARTEXT-DATA]%'
                         AND excluded.security LIKE 'Open%'
                         AND excluded.security NOT LIKE '%[CLEARTEXT-DATA]%'
                    THEN excluded.security || ' [CLEARTEXT-DATA]'
                    ELSE COALESCE(excluded.security, wifi_sightings.security)
                END,
                fp_hash = COALESCE(NULLIF(excluded.fp_hash, ''), wifi_sightings.fp_hash),
                fp_label = COALESCE(NULLIF(excluded.fp_label, ''), wifi_sightings.fp_label),
                sum_w = COALESCE(wifi_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0),
                sum_w_lat = COALESCE(wifi_sightings.sum_w_lat, 0.0) + COALESCE(excluded.sum_w_lat, 0.0),
                sum_w_lon = COALESCE(wifi_sightings.sum_w_lon, 0.0) + COALESCE(excluded.sum_w_lon, 0.0),
                lat = CASE
                    WHEN (COALESCE(wifi_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0)) > 0
                    THEN (COALESCE(wifi_sightings.sum_w_lat, 0.0) + COALESCE(excluded.sum_w_lat, 0.0))
                         / (COALESCE(wifi_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0))
                    ELSE COALESCE(excluded.lat, wifi_sightings.lat)
                END,
                lon = CASE
                    WHEN (COALESCE(wifi_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0)) > 0
                    THEN (COALESCE(wifi_sightings.sum_w_lon, 0.0) + COALESCE(excluded.sum_w_lon, 0.0))
                         / (COALESCE(wifi_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0))
                    ELSE COALESCE(excluded.lon, wifi_sightings.lon)
                END,
                alt = COALESCE(excluded.alt, wifi_sightings.alt),
                gps_time = COALESCE(excluded.gps_time, wifi_sightings.gps_time),
                best_rssi = CASE
                    WHEN excluded.best_rssi IS NULL THEN wifi_sightings.best_rssi
                    WHEN wifi_sightings.best_rssi IS NULL THEN excluded.best_rssi
                    ELSE MAX(wifi_sightings.best_rssi, excluded.best_rssi)
                END,
                first_seen = MIN(wifi_sightings.first_seen, excluded.first_seen),
                last_seen = MAX(wifi_sightings.last_seen, excluded.last_seen),
                count = wifi_sightings.count + excluded.count
        """, [
            (
                kind, mac, ssid,
                data["vendor"], data["security"], data["rssi"], data.get("best_rssi"),
                data.get("lat"), data.get("lon"), data.get("alt"), data.get("gps_time"),
                data.get("sum_w", 0.0), data.get("sum_w_lat", 0.0), data.get("sum_w_lon", 0.0),
                data.get("fp_hash"), data.get("fp_label"),
                data["first"], data["last"], data["count"]
            )
            for (kind, mac, ssid), data in buffer_snapshot.items()
        ])


def upsert_ble_sightings(buffer_snapshot):
    if not buffer_snapshot:
        return
    with get_connection() as conn:
        conn.executemany("""
            INSERT INTO ble_sightings (
                mac, name, vendor, device_type, company_id, rssi, best_rssi,
                lat, lon, alt, gps_time, sum_w, sum_w_lat, sum_w_lon,
                fp_hash, fp_label, first_seen, last_seen, count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                name = COALESCE(NULLIF(excluded.name, 'Unknown'), ble_sightings.name),
                vendor = COALESCE(NULLIF(excluded.vendor, 'Unknown'), ble_sightings.vendor),
                device_type = COALESCE(NULLIF(excluded.device_type, 'BLE Beacon'), ble_sightings.device_type),
                company_id = COALESCE(excluded.company_id, ble_sightings.company_id),
                rssi = COALESCE(excluded.rssi, ble_sightings.rssi),
                fp_hash = COALESCE(NULLIF(excluded.fp_hash, ''), ble_sightings.fp_hash),
                fp_label = COALESCE(NULLIF(excluded.fp_label, ''), ble_sightings.fp_label),
                sum_w = COALESCE(ble_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0),
                sum_w_lat = COALESCE(ble_sightings.sum_w_lat, 0.0) + COALESCE(excluded.sum_w_lat, 0.0),
                sum_w_lon = COALESCE(ble_sightings.sum_w_lon, 0.0) + COALESCE(excluded.sum_w_lon, 0.0),
                lat = CASE
                    WHEN (COALESCE(ble_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0)) > 0
                    THEN (COALESCE(ble_sightings.sum_w_lat, 0.0) + COALESCE(excluded.sum_w_lat, 0.0))
                         / (COALESCE(ble_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0))
                    ELSE COALESCE(excluded.lat, ble_sightings.lat)
                END,
                lon = CASE
                    WHEN (COALESCE(ble_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0)) > 0
                    THEN (COALESCE(ble_sightings.sum_w_lon, 0.0) + COALESCE(excluded.sum_w_lon, 0.0))
                         / (COALESCE(ble_sightings.sum_w, 0.0) + COALESCE(excluded.sum_w, 0.0))
                    ELSE COALESCE(excluded.lon, ble_sightings.lon)
                END,
                alt = COALESCE(excluded.alt, ble_sightings.alt),
                gps_time = COALESCE(excluded.gps_time, ble_sightings.gps_time),
                best_rssi = CASE
                    WHEN excluded.best_rssi IS NULL THEN ble_sightings.best_rssi
                    WHEN ble_sightings.best_rssi IS NULL THEN excluded.best_rssi
                    ELSE MAX(ble_sightings.best_rssi, excluded.best_rssi)
                END,
                first_seen = MIN(ble_sightings.first_seen, excluded.first_seen),
                last_seen = MAX(ble_sightings.last_seen, excluded.last_seen),
                count = ble_sightings.count + excluded.count
        """, [
            (
                mac,
                data["name"], data["vendor"], data["device_type"], data.get("company_id"),
                data["rssi"], data.get("best_rssi"),
                data.get("lat"), data.get("lon"), data.get("alt"), data.get("gps_time"),
                data.get("sum_w", 0.0), data.get("sum_w_lat", 0.0), data.get("sum_w_lon", 0.0),
                data.get("fp_hash"), data.get("fp_label"),
                data["first"], data["last"], data["count"]
            )
            for mac, data in buffer_snapshot.items()
        ])


def upsert_device(device_record):
    record = {
        "lat": None,
        "lon": None,
        "alt": None,
        "gps_time": None,
        "fp_hash": None,
        "fp_label": None,
        **device_record,
    }
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO devices (
                ip, hostname, vendor, mac, ports, ssh_banner, web_title, upnp_name,
                lat, lon, alt, gps_time, fp_hash, fp_label, first_seen, last_seen
            )
            VALUES (
                :ip, :hostname, :vendor, :mac, :ports, :ssh_banner, :web_title, :upnp_name,
                :lat, :lon, :alt, :gps_time, :fp_hash, :fp_label, :first_seen, :last_seen
            )
            ON CONFLICT(mac, ip) DO UPDATE SET
                ip = excluded.ip,
                hostname = excluded.hostname,
                vendor = excluded.vendor,
                mac = excluded.mac,
                ports = excluded.ports,
                ssh_banner = excluded.ssh_banner,
                web_title = COALESCE(NULLIF(excluded.web_title, 'Unknown'), devices.web_title),
                upnp_name = excluded.upnp_name,
                lat = COALESCE(excluded.lat, devices.lat),
                lon = COALESCE(excluded.lon, devices.lon),
                alt = COALESCE(excluded.alt, devices.alt),
                gps_time = COALESCE(excluded.gps_time, devices.gps_time),
                fp_hash = COALESCE(NULLIF(excluded.fp_hash, ''), devices.fp_hash),
                fp_label = COALESCE(NULLIF(excluded.fp_label, ''), devices.fp_label),
                last_seen = excluded.last_seen
        """, record)


def insert_gps_track(timestamp: str, lat: float, lon: float, alt=None, speed=None, satellites=None):
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO gps_track (timestamp, lat, lon, alt, speed, satellites)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (timestamp, lat, lon, alt, speed, satellites))
