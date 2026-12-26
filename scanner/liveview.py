import os
import shutil
import sqlite3
import subprocess
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from scanner.gps_client import GpsClient

APP_DIR = Path(__file__).resolve().parent.parent
DB_PATH = APP_DIR / "data" / "scans.db"
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(
    title="ISB-SCAN // Imperial Tactical Telemetry",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

gps = GpsClient()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_cpu_temp():
    try:
        raw = Path("/sys/class/thermal/thermal_zone0/temp").read_text().strip()
        return round(int(raw) / 1000.0, 1)
    except Exception:
        return None


def get_memory_info():
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0].rstrip(":")] = int(parts[1])
        total_mb = round(mem["MemTotal"] / 1024)
        avail_mb = round(mem["MemAvailable"] / 1024)
        used_mb = total_mb - avail_mb
        pct = round((used_mb / total_mb) * 100, 1) if total_mb else 0
        return {"used_mb": used_mb, "total_mb": total_mb, "percent": pct}
    except Exception:
        return {"used_mb": 0, "total_mb": 0, "percent": 0}


def get_disk_info():
    usage = shutil.disk_usage(APP_DIR)
    total_gb = round(usage.total / (1024**3), 1)
    used_gb = round(usage.used / (1024**3), 1)
    pct = round((usage.used / usage.total) * 100, 1) if usage.total else 0
    return {"used_gb": used_gb, "total_gb": total_gb, "percent": pct}


def get_wlan1_status():
    try:
        out = subprocess.check_output(
            ["iw", "dev", "wlan1", "info"], stderr=subprocess.STDOUT, text=True
        )
        mode = "unknown"
        channel = "?"
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("type "):
                mode = line.split()[1]
            elif line.startswith("channel "):
                channel = line.split()[1]
        return {"up": True, "mode": mode, "channel": channel}
    except Exception:
        return {"up": False, "mode": "offline", "channel": "-"}


def get_service_status(unit: str):
    try:
        res = subprocess.run(
            ["systemctl", "is-active", unit], capture_output=True, text=True
        )
        return res.stdout.strip() == "active"
    except Exception:
        return False


def get_gps_status():
    gps.start()
    fix = gps.get_fix()
    if fix is None:
        return {"has_fix": False, "mode": 0, "lat": None, "lon": None, "alt": None, "satellites": None}
    return {
        "has_fix": True,
        "mode": fix.mode,
        "lat": round(fix.lat, 6),
        "lon": round(fix.lon, 6),
        "alt": round(fix.alt, 1) if fix.alt is not None else None,
        "satellites": fix.satellites,
    }


@app.get("/api/status")
def api_status():
    load1, load5, load15 = os.getloadavg()
    return {
        "cpu_temp_c": get_cpu_temp(),
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "memory": get_memory_info(),
        "disk": get_disk_info(),
        "wlan1": get_wlan1_status(),
        "gps": get_gps_status(),
        "services": {
            "wifi": get_service_status("spybot-wifi.service"),
            "ble": get_service_status("spybot-ble.service"),
            "eth_timer": get_service_status("spybot-eth.timer"),
            "gpsd": get_service_status("gpsd.service"),
        },
    }


@app.get("/api/sightings")
def api_sightings(group_dupes: bool = True):
    if not DB_PATH.exists():
        return {
            "aps": [],
            "clients": [],
            "ble": [],
            "devices": [],
            "track": [],
            "counts": {"aps": 0, "clients": 0, "ble": 0, "devices": 0, "geotagged": 0},
        }

    conn = get_db()
    try:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        ap_rows, client_rows, ble_rows, device_rows, track_rows = [], [], [], [], []

        if "wifi_sightings" in tables:
            wifi_cols = {r[1] for r in conn.execute("PRAGMA table_info(wifi_sightings)")}
            has_gps = {"lat", "lon", "alt"}.issubset(wifi_cols)
            has_fp = {"fp_hash", "fp_label"}.issubset(wifi_cols)
            best_col = ", best_rssi" if "best_rssi" in wifi_cols else ", rssi AS best_rssi"
            gps_select = (
                f", lat, lon, alt{best_col}"
                if has_gps
                else ", NULL AS lat, NULL AS lon, NULL AS alt, rssi AS best_rssi"
            )

            if group_dupes and has_fp:
                ap_rows = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT
                            CASE
                                WHEN ssid = '<Hidden>' OR ssid IS NULL OR ssid = ''
                                THEN 'HIDDEN:' || mac
                                WHEN LOWER(SUBSTR(mac, 2, 1)) IN ('2', '6', 'a', 'e')
                                     AND fp_hash IS NOT NULL AND fp_hash != ''
                                THEN 'AP-RAND:' || ssid || '|' || COALESCE(security, '') || '|' || fp_hash
                                ELSE 'AP-CHASSIS:' || ssid || '|' || COALESCE(security, '') || '|' || SUBSTR(LOWER(mac), 1, 14)
                            END AS cluster_key,
                            MAX(kind) AS kind,
                            CASE
                                WHEN COUNT(DISTINCT mac) > 1
                                     AND LOWER(SUBSTR(MIN(mac), 2, 1)) IN ('2', '6', 'a', 'e')
                                     AND MAX(fp_hash) IS NOT NULL AND MAX(fp_hash) != ''
                                THEN 'HOTSPOT-' || UPPER(MAX(fp_hash))
                                WHEN COUNT(DISTINCT mac) > 1
                                THEN SUBSTR(MIN(mac), 1, 14) || ':xx'
                                ELSE MAX(mac)
                            END AS mac,
                            COUNT(DISTINCT mac) AS mac_count,
                            MAX(fp_label) AS fp_label,
                            MAX(ssid) AS ssid,
                            MAX(vendor) AS vendor,
                            MAX(security) AS security,
                            MAX(rssi) AS rssi,
                            MAX(best_rssi) AS best_rssi,
                            CASE
                                WHEN SUM(COALESCE(sum_w, 0.0)) > 0
                                THEN SUM(COALESCE(sum_w_lat, 0.0)) / SUM(COALESCE(sum_w, 0.0))
                                ELSE MAX(lat)
                            END AS lat,
                            CASE
                                WHEN SUM(COALESCE(sum_w, 0.0)) > 0
                                THEN SUM(COALESCE(sum_w_lon, 0.0)) / SUM(COALESCE(sum_w, 0.0))
                                ELSE MAX(lon)
                            END AS lon,
                            MAX(alt) AS alt,
                            MAX(last_seen) AS last_seen,
                            SUM(count) AS count
                        FROM wifi_sightings
                        WHERE UPPER(kind) = 'AP'
                        GROUP BY cluster_key
                        ORDER BY last_seen DESC
                        LIMIT 5000
                        """
                    ).fetchall()
                ]

                client_rows = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT
                            CASE
                                WHEN LOWER(SUBSTR(mac, 2, 1)) IN ('2', '6', 'a', 'e')
                                     AND fp_hash IS NOT NULL AND fp_hash != ''
                                THEN 'CLUSTER:' || fp_hash
                                ELSE mac
                            END AS cluster_key,
                            CASE
                                WHEN LOWER(SUBSTR(mac, 2, 1)) IN ('2', '6', 'a', 'e')
                                     AND fp_hash IS NOT NULL AND fp_hash != ''
                                THEN 'RAND-' || UPPER(fp_hash)
                                ELSE MAX(mac)
                            END AS mac,
                            COUNT(DISTINCT mac) AS mac_count,
                            MAX(fp_label) AS fp_label,
                            MAX(kind) AS kind,
                            COALESCE(
                                NULLIF(GROUP_CONCAT(DISTINCT CASE WHEN ssid != '<Wildcard>' THEN ssid END), ''),
                                '<Wildcard>'
                            ) AS ssid,
                            MAX(vendor) AS vendor,
                            MAX(rssi) AS rssi,
                            MAX(best_rssi) AS best_rssi,
                            CASE
                                WHEN SUM(COALESCE(sum_w, 0.0)) > 0
                                THEN SUM(COALESCE(sum_w_lat, 0.0)) / SUM(COALESCE(sum_w, 0.0))
                                ELSE MAX(lat)
                            END AS lat,
                            CASE
                                WHEN SUM(COALESCE(sum_w, 0.0)) > 0
                                THEN SUM(COALESCE(sum_w_lon, 0.0)) / SUM(COALESCE(sum_w, 0.0))
                                ELSE MAX(lon)
                            END AS lon,
                            MAX(alt) AS alt,
                            MAX(last_seen) AS last_seen,
                            SUM(count) AS count
                        FROM wifi_sightings
                        WHERE UPPER(kind) != 'AP'
                        GROUP BY cluster_key
                        ORDER BY last_seen DESC
                        LIMIT 5000
                        """
                    ).fetchall()
                ]
            else:
                ap_rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT kind, mac, 1 AS mac_count, '' AS fp_label, ssid, vendor, rssi, last_seen, count, security{gps_select} "
                        "FROM wifi_sightings WHERE UPPER(kind) = 'AP' ORDER BY last_seen DESC LIMIT 5000"
                    ).fetchall()
                ]
                client_rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT kind, mac, 1 AS mac_count, '' AS fp_label, ssid, vendor, rssi, last_seen, count{gps_select} "
                        "FROM wifi_sightings WHERE UPPER(kind) != 'AP' ORDER BY last_seen DESC LIMIT 5000"
                    ).fetchall()
                ]

        if "ble_sightings" in tables:
            ble_cols = {r[1] for r in conn.execute("PRAGMA table_info(ble_sightings)")}
            has_ble_fp = {"fp_hash", "fp_label"}.issubset(ble_cols)

            if group_dupes and has_ble_fp:
                ble_rows = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT
                            CASE
                                WHEN LOWER(SUBSTR(mac, 2, 1)) IN ('2', '4', '5', '6', '7', 'a', 'e')
                                     AND fp_hash IS NOT NULL AND fp_hash != ''
                                THEN 'BLE-RAND:' || COALESCE(NULLIF(name, 'Unknown'), '') || '|' || fp_hash
                                ELSE mac
                            END AS cluster_key,
                            CASE
                                WHEN COUNT(DISTINCT mac) > 1
                                     AND MAX(fp_hash) IS NOT NULL AND MAX(fp_hash) != ''
                                THEN 'BLE-' || UPPER(MAX(fp_hash))
                                ELSE MAX(mac)
                            END AS mac,
                            COUNT(DISTINCT mac) AS mac_count,
                            COALESCE(
                                NULLIF(MAX(CASE WHEN name != 'Unknown' THEN name END), ''),
                                'Unknown'
                            ) AS name,
                            MAX(vendor) AS vendor,
                            MAX(device_type) AS device_type,
                            MAX(fp_label) AS fp_label,
                            MAX(rssi) AS rssi,
                            MAX(best_rssi) AS best_rssi,
                            CASE
                                WHEN SUM(COALESCE(sum_w, 0.0)) > 0
                                THEN SUM(COALESCE(sum_w_lat, 0.0)) / SUM(COALESCE(sum_w, 0.0))
                                ELSE MAX(lat)
                            END AS lat,
                            CASE
                                WHEN SUM(COALESCE(sum_w, 0.0)) > 0
                                THEN SUM(COALESCE(sum_w_lon, 0.0)) / SUM(COALESCE(sum_w, 0.0))
                                ELSE MAX(lon)
                            END AS lon,
                            MAX(alt) AS alt,
                            MAX(last_seen) AS last_seen,
                            SUM(count) AS count
                        FROM ble_sightings
                        GROUP BY cluster_key
                        ORDER BY last_seen DESC
                        LIMIT 5000
                        """
                    ).fetchall()
                ]
            else:
                ble_rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT mac, 1 AS mac_count, name, vendor, device_type, COALESCE(fp_label, '') AS fp_label, "
                        "rssi, best_rssi, lat, lon, alt, last_seen, count "
                        "FROM ble_sightings ORDER BY last_seen DESC LIMIT 5000"
                    ).fetchall()
                ]

        if "devices" in tables:
            dev_cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)")}
            has_gps = {"lat", "lon", "alt"}.issubset(dev_cols)
            gps_select = ", lat, lon, alt" if has_gps else ", NULL AS lat, NULL AS lon, NULL AS alt"

            device_rows = [
                dict(r)
                for r in conn.execute(
                    f"SELECT mac, ip, hostname, vendor, ports, ssh_banner, web_title, upnp_name, last_seen{gps_select} "
                    "FROM devices ORDER BY last_seen DESC LIMIT 5000"
                ).fetchall()
            ]

        if "gps_track" in tables:
            track_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT timestamp, lat, lon, alt, speed, satellites "
                    "FROM gps_track ORDER BY id DESC LIMIT 1500"
                ).fetchall()
            ]
            track_rows.reverse()

        geotagged_count = sum(
            1 for r in (ap_rows + client_rows + ble_rows + device_rows)
            if r.get("lat") is not None and r.get("lon") is not None
        )

        total_aps = (
            conn.execute("SELECT COUNT(*) FROM wifi_sightings WHERE UPPER(kind) = 'AP'").fetchone()[0]
            if "wifi_sightings" in tables else 0
        )
        total_clients = (
            conn.execute("SELECT COUNT(*) FROM wifi_sightings WHERE UPPER(kind) != 'AP'").fetchone()[0]
            if "wifi_sightings" in tables else 0
        )
        total_ble = (
            conn.execute("SELECT COUNT(*) FROM ble_sightings").fetchone()[0]
            if "ble_sightings" in tables else 0
        )
        total_devices = (
            conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if "devices" in tables else 0
        )

        return {
            "aps": ap_rows,
            "clients": client_rows,
            "ble": ble_rows,
            "devices": device_rows,
            "track": track_rows,
            "counts": {
                "aps": len(ap_rows) if group_dupes else total_aps,
                "clients": len(client_rows) if group_dupes else total_clients,
                "ble": len(ble_rows) if group_dupes else total_ble,
                "devices": total_devices,
                "geotagged": geotagged_count,
            },
        }
    finally:
        conn.close()



HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>IIS-95 // IMPERIAL RECON TERMINAL</title>
  <link rel="stylesheet" href="/static/leaflet.css" />
  <script src="/static/leaflet.js"></script>
  <style>
    :root {
      --bg: #07090d;
      --panel: #0e131b;
      --panel-alt: #131a24;
      --border: #283548;
      --imp-red: #e63946;
      --imp-red-dim: rgba(230, 57, 70, 0.16);
      --imp-cyan: #56cfe1;
      --imp-amber: #ffb703;
      --imp-green: #2ec4b6;
      --imp-purple: #c77dff;
      --text: #dce6f2;
      --muted: #6c7f99;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      padding: 12px;
      background: var(--bg);
      color: var(--text);
      font-family: "Consolas", "Lucida Console", "Courier New", monospace;
      font-size: 13px;
      letter-spacing: 0.4px;
      min-height: 100vh;
    }

    .terminal-frame {
      max-width: 1360px;
      margin: 0 auto;
      border: 1px solid var(--border);
      background: var(--panel);
      box-shadow: 0 0 28px rgba(230, 57, 70, 0.08);
    }

    .imp-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      padding: 10px 16px;
      background: linear-gradient(90deg, #1b0b10 0%, #101620 55%, #0e131b 100%);
      border-bottom: 2px solid var(--imp-red);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .crest {
      width: 28px;
      height: 28px;
      border: 2px solid var(--imp-red);
      border-radius: 50%;
      display: grid;
      place-items: center;
      color: var(--imp-red);
      font-weight: bold;
      font-size: 15px;
    }

    .title-block h1 {
      margin: 0;
      font-size: 15px;
      color: #ffffff;
      text-transform: uppercase;
      letter-spacing: 1.6px;
    }

    .title-block .sub-code {
      font-size: 11px;
      color: var(--imp-red);
      letter-spacing: 1.2px;
    }

    .header-indicators {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }

    .ind-pill {
      padding: 4px 10px;
      font-size: 11px;
      font-weight: bold;
      text-transform: uppercase;
      border: 1px solid var(--border);
      background: var(--panel-alt);
    }

    .ind-ok {
      border-color: var(--imp-green);
      color: var(--imp-green);
    }

    .ind-warn {
      border-color: var(--imp-amber);
      color: var(--imp-amber);
    }

    .ind-bad {
      border-color: var(--imp-red);
      color: var(--imp-red);
      background: var(--imp-red-dim);
    }

    .body-wrap {
      padding: 12px 16px;
    }

    .telemetry-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 10px;
      margin-bottom: 14px;
    }

    .telem-card {
      background: var(--panel-alt);
      border: 1px solid var(--border);
      border-left: 3px solid var(--imp-cyan);
      padding: 8px 12px;
    }

    .telem-card.alert-border {
      border-left-color: var(--imp-red);
    }

    .telem-label {
      font-size: 10px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 1.1px;
      margin-bottom: 4px;
    }

    .telem-val {
      font-size: 18px;
      font-weight: bold;
      color: var(--imp-cyan);
    }

    .telem-card.alert-border .telem-val {
      color: var(--imp-amber);
    }

    .telem-sub {
      font-size: 11px;
      color: var(--muted);
      margin-top: 3px;
    }

    .control-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 10px;
    }

    .tab-group {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
    }

    .imp-tab {
      background: var(--panel-alt);
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 6px 14px;
      font-family: inherit;
      font-size: 12px;
      font-weight: bold;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      cursor: pointer;
    }

    .imp-tab:hover {
      color: var(--text);
      border-color: var(--imp-cyan);
    }

    .imp-tab.active {
      background: var(--imp-red);
      color: #ffffff;
      border-color: var(--imp-red);
    }

    .imp-tab.layer-on {
      border-color: var(--imp-cyan);
      color: var(--imp-cyan);
    }

    .right-controls {
      display: flex;
      gap: 8px;
      align-items: center;
      flex-wrap: wrap;
    }

    .search-box {
      background: #090c11;
      border: 1px solid var(--border);
      color: var(--imp-cyan);
      padding: 6px 10px;
      font-family: inherit;
      font-size: 12px;
      min-width: 220px;
      outline: none;
    }

    .search-box:focus {
      border-color: var(--imp-cyan);
    }

    .grid-frame {
      border: 1px solid var(--border);
      background: #090c11;
      overflow-x: auto;
      max-height: 62vh;
      overflow-y: auto;
    }

    .map-frame {
      display: none;
      border: 1px solid var(--border);
      background: #090c11;
    }

    .map-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      padding: 8px 12px;
      background: #101722;
      border-bottom: 1px solid var(--border);
    }

    #tacticalMap {
      width: 100%;
      height: 60vh;
      min-height: 420px;
      background: #0d1619;
    }

    #tacticalMap .leaflet-tile-pane {
      filter: invert(94%) hue-rotate(155deg) brightness(86%) contrast(108%) saturate(55%);
    }

    .leaflet-popup-content-wrapper, .leaflet-popup-tip {
      background: #0e131b;
      color: #dce6f2;
      border: 1px solid #e63946;
      font-family: "Consolas", "Courier New", monospace;
      font-size: 12px;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
    }

    th {
      position: sticky;
      top: 0;
      z-index: 2;
      background: #141c27;
      color: var(--imp-cyan);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 1px;
      padding: 8px 10px;
      border-bottom: 1px solid var(--imp-red);
      border-right: 1px solid #1e2836;
      white-space: nowrap;
      cursor: pointer;
      user-select: none;
    }

    th:hover {
      background: #1c2736;
      color: #ffffff;
    }

    th .sort-arrow {
      margin-left: 5px;
      color: var(--imp-red);
      font-size: 10px;
    }

    td {
      padding: 6px 10px;
      border-bottom: 1px solid #141b24;
      border-right: 1px solid #141b24;
      white-space: nowrap;
      vertical-align: top;
    }

    tr:hover td {
      background: rgba(230, 57, 70, 0.12);
      color: #ffffff;
    }

    .coord-btn {
      background: none;
      border: none;
      padding: 0;
      font-family: inherit;
      font-size: 12px;
      color: var(--imp-cyan);
      cursor: pointer;
      text-align: left;
    }

    .coord-btn:hover {
      text-decoration: underline;
      color: #ffffff;
    }

    .sec-tag {
      display: inline-block;
      padding: 1px 6px;
      font-size: 11px;
      border: 1px solid #2b4159;
      background: #0f1b29;
      color: var(--imp-cyan);
    }

    .client-tag {
      border-color: #6b4c12;
      background: #241907;
      color: var(--imp-amber);
    }

    .ble-tag {
      border-color: #5b317d;
      background: #1d1029;
      color: var(--imp-purple);
    }

    .rssi-strong { color: var(--imp-green); font-weight: bold; }
    .rssi-mid { color: var(--imp-amber); }
    .rssi-weak { color: var(--muted); }

    .load-more-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 8px 12px;
      background: #0e131b;
      border-top: 1px solid var(--border);
      font-size: 11px;
      color: var(--muted);
    }

    .imp-footer {
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      padding: 7px 16px;
      background: #0a0e14;
      border-top: 1px solid var(--border);
      font-size: 11px;
      color: var(--muted);
      text-transform: uppercase;
    }

    .imp-footer span strong {
      color: var(--text);
    }
  </style>
</head>
<body>
  <div class="terminal-frame">
    <div class="imp-header">
      <div class="brand">
        <div class="crest">✸</div>
        <div class="title-block">
          <h1>IMPERIAL INTELLIGENCE SERVICE // RECON NODE</h1>
          <div class="sub-code">UNIT: PROBE DROID RXJ-33 // SIGINT &amp; NET-SWEEP CONSOLE</div>
        </div>
      </div>
      <div class="header-indicators">
        <div id="gpsBadge" class="ind-pill">GPS: ACQUIRING...</div>
        <div id="wlanBadge" class="ind-pill">WLAN1: SCANNING...</div>
        <div id="svcBadge" class="ind-pill">DAEMONS: CHECKING...</div>
      </div>
    </div>

    <div class="body-wrap">
      <div class="telemetry-grid">
        <div class="telem-card">
          <div class="telem-label">Core Reactor Temp</div>
          <div class="telem-val" id="tempVal">-- &deg;C</div>
          <div class="telem-sub" id="loadVal">CPU LOAD: --</div>
        </div>
        <div class="telem-card">
          <div class="telem-label">Memory Banks</div>
          <div class="telem-val" id="memVal">--%</div>
          <div class="telem-sub" id="memSub">-- / -- MB</div>
        </div>
        <div class="telem-card">
          <div class="telem-label">Datacore Storage</div>
          <div class="telem-val" id="diskVal">--%</div>
          <div class="telem-sub" id="diskSub">-- / -- GB</div>
        </div>
        <div class="telem-card alert-border">
          <div class="telem-label">Intercepted Targets</div>
          <div class="telem-val" id="countVal">0</div>
          <div class="telem-sub" id="countSub">AP: 0 // CLIENT: 0 // BLE: 0 // LAN: 0</div>
        </div>
      </div>

      <div class="control-bar">
        <div class="tab-group">
          <button id="tabAps" class="imp-tab active" onclick="switchTab('aps')">Beacons / APs (0)</button>
          <button id="tabClients" class="imp-tab" onclick="switchTab('clients')">Probe Clients (0)</button>
          <button id="tabBle" class="imp-tab" onclick="switchTab('ble')">BLE Beacons (0)</button>
          <button id="tabDevices" class="imp-tab" onclick="switchTab('devices')">LAN Targets (0)</button>
          <button id="tabMap" class="imp-tab" onclick="switchTab('map')">Tactical Map (0)</button>
        </div>
        <div class="right-controls">
          <button id="groupBtn" class="imp-tab active" onclick="toggleGroupDupes()">GROUP DUPES: ON</button>
          <button id="pauseBtn" class="imp-tab" onclick="togglePause()">AUTO-SYNC: ON</button>
          <input
            type="text"
            id="filterInput"
            class="search-box"
            placeholder="FILTER ALL DB ROWS..."
            oninput="onFilterChange()"
          />
        </div>
      </div>

      <div class="grid-frame" id="gridFrame">
        <table>
          <thead id="thead"></thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
      <div class="load-more-bar" id="loadMoreBar">
        <span id="renderInfo">DISPLAYING 0 OF 0 RECORDS</span>
        <div style="display:flex; gap:6px;">
          <button id="btnMore" class="imp-tab" style="padding:3px 10px; font-size:11px;" onclick="loadMore(200)">+200 ROWS</button>
          <button id="btnAll" class="imp-tab" style="padding:3px 10px; font-size:11px;" onclick="loadMore(999999)">SHOW ALL</button>
        </div>
      </div>

      <div class="map-frame" id="mapFrame">
        <div class="map-toolbar">
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button id="lyrAps" class="imp-tab layer-on" style="padding:4px 10px; font-size:11px;" onclick="toggleMapLayer('aps')">● APs (CYAN)</button>
            <button id="lyrClients" class="imp-tab layer-on" style="padding:4px 10px; font-size:11px;" onclick="toggleMapLayer('clients')">● CLIENTS (AMBER)</button>
            <button id="lyrBle" class="imp-tab layer-on" style="padding:4px 10px; font-size:11px;" onclick="toggleMapLayer('ble')">● BLE (PURPLE)</button>
            <button id="lyrDevices" class="imp-tab layer-on" style="padding:4px 10px; font-size:11px;" onclick="toggleMapLayer('devices')">● LAN (GREEN)</button>
            <button id="lyrTrack" class="imp-tab layer-on" style="padding:4px 10px; font-size:11px;" onclick="toggleMapLayer('track')">━ TRACK TRAIL</button>
          </div>
          <div style="display:flex; gap:6px;">
            <button class="imp-tab" style="padding:4px 10px; font-size:11px;" onclick="fitMapBounds()">FIT ALL TARGETS</button>
            <button class="imp-tab" style="padding:4px 10px; font-size:11px;" onclick="centerOnSpybot()">CENTER ON SPYBOT</button>
          </div>
        </div>
        <div id="tacticalMap"></div>
      </div>
    </div>

    <div class="imp-footer">
      <div>SECTOR LINK: <strong id="footerLink">ACTIVE (4.0S CYCLE)</strong></div>
      <div>SORT KEY: <strong id="footerSort">LAST_SEEN (DESC)</strong></div>
      <div>LAST TELEMETRY: <strong id="footerTime">--:--:--</strong></div>
    </div>
  </div>

  <script>
    let currentTab = 'aps';
    let paused = false;
    let groupDupes = true;
    let renderLimit = 150;
    let lastHeaderKey = '';
    let latestGps = null;
    let data = {
      aps: [],
      clients: [],
      ble: [],
      devices: [],
      track: [],
      counts: { aps: 0, clients: 0, ble: 0, devices: 0, geotagged: 0 }
    };

    let map = null;
    let mapInitialized = false;
    let mapAutoCentered = false;
    let openPopupKey = null;
    let isRedrawingMap = false;

    const mapLayers = {
      aps: null,
      clients: null,
      ble: null,
      devices: null,
      track: null,
      live: null
    };
    const layerEnabled = {
      aps: true,
      clients: true,
      ble: true,
      devices: true,
      track: true
    };

    const sortState = {
      aps:     { key: 'last_seen', dir: 'desc' },
      clients: { key: 'last_seen', dir: 'desc' },
      ble:     { key: 'last_seen', dir: 'desc' },
      devices: { key: 'last_seen', dir: 'desc' }
    };

    const columnsByTab = {
      aps: [
        { key: 'ssid',      label: 'SSID / Broadcast' },
        { key: 'mac',       label: 'BSSID / Hardware Vendor' },
        { key: 'security',  label: 'Encryption' },
        { key: 'rssi',      label: 'Signal (dBm)', numeric: true },
        { key: 'lat',       label: 'Coordinates', numeric: true },
        { key: 'count',     label: 'Packets', numeric: true },
        { key: 'last_seen', label: 'Last Intercept' }
      ],
      clients: [
        { key: 'kind',      label: 'Class' },
        { key: 'mac',       label: 'Client MAC / Fingerprint' },
        { key: 'ssid',      label: 'Probed Target SSID' },
        { key: 'rssi',      label: 'Signal (dBm)', numeric: true },
        { key: 'lat',       label: 'Coordinates', numeric: true },
        { key: 'count',     label: 'Packets', numeric: true },
        { key: 'last_seen', label: 'Last Intercept' }
      ],
      ble: [
        { key: 'name',        label: 'BLE Name / Broadcast' },
        { key: 'mac',         label: 'BLE Address / Fingerprint' },
        { key: 'device_type', label: 'Payload Classification' },
        { key: 'vendor',      label: 'SIG Manufacturer' },
        { key: 'rssi',        label: 'Signal (dBm)', numeric: true },
        { key: 'lat',         label: 'Coordinates', numeric: true },
        { key: 'count',       label: 'Adverts', numeric: true },
        { key: 'last_seen',   label: 'Last Intercept' }
      ],
      devices: [
        { key: 'ip',        label: 'IPv4 Address', isIp: true },
        { key: 'mac',       label: 'MAC / Vendor' },
        { key: 'hostname',  label: 'Hostname / UPnP' },
        { key: 'ports',     label: 'Open Ports' },
        { key: 'web_title', label: 'Service Banner / Title' },
        { key: 'lat',       label: 'Coordinates', numeric: true },
        { key: 'last_seen', label: 'Last Sweep' }
      ]
    };

    function initMap() {
      if (mapInitialized || typeof L === 'undefined') return;
      map = L.map('tacticalMap').setView([59.3293, 18.0686], 12);
      const osmHost = ['tile', 'openstreetmap', 'org'].join('.');
      const tileUrl = 'https://' + osmHost + '/{z}/{x}/{y}.png';
      L.tileLayer(tileUrl, {
        attribution: '&copy; OpenStreetMap contributors',
        maxZoom: 19
      }).addTo(map);

      mapLayers.track = L.layerGroup().addTo(map);
      mapLayers.aps = L.layerGroup().addTo(map);
      mapLayers.clients = L.layerGroup().addTo(map);
      mapLayers.ble = L.layerGroup().addTo(map);
      mapLayers.devices = L.layerGroup().addTo(map);
      mapLayers.live = L.layerGroup().addTo(map);
      mapInitialized = true;
    }

    function toggleMapLayer(key) {
      initMap();
      layerEnabled[key] = !layerEnabled[key];
      const btnIds = {
        aps: 'lyrAps',
        clients: 'lyrClients',
        ble: 'lyrBle',
        devices: 'lyrDevices',
        track: 'lyrTrack'
      };
      const btn = document.getElementById(btnIds[key]);
      if (btn) {
        btn.classList.toggle('layer-on', layerEnabled[key]);
      }
      if (!map || !mapLayers[key]) return;
      if (layerEnabled[key]) {
        mapLayers[key].addTo(map);
      } else {
        map.removeLayer(mapLayers[key]);
      }
    }

    function centerOnSpybot() {
      initMap();
      if (!map) return;
      if (latestGps && latestGps.has_fix) {
        map.setView([latestGps.lat, latestGps.lon], 17);
      } else {
        fitMapBounds();
      }
    }

    function fitMapBounds() {
      initMap();
      if (!map) return;
      const pts = [];
      (data.aps || []).forEach(r => { if (r.lat != null && r.lon != null) pts.push([r.lat, r.lon]); });
      (data.clients || []).forEach(r => { if (r.lat != null && r.lon != null) pts.push([r.lat, r.lon]); });
      (data.ble || []).forEach(r => { if (r.lat != null && r.lon != null) pts.push([r.lat, r.lon]); });
      (data.devices || []).forEach(r => { if (r.lat != null && r.lon != null) pts.push([r.lat, r.lon]); });
      if (latestGps && latestGps.has_fix) pts.push([latestGps.lat, latestGps.lon]);
      if (pts.length > 0) {
        map.fitBounds(L.latLngBounds(pts), { padding: [30, 30], maxZoom: 18 });
      }
    }

    function focusOnMap(lat, lon, label) {
      switchTab('map');
      setTimeout(() => {
        initMap();
        if (!map) return;
        map.invalidateSize();
        map.setView([lat, lon], 18);
        L.popup()
          .setLatLng([lat, lon])
          .setContent(`<strong>${esc(label)}</strong><br>${Number(lat).toFixed(6)}, ${Number(lon).toFixed(6)}`)
          .openOn(map);
      }, 60);
    }

    function renderMap() {
      if (!mapInitialized) initMap();
      if (!map) return;

      const query = document.getElementById('filterInput').value.trim().toLowerCase();
      const matchQuery = (r) => !query || Object.values(r).some(v => String(v ?? '').toLowerCase().includes(query));

      isRedrawingMap = true;
      mapLayers.aps.clearLayers();
      mapLayers.clients.clearLayers();
      mapLayers.ble.clearLayers();
      mapLayers.devices.clearLayers();
      mapLayers.track.clearLayers();
      mapLayers.live.clearLayers();
      isRedrawingMap = false;

      let markerToReopen = null;

      const bindPersistentPopup = (marker, key, html) => {
        marker.bindPopup(html, { autoClose: true, closeOnClick: true, autoPan: false });
        marker.on('popupopen', () => {
          if (!isRedrawingMap) openPopupKey = key;
        });
        marker.on('popupclose', () => {
          if (!isRedrawingMap && openPopupKey === key) openPopupKey = null;
        });
        if (openPopupKey === key) {
          markerToReopen = marker;
        }
      };

      (data.aps || []).filter(matchQuery).forEach(r => {
        if (r.lat == null || r.lon == null) return;
        const bestRssi = r.best_rssi ?? r.rssi;
        const m = L.circleMarker([r.lat, r.lon], {
          radius: 6,
          color: '#56cfe1',
          fillColor: '#56cfe1',
          fillOpacity: 0.75,
          weight: 1.5
        });
        const key = `AP:${r.mac}:${r.ssid || ''}`;
        const radioLine = (r.mac_count && r.mac_count > 1) ? `Grouped BSSIDs: ${esc(r.mac_count)}<br>` : '';
        bindPersistentPopup(
          m,
          key,
          `<strong>[AP] ${esc(r.ssid || '<HIDDEN>')}</strong><br>` +
          radioLine +
          `BSSID: ${esc(r.mac)}<br>` +
          `Vendor: ${esc(r.vendor || 'Unknown')}<br>` +
          `Security: ${esc(r.security || 'Open')}<br>` +
          `Best RSSI: ${esc(bestRssi ?? '-')} dBm | Pkts: ${esc(r.count ?? 1)}`
        );
        m.addTo(mapLayers.aps);
      });

      (data.clients || []).filter(matchQuery).forEach(r => {
        if (r.lat == null || r.lon == null) return;
        const bestRssi = r.best_rssi ?? r.rssi;
        const m = L.circleMarker([r.lat, r.lon], {
          radius: 5,
          color: '#ffb703',
          fillColor: '#ffb703',
          fillOpacity: 0.75,
          weight: 1.5
        });
        const key = `CLIENT:${r.mac}:${r.ssid || ''}`;
        const clusterLine = (r.mac_count && r.mac_count > 1) ? `Clustered MACs: ${esc(r.mac_count)}<br>` : '';
        const fpLine = r.fp_label ? `Trait: ${esc(r.fp_label)}<br>` : '';
        bindPersistentPopup(
          m,
          key,
          `<strong>[CLIENT] ${esc(r.mac)}</strong><br>` +
          clusterLine +
          fpLine +
          `Vendor: ${esc(r.vendor || 'Unknown')}<br>` +
          `Probed SSID: ${esc(r.ssid || '<Wildcard>')}<br>` +
          `Best RSSI: ${esc(bestRssi ?? '-')} dBm`
        );
        m.addTo(mapLayers.clients);
      });

      (data.ble || []).filter(matchQuery).forEach(r => {
        if (r.lat == null || r.lon == null) return;
        const bestRssi = r.best_rssi ?? r.rssi;
        const m = L.circleMarker([r.lat, r.lon], {
          radius: 5,
          color: '#c77dff',
          fillColor: '#c77dff',
          fillOpacity: 0.75,
          weight: 1.5
        });
        const key = `BLE:${r.mac}`;
        const clusterLine = (r.mac_count && r.mac_count > 1) ? `Clustered MACs: ${esc(r.mac_count)}<br>` : '';
        bindPersistentPopup(
          m,
          key,
          `<strong>[BLE] ${esc(r.name || 'Unknown')}</strong><br>` +
          clusterLine +
          `Addr: ${esc(r.mac)}<br>` +
          `Type: ${esc(r.device_type || 'BLE Beacon')}<br>` +
          `Vendor: ${esc(r.vendor || 'Unknown')}<br>` +
          `Best RSSI: ${esc(bestRssi ?? '-')} dBm | Adverts: ${esc(r.count ?? 1)}`
        );
        m.addTo(mapLayers.ble);
      });

      (data.devices || []).filter(matchQuery).forEach(r => {
        if (r.lat == null || r.lon == null) return;
        const m = L.circleMarker([r.lat, r.lon], {
          radius: 7,
          color: '#2ec4b6',
          fillColor: '#2ec4b6',
          fillOpacity: 0.85,
          weight: 2
        });
        const key = `LAN:${r.mac}:${r.ip}`;
        bindPersistentPopup(
          m,
          key,
          `<strong>[LAN] ${esc(r.ip)}</strong><br>` +
          `Host: ${esc(r.hostname || 'Unknown')}<br>` +
          `MAC: ${esc(r.mac)} (${esc(r.vendor || 'Unknown')})<br>` +
          `Ports: ${esc(r.ports || 'None')}`
        );
        m.addTo(mapLayers.devices);
      });

      const trackPts = (data.track || []).map(p => [p.lat, p.lon]);
      if (trackPts.length > 1) {
        L.polyline(trackPts, { color: '#e63946', weight: 2.5, opacity: 0.85 }).addTo(mapLayers.track);
      }

      if (latestGps && latestGps.has_fix) {
        const liveMarker = L.circleMarker([latestGps.lat, latestGps.lon], {
          radius: 8,
          color: '#ffffff',
          fillColor: '#e63946',
          fillOpacity: 1,
          weight: 2
        });
        bindPersistentPopup(
          liveMarker,
          'LIVE',
          `<strong>SPYBOT LIVE POSITION</strong><br>${latestGps.lat.toFixed(6)}, ${latestGps.lon.toFixed(6)}`
        );
        liveMarker.addTo(mapLayers.live);

        if (!mapAutoCentered) {
          map.setView([latestGps.lat, latestGps.lon], 16);
          mapAutoCentered = true;
        }
      }

      if (markerToReopen) {
        isRedrawingMap = true;
        markerToReopen.openPopup();
        isRedrawingMap = false;
      }
    }

    function toggleGroupDupes() {
      groupDupes = !groupDupes;
      const btn = document.getElementById('groupBtn');
      btn.textContent = groupDupes ? 'GROUP DUPES: ON' : 'GROUP DUPES: OFF';
      btn.classList.toggle('active', groupDupes);
      refresh();
    }

    function togglePause() {
      paused = !paused;
      const btn = document.getElementById('pauseBtn');
      btn.textContent = paused ? 'AUTO-SYNC: PAUSED' : 'AUTO-SYNC: ON';
      btn.classList.toggle('active', paused);
    }

    function loadMore(n) {
      renderLimit += n;
      renderTable();
    }

    function onFilterChange() {
      if (currentTab === 'map') {
        renderMap();
      } else {
        renderTable();
      }
    }

    function switchTab(tab) {
      currentTab = tab;
      renderLimit = 150;
      document.getElementById('gridFrame').scrollTop = 0;
      document.getElementById('tabAps').classList.toggle('active', tab === 'aps');
      document.getElementById('tabClients').classList.toggle('active', tab === 'clients');
      document.getElementById('tabBle').classList.toggle('active', tab === 'ble');
      document.getElementById('tabDevices').classList.toggle('active', tab === 'devices');
      document.getElementById('tabMap').classList.toggle('active', tab === 'map');

      const isMap = tab === 'map';
      document.getElementById('gridFrame').style.display = isMap ? 'none' : 'block';
      document.getElementById('loadMoreBar').style.display = isMap ? 'none' : 'flex';
      document.getElementById('mapFrame').style.display = isMap ? 'block' : 'none';

      if (isMap) {
        initMap();
        renderMap();
        setTimeout(() => { if (map) map.invalidateSize(); }, 50);
      } else {
        renderTable();
      }
    }

    function toggleSort(key) {
      const st = sortState[currentTab];
      if (st.key === key) {
        st.dir = st.dir === 'asc' ? 'desc' : 'asc';
      } else {
        st.key = key;
        st.dir = (key === 'rssi' || key === 'count' || key === 'last_seen' || key === 'lat') ? 'desc' : 'asc';
      }
      renderTable();
    }

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
      }[c]));
    }

    function fmtCoords(lat, lon, alt, label) {
      if (lat === null || lat === undefined || lon === null || lon === undefined) {
        return '<span class="telem-sub">NO FIX</span>';
      }
      const latNum = Number(lat);
      const lonNum = Number(lon);
      if (isNaN(latNum) || isNaN(lonNum)) {
        return '<span class="telem-sub">NO FIX</span>';
      }
      const coordText = `${latNum.toFixed(5)}, ${lonNum.toFixed(5)}`;
      const altText = (alt !== null && alt !== undefined && !isNaN(Number(alt)))
        ? `<br><span class="telem-sub">ALT: ${Number(alt).toFixed(0)}m</span>`
        : '';
      const safeLabel = esc(JSON.stringify(String(label || 'TARGET')));
      return `<button type="button" class="coord-btn" onclick='focusOnMap(${latNum}, ${lonNum}, ${safeLabel})' title="Locate target on Tactical Map">${coordText}</button>${altText}`;
    }

    function fmtTime(isoStr) {
      if (!isoStr) return '-';
      const d = new Date(isoStr);
      if (isNaN(d.getTime())) return esc(isoStr);

      const timeStr = d.toLocaleTimeString('sv-SE', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
      });

      const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
      let rel = '';
      if (diffSec < 60) rel = `${diffSec}s ago`;
      else if (diffSec < 3600) rel = `${Math.floor(diffSec / 60)}m ago`;
      else if (diffSec < 86400) rel = `${Math.floor(diffSec / 3600)}h ago`;
      else rel = `${Math.floor(diffSec / 86400)}d ago`;

      return `<span title="${esc(isoStr)}">${timeStr} <span class="telem-sub">(${rel})</span></span>`;
    }

    function ipToNum(ip) {
      if (!ip) return 0;
      return ip.split('.').reduce((acc, oct) => (acc << 8) + (parseInt(oct, 10) || 0), 0) >>> 0;
    }

    function sortRows(rows) {
      const st = sortState[currentTab];
      const colDef = columnsByTab[currentTab].find(c => c.key === st.key) || {};
      const mult = st.dir === 'asc' ? 1 : -1;

      return [...rows].sort((a, b) => {
        let va = a[st.key];
        let vb = b[st.key];

        if (colDef.isIp) {
          return (ipToNum(va) - ipToNum(vb)) * mult;
        }
        if (colDef.numeric) {
          const na = (va === null || va === undefined || va === '') ? -9999 : Number(va);
          const nb = (vb === null || vb === undefined || vb === '') ? -9999 : Number(vb);
          return (na - nb) * mult;
        }
        const sa = String(va ?? '').toLowerCase();
        const sb = String(vb ?? '').toLowerCase();
        return sa.localeCompare(sb) * mult;
      });
    }

    function rssiClass(rssi) {
      const v = Number(rssi);
      if (isNaN(v)) return 'rssi-weak';
      if (v >= -60) return 'rssi-strong';
      if (v >= -78) return 'rssi-mid';
      return 'rssi-weak';
    }

    function renderTable() {
      const thead = document.getElementById('thead');
      const tbody = document.getElementById('tbody');
      const st = sortState[currentTab];
      const cols = columnsByTab[currentTab];
      const query = document.getElementById('filterInput').value.trim().toLowerCase();

      document.getElementById('footerSort').textContent = `${st.key.toUpperCase()} (${st.dir.toUpperCase()})`;

      const headerKey = `${currentTab}:${st.key}:${st.dir}`;
      if (headerKey !== lastHeaderKey) {
        thead.innerHTML = '<tr>' + cols.map(c => {
          const arrow = st.key === c.key ? (st.dir === 'asc' ? '▲' : '▼') : '⇵';
          return `<th onclick="toggleSort('${c.key}')">${esc(c.label)}<span class="sort-arrow">${arrow}</span></th>`;
        }).join('') + '</tr>';
        lastHeaderKey = headerKey;
      }

      let rows = data[currentTab] || [];
      if (query) {
        rows = rows.filter(r => Object.values(r).some(v => String(v ?? '').toLowerCase().includes(query)));
      }
      const totalMatched = rows.length;
      rows = sortRows(rows);

      const visibleRows = query ? rows : rows.slice(0, renderLimit);

      document.getElementById('renderInfo').textContent =
        `DISPLAYING ${visibleRows.length} OF ${totalMatched} RECORDS`;
      const hasMore = visibleRows.length < totalMatched;
      document.getElementById('btnMore').style.display = hasMore ? 'inline-block' : 'none';
      document.getElementById('btnAll').style.display = hasMore ? 'inline-block' : 'none';

      if (!visibleRows.length) {
        tbody.innerHTML = `<tr><td colspan="${cols.length}" style="color:var(--muted);">NO MATCHING TELEMETRY IN SECTOR.</td></tr>`;
        return;
      }

      const htmlParts = new Array(visibleRows.length);

      if (currentTab === 'aps') {
        for (let i = 0; i < visibleRows.length; i++) {
          const r = visibleRows[i];
          const bssidBadge = (r.mac_count && r.mac_count > 1)
            ? ` <span class="sec-tag">${esc(r.mac_count)} BSSIDs</span>`
            : '';
          const subInfo = r.fp_label
            ? `${r.vendor || 'UNKNOWN_OUI'} // ${r.fp_label}`
            : (r.vendor || 'UNKNOWN_OUI');
          htmlParts[i] = `<tr>
            <td><strong>${esc(r.ssid || '<HIDDEN_BEACON>')}</strong></td>
            <td>${esc(r.mac)}${bssidBadge}<br><span class="telem-sub">${esc(subInfo)}</span></td>
            <td><span class="sec-tag">${esc(r.security || 'OPEN')}</span></td>
            <td class="${rssiClass(r.rssi)}">${esc(r.rssi ?? '-')} dBm</td>
            <td>${fmtCoords(r.lat, r.lon, r.alt, `[AP] ${r.ssid || r.mac}`)}</td>
            <td>${esc(r.count ?? 1)}</td>
            <td>${fmtTime(r.last_seen)}</td>
          </tr>`;
        }
      } else if (currentTab === 'clients') {
        for (let i = 0; i < visibleRows.length; i++) {
          const r = visibleRows[i];
          const clusterBadge = (r.mac_count && r.mac_count > 1)
            ? ` <span class="sec-tag client-tag">${esc(r.mac_count)} MACs</span>`
            : '';
          const subInfo = r.fp_label
            ? `${r.vendor || 'UNKNOWN_OUI'} // ${r.fp_label}`
            : (r.vendor || 'UNKNOWN_OUI');
          htmlParts[i] = `<tr>
            <td><span class="sec-tag client-tag">${esc(r.kind || 'CLIENT')}</span></td>
            <td>${esc(r.mac)}${clusterBadge}<br><span class="telem-sub">${esc(subInfo)}</span></td>
            <td><strong>${esc(r.ssid || '<WILDCARD_PROBE>')}</strong></td>
            <td class="${rssiClass(r.rssi)}">${esc(r.rssi ?? '-')} dBm</td>
            <td>${fmtCoords(r.lat, r.lon, r.alt, `[CLIENT] ${r.mac}`)}</td>
            <td>${esc(r.count ?? 1)}</td>
            <td>${fmtTime(r.last_seen)}</td>
          </tr>`;
        }
      } else if (currentTab === 'ble') {
        for (let i = 0; i < visibleRows.length; i++) {
          const r = visibleRows[i];
          const clusterBadge = (r.mac_count && r.mac_count > 1)
            ? ` <span class="sec-tag ble-tag">${esc(r.mac_count)} MACs</span>`
            : '';
          const subInfo = r.fp_label || (r.vendor || 'UNKNOWN_SIG');
          htmlParts[i] = `<tr>
            <td><strong>${esc(r.name || 'Unknown')}</strong></td>
            <td>${esc(r.mac)}${clusterBadge}<br><span class="telem-sub">${esc(subInfo)}</span></td>
            <td><span class="sec-tag ble-tag">${esc(r.device_type || 'BLE Beacon')}</span></td>
            <td>${esc(r.vendor || 'Unknown')}</td>
            <td class="${rssiClass(r.rssi)}">${esc(r.rssi ?? '-')} dBm</td>
            <td>${fmtCoords(r.lat, r.lon, r.alt, `[BLE] ${r.name || r.mac}`)}</td>
            <td>${esc(r.count ?? 1)}</td>
            <td>${fmtTime(r.last_seen)}</td>
          </tr>`;
        }
      } else {
        for (let i = 0; i < visibleRows.length; i++) {
          const r = visibleRows[i];
          const names = [r.hostname, r.upnp_name].filter(Boolean).join(' // ') || '-';
          const info = [r.web_title, r.ssh_banner].filter(Boolean).join(' | ') || '-';
          htmlParts[i] = `<tr>
            <td><strong>${esc(r.ip)}</strong></td>
            <td>${esc(r.mac)}<br><span class="telem-sub">${esc(r.vendor || 'UNKNOWN_OUI')}</span></td>
            <td>${esc(names)}</td>
            <td><span class="sec-tag">${esc(r.ports || 'NONE')}</span></td>
            <td>${esc(info)}</td>
            <td>${fmtCoords(r.lat, r.lon, r.alt, `[LAN] ${r.ip} (${r.hostname || r.mac})`)}</td>
            <td>${fmtTime(r.last_seen)}</td>
          </tr>`;
        }
      }

      tbody.innerHTML = htmlParts.join('');
    }

    async function refresh() {
      if (paused) return;
      try {
        const [stRes, siRes] = await Promise.all([
          fetch('/api/status'),
          fetch(`/api/sightings?group_dupes=${groupDupes}`)
        ]);
        const st = await stRes.json();
        data = await siRes.json();
        latestGps = st.gps || null;

        document.getElementById('tempVal').textContent = st.cpu_temp_c !== null ? `${st.cpu_temp_c} °C` : 'N/A';
        document.getElementById('loadVal').textContent = `CPU LOAD: ${st.load.join(' / ')}`;
        document.getElementById('memVal').textContent = `${st.memory.percent}%`;
        document.getElementById('memSub').textContent = `${st.memory.used_mb} / ${st.memory.total_mb} MB`;
        document.getElementById('diskVal').textContent = `${st.disk.percent}%`;
        document.getElementById('diskSub').textContent = `${st.disk.used_gb} / ${st.disk.total_gb} GB`;

        const c = data.counts;
        document.getElementById('countVal').textContent = c.aps + c.clients + (c.ble || 0) + c.devices;
        document.getElementById('countSub').textContent = `AP: ${c.aps} // CLIENT: ${c.clients} // BLE: ${c.ble || 0} // LAN: ${c.devices}`;

        document.getElementById('tabAps').textContent = `Beacons / APs (${c.aps})`;
        document.getElementById('tabClients').textContent = `Probe Clients (${c.clients})`;
        document.getElementById('tabBle').textContent = `BLE Beacons (${c.ble || 0})`;
        document.getElementById('tabDevices').textContent = `LAN Targets (${c.devices})`;
        document.getElementById('tabMap').textContent = `Tactical Map (${c.geotagged || 0})`;

        const gb = document.getElementById('gpsBadge');
        if (st.gps && st.gps.has_fix) {
          const satStr = st.gps.satellites !== null ? ` [${st.gps.satellites} SAT]` : '';
          gb.textContent = `GPS: ${st.gps.mode}D FIX${satStr} ${st.gps.lat.toFixed(4)}, ${st.gps.lon.toFixed(4)}`;
          gb.className = 'ind-pill ind-ok';
        } else {
          gb.textContent = st.services.gpsd ? 'GPS: NO FIX' : 'GPSD: OFFLINE';
          gb.className = 'ind-pill ' + (st.services.gpsd ? 'ind-warn' : 'ind-bad');
        }

        const wlanOk = st.wlan1.up && st.wlan1.mode === 'monitor';
        const wb = document.getElementById('wlanBadge');
        wb.textContent = `WLAN1: ${st.wlan1.mode.toUpperCase()} [CH ${st.wlan1.channel}]`;
        wb.className = 'ind-pill ' + (wlanOk ? 'ind-ok' : 'ind-bad');

        const daemonsOk = st.services.wifi && st.services.ble && st.services.eth_timer;
        const sb = document.getElementById('svcBadge');
        sb.textContent = `WIFI:${st.services.wifi ? 'ON' : 'ERR'} // BLE:${st.services.ble ? 'ON' : 'ERR'} // LAN:${st.services.eth_timer ? 'ON' : 'ERR'} // GPS:${st.services.gpsd ? 'ON' : 'ERR'}`;
        sb.className = 'ind-pill ' + (daemonsOk ? 'ind-ok' : 'ind-bad');

        document.getElementById('footerTime').textContent = new Date().toLocaleTimeString('sv-SE');

        if (currentTab === 'map') {
          renderMap();
        } else {
          const frame = document.getElementById('gridFrame');
          const prevScroll = frame.scrollTop;
          renderTable();
          frame.scrollTop = prevScroll;
        }
      } catch (e) {
        document.getElementById('footerLink').textContent = 'LINK INTERRUPTED';
        console.error(e);
      }
    }

    refresh();
    setInterval(refresh, 4000);
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE
