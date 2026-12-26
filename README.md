# Spybot

**Portable Multi-Spectrum Network Reconnaissance & Telemetry Node**  
*802.11 Monitor-Mode Wi-Fi • Passive BLE • Active LAN Discovery • GPS Geotagging • Offline Tactical UI*

[![Python 3.11+](https://shields.io)](https://python.org)
[![Ansible](https://shields.io)](https://ansible.com)
[![FastAPI](https://shields.io)](https://tiangolo.com)
[![Raspberry PI 4B](https://shields.io)](https://raspberrypi.com)

> **Live Visual Showcase & Architecture Walkthrough:** [View Project Page on GitHub Pages](https://github.com/Dysterkvist86/SpybotScanner)

---

## Overview

`Spybot` is a headless, field-deployable network visibility and RF telemetry platform running on a Raspberry Pi 4. Built to explore wireless security postures, local network attack surfaces, and passive device fingerprinting, it continuously collects 802.11 frames, Bluetooth Low Energy (BLE) advertisements, and Ethernet/ARP host data, correlates them with GPS coordinates, and surfaces everything through an offline-capable web console.

All infrastructure configuration, `systemd` services, and credentials are managed declaratively via **Ansible** and **Ansible Vault**.

---

## Key Capabilities

### 1. Passive 802.11 Reconnaissance (`wifi_scanner.py`)
* **Multi-Band Channel Hopping:** Captures management and probe frames in monitor mode (`wlan1`) across 2.4 GHz and 5 GHz channels using Scapy.
* **Security Posture & IE Decoding:** Parses Robust Security Network (RSN) Information Elements to identify encryption and authentication standards (**Open, WEP, WPA2-PSK, WPA2-Enterprise, WPA3-SAE**) and **Protected Management Frames (PMF)** status.
* **MAC Randomization & Vendor Fingerprinting:** Flags locally administered / randomized client MACs (`2/6/A/E` second hex nibble) and resolves hardware vendors via OUI lookup.
* **Hidden SSID Correlation:** Automatically maps cloaked networks to their true SSIDs when probe responses or association frames are observed.

### 2. Active LAN Enumeration (`eth_scanner.py`)
* **Scheduled Subnet Sweeps:** Triggered via `systemd` timer (`spybot-eth.timer`) over `eth0` for ARP host discovery.
* **Service & Banner Fingerprinting:** Runs concurrent TCP port probes, grabs SSH banners, scrapes HTTP/HTTPS `<title>` tags, listens for UPnP/SSDP announcements, and checks for exposed TFTP services.

### 3. Passive BLE Telemetry (`ble_scanner.py`)
* **Asynchronous Advertisement Parsing:** Uses `bleak` on `hci0` to decode Bluetooth SIG Company IDs and manufacturer payloads (Apple Continuity / Find My / AirTag, Google Fast Pair, Tile).

### 4. GPS Geotagging & RSSI Triangulation (`gps_client.py` & `database.py`)
* **Daemon-Backed GPS Client:** Custom threaded `gpsd` JSON socket client supporting 2D/3D fixes (`mode >= 2`), accuracy gating (`<= 45.0 m` error ceiling), and stationary exponential moving average (EMA) jitter smoothing.
* **Indoor/Walk-Around Triangulation:** Computes **RSSI-weighted running centroids** (`sum_w`, `sum_w_lat`, `sum_w_lon`, `best_rssi`) in SQLite (WAL mode) to estimate emitter positions as the sensor moves around a building.

### 5. Tactical Web Console & Privacy Redaction (`liveview.py`)
* **Offline-First Field UI:** FastAPI + Uvicorn dashboard styled for low-glare field operation, bundling local Leaflet assets with dark-slate map tiles, layer toggles, click-to-sort tables, and real-time search.

---

## System Architecture

```text
+-------------------------------------------------------------------+
|                     Raspberry Pi 4 Model B                        |
|                                                                   |
|  [wlan1: Monitor Mode] ---> wifi_scanner.py --+                   |
|  [hci0: Bluetooth]     ---> ble_scanner.py  --+--> [SQLite WAL]   |
|  [eth0: Gigabit LAN]   ---> eth_scanner.py  --+    (scans.db)     |
|  [/dev/ttyACM0: GPS]   ---> gpsd -> gps_client.py       |         |
|                                                         v         |
|  [wlan0: Mgmt / Hotspot Failover] <---> liveview.py (FastAPI)     |
+-------------------------------------------------------------------+
         ^                                         |
         | Ansible Playbook                        | Port 8000
         | (SSH / Vault)                           v
+------------------+                    +---------------------------+
| Control Node     |                    | Operator Browser          |
| (WSL2 / Ubuntu)  |                    | Tactical Map & Telemetry  |
+------------------+                    +---------------------------+
