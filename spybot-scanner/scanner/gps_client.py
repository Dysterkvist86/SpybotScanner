import json
import math
import socket
import threading
import time
from dataclasses import dataclass
from typing import Optional

@dataclass
class GpsFix:
    lat: float
    lon: float
    alt: Optional[float]
    gps_time: str
    mode: int
    speed: Optional[float] = None
    satellites: Optional[int] = None
    hdop_m: Optional[float] = None

def _haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))

class GpsClient:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 2947,
        max_age_sec: float = 5.0,
        max_error_m: float = 45.0,
        stationary_radius_m: float = 5.0,
    ):
        self.host = host
        self.port = port
        self.max_age_sec = max_age_sec
        self.max_error_m = max_error_m
        self.stationary_radius_m = stationary_radius_m
        self._lock = threading.Lock()
        self._latest: Optional[GpsFix] = None
        self._latest_sats: Optional[int] = None
        self._updated_monotonic: float = 0.0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        if not self._thread.is_alive():
            self._thread.start()

    def stop(self):
        self._stop.set()

    def get_fix(self) -> Optional[GpsFix]:
        with self._lock:
            if self._latest is None:
                return None
            if (time.monotonic() - self._updated_monotonic) > self.max_age_sec:
                return None
            return self._latest

    @staticmethod
    def get_single_fix(host: str = "127.0.0.1", port: int = 2947, timeout: float = 2.0) -> Optional[GpsFix]:
        deadline = time.monotonic() + timeout
        try:
            with socket.create_connection((host, port), timeout=1.0) as sock:
                sock.settimeout(0.5)
                sock.sendall(b'?WATCH={"enable":true,"json":true}\n')
                f = sock.makefile("r", encoding="utf-8", errors="ignore")
                sats = None
                while time.monotonic() < deadline:
                    line = f.readline()
                    if not line:
                        break
                    data = json.loads(line)
                    msg_class = data.get("class")
                    if msg_class == "SKY" and "uSat" in data:
                        sats = int(data["uSat"])
                    elif msg_class == "TPV" and data.get("mode", 0) >= 2:
                        lat = data.get("lat")
                        lon = data.get("lon")
                        if lat is not None and lon is not None:
                            return GpsFix(
                                lat=float(lat),
                                lon=float(lon),
                                alt=float(data["alt"]) if "alt" in data else None,
                                gps_time=str(data.get("time", "")),
                                mode=int(data["mode"]),
                                speed=float(data["speed"]) if "speed" in data else None,
                                satellites=sats,
                            )
        except Exception:
            pass
        return None

    def _run(self):
        while not self._stop.is_set():
            try:
                with socket.create_connection((self.host, self.port), timeout=3.0) as sock:
                    sock.sendall(b'?WATCH={"enable":true,"json":true}\n')
                    f = sock.makefile("r", encoding="utf-8", errors="ignore")
                    for line in f:
                        if self._stop.is_set():
                            break
                        data = json.loads(line)
                        msg_class = data.get("class")

                        if msg_class == "SKY" and "uSat" in data:
                            with self._lock:
                                self._latest_sats = int(data["uSat"])

                        elif msg_class == "TPV" and data.get("mode", 0) >= 2:

                            lat = data.get("lat")
                            lon = data.get("lon")
                            if lat is None or lon is None:
                                continue

                            raw_lat = float(lat)
                            raw_lon = float(lon)
                            speed = float(data["speed"]) if "speed" in data else 0.0

                            # Estimate horizontal accuracy from gpsd epx/epy if available
                            epx = data.get("epx")
                            epy = data.get("epy")
                            err_m = math.hypot(float(epx), float(epy)) if (epx is not None and epy is not None) else None
                            if err_m is not None and err_m > self.max_error_m:
                                continue

                            with self._lock:
                                prev = self._latest
                                if prev is not None:
                                    dist = _haversine_m(prev.lat, prev.lon, raw_lat, raw_lon)
                                    # Smooth out stationary jitter when moving slower than a slow walk
                                    if speed < 0.45 and dist < self.stationary_radius_m:
                                        alpha = 0.15
                                        filt_lat = prev.lat + alpha * (raw_lat - prev.lat)
                                        filt_lon = prev.lon + alpha * (raw_lon - prev.lon)
                                    elif speed < 0.45 and dist < 12.0:
                                        # Dampen sudden multipath spikes while stationary
                                        alpha = 0.30
                                        filt_lat = prev.lat + alpha * (raw_lat - prev.lat)
                                        filt_lon = prev.lon + alpha * (raw_lon - prev.lon)
                                    else:
                                        filt_lat, filt_lon = raw_lat, raw_lon
                                else:
                                    filt_lat, filt_lon = raw_lat, raw_lon

                                fix = GpsFix(
                                    lat=filt_lat,
                                    lon=filt_lon,
                                    alt=float(data["alt"]) if "alt" in data else None,
                                    gps_time=str(data.get("time", "")),
                                    mode=int(data["mode"]),
                                    speed=speed,
                                    satellites=self._latest_sats,
                                    hdop_m=round(err_m, 1) if err_m is not None else None,
                                )
                                self._latest = fix
                                self._updated_monotonic = time.monotonic()
            except Exception:
                time.sleep(2.0)
