#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Wi-Fi Radar — estimate how close the devices on your Wi-Fi are.

How it works
  1. Your Wi-Fi card is put into monitor mode on your access point's channel.
     Every frame a device connected to your network transmits carries a
     received-signal-strength value (RSSI, in dBm) in its radiotap header.
  2. Over your other connection (Ethernet), the local subnet is pinged so idle
     phones keep transmitting, and the ARP table maps MAC -> IP -> hostname.
  3. A web UI on http://127.0.0.1:8780 turns RSSI into an approximate distance
     with the log-distance path-loss model:  d = 10 ^ ((P1m - RSSI) / (10 * n))

Run:
  sudo python3 radar.py          real scan (Wi-Fi card goes into monitor mode)
  python3 radar.py --demo        simulated devices, no root needed

Standard library only — no pip install required.
"""
import argparse
import ipaddress
import json
import math
import os
import random
import re
import signal
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "static", "index.html")

ETH_P_ALL = 0x0003
ARPHRD_IEEE80211_RADIOTAP = 803
LIVE_WINDOW = 12.0   # seconds of RSSI samples used for the current estimate
RF_FORGET = 180.0    # drop RF info for devices silent this long
LAN_FORGET = 900.0   # drop LAN-only devices not seen in ARP this long

STOP = threading.Event()


def log(msg):
    print(f"[radar] {msg}", flush=True)


def sh(*cmd, check=True):
    try:
        r = subprocess.run(list(cmd), capture_output=True, text=True)
    except FileNotFoundError:
        if check:
            raise RuntimeError(f"command not found: {cmd[0]}")
        return ""
    if check and r.returncode != 0:
        raise RuntimeError(f"`{' '.join(cmd)}` failed: {(r.stderr or r.stdout).strip()}")
    return r.stdout


# --------------------------------------------------------------------------- #
# Vendor lookup (uses nmap's / IEEE's OUI list if present on the system)
# --------------------------------------------------------------------------- #
class OUI:
    PATHS = (
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/share/ieee-data/oui.txt",
        "/usr/share/hwdata/oui.txt",
    )
    _NMAP = re.compile(r"^([0-9A-Fa-f]{6,9})\s+(.+?)\s*$")
    _IEEE = re.compile(r"^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+?)\s*$")

    def __init__(self):
        self.db = {}
        for path in self.PATHS:
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("#"):
                            continue
                        m = self._NMAP.match(line)
                        if m:
                            self.db[m.group(1).upper()] = m.group(2)
                            continue
                        m = self._IEEE.match(line)
                        if m:
                            self.db[(m.group(1) + m.group(2) + m.group(3)).upper()] = m.group(4)
            except OSError:
                continue
            if self.db:
                break

    def lookup(self, mac):
        h = mac.replace(":", "").upper()
        for n in (9, 7, 6):
            v = self.db.get(h[:n])
            if v:
                return v
        return None


def is_random_mac(mac):
    return bool(int(mac[:2], 16) & 0x02)


# --------------------------------------------------------------------------- #
# Shared device state
# --------------------------------------------------------------------------- #
class Store:
    def __init__(self, oui, own_macs=()):
        self.lock = threading.Lock()
        self.dev = {}
        self.oui = oui
        self.own = {m.lower() for m in own_macs}
        self.meta = {}
        self.frames = 0

    def _get(self, mac):
        d = self.dev.get(mac)
        if d is None:
            d = self.dev[mac] = {
                "mac": mac,
                "ip": None,
                "hostname": None,
                "vendor": self.oui.lookup(mac),
                "random_mac": is_random_mac(mac),
                "is_ap": False,
                "wired_hint": False,
                "rssi": deque(maxlen=300),
                "frames": 0,
                "last_rf": 0.0,
                "last_lan": 0.0,
                "name_tried": False,
            }
        return d

    def rf(self, mac, rssi, is_ap=False, t=None):
        if mac in self.own:
            return
        t = t or time.time()
        with self.lock:
            d = self._get(mac)
            d["rssi"].append((t, rssi))
            d["frames"] += 1
            d["last_rf"] = t
            if is_ap:
                d["is_ap"] = True
            self.frames += 1

    def lan(self, mac, ip, t=None):
        if mac in self.own:
            return
        with self.lock:
            d = self._get(mac)
            d["ip"] = ip
            d["last_lan"] = t or time.time()

    def set_field(self, mac, key, value):
        with self.lock:
            if mac in self.dev:
                self.dev[mac][key] = value

    def lan_ips(self):
        now = time.time()
        with self.lock:
            return [d["ip"] for d in self.dev.values() if d["ip"] and now - d["last_lan"] < LAN_FORGET]

    def needs_name(self):
        with self.lock:
            out = [(d["mac"], d["ip"]) for d in self.dev.values() if d["ip"] and not d["name_tried"]]
            for mac, _ in out:
                self.dev[mac]["name_tried"] = True
            return out

    def snapshot(self):
        now = time.time()
        out = []
        with self.lock:
            for d in list(self.dev.values()):
                rf_age = now - d["last_rf"] if d["last_rf"] else None
                lan_age = now - d["last_lan"] if d["last_lan"] else None
                rf_ok = rf_age is not None and rf_age <= RF_FORGET
                lan_ok = lan_age is not None and lan_age <= LAN_FORGET
                if not rf_ok and not lan_ok:
                    continue
                recent = [r for t, r in d["rssi"] if now - t <= LIVE_WINDOW]
                stale = False
                if not recent and rf_ok:
                    recent = [r for _, r in list(d["rssi"])[-15:]]
                    stale = True
                rssi = None
                spread = None
                if recent:
                    # Multipath fading mostly produces *low* outliers, so a
                    # slightly-above-median percentile is a steadier estimate.
                    s = sorted(recent)
                    rssi = s[min(len(s) - 1, int(len(s) * 0.6))]
                    spread = (s[int(len(s) * 0.9)] - s[int(len(s) * 0.1)]) if len(s) >= 5 else None
                out.append({
                    "mac": d["mac"],
                    "ip": d["ip"],
                    "hostname": d["hostname"],
                    "vendor": d["vendor"],
                    "random_mac": d["random_mac"],
                    "is_ap": d["is_ap"],
                    "rssi": rssi,
                    "rssi_spread": spread,
                    "samples": len(recent),
                    "stale": stale,
                    "frames": d["frames"],
                    "rf_age": round(rf_age, 1) if rf_age is not None and rf_ok else None,
                    "lan_age": round(lan_age, 1) if lan_age is not None and lan_ok else None,
                })
            return {"meta": self.meta, "now": now, "frames": self.frames, "devices": out}


# --------------------------------------------------------------------------- #
# Frame parsing (radiotap + 802.11 header)
# --------------------------------------------------------------------------- #
def _align(off, a):
    return (off + a - 1) & ~(a - 1)


def parse_radiotap(buf):
    """Return (header_len, flags, antenna_signal_dBm|None) or None."""
    if len(buf) < 8:
        return None
    ver, _pad, hlen, present = struct.unpack_from("<BBHI", buf, 0)
    if ver != 0 or hlen < 8 or hlen > len(buf):
        return None
    off = 8
    p = present
    while p & 0x80000000:  # extended presence bitmaps
        if off + 4 > hlen:
            return None
        p = struct.unpack_from("<I", buf, off)[0]
        off += 4
    flags = 0
    sig = None
    if present & (1 << 0):  # TSFT: u64, align 8
        off = _align(off, 8) + 8
    if present & (1 << 1):  # Flags: u8
        if off < hlen:
            flags = buf[off]
        off += 1
    if present & (1 << 2):  # Rate: u8
        off += 1
    if present & (1 << 3):  # Channel: u16 freq + u16 flags, align 2
        off = _align(off, 2) + 4
    if present & (1 << 4):  # FHSS: u8 + u8
        off += 2
    if present & (1 << 5):  # dBm antenna signal: s8
        if off < hlen:
            sig = struct.unpack_from("<b", buf, off)[0]
    return hlen, flags, sig


RT_FLAG_BADFCS = 0x40


def transmitter_for_bss(frame, bssids):
    """
    If the 802.11 frame belongs to one of our BSSIDs, return
    (transmitter_mac_bytes, transmitter_is_ap). Otherwise None.
    """
    if len(frame) < 10:
        return None
    fc0, fc1 = frame[0], frame[1]
    ftype = (fc0 >> 2) & 0x3
    sub = (fc0 >> 4) & 0xF

    if ftype == 1:  # control: only those that carry a transmitter address
        # 8 BlockAckReq, 9 BlockAck, 10 PS-Poll, 11 RTS
        if sub in (8, 9, 10, 11) and len(frame) >= 16:
            a1, a2 = bytes(frame[4:10]), bytes(frame[10:16])
            if a2 in bssids:
                return a2, True
            if a1 in bssids:
                return a2, False
        return None

    if len(frame) < 24:
        return None
    a1, a2, a3 = bytes(frame[4:10]), bytes(frame[10:16]), bytes(frame[16:22])
    if a2[0] & 0x01:  # group address can't be a transmitter
        return None

    if ftype == 0:  # management
        if a3 in bssids:
            return a2, a2 in bssids
        return None

    if ftype == 2:  # data
        to_ds, from_ds = fc1 & 0x1, (fc1 >> 1) & 0x1
        if to_ds and not from_ds:
            bss = a1          # station -> AP
        elif from_ds and not to_ds:
            bss = a2          # AP -> station
        elif not to_ds and not from_ds:
            bss = a3
        else:
            return None       # 4-address (WDS / mesh backhaul)
        if bss in bssids:
            return a2, a2 in bssids
    return None


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def mac_bytes(s):
    return bytes(int(x, 16) for x in s.split(":"))


class Sniffer(threading.Thread):
    def __init__(self, iface, bssids, store):
        super().__init__(daemon=True)
        self.iface = iface
        self.bssids = {mac_bytes(b) for b in bssids}
        self.store = store
        self.error = None

    def run(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            s.bind((self.iface, 0))
            s.settimeout(1.0)
        except OSError as e:
            self.error = str(e)
            log(f"sniffer failed: {e}")
            return
        log(f"listening on {self.iface}")
        while not STOP.is_set():
            try:
                pkt = s.recv(8192)
            except socket.timeout:
                continue
            except OSError as e:
                self.error = str(e)
                log(f"sniffer error: {e}")
                time.sleep(1)
                continue
            rt = parse_radiotap(pkt)
            if not rt:
                continue
            hlen, flags, sig = rt
            if sig is None or flags & RT_FLAG_BADFCS or sig >= 0 or sig < -100:
                continue
            hit = transmitter_for_bss(memoryview(pkt)[hlen:], self.bssids)
            if hit:
                tx, is_ap = hit
                self.store.rf(mac_str(tx), sig, is_ap=is_ap)


# --------------------------------------------------------------------------- #
# LAN discovery: ping sweep + ARP table + reverse DNS
# --------------------------------------------------------------------------- #
class LanWatcher(threading.Thread):
    def __init__(self, store, network, sweep_every=60.0, poke_every=2.0):
        super().__init__(daemon=True)
        self.store = store
        self.net = network
        self.sweep_every = sweep_every
        self.poke_every = poke_every
        self.pool = ThreadPoolExecutor(max_workers=64)
        self.name_pool = ThreadPoolExecutor(max_workers=8)

    @staticmethod
    def ping(ip):
        try:
            subprocess.run(["ping", "-c1", "-W1", "-n", "-q", ip],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        except Exception:
            pass

    def read_neigh(self):
        try:
            entries = json.loads(sh("ip", "-j", "-4", "neigh", "show") or "[]")
        except (RuntimeError, ValueError):
            return
        now = time.time()
        for e in entries:
            mac, ip = e.get("lladdr"), e.get("dst")
            state = e.get("state") or []
            if not mac or not ip or "FAILED" in state or "INCOMPLETE" in state:
                continue
            try:
                if ipaddress.ip_address(ip) not in self.net:
                    continue
            except ValueError:
                continue
            self.store.lan(mac.lower(), ip, now)

    def resolve(self, mac, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            return
        if name and name != ip:
            self.store.set_field(mac, "hostname", name.split(".")[0] if name.endswith((".lan", ".local", ".home")) else name)

    def run(self):
        hosts = [str(h) for h in self.net.hosts()][:1024]
        last_sweep = 0.0
        while not STOP.is_set():
            now = time.time()
            if now - last_sweep >= self.sweep_every:
                list(self.pool.map(self.ping, hosts))
                last_sweep = now
            else:
                # Keep known devices talking so their radios transmit (and we can measure them).
                list(self.pool.map(self.ping, self.store.lan_ips()))
            self.read_neigh()
            for mac, ip in self.store.needs_name():
                self.name_pool.submit(self.resolve, mac, ip)
            STOP.wait(self.poke_every)


# --------------------------------------------------------------------------- #
# Wi-Fi interface handling
# --------------------------------------------------------------------------- #
def wifi_interfaces():
    out = sh("iw", "dev")
    result, cur = [], None
    for line in out.splitlines():
        m = re.match(r"\s*Interface (\S+)", line)
        if m:
            cur = {"name": m.group(1), "type": None}
            result.append(cur)
            continue
        m = re.match(r"\s*type (\S+)", line)
        if m and cur:
            cur["type"] = m.group(1)
    # Fallback: anything the kernel marks as wireless.
    known = {r["name"] for r in result}
    try:
        for n in sorted(os.listdir("/sys/class/net")):
            if n not in known and os.path.isdir(f"/sys/class/net/{n}/wireless"):
                result.append({"name": n, "type": "managed"})
    except OSError:
        pass
    return result


def open_server(host, port, handler, tries=20):
    """Bind the UI server, moving to the next port if one is taken."""
    last = None
    for p in range(port, port + tries):
        try:
            srv = ThreadingHTTPServer((host, p), handler)
            srv.daemon_threads = True
            return srv, p
        except OSError as e:
            last = e
    raise RuntimeError(f"no free port in {port}-{port + tries - 1}: {last}")


def link_info(iface):
    out = sh("iw", "dev", iface, "link")
    m = re.search(r"Connected to ([0-9a-fA-F:]{17})", out)
    if not m:
        raise RuntimeError(f"{iface} is not connected to a Wi-Fi network. Connect to your Wi-Fi first.")
    info = {"bssid": m.group(1).lower()}
    m = re.search(r"SSID: (.*)", out)
    info["ssid"] = m.group(1).strip() if m else None
    det = sh("iw", "dev", iface, "info")
    m = re.search(r"channel (\d+) \((\d+)(?:\.\d+)? MHz\), width: (\d+) MHz[^,\n]*(?:, center1: (\d+) MHz)?", det)
    if not m:
        raise RuntimeError(f"could not read channel of {iface}:\n{det}")
    info["channel"] = int(m.group(1))
    info["freq"] = int(m.group(2))
    info["width"] = int(m.group(3))
    info["center1"] = int(m.group(4)) if m.group(4) else None
    return info


def ap_info(iface):
    """Channel/SSID of an interface that is itself an access point (hotspot)."""
    det = sh("iw", "dev", iface, "info")
    info = {"bssid": None, "ssid": None, "channel": None, "freq": None, "width": None}
    m = re.search(r"^\s*addr ([0-9a-f:]{17})", det, re.M)
    info["bssid"] = m.group(1) if m else None
    m = re.search(r"^\s*ssid (.*)$", det, re.M)
    info["ssid"] = m.group(1).strip() if m else None
    m = re.search(r"channel (\d+) \((\d+)(?:\.\d+)? MHz\), width: (\d+) MHz", det)
    if m:
        info["channel"], info["freq"], info["width"] = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return info


def parse_station_dump(out):
    """[(mac, signal_dBm, rx_packets, inactive_ms)] from `iw dev X station dump`."""
    result = []
    for block in re.split(r"(?m)^Station ", out)[1:]:
        mac = block[:17].lower()
        sig = re.search(r"^\s*signal:\s*(-?\d+)", block, re.M)
        rx = re.search(r"^\s*rx packets:\s*(\d+)", block, re.M)
        ina = re.search(r"^\s*inactive time:\s*(\d+)", block, re.M)
        if not re.fullmatch(r"[0-9a-f:]{17}", mac):
            continue
        result.append((mac,
                       int(sig.group(1)) if sig else None,
                       int(rx.group(1)) if rx else None,
                       int(ina.group(1)) if ina else None))
    return result


class HotspotWatcher(threading.Thread):
    """
    Laptop is the access point: the driver already measures every connected
    station's signal, so just poll `iw station dump` — no monitor mode needed.
    """
    def __init__(self, iface, store, interval=0.5):
        super().__init__(daemon=True)
        self.iface = iface
        self.store = store
        self.interval = interval
        self.last_rx = {}

    def read_leases(self):
        for path in (f"/var/lib/NetworkManager/dnsmasq-{self.iface}.leases",):
            try:
                with open(path) as f:
                    lines = f.read().splitlines()
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) >= 4:
                    mac, ip, host = parts[1].lower(), parts[2], parts[3]
                    self.store.lan(mac, ip)
                    if host != "*":
                        self.store.set_field(mac, "hostname", host)

    def run(self):
        log(f"reading connected stations on hotspot {self.iface}")
        while not STOP.is_set():
            now = time.time()
            for mac, sig, rx, inactive in parse_station_dump(
                    sh("iw", "dev", self.iface, "station", "dump", check=False)):
                if sig is None or sig >= 0:
                    continue
                # Only count it as a new measurement if the device actually sent something.
                fresh = rx != self.last_rx.get(mac) or (inactive is not None and inactive < self.interval * 1000)
                self.last_rx[mac] = rx
                if fresh:
                    self.store.rf(mac, sig, t=now)
            self.read_leases()
            STOP.wait(self.interval)


def iface_network(iface):
    data = json.loads(sh("ip", "-j", "-4", "addr", "show", "dev", iface) or "[]")
    for item in data:
        for a in item.get("addr_info", []):
            if a.get("family") == "inet":
                net = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
                if net.prefixlen < 22:  # keep the sweep small
                    net = ipaddress.ip_interface(f"{a['local']}/24").network
                return net
    return None


def other_default_route(iface):
    try:
        routes = json.loads(sh("ip", "-j", "route", "show", "default") or "[]")
    except ValueError:
        return None
    for r in routes:
        if r.get("dev") and r["dev"] != iface:
            return r["dev"]
    return None


def own_macs():
    macs = set()
    base = "/sys/class/net"
    for n in os.listdir(base):
        try:
            with open(os.path.join(base, n, "address")) as f:
                macs.add(f.read().strip().lower())
        except OSError:
            pass
    return macs


class MonitorMode:
    def __init__(self, iface, freq, width, center1):
        self.iface, self.freq, self.width, self.center1 = iface, freq, width, center1
        self.active = False

    def enter(self):
        i = self.iface
        self.active = True  # from here on, always try to restore on exit
        sh("nmcli", "device", "set", i, "managed", "no", check=False)
        time.sleep(0.8)
        sh("ip", "link", "set", i, "down")
        sh("iw", "dev", i, "set", "type", "monitor")
        sh("ip", "link", "set", i, "up")
        attempts = []
        if self.width in (40, 80, 160) and self.center1:
            attempts.append(["iw", "dev", i, "set", "freq", str(self.freq), str(self.width), str(self.center1)])
        attempts.append(["iw", "dev", i, "set", "freq", str(self.freq), "HT20"])
        attempts.append(["iw", "dev", i, "set", "freq", str(self.freq)])
        last = None
        for cmd in attempts:
            try:
                sh(*cmd)
                log(f"monitor mode on {i}: {' '.join(cmd[4:])}")
                return " ".join(cmd[5:]) or "20"
            except RuntimeError as e:
                last = e
        raise RuntimeError(f"could not tune {i} to {self.freq} MHz: {last}")

    def restore(self):
        if not self.active:
            return
        i = self.iface
        log(f"restoring {i} to managed mode…")
        sh("ip", "link", "set", i, "down", check=False)
        sh("iw", "dev", i, "set", "type", "managed", check=False)
        sh("ip", "link", "set", i, "up", check=False)
        sh("nmcli", "device", "set", i, "managed", "yes", check=False)
        self.active = False
        log("done — NetworkManager will reconnect your Wi-Fi in a few seconds.")


# --------------------------------------------------------------------------- #
# Demo mode
# --------------------------------------------------------------------------- #
class Demo(threading.Thread):
    REF, N = -45.0, 2.7  # same defaults as the UI

    def __init__(self, store, hotspot=False):
        super().__init__(daemon=True)
        self.store = store
        if hotspot:
            self.REF = -40.0  # 2.4 GHz: ~6 dB less path loss than 5 GHz
        specs = [
            ("ac:bc:32:11:22:33", "192.168.1.1", "router", "Router", 4.0, True, 1.0),
            ("da:a1:19:4f:00:12", "192.168.1.23", "Pixel-8", None, 0.8, False, 1.0),
            ("f0:18:98:6b:1c:9e", "192.168.1.31", "MacBook-Air", "Apple", 2.5, False, 1.0),
            ("3e:7d:c2:55:aa:01", "192.168.1.40", "Galaxy-S24", None, 6.0, False, 0.6),
            ("b8:27:eb:12:34:56", "192.168.1.52", "raspberrypi", "Raspberry Pi Foundation", 9.0, False, 1.0),
            ("50:c7:bf:aa:bb:cc", "192.168.1.60", None, "TP-Link (smart plug)", 14.0, False, 0.3),
            ("44:65:0d:98:76:54", "192.168.1.71", "echo-kitchen", "Amazon", 7.5, False, 0.5),
            ("00:1b:a9:00:00:01", "192.168.1.90", "printer", "Brother", None, False, 0),
        ]
        self.devs = []
        for mac, ip, host, vendor, d, ap, act in specs:
            if hotspot:
                if ap or d is None:
                    continue  # the laptop itself is the AP; nothing is wired to a hotspot
                ip = ip.replace("192.168.1.", "10.42.0.")
            store.lan(mac, ip)
            store.set_field(mac, "hostname", host)
            store.set_field(mac, "name_tried", True)
            if vendor:
                store.set_field(mac, "vendor", vendor)
            self.devs.append({"mac": mac, "ip": ip, "d": d, "ap": ap, "act": act, "v": 0.0})

    def run(self):
        while not STOP.is_set():
            now = time.time()
            for dv in self.devs:
                self.store.lan(dv["mac"], dv["ip"], now)
                if dv["d"] is None:
                    continue
                if not dv["ap"]:
                    dv["v"] = 0.9 * dv["v"] + random.gauss(0, 0.04)
                    dv["d"] = min(25.0, max(0.4, dv["d"] + dv["v"]))
                if random.random() > dv["act"]:
                    continue
                for _ in range(random.randint(1, 4)):
                    rssi = self.REF - 10 * self.N * math.log10(dv["d"]) + random.gauss(0, 2.5)
                    if random.random() < 0.08:
                        rssi -= random.uniform(5, 12)  # fade
                    self.store.rf(dv["mac"], int(round(rssi)), is_ap=dv["ap"], t=now)
            STOP.wait(0.25)


# --------------------------------------------------------------------------- #
# HTTP server
# --------------------------------------------------------------------------- #
def make_handler(store):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                with open(INDEX, "rb") as f:
                    self._send(200, "text/html; charset=utf-8", f.read())
            elif path == "/api/state":
                self._send(200, "application/json", json.dumps(store.snapshot()).encode())
            else:
                self._send(404, "text/plain", b"not found")

    return Handler


# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description="Wi-Fi radar: estimate how close devices on your Wi-Fi are.")
    ap.add_argument("--demo", action="store_true", help="simulated devices, no root / no monitor mode")
    ap.add_argument("--demo-hotspot", action="store_true", help="like --demo, but presented as a 2.4 GHz hotspot")
    ap.add_argument("--iface", help="Wi-Fi interface (default: the connected one)")
    ap.add_argument("--port", type=int, default=8780)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--yes", "-y", action="store_true", help="don't ask before switching Wi-Fi to monitor mode")
    ap.add_argument("--extra-bssid", action="append", default=[],
                    help="another BSSID of your router on the same channel (repeatable)")
    args = ap.parse_args()

    store = Store(OUI(), own_macs())
    monitor = None

    def on_signal(signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    try:
        # Bind the UI first, so a busy port never costs a monitor-mode round trip.
        server, port = open_server(args.host, args.port, make_handler(store))
        if port != args.port:
            log(f"port {args.port} is busy, using {port}")

        args.demo = args.demo or args.demo_hotspot
        if args.demo_hotspot:
            store.meta = {"mode": "hotspot", "demo": True, "ssid": "Demo-Hotspot", "bssid": None,
                          "channel": 6, "freq": 2437, "width": 20, "iface": "demo",
                          "subnet": "10.42.0.0/24", "warnings": []}
            Demo(store, hotspot=True).start()
        elif args.demo:
            store.meta = {"mode": "demo", "ssid": "Demo-WiFi", "bssid": "ac:bc:32:11:22:33",
                          "channel": 40, "freq": 5200, "width": 80, "iface": "demo",
                          "subnet": "192.168.1.0/24", "warnings": []}
            Demo(store).start()
        else:
            ifaces = wifi_interfaces()
            types = {w["name"]: w["type"] for w in ifaces}
            iface = args.iface
            if not iface:
                cands = ([w["name"] for w in ifaces if w["type"] == "AP"] +
                         [w["name"] for w in ifaces if w["type"] == "managed"])
                if not cands:
                    sys.exit("No Wi-Fi interface found. Use --iface.\n" + sh("iw", "dev", check=False))
                iface = cands[0]

        if not args.demo and types.get(iface) == "AP":
            # ---- hotspot mode: laptop is the access point ------------------
            info = ap_info(iface)
            net = iface_network(iface)
            log(f"hotspot '{info['ssid']}' on {iface}, ch {info['channel']} ({info['freq']} MHz)")
            HotspotWatcher(iface, store).start()
            if net:
                LanWatcher(store, net, sweep_every=30.0).start()
            store.meta = {"mode": "hotspot", "ssid": info["ssid"], "bssid": info["bssid"],
                          "channel": info["channel"], "freq": info["freq"], "width": info["width"],
                          "iface": iface, "subnet": str(net) if net else None, "warnings": []}
        elif not args.demo:
            # ---- client mode: sniff our router's network in monitor mode ---
            if os.geteuid() != 0:
                sys.exit("Needs root to use monitor mode:  sudo python3 radar.py   (or try --demo)\n"
                         "Tip: if you turn on your laptop's hotspot first, no root is needed.")
            info = link_info(iface)
            net = iface_network(iface)
            uplink = other_default_route(iface)
            warnings = []
            if info["freq"] >= 5900:
                warnings.append("6 GHz networks may not be capturable in monitor mode on this card.")
            log(f"Wi-Fi {iface} is on '{info['ssid']}' BSSID {info['bssid']} "
                f"ch {info['channel']} ({info['freq']} MHz, {info['width']} MHz wide)")
            print()
            print(f"  ⚠  {iface} will leave '{info['ssid']}' and switch to monitor mode while the radar runs.")
            if uplink:
                print(f"     You stay online through {uplink}. Ctrl+C restores Wi-Fi.")
            else:
                print("     You have NO other connection — you'll be offline while it runs,")
                print("     and device IPs/names can't be discovered (RF-only radar).")
                warnings.append("No second network connection: IP/name discovery is off.")
            print()
            if not args.yes:
                try:
                    if input("  Continue? [y/N] ").strip().lower() not in ("y", "yes"):
                        sys.exit("aborted")
                except EOFError:
                    sys.exit("aborted (use --yes to skip the question)")

            monitor = MonitorMode(iface, info["freq"], info["width"], info["center1"])
            tuned = monitor.enter()
            time.sleep(0.5)
            try:
                with open(f"/sys/class/net/{iface}/type") as f:
                    if int(f.read().strip()) != ARPHRD_IEEE80211_RADIOTAP:
                        warnings.append(f"{iface} is not delivering radiotap frames; RSSI may be missing.")
            except (OSError, ValueError):
                pass
            bssids = [info["bssid"]] + [b.lower() for b in args.extra_bssid]
            sniffer = Sniffer(iface, bssids, store)
            sniffer.start()
            if net and uplink:
                LanWatcher(store, net).start()
            store.meta = {"mode": "live", "ssid": info["ssid"], "bssid": info["bssid"],
                          "channel": info["channel"], "freq": info["freq"], "width": info["width"],
                          "tuned": tuned, "iface": iface, "subnet": str(net) if net else None,
                          "uplink": uplink, "warnings": warnings}

        url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '') else args.host}:{port}"
        log(f"radar UI → {url}   (Ctrl+C to stop)")
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print()
    except RuntimeError as e:
        log(f"error: {e}")
    finally:
        STOP.set()
        if monitor:
            monitor.restore()


if __name__ == "__main__":
    main()
