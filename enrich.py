"""Lazy enrichment: GeoIP/ASN via ip-api.com batch, reverse DNS via stdlib.

All lookups are cached on disk in cache/ip_meta.json and cache/rdns.json so we
never hit the network for the same IP twice. Both functions are opt-in -- the
Streamlit app exposes a button per tab so the user controls when DNS / external
HTTP traffic gets generated.
"""
from __future__ import annotations

import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable

import requests

CACHE_DIR = Path(__file__).resolve().parent / "cache"
IP_META_PATH = CACHE_DIR / "ip_meta.json"
RDNS_PATH = CACHE_DIR / "rdns.json"

IP_API_URL = "http://ip-api.com/batch?fields=status,country,countryCode,city,regionName,org,as,query"
BATCH_SIZE = 100        # ip-api.com max
BATCH_RATE_LIMIT = 14   # batches per minute (15 is the cap; stay below)


def _load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _save_json(path: Path, data: dict) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    tmp.replace(path)


# --------------------------- GeoIP / ASN ---------------------------

def load_ip_meta() -> dict:
    return _load_json(IP_META_PATH)


def enrich_ips(ips: Iterable[str], progress_cb=None) -> dict:
    """Look up country/ASN/org for any IPs not yet cached. Returns full cache dict.

    Pass progress_cb(done, total) for UI feedback.
    """
    cache = load_ip_meta()
    todo = [ip for ip in dict.fromkeys(ips) if ip and ip not in cache]
    if not todo:
        return cache

    batches = [todo[i:i + BATCH_SIZE] for i in range(0, len(todo), BATCH_SIZE)]
    interval = 60.0 / BATCH_RATE_LIMIT
    last = 0.0
    done = 0
    for batch in batches:
        # Rate limit
        wait = interval - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        try:
            resp = requests.post(IP_API_URL, json=batch, timeout=15)
            last = time.time()
            resp.raise_for_status()
            results = resp.json()
        except Exception as e:
            for ip in batch:
                cache[ip] = {"status": "fail", "error": str(e)[:120]}
            done += len(batch)
            if progress_cb:
                progress_cb(done, len(todo))
            continue
        for item in results:
            ip = item.get("query")
            if not ip:
                continue
            if item.get("status") == "success":
                cache[ip] = {
                    "country": item.get("country"),
                    "cc": item.get("countryCode"),
                    "city": item.get("city"),
                    "region": item.get("regionName"),
                    "org": item.get("org"),
                    "asn": item.get("as"),
                }
            else:
                cache[ip] = {"status": "fail", "message": item.get("message", "unknown")}
        done += len(batch)
        if progress_cb:
            progress_cb(done, len(todo))
        _save_json(IP_META_PATH, cache)
    return cache


# --------------------------- Reverse DNS ---------------------------

def load_rdns() -> dict:
    return _load_json(RDNS_PATH)


def _resolve_one(ip: str, timeout: float = 1.0) -> str | None:
    socket.setdefaulttimeout(timeout)
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


def resolve_rdns(ips: Iterable[str], workers: int = 16, progress_cb=None) -> dict:
    cache = load_rdns()
    todo = [ip for ip in dict.fromkeys(ips) if ip and ip not in cache]
    if not todo:
        return cache
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_resolve_one, ip): ip for ip in todo}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                host = fut.result()
            except Exception:
                host = None
            cache[ip] = host or ""
            done += 1
            if progress_cb and (done % 25 == 0 or done == len(todo)):
                progress_cb(done, len(todo))
    _save_json(RDNS_PATH, cache)
    return cache


# --------------------------- Service / port naming ---------------------------

WELL_KNOWN_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http",
    110: "pop3", 123: "ntp", 137: "netbios", 138: "netbios", 139: "netbios",
    143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 514: "syslog", 587: "smtp-sub",
    631: "ipp", 636: "ldaps", 853: "dot",
    993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
    1433: "mssql", 1521: "oracle", 1701: "l2tp", 1723: "pptp",
    1812: "radius", 1900: "ssdp", 2049: "nfs", 2375: "docker",
    3306: "mysql", 3389: "rdp", 3478: "stun", 3479: "stun",
    3702: "ws-discovery", 4070: "spotify", 5060: "sip", 5061: "sips",
    5222: "xmpp", 5223: "xmpp-tls", 5228: "gcm", 5353: "mdns",
    5432: "postgres", 5683: "coap", 5938: "teamviewer", 6379: "redis",
    6881: "bittorrent", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 8883: "mqtt-tls",
    9418: "git", 11211: "memcached", 27017: "mongo",
    32400: "plex", 41641: "tailscale", 51820: "wireguard",
}


def port_label(port: int, proto_name: str) -> str:
    name = WELL_KNOWN_PORTS.get(int(port))
    if name:
        return f"{port} ({name})"
    return str(port)
