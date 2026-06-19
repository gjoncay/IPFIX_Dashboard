"""Threat-intel feeds: Tor exit nodes + Spamhaus DROP (+optional AbuseIPDB).

All feeds are downloaded and cached in cache/ti/.  refresh() re-downloads
anything older than `max_age_hours`.  match() takes a list of IPs and returns
{ip: [list of feed names that matched]}.

Network calls only happen when the user explicitly clicks refresh in the UI.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
from pathlib import Path
from typing import Iterable

import requests

TI_DIR = Path(__file__).resolve().parent / "cache" / "ti"
TI_META = TI_DIR / "meta.json"

FEEDS = {
    "tor_exits": {
        "url": "https://check.torproject.org/torbulkexitlist",
        "kind": "ips",
        "filename": "tor_exits.txt",
        "label": "Tor exit nodes",
    },
    "spamhaus_drop": {
        "url": "https://www.spamhaus.org/drop/drop_v4.json",
        "kind": "spamhaus_json",
        "filename": "spamhaus_drop.json",
        "label": "Spamhaus DROP (networks)",
    },
    "feodo": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "kind": "feodo_json",
        "filename": "feodo.json",
        "label": "Feodo Tracker (banking trojan C2)",
    },
    "cins_badguys": {
        "url": "http://cinsscore.com/list/ci-badguys.txt",
        "kind": "ips",
        "filename": "cins_badguys.txt",
        "label": "CINSscore CI badguys",
    },
    "threatfox": {
        "url": "https://threatfox.abuse.ch/export/json/ip-port/recent/",
        "kind": "threatfox_json",
        "filename": "threatfox.json",
        "label": "ThreatFox malware IOCs",
    },
}


def _meta() -> dict:
    if not TI_META.exists():
        return {}
    try:
        return json.loads(TI_META.read_text())
    except Exception:
        return {}


def _save_meta(meta: dict) -> None:
    TI_DIR.mkdir(parents=True, exist_ok=True)
    TI_META.write_text(json.dumps(meta, indent=2))


def refresh(max_age_hours: int = 24, force: bool = False) -> dict:
    """Refresh any feed older than max_age_hours.  Returns updated meta."""
    TI_DIR.mkdir(parents=True, exist_ok=True)
    meta = _meta()
    now = time.time()
    for name, spec in FEEDS.items():
        path = TI_DIR / spec["filename"]
        age = now - meta.get(name, {}).get("fetched_at", 0)
        if not force and path.exists() and age < max_age_hours * 3600:
            continue
        try:
            r = requests.get(spec["url"], timeout=20, headers={"User-Agent": "netflow-data/1.0"})
            r.raise_for_status()
            path.write_bytes(r.content)
            meta[name] = {"fetched_at": now, "size": len(r.content), "status": "ok"}
        except Exception as e:
            meta[name] = {"fetched_at": meta.get(name, {}).get("fetched_at", 0),
                          "status": "fail", "error": str(e)[:200]}
    _save_meta(meta)
    return meta


def _parse_tor(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return set(ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#"))


def _parse_spamhaus(path: Path) -> list[ipaddress.IPv4Network]:
    """Spamhaus DROP json is JSON-lines: one object per line, with 'cidr' field."""
    if not path.exists():
        return []
    nets: list[ipaddress.IPv4Network] = []
    for ln in path.read_text().splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("//"):
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        cidr = obj.get("cidr")
        if not cidr:
            continue
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except Exception:
            continue
    return nets


def _parse_feodo(path: Path) -> set[str]:
    """Feodo Tracker: JSON array, each entry has 'ip_address'."""
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text())
    except Exception:
        return set()
    out: set[str] = set()
    for entry in data if isinstance(data, list) else []:
        ip = entry.get("ip_address") if isinstance(entry, dict) else None
        if ip:
            out.add(ip)
    return out


def _parse_threatfox(path: Path) -> dict[str, dict]:
    """ThreatFox json: {timestamp: [{ioc_value, malware, threat_type, ...}, ...], ...}.
    ioc_value is typically 'ip:port' for the ip-port feed.  Returns {ip: meta}.
    """
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except Exception:
        return {}
    out: dict[str, dict] = {}
    if not isinstance(data, dict):
        return out
    for _ts, entries in data.items():
        for entry in entries if isinstance(entries, list) else []:
            ioc = entry.get("ioc_value", "")
            if ":" in ioc:
                ip = ioc.split(":", 1)[0]
            else:
                ip = ioc
            if not ip:
                continue
            out[ip] = {
                "malware": entry.get("malware_printable") or entry.get("malware") or "",
                "threat_type": entry.get("threat_type") or "",
                "confidence": entry.get("confidence_level"),
            }
    return out


_cache: dict = {}


def load() -> dict:
    """Lazy-load all parsed feeds into a module cache."""
    global _cache
    if _cache:
        return _cache
    tor = _parse_tor(TI_DIR / FEEDS["tor_exits"]["filename"])
    spam_nets = _parse_spamhaus(TI_DIR / FEEDS["spamhaus_drop"]["filename"])
    feodo = _parse_feodo(TI_DIR / FEEDS["feodo"]["filename"])
    cins = _parse_tor(TI_DIR / FEEDS["cins_badguys"]["filename"])  # same format: plain IPs
    threatfox = _parse_threatfox(TI_DIR / FEEDS["threatfox"]["filename"])
    _cache = {
        "tor_exits": tor,
        "spamhaus_drop": spam_nets,
        "feodo": feodo,
        "cins_badguys": cins,
        "threatfox": threatfox,
    }
    return _cache


def reload() -> dict:
    global _cache
    _cache = {}
    return load()


def match(ips: Iterable[str]) -> dict[str, list[str]]:
    """Return {ip: [feed_names]} for any IP matched by a loaded feed."""
    data = load()
    tor = data.get("tor_exits", set())
    nets = data.get("spamhaus_drop", [])
    feodo = data.get("feodo", set())
    cins = data.get("cins_badguys", set())
    tfox = data.get("threatfox", {})
    hits: dict[str, list[str]] = {}
    for ip in dict.fromkeys(ips):
        if not ip:
            continue
        feeds: list[str] = []
        if ip in tor:
            feeds.append("tor_exits")
        if ip in feodo:
            feeds.append("feodo")
        if ip in cins:
            feeds.append("cins_badguys")
        if ip in tfox:
            feeds.append("threatfox")
        if nets:
            try:
                addr = ipaddress.ip_address(ip)
                for n in nets:
                    if addr in n:
                        feeds.append("spamhaus_drop")
                        break
            except Exception:
                pass
        if feeds:
            hits[ip] = feeds
    return hits


def threatfox_meta(ip: str) -> dict | None:
    """Return ThreatFox metadata (malware, threat_type) for an IP if any."""
    return load().get("threatfox", {}).get(ip)


# --------------------------- GreyNoise Community (optional) ---------------------------

GREYNOISE_CACHE = TI_DIR / "greynoise.json"


def greynoise_check(ips: Iterable[str], api_key: str | None = None,
                     max_age_hours: int = 168) -> dict:
    """Per-IP GreyNoise Community lookup. Cached.

    The Community API works without a key (rate-limited to 100/day per IP);
    pass GREYNOISE_KEY env var to lift the limit.

    Returns {ip: {classification: "benign"|"malicious"|"unknown",
                   noise: bool, riot: bool, name: str}}.
    """
    import os
    api_key = api_key or os.getenv("GREYNOISE_KEY", "")
    cache = json.loads(GREYNOISE_CACHE.read_text()) if GREYNOISE_CACHE.exists() else {}
    now = time.time()
    headers = {"Accept": "application/json", "User-Agent": "netflow-data/1.0"}
    if api_key:
        headers["key"] = api_key
    todo = [
        ip for ip in dict.fromkeys(ips)
        if ip and (
            ip not in cache
            or (now - cache.get(ip, {}).get("fetched_at", 0)) > max_age_hours * 3600
        )
    ]
    for ip in todo:
        try:
            r = requests.get(
                f"https://api.greynoise.io/v3/community/{ip}",
                headers=headers, timeout=8,
            )
            if r.status_code == 404:
                cache[ip] = {"classification": "unseen", "fetched_at": now}
                continue
            r.raise_for_status()
            d = r.json()
            cache[ip] = {
                "classification": d.get("classification") or "unknown",
                "noise": d.get("noise", False),
                "riot": d.get("riot", False),
                "name": d.get("name", ""),
                "last_seen": d.get("last_seen", ""),
                "fetched_at": now,
            }
        except Exception as e:
            cache[ip] = {"error": str(e)[:120], "fetched_at": now}
    TI_DIR.mkdir(parents=True, exist_ok=True)
    GREYNOISE_CACHE.write_text(json.dumps(cache, indent=2))
    return cache


def load_greynoise() -> dict:
    if not GREYNOISE_CACHE.exists():
        return {}
    try:
        return json.loads(GREYNOISE_CACHE.read_text())
    except Exception:
        return {}


# --------------------------- AbuseIPDB (optional) ---------------------------

ABUSE_CACHE = TI_DIR / "abuseipdb.json"


def abuseipdb_check(ips: Iterable[str], api_key: str | None = None) -> dict:
    """Query AbuseIPDB for each IP (cached).  Returns {ip: {score, reports, ...}}."""
    api_key = api_key or os.getenv("ABUSEIPDB_KEY", "")
    if not api_key:
        return {}
    cache = json.loads(ABUSE_CACHE.read_text()) if ABUSE_CACHE.exists() else {}
    todo = [ip for ip in dict.fromkeys(ips) if ip and ip not in cache]
    for ip in todo:
        try:
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": api_key, "Accept": "application/json"},
                timeout=8,
            )
            r.raise_for_status()
            data = r.json().get("data", {})
            cache[ip] = {
                "score": data.get("abuseConfidenceScore"),
                "reports": data.get("totalReports"),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "fetched_at": time.time(),
            }
        except Exception as e:
            cache[ip] = {"error": str(e)[:120]}
    TI_DIR.mkdir(parents=True, exist_ok=True)
    ABUSE_CACHE.write_text(json.dumps(cache, indent=2))
    return cache
