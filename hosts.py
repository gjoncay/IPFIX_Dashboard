"""LAN host naming.

Combines, in priority order:
  1. cache/host_aliases.json  -- manual overrides edited by the user
  2. mDNS / Bonjour browse   -- discovered service names + hostnames
  3. ARP cache (`ip neigh`)  -- MAC -> OUI vendor lookup
  4. Reverse-DNS             -- for hosts not covered by mDNS
"""
from __future__ import annotations

import json
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

CACHE_DIR = Path(__file__).resolve().parent / "cache"
HOSTS_PATH = CACHE_DIR / "hosts.json"
ALIASES_PATH = CACHE_DIR / "host_aliases.json"


# --------------------------- ARP / MAC ---------------------------

def arp_table() -> dict[str, str]:
    """Return {ip: mac} from `ip neigh` (Linux). Empty on failure."""
    try:
        out = subprocess.run(
            ["ip", "neigh"], capture_output=True, text=True, timeout=5, check=False
        ).stdout
    except Exception:
        return {}
    table: dict[str, str] = {}
    for line in out.splitlines():
        # "192.168.88.246 dev enp121s0 lladdr c0:95:6d:38:03:98 STALE"
        parts = line.split()
        if len(parts) < 5:
            continue
        ip = parts[0]
        if "lladdr" in parts:
            try:
                mac = parts[parts.index("lladdr") + 1]
            except (IndexError, ValueError):
                continue
            if mac and ":" in mac:
                table[ip] = mac.lower()
    return table


def _vendor_for_mac(mac: str) -> Optional[str]:
    try:
        from mac_vendor_lookup import MacLookup, VendorNotFoundError
    except Exception:
        return None
    try:
        return MacLookup().lookup(mac)
    except Exception:
        return None


# --------------------------- mDNS / Bonjour ---------------------------

# Common Apple/IoT mDNS service types worth browsing
MDNS_SERVICES = [
    "_airplay._tcp.local.",
    "_raop._tcp.local.",          # AirPlay audio
    "_companion-link._tcp.local.",
    "_homekit._tcp.local.",
    "_googlecast._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_workstation._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_http._tcp.local.",
    "_printer._tcp.local.",
    "_ipp._tcp.local.",
    "_hap._tcp.local.",
    "_googlerpc._tcp.local.",
    "_device-info._tcp.local.",
]


def mdns_scan(timeout: float = 4.0) -> dict[str, dict]:
    """Browse mDNS for common service types; return {ip: {hostname, services, model}}."""
    try:
        from zeroconf import ServiceBrowser, Zeroconf, ServiceListener
    except Exception:
        return {}

    results: dict[str, dict] = {}

    class _Listener(ServiceListener):
        def remove_service(self, zc, type_, name): pass
        def update_service(self, zc, type_, name): pass
        def add_service(self, zc, type_, name):
            try:
                info = zc.get_service_info(type_, name, timeout=2000)
            except Exception:
                return
            if not info:
                return
            for raw_ip in info.parsed_addresses():
                if ":" in raw_ip:
                    continue  # skip IPv6
                entry = results.setdefault(raw_ip, {"hostname": "", "services": [], "model": ""})
                if info.server:
                    entry["hostname"] = info.server.rstrip(".")
                svc_short = type_.replace("._tcp.local.", "").replace("._udp.local.", "")
                if svc_short not in entry["services"]:
                    entry["services"].append(svc_short)
                # Extract TXT records for model info (Apple devices: model=MacBookPro18,1)
                props = info.properties or {}
                for k, v in props.items():
                    try:
                        key = k.decode() if isinstance(k, bytes) else str(k)
                        val = v.decode() if isinstance(v, bytes) else str(v) if v is not None else ""
                    except Exception:
                        continue
                    if key.lower() in ("model", "am") and val and not entry["model"]:
                        entry["model"] = val

    zc = Zeroconf()
    try:
        browsers = [ServiceBrowser(zc, svc, _Listener()) for svc in MDNS_SERVICES]
        time.sleep(timeout)
    finally:
        try:
            zc.close()
        except Exception:
            pass
    return results


# --------------------------- Reverse DNS for LAN ---------------------------

def _rdns_one(ip: str, timeout: float = 0.5) -> str:
    socket.setdefaulttimeout(timeout)
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def rdns_lan(ips: list[str], workers: int = 8) -> dict[str, str]:
    out: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_rdns_one, ip): ip for ip in ips}
        for f in as_completed(futs):
            ip = futs[f]
            try:
                out[ip] = f.result()
            except Exception:
                out[ip] = ""
    return out


# --------------------------- Top-level resolve ---------------------------

def load_aliases() -> dict[str, str]:
    if not ALIASES_PATH.exists():
        return {}
    try:
        return json.loads(ALIASES_PATH.read_text())
    except Exception:
        return {}


def load_hosts() -> dict[str, dict]:
    if not HOSTS_PATH.exists():
        return {}
    try:
        return json.loads(HOSTS_PATH.read_text())
    except Exception:
        return {}


def save_hosts(hosts: dict) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    HOSTS_PATH.write_text(json.dumps(hosts, indent=2, sort_keys=True))


def resolve_lan_hosts(lan_ips: list[str], mdns_timeout: float = 4.0) -> dict[str, dict]:
    """Return {ip: {label, hostname, mac, vendor, model, services, alias}} for the given IPs.

    Merges manual aliases (highest priority), mDNS results, ARP MACs + OUI, rDNS.
    Updates cache/hosts.json.
    """
    aliases = load_aliases()
    existing = load_hosts()
    arps = arp_table()
    mdns = mdns_scan(timeout=mdns_timeout) if lan_ips else {}

    # rDNS for ips not covered by mdns
    rdns_targets = [ip for ip in lan_ips if ip not in mdns]
    rdns = rdns_lan(rdns_targets) if rdns_targets else {}

    out: dict[str, dict] = {}
    for ip in lan_ips:
        info = dict(existing.get(ip, {}))
        if ip in mdns:
            info["hostname"] = mdns[ip].get("hostname") or info.get("hostname", "")
            info["services"] = mdns[ip].get("services") or info.get("services", [])
            if mdns[ip].get("model"):
                info["model"] = mdns[ip]["model"]
        if ip in rdns and rdns[ip]:
            info.setdefault("hostname", rdns[ip])
        if ip in arps:
            info["mac"] = arps[ip]
            if not info.get("vendor"):
                v = _vendor_for_mac(arps[ip])
                if v:
                    info["vendor"] = v
        info["alias"] = aliases.get(ip, info.get("alias", ""))
        info["label"] = _build_label(ip, info)
        out[ip] = info

    # Preserve cached info for ips not in this scan
    merged = {**existing, **out}
    save_hosts(merged)
    return out


def _build_label(ip: str, info: dict) -> str:
    """Human-friendly label, in priority order."""
    if info.get("alias"):
        return f"{info['alias']} ({ip})"
    if info.get("hostname"):
        h = info["hostname"].split(".")[0]
        return f"{h} ({ip})"
    if info.get("model"):
        return f"{info['model']} ({ip})"
    if info.get("vendor"):
        return f"{info['vendor']} ({ip})"
    return ip


def label_for(ip: str, cache: Optional[dict] = None) -> str:
    """Fast lookup helper used in tables. Falls back to the IP if unknown."""
    if cache is None:
        cache = load_hosts()
    info = cache.get(ip)
    if not info:
        return ip
    return info.get("label") or ip


# --------------------------- CLI ---------------------------

def main() -> int:
    import sys
    arps = arp_table()
    lan_ips = sorted(arps.keys())
    print(f"[hosts] scanning {len(lan_ips)} LAN ips, mDNS timeout 4s ...", file=sys.stderr)
    info = resolve_lan_hosts(lan_ips)
    for ip, d in sorted(info.items()):
        print(f"{ip:16s} {d.get('label', ip)}")
        if d.get("services"):
            print(f"  services: {', '.join(d['services'])}")
        if d.get("mac"):
            print(f"  mac: {d['mac']}  vendor: {d.get('vendor', '?')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
