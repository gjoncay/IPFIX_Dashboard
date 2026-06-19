"""Persistent watchlist: pin IPs / devices / countries / ports / orgs.

Stored as a list of entries in cache/watchlist.json:
    [{type: "ip"|"device"|"country"|"port"|"org",
      value: "...", note: "...", added: ISO timestamp, last_seen: ISO}]
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Literal

import duckdb
import pandas as pd

CACHE_DIR = Path(__file__).resolve().parent / "cache"
WATCHLIST_PATH = CACHE_DIR / "watchlist.json"

EntryType = Literal["ip", "device", "country", "port", "org"]
VALID_TYPES = ("ip", "device", "country", "port", "org")


def load() -> list[dict]:
    if not WATCHLIST_PATH.exists():
        return []
    try:
        return json.loads(WATCHLIST_PATH.read_text())
    except Exception:
        return []


def save(items: list[dict]) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    WATCHLIST_PATH.write_text(json.dumps(items, indent=2))


def add(type_: str, value: str, note: str = "") -> list[dict]:
    if type_ not in VALID_TYPES:
        raise ValueError(f"invalid type: {type_}")
    items = load()
    # dedupe
    if any(i["type"] == type_ and str(i["value"]) == str(value) for i in items):
        return items
    items.append({
        "type": type_,
        "value": str(value),
        "note": note,
        "added": dt.datetime.now().isoformat(timespec="seconds"),
        "last_seen": None,
    })
    save(items)
    return items


def remove(type_: str, value: str) -> list[dict]:
    items = [i for i in load() if not (i["type"] == type_ and str(i["value"]) == str(value))]
    save(items)
    return items


def update_note(type_: str, value: str, note: str) -> list[dict]:
    items = load()
    for i in items:
        if i["type"] == type_ and str(i["value"]) == str(value):
            i["note"] = note
            break
    save(items)
    return items


def mark_seen(type_: str, value: str, ts: dt.datetime) -> None:
    items = load()
    changed = False
    for i in items:
        if i["type"] == type_ and str(i["value"]) == str(value):
            i["last_seen"] = ts.isoformat(timespec="seconds")
            changed = True
    if changed:
        save(items)


# --------------------------- matching ---------------------------

def _where_for_entry(entry: dict, ip_meta: dict) -> str | None:
    """Translate a watchlist entry into a SQL WHERE clause fragment."""
    t, v = entry["type"], str(entry["value"])
    v_sql = v.replace("'", "''")
    if t == "ip":
        return f"(srcAddr = '{v_sql}' OR dstAddr = '{v_sql}')"
    if t == "device":
        return f"lan_host = '{v_sql}'"
    if t == "port":
        try:
            p = int(v)
            return f"(srcPort = {p} OR dstPort = {p})"
        except ValueError:
            return None
    if t == "country":
        ips = [ip for ip, m in ip_meta.items()
                if (m or {}).get("country") == v]
        if not ips:
            return "FALSE"
        ip_list = ", ".join(f"'{ip}'" for ip in ips)
        return f"(srcAddr IN ({ip_list}) OR dstAddr IN ({ip_list}))"
    if t == "org":
        ips = [ip for ip, m in ip_meta.items()
                if (m or {}).get("org") == v]
        if not ips:
            return "FALSE"
        ip_list = ", ".join(f"'{ip}'" for ip in ips)
        return f"(srcAddr IN ({ip_list}) OR dstAddr IN ({ip_list}))"
    return None


def activity(parquet: Path, window_where: str, ip_meta: dict | None = None) -> pd.DataFrame:
    """For each watchlist entry, return current-window activity stats.

    Returns: type, value, note, flows, bytes, last_seen, peers.
    """
    items = load()
    if not items:
        return pd.DataFrame(columns=["type", "value", "note", "flows", "bytes", "last_seen", "peers"])
    ip_meta = ip_meta or {}
    conn = duckdb.connect()
    rows: list[dict] = []
    for entry in items:
        frag = _where_for_entry(entry, ip_meta)
        if not frag:
            continue
        sql = f"""
            select count(*) flows, sum(bytes) bytes, max(firstSeen) last_seen,
                   count(distinct srcAddr) + count(distinct dstAddr) peers
            from read_parquet('{parquet}')
            where {window_where} and {frag}
        """
        try:
            r = conn.sql(sql).fetchone()
        except Exception:
            continue
        rows.append({
            "type": entry["type"],
            "value": entry["value"],
            "note": entry.get("note", ""),
            "flows": int(r[0] or 0),
            "bytes": int(r[1] or 0),
            "last_seen": r[2],
            "peers": int(r[3] or 0),
        })
    return pd.DataFrame(rows)


def banner_alerts(parquet: Path, window_where: str, ip_meta: dict | None = None) -> list[dict]:
    """Return entries that have activity in the current window AND that activity
    is newer than the entry's stored last_seen.  Used by the dashboard banner.
    """
    items = {(i["type"], str(i["value"])): i for i in load()}
    if not items:
        return []
    act = activity(parquet, window_where, ip_meta)
    alerts: list[dict] = []
    for _, r in act.iterrows():
        key = (r["type"], r["value"])
        entry = items.get(key)
        if not entry or r["flows"] == 0:
            continue
        last_seen = r["last_seen"]
        prev = entry.get("last_seen")
        if not prev or (last_seen and pd.Timestamp(last_seen) > pd.Timestamp(prev)):
            alerts.append({
                **dict(r),
                "note": entry.get("note", ""),
            })
    return alerts


def acknowledge_all(parquet: Path, window_where: str, ip_meta: dict | None = None) -> int:
    """Update last_seen on all entries to their current max activity timestamp."""
    act = activity(parquet, window_where, ip_meta)
    count = 0
    for _, r in act.iterrows():
        if r["last_seen"] and r["flows"] > 0:
            mark_seen(r["type"], r["value"], pd.Timestamp(r["last_seen"]).to_pydatetime())
            count += 1
    return count
