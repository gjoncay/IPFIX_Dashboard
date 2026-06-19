"""Heavy/derived analyses over the parquet store.

Functions are pure DuckDB queries returning DataFrames - the Streamlit layer
caches them via @st.cache_data keyed on the parquet signature.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import duckdb
import pandas as pd

CACHE_DIR = Path(__file__).resolve().parent / "cache"
FIRST_SEEN_PATH = CACHE_DIR / "first_seen.json"
PROFILES_PATH = CACHE_DIR / "device_profiles.json"


def _q(conn: duckdb.DuckDBPyConnection, sql: str) -> pd.DataFrame:
    return conn.sql(sql).df()


# --------------------------- First-seen tracking ---------------------------

def build_first_seen(parquet: Path) -> dict[str, str]:
    """Compute the earliest firstSeen timestamp for every external IP and
    persist to cache/first_seen.json. Returns the dict.

    Only public destination IPs (dst_role='ext') are tracked - they're the
    ones we care about for "first appearance" alerts.
    """
    conn = duckdb.connect()
    df = _q(conn, f"""
        select dstAddr as ip, min(firstSeen) as first_seen
        from read_parquet('{parquet}')
        where dst_role = 'ext'
        group by 1
    """)
    out = {row["ip"]: pd.Timestamp(row["first_seen"]).isoformat() for _, row in df.iterrows()}
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    FIRST_SEEN_PATH.write_text(json.dumps(out, indent=2, sort_keys=True))
    return out


def load_first_seen() -> dict[str, str]:
    if not FIRST_SEEN_PATH.exists():
        return {}
    try:
        return json.loads(FIRST_SEEN_PATH.read_text())
    except Exception:
        return {}


def new_ip_feed(parquet: Path, window_start: dt.datetime, lookback_days: int = 7) -> pd.DataFrame:
    """List external IPs whose first_seen falls inside [window_start - lookback, now]
    AND has activity in the current view window.

    Returns columns: ip, first_seen, flows, bytes, src_lan_host.
    """
    fs = load_first_seen()
    if not fs:
        return pd.DataFrame(columns=["ip", "first_seen", "flows", "bytes", "lan_host"])
    cutoff = window_start - dt.timedelta(days=lookback_days)
    new_ips = [ip for ip, ts in fs.items() if pd.Timestamp(ts) >= pd.Timestamp(cutoff)]
    if not new_ips:
        return pd.DataFrame(columns=["ip", "first_seen", "flows", "bytes", "lan_host"])
    conn = duckdb.connect()
    ip_list = ", ".join(f"'{ip}'" for ip in new_ips)
    df = _q(conn, f"""
        select dstAddr as ip,
               any_value(lan_host) as lan_host,
               count(*) as flows,
               sum(bytes) as bytes
        from read_parquet('{parquet}')
        where dst_role = 'ext' and dstAddr in ({ip_list})
        group by 1
        having flows > 0
        order by bytes desc
    """)
    df["first_seen"] = df["ip"].map(fs)
    df["first_seen"] = pd.to_datetime(df["first_seen"])
    df = df.sort_values("first_seen", ascending=False)
    return df


# --------------------------- Beacon detection ---------------------------

def beacon_candidates(parquet: Path, where: str, min_flows: int = 10,
                       max_cv: float = 0.3) -> pd.DataFrame:
    """Find (lan_host, dst) pairs with low inter-arrival CV => likely beacons.

    CV = stddev / mean of inter-arrival seconds.  Low CV (<0.3) with many
    samples is the classic telemetry/C2/sync signature.

    Returns: lan_host, dst, flows, mean_interval_s, cv, total_bytes.
    """
    conn = duckdb.connect()
    sql = f"""
        with pairs as (
            select lan_host,
                   case when srcAddr = lan_host then dstAddr else srcAddr end as peer,
                   epoch(firstSeen) as ts,
                   bytes
            from read_parquet('{parquet}')
            where {where} and lan_host is not null
        ),
        intervals as (
            select lan_host, peer, ts, bytes,
                   ts - lag(ts) over (partition by lan_host, peer order by ts) as gap
            from pairs
        )
        select lan_host, peer as dst,
               count(*) as flows,
               sum(bytes) as bytes,
               avg(gap) as mean_interval_s,
               case when avg(gap) > 0 then stddev_samp(gap) / avg(gap) else null end as cv
        from intervals
        where gap is not null
        group by 1, 2
        having count(*) >= {min_flows} and avg(gap) > 0
           and (stddev_samp(gap) / avg(gap)) is not null
           and (stddev_samp(gap) / avg(gap)) <= {max_cv}
        order by cv asc, flows desc
        limit 100
    """
    df = _q(conn, sql)
    if not df.empty:
        df["mean_interval_s"] = df["mean_interval_s"].round(2)
        df["cv"] = df["cv"].round(3)
    return df


# --------------------------- 7-day baseline + delta ---------------------------

def host_hourly_baseline(parquet: Path, host: str, now: dt.datetime,
                          baseline_days: int = 7) -> pd.DataFrame:
    """Compare last 24h of `host` traffic against a `baseline_days` rolling
    average for the same hour-of-day.

    Returns: hour_label (0-23), today_bytes, baseline_mean_bytes, baseline_std,
             zscore.
    """
    conn = duckdb.connect()
    start_baseline = now - dt.timedelta(days=baseline_days + 1)
    start_today = now - dt.timedelta(hours=24)
    df = _q(conn, f"""
        with hb as (
            select extract(hour from firstSeen) as hod,
                   date_trunc('hour', firstSeen) as h,
                   sum(bytes) as bytes
            from read_parquet('{parquet}')
            where lan_host = '{host}'
              and firstSeen >= TIMESTAMP '{start_baseline.isoformat()}'
              and firstSeen <  TIMESTAMP '{start_today.isoformat()}'
            group by 1, 2
        )
        select hod,
               avg(bytes) as baseline_mean,
               coalesce(stddev_samp(bytes), 0) as baseline_std
        from hb group by 1 order by 1
    """)
    today = _q(conn, f"""
        select extract(hour from firstSeen) as hod, sum(bytes) as today_bytes
        from read_parquet('{parquet}')
        where lan_host = '{host}'
          and firstSeen >= TIMESTAMP '{start_today.isoformat()}'
        group by 1 order by 1
    """)
    merged = pd.merge(today, df, on="hod", how="outer").fillna(0).sort_values("hod")
    merged["zscore"] = (merged["today_bytes"] - merged["baseline_mean"]) / merged["baseline_std"].replace(0, pd.NA)
    merged["hour_label"] = merged["hod"].astype(int).map(lambda h: f"{h:02d}:00")
    return merged[["hour_label", "today_bytes", "baseline_mean", "baseline_std", "zscore"]]


# --------------------------- Hour x day-of-week heatmap ---------------------------

def hour_dow_heatmap(parquet: Path, where: str) -> pd.DataFrame:
    """Return wide matrix of bytes indexed by day_of_week x hour_of_day (UTC -> local).

    DuckDB's dayofweek: 0=Sunday..6=Saturday.
    """
    conn = duckdb.connect()
    df = _q(conn, f"""
        select dayofweek(firstSeen) as dow,
               extract(hour from firstSeen) as hour,
               sum(bytes) as bytes
        from read_parquet('{parquet}')
        where {where}
        group by 1, 2 order by 1, 2
    """)
    if df.empty:
        return pd.DataFrame()
    dow_names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
    df["dow_name"] = df["dow"].astype(int).map(lambda d: dow_names[d])
    pivot = df.pivot_table(index="dow_name", columns="hour", values="bytes", fill_value=0)
    pivot = pivot.reindex(dow_names)  # order rows
    # Ensure all 24 hour columns exist
    for h in range(24):
        if h not in pivot.columns:
            pivot[h] = 0
    pivot = pivot.reindex(sorted(pivot.columns), axis=1)
    return pivot


# --------------------------- Sankey: LAN host -> X ---------------------------

# --------------------------- Per-device personality profiles ---------------------------

def build_device_profiles(parquet: Path, ip_meta: dict | None = None,
                            top_ports: int = 15, top_countries: int = 10,
                            top_orgs: int = 10) -> dict:
    """For each LAN host, learn its normal {ports, countries, orgs, hours,
    daily bytes} across the full parquet history.  Persists to
    cache/device_profiles.json and returns the dict.
    """
    conn = duckdb.connect()
    hosts = _q(conn, f"""
        select distinct lan_host from read_parquet('{parquet}')
        where lan_host is not null
    """)["lan_host"].tolist()
    if not hosts:
        return {}
    ip_meta = ip_meta or {}
    profiles: dict[str, dict] = {}
    for host in hosts:
        # Top dst ports (when this host originates)
        ports = _q(conn, f"""
            select dstPort, sum(bytes) as bytes, count(*) as flows
            from read_parquet('{parquet}')
            where srcAddr = '{host}'
            group by 1 order by bytes desc limit {top_ports}
        """)
        port_set = ports["dstPort"].astype(int).tolist()

        # Top external peers
        peers = _q(conn, f"""
            select case when srcAddr = '{host}' then dstAddr else srcAddr end as peer,
                   sum(bytes) as bytes
            from read_parquet('{parquet}')
            where (srcAddr = '{host}' or dstAddr = '{host}') and lan_host = '{host}'
            group by 1
        """)
        # map peer -> country/org
        peers["country"] = peers["peer"].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "")
        peers["org"] = peers["peer"].map(lambda ip: (ip_meta.get(ip) or {}).get("org") or "")
        countries = (peers[peers["country"] != ""]
                      .groupby("country")["bytes"].sum()
                      .sort_values(ascending=False)
                      .head(top_countries).index.tolist())
        orgs = (peers[peers["org"] != ""]
                 .groupby("org")["bytes"].sum()
                 .sort_values(ascending=False)
                 .head(top_orgs).index.tolist())

        # Active hours (set of hours-of-day with >= some traffic)
        hod = _q(conn, f"""
            select extract(hour from firstSeen) as hod, sum(bytes) as bytes
            from read_parquet('{parquet}')
            where lan_host = '{host}'
            group by 1
        """)
        total_b = float(hod["bytes"].sum()) or 1.0
        active_hours = sorted(int(r["hod"]) for _, r in hod.iterrows()
                                if r["bytes"] / total_b > 0.01)

        # Daily bytes (mean + stddev)
        daily = _q(conn, f"""
            select date_trunc('day', firstSeen) as d, sum(bytes) as bytes
            from read_parquet('{parquet}')
            where lan_host = '{host}'
            group by 1
        """)
        mean_daily = float(daily["bytes"].mean()) if not daily.empty else 0.0
        std_daily = float(daily["bytes"].std() or 0.0) if len(daily) > 1 else 0.0

        profiles[host] = {
            "ports": port_set,
            "countries": countries,
            "orgs": orgs,
            "active_hours": active_hours,
            "daily_bytes_mean": mean_daily,
            "daily_bytes_std": std_daily,
            "days_observed": int(len(daily)),
        }
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    PROFILES_PATH.write_text(json.dumps(profiles, indent=2, sort_keys=True))
    return profiles


def load_device_profiles() -> dict:
    if not PROFILES_PATH.exists():
        return {}
    try:
        return json.loads(PROFILES_PATH.read_text())
    except Exception:
        return {}


def profile_deviations(parquet: Path, where: str, ip_meta: dict | None = None) -> pd.DataFrame:
    """Find flows in the current window that deviate from each LAN host's profile.

    Returns columns: lan_host, peer, dstPort, country, org, bytes, reason.
    """
    profiles = load_device_profiles()
    if not profiles:
        return pd.DataFrame(columns=["lan_host", "peer", "dstPort", "country", "org", "bytes", "reason"])
    ip_meta = ip_meta or {}
    conn = duckdb.connect()
    flows = _q(conn, f"""
        select lan_host,
               case when srcAddr = lan_host then dstAddr else srcAddr end as peer,
               case when srcAddr = lan_host then dstPort else srcPort end as port,
               extract(hour from firstSeen) as hod,
               sum(bytes) as bytes, count(*) as flows
        from read_parquet('{parquet}')
        where {where} and lan_host is not null
        group by 1, 2, 3, 4
    """)
    if flows.empty:
        return pd.DataFrame(columns=["lan_host", "peer", "dstPort", "country", "org", "bytes", "reason"])

    flows["country"] = flows["peer"].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "")
    flows["org"] = flows["peer"].map(lambda ip: (ip_meta.get(ip) or {}).get("org") or "")

    rows: list[dict] = []
    for _, r in flows.iterrows():
        prof = profiles.get(r["lan_host"])
        if not prof or prof.get("days_observed", 0) < 1:
            continue
        reasons: list[str] = []
        port = int(r["port"])
        if prof["ports"] and port not in prof["ports"] and port not in (53, 5353, 67, 68, 123):
            reasons.append(f"new-port:{port}")
        if r["country"] and prof["countries"] and r["country"] not in prof["countries"]:
            reasons.append(f"new-country:{r['country']}")
        if r["org"] and prof["orgs"] and r["org"] not in prof["orgs"]:
            reasons.append(f"new-org:{r['org'][:30]}")
        if prof["active_hours"] and int(r["hod"]) not in prof["active_hours"]:
            reasons.append(f"unusual-hour:{int(r['hod'])}")
        if reasons:
            rows.append({
                "lan_host": r["lan_host"],
                "peer": r["peer"],
                "dstPort": port,
                "country": r["country"],
                "org": r["org"],
                "bytes": int(r["bytes"]),
                "reason": "; ".join(reasons),
            })
    return pd.DataFrame(rows).sort_values("bytes", ascending=False) if rows else \
        pd.DataFrame(columns=["lan_host", "peer", "dstPort", "country", "org", "bytes", "reason"])


# --------------------------- Sankey: LAN host -> X ---------------------------

def sankey_lan_to(parquet: Path, where: str, right: str = "country",
                   ip_meta: dict | None = None, top_n: int = 25) -> pd.DataFrame:
    """Return edges (lan_host, target, bytes) for Sankey. `right` is one of:
    'country', 'org', 'dst_port'.  For country/org, joins ip_meta dict.
    """
    conn = duckdb.connect()
    base = _q(conn, f"""
        select lan_host,
               case when srcAddr = lan_host then dstAddr else srcAddr end as ext_ip,
               dstPort, srcPort,
               sum(bytes) as bytes
        from read_parquet('{parquet}')
        where {where} and lan_host is not null
        group by 1, 2, 3, 4
    """)
    if base.empty:
        return pd.DataFrame(columns=["src", "dst", "bytes"])
    if right in ("country", "org") and ip_meta:
        key = "country" if right == "country" else "org"
        base["target"] = base["ext_ip"].map(lambda ip: (ip_meta.get(ip) or {}).get(key) or "Unknown")
    elif right == "dst_port":
        base["target"] = base["dstPort"].astype(int).astype(str)
    else:
        base["target"] = "Unknown"
    edges = base.groupby(["lan_host", "target"], as_index=False)["bytes"].sum()
    edges = edges.sort_values("bytes", ascending=False).head(top_n)
    edges = edges.rename(columns={"lan_host": "src", "target": "dst"})
    return edges
