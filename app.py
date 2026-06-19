"""Interactive netflow/IPFIX dashboard for the MikroTik hAP ax3 capture.

Run:  ./.venv/bin/streamlit run app.py

Tabs:
    Overview          totals + time-series + protocol/direction breakdowns
    Top Talkers       top src/dst IPs, ports, external destinations
    Per-Device        pick a LAN host: timeline, peers, ports, baseline
    Patterns          hour-of-day x DoW heatmap, Sankey LAN -> country/service
    Threats           GeoIP, threat-intel hits, new-IP feed, beacons, scans
    Report            generate a daily Markdown summary

Filters live in st.session_state and are mirrored to the URL so links are
shareable.  Click-through: clicking a row in any table prefills the
corresponding sidebar filter.
"""
from __future__ import annotations

import datetime as dt
import io
from pathlib import Path

import duckdb
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import analysis
import enrich
import hosts
import ingest
import threatintel
import watchlist

try:
    from streamlit_autorefresh import st_autorefresh
except Exception:
    st_autorefresh = None


# --------------------------- Setup ---------------------------

st.set_page_config(
    page_title="netflow-data",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded",
)

PARQUET = ingest.PARQUET_PATH

# Filter keys that get persisted in session_state and the URL
FILTER_KEYS = ("t0", "t1", "protocols", "directions", "lan_hosts",
               "countries", "orgs", "port", "ip")


# --------------------------- caching helpers ---------------------------

@st.cache_resource
def get_conn() -> duckdb.DuckDBPyConnection:
    return duckdb.connect(database=":memory:")


@st.cache_data(show_spinner=False)
def parquet_sig() -> tuple[float, int]:
    if not PARQUET.exists():
        return (0.0, 0)
    s = PARQUET.stat()
    return (s.st_mtime, s.st_size)


@st.cache_data(show_spinner=False)
def ip_meta_sig() -> tuple[float, int]:
    p = enrich.IP_META_PATH
    if not p.exists():
        return (0.0, 0)
    s = p.stat()
    return (s.st_mtime, s.st_size)


@st.cache_data(show_spinner=False)
def hosts_sig() -> tuple[float, int]:
    p = hosts.HOSTS_PATH
    if not p.exists():
        return (0.0, 0)
    s = p.stat()
    return (s.st_mtime, s.st_size)


@st.cache_data(show_spinner=False)
def time_bounds(_sig: tuple) -> tuple[dt.datetime, dt.datetime]:
    row = get_conn().sql(
        f"select min(firstSeen), max(firstSeen) from read_parquet('{PARQUET}')"
    ).fetchone()
    return row[0], row[1]


@st.cache_data(show_spinner=False)
def distinct_values(_sig: tuple, col: str) -> list:
    rows = get_conn().sql(
        f"select distinct {col} from read_parquet('{PARQUET}') "
        f"where {col} is not null order by 1"
    ).fetchall()
    return [r[0] for r in rows]


@st.cache_data(show_spinner=False)
def run_query(_sig: tuple, sql: str) -> pd.DataFrame:
    return get_conn().sql(sql).df()


@st.cache_data(show_spinner=False)
def ip_meta_df(_sig: tuple) -> pd.DataFrame:
    meta = enrich.load_ip_meta()
    rows = []
    for ip, m in meta.items():
        if "country" in m:
            rows.append({
                "ip": ip,
                "country": m.get("country") or "",
                "cc": m.get("cc") or "",
                "org": m.get("org") or "",
                "asn": m.get("asn") or "",
            })
    if not rows:
        return pd.DataFrame(columns=["ip", "country", "cc", "org", "asn"])
    return pd.DataFrame(rows)


def register_ip_meta() -> pd.DataFrame:
    df = ip_meta_df(ip_meta_sig())
    get_conn().register("ip_meta", df)
    return df


@st.cache_data(show_spinner=False)
def hosts_cache(_sig: tuple) -> dict:
    return hosts.load_hosts()


def host_label(ip: str, _hosts: dict | None = None) -> str:
    if _hosts is None:
        _hosts = hosts_cache(hosts_sig())
    info = _hosts.get(ip)
    if info and info.get("label"):
        return info["label"]
    return ip


# --------------------------- formatting ---------------------------

def fmt_bytes(n: float | None) -> str:
    if n is None or pd.isna(n):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:,.1f} {unit}" if unit != "B" else f"{int(n):,} {unit}"
        n /= 1024
    return f"{n:,.1f} PB"


def sql_quote(s: str) -> str:
    return str(s).replace("'", "''")


def df_download(df: pd.DataFrame, filename: str, key: str) -> None:
    """Render a small CSV download button under a table."""
    if df.empty:
        return
    st.download_button(
        "⬇ CSV", data=df.to_csv(index=False).encode("utf-8"),
        file_name=filename, mime="text/csv", key=key,
    )


# --------------------------- filters ---------------------------

def build_where(filters: dict) -> str:
    parts = ["1=1"]
    t0, t1 = filters["t0"], filters["t1"]
    parts.append(f"firstSeen >= TIMESTAMP '{t0.isoformat()}'")
    parts.append(f"firstSeen <= TIMESTAMP '{t1.isoformat()}'")
    if filters.get("protocols"):
        protos = ", ".join(f"'{p}'" for p in filters["protocols"])
        parts.append(f"proto_name IN ({protos})")
    if filters.get("directions"):
        dirs = ", ".join(f"'{d}'" for d in filters["directions"])
        parts.append(f"direction IN ({dirs})")
    if filters.get("lan_hosts"):
        h = ", ".join(f"'{x}'" for x in filters["lan_hosts"])
        parts.append(f"lan_host IN ({h})")
    if filters.get("port"):
        try:
            p = int(filters["port"])
            parts.append(f"(srcPort = {p} OR dstPort = {p})")
        except ValueError:
            pass
    if filters.get("ip"):
        ip = sql_quote(filters["ip"])
        parts.append(f"(srcAddr = '{ip}' OR dstAddr = '{ip}')")
    if filters.get("countries"):
        cs = ", ".join(f"'{sql_quote(c)}'" for c in filters["countries"])
        parts.append(
            f"(srcAddr IN (SELECT ip FROM ip_meta WHERE country IN ({cs}))"
            f" OR dstAddr IN (SELECT ip FROM ip_meta WHERE country IN ({cs})))"
        )
    if filters.get("orgs"):
        os_ = ", ".join(f"'{sql_quote(o)}'" for o in filters["orgs"])
        parts.append(
            f"(srcAddr IN (SELECT ip FROM ip_meta WHERE org IN ({os_}))"
            f" OR dstAddr IN (SELECT ip FROM ip_meta WHERE org IN ({os_})))"
        )
    return " AND ".join(parts)


def init_state_from_url() -> None:
    """On first run, hydrate session_state from URL query params."""
    if st.session_state.get("_initialized"):
        return
    qp = st.query_params
    sig = parquet_sig()
    if sig == (0.0, 0):
        st.error("No cache yet. Run `python ingest.py` first.")
        st.stop()
    t_min, t_max = time_bounds(sig)

    def _parse_dt(key, default):
        v = qp.get(key)
        if not v:
            return default
        try:
            return dt.datetime.fromisoformat(v)
        except Exception:
            return default

    def _parse_list(key):
        v = qp.get_all(key)
        return list(v) if v else []

    st.session_state.setdefault("t0", _parse_dt("t0", max(t_min, t_max - dt.timedelta(hours=24))))
    st.session_state.setdefault("t1", _parse_dt("t1", t_max))
    st.session_state.setdefault("protocols", _parse_list("protocols"))
    st.session_state.setdefault("directions", _parse_list("directions"))
    st.session_state.setdefault("lan_hosts", _parse_list("lan_hosts"))
    st.session_state.setdefault("countries", _parse_list("countries"))
    st.session_state.setdefault("orgs", _parse_list("orgs"))
    st.session_state.setdefault("port", qp.get("port") or "")
    st.session_state.setdefault("ip", qp.get("ip") or "")
    st.session_state["_initialized"] = True


def sync_state_to_url(filters: dict) -> None:
    qp = {}
    for k in ("t0", "t1"):
        v = filters.get(k)
        if isinstance(v, dt.datetime):
            qp[k] = v.isoformat(timespec="seconds")
    for k in ("port", "ip"):
        if filters.get(k):
            qp[k] = filters[k]
    for k in ("protocols", "directions", "lan_hosts", "countries", "orgs"):
        if filters.get(k):
            qp[k] = filters[k]
    st.query_params.clear()
    st.query_params.update(qp)


def apply_filter(**kwargs) -> None:
    """Helper for click-through: set filter values then rerun."""
    for k, v in kwargs.items():
        if k in ("lan_hosts", "countries", "orgs", "protocols", "directions"):
            existing = st.session_state.get(k, [])
            if v not in existing:
                st.session_state[k] = (existing or []) + [v]
        else:
            st.session_state[k] = v
    st.rerun()


# --------------------------- Sidebar ---------------------------

def sidebar() -> dict:
    st.sidebar.title("🌐 netflow-data")
    cfg = ingest.load_config()
    st.sidebar.caption(
        f"LAN **{cfg.get('lan_subnet', '?')}**  •  WAN **{cfg.get('wan_ip', '?')}**"
    )

    # Live mode
    live = st.sidebar.toggle("🔴 Live mode (auto-refresh every 30s)", value=False, key="_live")
    if live and st_autorefresh:
        st_autorefresh(interval=30 * 1000, key="_autorefresh")
    elif live and not st_autorefresh:
        st.sidebar.warning("streamlit-autorefresh not installed")

    col_a, col_b = st.sidebar.columns(2)
    if col_a.button("↻ Ingest", width="stretch", help="Parse new nfcapd files + auto-enrich"):
        with st.spinner("Ingesting..."):
            stats = ingest.ingest(force=False, verbose=False)
        st.cache_data.clear()
        st.sidebar.success(
            f"+{stats.get('new_files', 0)} files • {stats.get('rows', 0):,} rows"
            + (f" • +{stats.get('auto_enriched', 0)} enriched" if stats.get('auto_enriched') else "")
        )
    if col_b.button("🧹 Reset filters", width="stretch"):
        for k in FILTER_KEYS:
            st.session_state.pop(k, None)
        st.session_state["_initialized"] = False
        st.query_params.clear()
        st.rerun()

    sig = parquet_sig()
    t_min, t_max = time_bounds(sig)

    st.sidebar.markdown("### Time range")
    t0_default = st.session_state.get("t0", max(t_min, t_max - dt.timedelta(hours=24)))
    t1_default = st.session_state.get("t1", t_max)
    # Clamp defaults into bounds (in case manifest moved on)
    t0_default = max(t_min, min(t_max, t0_default))
    t1_default = max(t_min, min(t_max, t1_default))
    if t0_default > t1_default:
        t0_default, t1_default = t1_default, t0_default
    t_range = st.sidebar.slider(
        "Window", min_value=t_min, max_value=t_max,
        value=(t0_default, t1_default),
        format="MM/DD HH:mm", label_visibility="collapsed", key="_t_slider",
    )

    st.sidebar.markdown("### Filters")
    protos = distinct_values(sig, "proto_name")
    directions = distinct_values(sig, "direction")
    lan_hosts = distinct_values(sig, "lan_host")

    selected_protos = st.sidebar.multiselect(
        "Protocol", protos, default=st.session_state.get("protocols", []), key="_protos"
    )
    selected_dirs = st.sidebar.multiselect(
        "Direction", directions, default=st.session_state.get("directions", []), key="_dirs"
    )

    hcache = hosts_cache(hosts_sig())
    selected_hosts = st.sidebar.multiselect(
        "LAN host", lan_hosts,
        default=st.session_state.get("lan_hosts", []),
        format_func=lambda ip: host_label(ip, hcache),
        key="_hosts",
    )

    meta_df = register_ip_meta()
    countries = sorted(c for c in meta_df["country"].dropna().unique() if c) if not meta_df.empty else []
    orgs = sorted(o for o in meta_df["org"].dropna().unique() if o) if not meta_df.empty else []
    selected_countries = st.sidebar.multiselect(
        "Country", countries,
        default=[c for c in st.session_state.get("countries", []) if c in countries],
        key="_countries",
        help="Filter by GeoIP country of the remote peer.",
    )
    selected_orgs = st.sidebar.multiselect(
        "Org / ASN", orgs,
        default=[o for o in st.session_state.get("orgs", []) if o in orgs],
        key="_orgs",
    )
    if not countries:
        st.sidebar.caption("_(Country / Org filters fill in after enrichment.)_")

    port = st.sidebar.text_input("Port (src or dst)", value=st.session_state.get("port", ""), key="_port")
    ip = st.sidebar.text_input("IP address", value=st.session_state.get("ip", ""), key="_ip")

    # Sidebar: hostname rescan
    with st.sidebar.expander("🏷️ LAN device naming"):
        if st.button("Rescan hostnames (mDNS + ARP)", width="stretch", key="_rescan_hosts"):
            with st.spinner("Scanning LAN..."):
                lan_ips = distinct_values(sig, "lan_host")
                hosts.resolve_lan_hosts(lan_ips, mdns_timeout=4.0)
            st.cache_data.clear()
            st.success("Hostnames updated.")
        st.caption(f"Cached labels: {len(hcache)} hosts")
        st.caption("Add manual aliases via `cache/host_aliases.json` (`{\"192.168.88.x\": \"Name\"}`)")

    # Persist
    filters = {
        "sig": sig, "cfg": cfg,
        "t0": t_range[0], "t1": t_range[1],
        "protocols": selected_protos,
        "directions": selected_dirs,
        "lan_hosts": selected_hosts,
        "countries": selected_countries,
        "orgs": selected_orgs,
        "port": port.strip(),
        "ip": ip.strip(),
    }
    # write everything we care about back to session_state for click-through reuse
    for k in FILTER_KEYS:
        st.session_state[k] = filters[k]
    sync_state_to_url(filters)

    return filters


# --------------------------- annotate IPs in tables ---------------------------

def annotate(df: pd.DataFrame, col: str, hcache: dict, ip_meta: dict, rdns: dict) -> pd.DataFrame:
    df = df.copy()
    df["label"] = df[col].map(lambda ip: host_label(ip, hcache) if ip in hcache else "")
    df["country"] = df[col].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "")
    df["org"] = df[col].map(lambda ip: (ip_meta.get(ip) or {}).get("org") or "")
    df["hostname"] = df[col].map(lambda ip: rdns.get(ip) or "")
    return df


# --------------------------- Tab: Overview ---------------------------

def tab_overview(filters: dict) -> None:
    sig = filters["sig"]
    where = build_where(filters)
    totals = run_query(sig, f"""
        select count(*) flows, coalesce(sum(packets),0) packets, coalesce(sum(bytes),0) bytes,
               count(distinct srcAddr) + count(distinct dstAddr) endpoints,
               count(distinct lan_host) lan_hosts
        from read_parquet('{PARQUET}') where {where}
    """).iloc[0]

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Flows", f"{int(totals['flows']):,}")
    c2.metric("Packets", f"{int(totals['packets']):,}")
    c3.metric("Bytes", fmt_bytes(float(totals['bytes'])))
    c4.metric("Endpoints", f"{int(totals['endpoints']):,}")
    c5.metric("LAN hosts", f"{int(totals['lan_hosts']):,}")

    span = (filters["t1"] - filters["t0"]).total_seconds()
    bucket = "minute" if span <= 2 * 3600 else "hour"
    st.caption(f"Bucket **{bucket}** • {fmt_bytes(float(totals['bytes']))} across {int(totals['flows']):,} flows")

    ts = run_query(sig, f"""
        select {bucket} as ts, proto_name, sum(bytes) bytes, sum(packets) packets, count(*) flows
        from read_parquet('{PARQUET}') where {where}
        group by 1, 2 order by 1
    """)
    if ts.empty:
        st.info("No flows match the current filters.")
        return

    metric = st.radio("Metric", ["bytes", "packets", "flows"], horizontal=True, key="_ts_metric")
    fig = px.area(ts, x="ts", y=metric, color="proto_name",
                   labels={"ts": "Time", metric: metric.capitalize(), "proto_name": "Proto"},
                   template="plotly_dark")
    fig.update_layout(height=380, margin=dict(l=10, r=10, t=20, b=10), legend_title_text="")
    st.plotly_chart(fig, width="stretch")

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Direction breakdown")
        df = run_query(sig, f"""
            select direction, count(*) flows, sum(bytes) bytes, sum(packets) packets
            from read_parquet('{PARQUET}') where {where}
            group by 1 order by bytes desc
        """)
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        st.dataframe(df[["direction", "flows", "packets", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                     width="stretch", hide_index=True)
        df_download(df, "direction_breakdown.csv", "dl_dir")
    with col2:
        st.subheader("Protocol breakdown")
        df = run_query(sig, f"""
            select proto_name, count(*) flows, sum(bytes) bytes, sum(packets) packets
            from read_parquet('{PARQUET}') where {where}
            group by 1 order by bytes desc
        """)
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        st.dataframe(df[["proto_name", "flows", "packets", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                     width="stretch", hide_index=True)
        df_download(df, "protocol_breakdown.csv", "dl_proto")


# --------------------------- Tab: Top Talkers ---------------------------

def _selectable_table(df: pd.DataFrame, key: str, click_col: str = None,
                       click_filter_key: str = None) -> None:
    """Render a dataframe with row-select wired to a click-through filter."""
    event = st.dataframe(
        df, width="stretch", hide_index=True, key=key,
        on_select="rerun", selection_mode="single-row",
    )
    if click_col and click_filter_key and event and event.get("selection"):
        rows = event["selection"].get("rows") or []
        if rows:
            value = df.iloc[rows[0]][click_col]
            if pd.notna(value) and value != "":
                apply_filter(**{click_filter_key: value})


def tab_top_talkers(filters: dict) -> None:
    sig = filters["sig"]
    where = build_where(filters)
    top_n = st.slider("Top N", 5, 100, 25, 5, key="_top_n")

    hcache = hosts_cache(hosts_sig())
    ip_meta = enrich.load_ip_meta()
    rdns = enrich.load_rdns()

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Top source IPs (click to filter)")
        df = run_query(sig, f"""
            select srcAddr as ip, count(*) flows, sum(packets) packets, sum(bytes) bytes
            from read_parquet('{PARQUET}') where {where}
            group by 1 order by bytes desc limit {top_n}
        """)
        df = annotate(df, "ip", hcache, ip_meta, rdns)
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        display = df[["ip", "label", "country", "org", "hostname", "flows", "packets", "bytes_h"]].rename(
            columns={"bytes_h": "bytes"})
        _selectable_table(display, "tt_src", click_col="ip", click_filter_key="ip")
        df_download(display, "top_src_ips.csv", "dl_tt_src")
    with col2:
        st.subheader("Top destination IPs (click to filter)")
        df = run_query(sig, f"""
            select dstAddr as ip, count(*) flows, sum(packets) packets, sum(bytes) bytes
            from read_parquet('{PARQUET}') where {where}
            group by 1 order by bytes desc limit {top_n}
        """)
        df = annotate(df, "ip", hcache, ip_meta, rdns)
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        display = df[["ip", "label", "country", "org", "hostname", "flows", "packets", "bytes_h"]].rename(
            columns={"bytes_h": "bytes"})
        _selectable_table(display, "tt_dst", click_col="ip", click_filter_key="ip")
        df_download(display, "top_dst_ips.csv", "dl_tt_dst")

    st.divider()
    col3, col4 = st.columns(2)
    with col3:
        st.subheader("Top destination ports (click to filter)")
        df = run_query(sig, f"""
            select dstPort, proto_name, count(*) flows, sum(bytes) bytes
            from read_parquet('{PARQUET}') where {where}
            group by 1, 2 order by bytes desc limit {top_n}
        """)
        df["service"] = [enrich.port_label(int(p), n) for p, n in zip(df["dstPort"], df["proto_name"])]
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        display = df[["dstPort", "service", "proto_name", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"})
        _selectable_table(display, "tt_port", click_col="dstPort", click_filter_key="port")
        df_download(display, "top_ports.csv", "dl_tt_port")
    with col4:
        st.subheader("Top external destinations")
        wan_ip = filters["cfg"].get("wan_ip", "")
        wan_clause = f" AND dstAddr <> '{wan_ip}'" if wan_ip else ""
        df = run_query(sig, f"""
            select dstAddr as ip, count(*) flows, sum(bytes) bytes
            from read_parquet('{PARQUET}')
            where {where} AND dst_role='ext'{wan_clause}
            group by 1 order by bytes desc limit {top_n}
        """)
        df = annotate(df, "ip", hcache, ip_meta, rdns)
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        display = df[["ip", "country", "org", "hostname", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"})
        _selectable_table(display, "tt_ext", click_col="ip", click_filter_key="ip")
        df_download(display, "top_external.csv", "dl_tt_ext")


# --------------------------- Tab: Per-Device ---------------------------

def tab_per_device(filters: dict) -> None:
    sig = filters["sig"]
    base_where = build_where({**filters, "lan_hosts": []})
    hcache = hosts_cache(hosts_sig())

    hosts_df = run_query(sig, f"""
        select lan_host as ip, count(*) flows, sum(bytes) bytes, count(distinct dstAddr) dst_count
        from read_parquet('{PARQUET}')
        where {base_where} and lan_host is not null
        group by 1 order by bytes desc
    """)
    if hosts_df.empty:
        st.info("No LAN hosts in selected window.")
        return
    hosts_df["bytes_h"] = hosts_df["bytes"].map(fmt_bytes)
    options = [f"{host_label(r['ip'], hcache)}  —  {r['bytes_h']} / {int(r['flows']):,} flows"
                for _, r in hosts_df.iterrows()]
    idx = st.selectbox("LAN host", range(len(options)), format_func=lambda i: options[i], key="_pd_host")
    host = hosts_df.iloc[idx]["ip"]
    where = base_where + f" AND lan_host = '{host}'"

    totals = run_query(sig, f"""
        select count(*) flows, sum(packets) packets, sum(bytes) bytes,
               count(distinct case when srcAddr <> '{host}' then srcAddr
                                   when dstAddr <> '{host}' then dstAddr end) peers,
               count(distinct dstPort) dst_ports
        from read_parquet('{PARQUET}') where {where}
    """).iloc[0]
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Flows", f"{int(totals['flows']):,}")
    c2.metric("Packets", f"{int(totals['packets']):,}")
    c3.metric("Bytes", fmt_bytes(float(totals['bytes'])))
    c4.metric("Distinct peers", f"{int(totals['peers']):,}")

    ts = run_query(sig, f"""
        select date_trunc('minute', firstSeen) ts,
               sum(bytes) filter (where srcAddr = '{host}') up,
               sum(bytes) filter (where dstAddr = '{host}') down
        from read_parquet('{PARQUET}') where {where}
        group by 1 order by 1
    """).fillna(0)
    if not ts.empty:
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=ts["ts"], y=ts["up"], name="Upload", fill="tozeroy", mode="lines"))
        fig.add_trace(go.Scatter(x=ts["ts"], y=-ts["down"], name="Download", fill="tozeroy", mode="lines"))
        fig.update_layout(template="plotly_dark", height=300, margin=dict(l=10, r=10, t=20, b=10),
                          yaxis_title="bytes/min (down ↓ / up ↑)", xaxis_title="")
        st.plotly_chart(fig, width="stretch")

    ip_meta = enrich.load_ip_meta()
    rdns = enrich.load_rdns()

    col1, col2 = st.columns(2)
    with col1:
        st.subheader(f"Top peers of {host_label(host, hcache)}")
        df = run_query(sig, f"""
            select case when srcAddr = '{host}' then dstAddr else srcAddr end peer,
                   count(*) flows, sum(bytes) bytes
            from read_parquet('{PARQUET}') where {where}
            group by 1 order by bytes desc limit 30
        """)
        df = annotate(df, "peer", hcache, ip_meta, rdns)
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        st.dataframe(df[["peer", "country", "org", "hostname", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                     width="stretch", hide_index=True)
    with col2:
        st.subheader("Top ports")
        df = run_query(sig, f"""
            select case when srcAddr = '{host}' then dstPort else srcPort end port,
                   proto_name, count(*) flows, sum(bytes) bytes
            from read_parquet('{PARQUET}') where {where}
            group by 1, 2 order by bytes desc limit 30
        """)
        df["service"] = [enrich.port_label(int(p), n) for p, n in zip(df["port"], df["proto_name"])]
        df["bytes_h"] = df["bytes"].map(fmt_bytes)
        st.dataframe(df[["service", "proto_name", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                     width="stretch", hide_index=True)

    st.divider()
    st.subheader(f"7-day baseline (hourly) for {host_label(host, hcache)}")
    st.caption("Compares last 24h of bytes/hour against a 7-day rolling mean for the same hour-of-day.")
    base = analysis.host_hourly_baseline(PARQUET, host=host, now=filters["t1"], baseline_days=7)
    if base.empty or base["baseline_mean"].sum() == 0:
        st.info("Not enough history for a meaningful baseline (need >= a few days of captures).")
    else:
        fig = go.Figure()
        fig.add_trace(go.Bar(x=base["hour_label"], y=base["today_bytes"], name="Last 24h"))
        fig.add_trace(go.Scatter(x=base["hour_label"], y=base["baseline_mean"], name="7d baseline (mean)",
                                  mode="lines+markers"))
        fig.update_layout(template="plotly_dark", height=300,
                          margin=dict(l=10, r=10, t=20, b=10), yaxis_title="bytes/hour")
        st.plotly_chart(fig, width="stretch")


# --------------------------- Tab: Patterns ---------------------------

def tab_patterns(filters: dict) -> None:
    sig = filters["sig"]
    where = build_where(filters)

    st.subheader("Hour-of-day × day-of-week heatmap")
    hm = analysis.hour_dow_heatmap(PARQUET, where=where)
    if hm.empty:
        st.info("No data for current filter.")
    else:
        fig = px.imshow(hm.values, x=[f"{h:02d}" for h in hm.columns], y=hm.index,
                         labels=dict(x="Hour", y="Day", color="Bytes"),
                         color_continuous_scale="Viridis", template="plotly_dark", aspect="auto")
        fig.update_layout(height=320, margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig, width="stretch")

    st.divider()
    st.subheader("Sankey: LAN host → ...")
    right = st.radio("Right side", ["country", "org", "dst_port"], horizontal=True, key="_sankey_right")
    top_n = st.slider("Top edges", 5, 50, 25, 5, key="_sankey_n")
    ip_meta = enrich.load_ip_meta()
    edges = analysis.sankey_lan_to(PARQUET, where=where, right=right,
                                     ip_meta=ip_meta if right in ("country", "org") else None,
                                     top_n=top_n)
    if edges.empty:
        st.info("No edges to display.")
    else:
        hcache = hosts_cache(hosts_sig())
        edges["src_label"] = edges["src"].map(lambda ip: host_label(ip, hcache))
        labels = list(pd.concat([edges["src_label"], edges["dst"].astype(str)]).unique())
        idx = {l: i for i, l in enumerate(labels)}
        fig = go.Figure(data=[go.Sankey(
            node=dict(label=labels, pad=15, thickness=14),
            link=dict(
                source=[idx[s] for s in edges["src_label"]],
                target=[idx[str(d)] for d in edges["dst"]],
                value=edges["bytes"].tolist(),
            )
        )])
        fig.update_layout(template="plotly_dark", height=480, margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig, width="stretch")

    st.divider()
    st.subheader("Periodic beacon candidates")
    st.caption("(lan_host, peer) pairs with low inter-arrival CV — telemetry, sync, or C2 patterns.")
    col1, col2 = st.columns(2)
    min_flows = col1.slider("Min flows", 5, 50, 10, key="_bcn_min")
    max_cv = col2.slider("Max CV (jitter)", 0.05, 1.0, 0.3, 0.05, key="_bcn_cv")
    beacons = analysis.beacon_candidates(PARQUET, where=where, min_flows=min_flows, max_cv=max_cv)
    if beacons.empty:
        st.info("No beacon-like patterns matching thresholds.")
    else:
        hcache = hosts_cache(hosts_sig())
        ip_meta = enrich.load_ip_meta()
        beacons["host"] = beacons["lan_host"].map(lambda ip: host_label(ip, hcache))
        beacons["dst_country"] = beacons["dst"].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "")
        beacons["dst_org"] = beacons["dst"].map(lambda ip: (ip_meta.get(ip) or {}).get("org") or "")
        beacons["bytes_h"] = beacons["bytes"].map(fmt_bytes)
        display = beacons[["host", "dst", "dst_country", "dst_org", "flows",
                            "mean_interval_s", "cv", "bytes_h"]].rename(columns={"bytes_h": "bytes"})
        st.dataframe(display, width="stretch", hide_index=True)
        df_download(display, "beacons.csv", "dl_beacons")


# --------------------------- Tab: Threats ---------------------------

def tab_threats(filters: dict) -> None:
    sig = filters["sig"]
    where = build_where(filters)

    # --- Threat-intel ---
    st.subheader("Threat intelligence")
    ti_meta = threatintel._meta()
    ti_age = ""
    if ti_meta:
        ages = []
        import time as _t
        for name, m in ti_meta.items():
            fetched = m.get("fetched_at", 0)
            if fetched:
                ages.append(f"{name}: {(_t.time() - fetched) / 3600:.1f}h ago")
        ti_age = " • ".join(ages)
    col1, col2 = st.columns([2, 5])
    if col1.button("↻ Refresh TI feeds (24h cache)", width="stretch"):
        with st.spinner("Downloading feeds..."):
            threatintel.refresh()
            threatintel.reload()
        st.cache_data.clear()
        st.success("Feeds refreshed.")
    col2.caption(ti_age or "_No feeds downloaded yet._")

    ips = run_query(sig, f"""
        select distinct dstAddr ip from read_parquet('{PARQUET}') where {where} and dst_role='ext'
        union
        select distinct srcAddr ip from read_parquet('{PARQUET}') where {where} and src_role='ext'
    """)["ip"].tolist()
    hits = threatintel.match(ips) if ips else {}
    if not hits:
        st.success(f"No threat-intel hits across {len(ips)} external IPs in window.")
    else:
        hcache = hosts_cache(hosts_sig())
        ip_meta = enrich.load_ip_meta()
        rows = run_query(sig, f"""
            select case when srcAddr in ({", ".join(repr(i) for i in hits)}) then srcAddr else dstAddr end ip,
                   any_value(lan_host) lan_host, count(*) flows, sum(bytes) bytes
            from read_parquet('{PARQUET}')
            where {where} and (srcAddr in ({", ".join(repr(i) for i in hits)})
                                or dstAddr in ({", ".join(repr(i) for i in hits)}))
            group by 1 order by bytes desc
        """)
        rows["feeds"] = rows["ip"].map(lambda ip: ", ".join(hits.get(ip, [])))
        rows["country"] = rows["ip"].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "")
        rows["host_label"] = rows["lan_host"].map(lambda ip: host_label(ip, hcache) if ip else "")
        rows["malware"] = rows["ip"].map(lambda ip: (threatintel.threatfox_meta(ip) or {}).get("malware") or "")
        rows["bytes_h"] = rows["bytes"].map(fmt_bytes)
        st.error(f"⚠️  {len(rows)} matched: " + ", ".join(rows["ip"].head(8).tolist()))
        st.dataframe(rows[["ip", "feeds", "malware", "country", "host_label", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                     width="stretch", hide_index=True)
        df_download(rows, "threat_intel_hits.csv", "dl_ti")

    # --- Per-device profile deviations ---
    st.divider()
    st.subheader("Device profile deviations")
    st.caption("Flows that fall outside each LAN device's normal {ports, countries, orgs, active hours} profile. Built from history during ingest.")
    profs = analysis.load_device_profiles()
    if not profs:
        st.info("No profiles yet — run an ingest to build them.")
    else:
        with st.expander(f"📊 View {len(profs)} device profiles"):
            for ip, p in profs.items():
                st.markdown(f"**{host_label(ip, hcache)}** "
                             f"(observed {p['days_observed']}d, ~{fmt_bytes(p['daily_bytes_mean'])}/day)")
                st.caption(f"ports: {p['ports'][:10]} • countries: {p['countries'][:5]} "
                            f"• orgs: {[o[:25] for o in p['orgs'][:5]]} • active hours: {p['active_hours']}")
        dev = analysis.profile_deviations(PARQUET, where=where, ip_meta=ip_meta)
        if dev.empty:
            st.success("No profile deviations in current window.")
        else:
            dev["host_label"] = dev["lan_host"].map(lambda ip: host_label(ip, hcache))
            dev["bytes_h"] = dev["bytes"].map(fmt_bytes)
            display = dev[["host_label", "peer", "country", "org", "dstPort", "reason", "bytes_h"]].rename(
                columns={"bytes_h": "bytes"})
            st.dataframe(display, width="stretch", hide_index=True)
            df_download(display, "profile_deviations.csv", "dl_devs")

    # --- New-IP feed ---
    st.divider()
    st.subheader("New external IPs")
    lookback = st.slider("Show IPs first seen within (days)", 1, 30, 7, key="_new_lb")
    feed = analysis.new_ip_feed(PARQUET, window_start=filters["t1"], lookback_days=lookback)
    if feed.empty:
        st.info("No new IPs in lookback window. (Need first_seen cache — runs automatically after ingest.)")
    else:
        hcache = hosts_cache(hosts_sig())
        ip_meta = enrich.load_ip_meta()
        feed["host_label"] = feed["lan_host"].map(lambda ip: host_label(ip, hcache) if ip else "")
        feed["country"] = feed["ip"].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "")
        feed["bytes_h"] = feed["bytes"].map(fmt_bytes)
        st.dataframe(feed[["first_seen", "ip", "country", "host_label", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                     width="stretch", hide_index=True)
        df_download(feed, "new_ips.csv", "dl_new_ips")

    # --- GeoIP enrichment + country breakdown ---
    st.divider()
    st.subheader("Enrichment (GeoIP / rDNS)")
    c1, c2, c3 = st.columns([1.2, 1.2, 2])
    enrich_n = c3.slider("Top external IPs to enrich", 50, 2000, 300, 50, key="_enrich_n")
    do_geo = c1.button("🌍 Enrich GeoIP", width="stretch")
    do_rdns = c2.button("🔁 Reverse-DNS", width="stretch")
    top_ext = run_query(sig, f"""
        select dstAddr as ip, sum(bytes) bytes
        from read_parquet('{PARQUET}') where {where} and dst_role='ext'
        group by 1 order by bytes desc limit {enrich_n}
    """)
    if do_geo and not top_ext.empty:
        prog = st.progress(0.0, "GeoIP...")
        enrich.enrich_ips(top_ext["ip"].tolist(),
                           progress_cb=lambda d, t: prog.progress(d/t, f"GeoIP {d}/{t}"))
        prog.empty()
        st.cache_data.clear()
        st.success(f"Enriched {len(top_ext)} IPs.")
    if do_rdns and not top_ext.empty:
        prog = st.progress(0.0, "rDNS...")
        enrich.resolve_rdns(top_ext["ip"].tolist(),
                             progress_cb=lambda d, t: prog.progress(d/t, f"rDNS {d}/{t}"))
        prog.empty()
        st.cache_data.clear()
        st.success(f"Resolved {len(top_ext)} IPs.")

    ip_meta = enrich.load_ip_meta()
    if ip_meta:
        ext = run_query(sig, f"""
            select dstAddr as ip, sum(bytes) bytes, count(*) flows
            from read_parquet('{PARQUET}') where {where} and dst_role='ext'
            group by 1
        """)
        ext["country"] = ext["ip"].map(lambda ip: (ip_meta.get(ip) or {}).get("country") or "Unknown")
        ext["org"] = ext["ip"].map(lambda ip: (ip_meta.get(ip) or {}).get("org") or "")
        by_country = ext.groupby("country", as_index=False).agg(
            bytes=("bytes", "sum"), flows=("flows", "sum"), ips=("ip", "nunique")
        ).sort_values("bytes", ascending=False)
        by_country["bytes_h"] = by_country["bytes"].map(fmt_bytes)
        cc1, cc2 = st.columns([1.2, 1])
        with cc1:
            st.markdown("**Traffic by country**")
            display = by_country[["country", "ips", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"})
            _selectable_table(display, "thr_country", click_col="country", click_filter_key="countries")
        with cc2:
            top10 = by_country.head(10)
            fig = px.bar(top10, x="bytes", y="country", orientation="h",
                          template="plotly_dark", labels={"bytes": "Bytes", "country": ""})
            fig.update_layout(height=360, margin=dict(l=10, r=10, t=10, b=10),
                              yaxis={"categoryorder": "total ascending"})
            st.plotly_chart(fig, width="stretch")

    # --- Anomaly heuristics from v1 ---
    st.divider()
    st.subheader("Heuristics")
    scans = run_query(sig, f"""
        select srcAddr, dstAddr, count(distinct dstPort) distinct_dst_ports,
               count(*) flows, sum(bytes) bytes
        from read_parquet('{PARQUET}') where {where}
        group by 1, 2 having count(distinct dstPort) >= 15
        order by distinct_dst_ports desc limit 50
    """)
    with st.expander(f"🔎 Port-scan candidates ({len(scans)})"):
        if scans.empty:
            st.write("None in window.")
        else:
            scans["bytes_h"] = scans["bytes"].map(fmt_bytes)
            st.dataframe(scans[["srcAddr", "dstAddr", "distinct_dst_ports", "flows", "bytes_h"]].rename(columns={"bytes_h": "bytes"}),
                         width="stretch", hide_index=True)

    inbound = run_query(sig, f"""
        select srcAddr, dstAddr, dstPort, proto_name, count(*) flows, sum(bytes) bytes
        from read_parquet('{PARQUET}') where {where} and src_role='ext' and dst_role='lan'
        group by 1, 2, 3, 4 order by bytes desc limit 30
    """)
    with st.expander(f"⚠️ External → LAN flows ({len(inbound)})"):
        if inbound.empty:
            st.write("None. (Expected: NAT replies hit the WAN IP, not LAN hosts directly.)")
        else:
            inbound["bytes_h"] = inbound["bytes"].map(fmt_bytes)
            st.dataframe(inbound, width="stretch", hide_index=True)


# --------------------------- Tab: Report ---------------------------

def build_report(filters: dict) -> str:
    sig = filters["sig"]
    where = build_where(filters)
    hcache = hosts_cache(hosts_sig())
    ip_meta = enrich.load_ip_meta()
    lines: list[str] = []
    a = lines.append

    a(f"# Netflow summary")
    a(f"_Window: {filters['t0']:%Y-%m-%d %H:%M} → {filters['t1']:%Y-%m-%d %H:%M}_")
    a(f"_LAN: {filters['cfg'].get('lan_subnet', '?')}  •  WAN: {filters['cfg'].get('wan_ip', '?')}_")
    a("")

    totals = run_query(sig, f"""
        select count(*) flows, sum(packets) packets, sum(bytes) bytes,
               count(distinct lan_host) hosts
        from read_parquet('{PARQUET}') where {where}
    """).iloc[0]
    a(f"**Volume**: {int(totals['flows']):,} flows • {int(totals['packets']):,} packets • "
       f"{fmt_bytes(float(totals['bytes']))} • {int(totals['hosts'])} LAN hosts")
    a("")

    a("## Top LAN talkers")
    h = run_query(sig, f"""
        select lan_host, count(*) flows, sum(bytes) bytes
        from read_parquet('{PARQUET}') where {where} and lan_host is not null
        group by 1 order by bytes desc limit 10
    """)
    a("| Host | Flows | Bytes |")
    a("|---|---:|---:|")
    for _, r in h.iterrows():
        a(f"| {host_label(r['lan_host'], hcache)} | {int(r['flows']):,} | {fmt_bytes(float(r['bytes']))} |")
    a("")

    a("## Top external destinations")
    wan = filters["cfg"].get("wan_ip", "")
    wclause = f" and dstAddr <> '{wan}'" if wan else ""
    d = run_query(sig, f"""
        select dstAddr ip, count(*) flows, sum(bytes) bytes
        from read_parquet('{PARQUET}') where {where} and dst_role='ext'{wclause}
        group by 1 order by bytes desc limit 10
    """)
    a("| IP | Country | Org | Flows | Bytes |")
    a("|---|---|---|---:|---:|")
    for _, r in d.iterrows():
        m = ip_meta.get(r["ip"]) or {}
        a(f"| {r['ip']} | {m.get('country', '')} | {m.get('org', '')} | "
           f"{int(r['flows']):,} | {fmt_bytes(float(r['bytes']))} |")
    a("")

    # Threat intel
    ips = run_query(sig, f"""
        select distinct dstAddr ip from read_parquet('{PARQUET}') where {where} and dst_role='ext'
    """)["ip"].tolist()
    hits = threatintel.match(ips)
    a(f"## Threat-intel hits  ({len(hits)})")
    if not hits:
        a("_None._")
    else:
        a("| IP | Feeds |")
        a("|---|---|")
        for ip, feeds in hits.items():
            a(f"| {ip} | {', '.join(feeds)} |")
    a("")

    # Beacons
    beacons = analysis.beacon_candidates(PARQUET, where=where, min_flows=10, max_cv=0.3)
    a(f"## Beacon candidates  ({len(beacons)})")
    if beacons.empty:
        a("_None matching defaults._")
    else:
        a("| Host | Peer | Flows | Mean interval (s) | CV |")
        a("|---|---|---:|---:|---:|")
        for _, r in beacons.head(15).iterrows():
            a(f"| {host_label(r['lan_host'], hcache)} | {r['dst']} | {int(r['flows'])} | "
               f"{r['mean_interval_s']} | {r['cv']} |")
    a("")

    # New IPs
    feed = analysis.new_ip_feed(PARQUET, window_start=filters["t1"], lookback_days=1)
    a(f"## New external IPs (last 24h before window end)  ({len(feed)})")
    if feed.empty:
        a("_None._")
    else:
        a("| First seen | IP | Country | Host | Bytes |")
        a("|---|---|---|---|---:|")
        for _, r in feed.head(20).iterrows():
            m = ip_meta.get(r["ip"]) or {}
            host = host_label(r["lan_host"], hcache) if r["lan_host"] else ""
            a(f"| {r['first_seen']:%Y-%m-%d %H:%M} | {r['ip']} | {m.get('country', '')} | {host} | "
               f"{fmt_bytes(float(r['bytes']))} |")
    a("")
    return "\n".join(lines)


def tab_report(filters: dict) -> None:
    st.subheader("Daily / window summary")
    st.caption("Generates a Markdown report covering the current filter window.")
    if st.button("📝 Generate report", key="_gen_report"):
        st.session_state["_report_md"] = build_report(filters)
    md = st.session_state.get("_report_md")
    if md:
        st.download_button("⬇ Download .md", data=md.encode("utf-8"),
                            file_name=f"netflow_report_{filters['t1']:%Y%m%d_%H%M}.md",
                            mime="text/markdown")
        st.markdown(md)


# --------------------------- Main ---------------------------

def render_alerts_banner(filters: dict) -> None:
    """Sticky banner at the top of every page: shows watchlist activity + TI hits."""
    sig = filters["sig"]
    where = build_where(filters)
    ip_meta = enrich.load_ip_meta()

    # Watchlist alerts
    try:
        wl_alerts = watchlist.banner_alerts(PARQUET, where, ip_meta=ip_meta)
    except Exception:
        wl_alerts = []

    # TI hits in window
    ti_hits: dict[str, list[str]] = {}
    try:
        ips = run_query(sig, f"""
            select distinct dstAddr ip from read_parquet('{PARQUET}') where {where} and dst_role='ext'
        """)["ip"].tolist()
        if ips:
            ti_hits = threatintel.match(ips)
    except Exception:
        pass

    if not wl_alerts and not ti_hits:
        return

    with st.container(border=True):
        cols = st.columns([6, 1])
        with cols[0]:
            if ti_hits:
                feeds_per_ip = "; ".join(f"`{ip}` → {', '.join(f)}" for ip, f in list(ti_hits.items())[:6])
                more = f" (+{len(ti_hits) - 6} more)" if len(ti_hits) > 6 else ""
                st.error(f"⚠️ **Threat-intel hits ({len(ti_hits)})**: {feeds_per_ip}{more}")
            if wl_alerts:
                names = ", ".join(f"`{a['type']}:{a['value']}`" for a in wl_alerts[:6])
                more = f" (+{len(wl_alerts) - 6} more)" if len(wl_alerts) > 6 else ""
                st.warning(f"🔔 **Watchlist activity ({len(wl_alerts)})**: {names}{more} — see *Watchlist* tab")
        with cols[1]:
            if wl_alerts and st.button("Acknowledge", key="_ack_alerts", width="stretch"):
                watchlist.acknowledge_all(PARQUET, where, ip_meta=ip_meta)
                st.rerun()


# --------------------------- Tab: Watchlist ---------------------------

def tab_watchlist(filters: dict) -> None:
    sig = filters["sig"]
    where = build_where(filters)
    ip_meta = enrich.load_ip_meta()
    hcache = hosts_cache(hosts_sig())

    st.subheader("Add to watchlist")
    with st.form("_wl_add", clear_on_submit=True):
        c1, c2, c3, c4 = st.columns([1, 2, 3, 1])
        type_ = c1.selectbox("Type", watchlist.VALID_TYPES, key="_wl_type")
        value = c2.text_input("Value", key="_wl_value",
                                placeholder="e.g. 8.8.8.8 / 192.168.88.246 / RU / 6667 / Cloudflare")
        note = c3.text_input("Note (optional)", key="_wl_note")
        submitted = c4.form_submit_button("Add", width="stretch")
        if submitted and value.strip():
            watchlist.add(type_, value.strip(), note.strip())
            st.success(f"Added {type_}:{value}")
            st.rerun()

    items = watchlist.load()
    if not items:
        st.info("Watchlist is empty.  Add IPs / devices / countries / ports / orgs above.")
        return

    st.subheader("Current entries + window activity")
    act = watchlist.activity(PARQUET, where, ip_meta=ip_meta)
    if not act.empty:
        act["host_label"] = act["value"].map(lambda v: host_label(v, hcache) if v in hcache else "")
        act["bytes_h"] = act["bytes"].map(fmt_bytes)
        display = act[["type", "value", "host_label", "note", "flows", "bytes_h", "last_seen", "peers"]].rename(
            columns={"bytes_h": "bytes"})
        st.dataframe(display, width="stretch", hide_index=True)
        df_download(display, "watchlist_activity.csv", "dl_wl_act")

    st.divider()
    st.subheader("Remove entries")
    for entry in items:
        cols = st.columns([1, 2, 4, 1])
        cols[0].write(f"**{entry['type']}**")
        cols[1].write(f"`{entry['value']}`")
        cols[2].write(entry.get("note", ""))
        if cols[3].button("Remove", key=f"_wl_rm_{entry['type']}_{entry['value']}"):
            watchlist.remove(entry["type"], entry["value"])
            st.rerun()


def main() -> None:
    init_state_from_url()
    filters = sidebar()
    render_alerts_banner(filters)
    tabs = st.tabs(["📊 Overview", "🏆 Top Talkers", "💻 Per-Device",
                    "🔁 Patterns", "⚠️ Threats", "🔖 Watchlist", "📝 Report"])
    with tabs[0]: tab_overview(filters)
    with tabs[1]: tab_top_talkers(filters)
    with tabs[2]: tab_per_device(filters)
    with tabs[3]: tab_patterns(filters)
    with tabs[4]: tab_threats(filters)
    with tabs[5]: tab_watchlist(filters)
    with tabs[6]: tab_report(filters)


if __name__ == "__main__":
    main()
