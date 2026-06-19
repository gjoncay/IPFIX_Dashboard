# netflow-data

An interactive network-traffic dashboard for home/SOHO routers that export
NetFlow/IPFIX records. It parses `nfcapd` capture files into a fast columnar
store, enriches external IPs with GeoIP/ASN/threat-intel data, and surfaces
the result as a [Streamlit](https://streamlit.io) app with traffic analytics,
per-device profiling, and basic threat detection.

Built around a MikroTik hAP ax3 capture, but works with any NetFlow source that
`nfdump` can read.

## Features

- **Overview** — totals, time-series, and protocol/direction breakdowns.
- **Top Talkers** — busiest source/destination IPs, ports, and external destinations.
- **Per-Device** — pick a LAN host for its timeline, peers, ports, and a 7-day hour-of-day baseline (with z-scores for anomalies).
- **Patterns** — hour-of-day × day-of-week heatmaps and Sankey diagrams (LAN host → country / org / service).
- **Threats** — GeoIP/ASN enrichment, threat-intel feed matches, a "new external IP" feed, beacon detection (low inter-arrival CV → C2/telemetry signature), and per-device profile deviations.
- **Report** — generate a daily Markdown summary.
- **Watchlist** — pin IPs, devices, countries, ports, or orgs and get banner alerts when they show fresh activity.

## How it works

```
nfcapd.* files  ──nfdump──▶  ingest.py  ──▶  cache/flows.parquet  ──▶  app.py (Streamlit + DuckDB)
                                                     ▲
                          enrich.py / threatintel.py / hosts.py / analysis.py
                          (GeoIP, threat feeds, device naming, derived analytics)
```

| File | Responsibility |
| --- | --- |
| `ingest.py` | Parse `nfcapd.*` files via `nfdump`, classify LAN/WAN roles, write an incremental Parquet store (tracked in `cache/manifest.json`). |
| `app.py` | The Streamlit dashboard. Queries the Parquet store with DuckDB; filters are mirrored to the URL for shareable links. |
| `analysis.py` | Heavier derived analytics: first-seen tracking, beacon detection, baselines, heatmaps, device profiles, Sankey edges. |
| `enrich.py` | Lazy GeoIP/ASN lookups (ip-api.com batch) and reverse DNS, cached to disk. |
| `threatintel.py` | Downloads & matches against threat feeds: Tor exits, Spamhaus DROP, Feodo, CINS, ThreatFox, plus optional GreyNoise / AbuseIPDB. |
| `hosts.py` | Names LAN hosts via manual aliases, mDNS/Bonjour, ARP+OUI vendor lookup, and reverse DNS. |
| `watchlist.py` | Persistent watchlist of pinned entities with activity tracking and alerts. |

All derived state lives under `cache/` (the Parquet store, JSON caches, and
downloaded threat feeds). Network calls (GeoIP, DNS, threat feeds) are
**opt-in** — triggered by ingest's auto-enrich step or by buttons in the UI —
so the app never reaches out unexpectedly.

## Requirements

- Python 3.13 (a `.venv/` is included in this checkout)
- [`nfdump`](https://github.com/phaag/nfdump) on `PATH` (used to parse `nfcapd` files)
- Python packages in `requirements.txt`: `streamlit`, `duckdb`, `pandas`, `plotly`, `requests`, `streamlit-autorefresh`, `zeroconf`, `mac-vendor-lookup`

## Setup

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

Drop your `nfcapd.*` capture files into this directory (the project root is the
data directory).

## Usage

The easiest path — run an incremental ingest, then launch the dashboard:

```bash
./run.sh
```

Or run the steps individually:

```bash
# Parse new/changed nfcapd files into cache/flows.parquet
./.venv/bin/python ingest.py          # add --force to reparse everything

# Launch the dashboard
./.venv/bin/streamlit run app.py
```

Ingest is incremental: it records each file's mtime+size in
`cache/manifest.json` and only reparses what changed. After parsing it
auto-enriches the top external destinations and rebuilds per-device profiles
(both best-effort — they never fail the ingest).

## Optional API keys

Some threat-intel sources support an API key via environment variable for
higher rate limits / additional coverage:

```bash
export GREYNOISE_KEY=...   # GreyNoise Community (works without a key, rate-limited)
export ABUSEIPDB_KEY=...   # AbuseIPDB (required to enable that lookup)
```

## Notes

- LAN/WAN classification is heuristic: the most common RFC1918 `/24` is treated
  as the LAN and the most common public IP as the WAN address. The inferred
  values are stored in `cache/config.json` and can be edited there.
- mDNS scanning and ARP-based vendor lookup (`hosts.py`) assume a Linux host on
  the same L2 segment as the devices being named (`ip neigh`).
</content>
</invoke>
