#!/usr/bin/env python3
"""Parse nfcapd files in the data directory into a cached Parquet store.

Incremental: tracks file mtime+size in cache/manifest.json so re-runs only
parse new/changed files. Run with `--force` to reparse everything.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from io import StringIO
from pathlib import Path

import pandas as pd

DATA_DIR = Path(__file__).resolve().parent
CACHE_DIR = DATA_DIR / "cache"
PARQUET_PATH = CACHE_DIR / "flows.parquet"
MANIFEST_PATH = CACHE_DIR / "manifest.json"
CONFIG_PATH = CACHE_DIR / "config.json"

PROTO_NAMES = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6",
    47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}


# --------------------------- LAN/WAN classification ---------------------------

def is_rfc1918(ip: str) -> bool:
    if not isinstance(ip, str):
        return False
    if ip.startswith("10."):
        return True
    if ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".", 2)[1]) <= 31
        except (ValueError, IndexError):
            return False
    return False


def is_loopback(ip: str) -> bool:
    return isinstance(ip, str) and ip.startswith("127.")


def is_multicast(ip: str) -> bool:
    if not isinstance(ip, str):
        return False
    try:
        first = int(ip.split(".", 1)[0])
    except (ValueError, IndexError):
        return False
    return 224 <= first <= 239


def detect_lan_wan(df: pd.DataFrame) -> tuple[str, str]:
    """Heuristic: LAN = most-common /24 in RFC1918 space; WAN = most-common public IP."""
    ips = pd.concat([df["srcAddr"], df["dstAddr"]], ignore_index=True).dropna().astype(str)
    if ips.empty:
        return "192.168.88.0/24", ""
    priv_mask = ips.map(is_rfc1918)
    priv = ips[priv_mask]
    if not priv.empty:
        priv24 = priv.str.rsplit(".", n=1).str[0] + ".0/24"
        lan_subnet = priv24.value_counts().idxmax()
    else:
        lan_subnet = "192.168.88.0/24"
    counts = ips.value_counts()
    pub_idx = [i for i in counts.index if not is_rfc1918(i) and not is_loopback(i) and not is_multicast(i)]
    wan_ip = pub_idx[0] if pub_idx else ""
    return lan_subnet, wan_ip


def classify_role(ip: str, lan_prefix: str, wan_ip: str) -> str:
    if not isinstance(ip, str):
        return "other"
    if ip == wan_ip:
        return "wan"
    if lan_prefix and ip.startswith(lan_prefix):
        return "lan"
    if is_rfc1918(ip):
        return "lan_other"
    if is_loopback(ip):
        return "loopback"
    if is_multicast(ip):
        return "multicast"
    return "ext"


# --------------------------- parsing ---------------------------

def parse_one(path_str: str) -> pd.DataFrame:
    """Run nfdump on one nfcapd file; return a DataFrame (empty on failure)."""
    try:
        result = subprocess.run(
            ["nfdump", "-r", path_str, "-o", "csv", "-q"],
            capture_output=True, text=True, check=False, timeout=60,
        )
    except subprocess.TimeoutExpired:
        return pd.DataFrame()
    if result.returncode != 0 or not result.stdout:
        return pd.DataFrame()
    # The CSV output may have a trailing "Summary" or "No matched flows" line.
    lines = [ln for ln in result.stdout.splitlines()
             if ln and not ln.startswith("Summary") and not ln.startswith("No matched")]
    if len(lines) < 2:
        return pd.DataFrame()
    try:
        df = pd.read_csv(StringIO("\n".join(lines)))
    except Exception:
        return pd.DataFrame()
    if df.empty or "firstSeen" not in df.columns:
        return pd.DataFrame()
    df["firstSeen"] = pd.to_datetime(df["firstSeen"], errors="coerce")
    df = df.dropna(subset=["firstSeen"])
    for col in ("srcPort", "dstPort", "packets", "bytes", "flows", "proto"):
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype("int64")
    if "duration" in df.columns:
        df["duration"] = pd.to_numeric(df["duration"], errors="coerce").fillna(0.0)
    for col in ("srcAddr", "dstAddr"):
        if col in df.columns:
            df[col] = df[col].astype(str)
    return df


# --------------------------- manifest ---------------------------

def file_key(p: Path) -> str:
    st = p.stat()
    return f"{int(st.st_mtime)}:{st.st_size}"


def load_manifest() -> dict:
    if MANIFEST_PATH.exists():
        try:
            return json.loads(MANIFEST_PATH.read_text())
        except Exception:
            return {}
    return {}


def save_manifest(manifest: dict) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2))


def load_config() -> dict:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception:
            return {}
    return {}


def save_config(cfg: dict) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2))


def discover_files() -> list[Path]:
    return sorted(p for p in DATA_DIR.glob("nfcapd.*")
                  if not p.name.startswith("nfcapd.current"))


# --------------------------- enrichment ---------------------------

def add_basic_columns(df: pd.DataFrame, lan_subnet: str, wan_ip: str) -> pd.DataFrame:
    """Add proto_name, direction, src/dst roles, time buckets."""
    if df.empty:
        return df
    lan_prefix = lan_subnet.rsplit(".", 1)[0] + "." if lan_subnet else ""
    df["proto_name"] = df["proto"].map(PROTO_NAMES).fillna("OTHER").astype("category")
    df["src_role"] = df["srcAddr"].map(lambda ip: classify_role(ip, lan_prefix, wan_ip)).astype("category")
    df["dst_role"] = df["dstAddr"].map(lambda ip: classify_role(ip, lan_prefix, wan_ip)).astype("category")
    df["direction"] = (df["src_role"].astype(str) + "→" + df["dst_role"].astype(str)).astype("category")
    df["bytes_per_pkt"] = (df["bytes"] / df["packets"].clip(lower=1)).round(1)
    df["minute"] = df["firstSeen"].dt.floor("1min")
    df["hour"] = df["firstSeen"].dt.floor("1h")
    df["date"] = df["firstSeen"].dt.date.astype(str)
    # Most flows have one LAN side (either src or dst). Pick the LAN host if any
    # so per-device analysis is trivial. Use the WAN IP for NAT replies.
    def _lan_host(row):
        s, d = row["srcAddr"], row["dstAddr"]
        if isinstance(s, str) and s.startswith(lan_prefix):
            return s
        if isinstance(d, str) and d.startswith(lan_prefix):
            return d
        return None
    df["lan_host"] = df.apply(_lan_host, axis=1)
    return df


# --------------------------- orchestration ---------------------------

def ingest(force: bool = False, verbose: bool = True,
            auto_enrich: bool = True, enrich_top_n: int = 200) -> dict:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    all_files = discover_files()
    if not all_files:
        return {"error": "no nfcapd files found in " + str(DATA_DIR), "total_files": 0}

    manifest = {} if force else load_manifest()
    to_parse = [p for p in all_files if manifest.get(p.name) != file_key(p)]
    if not to_parse and PARQUET_PATH.exists():
        return {"new_files": 0, "total_files": len(all_files), "rows": _row_count(), "skipped": True}

    if verbose:
        print(f"[ingest] parsing {len(to_parse)}/{len(all_files)} files...", file=sys.stderr)
    t0 = time.time()
    frames: list[pd.DataFrame] = []
    workers = min(os.cpu_count() or 2, 8)
    with ProcessPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(parse_one, str(p)): p for p in to_parse}
        done = 0
        for fut in as_completed(futures):
            p = futures[fut]
            try:
                df = fut.result()
            except Exception as e:
                print(f"[ingest] failed {p.name}: {e}", file=sys.stderr)
                df = pd.DataFrame()
            if not df.empty:
                frames.append(df)
            manifest[p.name] = file_key(p)
            done += 1
            if verbose and (done % 50 == 0 or done == len(to_parse)):
                print(f"[ingest] {done}/{len(to_parse)}", file=sys.stderr)

    new_df = pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()

    # Merge with existing data on incremental run
    if PARQUET_PATH.exists() and not force:
        try:
            existing = pd.read_parquet(PARQUET_PATH)
            # Strip enrichment cols so we recompute them with fresh LAN/WAN inference
            keep = [c for c in existing.columns if c in
                    ("firstSeen", "duration", "proto", "srcAddr", "srcPort",
                     "dstAddr", "dstPort", "packets", "bytes", "flows")]
            existing = existing[keep]
            combined = pd.concat([existing, new_df], ignore_index=True) if not new_df.empty else existing
        except Exception as e:
            print(f"[ingest] could not read existing parquet, rebuilding: {e}", file=sys.stderr)
            combined = new_df
    else:
        combined = new_df

    if combined.empty:
        return {"new_files": len(to_parse), "total_files": len(all_files), "rows": 0}

    # Deduplicate (in case of overlapping ingests)
    combined = combined.drop_duplicates(
        subset=["firstSeen", "proto", "srcAddr", "srcPort", "dstAddr", "dstPort", "packets", "bytes"],
        keep="first",
    ).reset_index(drop=True)

    cfg = load_config()
    lan_subnet, wan_ip = detect_lan_wan(combined)
    cfg.setdefault("lan_subnet", lan_subnet)
    cfg.setdefault("wan_ip", wan_ip)
    save_config(cfg)

    combined = add_basic_columns(combined, cfg["lan_subnet"], cfg["wan_ip"])
    combined.to_parquet(PARQUET_PATH, index=False)
    save_manifest(manifest)
    dt = time.time() - t0
    if verbose:
        print(f"[ingest] wrote {len(combined):,} rows in {dt:.1f}s (LAN {cfg['lan_subnet']}, WAN {cfg['wan_ip']})",
              file=sys.stderr)

    # Post-ingest enrichment (best-effort; never fails the ingest itself)
    enriched = 0
    first_seen_count = 0
    try:
        import analysis
        first_seen = analysis.build_first_seen(PARQUET_PATH)
        first_seen_count = len(first_seen)
    except Exception as e:
        if verbose:
            print(f"[ingest] first_seen build failed: {e}", file=sys.stderr)

    if auto_enrich:
        try:
            import enrich as _enrich
            top_ips = (combined[combined["dst_role"] == "ext"]
                       .groupby("dstAddr")["bytes"].sum()
                       .sort_values(ascending=False)
                       .head(enrich_top_n).index.tolist())
            cache = _enrich.load_ip_meta()
            missing = [ip for ip in top_ips if ip not in cache]
            if missing:
                if verbose:
                    print(f"[ingest] enriching {len(missing)} new external IPs...", file=sys.stderr)
                _enrich.enrich_ips(missing)
                enriched = len(missing)
        except Exception as e:
            if verbose:
                print(f"[ingest] auto-enrich failed: {e}", file=sys.stderr)

    # Per-device personality profiles (cheap; pulls latest ip_meta)
    profiles_built = 0
    try:
        import analysis as _a
        import enrich as _enrich
        profiles = _a.build_device_profiles(PARQUET_PATH, ip_meta=_enrich.load_ip_meta())
        profiles_built = len(profiles)
    except Exception as e:
        if verbose:
            print(f"[ingest] device-profile build failed: {e}", file=sys.stderr)

    return {
        "new_files": len(to_parse),
        "total_files": len(all_files),
        "rows": len(combined),
        "elapsed_s": round(dt, 2),
        "lan_subnet": cfg["lan_subnet"],
        "wan_ip": cfg["wan_ip"],
        "first_seen_tracked": first_seen_count,
        "auto_enriched": enriched,
        "device_profiles": profiles_built,
    }


def _row_count() -> int:
    if not PARQUET_PATH.exists():
        return 0
    try:
        import duckdb
        return duckdb.sql(f"select count(*) from read_parquet('{PARQUET_PATH}')").fetchone()[0]
    except Exception:
        return -1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="Reparse all files")
    args = ap.parse_args()
    stats = ingest(force=args.force)
    print(json.dumps(stats, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
