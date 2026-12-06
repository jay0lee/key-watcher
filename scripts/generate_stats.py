#!/usr/bin/env python3
"""Compile key & certificate statistics and track longitudinal changes over time.

Reads `endpoints.toml` and all parsed key/certificate artifacts under `keys/`,
computes deterministic distributions across key types (RSA, ECC, EdDSA, XDH,
PQM, etc.), key sizes/curves, X.509 certificate validity windows, signature
algorithms, sectors (Commercial vs US Gov vs US Mil), and vendors, and writes:

  - stats/current.json   — full structured snapshot (deterministic)
  - stats/history.jsonl  — append-only time-series snapshots on distribution changes
  - stats/history.csv    — tabular time-series metrics for plotting / spreadsheets
  - stats/SUMMARY.md     — human-readable Markdown report & longitudinal trend table
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import hashlib
import io
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import fetch_keys  # noqa: E402


VALIDITY_BUCKETS: list[tuple[str, float, float]] = [
    ("<= 30 days", 0.0, 30.0),
    ("31 - 90 days", 30.0, 90.0),
    ("91 - 365 days (<= 1 yr)", 90.0, 365.25),
    ("1 - 3 years", 365.25, 365.25 * 3),
    ("3 - 7 years", 365.25 * 3, 365.25 * 7),
    ("7 - 15 years", 365.25 * 7, 365.25 * 15),
    ("> 15 years", 365.25 * 15, float("inf")),
]

SECTOR_LABELS: dict[str, str] = {
    "commercial": "Commercial / Cloud / AI",
    "us_gov": "US Government (.gov)",
    "us_mil": "US Military / DoD (.mil)",
    "intl_gov": "International Gov & Research",
}

CSV_COLUMNS: list[str] = [
    "timestamp",
    "endpoints",
    "total_artifacts",
    "unique_spki_keys",
    "certificates",
    "jwk_keys",
    "pem_public_keys",
    "rsa_count",
    "rsa_pct",
    "ecc_count",
    "ecc_pct",
    "eddsa_count",
    "eddsa_pct",
    "xdh_count",
    "xdh_pct",
    "pqm_count",
    "pqm_pct",
    "rsa_2048",
    "rsa_3072",
    "rsa_4096",
    "ecc_256",
    "ecc_384",
    "ecc_521",
    "ed25519",
    "cert_validity_median_days",
    "leaf_validity_median_days",
    "ca_validity_median_days",
    "stats_sha256",
]


def normalize_key_family(raw_key_type: str) -> str:
    low = raw_key_type.lower().strip()
    if low.startswith("rsa"):
        return "rsa"
    if low.startswith("ecc") or low == "ec":
        return "ecc"
    if low.startswith("eddsa"):
        return "eddsa"
    if low.startswith("xdh"):
        return "xdh"
    if low.startswith("pqm"):
        return "pqm"
    if low.startswith("dsa"):
        return "dsa"
    return low or "unknown"


def parse_pem_headers(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith("#"):
            break
        body = line.removeprefix("#").strip()
        if ":" in body:
            k, v = body.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def parse_iso_utc(val: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(val.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=dt.timezone.utc
        )
    except Exception:
        return None


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 2)
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)
    return round(val, 2)


def summarize_durations(days_list: list[float]) -> dict[str, Any]:
    if not days_list:
        return {
            "count": 0,
            "min_days": None,
            "p10_days": None,
            "p25_days": None,
            "median_days": None,
            "mean_days": None,
            "p75_days": None,
            "p90_days": None,
            "max_days": None,
        }
    s = sorted(days_list)
    return {
        "count": len(s),
        "min_days": round(s[0], 2),
        "p10_days": percentile(s, 10),
        "p25_days": percentile(s, 25),
        "median_days": round(statistics.median(s), 2),
        "mean_days": round(statistics.fmean(s), 2),
        "p75_days": percentile(s, 75),
        "p90_days": percentile(s, 90),
        "max_days": round(s[-1], 2),
    }


def bucketize_validity(days_list: list[float]) -> dict[str, dict[str, Any]]:
    total = len(days_list)
    out: dict[str, dict[str, Any]] = {}
    for label, lo, hi in VALIDITY_BUCKETS:
        if lo == 0.0:
            cnt = sum(1 for d in days_list if lo <= d <= hi)
        else:
            cnt = sum(1 for d in days_list if lo < d <= hi)
        pct = round((cnt / total) * 100.0, 2) if total else 0.0
        out[label] = {"count": cnt, "pct": pct}
    return out


def inspect_artifact(path: Path, endpoint: fetch_keys.Endpoint) -> dict[str, Any]:
    """Extract normalized statistical attributes from a single `.crt.pem`, `.pub.pem`, or `.jwk.json`."""
    content = path.read_text(encoding="utf-8")
    name = path.name

    record: dict[str, Any] = {
        "vendor": endpoint.vendor,
        "sector": endpoint.sector,
        "endpoint_url": endpoint.url,
        "filename": name,
        "artifact_kind": "unknown",
        "key_type_raw": "unknown",
        "key_family": "unknown",
        "key_size": "unknown",
        "spki_sha256": None,
        "is_certificate": False,
        "is_ca": None,
        "self_signed": None,
        "sig_alg": None,
        "validity_days": None,
        "not_before_year": None,
        "not_after_year": None,
        "jwk_alg": None,
        "jwk_use": None,
    }

    if name.endswith(".crt.pem"):
        hdr = parse_pem_headers(content)
        kt = hdr.get("Key Type", "unknown")
        ks = hdr.get("Key Size", "unknown")
        record["artifact_kind"] = "x509_certificate"
        record["is_certificate"] = True
        record["key_type_raw"] = kt
        record["key_family"] = normalize_key_family(kt)
        record["key_size"] = ks
        spki = hdr.get("SPKI SHA-256")
        if spki and spki != "<unavailable>":
            record["spki_sha256"] = spki
        if "Is CA" in hdr:
            record["is_ca"] = hdr["Is CA"].lower() == "true"
        if "Self-Signed" in hdr:
            record["self_signed"] = hdr["Self-Signed"].lower() == "true"
        if "Signature Algorithm" in hdr:
            record["sig_alg"] = hdr["Signature Algorithm"].split(" (")[0].strip()

        nb = parse_iso_utc(hdr.get("Not Before", ""))
        na = parse_iso_utc(hdr.get("Not After", ""))
        if nb and na:
            record["validity_days"] = max(0.0, (na - nb).total_seconds() / 86400.0)
            record["not_before_year"] = str(nb.year)
            record["not_after_year"] = str(na.year)
        return record

    if name.endswith(".pub.pem"):
        hdr = parse_pem_headers(content)
        kt = hdr.get("Key Type", "unknown")
        ks = hdr.get("Key Size", "unknown")
        record["artifact_kind"] = "pem_public_key"
        record["key_type_raw"] = kt
        record["key_family"] = normalize_key_family(kt)
        record["key_size"] = ks
        record["spki_sha256"] = hdr.get("SPKI SHA-256")
        return record

    if name.endswith(".jwk.json"):
        obj = json.loads(content)
        kw = obj.get("_key_watcher") if isinstance(obj.get("_key_watcher"), dict) else {}
        if kw.get("key_type") and kw.get("key_size"):
            kt = str(kw["key_type"])
            ks = str(kw["key_size"])
            spki = kw.get("spki_sha256")
        else:
            kt, ks, spki = fetch_keys.describe_jwk_public_key(obj)
        record["artifact_kind"] = "jwk_public_key"
        record["key_type_raw"] = kt
        record["key_family"] = normalize_key_family(kt)
        record["key_size"] = ks
        record["spki_sha256"] = spki
        if isinstance(obj.get("alg"), str):
            record["jwk_alg"] = obj["alg"]
        if isinstance(obj.get("use"), str):
            record["jwk_use"] = obj["use"]
        return record

    return record


def counter_with_pct(counter: collections.Counter[str], total: int) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for k, cnt in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])):
        pct = round((cnt / total) * 100.0, 2) if total else 0.0
        out[k] = {"count": cnt, "pct": pct}
    return out


def compile_statistics(config_path: Path, keys_dir: Path) -> dict[str, Any]:
    endpoints = fetch_keys.load_endpoints(config_path)
    records: list[dict[str, Any]] = []
    populated_endpoints = 0

    for ep in endpoints:
        ep_dir = keys_dir / ep.rel_path
        if not ep_dir.is_dir():
            continue
        files = sorted(p for p in ep_dir.iterdir() if p.is_file())
        if files:
            populated_endpoints += 1
        for fpath in files:
            records.append(inspect_artifact(fpath, ep))

    total = len(records)
    unique_spkis = {r["spki_sha256"] for r in records if r["spki_sha256"]}

    artifact_Counter: collections.Counter[str] = collections.Counter()
    family_counter: collections.Counter[str] = collections.Counter()
    type_size_counter: collections.Counter[str] = collections.Counter()
    jwk_alg_counter: collections.Counter[str] = collections.Counter()
    sig_alg_counter: collections.Counter[str] = collections.Counter()
    nb_year_counter: collections.Counter[str] = collections.Counter()
    na_year_counter: collections.Counter[str] = collections.Counter()

    all_cert_days: list[float] = []
    leaf_cert_days: list[float] = []
    ca_cert_days: list[float] = []
    ca_counts: collections.Counter[str] = collections.Counter()
    self_signed_counts: collections.Counter[str] = collections.Counter()

    sector_records: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    vendor_records: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    vendor_endpoints: dict[str, int] = collections.Counter()
    sector_endpoints: dict[str, int] = collections.Counter()

    for ep in endpoints:
        vendor_endpoints[ep.vendor] += 1
        sector_endpoints[ep.sector] += 1

    for r in records:
        artifact_Counter[r["artifact_kind"]] += 1
        family_counter[r["key_family"]] += 1
        combo = f"{r['key_type_raw']} | {r['key_size']}"
        type_size_counter[combo] += 1

        if r["jwk_alg"]:
            jwk_alg_counter[r["jwk_alg"]] += 1

        if r["is_certificate"]:
            if r["is_ca"] is True:
                ca_counts["ca"] += 1
            elif r["is_ca"] is False:
                ca_counts["leaf"] += 1
            else:
                ca_counts["unspecified"] += 1

            if r["self_signed"] is True:
                self_signed_counts["self_signed"] += 1
            elif r["self_signed"] is False:
                self_signed_counts["ca_issued"] += 1

            if r["sig_alg"]:
                sig_alg_counter[r["sig_alg"]] += 1
            if r["not_before_year"]:
                nb_year_counter[r["not_before_year"]] += 1
            if r["not_after_year"]:
                na_year_counter[r["not_after_year"]] += 1

            if r["validity_days"] is not None:
                d = float(r["validity_days"])
                all_cert_days.append(d)
                if r["is_ca"] is True:
                    ca_cert_days.append(d)
                elif r["is_ca"] is False:
                    leaf_cert_days.append(d)

        sector_records[r["sector"]].append(r)
        vendor_records[r["vendor"]].append(r)

    total_certs = sum(1 for r in records if r["is_certificate"])

    by_sector: dict[str, Any] = {}
    for sec_key in ("commercial", "us_gov", "us_mil", "intl_gov"):
        s_recs = sector_records.get(sec_key, [])
        s_fams = collections.Counter(r["key_family"] for r in s_recs)
        s_sizes = collections.Counter(f"{r['key_type_raw']} | {r['key_size']}" for r in s_recs)
        s_days = [float(r["validity_days"]) for r in s_recs if r["validity_days"] is not None]
        by_sector[sec_key] = {
            "label": SECTOR_LABELS.get(sec_key, sec_key),
            "configured_endpoints": sector_endpoints.get(sec_key, 0),
            "total_artifacts": len(s_recs),
            "certificates": sum(1 for r in s_recs if r["is_certificate"]),
            "key_families": counter_with_pct(s_fams, len(s_recs)),
            "key_type_and_size": counter_with_pct(s_sizes, len(s_recs)),
            "certificate_validity_days": summarize_durations(s_days),
        }

    by_vendor: dict[str, Any] = {}
    for vendor in sorted(vendor_endpoints.keys()):
        v_recs = vendor_records.get(vendor, [])
        v_fams = collections.Counter(r["key_family"] for r in v_recs)
        v_sizes = collections.Counter(f"{r['key_type_raw']} | {r['key_size']}" for r in v_recs)
        v_days = [float(r["validity_days"]) for r in v_recs if r["validity_days"] is not None]
        by_vendor[vendor] = {
            "endpoints": vendor_endpoints[vendor],
            "total_artifacts": len(v_recs),
            "certificates": sum(1 for r in v_recs if r["is_certificate"]),
            "key_families": dict(sorted(v_fams.items())),
            "top_key_sizes": [k for k, _ in v_sizes.most_common(3)],
            "median_cert_validity_days": round(statistics.median(v_days), 2) if v_days else None,
        }

    return {
        "overview": {
            "configured_endpoints": len(endpoints),
            "populated_endpoints": populated_endpoints,
            "vendors_count": len(vendor_endpoints),
            "total_artifacts": total,
            "unique_spki_keys": len(unique_spkis),
            "artifact_kinds": counter_with_pct(artifact_Counter, total),
        },
        "key_families": counter_with_pct(family_counter, total),
        "key_type_and_size": counter_with_pct(type_size_counter, total),
        "jwk_algorithms": counter_with_pct(
            jwk_alg_counter,
            sum(jwk_alg_counter.values()),
        ),
        "certificates": {
            "total_certificates": total_certs,
            "role_breakdown": dict(sorted(ca_counts.items())),
            "issuer_breakdown": dict(sorted(self_signed_counts.items())),
            "signature_algorithms": counter_with_pct(sig_alg_counter, total_certs),
            "validity_windows": {
                "all_certificates": summarize_durations(all_cert_days),
                "leaf_certificates": summarize_durations(leaf_cert_days),
                "ca_certificates": summarize_durations(ca_cert_days),
                "duration_buckets": bucketize_validity(all_cert_days),
            },
            "not_before_by_year": dict(sorted(nb_year_counter.items())),
            "not_after_by_year": dict(sorted(na_year_counter.items())),
        },
        "by_sector": by_sector,
        "by_vendor": by_vendor,
    }


def _combo_count(type_size_map: dict[str, dict[str, Any]], prefix: str) -> int:
    return sum(v["count"] for k, v in type_size_map.items() if k.startswith(prefix))


def build_history_entry(stats: dict[str, Any], timestamp: str, stats_sha256: str) -> dict[str, Any]:
    ov = stats["overview"]
    kf = stats["key_families"]
    ts_map = stats["key_type_and_size"]
    vw = stats["certificates"]["validity_windows"]
    ak = ov["artifact_kinds"]

    def fam(name: str) -> tuple[int, float]:
        entry = kf.get(name, {"count": 0, "pct": 0.0})
        return int(entry["count"]), float(entry["pct"])

    rsa_c, rsa_p = fam("rsa")
    ecc_c, ecc_p = fam("ecc")
    ed_c, ed_p = fam("eddsa")
    xdh_c, xdh_p = fam("xdh")
    pqm_c, pqm_p = fam("pqm")

    return {
        "schema_version": 1,
        "timestamp": timestamp,
        "endpoints": ov["populated_endpoints"],
        "total_artifacts": ov["total_artifacts"],
        "unique_spki_keys": ov["unique_spki_keys"],
        "certificates": stats["certificates"]["total_certificates"],
        "jwk_keys": ak.get("jwk_public_key", {}).get("count", 0),
        "pem_public_keys": ak.get("pem_public_key", {}).get("count", 0),
        "rsa_count": rsa_c,
        "rsa_pct": rsa_p,
        "ecc_count": ecc_c,
        "ecc_pct": ecc_p,
        "eddsa_count": ed_c,
        "eddsa_pct": ed_p,
        "xdh_count": xdh_c,
        "xdh_pct": xdh_p,
        "pqm_count": pqm_c,
        "pqm_pct": pqm_p,
        "rsa_2048": _combo_count(ts_map, "rsa | 2048 bits"),
        "rsa_3072": _combo_count(ts_map, "rsa | 3072 bits"),
        "rsa_4096": _combo_count(ts_map, "rsa | 4096 bits"),
        "ecc_256": _combo_count(ts_map, "ecc | 256 bits"),
        "ecc_384": _combo_count(ts_map, "ecc | 384 bits"),
        "ecc_521": _combo_count(ts_map, "ecc | 521 bits"),
        "ed25519": _combo_count(ts_map, "eddsa (Ed25519)"),
        "cert_validity_median_days": vw["all_certificates"]["median_days"],
        "leaf_validity_median_days": vw["leaf_certificates"]["median_days"],
        "ca_validity_median_days": vw["ca_certificates"]["median_days"],
        "families": {k: v["count"] for k, v in sorted(kf.items())},
        "type_sizes": {k: v["count"] for k, v in sorted(ts_map.items())},
        "validity_buckets": {k: v["count"] for k, v in vw["duration_buckets"].items()},
        "stats_sha256": stats_sha256,
    }


def render_summary_markdown(stats: dict[str, Any], history: list[dict[str, Any]]) -> str:
    ov = stats["overview"]
    certs = stats["certificates"]
    vw = certs["validity_windows"]

    lines: list[str] = [
        "# Key & Certificate Ecosystem Statistics",
        "",
        "Compiled automatically from all tracked public keys, JWKS endpoints, and X.509 certificate bundles in [`keys/`](../keys).",
        "",
        "## Overview",
        "",
        f"- **Watched Endpoints**: {ov['populated_endpoints']} / {ov['configured_endpoints']} across **{ov['vendors_count']} vendors/agencies**",
        f"- **Total Key & Certificate Files**: {ov['total_artifacts']} (**{ov['unique_spki_keys']}** unique cryptographic public keys by SPKI SHA-256)",
        f"  - X.509 Certificates (`*.crt.pem`): **{ov['artifact_kinds'].get('x509_certificate', {}).get('count', 0)}** ({ov['artifact_kinds'].get('x509_certificate', {}).get('pct', 0.0)}%)",
        f"  - Bare JWK Public Keys (`*.jwk.json`): **{ov['artifact_kinds'].get('jwk_public_key', {}).get('count', 0)}** ({ov['artifact_kinds'].get('jwk_public_key', {}).get('pct', 0.0)}%)",
        f"  - Bare PEM Public Keys (`*.pub.pem`): **{ov['artifact_kinds'].get('pem_public_key', {}).get('count', 0)}** ({ov['artifact_kinds'].get('pem_public_key', {}).get('pct', 0.0)}%)",
        "",
        "## Longitudinal Trends Over Time",
        "",
        "Each row records a snapshot whenever any watched endpoint adds or modifies keys/certificates (full time-series in [`history.jsonl`](./history.jsonl) and [`history.csv`](./history.csv)):",
        "",
        "| Snapshot (UTC) | Total | Certs | RSA | ECC | EdDSA | XDH | PQM | RSA-2048 | RSA-3072 | RSA-4096 | ECC-256 | ECC-384 | Leaf Med. Validity | CA Med. Validity |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for row in history[-25:]:
        leaf_med = f"{row['leaf_validity_median_days']}d" if row["leaf_validity_median_days"] is not None else "—"
        ca_med = f"{row['ca_validity_median_days']}d" if row["ca_validity_median_days"] is not None else "—"
        lines.append(
            f"| `{row['timestamp']}` | {row['total_artifacts']} | {row['certificates']} | "
            f"{row['rsa_count']} ({row['rsa_pct']}%) | {row['ecc_count']} ({row['ecc_pct']}%) | "
            f"{row['eddsa_count']} ({row['eddsa_pct']}%) | {row['xdh_count']} ({row['xdh_pct']}%) | "
            f"{row['pqm_count']} ({row['pqm_pct']}%) | "
            f"{row['rsa_2048']} | {row['rsa_3072']} | {row['rsa_4096']} | "
            f"{row['ecc_256']} | {row['ecc_384']} | {leaf_med} | {ca_med} |"
        )

    if len(history) >= 2:
        prev, curr = history[-2], history[-1]
        deltas: list[str] = []
        for field, label in (
            ("total_artifacts", "Total artifacts"),
            ("rsa_count", "RSA keys"),
            ("ecc_count", "ECC keys"),
            ("eddsa_count", "EdDSA keys"),
            ("pqm_count", "PQM keys"),
            ("rsa_2048", "RSA-2048"),
            ("rsa_3072", "RSA-3072"),
            ("rsa_4096", "RSA-4096"),
            ("ecc_256", "ECC P-256"),
            ("ecc_384", "ECC P-384"),
        ):
            diff = int(curr[field]) - int(prev[field])
            if diff != 0:
                sign = "+" if diff > 0 else ""
                deltas.append(f"{label}: **{sign}{diff}**")
        if deltas:
            lines.extend(["", f"> **Latest Delta (`{prev['timestamp']}` -> `{curr['timestamp']}`)**: {', '.join(deltas)}"])

    lines.extend(
        [
            "",
            "## Key Algorithm Families",
            "",
            "| Algorithm Family | Count | Share (%) |",
            "| :--- | ---: | ---: |",
        ]
    )
    for fam, info in stats["key_families"].items():
        lines.append(f"| `{fam}` | {info['count']} | {info['pct']}% |")

    lines.extend(
        [
            "",
            "## Key Types, Bit Sizes & Curves",
            "",
            "| Key Type & Size / Curve | Count | Share (%) |",
            "| :--- | ---: | ---: |",
        ]
    )
    for combo, info in stats["key_type_and_size"].items():
        lines.append(f"| `{combo}` | {info['count']} | {info['pct']}% |")

    lines.extend(
        [
            "",
            "## X.509 Certificate Validity Windows",
            "",
            "| Cohort | Certificates | Min (days) | P25 (days) | Median (days) | Mean (days) | P75 (days) | Max (days) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for label, key in (
        ("All Certificates", "all_certificates"),
        ("Leaf / Signing (`Is CA: false`)", "leaf_certificates"),
        ("CA Certificates (`Is CA: true`)", "ca_certificates"),
    ):
        d = vw[key]
        if d["count"] == 0:
            continue
        lines.append(
            f"| **{label}** | {d['count']} | {d['min_days']} | {d['p25_days']} | "
            f"**{d['median_days']}** | {d['mean_days']} | {d['p75_days']} | {d['max_days']} |"
        )

    lines.extend(
        [
            "",
            "### Validity Window Buckets",
            "",
            "| Validity Window | Certificates | Share (%) |",
            "| :--- | ---: | ---: |",
        ]
    )
    for bucket, info in vw["duration_buckets"].items():
        lines.append(f"| {bucket} | {info['count']} | {info['pct']}% |")

    lines.extend(
        [
            "",
            "### X.509 Signature Algorithms",
            "",
            "| Signature Algorithm | Certificates | Share (%) |",
            "| :--- | ---: | ---: |",
        ]
    )
    for alg, info in certs["signature_algorithms"].items():
        lines.append(f"| `{alg}` | {info['count']} | {info['pct']}% |")

    lines.extend(
        [
            "",
            "## Sector Comparison (Commercial vs US Gov/Mil vs International Gov)",
            "",
            "| Sector | Endpoints | Total Keys/Certs | Certs | Top Key Types & Sizes | Median Cert Validity |",
            "| :--- | ---: | ---: | ---: | :--- | ---: |",
        ]
    )
    for sec_key in ("commercial", "us_gov", "us_mil", "intl_gov"):
        sec = stats["by_sector"][sec_key]
        top_sizes = ", ".join(
            f"`{k}` ({v['count']})" for k, v in list(sec["key_type_and_size"].items())[:3]
        ) or "—"
        med = sec["certificate_validity_days"]["median_days"]
        med_str = f"{med} days" if med is not None else "—"
        lines.append(
            f"| **{sec['label']}** | {sec['configured_endpoints']} | {sec['total_artifacts']} | "
            f"{sec['certificates']} | {top_sizes} | {med_str} |"
        )

    lines.extend(
        [
            "",
            "## Breakdown by Vendor / Agency",
            "",
            "| Vendor / Agency | Endpoints | Keys & Certs | Certs | Key Types & Sizes | Median Cert Validity |",
            "| :--- | ---: | ---: | ---: | :--- | ---: |",
        ]
    )
    for vendor, vinfo in stats["by_vendor"].items():
        sizes = ", ".join(f"`{s}`" for s in vinfo["top_key_sizes"]) or "—"
        med = f"{vinfo['median_cert_validity_days']}d" if vinfo["median_cert_validity_days"] is not None else "—"
        lines.append(
            f"| **{vendor}** | {vinfo['endpoints']} | {vinfo['total_artifacts']} | "
            f"{vinfo['certificates']} | {sizes} | {med} |"
        )

    return "\n".join(lines) + "\n"


def update_statistics(
    *,
    config_path: Path = Path("endpoints.toml"),
    keys_dir: Path = Path("keys"),
    stats_dir: Path = Path("stats"),
    timestamp: str | None = None,
) -> bool:
    """Recompute statistics and update `stats/` files only if the compiled distribution changed.

    Returns True if `stats/` files were created or updated, False if unchanged.
    """
    ts = timestamp or fetch_keys.utc_now_str()
    stats = compile_statistics(config_path, keys_dir)
    canonical_stats_json = json.dumps(stats, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    stats_sha256 = hashlib.sha256(canonical_stats_json.encode("utf-8")).hexdigest()

    stats_dir.mkdir(parents=True, exist_ok=True)
    current_path = stats_dir / "current.json"
    history_jsonl_path = stats_dir / "history.jsonl"
    history_csv_path = stats_dir / "history.csv"
    summary_md_path = stats_dir / "SUMMARY.md"

    history: list[dict[str, Any]] = []
    if history_jsonl_path.is_file():
        for line in history_jsonl_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                history.append(json.loads(line))

    if (
        history
        and history[-1].get("stats_sha256") == stats_sha256
        and current_path.is_file()
        and current_path.read_text(encoding="utf-8") == canonical_stats_json
        and summary_md_path.is_file()
        and history_csv_path.is_file()
    ):
        return False

    appended_entry: dict[str, Any] | None = None
    if not history or history[-1].get("stats_sha256") != stats_sha256:
        appended_entry = build_history_entry(stats, ts, stats_sha256)
        history.append(appended_entry)

    current_path.write_text(canonical_stats_json, encoding="utf-8")

    # Strictly append-only writes to `history.jsonl` and `history.csv` so Git
    # delta-packs historical logs as single-line EOF additions over years of runs.
    if appended_entry is not None:
        json_line = json.dumps(appended_entry, sort_keys=True, ensure_ascii=False) + "\n"
        with history_jsonl_path.open("a", encoding="utf-8") as jf:
            jf.write(json_line)

        write_csv_header = not history_csv_path.is_file() or history_csv_path.stat().st_size == 0
        with history_csv_path.open("a", encoding="utf-8", newline="") as cf:
            writer = csv.DictWriter(cf, fieldnames=CSV_COLUMNS, lineterminator="\n")
            if write_csv_header:
                writer.writeheader()
            writer.writerow({col: appended_entry.get(col, "") for col in CSV_COLUMNS})
    elif not history_csv_path.is_file():
        with history_csv_path.open("w", encoding="utf-8", newline="") as cf:
            writer = csv.DictWriter(cf, fieldnames=CSV_COLUMNS, lineterminator="\n")
            writer.writeheader()
            for row in history:
                writer.writerow({col: row.get(col, "") for col in CSV_COLUMNS})

    summary_md_path.write_text(render_summary_markdown(stats, history), encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("endpoints.toml"))
    parser.add_argument("--keys-dir", type=Path, default=Path("keys"))
    parser.add_argument("--stats-dir", type=Path, default=Path("stats"))
    args = parser.parse_args(argv)

    updated = update_statistics(
        config_path=args.config,
        keys_dir=args.keys_dir,
        stats_dir=args.stats_dir,
    )
    print(f"Statistics updated: {updated}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
