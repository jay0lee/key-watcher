#!/usr/bin/env python3
"""Fetch public keys, JWKS, and X.509 certificates from watched endpoints.

For each configured URL in endpoints.toml:
  1. Downloads the current payload with automatic retry/backoff.
  2. Parses individual keys and X.509 certificates in-process via OpenSSL's
     `libcrypto` (`scripts/openssl_lib.py`) into deterministic files under
     keys/<vendor>/<filesystem-safe-url>/ (one file per key/certificate), supporting
     JWKS, x5c-backed JWKS, PEM maps, GitHub public_keys, Sigstore trust
     bundles, PKCS#7 / CMS (.p7b/.p7c), DER (.crt/.cer), PEM bundles, and ZIP
     PKI archives — with zero shell-outs and no `cryptography` dependency.
  3. Preserves "First Seen" (and records "Last Updated" on content changes),
     computes validity windows, and writes rich X.509 / public-key metadata.
  4. Compiles repository-wide and longitudinal statistics via generate_stats.py.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import dataclasses
import datetime as dt
import email.utils
import hashlib
import io
import json
import os
import random
import re
import sys
import time
import tomllib
import zipfile
from pathlib import Path
from typing import Any

import certifi
import requests
from requests.adapters import HTTPAdapter

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import openssl_lib  # noqa: E402


USER_AGENT = "key-watcher/1.0 (+https://github.com/jay0lee/key-watcher)"
FIRST_SEEN_TOKEN = "__FIRST_SEEN_PLACEHOLDER__"
DEFAULT_CONNECT_TIMEOUT = 5.0


class NonRetryableHTTPError(RuntimeError):
    """Raised on permanent HTTP client statuses (e.g. 404/410) that should not be retried."""

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----",
    re.DOTALL,
)


@dataclasses.dataclass(frozen=True)
class Endpoint:
    vendor: str
    name: str
    url: str
    sector: str = "commercial"
    vendor_dir: str = ""
    volatile_jwk_fields: tuple[str, ...] = ()

    @property
    def vendor_dirname(self) -> str:
        return self.vendor_dir or vendor_to_dirname(self.vendor)

    @property
    def dirname(self) -> str:
        return url_to_dirname(self.url)

    @property
    def rel_path(self) -> Path:
        return Path(self.vendor_dirname) / self.dirname


@dataclasses.dataclass
class EndpointResult:
    endpoint: Endpoint
    ok: bool
    files_total: int = 0
    added: list[str] = dataclasses.field(default_factory=list)
    modified: list[str] = dataclasses.field(default_factory=list)
    removed: list[str] = dataclasses.field(default_factory=list)
    error: str | None = None

    @property
    def changed(self) -> bool:
        return bool(self.added or self.modified or self.removed)


def utc_now_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def vendor_to_dirname(vendor: str) -> str:
    """Convert a vendor/organization name into a clean lowercase directory slug."""
    cleaned = vendor.strip().lower()
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", cleaned)
    cleaned = re.sub(r"-+", "-", cleaned)
    cleaned = cleaned.strip(".-_")
    if not cleaned:
        raise ValueError(f"Cannot derive directory name from vendor: {vendor!r}")
    return cleaned


def url_to_dirname(url: str) -> str:
    """Convert a URL into a deterministic, readable, filesystem-safe directory name."""
    cleaned = re.sub(r"^https?://", "", url.strip())
    cleaned = cleaned.rstrip("/")
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned)
    cleaned = cleaned.strip("._")
    if not cleaned:
        raise ValueError(f"Cannot derive directory name from URL: {url!r}")
    return cleaned


def sanitize_filename_stem(raw: str, max_len: int = 120) -> str:
    """Convert an arbitrary key ID or CN into a safe filename stem."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw.strip())
    cleaned = re.sub(r"_+", "_", cleaned)
    cleaned = cleaned.lstrip(".").strip("_")
    if not cleaned:
        cleaned = "key"
    if len(cleaned) > max_len:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]
        cleaned = f"{cleaned[: max_len - 11]}_{digest}"
    return cleaned


def format_utc(ts: dt.datetime) -> str:
    """Format a timezone-aware UTC datetime as ISO-8601 Z."""
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_validity_window(not_before: dt.datetime, not_after: dt.datetime) -> str:
    delta = not_after.astimezone(dt.timezone.utc) - not_before.astimezone(dt.timezone.utc)
    total_seconds = max(0.0, delta.total_seconds())
    days = total_seconds / 86400.0
    hours = int(round(total_seconds / 3600.0))
    if abs(days - round(days)) < 1e-6:
        return f"{int(round(days))} days ({hours} hours)"
    return f"{days:.2f} days ({hours} hours)"


def describe_jwk_public_key(jwk: dict[str, Any]) -> tuple[str, str, str | None]:
    return openssl_lib.describe_jwk_public_key(jwk)


def render_certificate_pem(
    certs: list[openssl_lib.ParsedCertificate],
    *,
    source_url: str,
    key_id: str | None = None,
    extra_headers: list[tuple[str, str]] | None = None,
) -> str:
    """Format a parsed X.509 certificate (and optional chain) with metadata comments at top."""
    leaf = certs[0]
    serial_num = leaf.serial_number
    serial_hex = f"-0x{-serial_num:x}" if serial_num < 0 else f"0x{serial_num:x}"
    validity_str = format_validity_window(leaf.not_before, leaf.not_after)

    sig_display = (
        f"{leaf.sig_alg_name} ({leaf.sig_alg_oid})"
        if leaf.sig_alg_oid and leaf.sig_alg_name != leaf.sig_alg_oid
        else leaf.sig_alg_name
    )

    lines: list[str] = [
        f"# Source URL: {source_url}",
        f"# First Seen: {FIRST_SEEN_TOKEN}",
    ]
    if key_id:
        lines.append(f"# Key ID: {key_id}")
    lines.extend(
        [
            f"# Common Name (CN): {leaf.cn}",
            f"# Subject: {leaf.subject}",
            f"# Issuer: {leaf.issuer}",
            f"# Serial Number: {serial_hex} ({serial_num})",
            f"# Not Before: {format_utc(leaf.not_before)}",
            f"# Not After: {format_utc(leaf.not_after)}",
            f"# Validity Window: {validity_str}",
            f"# Key Type: {leaf.key_type}",
            f"# Key Size: {leaf.key_size}",
            f"# Signature Algorithm: {sig_display}",
        ]
    )

    if leaf.is_ca is not None:
        lines.append(f"# Is CA: {str(leaf.is_ca).lower()}")
    lines.append(f"# Self-Signed: {str(leaf.self_signed).lower()}")

    if leaf.key_usages:
        lines.append(f"# Key Usage: {', '.join(leaf.key_usages)}")

    if leaf.sans:
        lines.append(f"# Subject Alternative Names: {', '.join(leaf.sans)}")

    lines.append(f"# Certificate SHA-256: {leaf.cert_sha256}")
    lines.append(f"# SPKI SHA-256: {leaf.spki_sha256}")

    if len(certs) > 1:
        lines.append(f"# Chain Length: {len(certs)} certificates")

    if extra_headers:
        for k, v in extra_headers:
            lines.append(f"# {k}: {v}")

    pem_blocks = [c.canonical_pem for c in certs]
    return "\n".join(lines) + "\n" + "\n".join(pem_blocks) + "\n"


def render_public_key_pem(
    pem_text: str,
    *,
    source_url: str,
    key_id: str | None = None,
    extra_headers: list[tuple[str, str]] | None = None,
) -> tuple[str, str]:
    """Parse a PEM public key via in-process OpenSSL and return (rendered_pem, spki_sha256_hex)."""
    parsed = openssl_lib.load_pem_public_key(pem_text)

    lines: list[str] = [
        f"# Source URL: {source_url}",
        f"# First Seen: {FIRST_SEEN_TOKEN}",
    ]
    if key_id:
        lines.append(f"# Key ID: {key_id}")
    lines.extend(
        [
            f"# Key Type: {parsed.key_type}",
            f"# Key Size: {parsed.key_size}",
            f"# SPKI SHA-256: {parsed.spki_sha256}",
        ]
    )
    if extra_headers:
        for k, v in extra_headers:
            lines.append(f"# {k}: {v}")

    return "\n".join(lines) + "\n" + parsed.canonical_pem, parsed.spki_sha256


def render_jwk_json(
    jwk: dict[str, Any],
    *,
    source_url: str,
    extra_meta: dict[str, Any] | None = None,
) -> str:
    """Render a JWK with a deterministic `_key_watcher` metadata block at the top."""
    key_type, key_size, spki_hash = openssl_lib.describe_jwk_public_key(jwk)
    kw_meta: dict[str, Any] = {
        "first_seen": FIRST_SEEN_TOKEN,
        "key_size": key_size,
        "key_type": key_type,
        "source_url": source_url,
    }
    if spki_hash:
        kw_meta["spki_sha256"] = spki_hash
    if isinstance(jwk.get("nbf"), (int, float)) and isinstance(jwk.get("exp"), (int, float)):
        days = max(0.0, (float(jwk["exp"]) - float(jwk["nbf"])) / 86400.0)
        kw_meta["validity_window_days"] = round(days, 2)
    if extra_meta:
        kw_meta.update(extra_meta)

    enriched = dict(jwk)
    enriched["_key_watcher"] = kw_meta
    return json.dumps(enriched, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def jwk_canonical_id(jwk: dict[str, Any]) -> str:
    """Derive a stable identifier for a JWK object."""
    for field in ("kid", "x5t#S256", "x5t"):
        val = jwk.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    canonical = json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:16]


def decode_b64_der(b64_str: str) -> bytes:
    """Decode standard or URL-safe base64 (with relaxed whitespace/padding) into DER bytes."""
    compact = "".join(b64_str.split())
    padding = "=" * ((4 - len(compact) % 4) % 4)
    if "-" in compact or "_" in compact:
        return base64.urlsafe_b64decode(compact + padding)
    return base64.b64decode(compact + padding)


def add_unique_file(files: dict[str, str], stem: str, ext: str, content: str) -> None:
    """Insert a file into `files`, disambiguating case-insensitively on stem collisions."""
    safe_stem = sanitize_filename_stem(stem)
    candidate = f"{safe_stem}{ext}"
    existing_lower = {k.lower(): k for k in files}

    if candidate.lower() in existing_lower:
        existing_name = existing_lower[candidate.lower()]
        if files[existing_name] == content:
            return
        short_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()[:8]
        candidate = f"{safe_stem}_{short_hash}{ext}"

    files[candidate] = content


def parse_payload(
    source_url: str,
    body_bytes: bytes,
    *,
    volatile_jwk_fields: tuple[str, ...] = (),
) -> dict[str, str]:
    """Parse an upstream key/certificate response into {filename: file_content_template}."""
    files: dict[str, str] = {}

    # 0. ZIP archive containing PKI bundles (.p7b, .pem, .cer, .crt)
    if body_bytes[:4] == b"PK\x03\x04":
        seen_fps: set[str] = set()
        with zipfile.ZipFile(io.BytesIO(body_bytes)) as zf:
            names = sorted(zf.namelist())
            has_p7b = any(n.lower().endswith((".p7b", ".p7c")) for n in names)
            for member_name in names:
                lower_name = member_name.lower()
                if lower_name.endswith(("/", ".sha256", ".txt", ".md", ".sig", ".crl")):
                    continue
                # Skip DISA package-manifest signer chain PEMs (`dod_pke_*chain.pem`) when
                # `.p7b` bundles are present so ECA/WCF bundles don't duplicate DoD email/root CAs.
                if has_p7b and "pke" in lower_name and "chain.pem" in lower_name:
                    continue
                member_bytes = zf.read(member_name)
                for cert in openssl_lib.load_certificates_from_blob(member_bytes):
                    if cert.cert_sha256 in seen_fps:
                        continue
                    seen_fps.add(cert.cert_sha256)
                    label = cert.cn if cert.cn != "<none>" else cert.subject
                    stem = f"{sanitize_filename_stem(label, max_len=80)}_{cert.cert_sha256[:12]}"
                    rendered = render_certificate_pem([cert], source_url=source_url)
                    add_unique_file(files, stem, ".crt.pem", rendered)
        if files:
            return files

    # Attempt UTF-8 text decoding for JSON / PEM formats
    text: str | None = None
    try:
        text = body_bytes.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        text = None

    data: Any = None
    if text and (text.startswith("{") or text.startswith("[")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None

    if isinstance(data, dict):
        # 1. Standard JWKS / HTTP Message Signatures Directory: {"keys": [...]}
        if isinstance(data.get("keys"), list):
            top_meta_pairs: list[tuple[str, str]] = []
            top_meta_dict: dict[str, Any] = {}
            for meta_key in ("signature_agent", "purpose"):
                if isinstance(data.get(meta_key), str):
                    top_meta_pairs.append((meta_key, data[meta_key]))
                    top_meta_dict[meta_key] = data[meta_key]

            for jwk in data["keys"]:
                if not isinstance(jwk, dict):
                    continue
                if volatile_jwk_fields:
                    jwk = {k: v for k, v in jwk.items() if k not in volatile_jwk_fields}
                if isinstance(jwk.get("key_ops"), list) and all(isinstance(x, str) for x in jwk["key_ops"]):
                    jwk = {**jwk, "key_ops": sorted(jwk["key_ops"])}
                raw_id = jwk_canonical_id(jwk)
                x5c_list = jwk.get("x5c")
                if isinstance(x5c_list, list) and x5c_list and all(isinstance(c, str) for c in x5c_list):
                    certs = [
                        openssl_lib.load_der_certificate(decode_b64_der(c_b64))
                        for c_b64 in x5c_list
                    ]
                    jwk_attrs = []
                    for k in sorted(jwk.keys()):
                        if k in {"x5c", "n", "e", "x", "y", "d", "value"}:
                            continue
                        jwk_attrs.append(f"{k}={json.dumps(jwk[k], ensure_ascii=False)}")
                    extra = list(top_meta_pairs)
                    if jwk_attrs:
                        extra.append(("JWK Metadata", ", ".join(jwk_attrs)))
                    rendered = render_certificate_pem(
                        certs,
                        source_url=source_url,
                        key_id=jwk.get("kid") if isinstance(jwk.get("kid"), str) else raw_id,
                        extra_headers=extra,
                    )
                    add_unique_file(files, raw_id, ".crt.pem", rendered)
                else:
                    rendered = render_jwk_json(
                        jwk,
                        source_url=source_url,
                        extra_meta=top_meta_dict or None,
                    )
                    add_unique_file(files, raw_id, ".jwk.json", rendered)
            return files

        # 2. GitHub Meta Public Keys format: {"public_keys": [{"key_identifier": ..., "key": ...}]}
        if isinstance(data.get("public_keys"), list):
            for entry in data["public_keys"]:
                if not isinstance(entry, dict) or not isinstance(entry.get("key"), str):
                    continue
                key_id = str(entry.get("key_identifier") or "").strip()
                extra_headers: list[tuple[str, str]] = []
                if "is_current" in entry:
                    extra_headers.append(("Is Current", str(bool(entry["is_current"])).lower()))
                rendered, spki_hash = render_public_key_pem(
                    entry["key"],
                    source_url=source_url,
                    key_id=key_id or None,
                    extra_headers=extra_headers,
                )
                add_unique_file(files, key_id or spki_hash[:16], ".pub.pem", rendered)
            return files

        # 3. Sigstore Trust Bundle format: {"chains": [{"certificates": ["-----BEGIN CERTIFICATE-----..."]}]}
        if isinstance(data.get("chains"), list):
            for chain_idx, chain in enumerate(data["chains"]):
                if not isinstance(chain, dict) or not isinstance(chain.get("certificates"), list):
                    continue
                for cert_idx, cert_pem in enumerate(chain["certificates"]):
                    if not isinstance(cert_pem, str):
                        continue
                    certs = openssl_lib.load_certificates_from_blob(cert_pem.encode("utf-8"))
                    if not certs:
                        continue
                    cert = certs[0]
                    fp_short = cert.cert_sha256[:12]
                    label = cert.cn if cert.cn != "<none>" else f"chain{chain_idx}_cert{cert_idx}"
                    stem = f"{sanitize_filename_stem(label, max_len=80)}_{fp_short}"
                    rendered = render_certificate_pem(
                        [cert],
                        source_url=source_url,
                        extra_headers=[("Bundle Position", f"chain {chain_idx}, cert {cert_idx}")],
                    )
                    add_unique_file(files, stem, ".crt.pem", rendered)
            return files

        # 4. Dictionary mapping {key_id: PEM certificate or PEM public key}
        if data and all(isinstance(v, str) and "-----BEGIN " in v for v in data.values()):
            for key_id, pem_str in sorted(data.items()):
                if "-----BEGIN CERTIFICATE-----" in pem_str:
                    certs = openssl_lib.load_certificates_from_blob(pem_str.encode("utf-8"))
                    rendered = render_certificate_pem(
                        certs,
                        source_url=source_url,
                        key_id=key_id,
                    )
                    add_unique_file(files, key_id, ".crt.pem", rendered)
                elif "PUBLIC KEY-----" in pem_str:
                    rendered, _ = render_public_key_pem(
                        pem_str,
                        source_url=source_url,
                        key_id=key_id,
                    )
                    add_unique_file(files, key_id, ".pub.pem", rendered)
            return files

    # 5. Raw PEM public key(s)
    if text:
        pub_matches = [m for m in PEM_BLOCK_RE.finditer(text) if m.group(1).strip().endswith("PUBLIC KEY")]
        if pub_matches:
            for match in pub_matches:
                rendered, spki_hash = render_public_key_pem(match.group(0), source_url=source_url)
                add_unique_file(files, spki_hash[:16], ".pub.pem", rendered)

    # 6. PEM / PKCS#7 / DER X.509 certificates
    for cert in openssl_lib.load_certificates_from_blob(body_bytes):
        label = cert.cn if cert.cn != "<none>" else cert.subject
        stem = f"{sanitize_filename_stem(label, max_len=80)}_{cert.cert_sha256[:12]}"
        rendered = render_certificate_pem([cert], source_url=source_url)
        add_unique_file(files, stem, ".crt.pem", rendered)

    if files:
        return files

    raise ValueError(f"Unrecognized key/certificate payload format from {source_url}")


def extract_existing_timestamps(filename: str, content: str) -> tuple[str | None, str | None]:
    """Read (first_seen, last_updated) from an existing `.pem` or `.jwk.json` file."""
    if filename.endswith(".json"):
        try:
            obj = json.loads(content)
            kw = obj.get("_key_watcher")
            if isinstance(kw, dict):
                fs = kw.get("first_seen")
                lu = kw.get("last_updated")
                return (
                    fs if isinstance(fs, str) else None,
                    lu if isinstance(lu, str) else None,
                )
        except Exception:
            pass
        return (None, None)

    first_seen: str | None = None
    last_updated: str | None = None
    for line in content.splitlines():
        if not line.startswith("#"):
            break
        if line.startswith("# First Seen:"):
            first_seen = line.removeprefix("# First Seen:").strip()
        elif line.startswith("# Last Updated:"):
            last_updated = line.removeprefix("# Last Updated:").strip()
    return first_seen, last_updated


def materialize_timestamps(
    filename: str,
    template_content: str,
    *,
    first_seen: str,
    last_updated: str | None = None,
) -> str:
    """Substitute First Seen (and optional Last Updated) into a rendered file template."""
    if filename.endswith(".json"):
        obj = json.loads(template_content)
        kw = obj.setdefault("_key_watcher", {})
        kw["first_seen"] = first_seen
        if last_updated:
            kw["last_updated"] = last_updated
        else:
            kw.pop("last_updated", None)
        return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    replacement = f"# First Seen: {first_seen}"
    if last_updated:
        replacement += f"\n# Last Updated: {last_updated}"
    return template_content.replace(f"# First Seen: {FIRST_SEEN_TOKEN}", replacement, 1)


def build_http_session(pool_size: int = 32) -> requests.Session:
    """Create a thread-safe pooled HTTPS session (retries handled explicitly in `fetch_url_bytes`)."""
    session = requests.Session()
    adapter = HTTPAdapter(max_retries=0, pool_connections=pool_size, pool_maxsize=pool_size)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": (
                "application/json, application/jwk-set+json, "
                "application/http-message-signatures-directory+json, "
                "application/pkcs7-mime, application/pkix-cert, "
                "application/x-pem-file, text/plain, */*"
            ),
        }
    )
    ca_bundle = os.environ.get("SSL_CERT_FILE") or certifi.where()
    session.verify = ca_bundle
    return session


def _is_retryable_http_status(status_code: int) -> bool:
    """Return True for transient rate-limit / timeout / server statuses worth retrying."""
    return status_code in (408, 425, 429) or 500 <= status_code < 600


def _parse_retry_after_seconds(retry_after_header: str) -> float | None:
    """Parse RFC 9110 `Retry-After` (either delta-seconds or HTTP-date) into positive seconds."""
    raw = retry_after_header.strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        return secs if secs > 0 else None
    except ValueError:
        pass
    try:
        parsed_dt = email.utils.parsedate_to_datetime(raw)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
        delta = (parsed_dt - dt.datetime.now(dt.timezone.utc)).total_seconds()
        return max(0.05, delta)
    except Exception:
        return None


def _compute_backoff_seconds(
    attempt_idx: int,
    retry_after_header: str | None = None,
    base_delay: float = 0.6,
    max_delay: float = 15.0,
) -> float:
    """Compute jittered exponential backoff (honoring numeric or HTTP-date Retry-After)."""
    if retry_after_header:
        ra = _parse_retry_after_seconds(retry_after_header)
        if ra is not None:
            return min(max_delay, ra)
    exp_delay = min(max_delay, base_delay * (2 ** attempt_idx))
    jitter = random.uniform(0.05, 0.35 * exp_delay)
    return min(max_delay, exp_delay + jitter)


def _normalize_timeout(timeout: float | tuple[float, float]) -> tuple[float, float]:
    """Split a scalar timeout into `(connect_timeout, read_timeout)` so dead hosts fail fast."""
    if isinstance(timeout, tuple):
        return timeout
    read_timeout = float(timeout)
    return (min(DEFAULT_CONNECT_TIMEOUT, read_timeout), read_timeout)


def fetch_url_bytes(
    session: requests.Session,
    url: str,
    *,
    timeout: float | tuple[float, float] = 20.0,
    max_retries: int = 5,
    extra_headers: dict[str, str] | None = None,
    sleep_fn: Any = time.sleep,
) -> bytes:
    """Fetch `url` with up to `max_retries` retries on transient errors and fast-fail on permanent 4xx."""
    req_timeout = _normalize_timeout(timeout)
    last_error = "Unknown fetch failure"
    for attempt in range(max_retries + 1):
        retry_after: str | None = None
        try:
            resp = session.get(url, timeout=req_timeout, headers=extra_headers)
            try:
                if resp.status_code == 200:
                    return resp.content
                retry_after = resp.headers.get("Retry-After")
                last_error = f"HTTP {resp.status_code} {resp.reason}"
                if not _is_retryable_http_status(resp.status_code):
                    raise NonRetryableHTTPError(f"{last_error} (non-retryable)")
            finally:
                close_fn = getattr(resp, "close", None)
                if callable(close_fn):
                    close_fn()
        except NonRetryableHTTPError:
            raise
        except requests.RequestException as exc:
            last_error = f"{type(exc).__name__}: {exc}"

        if attempt < max_retries:
            delay = _compute_backoff_seconds(attempt, retry_after_header=retry_after)
            sleep_fn(delay)

    raise RuntimeError(f"Failed after {max_retries + 1} attempts ({last_error})")


def sync_directory(
    target_dir: Path,
    new_files: dict[str, str],
    *,
    run_timestamp: str,
    prune: bool = False,
) -> tuple[list[str], list[str], list[str]]:
    """Write new/updated files in target_dir while preserving First Seen timestamps."""
    target_dir.mkdir(parents=True, exist_ok=True)
    existing_files = {p.name: p for p in target_dir.iterdir() if p.is_file()}

    added: list[str] = []
    modified: list[str] = []
    removed: list[str] = []

    for fname in sorted(new_files):
        template = new_files[fname]
        dest = target_dir / fname

        if fname not in existing_files:
            final_text = materialize_timestamps(fname, template, first_seen=run_timestamp)
            dest.write_text(final_text, encoding="utf-8")
            added.append(fname)
        else:
            old_content = existing_files[fname].read_text(encoding="utf-8")
            old_first_seen, old_last_updated = extract_existing_timestamps(fname, old_content)

            if old_first_seen is None:
                final_text = materialize_timestamps(fname, template, first_seen=run_timestamp)
                if old_content != final_text:
                    dest.write_text(final_text, encoding="utf-8")
                    modified.append(fname)
            else:
                candidate = materialize_timestamps(
                    fname,
                    template,
                    first_seen=old_first_seen,
                    last_updated=old_last_updated,
                )
                if candidate != old_content:
                    updated_text = materialize_timestamps(
                        fname,
                        template,
                        first_seen=old_first_seen,
                        last_updated=run_timestamp,
                    )
                    dest.write_text(updated_text, encoding="utf-8")
                    modified.append(fname)

    if prune:
        for fname, path in sorted(existing_files.items()):
            if fname not in new_files:
                path.unlink()
                removed.append(fname)

    return added, modified, removed


def process_endpoint(
    endpoint: Endpoint,
    output_root: Path,
    *,
    run_timestamp: str,
    session: requests.Session | None = None,
    timeout: float = 20.0,
    max_retries: int = 5,
    prune: bool = True,
    verify_missing_samples: int = 3,
    sleep_fn: Any = time.sleep,
) -> EndpointResult:
    own_session = session is None
    http = session if session is not None else build_http_session()
    try:
        parsed_files: dict[str, str] = {}
        last_parse_error: str | None = None
        max_payload_retries = min(2, max_retries)

        for payload_attempt in range(max_payload_retries + 1):
            content = fetch_url_bytes(
                http,
                endpoint.url,
                timeout=timeout,
                max_retries=max_retries if payload_attempt == 0 else 1,
                extra_headers={"Connection": "close"} if payload_attempt > 0 else None,
                sleep_fn=sleep_fn,
            )
            try:
                parsed_files = parse_payload(
                    endpoint.url,
                    content,
                    volatile_jwk_fields=endpoint.volatile_jwk_fields,
                )
            except Exception as parse_exc:
                parsed_files = {}
                last_parse_error = f"{type(parse_exc).__name__}: {parse_exc}"

            if parsed_files:
                break
            if payload_attempt < max_payload_retries:
                sleep_fn(_compute_backoff_seconds(payload_attempt))

        if not parsed_files:
            detail = (
                f" ({last_parse_error})"
                if last_parse_error
                else " (skipping sync to avoid accidental wipe)"
            )
            return EndpointResult(
                endpoint=endpoint,
                ok=False,
                error=f"Parsed 0 keys/certificates{detail}",
            )

        target_dir = output_root / endpoint.rel_path
        effective_prune = prune
        # When `prune=True` and an existing file on disk is absent from the initial GET,
        # probe fresh connections (`Connection: close`) and union the returned keys so
        # staggered load-balanced replicas (e.g. Microsoft Entra ID) never flap, while
        # genuinely retired keys are cleanly removed from HEAD (and preserved in git log).
        if effective_prune and verify_missing_samples > 0 and target_dir.is_dir():
            existing_names = {p.name for p in target_dir.iterdir() if p.is_file()}
            for _ in range(verify_missing_samples):
                if not (existing_names - parsed_files.keys()):
                    break
                try:
                    extra_body = fetch_url_bytes(
                        http,
                        endpoint.url,
                        timeout=timeout,
                        max_retries=1,
                        extra_headers={"Connection": "close"},
                        sleep_fn=sleep_fn,
                    )
                    extra_parsed = parse_payload(
                        endpoint.url,
                        extra_body,
                        volatile_jwk_fields=endpoint.volatile_jwk_fields,
                    )
                    if not extra_parsed:
                        effective_prune = False
                        break
                    for k, v in extra_parsed.items():
                        parsed_files.setdefault(k, v)
                except Exception:
                    # Do not prune existing keys if verification probes could not complete cleanly.
                    effective_prune = False
                    break

        added, modified, removed = sync_directory(
            target_dir,
            parsed_files,
            run_timestamp=run_timestamp,
            prune=effective_prune,
        )
        total_on_disk = sum(1 for p in target_dir.iterdir() if p.is_file())
        return EndpointResult(
            endpoint=endpoint,
            ok=True,
            files_total=total_on_disk,
            added=added,
            modified=modified,
            removed=removed,
        )
    except Exception as exc:
        return EndpointResult(
            endpoint=endpoint,
            ok=False,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if own_session:
            http.close()


def load_endpoints(config_path: Path) -> list[Endpoint]:
    raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    entries = raw.get("endpoints", [])
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"No [[endpoints]] entries found in {config_path}")

    endpoints: list[Endpoint] = []
    seen_dirs: dict[str, str] = {}
    for item in entries:
        volatile = tuple(str(x) for x in item.get("volatile_jwk_fields", []))
        raw_vdir = str(item.get("vendor_dir") or "").strip()
        ep = Endpoint(
            vendor=str(item["vendor"]).strip(),
            name=str(item["name"]).strip(),
            url=str(item["url"]).strip(),
            sector=str(item.get("sector") or "commercial").strip(),
            vendor_dir=vendor_to_dirname(raw_vdir) if raw_vdir else "",
            volatile_jwk_fields=volatile,
        )
        rel_lower = ep.rel_path.as_posix().lower()
        if rel_lower in seen_dirs:
            raise ValueError(
                f"Directory collision between {ep.url!r} and {seen_dirs[rel_lower]!r} -> {ep.rel_path.as_posix()!r}"
            )
        seen_dirs[rel_lower] = ep.url
        endpoints.append(ep)
    return endpoints


def format_commit_message(results: list[EndpointResult], stats_updated: bool = False) -> str:
    changed = [r for r in results if r.changed]
    if not changed and not stats_updated:
        return "No key/certificate changes"
    if not changed and stats_updated:
        return "Update compiled key & certificate statistics"

    vendors = sorted({r.endpoint.vendor for r in changed})
    total_added = sum(len(r.added) for r in changed)
    total_mod = sum(len(r.modified) for r in changed)
    total_rem = sum(len(r.removed) for r in changed)

    vendor_summary = ", ".join(vendors[:5])
    if len(vendors) > 5:
        vendor_summary += f" (+{len(vendors) - 5} more)"

    subject = (
        f"Update keys ({vendor_summary}): "
        f"+{total_added} ~{total_mod} -{total_rem}"
    )

    body_lines: list[str] = []
    for r in changed:
        body_lines.append(f"- {r.endpoint.vendor} — {r.endpoint.name}")
        body_lines.append(f"  URL: {r.endpoint.url}")
        for f in r.added[:15]:
            body_lines.append(f"    + {f}")
        if len(r.added) > 15:
            body_lines.append(f"    + ... ({len(r.added) - 15} more added)")
        for f in r.modified[:15]:
            body_lines.append(f"    ~ {f}")
        if len(r.modified) > 15:
            body_lines.append(f"    ~ ... ({len(r.modified) - 15} more updated)")
        for f in r.removed[:15]:
            body_lines.append(f"    - {f}")
    return subject + "\n\n" + "\n".join(body_lines) + "\n"


def format_markdown_summary(results: list[EndpointResult]) -> str:
    ok_count = sum(1 for r in results if r.ok)
    fail_count = len(results) - ok_count
    total_files = sum(r.files_total for r in results if r.ok)
    changed = [r for r in results if r.changed]

    lines = [
        "## Key Watcher Run Summary",
        "",
        f"- **Endpoints succeeded**: {ok_count} / {len(results)}",
        f"- **Total tracked key/certificate files**: {total_files}",
        f"- **Endpoints with changes**: {len(changed)}",
    ]
    if fail_count:
        lines.append(f"- **Endpoints with transient errors (skipped)**: {fail_count}")

    if changed:
        lines.extend(["", "### Detected Changes", ""])
        for r in changed:
            lines.append(f"- **{r.endpoint.vendor}** ({r.endpoint.name}) — `{r.endpoint.url}`")
            for f in r.added[:20]:
                lines.append(f"  - Added `{f}`")
            if len(r.added) > 20:
                lines.append(f"  - Added `... (+{len(r.added) - 20} more)`")
            for f in r.modified[:20]:
                lines.append(f"  - Updated `{f}`")
            if len(r.modified) > 20:
                lines.append(f"  - Updated `... (+{len(r.modified) - 20} more)`")
            for f in r.removed[:20]:
                lines.append(f"  - Removed `{f}`")

    failures = [r for r in results if not r.ok]
    if failures:
        lines.extend(["", "### Transient Fetch Warnings (Existing Files Preserved)", ""])
        for r in failures:
            lines.append(f"- **{r.endpoint.vendor}** (`{r.endpoint.url}`): {r.error}")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("endpoints.toml"),
        help="Path to endpoints TOML config (default: endpoints.toml)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("keys"),
        help="Root directory where per-URL folders are written (default: keys)",
    )
    parser.add_argument(
        "--stats-dir",
        type=Path,
        default=Path("stats"),
        help="Directory where compiled statistics and time-series history are written (default: stats)",
    )
    parser.add_argument(
        "--skip-stats",
        action="store_true",
        help="Skip regenerating compiled statistics in stats/",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=16,
        help="Concurrent HTTP worker threads (default: 16)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=5,
        help="Retries per URL on failure with jittered exponential backoff (default: 5)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="Per-attempt HTTP timeout in seconds (default: 20)",
    )
    parser.add_argument(
        "--keep-retired",
        action="store_true",
        help="Keep retired key files in HEAD instead of pruning keys no longer served upstream",
    )
    parser.add_argument(
        "--commit-msg-file",
        type=Path,
        default=None,
        help="Optional path to write a formatted git commit message if changes occurred",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        default=None,
        help="Optional path to write a Markdown run summary (e.g. $GITHUB_STEP_SUMMARY)",
    )
    args = parser.parse_args(argv)

    run_ts = utc_now_str()
    endpoints = load_endpoints(args.config)
    args.output_dir.mkdir(parents=True, exist_ok=True)

    shared_session = build_http_session(pool_size=max(32, args.workers * 2))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
            results = list(
                executor.map(
                    lambda ep: process_endpoint(
                        ep,
                        args.output_dir,
                        run_timestamp=run_ts,
                        session=shared_session,
                        timeout=args.timeout,
                        max_retries=args.retries,
                        prune=not args.keep_retired,
                    ),
                    endpoints,
                )
            )
    finally:
        shared_session.close()

    ok_count = 0
    for r in results:
        if r.ok:
            ok_count += 1
            delta = ""
            if r.changed:
                delta = f" [+{len(r.added)} ~{len(r.modified)} -{len(r.removed)}]"
            print(f"[OK]   {r.endpoint.vendor:30s} | {r.files_total:3d} files | {r.endpoint.url}{delta}")
        else:
            print(
                f"[WARN] {r.endpoint.vendor:30s} | FAILED    | {r.endpoint.url} -> {r.error}",
                file=sys.stderr,
            )

    if ok_count == 0:
        print("Error: All endpoints failed to fetch.", file=sys.stderr)
        return 1

    stats_updated = False
    if not args.skip_stats:
        import generate_stats

        stats_updated = generate_stats.update_statistics(
            config_path=args.config,
            keys_dir=args.output_dir,
            stats_dir=args.stats_dir,
            timestamp=run_ts,
        )
        if stats_updated:
            print(f"[STATS] Updated compiled statistics and longitudinal history in {args.stats_dir}/")
        else:
            print(f"[STATS] No statistical distribution changes; {args.stats_dir}/ unchanged.")

    if args.commit_msg_file is not None:
        args.commit_msg_file.write_text(
            format_commit_message(results, stats_updated=stats_updated),
            encoding="utf-8",
        )

    if args.summary_file is not None:
        args.summary_file.write_text(format_markdown_summary(results), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
