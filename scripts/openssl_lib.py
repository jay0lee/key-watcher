"""In-process OpenSSL `libcrypto` bindings via Python's built-in `ctypes`.

Uses the exact OpenSSL 3.x+ `libcrypto` shared library already linked by Python's
standard-library `_ssl` module (or system OpenSSL 3+) so all X.509 certificate,
PKCS#7 / CMS (.p7b/.p7c), DER (.crt/.cer), PEM bundle, SPKI public key, and JWK
public key parsing happens natively in-process in C — with zero `subprocess`
shell-outs and none of `pyca/cryptography`'s strict Rust ASN.1 rejections on
legacy government/DoD certificates.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import dataclasses
import datetime as dt
import hashlib
import os
import re
import ssl as _stdlib_ssl  # Ensures Python's linked OpenSSL is initialized
import sys
from pathlib import Path
from typing import Any

import _ssl


# OpenSSL constants
BIO_CTRL_INFO = 3
NID_commonName = 13
NID_subject_alt_name = 85

# X509_NAME_print_ex flags (<openssl/x509.h>):
# ASN1_STRFLGS_RFC2253 (1|2|4|0x10) | XN_FLAG_SEP_COMMA_PLUS (1 << 16) | XN_FLAG_DN_REV (0x100000)
XN_FLAG_RFC2253 = 1 | 2 | 4 | 0x10 | (1 << 16) | 0x100000

# OSSL_STORE_INFO types (<openssl/store.h>)
OSSL_STORE_INFO_PUBKEY = 3
OSSL_STORE_INFO_CERT = 5

# X509v3 extension & key-usage bitflags (<openssl/x509v3.h>)
EXFLAG_BCONS = 0x0001
EXFLAG_CA = 0x0010
UINT32_MAX = 0xFFFFFFFF

KU_DIGITAL_SIGNATURE = 0x0080
KU_NON_REPUDIATION = 0x0040
KU_KEY_ENCIPHERMENT = 0x0020
KU_DATA_ENCIPHERMENT = 0x0010
KU_KEY_AGREEMENT = 0x0008
KU_KEY_CERT_SIGN = 0x0004
KU_CRL_SIGN = 0x0002
KU_ENCIPHER_ONLY = 0x0001
KU_DECIPHER_ONLY = 0x8000

EVP_PKEY_PUBLIC_KEY = 0x86  # OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS

# NIST / IETF Post-Quantum OIDs & algorithm names
PQC_OID_INFO: dict[str, tuple[str, str]] = {
    "2.16.840.1.101.3.4.3.17": ("pqm (ML-DSA-44)", "1312 bytes (10496 bits, NIST Level 2)"),
    "2.16.840.1.101.3.4.3.18": ("pqm (ML-DSA-65)", "1952 bytes (15616 bits, NIST Level 3)"),
    "2.16.840.1.101.3.4.3.19": ("pqm (ML-DSA-87)", "2592 bytes (20736 bits, NIST Level 5)"),
    "2.16.840.1.101.3.4.3.20": ("pqm (SLH-DSA-SHA2-128s)", "32 bytes (256 bits, NIST Level 1)"),
    "2.16.840.1.101.3.4.3.21": ("pqm (SLH-DSA-SHA2-128f)", "32 bytes (256 bits, NIST Level 1)"),
    "2.16.840.1.101.3.4.3.22": ("pqm (SLH-DSA-SHA2-192s)", "48 bytes (384 bits, NIST Level 3)"),
    "2.16.840.1.101.3.4.3.23": ("pqm (SLH-DSA-SHA2-192f)", "48 bytes (384 bits, NIST Level 3)"),
    "2.16.840.1.101.3.4.3.24": ("pqm (SLH-DSA-SHA2-256s)", "64 bytes (512 bits, NIST Level 5)"),
    "2.16.840.1.101.3.4.3.25": ("pqm (SLH-DSA-SHA2-256f)", "64 bytes (512 bits, NIST Level 5)"),
    "2.16.840.1.101.3.4.3.26": ("pqm (SLH-DSA-SHAKE-128s)", "32 bytes (256 bits, NIST Level 1)"),
    "2.16.840.1.101.3.4.3.27": ("pqm (SLH-DSA-SHAKE-128f)", "32 bytes (256 bits, NIST Level 1)"),
    "2.16.840.1.101.3.4.3.28": ("pqm (SLH-DSA-SHAKE-192s)", "48 bytes (384 bits, NIST Level 3)"),
    "2.16.840.1.101.3.4.3.29": ("pqm (SLH-DSA-SHAKE-192f)", "48 bytes (384 bits, NIST Level 3)"),
    "2.16.840.1.101.3.4.3.30": ("pqm (SLH-DSA-SHAKE-256s)", "64 bytes (512 bits, NIST Level 5)"),
    "2.16.840.1.101.3.4.3.31": ("pqm (SLH-DSA-SHAKE-256f)", "64 bytes (512 bits, NIST Level 5)"),
    "2.16.840.1.101.3.4.4.1": ("pqm (ML-KEM-512)", "800 bytes (6400 bits, NIST Level 1)"),
    "2.16.840.1.101.3.4.4.2": ("pqm (ML-KEM-768)", "1184 bytes (9472 bits, NIST Level 3)"),
    "2.16.840.1.101.3.4.4.3": ("pqm (ML-KEM-1024)", "1568 bytes (12544 bits, NIST Level 5)"),
}

PQC_NAME_INFO: dict[str, tuple[str, str]] = {
    "ML-DSA-44": PQC_OID_INFO["2.16.840.1.101.3.4.3.17"],
    "ML-DSA-65": PQC_OID_INFO["2.16.840.1.101.3.4.3.18"],
    "ML-DSA-87": PQC_OID_INFO["2.16.840.1.101.3.4.3.19"],
    "ML-KEM-512": PQC_OID_INFO["2.16.840.1.101.3.4.4.1"],
    "ML-KEM-768": PQC_OID_INFO["2.16.840.1.101.3.4.4.2"],
    "ML-KEM-1024": PQC_OID_INFO["2.16.840.1.101.3.4.4.3"],
}

CURVE_ALIASES: dict[str, str] = {
    "prime256v1": "secp256r1 / P-256",
    "secp256r1": "secp256r1 / P-256",
    "secp384r1": "secp384r1 / P-384",
    "secp521r1": "secp521r1 / P-521",
    "secp256k1": "secp256k1",
}

JWK_CURVE_TO_OPENSSL: dict[str, tuple[str, int]] = {
    "P-256": ("prime256v1", 32),
    "secp256r1": ("prime256v1", 32),
    "P-384": ("secp384r1", 48),
    "secp384r1": ("secp384r1", 48),
    "P-521": ("secp521r1", 66),
    "secp521r1": ("secp521r1", 66),
    "secp256k1": ("secp256k1", 32),
}


class _StructTm(ctypes.Structure):
    _fields_ = [
        ("tm_sec", ctypes.c_int),
        ("tm_min", ctypes.c_int),
        ("tm_hour", ctypes.c_int),
        ("tm_mday", ctypes.c_int),
        ("tm_mon", ctypes.c_int),
        ("tm_year", ctypes.c_int),
        ("tm_wday", ctypes.c_int),
        ("tm_yday", ctypes.c_int),
        ("tm_isdst", ctypes.c_int),
        ("_pad", ctypes.c_byte * 32),  # Absorbs platform-specific tm_gmtoff / tm_zone
    ]


@dataclasses.dataclass(frozen=True)
class ParsedCertificate:
    cn: str
    subject: str
    issuer: str
    serial_number: int
    not_before: dt.datetime
    not_after: dt.datetime
    key_type: str
    key_size: str
    sig_alg_name: str
    sig_alg_oid: str
    is_ca: bool | None
    self_signed: bool
    key_usages: tuple[str, ...]
    sans: tuple[str, ...]
    cert_sha256: str
    spki_sha256: str
    canonical_pem: str


@dataclasses.dataclass(frozen=True)
class ParsedPublicKey:
    key_type: str
    key_size: str
    spki_sha256: str
    canonical_pem: str


def _discover_libcrypto() -> ctypes.CDLL:
    """Locate and load OpenSSL 3.x+ `libcrypto` (never Apple's legacy LibreSSL)."""
    _ = _stdlib_ssl.OPENSSL_VERSION
    candidates: list[str] = []

    env_override = os.environ.get("LIBCRYPTO_PATH")
    if env_override:
        candidates.append(env_override)

    # 1. On Linux, check `/proc/self/maps` for the exact libcrypto already loaded by `_ssl`
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/maps", "r", encoding="utf-8") as f:
                for line in f:
                    if "libcrypto.so" in line:
                        parts = line.strip().split()
                        if parts and parts[-1].startswith("/"):
                            candidates.append(parts[-1])
                            break
        except OSError:
            pass

    # 2. Check directories ancestor to Python's `_ssl` C extension (Python.org, conda, pyenv, uv, hostedtoolcache)
    ssl_so = Path(_ssl.__file__).resolve()
    for ancestor in ssl_so.parents:
        for libname in (
            "libcrypto.so.3",
            "libcrypto.3.dylib",
            "libcrypto.4.dylib",
            "libcrypto.so",
            "libcrypto.dylib",
        ):
            cand = ancestor / libname
            if cand.exists():
                candidates.append(str(cand))

    # 3. Standard Homebrew & Linux multiarch locations
    for path_str in (
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/opt/homebrew/opt/openssl/lib/libcrypto.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "/lib/x86_64-linux-gnu/libcrypto.so.3",
        "/lib/aarch64-linux-gnu/libcrypto.so.3",
        "/usr/lib64/libcrypto.so.3",
        "libcrypto.so.3",
    ):
        candidates.append(path_str)

    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)

    seen: set[str] = set()
    for cand in candidates:
        if cand in seen:
            continue
        seen.add(cand)
        try:
            dll = ctypes.CDLL(cand)
            if not hasattr(dll, "OSSL_STORE_attach") or not hasattr(dll, "OpenSSL_version"):
                continue
            dll.OpenSSL_version.argtypes = [ctypes.c_int]
            dll.OpenSSL_version.restype = ctypes.c_char_p
            ver = (dll.OpenSSL_version(0) or b"").decode("utf-8", errors="replace")
            if ver.startswith("LibreSSL"):
                continue
            return dll
        except OSError:
            continue

    raise RuntimeError("Unable to locate OpenSSL 3.x+ libcrypto shared library")


def _configure_prototypes(lib: ctypes.CDLL) -> ctypes.CDLL:
    vp = ctypes.c_void_p
    cp = ctypes.c_char_p
    ci = ctypes.c_int
    cl = ctypes.c_long
    cul = ctypes.c_ulong
    csz = ctypes.c_size_t

    protos: list[tuple[str, list[Any], Any]] = [
        ("OpenSSL_version", [ci], cp),
        ("ERR_clear_error", [], None),
        ("CRYPTO_free", [vp, cp, ci], None),
        ("OPENSSL_sk_num", [vp], ci),
        ("OPENSSL_sk_value", [vp, ci], vp),
        ("OPENSSL_sk_pop_free", [vp, vp], None),
        # BIO
        ("BIO_s_mem", [], vp),
        ("BIO_new", [vp], vp),
        ("BIO_new_mem_buf", [vp, ci], vp),
        ("BIO_free", [vp], ci),
        ("BIO_ctrl", [vp, ci, cl, vp], cl),
        # OSSL_STORE
        ("OSSL_STORE_attach", [vp, cp, vp, cp, vp, vp, vp, vp, vp], vp),
        ("OSSL_STORE_load", [vp], vp),
        ("OSSL_STORE_eof", [vp], ci),
        ("OSSL_STORE_close", [vp], ci),
        ("OSSL_STORE_INFO_get_type", [vp], ci),
        ("OSSL_STORE_INFO_get1_CERT", [vp], vp),
        ("OSSL_STORE_INFO_get1_PUBKEY", [vp], vp),
        ("OSSL_STORE_INFO_free", [vp], None),
        # CMS / PKCS#7 (.p7b / .p7c)
        ("d2i_CMS_bio", [vp, vp], vp),
        ("PEM_read_bio_CMS", [vp, vp, vp, vp], vp),
        ("CMS_get1_certs", [vp], vp),
        ("CMS_ContentInfo_free", [vp], None),
        # X509 & PUBKEY I/O
        ("d2i_X509_bio", [vp, vp], vp),
        ("PEM_read_bio_X509", [vp, vp, vp, vp], vp),
        ("PEM_write_bio_X509", [vp, vp], ci),
        ("i2d_X509_bio", [vp, vp], ci),
        ("X509_free", [vp], None),
        ("PEM_read_bio_PUBKEY", [vp, vp, vp, vp], vp),
        ("PEM_write_bio_PUBKEY", [vp, vp], ci),
        ("i2d_PUBKEY_bio", [vp, vp], ci),
        ("i2d_X509_PUBKEY", [vp, ctypes.POINTER(vp)], ci),
        # X509 fields
        ("X509_get_subject_name", [vp], vp),
        ("X509_get_issuer_name", [vp], vp),
        ("X509_NAME_print_ex", [vp, vp, ci, cul], ci),
        ("X509_NAME_cmp", [vp, vp], ci),
        ("X509_NAME_get_index_by_NID", [vp, ci, ci], ci),
        ("X509_NAME_get_entry", [vp, ci], vp),
        ("X509_NAME_ENTRY_get_data", [vp], vp),
        ("ASN1_STRING_to_UTF8", [ctypes.POINTER(vp), vp], ci),
        ("X509_get0_serialNumber", [vp], vp),
        ("ASN1_INTEGER_to_BN", [vp, vp], vp),
        ("BN_bn2hex", [vp], vp),
        ("BN_bin2bn", [ctypes.c_char_p, ci, vp], vp),
        ("BN_free", [vp], None),
        ("X509_get0_notBefore", [vp], vp),
        ("X509_get0_notAfter", [vp], vp),
        ("ASN1_TIME_to_tm", [vp, ctypes.POINTER(_StructTm)], ci),
        ("X509_get0_pubkey", [vp], vp),
        ("X509_get_X509_PUBKEY", [vp], vp),
        ("X509_PUBKEY_get0_param", [ctypes.POINTER(vp), ctypes.POINTER(vp), ctypes.POINTER(ci), ctypes.POINTER(vp), vp], ci),
        ("X509_get0_tbs_sigalg", [vp], vp),
        ("X509_ALGOR_get0", [ctypes.POINTER(vp), ctypes.POINTER(ci), ctypes.POINTER(vp), vp], None),
        ("OBJ_obj2txt", [cp, ci, vp, ci], ci),
        ("OBJ_obj2nid", [vp], ci),
        ("OBJ_nid2ln", [ci], cp),
        ("OBJ_nid2sn", [ci], cp),
        # X509v3 extensions
        ("X509_get_extension_flags", [vp], ctypes.c_uint32),
        ("X509_get_key_usage", [vp], ctypes.c_uint32),
        ("X509_get_ext_by_NID", [vp, ci, ci], ci),
        ("X509_get_ext", [vp, ci], vp),
        ("X509V3_EXT_print", [vp, vp, cul, ci], ci),
        # EVP_PKEY & OSSL_PARAM_BLD
        ("EVP_PKEY_get0_type_name", [vp], cp),
        ("EVP_PKEY_get_bits", [vp], ci),
        ("EVP_PKEY_get_size", [vp], ci),
        ("EVP_PKEY_get_utf8_string_param", [vp, cp, cp, csz, ctypes.POINTER(csz)], ci),
        ("EVP_PKEY_free", [vp], None),
        ("OSSL_PARAM_BLD_new", [], vp),
        ("OSSL_PARAM_BLD_push_BN", [vp, cp, vp], ci),
        ("OSSL_PARAM_BLD_push_utf8_string", [vp, cp, cp, csz], ci),
        ("OSSL_PARAM_BLD_push_octet_string", [vp, cp, vp, csz], ci),
        ("OSSL_PARAM_BLD_to_param", [vp], vp),
        ("OSSL_PARAM_BLD_free", [vp], None),
        ("OSSL_PARAM_free", [vp], None),
        ("EVP_PKEY_CTX_new_from_name", [vp, cp, cp], vp),
        ("EVP_PKEY_fromdata_init", [vp], ci),
        ("EVP_PKEY_fromdata", [vp, ctypes.POINTER(vp), ci, vp], ci),
        ("EVP_PKEY_CTX_free", [vp], None),
    ]
    for name, argtypes, restype in protos:
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype
    return lib


_LIB: ctypes.CDLL = _configure_prototypes(_discover_libcrypto())


def openssl_version() -> str:
    return (_LIB.OpenSSL_version(0) or b"").decode("utf-8", errors="replace")


def _bio_to_bytes(bio: int) -> bytes:
    ptr = ctypes.c_void_p()
    length = _LIB.BIO_ctrl(bio, BIO_CTRL_INFO, 0, ctypes.byref(ptr))
    if length <= 0 or not ptr.value:
        return b""
    return ctypes.string_at(ptr.value, length)


def _write_via_mem_bio(writer_fn: Any, obj_ptr: int) -> bytes:
    bio = _LIB.BIO_new(_LIB.BIO_s_mem())
    if not bio:
        raise MemoryError("BIO_new(BIO_s_mem()) failed")
    try:
        if writer_fn(bio, obj_ptr) <= 0:
            _LIB.ERR_clear_error()
            raise ValueError("OpenSSL serialization into memory BIO failed")
        return _bio_to_bytes(bio)
    finally:
        _LIB.BIO_free(bio)


def _name_rfc2253(name_ptr: int) -> str:
    if not name_ptr:
        return "<empty>"
    bio = _LIB.BIO_new(_LIB.BIO_s_mem())
    if not bio:
        return "<empty>"
    try:
        _LIB.X509_NAME_print_ex(bio, name_ptr, 0, XN_FLAG_RFC2253)
        raw = _bio_to_bytes(bio).decode("utf-8", errors="replace").strip()
        return raw or "<empty>"
    finally:
        _LIB.BIO_free(bio)


def _extract_cn_from_name(name_ptr: int) -> str:
    if not name_ptr:
        return "<none>"
    cns: list[str] = []
    pos = -1
    while True:
        pos = _LIB.X509_NAME_get_index_by_NID(name_ptr, NID_commonName, pos)
        if pos < 0:
            break
        entry = _LIB.X509_NAME_get_entry(name_ptr, pos)
        asn1_str = _LIB.X509_NAME_ENTRY_get_data(entry)
        utf8_ptr = ctypes.c_void_p()
        nbytes = _LIB.ASN1_STRING_to_UTF8(ctypes.byref(utf8_ptr), asn1_str)
        if nbytes >= 0 and utf8_ptr.value:
            try:
                val = ctypes.string_at(utf8_ptr.value, nbytes).decode("utf-8", errors="replace")
                if val:
                    cns.append(val)
            finally:
                _LIB.CRYPTO_free(utf8_ptr, b"", 0)
    return ", ".join(cns) if cns else "<none>"


def _asn1_time_to_utc(asn1_time_ptr: int) -> dt.datetime:
    tm = _StructTm()
    if _LIB.ASN1_TIME_to_tm(asn1_time_ptr, ctypes.byref(tm)) != 1:
        _LIB.ERR_clear_error()
        raise ValueError("ASN1_TIME_to_tm failed")
    return dt.datetime(
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        tzinfo=dt.timezone.utc,
    )


def _serial_to_int(serial_ptr: int) -> int:
    bn = _LIB.ASN1_INTEGER_to_BN(serial_ptr, None)
    if not bn:
        _LIB.ERR_clear_error()
        return 0
    try:
        hex_ptr = _LIB.BN_bn2hex(bn)
        if not hex_ptr:
            return 0
        try:
            hex_str = ctypes.string_at(hex_ptr).decode("ascii")
            return int(hex_str, 16)
        finally:
            _LIB.CRYPTO_free(hex_ptr, b"", 0)
    finally:
        _LIB.BN_free(bn)


def _obj_to_oid_and_name(alg_obj: int) -> tuple[str, str]:
    oid_buf = ctypes.create_string_buffer(128)
    _LIB.OBJ_obj2txt(oid_buf, len(oid_buf), alg_obj, 1)
    oid_str = oid_buf.value.decode("ascii", errors="replace")

    nid = _LIB.OBJ_obj2nid(alg_obj)
    if nid != 0:
        ln = _LIB.OBJ_nid2ln(nid) or _LIB.OBJ_nid2sn(nid)
        if ln:
            return ln.decode("utf-8", errors="replace"), oid_str

    name_buf = ctypes.create_string_buffer(128)
    _LIB.OBJ_obj2txt(name_buf, len(name_buf), alg_obj, 0)
    name_str = name_buf.value.decode("utf-8", errors="replace") or "unknown"
    return name_str, oid_str


def _describe_evp_pkey(pkey_ptr: int, alg_oid: str | None = None) -> tuple[str, str, str]:
    """Return (key_type, key_size, spki_sha256_hex) for an `EVP_PKEY*`."""
    spki_der = _write_via_mem_bio(_LIB.i2d_PUBKEY_bio, pkey_ptr)
    spki_hash = hashlib.sha256(spki_der).hexdigest()

    if alg_oid and alg_oid in PQC_OID_INFO:
        kt, ks = PQC_OID_INFO[alg_oid]
        return kt, ks, spki_hash

    raw_type_ptr = _LIB.EVP_PKEY_get0_type_name(pkey_ptr)
    tname = (raw_type_ptr or b"").decode("utf-8", errors="replace")
    tupper = tname.upper()
    bits = _LIB.EVP_PKEY_get_bits(pkey_ptr)

    if tupper in PQC_NAME_INFO:
        kt, ks = PQC_NAME_INFO[tupper]
        return kt, ks, spki_hash
    if tupper.startswith(("ML-DSA", "SLH-DSA", "ML-KEM")):
        return f"pqm ({tname})", f"{bits} bits", spki_hash
    if tupper in {"RSA", "RSA-PSS"}:
        return "rsa", f"{bits} bits", spki_hash
    if tupper == "EC":
        grp_buf = ctypes.create_string_buffer(80)
        out_len = ctypes.c_size_t(0)
        if _LIB.EVP_PKEY_get_utf8_string_param(pkey_ptr, b"group", grp_buf, len(grp_buf), ctypes.byref(out_len)) == 1:
            grp = grp_buf.value.decode("ascii", errors="replace")
            curve_label = CURVE_ALIASES.get(grp, grp)
            return "ecc", f"{bits} bits (curve: {curve_label})", spki_hash
        return "ecc", f"{bits} bits", spki_hash
    if tupper == "ED25519":
        return "eddsa (Ed25519)", "256 bits", spki_hash
    if tupper == "ED448":
        return "eddsa (Ed448)", "456 bits", spki_hash
    if tupper == "X25519":
        return "xdh (X25519)", "256 bits", spki_hash
    if tupper == "X448":
        return "xdh (X448)", "448 bits", spki_hash
    if tupper == "DSA":
        return "dsa", f"{bits} bits", spki_hash

    return (tname.lower() or "unknown"), (f"{bits} bits" if bits > 0 else f"{len(spki_der)} bytes"), spki_hash


def _inspect_x509_ptr(x509_ptr: int) -> ParsedCertificate:
    subj_ptr = _LIB.X509_get_subject_name(x509_ptr)
    iss_ptr = _LIB.X509_get_issuer_name(x509_ptr)
    cn = _extract_cn_from_name(subj_ptr)
    subj = _name_rfc2253(subj_ptr)
    issuer = _name_rfc2253(iss_ptr)
    self_signed = _LIB.X509_NAME_cmp(subj_ptr, iss_ptr) == 0

    serial_num = _serial_to_int(_LIB.X509_get0_serialNumber(x509_ptr))
    nb = _asn1_time_to_utc(_LIB.X509_get0_notBefore(x509_ptr))
    na = _asn1_time_to_utc(_LIB.X509_get0_notAfter(x509_ptr))

    # Signature algorithm
    sigalg_ptr = _LIB.X509_get0_tbs_sigalg(x509_ptr)
    sig_obj = ctypes.c_void_p()
    _LIB.X509_ALGOR_get0(ctypes.byref(sig_obj), None, None, sigalg_ptr)
    sig_name, sig_oid = _obj_to_oid_and_name(sig_obj.value or 0)

    # Public key algorithm OID + EVP_PKEY
    xpub = _LIB.X509_get_X509_PUBKEY(x509_ptr)
    pk_alg_obj = ctypes.c_void_p()
    pk_bytes_ptr = ctypes.c_void_p()
    pk_bytes_len = ctypes.c_int(0)
    _LIB.X509_PUBKEY_get0_param(
        ctypes.byref(pk_alg_obj),
        ctypes.byref(pk_bytes_ptr),
        ctypes.byref(pk_bytes_len),
        None,
        xpub,
    )
    pk_alg_name, pk_alg_oid = _obj_to_oid_and_name(pk_alg_obj.value or 0)

    pkey_ptr = _LIB.X509_get0_pubkey(x509_ptr)
    if pkey_ptr:
        key_type, key_size, spki_hash = _describe_evp_pkey(pkey_ptr, alg_oid=pk_alg_oid)
    else:
        _LIB.ERR_clear_error()
        spki_out = ctypes.c_void_p()
        spki_len = _LIB.i2d_X509_PUBKEY(xpub, ctypes.byref(spki_out))
        if spki_len > 0 and spki_out.value:
            try:
                spki_der = ctypes.string_at(spki_out.value, spki_len)
                spki_hash = hashlib.sha256(spki_der).hexdigest()
            finally:
                _LIB.CRYPTO_free(spki_out, b"", 0)
        else:
            spki_hash = "<unavailable>"
        if pk_alg_oid in PQC_OID_INFO:
            key_type, key_size = PQC_OID_INFO[pk_alg_oid]
        else:
            key_type = f"unknown ({pk_alg_name}, OID {pk_alg_oid})"
            key_size = f"{pk_bytes_len.value} bytes"

    # BasicConstraints (Is CA)
    ext_flags = _LIB.X509_get_extension_flags(x509_ptr)
    is_ca: bool | None = None
    if ext_flags & EXFLAG_BCONS:
        is_ca = bool(ext_flags & EXFLAG_CA)

    # Key Usage
    ku_mask = _LIB.X509_get_key_usage(x509_ptr)
    usages: list[str] = []
    if ku_mask != UINT32_MAX:
        for flag, label in (
            (KU_DIGITAL_SIGNATURE, "digitalSignature"),
            (KU_NON_REPUDIATION, "contentCommitment"),
            (KU_KEY_ENCIPHERMENT, "keyEncipherment"),
            (KU_DATA_ENCIPHERMENT, "dataEncipherment"),
            (KU_KEY_AGREEMENT, "keyAgreement"),
            (KU_KEY_CERT_SIGN, "keyCertSign"),
            (KU_CRL_SIGN, "cRLSign"),
            (KU_ENCIPHER_ONLY, "encipherOnly"),
            (KU_DECIPHER_ONLY, "decipherOnly"),
        ):
            if ku_mask & flag:
                usages.append(label)

    # Subject Alternative Names
    sans: list[str] = []
    san_idx = _LIB.X509_get_ext_by_NID(x509_ptr, NID_subject_alt_name, -1)
    if san_idx >= 0:
        ext_ptr = _LIB.X509_get_ext(x509_ptr, san_idx)
        if ext_ptr:
            bio = _LIB.BIO_new(_LIB.BIO_s_mem())
            try:
                if _LIB.X509V3_EXT_print(bio, ext_ptr, 0, 0) == 1:
                    san_raw = _bio_to_bytes(bio).decode("utf-8", errors="replace").strip()
                    for part in san_raw.split(", "):
                        part = part.strip()
                        if not part:
                            continue
                        if part.startswith("IP Address:"):
                            part = "IP:" + part.removeprefix("IP Address:")
                        elif part.startswith("email:"):
                            part = "Email:" + part.removeprefix("email:")
                        sans.append(part)
                else:
                    _LIB.ERR_clear_error()
            finally:
                _LIB.BIO_free(bio)

    cert_der = _write_via_mem_bio(_LIB.i2d_X509_bio, x509_ptr)
    cert_sha256 = hashlib.sha256(cert_der).hexdigest()
    canonical_pem = _write_via_mem_bio(_LIB.PEM_write_bio_X509, x509_ptr).decode("ascii").rstrip("\n")

    return ParsedCertificate(
        cn=cn,
        subject=subj,
        issuer=issuer,
        serial_number=serial_num,
        not_before=nb,
        not_after=na,
        key_type=key_type,
        key_size=key_size,
        sig_alg_name=sig_name,
        sig_alg_oid=sig_oid,
        is_ca=is_ca,
        self_signed=self_signed,
        key_usages=tuple(usages),
        sans=tuple(sans),
        cert_sha256=cert_sha256,
        spki_sha256=spki_hash,
        canonical_pem=canonical_pem,
    )


def _strip_leading_comments_if_pem(blob: bytes) -> bytes:
    idx = blob.find(b"-----BEGIN ")
    if idx > 0 and blob[:idx].lstrip().startswith(b"#"):
        return blob[idx:]
    return blob


def load_der_certificate(der_bytes: bytes) -> ParsedCertificate:
    buf = ctypes.create_string_buffer(der_bytes, len(der_bytes))
    bio = _LIB.BIO_new_mem_buf(buf, len(der_bytes))
    if not bio:
        raise MemoryError("BIO_new_mem_buf failed")
    try:
        x509_ptr = _LIB.d2i_X509_bio(bio, None)
        if not x509_ptr:
            _LIB.ERR_clear_error()
            raise ValueError("OpenSSL d2i_X509_bio failed to parse DER certificate")
        try:
            return _inspect_x509_ptr(x509_ptr)
        finally:
            _LIB.X509_free(x509_ptr)
    finally:
        _LIB.BIO_free(bio)


def load_pem_public_key(pem_text: str | bytes) -> ParsedPublicKey:
    raw = pem_text.encode("utf-8") if isinstance(pem_text, str) else pem_text
    raw = _strip_leading_comments_if_pem(raw)
    buf = ctypes.create_string_buffer(raw, len(raw))
    bio = _LIB.BIO_new_mem_buf(buf, len(raw))
    if not bio:
        raise MemoryError("BIO_new_mem_buf failed")
    ctx = _LIB.OSSL_STORE_attach(bio, b"file", None, None, None, None, None, None, None)
    if not ctx:
        _LIB.BIO_free(bio)
        _LIB.ERR_clear_error()
        raise ValueError("OSSL_STORE_attach failed on public key")
    try:
        while True:
            info = _LIB.OSSL_STORE_load(ctx)
            if not info:
                _LIB.ERR_clear_error()
                if _LIB.OSSL_STORE_eof(ctx):
                    break
                continue
            try:
                if _LIB.OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PUBKEY:
                    pkey = _LIB.OSSL_STORE_INFO_get1_PUBKEY(info)
                    try:
                        kt, ks, spki_hash = _describe_evp_pkey(pkey)
                        canonical_pem = _write_via_mem_bio(_LIB.PEM_write_bio_PUBKEY, pkey).decode("ascii")
                        return ParsedPublicKey(
                            key_type=kt,
                            key_size=ks,
                            spki_sha256=spki_hash,
                            canonical_pem=canonical_pem,
                        )
                    finally:
                        _LIB.EVP_PKEY_free(pkey)
            finally:
                _LIB.OSSL_STORE_INFO_free(info)
    finally:
        _LIB.OSSL_STORE_close(ctx)
        _LIB.BIO_free(bio)

    raise ValueError("OpenSSL failed to parse PEM public key")


def load_certificates_from_blob(blob: bytes) -> list[ParsedCertificate]:
    """Load all X.509 certificates from PEM, multi-PEM bundle, DER/PEM PKCS#7 (.p7b/.p7c), or DER (.crt/.cer)."""
    blob = _strip_leading_comments_if_pem(blob)
    certs: list[ParsedCertificate] = []

    # 1. Check PKCS#7 / CMS SignedData (PEM or DER)
    is_pem_pkcs7 = b"-----BEGIN PKCS7-----" in blob or b"-----BEGIN CMS-----" in blob
    if is_pem_pkcs7 or not blob.lstrip().startswith(b"-----BEGIN "):
        buf = ctypes.create_string_buffer(blob, len(blob))
        bio = _LIB.BIO_new_mem_buf(buf, len(blob))
        if bio:
            try:
                cms = (
                    _LIB.PEM_read_bio_CMS(bio, None, None, None)
                    if is_pem_pkcs7
                    else _LIB.d2i_CMS_bio(bio, None)
                )
                if cms:
                    try:
                        sk = _LIB.CMS_get1_certs(cms)
                        if sk:
                            try:
                                count = _LIB.OPENSSL_sk_num(sk)
                                for i in range(count):
                                    x_ptr = _LIB.OPENSSL_sk_value(sk, i)
                                    if x_ptr:
                                        certs.append(_inspect_x509_ptr(x_ptr))
                            finally:
                                _LIB.OPENSSL_sk_pop_free(sk, _LIB.X509_free)
                    finally:
                        _LIB.CMS_ContentInfo_free(cms)
                else:
                    _LIB.ERR_clear_error()
            finally:
                _LIB.BIO_free(bio)
        if certs:
            return certs

    # 2. Universal OSSL_STORE loader (handles single/multi PEM certs and single DER certs)
    buf = ctypes.create_string_buffer(blob, len(blob))
    bio = _LIB.BIO_new_mem_buf(buf, len(blob))
    if not bio:
        return certs
    ctx = _LIB.OSSL_STORE_attach(bio, b"file", None, None, None, None, None, None, None)
    if not ctx:
        _LIB.BIO_free(bio)
        _LIB.ERR_clear_error()
        return certs
    try:
        while True:
            info = _LIB.OSSL_STORE_load(ctx)
            if not info:
                _LIB.ERR_clear_error()
                if _LIB.OSSL_STORE_eof(ctx):
                    break
                continue
            try:
                if _LIB.OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_CERT:
                    x_ptr = _LIB.OSSL_STORE_INFO_get1_CERT(info)
                    if x_ptr:
                        try:
                            certs.append(_inspect_x509_ptr(x_ptr))
                        finally:
                            _LIB.X509_free(x_ptr)
            finally:
                _LIB.OSSL_STORE_INFO_free(info)
    finally:
        _LIB.OSSL_STORE_close(ctx)
        _LIB.BIO_free(bio)

    return certs


def _decode_b64url(val: str) -> bytes:
    compact = "".join(val.split())
    pad = "=" * ((4 - len(compact) % 4) % 4)
    if "+" in compact or "/" in compact:
        return base64.b64decode(compact + pad)
    return base64.urlsafe_b64decode(compact + pad)


def _pkey_from_ossl_params(alg_name: bytes, build_fn: Any) -> tuple[str, str, str]:
    bld = _LIB.OSSL_PARAM_BLD_new()
    if not bld:
        raise MemoryError("OSSL_PARAM_BLD_new failed")
    owned_bns: list[int] = []
    params = 0
    pctx = 0
    pkey = ctypes.c_void_p()
    try:
        build_fn(bld, owned_bns)
        params = _LIB.OSSL_PARAM_BLD_to_param(bld)
        if not params:
            _LIB.ERR_clear_error()
            raise ValueError("OSSL_PARAM_BLD_to_param failed")
        pctx = _LIB.EVP_PKEY_CTX_new_from_name(None, alg_name, None)
        if not pctx or _LIB.EVP_PKEY_fromdata_init(pctx) != 1:
            _LIB.ERR_clear_error()
            raise ValueError(f"EVP_PKEY_fromdata_init failed for {alg_name!r}")
        if _LIB.EVP_PKEY_fromdata(pctx, ctypes.byref(pkey), EVP_PKEY_PUBLIC_KEY, params) != 1 or not pkey.value:
            _LIB.ERR_clear_error()
            raise ValueError(f"EVP_PKEY_fromdata failed for {alg_name!r}")
        return _describe_evp_pkey(pkey.value)
    finally:
        if pkey.value:
            _LIB.EVP_PKEY_free(pkey)
        if pctx:
            _LIB.EVP_PKEY_CTX_free(pctx)
        if params:
            _LIB.OSSL_PARAM_free(params)
        for bn in owned_bns:
            _LIB.BN_free(bn)
        _LIB.OSSL_PARAM_BLD_free(bld)


def describe_jwk_public_key(jwk: dict[str, Any]) -> tuple[str, str, str | None]:
    """Build an OpenSSL `EVP_PKEY` in-process from JWK parameters and return (key_type, key_size, spki_sha256)."""
    kty = str(jwk.get("kty") or "").strip()
    try:
        if kty == "RSA" and isinstance(jwk.get("n"), str) and isinstance(jwk.get("e"), str):
            n_bytes = _decode_b64url(jwk["n"]).lstrip(b"\x00") or b"\x00"
            e_bytes = _decode_b64url(jwk["e"]).lstrip(b"\x00") or b"\x00"

            def _build_rsa(bld: int, bns: list[int]) -> None:
                bn_n = _LIB.BN_bin2bn(n_bytes, len(n_bytes), None)
                bn_e = _LIB.BN_bin2bn(e_bytes, len(e_bytes), None)
                bns.extend([bn_n, bn_e])
                _LIB.OSSL_PARAM_BLD_push_BN(bld, b"n", bn_n)
                _LIB.OSSL_PARAM_BLD_push_BN(bld, b"e", bn_e)

            return _pkey_from_ossl_params(b"RSA", _build_rsa)

        if kty == "EC" and isinstance(jwk.get("crv"), str) and isinstance(jwk.get("x"), str) and isinstance(jwk.get("y"), str):
            crv = jwk["crv"]
            if crv in JWK_CURVE_TO_OPENSSL:
                group_name, coord_len = JWK_CURVE_TO_OPENSSL[crv]
                x_raw = _decode_b64url(jwk["x"]).rjust(coord_len, b"\x00")[-coord_len:]
                y_raw = _decode_b64url(jwk["y"]).rjust(coord_len, b"\x00")[-coord_len:]
                uncompressed = b"\x04" + x_raw + y_raw
                pub_buf = ctypes.create_string_buffer(uncompressed, len(uncompressed))
                grp_bytes = group_name.encode("ascii")

                def _build_ec(bld: int, _bns: list[int]) -> None:
                    _LIB.OSSL_PARAM_BLD_push_utf8_string(bld, b"group", grp_bytes, len(grp_bytes))
                    _LIB.OSSL_PARAM_BLD_push_octet_string(bld, b"pub", pub_buf, len(uncompressed))

                return _pkey_from_ossl_params(b"EC", _build_ec)

        if kty == "OKP" and isinstance(jwk.get("crv"), str) and isinstance(jwk.get("x"), str):
            crv = jwk["crv"]
            if crv in {"Ed25519", "Ed448", "X25519", "X448"}:
                x_raw = _decode_b64url(jwk["x"])
                pub_buf = ctypes.create_string_buffer(x_raw, len(x_raw))

                def _build_okp(bld: int, _bns: list[int]) -> None:
                    _LIB.OSSL_PARAM_BLD_push_octet_string(bld, b"pub", pub_buf, len(x_raw))

                return _pkey_from_ossl_params(crv.encode("ascii"), _build_okp)

        if kty == "AKP" and isinstance(jwk.get("pub"), str):
            alg = str(jwk.get("alg") or "").upper()
            raw_pub = _decode_b64url(jwk["pub"])
            if alg in PQC_NAME_INFO:
                try:
                    pub_buf = ctypes.create_string_buffer(raw_pub, len(raw_pub))

                    def _build_akp(bld: int, _bns: list[int]) -> None:
                        _LIB.OSSL_PARAM_BLD_push_octet_string(bld, b"pub", pub_buf, len(raw_pub))

                    return _pkey_from_ossl_params(alg.encode("ascii"), _build_akp)
                except Exception:
                    kt, ks = PQC_NAME_INFO[alg]
                    return kt, ks, hashlib.sha256(raw_pub).hexdigest()
            return f"pqm ({alg or 'AKP'})", f"{len(raw_pub)} bytes", hashlib.sha256(raw_pub).hexdigest()
    except Exception:
        pass

    crv_fallback = jwk.get("crv")
    return (kty.lower() or "unknown", f"curve: {crv_fallback}" if crv_fallback else "unknown", None)
