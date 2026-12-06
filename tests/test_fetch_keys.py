from __future__ import annotations

import base64
import ctypes
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import fetch_keys  # noqa: E402
import generate_stats  # noqa: E402
import openssl_lib  # noqa: E402


# Real FIPS-204 ML-DSA-65 self-signed X.509 certificate (CN=pqm-signer.example.com)
SAMPLE_MLDSA65_CERT_PEM = """-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----
"""


# Bind minimal X509/CMS fixture generation helpers on `openssl_lib._LIB` for unit tests
_LIB = openssl_lib._LIB
_vp, _cp, _ci, _cul = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_ulong
for _fname, _args, _res in [
    ("EVP_PKEY_keygen_init", [_vp], _ci),
    ("EVP_PKEY_keygen", [_vp, ctypes.POINTER(_vp)], _ci),
    ("EVP_PKEY_CTX_set_rsa_keygen_bits", [_vp, _ci], _ci),
    ("EVP_PKEY_CTX_set_ec_paramgen_curve_nid", [_vp, _ci], _ci),
    ("X509_new", [], _vp),
    ("X509_set_version", [_vp, ctypes.c_long], _ci),
    ("X509_get_serialNumber", [_vp], _vp),
    ("ASN1_INTEGER_set_uint64", [_vp, ctypes.c_uint64], _ci),
    ("ASN1_TIME_new", [], _vp),
    ("ASN1_TIME_set_string", [_vp, _cp], _ci),
    ("ASN1_TIME_free", [_vp], None),
    ("X509_set1_notBefore", [_vp, _vp], _ci),
    ("X509_set1_notAfter", [_vp, _vp], _ci),
    ("X509_set_pubkey", [_vp, _vp], _ci),
    ("X509_NAME_add_entry_by_txt", [_vp, _cp, _ci, _cp, _ci, _ci, _ci], _ci),
    ("X509_set_issuer_name", [_vp, _vp], _ci),
    ("X509V3_EXT_conf_nid", [_vp, _vp, _ci, _cp], _vp),
    ("X509_add_ext", [_vp, _vp, _ci], _ci),
    ("X509_EXTENSION_free", [_vp], None),
    ("EVP_sha256", [], _vp),
    ("X509_sign", [_vp, _vp, _vp], _ci),
    ("OPENSSL_sk_new_null", [], _vp),
    ("OPENSSL_sk_push", [_vp, _vp], _ci),
    ("OPENSSL_sk_free", [_vp], None),
    ("CMS_sign", [_vp, _vp, _vp, _vp, ctypes.c_uint], _vp),
    ("i2d_CMS_bio", [_vp, _vp], _ci),
]:
    _f = getattr(_LIB, _fname)
    _f.argtypes = _args
    _f.restype = _res


def _gen_pkey(alg: str, *, rsa_bits: int = 2048, ec_curve: str = "prime256v1") -> int:
    pctx = _LIB.EVP_PKEY_CTX_new_from_name(None, alg.encode("ascii"), None)
    assert pctx
    try:
        assert _LIB.EVP_PKEY_keygen_init(pctx) == 1
        if alg == "RSA":
            assert _LIB.EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, rsa_bits) > 0
        elif alg == "EC":
            nid = _LIB.OBJ_txt2nid(ec_curve.encode("ascii"))
            assert _LIB.EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, nid) > 0
        pkey = ctypes.c_void_p()
        assert _LIB.EVP_PKEY_keygen(pctx, ctypes.byref(pkey)) == 1
        assert pkey.value
        return pkey.value
    finally:
        _LIB.EVP_PKEY_CTX_free(pctx)


def _make_cert_bytes(
    pkey_ptr: int,
    cn: str,
    *,
    not_before_str: str = "20260101000000Z",
    not_after_str: str = "20270101000000Z",
    ca: bool = False,
    san_dns: str | None = None,
    der: bool = False,
) -> tuple[bytes, int]:
    """Create a self-signed X.509 certificate in-process via OpenSSL libcrypto."""
    x = _LIB.X509_new()
    assert x
    assert _LIB.X509_set_version(x, 2) == 1
    assert _LIB.ASN1_INTEGER_set_uint64(_LIB.X509_get_serialNumber(x), 0x1234ABCD) == 1

    t_nb = _LIB.ASN1_TIME_new()
    t_na = _LIB.ASN1_TIME_new()
    try:
        assert _LIB.ASN1_TIME_set_string(t_nb, not_before_str.encode("ascii")) == 1
        assert _LIB.ASN1_TIME_set_string(t_na, not_after_str.encode("ascii")) == 1
        assert _LIB.X509_set1_notBefore(x, t_nb) == 1
        assert _LIB.X509_set1_notAfter(x, t_na) == 1
    finally:
        _LIB.ASN1_TIME_free(t_nb)
        _LIB.ASN1_TIME_free(t_na)

    assert _LIB.X509_set_pubkey(x, pkey_ptr) == 1
    subj = _LIB.X509_get_subject_name(x)
    cn_bytes = cn.encode("utf-8")
    assert _LIB.X509_NAME_add_entry_by_txt(subj, b"CN", 0x1001, cn_bytes, len(cn_bytes), -1, 0) == 1
    assert _LIB.X509_set_issuer_name(x, subj) == 1

    bc_val = b"critical,CA:TRUE" if ca else b"critical,CA:FALSE"
    ext_bc = _LIB.X509V3_EXT_conf_nid(None, None, 87, bc_val)  # NID_basic_constraints = 87
    assert ext_bc
    _LIB.X509_add_ext(x, ext_bc, -1)
    _LIB.X509_EXTENSION_free(ext_bc)

    if san_dns:
        san_val = f"DNS:{san_dns}".encode("ascii")
        ext_san = _LIB.X509V3_EXT_conf_nid(None, None, 85, san_val)  # NID_subject_alt_name = 85
        assert ext_san
        _LIB.X509_add_ext(x, ext_san, -1)
        _LIB.X509_EXTENSION_free(ext_san)

    assert _LIB.X509_sign(x, pkey_ptr, _LIB.EVP_sha256()) > 0
    writer = _LIB.i2d_X509_bio if der else _LIB.PEM_write_bio_X509
    out = openssl_lib._write_via_mem_bio(writer, x)
    return out, x


class FetchKeysTests(unittest.TestCase):
    def test_endpoints_toml_loads_without_collisions(self) -> None:
        endpoints = fetch_keys.load_endpoints(REPO_ROOT / "endpoints.toml")
        self.assertGreaterEqual(len(endpoints), 95)
        rel_paths = [ep.rel_path.as_posix().lower() for ep in endpoints]
        self.assertEqual(len(rel_paths), len(set(rel_paths)))
        sectors = {ep.sector for ep in endpoints}
        self.assertEqual(sectors, {"commercial", "us_gov", "us_mil", "intl_gov"})

    def test_fetch_url_bytes_retries_5_times_with_backoff(self) -> None:
        import requests

        sleeps: list[float] = []

        class _FakeResponse:
            def __init__(self, status_code: int, content: bytes = b"", headers: dict | None = None):
                self.status_code = status_code
                self.reason = "Test"
                self.content = content
                self.headers = headers or {}

        class _FakeSession:
            def __init__(self) -> None:
                self.calls = 0

            def get(self, url: str, timeout: float = 20.0, **kwargs):
                self.calls += 1
                if self.calls <= 2:
                    raise requests.ConnectionError("transient network drop")
                if self.calls <= 5:
                    return _FakeResponse(503)
                return _FakeResponse(200, b'{"keys": []}')

        sess = _FakeSession()
        body = fetch_keys.fetch_url_bytes(
            sess,  # type: ignore[arg-type]
            "https://example.com/jwks",
            max_retries=5,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(body, b'{"keys": []}')
        self.assertEqual(sess.calls, 6)  # 1 initial + 5 retries
        self.assertEqual(len(sleeps), 5)
        self.assertTrue(all(s > 0 for s in sleeps))

    def test_non_retryable_4xx_fails_fast_and_closes_response(self) -> None:
        sleeps: list[float] = []
        closed_count = 0

        class _Resp404:
            status_code = 404
            reason = "Not Found"
            content = b"missing"
            headers: dict[str, str] = {}

            def close(self) -> None:
                nonlocal closed_count
                closed_count += 1

        class _Session404:
            def __init__(self) -> None:
                self.calls = 0
                self.seen_timeouts: list[object] = []

            def get(self, url: str, timeout: object = None, **kwargs):
                self.calls += 1
                self.seen_timeouts.append(timeout)
                return _Resp404()

        sess = _Session404()
        with self.assertRaises(fetch_keys.NonRetryableHTTPError):
            fetch_keys.fetch_url_bytes(
                sess,  # type: ignore[arg-type]
                "https://example.com/gone",
                timeout=20.0,
                max_retries=5,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(sess.calls, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(closed_count, 1)
        self.assertEqual(sess.seen_timeouts, [(5.0, 20.0)])

    def test_retry_after_http_date_and_transient_200_interstitial_recovery(self) -> None:
        import datetime as dt
        import email.utils
        import requests

        future_dt = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=3)
        ra_secs = fetch_keys._parse_retry_after_seconds(email.utils.format_datetime(future_dt, usegmt=True))
        self.assertIsNotNone(ra_secs)
        assert ra_secs is not None
        self.assertGreater(ra_secs, 0.0)
        self.assertLessEqual(ra_secs, 5.0)

        valid_jwks = json.dumps(
            {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}
        ).encode()

        class _Resp:
            def __init__(self, body: bytes):
                self.status_code = 200
                self.reason = "OK"
                self.content = body
                self.headers: dict[str, str] = {}

        class _InterstitialThenValidSession:
            def __init__(self) -> None:
                self.calls = 0
                self.headers_seen: list[dict | None] = []

            def get(self, url: str, timeout: object = None, headers: dict | None = None):
                self.calls += 1
                self.headers_seen.append(headers)
                if self.calls == 1:
                    return _Resp(b"<html><body>CDN temporary edge error</body></html>")
                return _Resp(valid_jwks)

        ep = fetch_keys.Endpoint(vendor="Test", name="CDN", url="https://example.com/jwks")
        sess = _InterstitialThenValidSession()
        sleeps: list[float] = []
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            res = fetch_keys.process_endpoint(
                ep,
                out,
                run_timestamp="2026-12-06T01:00:00Z",
                session=sess,  # type: ignore[arg-type]
                sleep_fn=sleeps.append,
            )
            self.assertTrue(res.ok)
            self.assertEqual(sess.calls, 2)
            self.assertEqual(sess.headers_seen[1], {"Connection": "close"})
            self.assertEqual(res.added, ["k1.jwk.json"])

            # Now simulate k1 + k2 on disk, followed by a run where GET #1 omits k2 and probe #2 fails network
            jwks_both = json.dumps(
                {
                    "keys": [
                        {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
                        {"kty": "OKP", "crv": "Ed25519", "kid": "k2", "x": "P_1c4SX6fCavDcq6FRegWcVvaOKsp_aXHPEN1FcKDIA"},
                    ]
                }
            ).encode()

            class _FlakyProbeSession:
                def __init__(self, initial: bytes, fail_probe: bool = False):
                    self.initial = initial
                    self.fail_probe = fail_probe
                    self.calls = 0

                def get(self, url: str, timeout: object = None, headers: dict | None = None):
                    self.calls += 1
                    if self.calls == 1:
                        return _Resp(self.initial)
                    if self.fail_probe:
                        raise requests.ConnectionError("probe dropped")
                    return _Resp(self.initial)

            fetch_keys.process_endpoint(
                ep,
                out,
                run_timestamp="2026-12-06T01:30:00Z",
                session=_FlakyProbeSession(jwks_both),  # type: ignore[arg-type]
                prune=True,
                sleep_fn=sleeps.append,
            )
            res_flaky = fetch_keys.process_endpoint(
                ep,
                out,
                run_timestamp="2026-12-06T02:00:00Z",
                session=_FlakyProbeSession(valid_jwks, fail_probe=True),  # type: ignore[arg-type]
                prune=True,
                sleep_fn=sleeps.append,
            )
            self.assertTrue(res_flaky.ok)
            self.assertEqual(res_flaky.removed, [])
            self.assertEqual(res_flaky.files_total, 2)

    def test_vendor_and_url_to_dirname(self) -> None:
        self.assertEqual(fetch_keys.vendor_to_dirname("Google"), "google")
        self.assertEqual(fetch_keys.vendor_to_dirname("Hugging Face"), "hugging-face")
        self.assertEqual(fetch_keys.vendor_to_dirname("ID.me"), "id.me")
        self.assertEqual(
            fetch_keys.url_to_dirname("https://www.googleapis.com/oauth2/v3/certs"),
            "www.googleapis.com_oauth2_v3_certs",
        )
        self.assertEqual(
            fetch_keys.url_to_dirname(
                "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
            ),
            "www.googleapis.com_service_accounts_v1_jwk_securetoken_system.gserviceaccount.com",
        )
        self.assertEqual(
            fetch_keys.url_to_dirname("https://www.facebook.com/.well-known/oauth/openid/jwks/"),
            "www.facebook.com_.well-known_oauth_openid_jwks",
        )

    def test_rsa_and_ecc_cert_map_parsing(self) -> None:
        rsa_pk = _gen_pkey("RSA", rsa_bits=2048)
        ec_pk = _gen_pkey("EC", ec_curve="prime256v1")
        try:
            rsa_pem, x_rsa = _make_cert_bytes(rsa_pk, "rsa-signer.example.com", san_dns="rsa.example.com")
            ec_pem, x_ec = _make_cert_bytes(
                ec_pk,
                "ecc-signer.example.com",
                not_before_str="20260101000000Z",
                not_after_str="20260401000000Z",
            )
            _LIB.X509_free(x_rsa)
            _LIB.X509_free(x_ec)
        finally:
            _LIB.EVP_PKEY_free(rsa_pk)
            _LIB.EVP_PKEY_free(ec_pk)

        payload = json.dumps(
            {
                "kid-rsa": rsa_pem.decode("ascii"),
                "kid-ecc": ec_pem.decode("ascii"),
            }
        ).encode("utf-8")

        files = fetch_keys.parse_payload("https://example.com/certs", payload)
        self.assertEqual(sorted(files.keys()), ["kid-ecc.crt.pem", "kid-rsa.crt.pem"])

        rsa_out = fetch_keys.materialize_timestamps(
            "kid-rsa.crt.pem",
            files["kid-rsa.crt.pem"],
            first_seen="2026-12-06T00:00:00Z",
        )
        self.assertIn("# First Seen: 2026-12-06T00:00:00Z", rsa_out)
        self.assertIn("# Common Name (CN): rsa-signer.example.com", rsa_out)
        self.assertIn("# Not Before: 2026-01-01T00:00:00Z", rsa_out)
        self.assertIn("# Not After: 2027-01-01T00:00:00Z", rsa_out)
        self.assertIn("# Validity Window: 365 days (8760 hours)", rsa_out)
        self.assertIn("# Key Type: rsa", rsa_out)
        self.assertIn("# Key Size: 2048 bits", rsa_out)
        self.assertIn("# Subject Alternative Names: DNS:rsa.example.com", rsa_out)
        self.assertIn("-----BEGIN CERTIFICATE-----", rsa_out)

        ecc_out = files["kid-ecc.crt.pem"]
        self.assertIn("# Key Type: ecc", ecc_out)
        self.assertIn("# Key Size: 256 bits (curve: secp256r1 / P-256)", ecc_out)
        self.assertIn("# Validity Window: 90 days (2160 hours)", ecc_out)

        reloaded = openssl_lib.load_certificates_from_blob(rsa_out.encode("utf-8"))
        self.assertEqual(reloaded[0].serial_number, 0x1234ABCD)

    def test_pqm_mldsa65_certificate_parsing(self) -> None:
        files = fetch_keys.parse_payload(
            "https://example.com/pqm.pem",
            SAMPLE_MLDSA65_CERT_PEM.encode("ascii"),
        )
        self.assertEqual(len(files), 1)
        content = next(iter(files.values()))
        self.assertIn("# Common Name (CN): pqm-signer.example.com", content)
        self.assertIn("# Key Type: pqm (ML-DSA-65)", content)
        self.assertIn("# Key Size: 1952 bytes (15616 bits, NIST Level 3)", content)

    def test_der_pkcs7_and_zip_parsing(self) -> None:
        ec_pk = _gen_pkey("EC", ec_curve="secp384r1")
        x_ptr = 0
        try:
            der_bytes, x_ptr = _make_cert_bytes(
                ec_pk,
                "DoD Test Root CA",
                not_before_str="20260101000000Z",
                not_after_str="20360101000000Z",
                ca=True,
                der=True,
            )
            pem_bytes = openssl_lib._write_via_mem_bio(_LIB.PEM_write_bio_X509, x_ptr)

            # Build a real DER PKCS#7 / CMS certs-only bundle (CMS_PARTIAL | CMS_DETACHED = 0x4040)
            sk = _LIB.OPENSSL_sk_new_null()
            _LIB.OPENSSL_sk_push(sk, x_ptr)
            cms = _LIB.CMS_sign(None, None, sk, None, 0x4040)
            assert cms
            p7b_der = openssl_lib._write_via_mem_bio(_LIB.i2d_CMS_bio, cms)
            _LIB.CMS_ContentInfo_free(cms)
            _LIB.OPENSSL_sk_free(sk)
        finally:
            if x_ptr:
                _LIB.X509_free(x_ptr)
            _LIB.EVP_PKEY_free(ec_pk)

        der_files = fetch_keys.parse_payload("https://repo.fpki.gov/test.crt", der_bytes)
        self.assertEqual(len(der_files), 1)
        self.assertIn("# Key Size: 384 bits (curve: secp384r1 / P-384)", next(iter(der_files.values())))

        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("bundle/certs.der.p7b", p7b_der)
            zf.writestr("bundle/certs.pem", pem_bytes)
            zf.writestr("bundle/README.txt", b"ignore me")

        zip_files = fetch_keys.parse_payload("https://dl.dod.cyber.mil/test.zip", zbuf.getvalue())
        self.assertEqual(len(zip_files), 1)
        self.assertIn("# Common Name (CN): DoD Test Root CA", next(iter(zip_files.values())))

    def test_jwks_metadata_and_first_seen_preservation(self) -> None:
        jwks_v1 = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": "ed-key-1",
                    "use": "sig",
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                }
            ]
        }
        templates_1 = fetch_keys.parse_payload("https://example.com/jwks", json.dumps(jwks_v1).encode())

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            added, mod, rem = fetch_keys.sync_directory(
                tdir,
                templates_1,
                run_timestamp="2026-12-06T01:00:00Z",
            )
            self.assertEqual((added, mod, rem), (["ed-key-1.jwk.json"], [], []))
            saved_1 = json.loads((tdir / "ed-key-1.jwk.json").read_text())
            self.assertEqual(saved_1["_key_watcher"]["first_seen"], "2026-12-06T01:00:00Z")
            self.assertEqual(saved_1["_key_watcher"]["key_type"], "eddsa (Ed25519)")
            self.assertEqual(saved_1["_key_watcher"]["key_size"], "256 bits")
            self.assertNotIn("last_updated", saved_1["_key_watcher"])

            added2, mod2, rem2 = fetch_keys.sync_directory(
                tdir,
                templates_1,
                run_timestamp="2026-12-06T02:00:00Z",
            )
            self.assertEqual((added2, mod2, rem2), ([], [], []))

            jwks_v2 = {"keys": [{**jwks_v1["keys"][0], "alg": "EdDSA"}]}
            templates_2 = fetch_keys.parse_payload("https://example.com/jwks", json.dumps(jwks_v2).encode())
            added3, mod3, rem3 = fetch_keys.sync_directory(
                tdir,
                templates_2,
                run_timestamp="2026-12-06T03:00:00Z",
            )
            self.assertEqual((added3, mod3, rem3), ([], ["ed-key-1.jwk.json"], []))
            saved_3 = json.loads((tdir / "ed-key-1.jwk.json").read_text())
            self.assertEqual(saved_3["_key_watcher"]["first_seen"], "2026-12-06T01:00:00Z")
            self.assertEqual(saved_3["_key_watcher"]["last_updated"], "2026-12-06T03:00:00Z")

    def test_statistics_longitudinal_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "endpoints.toml"
            keys_dir = root / "keys"
            stats_dir = root / "stats"

            cfg.write_text(
                '[[endpoints]]\nvendor = "TestVendor"\nsector = "commercial"\n'
                'name = "Test JWKS"\nurl = "https://example.com/jwks"\n',
                encoding="utf-8",
            )
            ep = fetch_keys.load_endpoints(cfg)[0]
            ep_dir = keys_dir / ep.rel_path

            rsa_pk = _gen_pkey("RSA", rsa_bits=2048)
            try:
                rsa_pem, x_rsa = _make_cert_bytes(rsa_pk, "test1.example.com")
                _LIB.X509_free(x_rsa)
            finally:
                _LIB.EVP_PKEY_free(rsa_pk)

            t1 = fetch_keys.parse_payload("https://example.com/jwks", rsa_pem)
            fetch_keys.sync_directory(ep_dir, t1, run_timestamp="2026-12-06T01:00:00Z")

            changed1 = generate_stats.update_statistics(
                config_path=cfg,
                keys_dir=keys_dir,
                stats_dir=stats_dir,
                timestamp="2026-12-06T01:00:00Z",
            )
            self.assertTrue(changed1)

            changed2 = generate_stats.update_statistics(
                config_path=cfg,
                keys_dir=keys_dir,
                stats_dir=stats_dir,
                timestamp="2026-12-06T02:00:00Z",
            )
            self.assertFalse(changed2)

            t2 = fetch_keys.parse_payload(
                "https://example.com/jwks",
                SAMPLE_MLDSA65_CERT_PEM.encode("ascii"),
            )
            # With `prune=True`, vendor replacing RSA-2048 with ML-DSA-65 drops RSA -> 0 and raises PQM -> 1
            fetch_keys.sync_directory(ep_dir, t2, run_timestamp="2026-12-06T03:00:00Z", prune=True)

            line1_before = (stats_dir / "history.jsonl").read_text().splitlines()[0]
            changed3 = generate_stats.update_statistics(
                config_path=cfg,
                keys_dir=keys_dir,
                stats_dir=stats_dir,
                timestamp="2026-12-06T03:00:00Z",
            )
            self.assertTrue(changed3)

            history_lines = (stats_dir / "history.jsonl").read_text().strip().splitlines()
            self.assertEqual(len(history_lines), 2)
            # First line is untouched byte-for-byte (append-only)
            self.assertEqual(history_lines[0], line1_before)
            row1, row2 = json.loads(history_lines[0]), json.loads(history_lines[1])
            self.assertEqual((row1["rsa_count"], row1["pqm_count"]), (1, 0))
            self.assertEqual((row2["rsa_count"], row2["pqm_count"]), (0, 1))
            self.assertIn("pqm (ML-DSA-65) | 1952 bytes (15616 bits, NIST Level 3)", row2["type_sizes"])
            summary_md = (stats_dir / "SUMMARY.md").read_text()
            self.assertIn("RSA keys: **-1**", summary_md)
            self.assertIn("PQM keys: **+1**", summary_md)

    def test_multi_sample_verification_prevents_load_balancer_flapping(self) -> None:
        jwks_both = json.dumps(
            {
                "keys": [
                    {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
                    {"kty": "OKP", "crv": "Ed25519", "kid": "k2", "x": "P_1c4SX6fCavDcq6FRegWcVvaOKsp_aXHPEN1FcKDIA"},
                ]
            }
        ).encode()
        jwks_only_k1 = json.dumps(
            {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}
        ).encode()

        class _Resp:
            def __init__(self, body: bytes):
                self.status_code = 200
                self.reason = "OK"
                self.content = body
                self.headers: dict[str, str] = {}

        class _StaggeredPoolSession:
            def __init__(self, payloads: list[bytes]):
                self.payloads = list(payloads)
                self.idx = 0

            def get(self, url: str, timeout: float = 20.0, headers: dict | None = None):
                body = self.payloads[min(self.idx, len(self.payloads) - 1)]
                self.idx += 1
                return _Resp(body)

        ep = fetch_keys.Endpoint(vendor="Test", name="Pool", url="https://example.com/jwks")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            # Initial sync writes both k1 and k2
            res1 = fetch_keys.process_endpoint(
                ep,
                out,
                run_timestamp="2026-12-06T01:00:00Z",
                session=_StaggeredPoolSession([jwks_both]),  # type: ignore[arg-type]
                prune=True,
            )
            self.assertEqual(res1.files_total, 2)

            # Staggered replica omits k2 on GET #1, returns both on verification GET #2 -> no removal!
            res2 = fetch_keys.process_endpoint(
                ep,
                out,
                run_timestamp="2026-12-06T02:00:00Z",
                session=_StaggeredPoolSession([jwks_only_k1, jwks_both]),  # type: ignore[arg-type]
                prune=True,
            )
            self.assertEqual((res2.added, res2.modified, res2.removed), ([], [], []))
            self.assertEqual(res2.files_total, 2)

            # Genuinely retired key: all verification GETs omit k2 -> k2 cleanly pruned!
            res3 = fetch_keys.process_endpoint(
                ep,
                out,
                run_timestamp="2026-12-06T03:00:00Z",
                session=_StaggeredPoolSession([jwks_only_k1, jwks_only_k1, jwks_only_k1, jwks_only_k1]),  # type: ignore[arg-type]
                prune=True,
            )
            self.assertEqual(res3.removed, ["k2.jwk.json"])
            self.assertEqual(res3.files_total, 1)


if __name__ == "__main__":
    unittest.main()
