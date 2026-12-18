"""Final Phase 11 push: complete server endpoints, OSV zip feeds, Sigstore EC/Ed25519/RSA, DEB/AAB, intelligence, and CLI."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from fixtures import build_elf64_fixture, build_pe64_fixture

from binscope.cli import main as cli_main
from binscope.dashboard.server import create_dashboard_server
from binscope.engine import analyze_bytes
from binscope.intelligence import evaluate_policy, explain_report, load_suppressions
from binscope.models import ComponentEntry, EvidenceItem, Finding
from binscope.verify import verify_pe_signature, verify_sigstore_bundle, verify_zip_signed_container
from binscope.vuln.matcher import query_osv_vulnerabilities
from binscope.vuln.updater import update_vuln_db

REPO_ROOT = Path(__file__).resolve().parents[1]


def _gen_self_signed_cert(key, cn: str = "dev@binscope.dev", expired: bool = False):
    now = datetime.datetime.now(datetime.timezone.utc)
    nb = now - datetime.timedelta(days=30)
    na = (now - datetime.timedelta(days=1)) if expired else (now + datetime.timedelta(days=30))
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
    )
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return builder.sign(key, None)
    return builder.sign(key, hashes.SHA256())


def _ar_entry(name: str, payload: bytes) -> bytes:
    hdr = f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
    pad = b"\n" if (len(payload) % 2 == 1) else b""
    return hdr + payload + pad


class Phase11FinalPushTests(unittest.TestCase):
    def test_verify_sigstore_ec_ed25519_rsa_and_pe_expired_cert(self) -> None:
        artifact = b"binscope-release-binary-bytes"
        dig_b64 = base64.b64encode(hashlib.sha256(artifact).digest()).decode("ascii")

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            # Ed25519 valid with Rekor -> valid; without Rekor -> untrusted; bad sig -> invalid
            ed_k = ed25519.Ed25519PrivateKey.generate()
            ed_c = _gen_self_signed_cert(ed_k)
            ed_sig = base64.b64encode(ed_k.sign(artifact)).decode("ascii")
            ed_der_b64 = base64.b64encode(ed_c.public_bytes(serialization.Encoding.DER)).decode("ascii")
            b_ed = tp / "ed.sigstore"
            b_ed.write_text(
                json.dumps(
                    {
                        "messageSignature": {"messageDigest": {"digest": dig_b64}, "signature": ed_sig},
                        "verificationMaterial": {"certificate": {"rawBytes": ed_der_b64}, "tlogEntries": [{"logIndex": 1}]},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(artifact, b_ed).status, "valid")

            # Wrong signature triggers InvalidSignature -> invalid
            b_bad = tp / "bad_sig.sigstore"
            b_bad.write_text(
                json.dumps(
                    {
                        "messageSignature": {"messageDigest": {"digest": dig_b64}, "signature": base64.b64encode(b"bad" * 20).decode("ascii")},
                        "verificationMaterial": {"certificate": {"rawBytes": ed_der_b64}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(artifact, b_bad).status, "invalid")

            # RSA expired certificate -> expired status
            rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            rsa_c = _gen_self_signed_cert(rsa_k, expired=True)
            rsa_sig = base64.b64encode(rsa_k.sign(artifact, padding.PKCS1v15(), hashes.SHA256())).decode("ascii")
            b_rsa = tp / "rsa.sigstore"
            b_rsa.write_text(
                json.dumps(
                    {
                        "messageSignature": {"messageDigest": {"digest": dig_b64}, "signature": rsa_sig},
                        "verificationMaterial": {"x509CertificateChain": {"certificates": [{"rawBytes": base64.b64encode(rsa_c.public_bytes(serialization.Encoding.DER)).decode("ascii")}]}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(artifact, b_rsa).status, "expired")

            # EC key untrusted without Rekor
            ec_k = ec.generate_private_key(ec.SECP256R1())
            ec_c = _gen_self_signed_cert(ec_k)
            ec_sig = base64.b64encode(ec_k.sign(artifact, ec.ECDSA(hashes.SHA256()))).decode("ascii")
            b_ec = tp / "ec.sigstore"
            b_ec.write_text(
                json.dumps(
                    {
                        "messageSignature": {"messageDigest": {"digest": dig_b64}, "signature": ec_sig},
                        "verificationMaterial": {"certificate": {"rawBytes": base64.b64encode(ec_c.public_bytes(serialization.Encoding.DER)).decode("ascii")}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(artifact, b_ec).status, "untrusted")

            # Corrupt APK/JAR signing certificate inside META-INF
            z_bad_cert = io.BytesIO()
            with zipfile.ZipFile(z_bad_cert, "w") as zf:
                zf.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\n")
                zf.writestr("META-INF/CERT.RSA", b"not-valid-pkcs7-der")
            self.assertIn(verify_zip_signed_container(z_bad_cert.getvalue(), "jar").status, {"invalid", "untrusted"})

            # PE expired PKCS#7 DER embedded directly into Authenticode WIN_CERTIFICATE
            import struct

            p7 = pkcs7.PKCS7SignatureBuilder().set_data(artifact).add_signer(rsa_c, rsa_k, hashes.SHA256()).sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
            pe_b = bytearray(build_pe64_fixture())
            lfanew = struct.unpack_from("<I", pe_b, 60)[0]
            dd_sec = lfanew + 24 + 112 + 4 * 8
            sec_off = len(pe_b)
            win_cert = struct.pack("<IHH", 8 + len(p7), 0x0200, 0x0002) + p7
            pe_b.extend(win_cert)
            struct.pack_into("<II", pe_b, dd_sec, sec_off, len(win_cert))
            v_pe = verify_pe_signature(bytes(pe_b))
            self.assertIn(v_pe.status, {"expired", "invalid", "untrusted"})

    def test_osv_zip_normalization_matcher_error_and_intelligence_paths(self) -> None:
        # Mock native OSV ZIP ecosystem feed & HTTP 500 error in matcher
        osv_zip = io.BytesIO()
        with zipfile.ZipFile(osv_zip, "w") as zf:
            zf.writestr(
                "PYSEC-2026-1.json",
                json.dumps(
                    {
                        "id": "PYSEC-2026-1",
                        "aliases": ["CVE-2026-7777"],
                        "summary": "OSV native zip schema test",
                        "database_specific": {"severity": "WEIRD_SEV"},
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI", "name": "urllibx", "purl": "pkg:pypi/urllibx"},
                                "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}],
                            }
                        ],
                    }
                ),
            )
            # Second entry shares alias to cover alias merge deduplication
            zf.writestr(
                "GHSA-2026-xxxx-yyyy.json",
                json.dumps(
                    {
                        "id": "GHSA-2026-xxxx-yyyy",
                        "aliases": ["CVE-2026-7777", "PYSEC-2026-1"],
                        "withdrawn": "2026-12-01T00:00:00Z",
                        "kev": True,
                        "epss_score": 0.42,
                        "affected": [{"package": {"ecosystem": "PyPI", "name": "urllibx"}}],
                    }
                ),
            )

        class MockOsvFeedConn:
            def __init__(self, *_a, **_k) -> None:
                pass

            def request(self, *_a, **_k) -> None:
                pass

            def getresponse(self):
                class R:
                    status = 200
                    def __init__(self) -> None:
                        self._d = osv_zip.getvalue()
                        self._i = 0
                    def read(self, n: int = -1) -> bytes:
                        if n is None or n < 0:
                            c, self._i = self._d[self._i:], len(self._d)
                            return c
                        c = self._d[self._i : self._i + n]
                        self._i += len(c)
                        return c
                return R()

            def close(self) -> None:
                return

        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "osv_vdb"
            with patch("http.client.HTTPSConnection", MockOsvFeedConn):
                man = update_vuln_db(osv_ecosystems=["PyPI"], db_dir=vdir)
                self.assertGreaterEqual(man["advisory_count"], 16)

            # Query OSV HTTP error & skipped components without versions
            class ErrConn:
                def __init__(self, *_a, **_k) -> None:
                    pass
                def request(self, *_a, **_k) -> None:
                    pass
                def getresponse(self):
                    class R:
                        status = 500
                        def read(self, _n=-1): return b""
                    return R()
                def close(self) -> None:
                    return

            self.assertEqual(query_osv_vulnerabilities([ComponentEntry(name="x", version="", ecosystem="pypi")]), [])
            with patch("http.client.HTTPSConnection", ErrConn), self.assertRaises(RuntimeError):
                query_osv_vulnerabilities([ComponentEntry(name="x", version="1.0", ecosystem="pypi")])

            # Intelligence: explain_report with valid & hallucinated AI summary + blocked capabilities + warn_unsigned
            rep = analyze_bytes(build_pe64_fixture(cfg=False), "intel.exe")
            rep.findings.append(Finding("CAP-BAD", "Bad", "high", "exec", "desc", "rec", evidence=[EvidenceItem("import", "x", "y")]))
            ver_blk = evaluate_policy(rep, {"blocked_capabilities": ["CAP-BAD"], "warn_unsigned": True})
            self.assertIn("Prohibited capability", ver_blk.violations[0])

            class FakeGoodAI:
                def summarize(self, _payload):
                    return "Validated static evidence summary without fake CVEs."

            class FakeHallucinatingAI:
                def summarize(self, _payload):
                    return "Fake CVE-2099-00001 invented"

            self.assertIsNotNone(explain_report(rep, ai_provider=FakeGoodAI())["ai_summary"])
            self.assertIsNone(explain_report(rep, ai_provider=FakeHallucinatingAI())["ai_summary"])

            sup_file = Path(tmp) / "sup.yml"
            sup_file.write_text("- rule_id: X\n  reason: r\n  expires: 2099-01-01\n", encoding="utf-8")
            self.assertEqual(len(load_suppressions(sup_file)), 1)

    def test_deb_suid_aab_dashboard_full_export_and_cli_exit_paths(self) -> None:
        # Full synthetic DEB (ar + control.tar.gz + data.tar.gz with SUID binary)
        ctrl_buf = io.BytesIO()
        with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as tf:
            ctrl_txt = b"Package: demo-agent\nVersion: 2.1.0\nArchitecture: amd64\n"
            ti = tarfile.TarInfo("control")
            ti.size = len(ctrl_txt)
            tf.addfile(ti, io.BytesIO(ctrl_txt))

        data_buf = io.BytesIO()
        elf_b = build_elf64_fixture()
        with tarfile.open(fileobj=data_buf, mode="w:gz") as tf:
            ti_so = tarfile.TarInfo("./usr/bin/helper.so")
            ti_so.size = len(elf_b)
            ti_so.mode = 0o4755  # SUID bit
            tf.addfile(ti_so, io.BytesIO(elf_b))
            ti_trav = tarfile.TarInfo("../escape.so")
            ti_trav.size = 4
            tf.addfile(ti_trav, io.BytesIO(b"abcd"))
            ti_sym = tarfile.TarInfo("./usr/bin/sym")
            ti_sym.type = tarfile.SYMTYPE
            ti_sym.linkname = "/bin/sh"
            tf.addfile(ti_sym)

        deb_bytes = (
            b"!<arch>\n"
            + _ar_entry("debian-binary/", b"2.0\n")
            + _ar_entry("control.tar.gz/", ctrl_buf.getvalue())
            + _ar_entry("data.tar.gz/", data_buf.getvalue())
        )
        deb_rep = analyze_bytes(deb_bytes, "demo.deb")
        self.assertEqual(deb_rep.components[0].name, "demo-agent")
        self.assertTrue(deb_rep.format_details.get("suid_sgid_entries"))

        # Full synthetic AAB bundle
        aab_buf = io.BytesIO()
        with zipfile.ZipFile(aab_buf, "w") as zf:
            zf.writestr("base/manifest/AndroidManifest.xml", '<manifest package="com.aab.app" xmlns:android="http://schemas.android.com/apk/res/android" android:versionName="1.0"><uses-permission android:name="android.permission.INTERNET"/></manifest>')
            zf.writestr("base/lib/arm64-v8a/libnative.so", elf_b)
            zf.writestr("base/dex/classes.dex", b"dex\n035\x00" + b"\x00" * 30 + b"dalvik/system/DexClassLoader")
        aab_rep = analyze_bytes(aab_buf.getvalue(), "release.aab")
        self.assertEqual(aab_rep.artifact_type, "aab")
        self.assertIn("arm64-v8a", aab_rep.format_details.get("native_abis", []))

        # Dashboard complete endpoint sweep + export formats + AI conv + plugins install + desktop picker
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            pe1 = tp / "v1.exe"
            pe2 = tp / "v2.exe"
            pe1.write_bytes(build_pe64_fixture(cfg=True))
            pe2.write_bytes(build_pe64_fixture(cfg=False))

            srv, _tok = create_dashboard_server(
                host="127.0.0.1",
                port=0,
                db_path=tp / "full.db",
                allow_local_paths=True,
                allow_desktop_picker=True,
                vuln_db_dir=tp / "vdb",
                plugins_dir=tp / "plgs",
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def post_json(ep: str, obj: dict) -> dict:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{ep}",
                        data=json.dumps(obj).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return json.loads(r.read().decode("utf-8"))

                id1 = post_json("/api/scan", {"path": str(pe1)})["id"]
                id2 = post_json("/api/scan", {"path": str(pe2)})["id"]
                self.assertEqual(post_json("/api/scan-dir", {"directory": str(tp)})["count"], 2)

                for fmt in ("json", "sarif", "markdown", "html", "cyclonedx", "spdx", "csv"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/reports/{id2}/export?format={fmt}", timeout=5) as r:
                        self.assertEqual(r.status, 200)

                self.assertIn("verdict", post_json("/api/policy/evaluate", {"report_id": id2, "baseline_id": id1, "policy": {"block_on_regression": True}}))
                self.assertIn("advisory_count", post_json("/api/vulndb/update", {"feed_json": {"advisories": [{"cve_id": "CVE-2026-1234", "package": "p", "ecosystem": "pypi", "affected_range": "<2"}]}}))
                post_json("/api/vulndb/update", {"feed_json": {"advisories": [{"cve_id": "CVE-2026-1235", "package": "q", "ecosystem": "pypi", "affected_range": "<2"}]}})
                self.assertIn("advisory_count", post_json("/api/vulndb/rollback", {}))

                post_json("/api/ai/groq/key", {"action": "save", "api_key": "gsk_temp_key_123456"})
                post_json("/api/ai/groq/key", {"action": "delete"})
                pv = post_json("/api/ai/preview", {"question": "Compare", "report_id": id2, "baseline_id": id1, "target_id": id2})
                self.assertFalse(pv["raw_binary_uploaded"])

                chat = post_json("/api/ai/chat", {"question": "Explain diff", "baseline_id": id1, "target_id": id2, "provider": "offline"})
                cid = chat["conversation_id"]
                for cfmt in ("markdown", "json"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ai/conversations/{cid}/export?format={cfmt}", timeout=5) as r:
                        self.assertEqual(r.status, 200)

                # Plugin install + disable via HTTP
                ins = post_json("/api/plugins/install", {"path": str(REPO_ROOT / "examples" / "plugins" / "sample_banner_rule")})
                self.assertEqual(ins["plugin_id"], "sample-banner-rule")
                post_json("/api/plugins/disable", {"plugin_id": "sample-banner-rule"})

                # Delete conversation & report
                urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/ai/conversations/{cid}", method="DELETE", headers={"Origin": f"http://127.0.0.1:{port}"}), timeout=5)
                urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/reports/{id1}", method="DELETE", headers={"Origin": f"http://127.0.0.1:{port}"}), timeout=5)
            finally:
                srv.shutdown()
                srv.server_close()

            # Extra CLI exit code branches + __main__ test via runpy
            pol = tp / "pol.yml"
            pol.write_text("block_on_regression: true\n", encoding="utf-8")
            self.assertEqual(cli_main(["diff", str(pe1), str(pe2), "--policy", str(pol), "-f", "markdown"]), 2)
            self.assertEqual(cli_main(["diff", str(pe1), str(pe2), "--fail-on-regression", "-f", "html"]), 2)
            self.assertEqual(cli_main(["scan", str(pe2), "--fail-on", "low"]), 2)
            self.assertEqual(cli_main(["release", str(tp), "--baseline-dir", str(tp), "--output-dir", str(tp / "rel_out")]), 0)
            self.assertEqual(cli_main(["plugin", "--plugins-dir", str(tp / "plgs"), "list"]), 0)
            self.assertEqual(cli_main(["plugin", "--plugins-dir", str(tp / "plgs"), "validate", "sample-banner-rule"]), 0)
            self.assertEqual(cli_main(["plugin", "--plugins-dir", str(tp / "plgs"), "enable", "sample-banner-rule"]), 0)
            self.assertEqual(cli_main(["plugin", "--plugins-dir", str(tp / "plgs"), "remove", "sample-banner-rule"]), 0)

            import runpy
            with patch("sys.argv", ["binscope", "rules"]):
                try:
                    runpy.run_module("binscope.__main__", run_name="__main__")
                except SystemExit as ex:
                    self.assertEqual(ex.code, 0)
