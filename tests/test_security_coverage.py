"""Targeted security-critical branch and edge-case tests for Phase 8 verification."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.diff import diff_reports
from binscope.engine import analyze_bytes
from binscope.intelligence import (
    consolidate_and_calibrate_findings,
    evaluate_policy,
    explain_report,
    load_policy,
    load_suppressions,
)
from binscope.models import ComponentEntry, EvidenceItem, Finding, VulnerabilityMatch
from binscope.rules.capabilities import apply_custom_rules, compute_risk_score, load_custom_rules
from binscope.safety import ArchiveBudget, check_zip_member_metadata, read_zip_member_safely
from binscope.utils import detect_artifact_type, is_valid_asar_header, read_cstring, redact_secret, safe_slice
from binscope.verify import (
    verify_artifact_signature,
    verify_macho_signature,
    verify_pe_signature,
    verify_sigstore_bundle,
    verify_zip_signed_container,
)
from binscope.vuln.matcher import match_offline_vulnerabilities
from binscope.vuln.version import compare_versions, version_in_range
from tests.fixtures import build_apk_fixture, build_elf64_fixture, build_pe64_fixture


class SecurityCoverageTests(unittest.TestCase):
    def test_utils_and_safety_edge_cases(self) -> None:
        self.assertEqual(redact_secret("short"), "*****")
        self.assertIn("[REDACTED", redact_secret("-----BEGIN RSA PRIVATE KEY-----\nABC"))
        self.assertEqual(safe_slice(b"abc", -1, 2), b"")
        self.assertEqual(safe_slice(b"abc", 10, 2), b"")
        self.assertEqual(read_cstring(b"abc", 10), "")
        self.assertEqual(read_cstring(b"hello", 0), "hello")

        self.assertFalse(is_valid_asar_header(b"tiny"))
        self.assertFalse(is_valid_asar_header(struct.pack("<IIII", 9, 8, 4, 2) + b"{}" + b"\x00" * 16))
        self.assertFalse(is_valid_asar_header(struct.pack("<IIII", 4, 16, 4, 5) + b"{bad!" + b"\x00" * 10))
        # Java classfile (0xCAFEBABE + major version 55) must NOT classify as Universal Mach-O
        java_cls = b"\xca\xfe\xba\xbe\x00\x00\x00\x37" + b"\x00" * 64
        self.assertEqual(detect_artifact_type("Foo.class", java_cls), "unknown")

        # ArchiveBudget max entries & check_zip_member_metadata
        b = ArchiveBudget(max_entries=1, max_member_bytes=100)
        zi_ok = zipfile.ZipInfo("a.txt")
        zi_ok.file_size = 50
        zi_ok.compress_size = 50
        self.assertTrue(check_zip_member_metadata(zi_ok, b))
        b.visited_entries = 1
        self.assertFalse(check_zip_member_metadata(zi_ok, b))

        zi_big = zipfile.ZipInfo("huge.bin")
        zi_big.file_size = 999
        zi_big.compress_size = 10
        self.assertFalse(check_zip_member_metadata(zi_big, ArchiveBudget(max_member_bytes=100)))

        # Redacted PEM placeholder must NOT trigger SECRET-EXPOSED, while real PEM body MUST trigger it
        redacted_rep = analyze_bytes(b"-----BEGIN PRIVATE KEY----- [REDACTED]\n", "notes.txt")
        self.assertNotIn("SECRET-EXPOSED", {f.rule_id for f in redacted_rep.findings})
        real_pem_rep = analyze_bytes(b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\n", "key.bin")
        self.assertIn("SECRET-EXPOSED", {f.rule_id for f in real_pem_rep.findings})
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as zf:
            zf.writestr("lie.txt", b"A" * 150000)
        with zipfile.ZipFile(io.BytesIO(bio.getvalue()), "r") as zf:
            info = zf.infolist()[0]
            info.file_size = 10
            tiny_b = ArchiveBudget(max_member_bytes=80000)
            self.assertIsNone(read_zip_member_safely(zf, info, tiny_b))
            self.assertIn(
                tiny_b.safety_events[0]["code"],
                {"ARCHIVE-HEADER-MISMATCH-BOMB", "ARCHIVE-CORRUPT-MEMBER"},
            )

    def test_version_and_vuln_matcher_edge_cases(self) -> None:
        self.assertEqual(compare_versions("1.0", "1.0.0"), 0)
        self.assertGreater(compare_versions("2.0", "1.9.9"), 0)
        self.assertGreater(compare_versions("2.0.0", "2.0.0-rc1"), 0)
        self.assertFalse(version_in_range("1.0", ""))
        self.assertTrue(version_in_range("1.0", "1.0"))
        self.assertFalse(version_in_range("1.0", "2.0"))
        self.assertFalse(version_in_range("1.0", ">1.0"))
        self.assertFalse(version_in_range("2.0", "<=1.5"))
        self.assertFalse(version_in_range("1.0", "==2.0"))
        self.assertFalse(version_in_range("1.0", "!=1.0"))

        # Missing version or mismatched ecosystem MUST NOT trigger CVE
        comps = [
            ComponentEntry(name="axios", version="", ecosystem="npm"),
            ComponentEntry(name="axios", version="1.5.0", ecosystem="pypi"),
            ComponentEntry(name="axios", version="1.5.0", ecosystem="npm", confidence=0.9),
        ]
        matches, meta = match_offline_vulnerabilities(comps)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].cve_id, "CVE-2023-45857")
        self.assertIn("database_timestamp", meta)

        with tempfile.TemporaryDirectory() as tmp:
            bad_ts_db = Path(tmp) / "bad_ts.json"
            bad_ts_db.write_text(json.dumps({"database_timestamp": "not-a-date", "advisories": []}), encoding="utf-8")
            _, bad_meta = match_offline_vulnerabilities(comps, db_path=bad_ts_db)
            self.assertIn("Unparseable", bad_meta["freshness_warning"])

    def test_verify_edge_cases_pe_macho_apk_sigstore(self) -> None:
        # Unsupported WIN_CERTIFICATE type
        pe_raw = bytearray(build_pe64_fixture(signed=False))
        opt_off = 0x80 + 24
        sec_entry = opt_off + 112 + 4 * 8
        cert_off = len(pe_raw)
        struct.pack_into("<II", pe_raw, sec_entry, cert_off, 16)
        pe_raw.extend(struct.pack("<IHH", 16, 0x0200, 0x0001) + b"\x00" * 8)
        self.assertEqual(verify_pe_signature(bytes(pe_raw)).status, "unsupported")

        # Out-of-bounds PE security directory offset
        pe_oob = bytearray(build_pe64_fixture(signed=False))
        struct.pack_into("<II", pe_oob, sec_entry, 0xFFFFFF, 16)
        self.assertEqual(verify_pe_signature(bytes(pe_oob)).status, "invalid")

        # Truncated PKCS#7 in WIN_CERTIFICATE
        pe_trunc = bytearray(build_pe64_fixture(signed=False))
        struct.pack_into("<II", pe_trunc, sec_entry, len(pe_trunc), 12)
        pe_trunc.extend(struct.pack("<IHH", 12, 0x0200, 0x0002) + b"\x01\x02\x03\x04")
        self.assertEqual(verify_pe_signature(bytes(pe_trunc)).status, "invalid")

        # Malformed Mach-O SuperBlob magic
        bad_macho = bytearray(build_pe64_fixture()[:256])
        struct.pack_into("<IIIIIIII", bad_macho, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0x200000, 0)
        struct.pack_into("<IIII", bad_macho, 32, 0x1D, 16, 128, 32)
        struct.pack_into(">III", bad_macho, 128, 0xBAD00000, 32, 0)
        self.assertEqual(verify_macho_signature(bytes(bad_macho)).status, "invalid")

        # Valid self-signed APK v1 SF+RSA signature -> untrusted
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.timezone.utc)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Self")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(subj)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        rsa_der = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(b"sf-data")
            .add_signer(cert, key, hashes.SHA256())
            .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
        )
        mf = b"Manifest-Version: 1.0\r\n\r\n"
        sf_dig = base64.b64encode(hashlib.sha256(mf).digest()).decode("ascii")
        bio_apk = io.BytesIO()
        with zipfile.ZipFile(bio_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"<manifest package='com.a.b'/>")
            zf.writestr("META-INF/MANIFEST.MF", mf)
            zf.writestr("META-INF/CERT.SF", f"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {sf_dig}\r\n")
            zf.writestr("META-INF/CERT.RSA", rsa_der)
        self.assertEqual(verify_zip_signed_container(bio_apk.getvalue(), "apk").status, "untrusted")

        # Corrupt ZIP
        self.assertEqual(verify_zip_signed_container(b"not-a-zip", "apk").status, "invalid")

        # Sigstore Ed25519 without Rekor log -> untrusted + invalid base64 + missing fields
        ed_key = ed25519.Ed25519PrivateKey.generate()
        ed_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed25519-dev")])
        ed_cert = (
            x509.CertificateBuilder()
            .subject_name(ed_subj)
            .issuer_name(ed_subj)
            .public_key(ed_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(ed_key, None)
        )
        payload = b"ed25519-payload"
        ed_sig = ed_key.sign(payload)
        bundle_ed = {
            "verificationMaterial": {
                "x509CertificateChain": {
                    "certificates": [{"rawBytes": base64.b64encode(ed_cert.public_bytes(serialization.Encoding.DER)).decode("ascii")}]
                }
            },
            "messageSignature": {
                "messageDigest": {"digest": base64.b64encode(hashlib.sha256(payload).digest()).decode("ascii")},
                "signature": base64.b64encode(ed_sig).decode("ascii"),
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bp = tdir / "ed.bundle"
            bp.write_text(json.dumps(bundle_ed), encoding="utf-8")
            self.assertEqual(verify_sigstore_bundle(payload, bp).status, "untrusted")

            bad_b64 = tdir / "bad.bundle"
            bad_b64.write_text(json.dumps({"messageSignature": {"messageDigest": {"digest": "!!!"}, "signature": "!!"}}), encoding="utf-8")
            self.assertEqual(verify_sigstore_bundle(payload, bad_b64).status, "invalid")

            empty_b = tdir / "empty.bundle"
            empty_b.write_text("{}", encoding="utf-8")
            self.assertEqual(verify_sigstore_bundle(payload, empty_b).status, "unsupported")

        self.assertEqual(verify_artifact_signature(b"data", "unknown").status, "unsigned")

    def test_capabilities_intelligence_and_diff_improvements(self) -> None:
        # Hardening improvements & RELRO upgrade in diff
        elf_old = analyze_bytes(build_elf64_fixture(pie=False, nx_stack=False, relro="none", canary=False), "old.so")
        elf_new = analyze_bytes(build_elf64_fixture(pie=True, nx_stack=True, relro="full", canary=True), "new.so")
        diff_imp = diff_reports(elf_old, elf_new)
        self.assertTrue(diff_imp.hardening_improvements)
        self.assertIn("RELRO upgraded", "\n".join(diff_imp.hardening_improvements))

        # Partial RELRO detection + APK allowBackup
        elf_partial = analyze_bytes(build_elf64_fixture(relro="partial"), "partial.so")
        self.assertIn("HARDEN-ELF-PARTIAL-RELRO", {f.rule_id for f in elf_partial.findings})

        apk_xml = (
            b"<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.x.y'>"
            b"<application android:allowBackup='true' android:debuggable='false'/>"
            b"</manifest>"
        )
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as zf:
            zf.writestr("AndroidManifest.xml", apk_xml)
        rep_apk = analyze_bytes(bio.getvalue(), "plain.apk")
        self.assertIn("APK-ALLOW-BACKUP", {f.rule_id for f in rep_apk.findings})

        # Custom YAML rules via match_imports and match_strings
        pe_rep = analyze_bytes(build_pe64_fixture(imports={"KERNEL32.dll": ["WinExec"]}, extra_strings=[b"powershell -enc AAA"]), "custom.exe")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rf = tdir / "r.yml"
            rf.write_text(
                "rules:\n"
                "  - id: C1\n    severity: high\n    match_imports: [WinExec]\n    match_strings: ['powershell -enc']\n",
                encoding="utf-8",
            )
            custom_f = apply_custom_rules(b"powershell -enc AAA", pe_rep, load_custom_rules(rf))
            self.assertEqual(len(custom_f), 1)
            self.assertEqual(custom_f[0].rule_id, "C1")

            pol_bad = tdir / "pol_bad.yml"
            pol_bad.write_text("- not_a_dict\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(pol_bad)

            sup_bad = tdir / "sup_bad.yml"
            sup_bad.write_text("bad_string", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_suppressions(sup_bad)

        # Policy block_critical_cves + explain_report risk tiers
        pe_rep.vulnerabilities.append(
            VulnerabilityMatch("CVE-2021-44228", "log4j-core", "2.14.1", "<2.15.0", "2.15.0", "critical", 0.95)
        )
        verdict = evaluate_policy(pe_rep, {"block_critical_cves": True, "block_severities": ["high"]})
        self.assertFalse(verdict.passed)
        exp = explain_report(pe_rep)
        self.assertIn("verdict_tier", exp)
        self.assertEqual(
            compute_risk_score(
                consolidate_and_calibrate_findings(
                    [Finding("X1", "t", "critical", "c", "d", evidence=[EvidenceItem("import", "a", "b"), EvidenceItem("script", "c", "d"), EvidenceItem("string", "e", "f")])]
                )
            ),
            25,
        )


if __name__ == "__main__":
    unittest.main()
