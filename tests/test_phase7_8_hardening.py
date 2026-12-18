"""Phases 7-8 hardening and edge-case tests: PE32, Fat Mach-O, safety limits, version ranges, policies."""

from __future__ import annotations

import http.client
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope import BinScopeClient, __version__
from binscope.analyzers.indicators import load_binary_file
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes
from binscope.integrations.rea import build_rea_followup_plan, load_rea_evidence_bundle
from binscope.intelligence import evaluate_policy
from binscope.reporters.csv_report import render_dir_csv
from binscope.reporters.terminal import render_diff_terminal, render_scan_terminal
from binscope.safety import ArchiveBudget, is_unsafe_archive_path, read_zip_member_safely
from binscope.verify import verify_artifact_signature, verify_checksums_file, verify_macho_signature
from binscope.vuln.matcher import query_osv_vulnerabilities
from binscope.vuln.version import compare_versions, version_in_range
from tests.fixtures import build_apk_fixture, build_elf64_fixture, build_macho64_fixture, build_pe64_fixture


def _build_pe32_minimal() -> bytes:
    """Build a minimal 32-bit PE32 executable."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    lfanew = 0x80
    struct.pack_into("<I", buf, 60, lfanew)
    buf[lfanew : lfanew + 4] = b"PE\x00\x00"
    opt_size = 224
    struct.pack_into("<HHIIIHH", buf, lfanew + 4, 0x014C, 1, 1700000000, 0, 0, opt_size, 0x0102)
    opt_off = lfanew + 24
    struct.pack_into("<H", buf, opt_off, 0x10B)
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)
    struct.pack_into("<I", buf, opt_off + 28, 0x400000)
    struct.pack_into("<I", buf, opt_off + 60, 0x400)
    struct.pack_into("<H", buf, opt_off + 68, 3)
    struct.pack_into("<H", buf, opt_off + 70, 0x0140)
    struct.pack_into("<I", buf, opt_off + 92, 16)
    sec_off = opt_off + opt_size
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off, b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
    buf[0x400:0x600] = b"\xc3" * 0x200
    return bytes(buf)


def _build_fat_macho_fixture() -> bytes:
    """Wrap Mach-O 64 slice inside a Universal Fat Mach-O header (0xCAFEBABE)."""
    slice_data = build_macho64_fixture()
    offset = 64
    fat_hdr = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, offset, len(slice_data), 12)
    return fat_hdr.ljust(offset, b"\x00") + slice_data


class Phase7And8HardeningTests(unittest.TestCase):
    def test_pe32_and_universal_fat_macho(self) -> None:
        pe32_rep = analyze_bytes(_build_pe32_minimal(), "legacy32.exe")
        self.assertEqual(pe32_rep.artifact_type, "pe")
        self.assertEqual(pe32_rep.architecture, "x86")
        self.assertEqual(pe32_rep.format_details["pe_format"], "PE32")
        self.assertTrue(pe32_rep.hardening.aslr)

        fat_rep = analyze_bytes(_build_fat_macho_fixture(), "universal_app")
        self.assertEqual(fat_rep.artifact_type, "macho")
        self.assertEqual(fat_rep.architecture, "arm64")
        self.assertEqual(fat_rep.format_details["architectures"], ["arm64"])

    def test_version_comparator_and_range_edge_cases(self) -> None:
        self.assertEqual(compare_versions("v2.1.0", "2.1"), 0)
        self.assertLess(compare_versions("2.0.0-beta1", "2.0.0"), 0)
        self.assertTrue(version_in_range("2.14.1", ">=2.0.0,<2.15.0"))
        self.assertFalse(version_in_range("2.15.0", ">=2.0.0,<2.15.0"))
        self.assertTrue(version_in_range("1.2.3", "==1.2.3,!=1.2.4"))
        self.assertFalse(version_in_range("", "<2.0.0"))
        self.assertTrue(version_in_range("3.0.1", ">3.0.0,<=3.0.1"))

    def test_archive_path_safety_and_file_size_guard(self) -> None:
        self.assertIsNotNone(is_unsafe_archive_path(""))
        self.assertIsNotNone(is_unsafe_archive_path("/etc/passwd"))
        self.assertIsNotNone(is_unsafe_archive_path("C:\\Windows\\System32\\evil.dll"))
        self.assertIsNotNone(is_unsafe_archive_path("a/\x00b.txt"))
        self.assertIsNotNone(is_unsafe_archive_path("sub/../../escape.so"))
        self.assertIsNone(is_unsafe_archive_path("lib/arm64-v8a/libnative.so"))

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "big.bin"
            p.write_bytes(b"X" * 2048)
            with self.assertRaises(ValueError):
                load_binary_file(p, max_bytes=1024)

    def test_signature_and_policy_edge_cases(self) -> None:
        self.assertEqual(verify_artifact_signature(b"not-a-pe", "pe").status, "unsupported")
        self.assertEqual(verify_macho_signature(b"bad-macho").status, "unsupported")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sums = tdir / "SHA256SUMS.txt"
            sums.write_text("# comment\n" + ("0" * 64) + "  other.bin\n", encoding="utf-8")
            art = tdir / "missing.bin"
            art.write_bytes(b"hello")
            self.assertEqual(verify_checksums_file(art, b"hello", sums).status, "unsigned")

        v1 = analyze_bytes(build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True), "v1.exe")
        v2 = analyze_bytes(
            build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=False, extra_strings=[b"https://new.example.org/x"]),
            "v2.exe",
        )
        diff = diff_reports(v1, v2)
        verdict_warn = evaluate_policy(v2, {"warn_unsigned": True, "warn_new_high_risk_indicators": True}, diff=diff)
        self.assertEqual(verdict_warn.verdict, "WARN")
        self.assertTrue(verdict_warn.passed)
        self.assertEqual(len(verdict_warn.warnings), 2)

        verdict_block = evaluate_policy(v2, {"max_risk_score": 1})
        self.assertEqual(verdict_block.verdict, "BLOCK")
        self.assertFalse(verdict_block.passed)

    def test_terminal_csv_rea_sdk_osv_and_zip_stream_bomb(self) -> None:
        pe_v1 = build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True, extra_strings=[b"http://test.example/a"])
        pe_v2 = build_pe64_fixture(aslr=False, dep=False, extra_strings=[b"http://test.example/b", b"AKIAIOSFODNN7EXAMPLE"])
        apk_v = build_apk_fixture(permissions=["android.permission.CAMERA", "android.permission.READ_SMS"], native_so=build_elf64_fixture())

        rep1 = analyze_bytes(pe_v1, "v1.exe")
        rep2 = analyze_bytes(pe_v2, "v2.exe")
        rep_apk = analyze_bytes(apk_v, "app.apk")

        term_scan = render_scan_terminal(rep_apk)
        self.assertIn("BinScope", term_scan)
        self.assertIn("Embedded Binaries", term_scan)

        diff = diff_reports(rep1, rep2)
        term_diff = render_diff_terminal(diff)
        self.assertIn("Hardening Regressions", term_diff)
        self.assertIn("New Indicators", term_diff)

        csv_dir = render_dir_csv([rep1, rep_apk])
        self.assertIn("target,sha256", csv_dir)
        self.assertIn("app.apk", csv_dir)

        plan = build_rea_followup_plan(rep_apk)
        self.assertEqual(plan["target_name"], "app.apk")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rea_mismatch = tdir / "rea_bad.json"
            rea_mismatch.write_text(json.dumps({"target_sha256": "0" * 64, "records": []}), encoding="utf-8")
            load_rea_evidence_bundle(rea_mismatch, rep1)
            self.assertTrue(any("differs" in w for w in rep1.warnings))

            # Exercise full BinScopeClient SDK surface
            d_v1 = tdir / "d1"
            d_v2 = tdir / "d2"
            out_b = tdir / "bundle"
            d_v1.mkdir()
            d_v2.mkdir()
            (d_v1 / "app.exe").write_bytes(pe_v1)
            (d_v2 / "app.exe").write_bytes(pe_v2)

            client = BinScopeClient(cache_dir=tdir / "cache")
            self.assertEqual(client.version, __version__)
            r_bytes = client.scan_bytes(pe_v1, "mem.exe")
            self.assertIn("BinScope Audit", client.export_report(r_bytes, "markdown"))
            self.assertIn("<!DOCTYPE html>", client.export_report(r_bytes, "html"))
            self.assertIn("sha256", client.export_report(r_bytes, "json"))
            self.assertEqual(len(client.scan_directory(d_v1)), 1)
            (d_v1 / "unsigned.exe").write_bytes(build_pe64_fixture(signed=False))
            self.assertEqual(client.verify(d_v1 / "unsigned.exe").status, "unsigned")
            self.assertIn(client.verify(d_v1 / "app.exe").status, {"invalid", "untrusted", "verification_unavailable"})
            self.assertIn("narrative", client.explain(r_bytes))
            pol = tdir / "pol.yml"
            pol.write_text("max_risk_score: 100\n", encoding="utf-8")
            self.assertTrue(client.evaluate_policy(r_bytes, pol).passed)
            rel_sum = client.release_bundle(d_v2, out_b, baseline_dir=d_v1)
            self.assertTrue(rel_sum["has_regression"])

        # Test mocked opt-in OSV HTTPS query parsing (strictly offline mocked HTTPSConnection)
        class _FakeHTTPResp:
            status = 200

            def read(self, _amt: int = -1) -> bytes:
                return json.dumps({"results": [{"vulns": [{"id": "GHSA-test-1234", "summary": "Test OSV match"}]}]}).encode("utf-8")

        class _FakeHTTPSConn:
            def __init__(self, *_a, **_kw) -> None:
                pass

            def request(self, *_a, **_kw) -> None:
                pass

            def getresponse(self) -> _FakeHTTPResp:
                return _FakeHTTPResp()

            def close(self) -> None:
                pass

        from binscope.models import ComponentEntry

        with patch.object(http.client, "HTTPSConnection", _FakeHTTPSConn):
            ov = query_osv_vulnerabilities([ComponentEntry(name="axios", version="1.5.0", ecosystem="npm")])
            self.assertEqual(len(ov), 1)
            self.assertEqual(ov[0].cve_id, "GHSA-test-1234")

        # Test ZIP cumulative budget overflow inside safety.read_zip_member_safely
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as zf:
            zf.writestr("big.txt", b"Z" * 4096)
        with zipfile.ZipFile(io.BytesIO(bio.getvalue()), "r") as zf:
            info = zf.infolist()[0]
            small_budget = ArchiveBudget(max_cumulative_uncompressed=1024)
            self.assertIsNone(read_zip_member_safely(zf, info, small_budget))
            self.assertTrue(small_budget.safety_events)


if __name__ == "__main__":
    unittest.main()
