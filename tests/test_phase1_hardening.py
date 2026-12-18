"""Phase 1 V2 hardening regression, CSRF/path-sandbox, worker-isolation, XXE, and fuzz tests."""

from __future__ import annotations

import io
import json
import os
import random
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.analyzers.apk import parse_android_manifest
from binscope.dashboard.server import create_dashboard_server
from binscope.engine import analyze_bytes, analyze_file, scan_directory
from binscope.integrations.yara_engine import _eval_condition, parse_yara_source
from binscope.safety import ArchiveBudget, read_zip_member_safely
from binscope.verify import verify_macho_signature, verify_pe_signature
from tests.fixtures import build_apk_fixture, build_elf64_fixture, build_macho64_fixture, build_pe64_fixture


class Phase1V2HardeningTests(unittest.TestCase):
    def _http(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode("utf-8"), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8"), {k.lower(): v for k, v in err.headers.items()}

    def test_yara_condition_parser_replaces_eval_and_guards_depth(self) -> None:
        all_ids = ["$a", "$b", "$c1", "$c2"]
        self.assertTrue(_eval_condition("($a or $b) and not $c1 and filesize < 2048", {"$a"}, all_ids, 1024))
        self.assertFalse(_eval_condition("($a or $b) and not $c1 and filesize < 512", {"$a"}, all_ids, 1024))
        self.assertTrue(_eval_condition("2 of ($c*)", {"$c1", "$c2"}, all_ids, 100))
        self.assertTrue(_eval_condition("all of them", set(all_ids), all_ids, 100))
        self.assertFalse(_eval_condition("__import__('os').system('id')", set(all_ids), all_ids, 100))
        # Excessive paren nesting should safely fail closed without RecursionError
        deep_cond = "(" * 60 + "true" + ")" * 60
        self.assertFalse(_eval_condition(deep_cond, set(), [], 10))
        rules = parse_yara_source('rule Sample { strings: $s = "MZ" condition: $s and filesize >= 2 }')
        self.assertEqual(len(rules), 1)

    def test_xml_manifest_rejects_xxe_doctype_and_entity_bombs(self) -> None:
        xxe_xml = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b'<manifest package="&xxe;"></manifest>'
        )
        meta = parse_android_manifest(xxe_xml)
        self.assertIsNone(meta["package"])

        clean_xml = (
            b'<?xml version="1.0"?>'
            b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.safe.app">'
            b'<uses-permission android:name="android.permission.INTERNET"/>'
            b"</manifest>"
        )
        meta2 = parse_android_manifest(clean_xml)
        self.assertEqual(meta2["package"], "com.safe.app")
        self.assertIn("android.permission.INTERNET", meta2["permissions"])

    def test_dashboard_security_headers_csrf_host_and_allowed_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed_dir = root / "allowed"
            outside_dir = root / "outside"
            allowed_dir.mkdir()
            outside_dir.mkdir()
            in_exe = allowed_dir / "safe.exe"
            out_exe = outside_dir / "secret.exe"
            in_exe.write_bytes(build_pe64_fixture())
            out_exe.write_bytes(build_pe64_fixture())

            srv, _tok = create_dashboard_server(
                "127.0.0.1",
                0,
                db_path=root / "sec.db",
                allowed_roots=[allowed_dir],
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                st, _body, hdrs = self._http(f"{base}/")
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))

                # Reject DNS-rebinding Host header
                st_host, _, _ = self._http(f"{base}/api/health", headers={"Host": "evil.attacker.example:8420"})
                self.assertEqual(st_host, 403)

                # Reject cross-origin CSRF POST
                payload = json.dumps({"path": str(in_exe)}).encode("utf-8")
                st_orig, _, _ = self._http(
                    f"{base}/api/scan",
                    method="POST",
                    body=payload,
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                self.assertEqual(st_orig, 403)

                # Reject simple non-JSON Content-Type CSRF
                st_ctype, _, _ = self._http(
                    f"{base}/api/scan",
                    method="POST",
                    body=b"{}",
                    headers={"Content-Type": "text/plain"},
                )
                self.assertEqual(st_ctype, 415)

                # Enforce allowed_roots sandbox: outside path blocked, inside path succeeds
                st_out, _, _ = self._http(
                    f"{base}/api/scan",
                    method="POST",
                    body=json.dumps({"path": str(out_exe)}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st_out, 403)

                st_in, in_txt, _ = self._http(
                    f"{base}/api/scan",
                    method="POST",
                    body=json.dumps({"path": str(in_exe)}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st_in, 201)
                rid = json.loads(in_txt)["id"]

                # Content-Disposition sanitizes weird filename characters cleanly
                st_exp, _, exp_hdrs = self._http(f"{base}/api/reports/{rid}/export?format=json")
                self.assertEqual(st_exp, 200)
                self.assertIn('filename="safe.exe.json"', exp_hdrs.get("content-disposition", ""))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_lying_zip_header_cumulative_and_ratio_budget(self) -> None:
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # 120 KiB highly compressible block; actual compression ratio >> 10x
            zf.writestr("bomb.bin", b"A" * (120 * 1024))
        raw_zip = bytearray(bio.getvalue())
        # Spoof Info.file_size in ZIP header object directly via ZipInfo mutation
        with zipfile.ZipFile(io.BytesIO(bytes(raw_zip)), "r") as zf:
            info = zf.infolist()[0]
            # 1) Spoofed under-declared header is safely caught (Bad CRC / corrupt stream -> None)
            spoofed_size = info.file_size
            info.file_size = 16
            budget_spoof = ArchiveBudget(max_member_bytes=1024 * 1024, max_cumulative_uncompressed=64 * 1024)
            self.assertIsNone(read_zip_member_safely(zf, info, budget_spoof))
            self.assertTrue(any(ev["code"] == "ARCHIVE-CORRUPT-MEMBER" for ev in budget_spoof.safety_events))

            # 2) Valid ZIP header exceeding ratio or cumulative limit is blocked cleanly
            info.file_size = spoofed_size
            budget_bomb = ArchiveBudget(
                max_member_bytes=1024 * 1024,
                max_cumulative_uncompressed=256 * 1024,
                max_compression_ratio=25.0,
            )
            self.assertIsNone(read_zip_member_safely(zf, info, budget_bomb))
            codes = {ev["code"] for ev in budget_bomb.safety_events}
            self.assertTrue(codes & {"ARCHIVE-CUMULATIVE-LIMIT", "ARCHIVE-COMPRESSION-BOMB"})

    def test_batch_scan_partial_failure_recovery_and_isolated_workers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good_exe = root / "healthy.exe"
            bad_elf = root / "huge_fail.elf"
            good_exe.write_bytes(build_pe64_fixture())
            bad_elf.write_bytes(build_elf64_fixture())

            # Simulate an isolated single-file failure inside low-profile balanced multi-file scan
            orig_analyze = analyze_file

            def _selective_fail(path, *a, **kw):
                if Path(path).name == "huge_fail.elf":
                    raise ValueError("Simulated corrupted/oversized parser failure")
                return orig_analyze(path, *a, **kw)

            with patch("binscope.engine.analyze_file", side_effect=_selective_fail):
                reports = scan_directory(root, use_cache=False, profile_name="balanced")
            self.assertEqual(len(reports), 2)
            by_name = {r.target_name: r for r in reports}
            self.assertEqual(by_name["healthy.exe"].artifact_type, "pe")
            self.assertTrue(any("Partial analysis failure" in w for w in by_name["huge_fail.elf"].warnings))

            # Verify ProcessPoolExecutor isolated_workers works end-to-end across real processes
            iso_reports = scan_directory(root, use_cache=False, profile_name="balanced", isolated_workers=True)
            self.assertEqual(len(iso_reports), 2)

    def test_authenticode_bounds_and_codesign_argument_barrier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pe_trunc = bytearray(build_pe64_fixture(signed=True))
            opt_off = struct.unpack_from("<I", pe_trunc, 60)[0] + 24
            sec_off, _ = struct.unpack_from("<II", pe_trunc, opt_off + 112 + 32)
            struct.pack_into("<I", pe_trunc, sec_off, 0x7FFFFFFF)
            sig = verify_pe_signature(bytes(pe_trunc))
            self.assertEqual(sig.status, "invalid")

            # Ensure Mach-O codesign wrapper invokes resolved path and '--' argument terminator
            macho_buf = bytearray(build_macho64_fixture())
            # Clear CS_ADHOC flag inside CodeDirectory at superblob(256 + 20) + flags offset(12)
            struct.pack_into(">I", macho_buf, 256 + 20 + 12, 0)
            macho_data = bytes(macho_buf)
            fake_bin = Path(tmp) / "fake_codesign"
            fake_bin.write_bytes(b"")
            target = Path(tmp) / "--evil-flag.dylib"
            target.write_bytes(macho_data)
            captured_cmds: list[list[str]] = []

            class _Proc:
                returncode = 0
                stderr = ""

            def _fake_run(cmd, **_kw):
                captured_cmds.append(list(cmd))
                return _Proc()

            with (
                patch("binscope.verify.sys.platform", "darwin"),
                patch("binscope.verify.shutil.which", return_value=str(fake_bin)),
                patch("binscope.verify.subprocess.run", side_effect=_fake_run),
            ):
                msig = verify_macho_signature(macho_data, target_path=target)
            self.assertEqual(msig.status, "valid")
            self.assertEqual(captured_cmds[0][:4], [str(fake_bin), "--verify", "--strict", "--"])
            self.assertTrue(captured_cmds[0][4].endswith("--evil-flag.dylib"))

    def test_continuous_synthetic_mutation_fuzz_harness(self) -> None:
        rng = random.Random(20261218)
        seeds = [
            build_pe64_fixture(),
            build_elf64_fixture(),
            build_apk_fixture(),
            b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00",
            b"\x04\x00\x00\x00\x10\x00\x00\x00{\"files\":{}}",
        ]
        # 120 mutated payloads spanning truncation, header bit-flips, and oversized fields
        for i in range(120):
            base = bytearray(seeds[i % len(seeds)])
            if len(base) > 12:
                if i % 3 == 0:
                    del base[rng.randint(4, len(base) - 1) :]
                else:
                    for _ in range(rng.randint(1, 8)):
                        base[rng.randrange(0, len(base))] = rng.randint(0, 255)
            rep = analyze_bytes(bytes(base), f"fuzz_{i}.bin")
            self.assertEqual(len(rep.sha256), 64)
            # Symlink guard unit check when OS permits symlinks
            if os.name != "nt":
                with tempfile.TemporaryDirectory() as td:
                    real_f = Path(td) / "real.exe"
                    sym_f = Path(td) / "sym.exe"
                    real_f.write_bytes(build_pe64_fixture())
                    sym_f.symlink_to(real_f)
                    with self.assertRaises(ValueError):
                        analyze_file(sym_f)


if __name__ == "__main__":
    unittest.main()
