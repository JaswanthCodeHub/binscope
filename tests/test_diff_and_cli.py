"""Tests for release diffing, SARIF/HTML/Markdown reporters, and CLI exit gates."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.cli import main as cli_main
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes
from binscope.reporters.html_report import render_diff_html, render_scan_html
from binscope.reporters.markdown import render_diff_markdown, render_scan_markdown
from binscope.reporters.sarif import render_diff_sarif, render_scan_sarif
from tests.fixtures import build_apk_fixture, build_elf64_fixture, build_pe64_fixture


class DiffAndCliTests(unittest.TestCase):
    def test_release_diff_catches_hardening_regression_and_new_iocs(self) -> None:
        v1 = analyze_bytes(
            build_pe64_fixture(
                aslr=True,
                dep=True,
                cfg=True,
                signed=True,
                imports={"KERNEL32.dll": ["GetCurrentProcessId"]},
                extra_strings=[b"https://api.example.com/v1"],
            ),
            "app-v1.exe",
        )
        v2 = analyze_bytes(
            build_pe64_fixture(
                aslr=False,
                dep=True,
                cfg=False,
                signed=False,
                imports={"KERNEL32.dll": ["GetCurrentProcessId", "CreateProcessW"]},
                extra_strings=[
                    b"https://api.example.com/v1",
                    b"https://evil-cdn.example.net/dropper",
                ],
            ),
            "app-v2.exe",
        )
        diff = diff_reports(v1, v2)
        self.assertTrue(diff.has_regressions())
        self.assertGreater(diff.risk_score_delta, 0)
        self.assertTrue(any("ASLR" in r for r in diff.hardening_regressions))
        self.assertTrue(any("Code/Package Signature" in r for r in diff.hardening_regressions))
        self.assertIn("KERNEL32.dll!CreateProcessW", diff.added_imports)
        self.assertTrue(any(i["value"] == "https://evil-cdn.example.net/dropper" for i in diff.added_indicators))

        sarif = json.loads(render_diff_sarif(diff))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])
        self.assertIn("Hardening Regressions", render_diff_markdown(diff))
        self.assertIn("BinScope Release Diff", render_diff_html(diff))

    def test_apk_embedded_so_diff_propagates_regression(self) -> None:
        so_v1 = build_elf64_fixture(pie=True, nx_stack=True, relro="full", canary=True)
        so_v2 = build_elf64_fixture(pie=True, nx_stack=False, relro="none", canary=True)
        apk_v1 = analyze_bytes(build_apk_fixture(native_so=so_v1), "app-1.0.apk")
        apk_v2 = analyze_bytes(build_apk_fixture(native_so=so_v2), "app-1.1.apk")
        diff = diff_reports(apk_v1, apk_v2)
        self.assertTrue(diff.embedded_diffs)
        self.assertTrue(any("lib/arm64-v8a/libnative.so" in r for r in diff.hardening_regressions))

    def test_html_report_escapes_xss_strings(self) -> None:
        raw = build_pe64_fixture(
            pdb_path="C:\\Users\\<script>alert(1)</script>\\demo.pdb",
            exports=["<img src=x onerror=alert(1)>"],
        )
        rep = analyze_bytes(raw, "xss-<script>test</script>.exe")
        html_out = render_scan_html(rep)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertNotIn("<script>test</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("&lt;script&gt;test&lt;/script&gt;", html_out)

    def test_sarif_and_cli_exit_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1_path = tmp_dir / "v1.exe"
            v2_path = tmp_dir / "v2.exe"
            sarif_path = tmp_dir / "report.sarif"
            md_path = tmp_dir / "report.md"

            v1_path.write_bytes(build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True))
            v2_path.write_bytes(
                build_pe64_fixture(
                    aslr=False,
                    dep=False,
                    rwx_text=True,
                    extra_strings=[b"AKIAIOSFODNN7EXAMPLE"],
                )
            )

            # High/critical findings trigger exit code 2 when --fail-on is set
            rc_fail = cli_main(["scan", str(v2_path), "--format", "sarif", "-o", str(sarif_path), "--fail-on", "high"])
            self.assertEqual(rc_fail, 2)
            sarif_obj = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_obj["version"], "2.1.0")
            self.assertTrue(sarif_obj["runs"][0]["results"])

            # Diff regression gate triggers exit code 2
            rc_diff = cli_main(
                ["diff", str(v1_path), str(v2_path), "--format", "markdown", "-o", str(md_path), "--fail-on-regression"]
            )
            self.assertEqual(rc_diff, 2)
            self.assertIn("BinScope Release Diff", md_path.read_text(encoding="utf-8"))

            # Rules subcommand succeeds
            self.assertEqual(cli_main(["rules"]), 0)

            # Scan markdown validates cleanly
            self.assertIn("BinScope Audit", render_scan_markdown(analyze_bytes(v1_path.read_bytes(), "v1.exe")))

    def test_scan_dir_and_cyclonedx_sbom_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dist_dir = tmp_dir / "dist"
            dist_dir.mkdir()
            exe_path = dist_dir / "app.exe"
            so_path = dist_dir / "libhelper.so"
            (dist_dir / "notes.txt").write_text("ignored text file", encoding="utf-8")

            exe_path.write_bytes(build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True))
            so_path.write_bytes(build_elf64_fixture(pie=True, nx_stack=True, relro="full", canary=True))

            dir_json = tmp_dir / "dir_report.json"
            rc_dir = cli_main(["scan-dir", str(dist_dir), "--format", "json", "-o", str(dir_json)])
            self.assertEqual(rc_dir, 0)
            dir_items = json.loads(dir_json.read_text(encoding="utf-8"))
            self.assertEqual(len(dir_items), 2)
            self.assertEqual({item["target_name"] for item in dir_items}, {"app.exe", "libhelper.so"})

            sbom_path = tmp_dir / "bom.cdx.json"
            rc_sbom = cli_main(["sbom", str(exe_path), "-o", str(sbom_path)])
            self.assertEqual(rc_sbom, 0)
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(sbom["specVersion"], "1.5")
            comp_names = {c["name"] for c in sbom["components"]}
            self.assertIn("KERNEL32.dll", comp_names)
            self.assertIn("WS2_32.dll", comp_names)

    def test_release_bundle_cli_with_baseline_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1_dir = tmp_dir / "v1"
            v2_dir = tmp_dir / "v2"
            out_dir = tmp_dir / "bundle"
            v1_dir.mkdir()
            v2_dir.mkdir()

            (v1_dir / "client.exe").write_bytes(build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True))
            (v1_dir / "libcore.so").write_bytes(build_elf64_fixture(pie=True, nx_stack=True, relro="full"))

            (v2_dir / "client.exe").write_bytes(build_pe64_fixture(aslr=False, dep=True, cfg=False, signed=False))
            (v2_dir / "libcore.so").write_bytes(build_elf64_fixture(pie=True, nx_stack=True, relro="full"))

            rc = cli_main(
                [
                    "release",
                    str(v2_dir),
                    "--output-dir",
                    str(out_dir),
                    "--baseline-dir",
                    str(v1_dir),
                    "--fail-on-regression",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertTrue((out_dir / "SHA256SUMS.txt").is_file())
            self.assertTrue((out_dir / "release-audit.md").is_file())
            self.assertTrue((out_dir / "release-audit.html").is_file())
            self.assertTrue((out_dir / "release-audit.sarif").is_file())
            self.assertTrue((out_dir / "release-diff.md").is_file())
            self.assertTrue((out_dir / "sboms" / "client.exe.cdx.json").is_file())
            self.assertIn("client.exe", (out_dir / "SHA256SUMS.txt").read_text(encoding="utf-8"))
            self.assertIn("REGRESSION", (out_dir / "release-diff.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
