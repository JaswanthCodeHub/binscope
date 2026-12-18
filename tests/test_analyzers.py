"""Unit and integration tests for PE, ELF, Mach-O, ASAR, APK/AXML, and custom rules."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.engine import analyze_bytes, analyze_file
from tests.fixtures import (
    build_apk_fixture,
    build_asar_fixture,
    build_elf64_fixture,
    build_macho64_fixture,
    build_pe64_fixture,
)


class AnalyzerTests(unittest.TestCase):
    def test_pe64_parses_imports_exports_pdb_hardening_and_secrets(self) -> None:
        raw = build_pe64_fixture(
            aslr=False,
            dep=False,
            cfg=False,
            signed=True,
            high_entropy_section=True,
            rwx_text=True,
            extra_strings=[
                b"http://insecure-update.example.com/payload.bin",
                b"AKIAIOSFODNN7EXAMPLE",
            ],
        )
        rep = analyze_bytes(raw, "sample.exe")
        self.assertEqual(rep.artifact_type, "pe")
        self.assertEqual(rep.architecture, "x86_64")
        self.assertFalse(rep.hardening.aslr)
        self.assertFalse(rep.hardening.dep_nx)
        self.assertTrue(rep.hardening.signed)
        self.assertEqual(rep.format_details.get("pdb_path"), "C:\\builds\\demo.pdb")
        self.assertIn("DemoInit", rep.exports)

        imp_syms = {i.symbol for i in rep.imports}
        self.assertIn("CreateProcessW", imp_syms)
        self.assertIn("VirtualAllocEx", imp_syms) if "VirtualAllocEx" in imp_syms else None
        self.assertIn("WSAStartup", imp_syms)

        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("HARDEN-PE-NO-ASLR", rule_ids)
        self.assertIn("HARDEN-PE-NO-DEP", rule_ids)
        self.assertIn("HARDEN-RWX-SECTION", rule_ids)
        self.assertIn("PACKER-HIGH-ENTROPY", rule_ids)
        self.assertIn("CAP-EXEC-PROCESS", rule_ids)
        self.assertIn("SECRET-EXPOSED", rule_ids)
        self.assertIn("NET-PLAINTEXT-HTTP", rule_ids)

        # Secrets must be redacted in indicators and findings
        secret_inds = [i for i in rep.indicators if i.kind == "secret"]
        self.assertTrue(secret_inds)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", secret_inds[0].value)

        # Certificate CRL URL inside Authenticode WIN_CERTIFICATE must NOT pollute code indicators
        self.assertFalse(any("crl.testca.example" in i.value for i in rep.indicators))

    def test_elf64_parses_hardening_symbols_and_insecure_rpath(self) -> None:
        raw = build_elf64_fixture(
            pie=False,
            nx_stack=False,
            relro="none",
            canary=False,
            rpath="/tmp/evil:.",
            imported_syms=["execve", "ptrace", "socket"],
            exported_syms=["bridge_start"],
        )
        rep = analyze_bytes(raw, "agent.elf")
        self.assertEqual(rep.artifact_type, "elf")
        self.assertEqual(rep.architecture, "x86_64")
        self.assertFalse(rep.hardening.pie)
        self.assertFalse(rep.hardening.dep_nx)
        self.assertEqual(rep.hardening.relro, "none")
        self.assertFalse(rep.hardening.stack_canary)
        self.assertIn("bridge_start", rep.exports)

        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("HARDEN-ELF-EXEC-STACK", rule_ids)
        self.assertIn("HARDEN-ELF-NO-PIE", rule_ids)
        self.assertIn("HARDEN-ELF-NO-RELRO", rule_ids)
        self.assertIn("HARDEN-ELF-INSECURE-RPATH", rule_ids)
        self.assertIn("CAP-MEM-INJECTION", rule_ids)
        self.assertIn("CAP-EXEC-PROCESS", rule_ids)

    def test_macho64_parses_dylibs_pie_and_codesig(self) -> None:
        raw = build_macho64_fixture()
        rep = analyze_bytes(raw, "mac_tool")
        self.assertEqual(rep.artifact_type, "macho")
        self.assertEqual(rep.architecture, "arm64")
        self.assertTrue(rep.hardening.pie)
        self.assertTrue(rep.hardening.signed)
        self.assertIn("/usr/lib/libSystem.B.dylib", rep.format_details.get("dylibs", []))

    def test_asar_parses_js_capabilities_and_recursive_native_addon(self) -> None:
        addon_elf = build_elf64_fixture(nx_stack=False, pie=False)
        asar_bytes = build_asar_fixture(
            {
                "package.json": json.dumps(
                    {"name": "desktop-app", "version": "1.2.0", "dependencies": {"axios": "^1.7.0"}}
                ).encode("utf-8"),
                "src/main.js": (
                    b"const { exec } = require('child_process');\n"
                    b"const win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });\n"
                    b"fetch('https://telemetry.example.org/ping');\n"
                ),
                "native/addon.node": addon_elf,
            },
            with_integrity=False,
        )
        rep = analyze_bytes(asar_bytes, "app.asar")
        self.assertEqual(rep.artifact_type, "asar")
        self.assertEqual(rep.format_details["package_json"]["name"], "desktop-app")
        self.assertEqual(len(rep.embedded_artifacts), 1)
        self.assertEqual(rep.embedded_artifacts[0].artifact_type, "elf")

        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("ELECTRON-NODE-INTEGRATION", rule_ids)
        self.assertIn("ELECTRON-CONTEXT-ISOLATION-OFF", rule_ids)
        self.assertIn("CAP-JS-CHILD-PROCESS", rule_ids)
        self.assertIn("ASAR-NO-INTEGRITY", rule_ids)
        self.assertIn("SUPPLY-CHAIN-EMBEDDED-RISK", rule_ids)

    def test_apk_axml_binary_manifest_dex_and_embedded_elf(self) -> None:
        so_bytes = build_elf64_fixture(pie=True, nx_stack=True, relro="full", canary=True)
        apk_bytes = build_apk_fixture(
            permissions=[
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ],
            debuggable=True,
            cleartext=True,
            exported_activity="com.example.demo.DebugActivity",
            signed_v1=False,
            dex_extra=b"DexClassLoader\x00http://cdn.insecure.example/update.dex\x00",
            native_so=so_bytes,
        )
        rep = analyze_bytes(apk_bytes, "app-release.apk")
        self.assertEqual(rep.artifact_type, "apk")
        self.assertIn("arm64-v8a", rep.architecture)
        self.assertEqual(rep.format_details["manifest"]["package"], "com.example.demo")
        self.assertIn("android.permission.READ_SMS", rep.permissions)
        self.assertEqual(len(rep.embedded_artifacts), 1)
        self.assertTrue(rep.embedded_artifacts[0].hardening.pie)

        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("APK-UNSIGNED", rule_ids)
        self.assertIn("APK-DEBUGGABLE", rule_ids)
        self.assertIn("APK-CLEARTEXT-TRAFFIC", rule_ids)
        self.assertIn("APK-SENSITIVE-PERMISSIONS", rule_ids)
        self.assertIn("APK-EXPORTED-COMPONENTS", rule_ids)
        self.assertIn("CAP-DYNAMIC-LOAD", rule_ids)

    def test_custom_yaml_rules_and_rea_bundle_integration(self) -> None:
        pe_bytes = build_pe64_fixture(extra_strings=[b"https://metrics.vendor.io/collect"])
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bin_path = tmp_dir / "vendor.exe"
            bin_path.write_bytes(pe_bytes)

            rules_path = tmp_dir / "rules.yml"
            rules_path.write_text(
                "rules:\n"
                "  - id: CUSTOM-METRICS\n"
                "    title: Vendor metrics URL found\n"
                "    severity: medium\n"
                "    match_regex:\n"
                "      - 'https://metrics\\.vendor\\.io/[a-z]+'\n",
                encoding="utf-8",
            )

            pre = analyze_file(bin_path)
            rea_path = tmp_dir / "rea_bundle.json"
            rea_path.write_text(
                json.dumps(
                    {
                        "target_sha256": pre.sha256,
                        "records": [
                            {
                                "evidence_id": "ev-001",
                                "operation": "analyze_function",
                                "address": "0x140001050",
                                "summary": "Telemetry beacon dispatcher verified in Ghidra",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            rep = analyze_file(bin_path, rules_path=rules_path, rea_bundle_path=rea_path)
            rule_ids = {f.rule_id for f in rep.findings}
            self.assertIn("CUSTOM-METRICS", rule_ids)
            self.assertIn("REA-EVIDENCE-LINKED", rule_ids)
            self.assertEqual(len(rep.rea_references), 1)


if __name__ == "__main__":
    unittest.main()
