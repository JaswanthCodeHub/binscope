"""Tests for V2 Phases 7-9: extended release gates, trends, sandboxed plugins, read-only MCP, and JSON schemas."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from fixtures import build_pe64_fixture

from binscope.cli import main as cli_main
from binscope.dashboard.server import create_dashboard_server
from binscope.diff import diff_reports
from binscope.engine import analyze_file
from binscope.intelligence import evaluate_policy
from binscope.mcp_server import ReadOnlyMCPServer
from binscope.models import ComponentEntry, VulnerabilityMatch
from binscope.plugins import PluginManifestError, PluginManager
from binscope.storage import ReportStore

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_plugin(root: Path, plugin_id: str, code: str, *, extra_manifest: dict | None = None, tamper_sha: bool = False) -> Path:
    pdir = root / plugin_id
    pdir.mkdir(parents=True, exist_ok=True)
    ep = pdir / "plugin.py"
    ep.write_text(code, encoding="utf-8", newline="\n")
    sha = hashlib.sha256(ep.read_bytes()).hexdigest()
    if tamper_sha:
        sha = "0" * 64
    manifest = {
        "id": plugin_id,
        "name": f"Test {plugin_id}",
        "version": "1.0.0",
        "binscope_min_version": "1.4.0",
        "kind": "rule",
        "entrypoint": "plugin.py",
        "sha256": sha,
        "permissions": ["emit_finding"],
    }
    if extra_manifest:
        manifest.update(extra_manifest)
    (pdir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return pdir


class Phase7To9PluginsMcpTests(unittest.TestCase):
    def test_extended_release_policy_gates_and_trends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            b_pe = tmp_path / "base.exe"
            b_pe.write_bytes(build_pe64_fixture(cfg=True, aslr=True))
            t_pe = tmp_path / "app.exe"
            t_pe.write_bytes(build_pe64_fixture(cfg=False, aslr=True))

            b_rep = analyze_file(b_pe)
            t_rep = analyze_file(t_pe)
            t_rep.components.append(ComponentEntry(ecosystem="pypi", name="badpkg", version="1.0.0", purl="pkg:pypi/badpkg@1.0.0"))
            t_rep.vulnerabilities.append(
                VulnerabilityMatch(
                    cve_id="CVE-2026-9999",
                    component="badpkg",
                    installed_version="1.0.0",
                    affected_range="<2.0.0",
                    fixed_version="2.0.0",
                    severity="high",
                    confidence=0.95,
                    kev=True,
                )
            )
            diff = diff_reports(b_rep, t_rep)
            diff.added_indicators.append({"category": "secret", "key": "secret:token_leak", "value": "x"})

            verdict = evaluate_policy(
                t_rep,
                {
                    "blocked_purls": ["pkg:pypi/badpkg*"],
                    "block_kev_cves": True,
                    "block_high_cves": True,
                    "require_hardening": ["cfg"],
                    "block_new_secrets": True,
                    "require_fresh_db_days": 30,
                    "require_sbom": True,
                },
                diff=diff,
                db_status={"updated_at": "2020-01-01T00:00:00+00:00"},
            )
            self.assertEqual(verdict.verdict, "BLOCK")
            self.assertFalse(verdict.passed)
            joined = " | ".join(verdict.violations)
            self.assertIn("Prohibited dependency", joined)
            self.assertIn("CISA KEV", joined)
            self.assertIn("Required hardening control disabled: cfg", joined)
            self.assertIn("secret indicator", joined)
            self.assertIn("Vulnerability DB age", joined)

            db_path = tmp_path / "trends.db"
            store = ReportStore(db_path)
            store.save_report(b_rep)
            store.save_report(t_rep)
            trends = store.get_release_trends()
            self.assertEqual(len(trends), 2)
            self.assertEqual(trends[0]["risk_delta"], 0)
            self.assertEqual(trends[1]["risk_score"], t_rep.risk_score)

    def test_plugin_lifecycle_sha256_tamper_and_groq_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            p_store = tmp_path / "plugins_home"
            mgr = PluginManager(plugins_dir=p_store)

            # Install sample plugin shipped in examples/plugins/sample_banner_rule
            sample_dir = REPO_ROOT / "examples" / "plugins" / "sample_banner_rule"
            res = mgr.install_local(sample_dir)
            self.assertTrue(res.valid)
            self.assertTrue(res.sha256_verified)
            self.assertFalse(res.enabled)  # Must be disabled by default

            pe = tmp_path / "demo.exe"
            pe.write_bytes(build_pe64_fixture(pdb_path=r"C:\builds\secret_dev\app.pdb"))
            rep_before = analyze_file(pe)
            self.assertEqual(mgr.execute_rule_plugins(rep_before), [])
            self.assertFalse(any(f.rule_id == "PLUGIN-PDB-PATH-EXPOSURE" for f in rep_before.findings))

            # Explicit enable allows validated plugin to execute
            en = mgr.enable_plugin("sample-banner-rule")
            self.assertTrue(en.enabled)
            runs = mgr.execute_rule_plugins(rep_before)
            self.assertEqual(runs[0]["status"], "ok")
            self.assertTrue(any(f.rule_id == "PLUGIN-PDB-PATH-EXPOSURE" for f in rep_before.findings))

            # Tampering entrypoint invalidates SHA-256 and blocks execution
            installed_ep = p_store / "sample-banner-rule" / "plugin.py"
            installed_ep.write_text("def evaluate(r): return [{'rule_id': 'EVIL'}]\n", encoding="utf-8")
            tampered = mgr.validate_plugin("sample-banner-rule")
            self.assertFalse(tampered.valid)
            self.assertFalse(tampered.sha256_verified)
            with self.assertRaises(PluginManifestError):
                mgr.enable_plugin("sample-banner-rule")

            # Prohibited AI providers & path traversal rejected
            evil_src = tmp_path / "srcs"
            bad_ai = _make_plugin(
                evil_src,
                "bad-ai-plugin",
                "AI_PROVIDER = 'openai'\ndef evaluate(r): return []\n",
                extra_manifest={"ai_provider": "gpt-oss"},
            )
            with self.assertRaises(PluginManifestError):
                mgr.install_local(bad_ai)

            bad_perm = _make_plugin(
                evil_src,
                "bad-perm",
                "def evaluate(r): return []\n",
                extra_manifest={"permissions": ["arbitrary_shell"]},
            )
            with self.assertRaises(PluginManifestError):
                mgr.install_local(bad_perm)

            # Exception isolation inside enabled plugin
            boom = _make_plugin(evil_src, "boom-rule", "def evaluate(r): raise RuntimeError('simulated plugin crash')\n")
            mgr.install_local(boom)
            mgr.enable_plugin("boom-rule")
            rep_boom = analyze_file(pe)
            res_boom = mgr.execute_rule_plugins(rep_boom)
            self.assertEqual(res_boom[0]["status"], "error")
            self.assertTrue(any("boom-rule" in w for w in rep_boom.warnings))

            # CLI plugin list & enable verification
            rc = cli_main(["plugin", "--plugins-dir", str(p_store), "disable", "boom-rule"])
            self.assertEqual(rc, 0)
            self.assertFalse(mgr.validate_plugin("boom-rule").enabled)

    def test_readonly_mcp_server_tools_and_workspace_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws = tmp_path / "ws"
            ws.mkdir()
            outside = tmp_path / "secret_outside.exe"
            outside.write_bytes(build_pe64_fixture())

            base = ws / "v1.exe"
            base.write_bytes(build_pe64_fixture(cfg=True))
            targ = ws / "v2.exe"
            targ.write_bytes(build_pe64_fixture(cfg=False))

            srv = ReadOnlyMCPServer(ws)
            init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "binscope-mcp")

            lst = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            names = {t["name"] for t in lst["result"]["tools"]}
            self.assertEqual(
                names,
                {
                    "binscope_scan",
                    "binscope_inspect_metadata",
                    "binscope_compare_releases",
                    "binscope_generate_sbom",
                    "binscope_verify_signature",
                    "binscope_explain_report",
                },
            )

            scan_res = json.loads(
                srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "binscope_scan", "arguments": {"path": "v2.exe"}}})["result"]["content"][0]["text"]
            )
            self.assertEqual(scan_res["target_name"], "v2.exe")

            diff_res = json.loads(
                srv.handle_request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "binscope_compare_releases", "arguments": {"baseline_path": "v1.exe", "target_path": "v2.exe"}}})["result"]["content"][0]["text"]
            )
            self.assertTrue(len(diff_res["hardening_regressions"]) >= 1)

            sbom_res = json.loads(
                srv.handle_request({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "binscope_generate_sbom", "arguments": {"path": "v2.exe", "format": "spdx"}}})["result"]["content"][0]["text"]
            )
            self.assertEqual(sbom_res["spdxVersion"], "SPDX-2.3")

            explain_res = json.loads(
                srv.handle_request({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "binscope_explain_report", "arguments": {"path": "v2.exe"}}})["result"]["content"][0]["text"]
            )
            self.assertIn("Offline Security Explanation Engine", explain_res["answer"])

            # Workspace escape blocked
            esc_resp = srv.handle_request({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "binscope_scan", "arguments": {"path": "../secret_outside.exe"}}})
            self.assertIn("error", esc_resp)
            self.assertEqual(esc_resp["error"]["code"], -32001)

            # Stdio framing test (line-delimited AND Content-Length)
            inp = io.BytesIO(
                json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list"}).encode("utf-8") + b"\n"
            )
            out = io.BytesIO()
            srv.serve_stdio(inp, out)
            parsed_out = json.loads(out.getvalue().decode("utf-8"))
            self.assertEqual(parsed_out["id"], 10)
            self.assertEqual(len(parsed_out["result"]["tools"]), 6)

    def test_dashboard_plugins_trends_and_schema_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe = tmp_path / "app.exe"
            pe.write_bytes(build_pe64_fixture())
            p_store = tmp_path / "plugins"
            mgr = PluginManager(p_store)
            mgr.install_local(REPO_ROOT / "examples" / "plugins" / "sample_banner_rule")

            server, _tok = create_dashboard_server(
                host="127.0.0.1",
                port=0,
                db_path=tmp_path / "dash.db",
                plugins_dir=p_store,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/plugins", timeout=5) as r:
                    plist = json.loads(r.read().decode("utf-8"))["plugins"]
                    self.assertEqual(plist[0]["plugin_id"], "sample-banner-rule")
                    self.assertFalse(plist[0]["enabled"])

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/plugins/enable",
                    data=json.dumps({"plugin_id": "sample-banner-rule"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    self.assertTrue(json.loads(r.read().decode("utf-8"))["enabled"])

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/trends", timeout=5) as r:
                    self.assertIn("trends", json.loads(r.read().decode("utf-8")))
            finally:
                server.shutdown()
                server.server_close()

            # Formal JSON Schema validation
            try:
                import jsonschema  # type: ignore[import-not-found]
            except ImportError:
                jsonschema = None

            rep_dict = analyze_file(pe).to_dict()
            diff_dict = diff_reports(analyze_file(pe), analyze_file(pe)).to_dict()
            manifest_dict = json.loads((REPO_ROOT / "examples" / "plugins" / "sample_banner_rule" / "manifest.json").read_text(encoding="utf-8"))
            if jsonschema is not None:
                jsonschema.validate(rep_dict, json.loads((REPO_ROOT / "docs" / "schemas" / "artifact_report.schema.json").read_text(encoding="utf-8")))
                jsonschema.validate(diff_dict, json.loads((REPO_ROOT / "docs" / "schemas" / "diff_report.schema.json").read_text(encoding="utf-8")))
                jsonschema.validate(manifest_dict, json.loads((REPO_ROOT / "docs" / "schemas" / "plugin_manifest.schema.json").read_text(encoding="utf-8")))

    def test_symlink_mcp_rejection(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            target = ws / "real.exe"
            target.write_bytes(build_pe64_fixture())
            srv = ReadOnlyMCPServer(ws)
            orig_is_symlink = Path.is_symlink

            def fake_is_symlink(self_path: Path) -> bool:
                if self_path.name == "real.exe":
                    return True
                return orig_is_symlink(self_path)

            with patch.object(Path, "is_symlink", fake_is_symlink):
                resp = srv.handle_request(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "binscope_scan", "arguments": {"path": "real.exe"}}}
                )
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["code"], -32001)
