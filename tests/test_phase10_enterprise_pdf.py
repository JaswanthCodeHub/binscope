"""Tests for V2 Phase 10: Enterprise workspaces/RBAC, redacted webhooks/SIEM, and valid PDF 1.4 reports."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from fixtures import build_pe64_fixture

from binscope.cli import main as cli_main
from binscope.dashboard.server import create_dashboard_server
from binscope.diff import diff_reports
from binscope.engine import analyze_file
from binscope.enterprise import (
    EnterpriseWorkspaceManager,
    TenantAccessError,
    build_jira_issue_payload,
    build_siem_cef_events,
    build_slack_alert_payload,
    redact_enterprise_text,
    send_opt_in_webhook,
)
from binscope.models import ComponentEntry, VulnerabilityMatch
from binscope.reporters.pdf_report import render_diff_pdf, render_scan_pdf


class Phase10EnterprisePdfTests(unittest.TestCase):
    def test_enterprise_workspaces_rbac_tenant_isolation_and_audit_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "ent.db"
            mgr = EnterpriseWorkspaceManager(db)
            ws_a = mgr.create_workspace("alpha-team", "Alpha Team", retention_days=60)
            ws_b = mgr.create_workspace("beta-team", "Beta Team")

            with self.assertRaises(ValueError):
                mgr.create_workspace("Invalid Slug!", "Bad")
            with self.assertRaises(ValueError):
                mgr.issue_token(ws_a["id"], "alice", "superroot")
            with self.assertRaises(ValueError):
                mgr.issue_token(99999, "nobody", "admin")

            tok_viewer = mgr.issue_token(ws_a["id"], "bob", "viewer")
            tok_admin = mgr.issue_token(ws_a["id"], "alice", "admin")
            tok_beta = mgr.issue_token(ws_b["id"], "eve", "admin")

            # Raw plaintext token is NOT stored in SQLite
            conn = sqlite3.connect(str(db))
            raw_rows = conn.execute("SELECT token_hash FROM api_tokens").fetchall()
            conn.close()
            self.assertFalse(any(tok_admin["token"] in str(r) for r in raw_rows))

            # Viewer cannot scan
            with self.assertRaises(TenantAccessError):
                mgr.save_workspace_report(tok_viewer["token"], ws_a["id"], {"target_name": "a.exe"})

            # Beta admin cannot read/write Alpha workspace
            with self.assertRaises(TenantAccessError):
                mgr.save_workspace_report(tok_beta["token"], ws_a["id"], {"target_name": "a.exe"})
            with self.assertRaises(TenantAccessError):
                mgr.authorize("bad_token", ws_a["id"], "read")

            rec_id = mgr.save_workspace_report(tok_admin["token"], ws_a["id"], {"target_name": "app.exe", "sha256": "a" * 64, "risk_score": 12})
            self.assertGreater(rec_id, 0)
            listed = mgr.list_workspace_reports(tok_viewer["token"], ws_a["id"])
            self.assertEqual(len(listed), 1)
            bundle = mgr.export_workspace_bundle(tok_viewer["token"], ws_a["id"])
            self.assertEqual(bundle["workspace"]["slug"], "alpha-team")
            self.assertEqual(len(bundle["records"]), 1)

            # Revoked token fails cleanly
            self.assertTrue(mgr.revoke_token(tok_viewer["token_id"], actor="alice"))
            self.assertFalse(mgr.revoke_token(999999))
            with self.assertRaises(TenantAccessError):
                mgr.list_workspace_reports(tok_viewer["token"], ws_a["id"])

            logs = mgr.list_audit_log(ws_a["id"])
            self.assertTrue(any(entry["action"] == "report.save" for entry in logs))
            all_logs = mgr.list_audit_log()
            self.assertGreaterEqual(len(all_logs), len(logs))

            # Delete workspace wipes records & workspace
            self.assertTrue(mgr.delete_workspace_data(tok_admin["token"], ws_a["id"]))

    def test_redacted_integrations_and_ssrf_guarded_webhook(self) -> None:
        rep_dict = {
            "target_name": "release(1).exe",
            "artifact_type": "pe",
            "sha256": "b" * 64,
            "risk_score": 45,
            "signature": {"status": "unsigned"},
            "findings": [{"rule_id": "CAP-SECRET", "severity": "high", "title": "Leak gsk_1234567890abcdef1234"}],
            "vulnerabilities": [{"cve_id": "CVE-2026-1111"}],
        }
        jira = build_jira_issue_payload(rep_dict, project_key="APPSEC")
        self.assertNotIn("gsk_1234567890abcdef1234", json.dumps(jira))
        self.assertIn("[REDACTED]", jira["fields"]["description"])

        slack = build_slack_alert_payload(rep_dict)
        self.assertIn("45/100", slack["text"])

        cef = build_siem_cef_events(rep_dict)
        self.assertEqual(len(cef), 1)
        self.assertTrue(cef[0].startswith("CEF:0|BinScope|Scanner|"))
        self.assertIn("[REDACTED]", cef[0])
        self.assertEqual(redact_enterprise_text("ok"), "ok")

        # Must require explicit opt-in & block SSRF / plaintext non-loopback HTTP
        with self.assertRaises(PermissionError):
            send_opt_in_webhook("https://example.com/hook", slack, allow_external=False)
        with self.assertRaises(ValueError):
            send_opt_in_webhook("http://169.254.169.254/latest/meta-data", slack, allow_external=True)
        with self.assertRaises(ValueError):
            send_opt_in_webhook("https://169.254.169.254/hook", slack, allow_external=True)
        with self.assertRaises(ValueError):
            send_opt_in_webhook("ftp://example.com/hook", slack, allow_external=True)

        # Loopback HTTP webhook test collector
        received: list[bytes] = []

        class Collector(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length", "0") or 0)
                received.append(self.rfile.read(ln))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"accepted":true}')

        srv = HTTPServer(("127.0.0.1", 0), Collector)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res = send_opt_in_webhook(f"http://127.0.0.1:{port}/hook", {"token": "ghp_abcdefghij123456"}, allow_external=True)
            self.assertTrue(res["ok"])
            self.assertIn(b"[REDACTED]", received[0])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_valid_pdf_report_generation_cli_and_dashboard_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            p1 = tmp_path / "base.exe"
            p1.write_bytes(build_pe64_fixture(cfg=True))
            p2 = tmp_path / "target(test).exe"
            p2.write_bytes(build_pe64_fixture(cfg=False, high_entropy_section=True))

            rep = analyze_file(p2)
            rep.components.append(ComponentEntry(ecosystem="pypi", name="demo", version="1.0.0", purl="pkg:pypi/demo@1.0.0"))
            rep.vulnerabilities.append(
                VulnerabilityMatch(
                    cve_id="CVE-2026-0001",
                    component="demo",
                    installed_version="1.0.0",
                    affected_range="<2.0.0",
                    fixed_version="2.0.0",
                    severity="critical",
                    confidence=0.95,
                    summary="Synthetic test CVE summary (with parens)",
                    kev=True,
                )
            )
            pdf_bytes = render_scan_pdf(rep)
            self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4\n"))
            self.assertIn(b"xref\n", pdf_bytes)
            self.assertIn(b"%%EOF\n", pdf_bytes)
            self.assertIn(b"CVE-2026-0001", pdf_bytes)

            diff_pdf = render_diff_pdf(diff_reports(analyze_file(p1), rep))
            self.assertTrue(diff_pdf.startswith(b"%PDF-1.4\n"))
            self.assertIn(b"Control Flow Guard", diff_pdf)

            # CLI --format pdf
            out_scan_pdf = tmp_path / "scan.pdf"
            out_diff_pdf = tmp_path / "diff.pdf"
            self.assertEqual(cli_main(["scan", str(p2), "-f", "pdf", "-o", str(out_scan_pdf)]), 0)
            self.assertEqual(cli_main(["diff", str(p1), str(p2), "-f", "pdf", "-o", str(out_diff_pdf)]), 0)
            self.assertTrue(out_scan_pdf.read_bytes().startswith(b"%PDF-1.4"))
            self.assertTrue(out_diff_pdf.read_bytes().startswith(b"%PDF-1.4"))

            # Dashboard ?format=pdf endpoint
            server, _tok = create_dashboard_server(host="127.0.0.1", port=0, db_path=tmp_path / "pdfdash.db")
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                import base64

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan",
                    data=json.dumps({"filename": "app.exe", "content_base64": base64.b64encode(p2.read_bytes()).decode("ascii")}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    rid = json.loads(r.read().decode("utf-8"))["id"]
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/reports/{rid}/export?format=pdf", timeout=10) as r:
                    self.assertEqual(r.headers.get("Content-Type"), "application/pdf")
                    self.assertTrue(r.read().startswith(b"%PDF-1.4"))
            finally:
                server.shutdown()
                server.server_close()
