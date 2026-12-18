"""Phase 3 tests: SQLite report store, local dashboard HTTP API, exports, auth, and 12-page UI."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.dashboard.server import create_dashboard_server
from binscope.storage import ReportStore
from tests.fixtures import build_pe64_fixture


class Phase3DashboardTests(unittest.TestCase):
    def _req(self, base: str, path: str, method: str = "GET", body: dict | None = None, headers: dict | None = None) -> tuple[int, str]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {"Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(f"{base}{path}", data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8")

    def test_dashboard_end_to_end_scan_diff_export_yara_and_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "reports.db"
            srv, token = create_dashboard_server("127.0.0.1", 0, db_path=db_path)
            self.assertIsNone(token)
            port = srv.server_port
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1. All 12 pages present in SPA UI
                st, html_page = self._req(base, "/")
                self.assertEqual(st, 200)
                for pid in (
                    "overview", "binary-scan", "dir-scan", "diff", "vulns", "structure",
                    "sbom", "signatures", "yara", "history", "reports", "settings",
                ):
                    self.assertIn(f'id="page-{pid}"', html_page)

                # 2. Scan baseline + regressed PE via upload API
                pe_v1 = base64.b64encode(build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True)).decode("ascii")
                pe_v2 = base64.b64encode(build_pe64_fixture(aslr=False, dep=False, cfg=False)).decode("ascii")

                st1, r1_txt = self._req(base, "/api/scan", "POST", {"filename": "app-v1.exe", "content_base64": pe_v1})
                st2, r2_txt = self._req(base, "/api/scan", "POST", {"filename": "app-v2.exe", "content_base64": pe_v2})
                self.assertEqual(st1, 201)
                self.assertEqual(st2, 201)
                id1 = json.loads(r1_txt)["id"]
                id2 = json.loads(r2_txt)["id"]

                # 3. Export SARIF and CycloneDX from stored scan
                st_sarif, sarif_txt = self._req(base, f"/api/reports/{id2}/export?format=sarif")
                self.assertEqual(st_sarif, 200)
                self.assertEqual(json.loads(sarif_txt)["version"], "2.1.0")
                st_cdx, cdx_txt = self._req(base, f"/api/reports/{id2}/export?format=cyclonedx")
                self.assertEqual(st_cdx, 200)
                self.assertEqual(json.loads(cdx_txt)["bomFormat"], "CycloneDX")

                # 4. Compare stored IDs
                st_diff, diff_txt = self._req(base, "/api/diff", "POST", {"baseline_id": id1, "target_id": id2})
                self.assertEqual(st_diff, 200)
                diff_obj = json.loads(diff_txt)
                self.assertTrue(diff_obj["hardening_regressions"])

                # 5. YARA rule validation endpoint
                st_yara, y_txt = self._req(
                    base,
                    "/api/yara/validate",
                    "POST",
                    {"source": 'rule R1 { strings: $a = "MZ" condition: $a }'},
                )
                self.assertEqual(st_yara, 200)
                self.assertEqual(json.loads(y_txt)["rule_count"], 1)

                # 6. Settings & Delete
                st_set, s_txt = self._req(base, "/api/settings", "POST", {"retention_days": "7", "theme": "light"})
                self.assertEqual(st_set, 200)
                self.assertEqual(json.loads(s_txt)["theme"], "light")
                st_del, _ = self._req(base, f"/api/reports/{id1}", "DELETE")
                self.assertEqual(st_del, 200)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_dashboard_auth_token_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "auth.db"
            srv, token = create_dashboard_server("127.0.0.1", 0, db_path=db_path, auth_token="secret-token-123")
            self.assertEqual(token, "secret-token-123")
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                st_unauth, _ = self._req(base, "/api/reports")
                self.assertEqual(st_unauth, 401)
                st_ok, _ = self._req(base, "/api/reports", headers={"Authorization": "Bearer secret-token-123"})
                self.assertEqual(st_ok, 200)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_retention_purge_removes_old_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ret.db"
            store = ReportStore(db_path=db_path)
            with store._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO reports (
                        created_at, target_name, sha256, artifact_type, architecture,
                        risk_score, max_severity, signature_status, finding_count, vuln_count, report_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("2020-01-01T00:00:00+00:00", "old.exe", "aa" * 32, "pe", "x86_64", 10, "low", "unsigned", 1, 0, "{}"),
                )
            purged = store.purge_expired(retention_days=30)
            self.assertEqual(purged, 1)


if __name__ == "__main__":
    unittest.main()
