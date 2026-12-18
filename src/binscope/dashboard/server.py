"""Local-first HTTP REST API & web server for the BinScope security dashboard."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from binscope import __version__
from binscope.dashboard.ui import DASHBOARD_HTML
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes, analyze_file, scan_directory
from binscope.integrations.yara_engine import parse_yara_source, yara_backend_name
from binscope.reporters.csv_report import render_scan_csv
from binscope.reporters.html_report import render_scan_html
from binscope.reporters.markdown import render_scan_markdown
from binscope.reporters.sarif import render_scan_sarif
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.serialization import report_from_dict
from binscope.storage import ReportStore

MAX_UPLOAD_BYTES = 32 * 1024 * 1024


def _is_loopback(host: str) -> bool:
    if host.lower() in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_dashboard_server(
    host: str = "127.0.0.1",
    port: int = 8420,
    *,
    db_path: str | Path | None = None,
    auth_token: str | None = None,
) -> tuple[ThreadingHTTPServer, str | None]:
    """Create a ThreadingHTTPServer bound to host:port, enforcing auth token for non-loopback binds."""
    non_local = not _is_loopback(host)
    required_token = auth_token
    if non_local and not required_token:
        required_token = secrets.token_urlsafe(24)

    store = ReportStore(db_path=db_path)

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_text(self, text: str, content_type: str, filename: str = "") -> None:
            body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if not required_token:
                return True
            hdr = self.headers.get("Authorization", "")
            tok = hdr[7:] if hdr.startswith("Bearer ") else self.headers.get("X-BinScope-Token", "")
            if not tok or not hmac.compare_digest(tok, required_token):
                self._send_json({"error": "Unauthorized: valid Bearer token required"}, HTTPStatus.UNAUTHORIZED)
                return False
            return True

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > MAX_UPLOAD_BYTES * 2:
                raise ValueError("Invalid or oversized request body")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Request body must be a JSON object")
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/":
                self._send_text(DASHBOARD_HTML, "text/html; charset=utf-8")
                return

            if not self._check_auth():
                return

            if path == "/api/health":
                self._send_json({"status": "ok", "version": __version__, "offline": True})
                return

            if path == "/api/reports":
                self._send_json({"reports": store.list_reports()})
                return

            if path == "/api/settings":
                self._send_json(store.get_settings())
                return

            if path.startswith("/api/reports/"):
                parts = [p for p in path.split("/") if p]
                try:
                    rid = int(parts[2])
                except (IndexError, ValueError):
                    self._send_json({"error": "Invalid report ID"}, 400)
                    return
                rec = store.get_report(rid)
                if rec is None:
                    self._send_json({"error": "Report not found"}, 404)
                    return
                if len(parts) == 4 and parts[3] == "export":
                    fmt = (parse_qs(parsed.query).get("format") or ["json"])[0].lower()
                    rep = report_from_dict(rec["report"])
                    safe_base = Path(rep.target_name).name
                    if fmt == "sarif":
                        self._send_text(render_scan_sarif(rep), "application/sarif+json", f"{safe_base}.sarif")
                    elif fmt == "markdown":
                        self._send_text(render_scan_markdown(rep), "text/markdown; charset=utf-8", f"{safe_base}.md")
                    elif fmt == "html":
                        self._send_text(render_scan_html(rep), "text/html; charset=utf-8", f"{safe_base}.html")
                    elif fmt == "cyclonedx":
                        self._send_text(render_cyclonedx_sbom(rep), "application/vnd.cyclonedx+json", f"{safe_base}.cdx.json")
                    elif fmt == "spdx":
                        self._send_text(render_spdx_sbom(rep), "application/spdx+json", f"{safe_base}.spdx.json")
                    elif fmt == "csv":
                        self._send_text(render_scan_csv(rep), "text/csv; charset=utf-8", f"{safe_base}.csv")
                    else:
                        self._send_text(json.dumps(rec["report"], indent=2), "application/json", f"{safe_base}.json")
                    return
                self._send_json(rec)
                return

            self._send_json({"error": "Not found"}, 404)

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            parts = [p for p in urlparse(self.path).path.split("/") if p]
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "reports":
                try:
                    rid = int(parts[2])
                except ValueError:
                    self._send_json({"error": "Invalid report ID"}, 400)
                    return
                deleted = store.delete_report(rid)
                self._send_json({"deleted": deleted}, 200 if deleted else 404)
                return
            self._send_json({"error": "Not found"}, 404)

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"error": str(exc)}, 400)
                return

            try:
                if path == "/api/scan":
                    if body.get("content_base64"):
                        raw = base64.b64decode(str(body["content_base64"]), validate=True)
                        if len(raw) > MAX_UPLOAD_BYTES:
                            self._send_json({"error": "Uploaded file exceeds 32 MiB dashboard limit"}, 413)
                            return
                        fname = Path(str(body.get("filename", "uploaded.bin"))).name
                        rep = analyze_bytes(raw, fname)
                    elif body.get("path"):
                        rep = analyze_file(str(body["path"]))
                    else:
                        self._send_json({"error": "Provide 'path' or 'content_base64'"}, 400)
                        return
                    rid = store.save_report(rep)
                    self._send_json({"id": rid, "report": rep.to_dict()}, 201)
                    return

                if path == "/api/scan-dir":
                    d = str(body.get("directory", ""))
                    prof = str(body.get("profile", "balanced"))
                    reps = scan_directory(d, profile_name=prof, max_files=100)
                    ids = [store.save_report(r) for r in reps]
                    self._send_json({"count": len(reps), "ids": ids})
                    return

                if path == "/api/diff":
                    b_rep = store.get_typed_report(int(body["baseline_id"]))
                    t_rep = store.get_typed_report(int(body["target_id"]))
                    if not b_rep or not t_rep:
                        self._send_json({"error": "Baseline or target report ID not found"}, 404)
                        return
                    self._send_json(diff_reports(b_rep, t_rep).to_dict())
                    return

                if path == "/api/yara/validate":
                    src = str(body.get("source", ""))
                    rules = parse_yara_source(src)
                    self._send_json({"valid": True, "rule_count": len(rules), "backend": yara_backend_name()})
                    return

                if path == "/api/settings":
                    updated = store.update_settings(body)
                    self._send_json(updated)
                    return

                if path == "/api/retention/purge":
                    purged = store.purge_expired()
                    self._send_json({"purged": purged})
                    return

                self._send_json({"error": "Not found"}, 404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 400)

    server = ThreadingHTTPServer((host, port), DashboardHandler)
    return server, required_token
