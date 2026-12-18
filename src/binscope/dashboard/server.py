"""Local-first HTTP REST API & web server for the BinScope security dashboard."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import sys
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import yaml

from binscope import __version__
from binscope.ai import (
    GroqSecurityAssistant,
    ProhibitedProviderError,
    delete_groq_api_key,
    get_credential_status,
    set_groq_api_key,
)
from binscope.dashboard.ui import DASHBOARD_HTML
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes, analyze_file, scan_directory
from binscope.integrations.yara_engine import parse_yara_source, yara_backend_name
from binscope.intelligence import evaluate_policy
from binscope.plugins import PluginManager
from binscope.reporters.csv_report import render_scan_csv
from binscope.reporters.html_report import render_scan_html
from binscope.reporters.markdown import render_scan_markdown
from binscope.reporters.pdf_report import render_scan_pdf
from binscope.reporters.sarif import render_scan_sarif
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.serialization import report_from_dict
from binscope.storage import ReportStore
from binscope.vuln.updater import get_vuln_db_status, rollback_vuln_db, update_vuln_db

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _is_unspecified(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_unspecified
    except ValueError:
        return False
def _is_loopback(host: str) -> bool:
    if host.lower() in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _extract_host_only(host_header: str) -> str:
    h = host_header.strip().lower()
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h
    if h.count(":") == 1:
        return h.split(":", 1)[0]
    return h


def _safe_header_filename(name: str) -> str:
    base = Path(name).name.replace("\r", "_").replace("\n", "_")
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".")
    return (cleaned or "artifact")[:120]


class _UnsupportedMediaTypeError(ValueError):
    """Raised when POST bodies do not declare application/json content-type."""


def create_dashboard_server(
    host: str = "127.0.0.1",
    port: int = 8420,
    *,
    db_path: str | Path | None = None,
    auth_token: str | None = None,
    allowed_roots: list[str | Path] | None = None,
    allow_local_paths: bool | None = None,
    assistant: GroqSecurityAssistant | None = None,
    vuln_db_dir: str | Path | None = None,
    allow_desktop_picker: bool = False,
    plugins_dir: str | Path | None = None,
) -> tuple[ThreadingHTTPServer, str | None]:
    """Create a hardened ThreadingHTTPServer with Host/Origin/CSRF, CSP, AI assistant, and path sandboxing."""
    non_local = not _is_loopback(host)
    required_token = auth_token
    if non_local and not required_token:
        required_token = secrets.token_urlsafe(24)

    local_paths_enabled = (not non_local) if allow_local_paths is None else bool(allow_local_paths)
    resolved_roots = [Path(r).resolve() for r in (allowed_roots or [])]
    allowed_bind_hosts = set(_LOOPBACK_HOSTS) | {host.lower()}
    if non_local and _is_unspecified(host):
        allowed_bind_hosts = set()  # Accept any Host header when explicitly bound unspecified, relying on bearer token

    store = ReportStore(db_path=db_path)
    ai_assistant = assistant or GroqSecurityAssistant()
    plugin_mgr = PluginManager(plugins_dir=plugins_dir)

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", _CSP_HEADER)

        def _drain_small_body(self) -> None:
            if getattr(self, "_body_consumed", False):
                self.close_connection = True
                return
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError:
                length = 0
            if 0 < length <= 65536:
                self._body_consumed = True
                self.rfile.read(length)
            self.close_connection = True

        def _send_json(self, payload: Any, status: int = 200) -> None:
            if status >= 400:
                self._drain_small_body()
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if status >= 400:
                self.send_header("Connection", "close")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _send_text(self, text: str, content_type: str, filename: str = "") -> None:
            self._send_bytes(text.encode("utf-8"), content_type, filename)

        def _send_bytes(self, body: bytes, content_type: str, filename: str = "") -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            if filename:
                safe_fname = _safe_header_filename(filename)
                self.send_header("Content-Disposition", f'attachment; filename="{safe_fname}"')
            self.end_headers()
            self.wfile.write(body)

        def _check_host_and_origin(self, *, mutating: bool = False) -> bool:
            host_hdr = self.headers.get("Host", "")
            req_host = _extract_host_only(host_hdr) if host_hdr else ""
            if allowed_bind_hosts and req_host and req_host not in allowed_bind_hosts:
                self._send_json({"error": "Forbidden: disallowed Host header (DNS rebinding guard)"}, HTTPStatus.FORBIDDEN)
                return False

            if mutating:
                origin_hdr = self.headers.get("Origin", "") or self.headers.get("Referer", "")
                if origin_hdr:
                    parsed_orig = urlparse(origin_hdr)
                    orig_host = (parsed_orig.hostname or "").lower()
                    if parsed_orig.scheme not in {"http", "https"}:
                        self._send_json({"error": "Forbidden: unsupported request Origin scheme"}, HTTPStatus.FORBIDDEN)
                        return False
                    if allowed_bind_hosts:
                        if orig_host not in allowed_bind_hosts:
                            self._send_json({"error": "Forbidden: cross-origin mutation blocked"}, HTTPStatus.FORBIDDEN)
                            return False
                        if req_host and parsed_orig.port and f":{parsed_orig.port}" in host_hdr and parsed_orig.netloc.lower() != host_hdr.lower():
                            self._send_json({"error": "Forbidden: origin port mismatch"}, HTTPStatus.FORBIDDEN)
                            return False
                    elif req_host and parsed_orig.netloc.lower() != host_hdr.lower():
                        self._send_json({"error": "Forbidden: cross-origin mutation blocked"}, HTTPStatus.FORBIDDEN)
                        return False
            return True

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
            ctype = (self.headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                raise _UnsupportedMediaTypeError("Content-Type must be application/json")
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length <= 0 or length > MAX_UPLOAD_BYTES * 2:
                raise ValueError("Invalid or oversized request body")
            self._body_consumed = True
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Request body must be a JSON object")
            return parsed

        def _resolve_local_target(self, raw_path: str, *, expect_dir: bool = False) -> Path:
            if not local_paths_enabled:
                raise PermissionError("Local host filesystem scanning is disabled; upload bytes with 'content_base64'")
            cleaned = str(raw_path).strip()
            if not cleaned or "\x00" in cleaned:
                raise ValueError("Invalid filesystem path")
            cand = Path(cleaned)
            if cand.is_symlink():
                raise PermissionError(f"Refusing symbolic link path '{cand.name}'")
            resolved = cand.resolve()
            if resolved_roots and not any(resolved == root or resolved.is_relative_to(root) for root in resolved_roots):
                raise PermissionError("Target path is outside allowed dashboard root boundaries")
            if expect_dir and not resolved.is_dir():
                raise FileNotFoundError(f"Directory not found: {resolved}")
            if not expect_dir and not resolved.is_file():
                raise FileNotFoundError(f"Artifact not found: {resolved}")
            return resolved

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host_and_origin(mutating=False):
                return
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

            if path == "/api/diagnostics":
                mem_mb = None
                try:
                    import psutil  # type: ignore[import-not-found]
                    mem_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
                except (ImportError, OSError):
                    mem_mb = None
                vdb = get_vuln_db_status(vuln_db_dir)
                cred = get_credential_status()
                self._send_json(
                    {
                        "version": __version__,
                        "python": sys.version.split()[0],
                        "platform": platform.platform(),
                        "cpu_count": os.cpu_count(),
                        "process_rss_mb": mem_mb,
                        "sqlite_path": str(store.db_path),
                        "sqlite_size_kb": round(store.db_path.stat().st_size / 1024, 2) if store.db_path.exists() else 0.0,
                        "yara_backend": yara_backend_name(),
                        "vulndb": vdb,
                        "groq_credentials": cred,
                        "desktop_picker_enabled": allow_desktop_picker and _is_loopback(host),
                        "local_paths_enabled": local_paths_enabled,
                    }
                )
                return

            if path == "/api/vulndb/status":
                self._send_json(get_vuln_db_status(vuln_db_dir))
                return

            if path == "/api/trends":
                qtarget = (parse_qs(parsed.query).get("target") or [None])[0]
                self._send_json({"trends": store.get_release_trends(target_name=qtarget)})
                return

            if path == "/api/plugins":
                self._send_json({"plugins": [p.to_dict() for p in plugin_mgr.list_plugins()]})
                return

            if path == "/api/ai/status":
                settings = store.get_settings()
                self._send_json(
                    {
                        "credentials": get_credential_status(),
                        "external_opt_in": settings.get("ai_external_opt_in", "false") == "true",
                        "selected_model": settings.get("groq_selected_model", "auto"),
                        "provider_policy": "groq-only",
                        "eligible_models": [m.to_dict() for m in ai_assistant._cached_catalog],
                        "rejected_models": [m.to_dict() for m in ai_assistant._rejected_catalog],
                    }
                )
                return

            if path == "/api/ai/conversations":
                self._send_json({"conversations": store.list_conversations()})
                return

            if path.startswith("/api/ai/conversations/"):
                parts = [p for p in path.split("/") if p]
                try:
                    cid = int(parts[3])
                except (IndexError, ValueError):
                    self._send_json({"error": "Invalid conversation ID"}, 400)
                    return
                conv = store.get_conversation(cid)
                if conv is None:
                    self._send_json({"error": "Conversation not found"}, 404)
                    return
                if len(parts) == 5 and parts[4] == "export":
                    fmt = (parse_qs(parsed.query).get("format") or ["markdown"])[0].lower()
                    if fmt == "json":
                        self._send_text(json.dumps(conv, indent=2), "application/json", f"binscope_chat_{cid}.json")
                    else:
                        md = store.export_conversation_markdown(cid) or ""
                        self._send_text(md, "text/markdown; charset=utf-8", f"binscope_chat_{cid}.md")
                    return
                self._send_json(conv)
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
                    elif fmt == "pdf":
                        self._send_bytes(render_scan_pdf(rep), "application/pdf", f"{safe_base}.pdf")
                    else:
                        self._send_text(json.dumps(rec["report"], indent=2), "application/json", f"{safe_base}.json")
                    return
                self._send_json(rec)
                return

            self._send_json({"error": "Not found"}, 404)

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_host_and_origin(mutating=True):
                return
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
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "ai" and parts[2] == "conversations":
                try:
                    cid = int(parts[3])
                except ValueError:
                    self._send_json({"error": "Invalid conversation ID"}, 400)
                    return
                deleted = store.delete_conversation(cid)
                self._send_json({"deleted": deleted}, 200 if deleted else 404)
                return
            self._send_json({"error": "Not found"}, 404)

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host_and_origin(mutating=True):
                return
            if not self._check_auth():
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except _UnsupportedMediaTypeError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
                return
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
                        fname = _safe_header_filename(str(body.get("filename", "uploaded.bin")))
                        rep = analyze_bytes(raw, fname)
                    elif body.get("path"):
                        resolved = self._resolve_local_target(str(body["path"]), expect_dir=False)
                        rep = analyze_file(resolved)
                    else:
                        self._send_json({"error": "Provide 'path' or 'content_base64'"}, 400)
                        return
                    rid = store.save_report(rep)
                    self._send_json({"id": rid, "report": rep.to_dict()}, 201)
                    return

                if path == "/api/scan-dir":
                    resolved_dir = self._resolve_local_target(str(body.get("directory", "")), expect_dir=True)
                    prof = str(body.get("profile", "balanced"))
                    reps = scan_directory(resolved_dir, profile_name=prof, max_files=100)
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
                    if len(src) > 512 * 1024:
                        self._send_json({"error": "YARA rule source exceeds 512 KiB validation limit"}, 413)
                        return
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

                if path == "/api/policy/evaluate":
                    rid = int(body["report_id"])
                    rep = store.get_typed_report(rid)
                    if not rep:
                        self._send_json({"error": "Report not found"}, 404)
                        return
                    raw_pol = body.get("policy_yaml") or body.get("policy") or {}
                    pol_obj = yaml.safe_load(str(raw_pol)) if isinstance(raw_pol, str) else raw_pol
                    if not isinstance(pol_obj, dict):
                        raise ValueError("Policy must be a YAML/JSON object")
                    diff_obj = None
                    if body.get("baseline_id"):
                        b_rep = store.get_typed_report(int(body["baseline_id"]))
                        if b_rep:
                            diff_obj = diff_reports(b_rep, rep)
                    verdict = evaluate_policy(rep, pol_obj, diff=diff_obj)
                    self._send_json(verdict.to_dict())
                    return

                if path == "/api/vulndb/update":
                    local_json = body.get("feed_json")
                    osv_ecos = list(body.get("osv_ecosystems") or [])
                    include_kev = bool(body.get("include_kev", False))
                    if local_json:
                        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                            tf.write(str(local_json) if isinstance(local_json, str) else json.dumps(local_json))
                            tmp_path = Path(tf.name)
                        try:
                            man = update_vuln_db(
                                source_files=[tmp_path],
                                osv_ecosystems=osv_ecos,
                                include_kev=include_kev,
                                db_dir=vuln_db_dir,
                            )
                        finally:
                            tmp_path.unlink(missing_ok=True)
                    else:
                        man = update_vuln_db(
                            osv_ecosystems=osv_ecos,
                            include_kev=include_kev,
                            db_dir=vuln_db_dir,
                        )
                    self._send_json(man)
                    return

                if path == "/api/vulndb/rollback":
                    self._send_json(rollback_vuln_db(vuln_db_dir))
                    return

                if path == "/api/ai/groq/key":
                    action = str(body.get("action", "save")).lower()
                    if action == "delete":
                        self._send_json(delete_groq_api_key())
                        return
                    key_val = str(body.get("api_key", ""))
                    res = set_groq_api_key(key_val)
                    self._send_json(res)
                    return

                if path == "/api/ai/groq/refresh":
                    ref = ai_assistant.refresh_catalog(force=True)
                    self._send_json(ref)
                    return

                if path == "/api/ai/preview":
                    q = str(body.get("question", "")).strip() or "Explain these scan findings."
                    rep_dict = None
                    diff_dict = None
                    if body.get("report_id"):
                        rec = store.get_report(int(body["report_id"]))
                        if rec:
                            rep_dict = rec["report"]
                    if body.get("baseline_id") and body.get("target_id"):
                        b = store.get_typed_report(int(body["baseline_id"]))
                        t = store.get_typed_report(int(body["target_id"]))
                        if b and t:
                            diff_dict = diff_reports(b, t).to_dict()
                    self._send_json(ai_assistant.build_privacy_preview(q, report_dict=rep_dict, diff_dict=diff_dict))
                    return

                if path in {"/api/ai/chat", "/api/ai/stream"}:
                    question = str(body.get("question", "")).strip()
                    if not question:
                        raise ValueError("Provide a non-empty 'question'")
                    settings = store.get_settings()
                    opt_in = settings.get("ai_external_opt_in", "false") == "true"
                    provider = str(body.get("provider", "groq"))
                    selected_model = str(body.get("model") or settings.get("groq_selected_model") or "auto")

                    rep_id = int(body["report_id"]) if body.get("report_id") else None
                    rep_dict = None
                    if rep_id:
                        rec = store.get_report(rep_id)
                        if rec:
                            rep_dict = rec["report"]
                    diff_dict = None
                    if body.get("baseline_id") and body.get("target_id"):
                        b = store.get_typed_report(int(body["baseline_id"]))
                        t = store.get_typed_report(int(body["target_id"]))
                        if b and t:
                            diff_dict = diff_reports(b, t).to_dict()

                    conv_id = int(body["conversation_id"]) if body.get("conversation_id") else None
                    history_turns: list[dict[str, str]] = []
                    if conv_id:
                        existing = store.get_conversation(conv_id)
                        if existing:
                            history_turns = [{"role": m["role"], "content": m["content"]} for m in existing["messages"]]
                    if not conv_id:
                        title = question[:60]
                        conv_id = store.create_conversation(title, report_id=rep_id)

                    store.add_message(conv_id, "user", question)

                    if path == "/api/ai/stream":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self._send_security_headers()
                        self.end_headers()
                        final_meta: dict[str, Any] = {}
                        for ev in ai_assistant.stream_ask(
                            question,
                            report_dict=rep_dict,
                            diff_dict=diff_dict,
                            history=history_turns,
                            selected_model=selected_model,
                            provider=provider,
                            allow_external_ai=opt_in,
                        ):
                            line = f"data: {json.dumps(ev)}\n\n".encode("utf-8")
                            self.wfile.write(line)
                            self.wfile.flush()
                            if ev.get("type") == "done":
                                final_meta = ev
                        if final_meta:
                            store.add_message(
                                conv_id,
                                "assistant",
                                str(final_meta.get("answer", "")),
                                model=str(final_meta.get("model", "")),
                                mode=str(final_meta.get("mode", "")),
                                evidence_ids=list(final_meta.get("evidence_ids") or []),
                            )
                        return

                    res = ai_assistant.ask(
                        question,
                        report_dict=rep_dict,
                        diff_dict=diff_dict,
                        history=history_turns,
                        selected_model=selected_model,
                        provider=provider,
                        allow_external_ai=opt_in,
                    )
                    store.add_message(
                        conv_id,
                        "assistant",
                        res["answer"],
                        model=str(res.get("model", "")),
                        mode=str(res.get("mode", "")),
                        evidence_ids=list(res.get("evidence_ids") or []),
                    )
                    self._send_json({"conversation_id": conv_id, **res})
                    return

                if path == "/api/plugins/enable":
                    res = plugin_mgr.enable_plugin(str(body.get("plugin_id", "")))
                    self._send_json(res.to_dict())
                    return

                if path == "/api/plugins/disable":
                    res = plugin_mgr.disable_plugin(str(body.get("plugin_id", "")))
                    self._send_json(res.to_dict())
                    return

                if path == "/api/plugins/install":
                    if not local_paths_enabled:
                        raise PermissionError("Local plugin install from path disabled in current server mode")
                    resolved_dir = self._resolve_local_target(str(body.get("path", "")), expect_dir=True)
                    res = plugin_mgr.install_local(resolved_dir)
                    self._send_json(res.to_dict(), 201)
                    return

                if path in {"/api/desktop/pick-file", "/api/desktop/pick-folder"}:
                    if not (allow_desktop_picker and _is_loopback(host)):
                        raise PermissionError("Native OS file picker is available only in local Desktop mode")
                    import tkinter as tk
                    from tkinter import filedialog

                    tk_root = tk.Tk()
                    tk_root.withdraw()
                    tk_root.attributes("-topmost", True)
                    try:
                        picked = (
                            filedialog.askopenfilename(title="Select Artifact for BinScope Scan")
                            if path.endswith("pick-file")
                            else filedialog.askdirectory(title="Select Directory for BinScope Scan")
                        )
                    finally:
                        tk_root.destroy()
                    self._send_json({"path": picked or "", "cancelled": not bool(picked)})
                    return

                self._send_json({"error": "Not found"}, 404)
            except ProhibitedProviderError as exc:
                self._send_json({"error": str(exc)}, 400)
            except PermissionError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 400)

    server = ThreadingHTTPServer((host, port), DashboardHandler)
    return server, required_token
