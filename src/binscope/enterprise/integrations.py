"""Opt-in redacted enterprise integrations (Jira, Slack, SIEM CEF, HTTPS webhooks)."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

_SECRET_RE = re.compile(
    r"(?:gsk_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]+)",
    re.IGNORECASE,
)


def redact_enterprise_text(value: str) -> str:
    """Scrub API keys, tokens, and control characters before building external payloads."""
    cleaned = "".join(ch if (ch >= " " or ch == " ") else " " for ch in str(value))
    return _SECRET_RE.sub("[REDACTED]", cleaned)


def build_jira_issue_payload(report_dict: dict[str, Any], *, project_key: str = "SEC") -> dict[str, Any]:
    """Generate a Jira issue JSON payload from redacted scan findings."""
    target = redact_enterprise_text(str(report_dict.get("target_name", "artifact")))
    score = int(report_dict.get("risk_score", 0))
    findings = report_dict.get("findings") or []
    vulns = report_dict.get("vulnerabilities") or []
    lines = [
        f"*Artifact:* {target} ({str(report_dict.get('artifact_type', 'unknown')).upper()})",
        f"*SHA-256:* {report_dict.get('sha256', '')}",
        f"*Risk Score:* {score}/100",
        f"*Findings:* {len(findings)} | *Matched CVEs:* {len(vulns)}",
        "",
        "Top Findings:",
    ]
    for f in findings[:8]:
        lines.append(f"- [{str(f.get('severity', 'info')).upper()}] {f.get('rule_id')}: {redact_enterprise_text(str(f.get('title', '')))}")
    return {
        "fields": {
            "project": {"key": project_key.strip() or "SEC"},
            "summary": f"[BinScope] {target} risk {score}/100 ({len(vulns)} CVEs)",
            "description": "\n".join(lines),
            "issuetype": {"name": "Security Vulnerability"},
        }
    }


def build_slack_alert_payload(report_dict: dict[str, Any]) -> dict[str, Any]:
    """Generate a redacted Slack Incoming Webhook message payload."""
    target = redact_enterprise_text(str(report_dict.get("target_name", "artifact")))
    score = int(report_dict.get("risk_score", 0))
    sig = (report_dict.get("signature") or {}).get("status", "unknown")
    vulns = len(report_dict.get("vulnerabilities") or [])
    findings = len(report_dict.get("findings") or [])
    return {
        "text": (
            f"*BinScope Security Audit*: `{target}` | Risk `{score}/100` | "
            f"Signature `{sig}` | Findings `{findings}` | Matched CVEs `{vulns}`"
        )
    }


def build_siem_cef_events(report_dict: dict[str, Any]) -> list[str]:
    """Render findings as Common Event Format (CEF) SIEM log lines with escaped separators."""
    target = redact_enterprise_text(str(report_dict.get("target_name", "artifact"))).replace("|", "\\|")
    sha256 = str(report_dict.get("sha256", ""))
    events: list[str] = []
    sev_map = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
    for f in (report_dict.get("findings") or [])[:50]:
        rid = str(f.get("rule_id", "RULE")).replace("|", "\\|")
        title = redact_enterprise_text(str(f.get("title", "finding"))).replace("|", "\\|").replace("=", "\\=")
        sev_num = sev_map.get(str(f.get("severity", "info")).lower(), 1)
        events.append(f"CEF:0|BinScope|Scanner|{report_dict.get('tool_version', '1.5.0')}|{rid}|{title}|{sev_num}|fname={target} fileHash={sha256}")
    return events


def _validate_webhook_url(url: str) -> tuple[str, str, int, str]:
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if scheme not in {"https", "http"}:
        raise ValueError("Webhook URL must use HTTPS (or loopback HTTP for local collectors)")
    if not host:
        raise ValueError("Webhook URL missing hostname")
    is_loopback = host in {"127.0.0.1", "localhost", "::1"}
    if scheme == "http" and not is_loopback:
        raise ValueError("Plaintext HTTP webhooks are forbidden for non-loopback hosts; use HTTPS")
    if not is_loopback:
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_link_local or ip.is_private or ip.is_multicast:
                raise ValueError(f"SSRF safety barrier blocked webhook target IP '{host}'")
        except ValueError as exc:
            if "SSRF" in str(exc):
                raise
    port = parsed.port or (443 if scheme == "https" else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    return scheme, host, port, path


def send_opt_in_webhook(
    url: str,
    payload: dict[str, Any],
    *,
    allow_external: bool = False,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Transmit a redacted JSON payload to an authorized HTTPS (or local test) webhook."""
    if not allow_external:
        raise PermissionError("External webhook transmission requires explicit allow_external=True opt-in")
    scheme, host, port, path = _validate_webhook_url(url)
    body = redact_enterprise_text(json.dumps(payload)).encode("utf-8")
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port=port, timeout=min(15.0, max(1.0, float(timeout))))
    try:
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json", "User-Agent": "BinScope-Enterprise/1.5"})
        resp = conn.getresponse()
        resp_body = resp.read(2048).decode("utf-8", errors="replace")
        return {"status": resp.status, "ok": 200 <= resp.status < 300, "body": redact_enterprise_text(resp_body)}
    finally:
        conn.close()
