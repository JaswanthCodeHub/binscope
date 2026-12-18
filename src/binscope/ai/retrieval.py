"""Local SQLite FTS5 grounded retrieval, prompt-injection neutralization, and strict binary redaction."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from binscope.intelligence import sanitize_untrusted_text
from binscope.utils import redact_secret

PRIVATE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\[^\\/:*?\"<>|\s]+|/Users/[^/\s]+|/home/[^/\s]+)",
    re.IGNORECASE,
)

INLINE_SECRET_RE = re.compile(
    r"(?:gsk_[A-Za-z0-9]{10,}|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,})"
)


def scrub_sensitive_text(value: str) -> str:
    """Scrub local user paths, tokens, and prompt-injection payloads before building AI context."""
    cleaned = sanitize_untrusted_text(value)
    cleaned = PRIVATE_PATH_RE.sub("<LOCAL_USER_PATH>", cleaned)
    cleaned = INLINE_SECRET_RE.sub(lambda m: redact_secret(m.group(0)), cleaned)
    return cleaned


def sanitize_report_for_ai(report_dict: dict[str, Any]) -> dict[str, Any]:
    """Build a compact, binary-free, privacy-sanitized evidence summary for Groq or offline AI."""
    findings = []
    for f in (report_dict.get("findings") or [])[:40]:
        evs = []
        for e in (f.get("evidence") or [])[:4]:
            evs.append(
                {
                    "source_type": str(e.get("source_type", "")),
                    "location": scrub_sensitive_text(str(e.get("location", ""))),
                    "detail": scrub_sensitive_text(str(e.get("detail", ""))),
                }
            )
        findings.append(
            {
                "rule_id": str(f.get("rule_id", "")),
                "severity": str(f.get("severity", "")),
                "risk_category": str(f.get("risk_category", "")),
                "confidence_score": f.get("confidence_score", 0.9),
                "title": scrub_sensitive_text(str(f.get("title", ""))),
                "recommendation": scrub_sensitive_text(str(f.get("recommendation", ""))),
                "limitations": scrub_sensitive_text(str(f.get("limitations", ""))),
                "evidence": evs,
            }
        )

    vulns = [
        {
            "cve_id": str(v.get("cve_id", "")),
            "component": scrub_sensitive_text(str(v.get("component", ""))),
            "installed_version": str(v.get("installed_version", "")),
            "fixed_version": str(v.get("fixed_version", "")),
            "severity": str(v.get("severity", "")),
            "kev": bool(v.get("kev", False)),
            "epss_score": v.get("epss_score"),
            "purl": str(v.get("purl", "")),
        }
        for v in (report_dict.get("vulnerabilities") or [])[:30]
    ]

    comps = [
        {
            "name": scrub_sensitive_text(str(c.get("name", ""))),
            "version": str(c.get("version", "")),
            "ecosystem": str(c.get("ecosystem", "")),
            "purl": str(c.get("purl", "")),
        }
        for c in (report_dict.get("components") or [])[:40]
    ]

    inds = [
        {
            "kind": str(i.get("kind", "")),
            "value": scrub_sensitive_text(str(i.get("value", ""))),
        }
        for i in (report_dict.get("indicators") or [])[:25]
    ]

    sig = report_dict.get("signature") or {}
    hard = report_dict.get("hardening") or {}

    return {
        "target_name": Path(str(report_dict.get("target_name", "artifact"))).name,
        "artifact_type": report_dict.get("artifact_type"),
        "architecture": report_dict.get("architecture"),
        "file_size": report_dict.get("file_size"),
        "sha256": report_dict.get("sha256"),
        "overall_entropy": report_dict.get("overall_entropy"),
        "risk_score": report_dict.get("risk_score"),
        "hardening": {
            "aslr": hard.get("aslr"),
            "dep_nx": hard.get("dep_nx"),
            "pie": hard.get("pie"),
            "relro": hard.get("relro"),
            "stack_canary": hard.get("stack_canary"),
            "cfg": hard.get("cfg"),
            "signed": hard.get("signed"),
        },
        "signature": {
            "status": sig.get("status"),
            "scheme": sig.get("scheme"),
            "signer": scrub_sensitive_text(str(sig.get("signer", ""))),
            "trust_verified": sig.get("trust_verified"),
        },
        "findings": findings,
        "vulnerabilities": vulns,
        "components": comps,
        "indicators": inds,
        "warnings": [scrub_sensitive_text(str(w)) for w in (report_dict.get("warnings") or [])[:10]],
        "privacy_notice": "Raw binary bytes and local user directory paths were stripped prior to analysis.",
    }


def extract_known_evidence_ids(sanitized_payload: dict[str, Any]) -> set[str]:
    """Collect verified finding rule_ids and CVE identifiers present in sanitized context."""
    ids: set[str] = set()
    for f in sanitized_payload.get("findings") or []:
        rid = str(f.get("rule_id", "")).strip()
        if rid:
            ids.add(rid.upper())
    for v in sanitized_payload.get("vulnerabilities") or []:
        cid = str(v.get("cve_id", "")).strip()
        if cid:
            ids.add(cid.upper())
            ids.add(f"CVE-{cid}".upper() if not cid.upper().startswith("CVE-") else cid.upper())
    return ids


def validate_grounded_citations(response_text: str, known_ids: set[str]) -> dict[str, Any]:
    """Verify CVE/GHSA references cited in an AI answer against actual scan evidence."""
    cited_cves = set(re.findall(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", response_text, re.IGNORECASE))
    upper_known = {k.upper() for k in known_ids}
    unverified = sorted(c for c in cited_cves if c.upper() not in upper_known and f"CVE-{c.upper()}" not in upper_known)
    verified = sorted(c for c in cited_cves if c not in unverified)
    return {
        "verified_citations": verified,
        "unverified_citations": unverified,
        "is_grounded": len(unverified) == 0,
    }


class LocalEvidenceRetriever:
    """Zero-external-dependency SQLite FTS5 retriever (with LIKE fallback) over scan reports."""

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._fts5 = False
        try:
            self._conn.execute("CREATE VIRTUAL TABLE evidence_fts USING fts5(kind, ref_id, text)")
            self._fts5 = True
        except sqlite3.OperationalError:
            self._conn.execute("CREATE TABLE evidence_fts (kind TEXT, ref_id TEXT, text TEXT)")

    def close(self) -> None:
        self._conn.close()

    def index_payload(self, sanitized_payload: dict[str, Any]) -> None:
        rows: list[tuple[str, str, str]] = []
        rows.append(("summary", str(sanitized_payload.get("target_name", "")), json.dumps({
            "artifact_type": sanitized_payload.get("artifact_type"),
            "architecture": sanitized_payload.get("architecture"),
            "risk_score": sanitized_payload.get("risk_score"),
            "hardening": sanitized_payload.get("hardening"),
            "signature": sanitized_payload.get("signature"),
        })))
        for f in sanitized_payload.get("findings") or []:
            rows.append(("finding", str(f.get("rule_id", "")), json.dumps(f)))
        for v in sanitized_payload.get("vulnerabilities") or []:
            rows.append(("vulnerability", str(v.get("cve_id", "")), json.dumps(v)))
        for c in sanitized_payload.get("components") or []:
            rows.append(("component", str(c.get("name", "")), json.dumps(c)))
        for i in sanitized_payload.get("indicators") or []:
            rows.append(("indicator", str(i.get("kind", "")), json.dumps(i)))
        self._conn.executemany("INSERT INTO evidence_fts (kind, ref_id, text) VALUES (?, ?, ?)", rows)
        self._conn.commit()

    def query(self, question: str, limit: int = 8) -> list[dict[str, str]]:
        tokens = [t for t in re.findall(r"[A-Za-z0-9_-]{3,}", question)][:8]
        if not tokens:
            rows = self._conn.execute("SELECT kind, ref_id, text FROM evidence_fts LIMIT ?", (limit,)).fetchall()
            return [{"kind": r[0], "ref_id": r[1], "text": r[2]} for r in rows]

        if self._fts5:
            fts_q = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in tokens)
            try:
                rows = self._conn.execute(
                    "SELECT kind, ref_id, text FROM evidence_fts WHERE evidence_fts MATCH ? LIMIT ?",
                    (fts_q, limit),
                ).fetchall()
                if rows:
                    return [{"kind": r[0], "ref_id": r[1], "text": r[2]} for r in rows]
            except sqlite3.OperationalError:
                pass

        like_pat = f"%{tokens[0]}%"
        rows = self._conn.execute(
            "SELECT kind, ref_id, text FROM evidence_fts WHERE text LIKE ? OR ref_id LIKE ? LIMIT ?",
            (like_pat, like_pat, limit),
        ).fetchall()
        if not rows:
            rows = self._conn.execute("SELECT kind, ref_id, text FROM evidence_fts LIMIT ?", (limit,)).fetchall()
        return [{"kind": r[0], "ref_id": r[1], "text": r[2]} for r in rows]
