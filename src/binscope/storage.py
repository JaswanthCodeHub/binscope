"""Local SQLite persistence for BinScope scan history, retention, and dashboard settings."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from binscope.models import ArtifactReport
from binscope.serialization import report_from_dict

DEFAULT_DB_PATH = Path.home() / ".local" / "share" / "binscope" / "reports.db"


class ReportStore:
    """Thread-safe local SQLite store for scan reports and retention settings."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    architecture TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    max_severity TEXT NOT NULL,
                    signature_status TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    vuln_count INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_conversations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    report_id INTEGER
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    model TEXT NOT NULL DEFAULT '',
                    mode TEXT NOT NULL DEFAULT '',
                    evidence_json TEXT NOT NULL DEFAULT '[]'
                )
                """
            )
            defaults = {
                "retention_days": "30",
                "theme": "light",
                "default_profile": "balanced",
                "ai_external_opt_in": "false",
                "groq_selected_model": "auto",
            }
            for k, v in defaults.items():
                conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

    def save_report(self, report: ArtifactReport) -> int:
        now = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(report.to_dict())
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO reports (
                    created_at, target_name, sha256, artifact_type, architecture,
                    risk_score, max_severity, signature_status, finding_count, vuln_count, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    report.target_name,
                    report.sha256,
                    report.artifact_type,
                    report.architecture,
                    report.risk_score,
                    report.max_severity(),
                    report.signature.status,
                    len(report.findings),
                    len(report.vulnerabilities),
                    payload,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_reports(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, target_name, sha256, artifact_type, architecture,
                       risk_score, max_severity, signature_status, finding_count, vuln_count
                FROM reports
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, created_at, report_json FROM reports WHERE id = ?",
                (report_id,),
            ).fetchone()
            if row is None:
                return None
            data = json.loads(row["report_json"])
            return {"id": row["id"], "created_at": row["created_at"], "report": data}

    def get_typed_report(self, report_id: int) -> ArtifactReport | None:
        rec = self.get_report(report_id)
        if rec is None:
            return None
        return report_from_dict(rec["report"])

    def delete_report(self, report_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
            return cur.rowcount > 0

    def purge_expired(self, retention_days: int | None = None) -> int:
        settings = self.get_settings()
        days = retention_days if retention_days is not None else int(settings.get("retention_days", "30"))
        if days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM reports WHERE created_at < ?", (cutoff,))
            return int(cur.rowcount or 0)

    def get_settings(self) -> dict[str, str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}

    def update_settings(self, updates: dict[str, Any]) -> dict[str, str]:
        allowed = {"retention_days", "theme", "default_profile", "ai_external_opt_in", "groq_selected_model"}
        valid_themes = {"dark", "light"}
        valid_profiles = {"low", "balanced", "fast"}
        with self._connect() as conn:
            for k, v in updates.items():
                if k not in allowed:
                    continue
                val_str = str(v).strip()
                if k == "retention_days":
                    days = int(val_str)
                    if days < 0 or days > 3650:
                        raise ValueError("retention_days must be between 0 and 3650")
                    val_str = str(days)
                elif k == "theme":
                    val_str = val_str.lower()
                    if val_str not in valid_themes:
                        raise ValueError(f"theme must be one of: {', '.join(sorted(valid_themes))}")
                elif k == "default_profile":
                    val_str = val_str.lower()
                    if val_str not in valid_profiles:
                        raise ValueError(f"default_profile must be one of: {', '.join(sorted(valid_profiles))}")
                elif k == "ai_external_opt_in":
                    val_str = "true" if val_str.lower() in {"true", "1", "yes"} else "false"
                elif k == "groq_selected_model":
                    val_str = val_str[:120] or "auto"
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, val_str),
                )
        return self.get_settings()

    def create_conversation(self, title: str, report_id: int | None = None) -> int:
        now = datetime.now(timezone.utc).isoformat()
        clean_title = (title.strip() or "Security Consultation")[:120]
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO ai_conversations (created_at, title, report_id) VALUES (?, ?, ?)",
                (now, clean_title, report_id),
            )
            return int(cur.lastrowid or 0)

    def list_conversations(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, title, report_id FROM ai_conversations ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_conversation(self, conv_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, created_at, title, report_id FROM ai_conversations WHERE id = ?",
                (conv_id,),
            ).fetchone()
            if row is None:
                return None
            msgs = conn.execute(
                """
                SELECT id, created_at, role, content, model, mode, evidence_json
                FROM ai_messages
                WHERE conversation_id = ?
                ORDER BY id ASC
                """,
                (conv_id,),
            ).fetchall()
            out_msgs = []
            for m in msgs:
                d = dict(m)
                try:
                    d["evidence_ids"] = json.loads(d.pop("evidence_json", "[]"))
                except Exception:
                    d["evidence_ids"] = []
                out_msgs.append(d)
            return {**dict(row), "messages": out_msgs}

    def add_message(
        self,
        conv_id: int,
        role: str,
        content: str,
        *,
        model: str = "",
        mode: str = "",
        evidence_ids: list[str] | None = None,
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO ai_messages (conversation_id, created_at, role, content, model, mode, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (conv_id, now, role, content, model, mode, json.dumps(evidence_ids or [])),
            )
            return int(cur.lastrowid or 0)

    def delete_conversation(self, conv_id: int) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM ai_messages WHERE conversation_id = ?", (conv_id,))
            cur = conn.execute("DELETE FROM ai_conversations WHERE id = ?", (conv_id,))
            return cur.rowcount > 0

    def export_conversation_markdown(self, conv_id: int) -> str | None:
        conv = self.get_conversation(conv_id)
        if conv is None:
            return None
        lines = [f"# BinScope Security Conversation: {conv['title']}", f"*Created:* {conv['created_at']}", ""]
        for m in conv["messages"]:
            who = "User" if m["role"] == "user" else f"Assistant ({m.get('mode') or m.get('model') or 'offline'})"
            lines.extend([f"## {who}", "", m["content"], ""])
        return "\n".join(lines)

    def get_release_trends(self, target_name: str | None = None, *, limit: int = 30) -> list[dict[str, Any]]:
        """Return chronological scan trend series with risk/finding deltas across consecutive builds."""
        query = (
            "SELECT id, created_at, target_name, artifact_type, risk_score, max_severity, "
            "signature_status, finding_count, vuln_count FROM reports "
        )
        params: list[Any] = []
        if target_name:
            query += "WHERE target_name = ? "
            params.append(target_name)
        query += "ORDER BY id ASC LIMIT ?"
        params.append(int(limit))
        with self._connect() as conn:
            rows = [dict(r) for r in conn.execute(query, params).fetchall()]
        prev_risk: dict[str, int] = {}
        for row in rows:
            tname = row["target_name"]
            prev = prev_risk.get(tname)
            row["risk_delta"] = 0 if prev is None else row["risk_score"] - prev
            prev_risk[tname] = row["risk_score"]
        return rows
