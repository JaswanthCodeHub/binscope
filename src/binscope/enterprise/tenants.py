"""Optional SQLite-backed multi-tenant workspaces, SHA-256 hashed API tokens, RBAC, and audit logging."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RBAC_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read", "export"}),
    "analyst": frozenset({"read", "export", "scan", "diff"}),
    "admin": frozenset({"read", "export", "scan", "diff", "manage_tokens", "delete", "retention"}),
}


class TenantAccessError(PermissionError):
    """Raised when an enterprise token lacks RBAC permission or attempts cross-workspace access."""


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class EnterpriseWorkspaceManager:
    """Optional multi-workspace isolation & RBAC manager (preserves offline single-user default when unused)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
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
                CREATE TABLE IF NOT EXISTS workspaces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    slug TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    retention_days INTEGER NOT NULL DEFAULT 90,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace_id INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workspace_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    artifact_name TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS enterprise_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    workspace_id INTEGER,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                )
                """
            )

    def log_event(self, workspace_id: int | None, actor: str, action: str, outcome: str, detail: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO enterprise_audit_log (created_at, workspace_id, actor, action, outcome, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (now, workspace_id, actor, action, outcome, detail[:300]),
            )

    def create_workspace(self, slug: str, name: str, *, retention_days: int = 90) -> dict[str, Any]:
        cleaned_slug = slug.strip().lower()
        if not cleaned_slug or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for ch in cleaned_slug):
            raise ValueError("Workspace slug must use lowercase alphanumeric, '-', or '_' characters")
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO workspaces (slug, name, retention_days, created_at) VALUES (?, ?, ?, ?)",
                (cleaned_slug, name.strip() or cleaned_slug, max(1, min(3650, int(retention_days))), now),
            )
            wid = int(cur.lastrowid or 0)
        self.log_event(wid, "system", "workspace.create", "ok", cleaned_slug)
        return {"id": wid, "slug": cleaned_slug, "name": name.strip() or cleaned_slug, "retention_days": retention_days}

    def issue_token(self, workspace_id: int, actor: str, role: str) -> dict[str, Any]:
        norm_role = role.strip().lower()
        if norm_role not in RBAC_PERMISSIONS:
            raise ValueError(f"Unsupported RBAC role '{role}'; choose one of {sorted(RBAC_PERMISSIONS)}")
        raw_tok = f"bsk_{secrets.token_urlsafe(24)}"
        thash = _hash_token(raw_tok)
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            ws = conn.execute("SELECT id FROM workspaces WHERE id = ?", (workspace_id,)).fetchone()
            if ws is None:
                raise ValueError(f"Workspace {workspace_id} not found")
            cur = conn.execute(
                """
                INSERT INTO api_tokens (workspace_id, actor, role, token_prefix, token_hash, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (workspace_id, actor.strip() or "user", norm_role, raw_tok[:10], thash, now),
            )
            tid = int(cur.lastrowid or 0)
        self.log_event(workspace_id, actor, "token.issue", "ok", f"role={norm_role}, prefix={raw_tok[:10]}")
        # Plaintext token returned strictly once on creation; SQLite retains only SHA-256 hash.
        return {"token_id": tid, "token": raw_tok, "prefix": raw_tok[:10], "role": norm_role, "workspace_id": workspace_id}

    def revoke_token(self, token_id: int, *, actor: str = "admin") -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT workspace_id FROM api_tokens WHERE id = ?", (token_id,)).fetchone()
            if row is None:
                return False
            conn.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ?", (token_id,))
            wid = int(row["workspace_id"])
        self.log_event(wid, actor, "token.revoke", "ok", f"token_id={token_id}")
        return True

    def authorize(self, raw_token: str, workspace_id: int, permission: str) -> dict[str, Any]:
        if not raw_token or not raw_token.startswith("bsk_"):
            raise TenantAccessError("Invalid or missing API token")
        cand_hash = _hash_token(raw_token)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, workspace_id, actor, role, token_hash, revoked FROM api_tokens WHERE token_hash = ?",
                (cand_hash,),
            ).fetchone()
        if row is None or row["revoked"] or not hmac.compare_digest(row["token_hash"], cand_hash):
            self.log_event(workspace_id, "unknown", f"auth.{permission}", "denied", "invalid_or_revoked_token")
            raise TenantAccessError("Authentication failed: invalid or revoked token")
        if int(row["workspace_id"]) != int(workspace_id):
            self.log_event(workspace_id, row["actor"], f"auth.{permission}", "denied", "cross_tenant_blocked")
            raise TenantAccessError("Tenant isolation violation: token belongs to another workspace")
        allowed = RBAC_PERMISSIONS.get(row["role"], frozenset())
        if permission not in allowed:
            self.log_event(workspace_id, row["actor"], f"auth.{permission}", "denied", f"role={row['role']}")
            raise TenantAccessError(f"Role '{row['role']}' lacks '{permission}' permission")
        return {"actor": row["actor"], "role": row["role"], "workspace_id": workspace_id}

    def save_workspace_report(self, raw_token: str, workspace_id: int, report_dict: dict[str, Any]) -> int:
        auth = self.authorize(raw_token, workspace_id, "scan")
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO workspace_records (workspace_id, created_at, artifact_name, sha256, risk_score, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    workspace_id,
                    now,
                    str(report_dict.get("target_name", "artifact")),
                    str(report_dict.get("sha256", "")),
                    int(report_dict.get("risk_score", 0)),
                    json.dumps(report_dict),
                ),
            )
            rid = int(cur.lastrowid or 0)
        self.log_event(workspace_id, auth["actor"], "report.save", "ok", f"record_id={rid}")
        return rid

    def list_workspace_reports(self, raw_token: str, workspace_id: int) -> list[dict[str, Any]]:
        self.authorize(raw_token, workspace_id, "read")
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, artifact_name, sha256, risk_score
                FROM workspace_records
                WHERE workspace_id = ?
                ORDER BY id DESC
                """,
                (workspace_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def export_workspace_bundle(self, raw_token: str, workspace_id: int) -> dict[str, Any]:
        auth = self.authorize(raw_token, workspace_id, "export")
        with self._connect() as conn:
            ws = conn.execute("SELECT id, slug, name, retention_days, created_at FROM workspaces WHERE id = ?", (workspace_id,)).fetchone()
            recs = conn.execute("SELECT id, created_at, artifact_name, sha256, risk_score, payload_json FROM workspace_records WHERE workspace_id = ?", (workspace_id,)).fetchall()
        self.log_event(workspace_id, auth["actor"], "workspace.export", "ok", f"records={len(recs)}")
        return {
            "workspace": dict(ws) if ws else {},
            "records": [{**{k: r[k] for k in ("id", "created_at", "artifact_name", "sha256", "risk_score")}, "report": json.loads(r["payload_json"])} for r in recs],
        }

    def delete_workspace_data(self, raw_token: str, workspace_id: int) -> bool:
        auth = self.authorize(raw_token, workspace_id, "delete")
        with self._connect() as conn:
            conn.execute("DELETE FROM workspace_records WHERE workspace_id = ?", (workspace_id,))
            conn.execute("DELETE FROM api_tokens WHERE workspace_id = ?", (workspace_id,))
            cur = conn.execute("DELETE FROM workspaces WHERE id = ?", (workspace_id,))
            ok = cur.rowcount > 0
        self.log_event(None, auth["actor"], "workspace.delete", "ok", f"workspace_id={workspace_id}")
        return ok

    def list_audit_log(self, workspace_id: int | None = None, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if workspace_id is not None:
                rows = conn.execute(
                    "SELECT * FROM enterprise_audit_log WHERE workspace_id = ? ORDER BY id DESC LIMIT ?",
                    (workspace_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM enterprise_audit_log ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [dict(r) for r in rows]
