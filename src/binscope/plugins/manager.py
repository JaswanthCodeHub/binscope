"""Plugin manifest validation, SHA-256 integrity checks, Groq-policy guard, and isolated execution."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import re
import shutil
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from binscope.ai.policy import ProhibitedProviderError, assert_allowed_provider_name
from binscope.models import ArtifactReport, EvidenceItem, Finding

_LOG = logging.getLogger("binscope.plugins")

ALLOWED_PLUGIN_KINDS = frozenset(
    {
        "parser",
        "rule",
        "reporter",
        "vuln_provider",
        "policy_evaluator",
        "verifier",
        "dashboard_widget",
    }
)

ALLOWED_PLUGIN_PERMISSIONS = frozenset(
    {
        "read_artifact_bytes",
        "emit_finding",
        "emit_component",
        "render_report",
        "read_advisory_bundle",
    }
)

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

_FORBIDDEN_PROVIDER_TERMS = (
    "openai",
    "gpt-oss",
    "gpt-4",
    "gpt-3.5",
    "xai",
    "grok",
    "gemini",
    "anthropic",
    "claude",
    "openrouter",
    "ollama",
    "llama.cpp",
)


class PluginManifestError(ValueError):
    """Raised when a plugin manifest, file layout, checksum, or permission declaration is invalid."""


@dataclass
class PluginValidationResult:
    plugin_id: str
    valid: bool
    enabled: bool
    kind: str
    version: str
    sha256_verified: bool
    permissions: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    isolation_note: str = (
        "In-process explicit opt-in boundary with SHA-256 verification and permission scoping; "
        "not a hardware/OS VM sandbox. Only enable trusted/audited plugins."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _safe_resolve_entrypoint(plugin_dir: Path, entrypoint_rel: str) -> Path:
    if not entrypoint_rel or Path(entrypoint_rel).is_absolute() or ".." in Path(entrypoint_rel).parts:
        raise PluginManifestError("Plugin entrypoint must be a safe relative path within the plugin directory")
    root = plugin_dir.resolve()
    candidate = (root / entrypoint_rel).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise PluginManifestError("Plugin entrypoint escapes plugin directory") from exc
    if candidate.is_symlink() or not candidate.is_file():
        raise PluginManifestError(f"Plugin entrypoint missing or symlink rejected: {entrypoint_rel}")
    return candidate


def _check_plugin_ai_policy(manifest: dict[str, Any], source_text: str = "") -> None:
    """Reject any plugin claiming AI provider capabilities or non-Groq AI integrations."""
    for key in ("ai_provider", "provider", "ai_providers", "providers"):
        val = manifest.get(key)
        if isinstance(val, str) and val.strip():
            assert_allowed_provider_name(val)
        elif isinstance(val, list):
            for item in val:
                if str(item).strip():
                    assert_allowed_provider_name(str(item))
    lowered = source_text.lower()
    for term in _FORBIDDEN_PROVIDER_TERMS:
        if f"ai_provider = \"{term}" in lowered or f"ai_provider = '{term}" in lowered or f"provider=\"{term}" in lowered:
            raise ProhibitedProviderError(f"Plugin attempts to register prohibited external AI provider indicator '{term}'.")


def validate_plugin_directory(plugin_dir: Path, *, enabled: bool = False) -> PluginValidationResult:
    """Validate manifest schema, entrypoint path safety, SHA-256 checksum, permissions, and Groq-only AI policy."""
    manifest_path = plugin_dir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return PluginValidationResult(
            plugin_id=plugin_dir.name,
            valid=False,
            enabled=False,
            kind="unknown",
            version="0.0.0",
            sha256_verified=False,
            errors=["manifest.json missing or symlink rejected"],
        )

    errors: list[str] = []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise PluginManifestError("manifest.json must be a JSON object")
    except (json.JSONDecodeError, OSError, PluginManifestError) as exc:
        return PluginValidationResult(
            plugin_id=plugin_dir.name,
            valid=False,
            enabled=False,
            kind="unknown",
            version="0.0.0",
            sha256_verified=False,
            errors=[str(exc)],
        )

    pid = str(manifest.get("id", "")).strip()
    kind = str(manifest.get("kind", "")).strip()
    version = str(manifest.get("version", "")).strip()
    entrypoint = str(manifest.get("entrypoint", "")).strip()
    expected_sha = str(manifest.get("sha256", "")).strip().lower()
    perms = manifest.get("permissions", [])

    if not _ID_RE.match(pid):
        errors.append("Invalid plugin 'id' (must match ^[a-z0-9][a-z0-9._-]{1,63}$)")
    if kind not in ALLOWED_PLUGIN_KINDS:
        errors.append(f"Unsupported plugin kind '{kind}'")
    if not version:
        errors.append("Missing required plugin 'version'")
    if not str(manifest.get("binscope_min_version", "")).strip():
        errors.append("Missing required 'binscope_min_version'")
    if not isinstance(perms, list) or not all(isinstance(p, str) and p in ALLOWED_PLUGIN_PERMISSIONS for p in perms):
        errors.append("Invalid or unauthorized permission declaration")
    if not _SHA256_RE.match(expected_sha):
        errors.append("Manifest 'sha256' must be a 64-character hex digest")

    sha_ok = False
    src_text = ""
    try:
        ep = _safe_resolve_entrypoint(plugin_dir, entrypoint)
        actual_sha = _compute_file_sha256(ep)
        if _SHA256_RE.match(expected_sha):
            sha_ok = actual_sha == expected_sha
            if not sha_ok:
                errors.append(f"SHA-256 mismatch for {entrypoint}: expected {expected_sha}, computed {actual_sha}")
        src_text = ep.read_text(encoding="utf-8", errors="ignore")
    except PluginManifestError as exc:
        errors.append(str(exc))

    try:
        _check_plugin_ai_policy(manifest, src_text)
    except ProhibitedProviderError as exc:
        errors.append(str(exc))

    return PluginValidationResult(
        plugin_id=pid or plugin_dir.name,
        valid=len(errors) == 0,
        enabled=enabled and len(errors) == 0,
        kind=kind or "unknown",
        version=version or "0.0.0",
        sha256_verified=sha_ok,
        permissions=list(perms) if isinstance(perms, list) else [],
        errors=errors,
    )


class PluginManager:
    """Manages local BinScope plugins with disabled-by-default installation and SHA-256 verification."""

    def __init__(self, plugins_dir: str | Path | None = None) -> None:
        self.plugins_dir = Path(plugins_dir) if plugins_dir else (Path.home() / ".binscope" / "plugins")
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.plugins_dir / "registry.json"

    def _load_state(self) -> dict[str, dict[str, Any]]:
        if not self.state_file.is_file():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_state(self, state: dict[str, dict[str, Any]]) -> None:
        self.state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def install_local(self, source_dir: str | Path) -> PluginValidationResult:
        """Install a plugin locally into the disabled quarantine state (never auto-executes)."""
        src = Path(source_dir)
        if not src.is_dir() or src.is_symlink():
            raise PluginManifestError("Plugin source must be a non-symlink directory")
        res = validate_plugin_directory(src, enabled=False)
        if not res.valid:
            raise PluginManifestError("; ".join(res.errors))

        dest = (self.plugins_dir / res.plugin_id).resolve()
        root = self.plugins_dir.resolve()
        try:
            dest.relative_to(root)
        except ValueError as exc:
            raise PluginManifestError("Resolved destination escapes plugins directory") from exc
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True, exist_ok=True)

        # Copy non-symlink regular files only
        for item in src.rglob("*"):
            if item.is_symlink():
                raise PluginManifestError(f"Symlink rejected inside plugin package: {item.name}")
            rel = item.relative_to(src)
            target = dest / rel
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            elif item.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)

        state = self._load_state()
        state[res.plugin_id] = {
            "enabled": False,
            "installed_at": datetime.now(timezone.utc).isoformat(),
            "kind": res.kind,
            "version": res.version,
        }
        self._save_state(state)
        return validate_plugin_directory(dest, enabled=False)

    def list_plugins(self) -> list[PluginValidationResult]:
        state = self._load_state()
        out: list[PluginValidationResult] = []
        for child in sorted(self.plugins_dir.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            rec = state.get(child.name, {})
            out.append(validate_plugin_directory(child, enabled=bool(rec.get("enabled", False))))
        return out

    def validate_plugin(self, plugin_id: str) -> PluginValidationResult:
        state = self._load_state()
        pdir = self.plugins_dir / plugin_id
        return validate_plugin_directory(pdir, enabled=bool(state.get(plugin_id, {}).get("enabled", False)))

    def enable_plugin(self, plugin_id: str) -> PluginValidationResult:
        res = self.validate_plugin(plugin_id)
        if not res.valid:
            raise PluginManifestError(f"Cannot enable invalid/tampered plugin '{plugin_id}': {'; '.join(res.errors)}")
        state = self._load_state()
        rec = state.setdefault(plugin_id, {})
        rec["enabled"] = True
        rec["enabled_at"] = datetime.now(timezone.utc).isoformat()
        self._save_state(state)
        return validate_plugin_directory(self.plugins_dir / plugin_id, enabled=True)

    def disable_plugin(self, plugin_id: str) -> PluginValidationResult:
        state = self._load_state()
        if plugin_id in state:
            state[plugin_id]["enabled"] = False
            self._save_state(state)
        return self.validate_plugin(plugin_id)

    def remove_plugin(self, plugin_id: str) -> bool:
        pdir = (self.plugins_dir / plugin_id).resolve()
        try:
            pdir.relative_to(self.plugins_dir.resolve())
        except ValueError as exc:
            raise PluginManifestError("Invalid plugin identifier") from exc
        removed = False
        if pdir.is_dir():
            shutil.rmtree(pdir)
            removed = True
        state = self._load_state()
        if plugin_id in state:
            state.pop(plugin_id)
            self._save_state(state)
            removed = True
        return removed

    def execute_rule_plugins(self, report: ArtifactReport) -> list[dict[str, Any]]:
        """Run enabled 'rule'/'policy_evaluator' plugins in isolated error boundaries."""
        results: list[dict[str, Any]] = []
        state = self._load_state()
        for child in sorted(self.plugins_dir.iterdir()):
            if not child.is_dir():
                continue
            rec = state.get(child.name, {})
            if not rec.get("enabled", False):
                continue
            val = validate_plugin_directory(child, enabled=True)
            if not val.valid or val.kind not in {"rule", "policy_evaluator"}:
                if not val.valid:
                    report.warnings.append(f"Plugin '{child.name}' skipped due to integrity/validation failure.")
                continue
            manifest = json.loads((child / "manifest.json").read_text(encoding="utf-8"))
            ep = _safe_resolve_entrypoint(child, str(manifest["entrypoint"]))
            mod_name = f"binscope_user_plugin_{re.sub(r'[^a-zA-Z0-9_]', '_', val.plugin_id)}"
            try:
                spec = importlib.util.spec_from_file_location(mod_name, str(ep))
                if spec is None or spec.loader is None:
                    raise RuntimeError("Could not build plugin module spec")
                mod = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = mod
                spec.loader.exec_module(mod)
                declared_provider = getattr(mod, "AI_PROVIDER", None)
                if declared_provider:
                    assert_allowed_provider_name(str(declared_provider))
                eval_fn = getattr(mod, "evaluate", None)
                if not callable(eval_fn):
                    raise RuntimeError("Plugin entrypoint must define callable evaluate(report_dict)")
                emitted = eval_fn(report.to_dict()) or []
                for item in emitted:
                    if not isinstance(item, dict) or "emit_finding" not in val.permissions:
                        continue
                    f = Finding(
                        rule_id=str(item.get("rule_id", f"PLUGIN-{val.plugin_id.upper()}")),
                        title=str(item.get("title", "Plugin security finding")),
                        severity=str(item.get("severity", "info")).lower(),
                        category=str(item.get("category", "plugin")),
                        description=str(item.get("description", "")),
                        recommendation=str(item.get("recommendation", "")),
                        confidence=str(item.get("confidence", "medium")),
                        confidence_score=float(item.get("confidence_score", 0.7)),
                        risk_category=str(item.get("risk_category", "suspicious_indicator")),
                        limitations="Emitted by external opt-in plugin.",
                        evidence=[
                            EvidenceItem(
                                source_type="plugin",
                                location=val.plugin_id,
                                detail=str(item.get("evidence_detail", item.get("title", "plugin match")))[:160],
                            )
                        ],
                    )
                    report.findings.append(f)
                results.append({"plugin_id": val.plugin_id, "findings_added": len(emitted), "status": "ok"})
            except ProhibitedProviderError:
                self.disable_plugin(val.plugin_id)
                report.warnings.append(f"Plugin '{val.plugin_id}' disabled: violates Groq-only AI provider policy.")
                results.append({"plugin_id": val.plugin_id, "status": "blocked_ai_policy"})
            except Exception as exc:
                _LOG.warning("Isolated plugin '%s' error: %s", val.plugin_id, exc)
                report.warnings.append(f"Plugin '{val.plugin_id}' failed during isolated execution: {exc}")
                results.append({"plugin_id": val.plugin_id, "status": "error", "error": str(exc)})
            finally:
                sys.modules.pop(mod_name, None)
        return results
