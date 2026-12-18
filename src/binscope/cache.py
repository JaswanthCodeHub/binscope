"""Content-addressed local disk cache for incremental binary scanning."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from binscope import __version__
from binscope.models import ArtifactReport
from binscope.serialization import report_from_dict
from binscope.vuln.updater import get_active_vuln_db_path

DEFAULT_CACHE_DIR = Path.home() / ".cache" / "binscope" / "v1"


def _rules_fingerprint(rules_path: str | Path | None, yara_path: str | Path | None, cve_db_path: str | Path | None) -> str:
    h = hashlib.sha256()
    h.update(__version__.encode("utf-8"))
    active_cve_db = get_active_vuln_db_path(cve_db_path)
    for p in (rules_path, yara_path, active_cve_db):
        if p:
            fp = Path(p)
            if fp.is_file():
                h.update(fp.read_bytes())
            elif fp.is_dir():
                for child in sorted(fp.rglob("*")):
                    if child.is_file():
                        h.update(child.name.encode("utf-8"))
                        h.update(child.read_bytes())
    return h.hexdigest()[:16]


class ScanCache:
    """Content-addressed SHA-256 report cache supporting safe concurrent reads/writes."""

    def __init__(self, cache_dir: str | Path | None = None, enabled: bool = True) -> None:
        self.root = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        self.enabled = enabled
        if self.enabled:
            self.root.mkdir(parents=True, exist_ok=True)

    def _entry_path(self, sha256: str, ext: str, config_key: str) -> Path:
        safe_ext = ext.lstrip(".").lower() or "noext"
        return self.root / sha256[:2] / f"{sha256}_{safe_ext}_{config_key}.json"

    def get(
        self,
        sha256: str,
        *,
        rules_path: str | Path | None = None,
        yara_path: str | Path | None = None,
        cve_db_path: str | Path | None = None,
        target_name: str = "",
        target_path: str = "",
    ) -> ArtifactReport | None:
        if not self.enabled:
            return None
        cfg_key = _rules_fingerprint(rules_path, yara_path, cve_db_path)
        entry = self._entry_path(sha256, Path(target_name).suffix, cfg_key)
        if not entry.is_file():
            return None
        try:
            raw = json.loads(entry.read_text(encoding="utf-8"))
            rep = report_from_dict(raw)
            if target_name:
                rep.target_name = target_name
            if target_path:
                rep.target_path = target_path
            return rep
        except Exception:
            return None

    def put(
        self,
        report: ArtifactReport,
        *,
        rules_path: str | Path | None = None,
        yara_path: str | Path | None = None,
        cve_db_path: str | Path | None = None,
    ) -> None:
        if not self.enabled:
            return
        cfg_key = _rules_fingerprint(rules_path, yara_path, cve_db_path)
        entry = self._entry_path(report.sha256, Path(report.target_name).suffix, cfg_key)
        entry.parent.mkdir(parents=True, exist_ok=True)
        tmp = entry.with_suffix(".tmp")
        tmp.write_text(json.dumps(report.to_dict()), encoding="utf-8")
        tmp.replace(entry)

    def clear(self) -> int:
        if not self.root.exists():
            return 0
        count = sum(1 for p in self.root.rglob("*.json") if p.is_file())
        shutil.rmtree(self.root, ignore_errors=True)
        return count
