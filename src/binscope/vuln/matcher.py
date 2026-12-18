"""Version-aware vulnerability matcher with offline CVE database and optional opt-in OSV lookup."""

from __future__ import annotations

import http.client
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from binscope import __version__
from binscope.models import ComponentEntry, VulnerabilityMatch
from binscope.vuln.version import version_in_range

DEFAULT_OFFLINE_DB_PATH = Path(__file__).resolve().parent / "data" / "offline_cves.json"
MAX_DB_AGE_DAYS = 120


def load_offline_cve_db(db_path: str | Path | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load offline CVE advisory database and return (advisories, metadata_with_freshness)."""
    path = Path(db_path) if db_path else DEFAULT_OFFLINE_DB_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    ts_str = str(raw.get("database_timestamp", ""))
    freshness_warn = ""
    age_days: int | None = None
    if ts_str:
        try:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            if age_days > MAX_DB_AGE_DAYS:
                freshness_warn = f"Offline CVE database is {age_days} days old (last updated {ts_str}); consider updating."
        except ValueError:
            freshness_warn = f"Unparseable CVE database timestamp: {ts_str}"
    meta = {
        "database_path": str(path),
        "database_timestamp": ts_str,
        "age_days": age_days,
        "freshness_warning": freshness_warn,
    }
    return list(raw.get("advisories", [])), meta


def match_offline_vulnerabilities(
    components: list[ComponentEntry],
    db_path: str | Path | None = None,
) -> tuple[list[VulnerabilityMatch], dict[str, Any]]:
    """Match identified components strictly by ecosystem, normalized package name, AND version range."""
    advisories, db_meta = load_offline_cve_db(db_path)
    matches: list[VulnerabilityMatch] = []
    seen: set[tuple[str, str, str]] = set()

    for comp in components:
        # Never report a CVE solely because library name matches without an extracted version.
        if not comp.version:
            continue
        comp_name = comp.name.lower().strip()
        comp_eco = comp.ecosystem.lower().strip()
        for adv in advisories:
            adv_pkg = str(adv.get("package", "")).lower().strip()
            adv_eco = str(adv.get("ecosystem", "")).lower().strip()
            if adv_eco and comp_eco and adv_eco != comp_eco:
                continue
            if adv_pkg != comp_name:
                continue
            affected_range = str(adv.get("affected_range", ""))
            if not affected_range or not version_in_range(comp.version, affected_range):
                continue

            cve_id = str(adv.get("cve_id", ""))
            key = (cve_id, comp.name, comp.version)
            if key in seen:
                continue
            seen.add(key)
            matches.append(
                VulnerabilityMatch(
                    cve_id=cve_id,
                    component=comp.name,
                    installed_version=comp.version,
                    affected_range=affected_range,
                    fixed_version=str(adv.get("fixed_version", "")),
                    severity=str(adv.get("severity", "medium")).lower(),
                    confidence=round(min(0.99, comp.confidence), 2),
                    source="offline_db",
                    summary=str(adv.get("summary", "")),
                )
            )

    return matches, db_meta


def query_osv_vulnerabilities(
    components: list[ComponentEntry],
    timeout_seconds: float = 8.0,
) -> list[VulnerabilityMatch]:
    """Optional opt-in query against OSV.dev batch API for components with known versions."""
    ecosystem_map = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "android": "Android"}
    queries: list[tuple[ComponentEntry, dict[str, Any]]] = []
    for comp in components:
        if not comp.version:
            continue
        osv_eco = ecosystem_map.get(comp.ecosystem.lower())
        if not osv_eco:
            continue
        queries.append(
            (
                comp,
                {
                    "version": comp.version,
                    "package": {"name": comp.name, "ecosystem": osv_eco},
                },
            )
        )
    if not queries:
        return []

    payload = json.dumps({"queries": [q[1] for q in queries]}).encode("utf-8")
    matches: list[VulnerabilityMatch] = []
    conn = http.client.HTTPSConnection("api.osv.dev", timeout=timeout_seconds)
    try:
        conn.request(
            "POST",
            "/v1/querybatch",
            body=payload,
            headers={"Content-Type": "application/json", "User-Agent": f"BinScope/{__version__}"},
        )
        resp = conn.getresponse()
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"OSV batch API returned HTTP {resp.status}")
        raw_body = resp.read(8 * 1024 * 1024)
    finally:
        conn.close()
    body = json.loads(raw_body.decode("utf-8"))
    for (comp, _q), res in zip(queries, body.get("results", [])):
        for vuln in res.get("vulns", [])[:10]:
            vid = str(vuln.get("id", "OSV-UNKNOWN"))
            matches.append(
                VulnerabilityMatch(
                    cve_id=vid,
                    component=comp.name,
                    installed_version=comp.version,
                    affected_range=f"matched:{comp.version}",
                    fixed_version="",
                    severity="high",
                    confidence=round(comp.confidence, 2),
                    source="osv",
                    summary=str(vuln.get("summary", ""))[:200],
                )
            )
    return matches
