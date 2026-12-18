"""Version-aware vulnerability matcher with offline CVE database and optional opt-in OSV lookup."""

from __future__ import annotations

import http.client
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from binscope import __version__
from binscope.models import ComponentEntry, VulnerabilityMatch
from binscope.vuln.updater import BUNDLED_OFFLINE_DB_PATH, get_active_vuln_db_path
from binscope.vuln.version import version_in_range

DEFAULT_OFFLINE_DB_PATH = BUNDLED_OFFLINE_DB_PATH
MAX_DB_AGE_DAYS = 120


def _purl_base(purl: str) -> str:
    """Strip @version and ?qualifiers from a Package URL for package identity comparison."""
    p = purl.split("?", 1)[0].strip().lower()
    if "@" in p:
        p = p.rsplit("@", 1)[0]
    return p


def load_offline_cve_db(db_path: str | Path | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load active offline CVE advisory database and return (advisories, metadata_with_freshness)."""
    path = get_active_vuln_db_path(db_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    ts_str = str(raw.get("database_timestamp", ""))
    freshness_warn = ""
    age_days: int | None = None
    if ts_str:
        try:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            if age_days > MAX_DB_AGE_DAYS:
                freshness_warn = f"Offline CVE database is {age_days} days old (last updated {ts_str}); consider updating via 'binscope update-db'."
        except ValueError:
            freshness_warn = f"Unparseable CVE database timestamp: {ts_str}"
    advs = list(raw.get("advisories", []))
    meta = {
        "database_path": str(path),
        "database_timestamp": ts_str,
        "age_days": age_days,
        "advisory_count": len(advs),
        "kev_count": sum(1 for a in advs if a.get("kev") and not a.get("withdrawn")),
        "freshness_warning": freshness_warn,
    }
    return advs, meta


def match_offline_vulnerabilities(
    components: list[ComponentEntry],
    db_path: str | Path | None = None,
) -> tuple[list[VulnerabilityMatch], dict[str, Any]]:
    """Match identified components strictly by PURL/CPE or (ecosystem, package) AND verified version range."""
    advisories, db_meta = load_offline_cve_db(db_path)
    matches: list[VulnerabilityMatch] = []
    seen: set[tuple[str, str, str]] = set()

    for comp in components:
        # Never report a CVE solely because library name matches without an extracted version.
        if not comp.version:
            continue
        comp_name = comp.name.lower().strip()
        comp_eco = comp.ecosystem.lower().strip()
        comp_purl_b = _purl_base(comp.purl) if comp.purl else ""
        comp_cpe = comp.cpe.lower().strip() if comp.cpe else ""

        for adv in advisories:
            if adv.get("withdrawn"):
                continue

            adv_purl_b = _purl_base(str(adv.get("purl", "")))
            adv_cpe = str(adv.get("cpe", "")).lower().strip()
            adv_pkg = str(adv.get("package", "")).lower().strip()
            adv_eco = str(adv.get("ecosystem", "")).lower().strip()

            pkg_matched = False
            if comp_purl_b and adv_purl_b and comp_purl_b == adv_purl_b:
                pkg_matched = True
            elif comp_cpe and adv_cpe and comp_cpe == adv_cpe:
                pkg_matched = True
            elif adv_pkg == comp_name and (not adv_eco or not comp_eco or adv_eco == comp_eco):
                pkg_matched = True

            if not pkg_matched:
                continue

            affected_range = str(adv.get("affected_range", ""))
            if not affected_range or not version_in_range(comp.version, affected_range):
                continue

            cve_id = str(adv.get("cve_id", ""))
            aliases = [str(a) for a in (adv.get("aliases") or []) if a]
            all_ids = [cve_id] + aliases
            if any((aid, comp.name, comp.version) in seen for aid in all_ids):
                continue
            seen.add((cve_id, comp.name, comp.version))
            for aid in aliases:
                seen.add((aid, comp.name, comp.version))

            epss_val = adv.get("epss_score")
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
                    purl=comp.purl or str(adv.get("purl", "")),
                    kev=bool(adv.get("kev", False)),
                    epss_score=float(epss_val) if epss_val is not None else None,
                    aliases=aliases,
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
