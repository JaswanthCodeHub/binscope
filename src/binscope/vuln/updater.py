"""Local atomic vulnerability database updater, integrity verifier, and rollback engine."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from binscope import __version__

DEFAULT_VULN_DB_DIR = Path.home() / ".local" / "share" / "binscope" / "vulndb"
BUNDLED_OFFLINE_DB_PATH = Path(__file__).resolve().parent / "data" / "offline_cves.json"


def _normalize_advisory(raw: dict[str, Any], default_source: str = "custom") -> dict[str, Any] | None:
    """Normalize BinScope or OSV-formatted JSON advisories into canonical offline DB schema."""
    cve_id = str(raw.get("cve_id") or raw.get("id") or "").strip()
    if not cve_id:
        return None
    aliases = [str(a).strip() for a in (raw.get("aliases") or []) if str(a).strip()]

    # Support native OSV schema objects cleanly as well as native BinScope advisories
    if "affected" in raw and isinstance(raw["affected"], list) and raw["affected"]:
        aff = raw["affected"][0]
        pkg_obj = aff.get("package") or {}
        ecosystem = str(pkg_obj.get("ecosystem", "")).lower().strip()
        package = str(pkg_obj.get("name", "")).strip()
        purl = str(pkg_obj.get("purl", "")).strip()
        fixed = ""
        introduced = ""
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "introduced" in ev and ev["introduced"] not in ("0", ""):
                    introduced = str(ev["introduced"])
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
        clauses: list[str] = []
        if introduced:
            clauses.append(f">={introduced}")
        if fixed:
            clauses.append(f"<{fixed}")
        affected_range = ",".join(clauses)
        sev_raw = str((raw.get("database_specific") or {}).get("severity", "medium")).lower()
    else:
        ecosystem = str(raw.get("ecosystem", "")).lower().strip()
        package = str(raw.get("package", "")).strip()
        purl = str(raw.get("purl", "")).strip()
        affected_range = str(raw.get("affected_range", "")).strip()
        fixed = str(raw.get("fixed_version", "")).strip()
        sev_raw = str(raw.get("severity", "medium")).lower().strip()

    if sev_raw not in {"critical", "high", "medium", "low", "info"}:
        sev_raw = "medium"

    if not package and not purl and not raw.get("cpe"):
        return None

    return {
        "cve_id": cve_id,
        "aliases": sorted(set(aliases)),
        "ecosystem": ecosystem,
        "package": package,
        "purl": purl,
        "cpe": str(raw.get("cpe", "")).strip(),
        "affected_range": affected_range,
        "fixed_version": fixed,
        "severity": sev_raw,
        "kev": bool(raw.get("kev", False)),
        "epss_score": raw.get("epss_score"),
        "withdrawn": str(raw.get("withdrawn", "") or "").strip(),
        "source": str(raw.get("source") or default_source),
        "summary": str(raw.get("summary") or raw.get("details") or "")[:320],
    }


def merge_advisories(
    existing: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
    *,
    kev_ids: set[str] | None = None,
    epss_scores: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    """Merge, deduplicate by primary ID & aliases, apply KEV/EPSS flags, and retain withdrawn markers."""
    by_id: dict[str, dict[str, Any]] = {}
    alias_to_primary: dict[str, str] = {}

    for item in existing + incoming:
        norm = _normalize_advisory(item)
        if norm is None:
            continue
        cid = norm["cve_id"]
        primary = alias_to_primary.get(cid, cid)
        for al in norm["aliases"]:
            if al in by_id and al != primary:
                primary = al
                break
        if primary in by_id:
            cur = by_id[primary]
            cur["aliases"] = sorted(set(cur["aliases"]) | set(norm["aliases"]) | ({cid} if cid != primary else set()))
            if norm.get("withdrawn"):
                cur["withdrawn"] = norm["withdrawn"]
            if norm.get("kev"):
                cur["kev"] = True
            if norm.get("epss_score") is not None:
                cur["epss_score"] = norm["epss_score"]
            if norm.get("purl") and not cur.get("purl"):
                cur["purl"] = norm["purl"]
            if norm.get("fixed_version") and not cur.get("fixed_version"):
                cur["fixed_version"] = norm["fixed_version"]
            if norm.get("summary") and len(norm["summary"]) > len(cur.get("summary", "")):
                cur["summary"] = norm["summary"]
        else:
            by_id[primary] = norm
            alias_to_primary[cid] = primary
            for al in norm["aliases"]:
                alias_to_primary[al] = primary

    kev_set = {k.upper() for k in (kev_ids or set())}
    epss_map = {k.upper(): float(v) for k, v in (epss_scores or {}).items()}
    merged = list(by_id.values())
    for adv in merged:
        all_ids = [adv["cve_id"].upper()] + [a.upper() for a in adv.get("aliases", [])]
        if any(i in kev_set for i in all_ids):
            adv["kev"] = True
        for i in all_ids:
            if i in epss_map:
                adv["epss_score"] = round(epss_map[i], 4)
                break
    merged.sort(key=lambda x: (x.get("ecosystem", ""), x.get("package", ""), x.get("cve_id", "")))
    return merged


def _https_get_bytes(host: str, path: str, *, timeout: float = 15.0, max_bytes: int = 32 * 1024 * 1024) -> bytes:
    conn = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": f"BinScope/{__version__}"})
        resp = conn.getresponse()
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"HTTPS GET https://{host}{path} returned HTTP {resp.status}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = resp.read(65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"Feed response from https://{host}{path} exceeded {max_bytes} bytes")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        conn.close()


def verify_vuln_db_integrity(db_dir: str | Path | None = None) -> tuple[bool, str]:
    """Verify SHA-256 digest of active_db.json against manifest.json."""
    root = Path(db_dir) if db_dir else DEFAULT_VULN_DB_DIR
    active = root / "active_db.json"
    manifest = root / "manifest.json"
    if not active.is_file():
        return False, "No user-updated vulnerability database installed (using bundled offline DB)"
    if not manifest.is_file():
        return False, "Vulnerability database manifest.json is missing"
    try:
        man = json.loads(manifest.read_text(encoding="utf-8"))
        expected = str(man.get("sha256", "")).lower()
        actual = hashlib.sha256(active.read_bytes()).hexdigest().lower()
        if not expected or expected != actual:
            return False, "Vulnerability database SHA-256 integrity mismatch"
        return True, f"Integrity verified (SHA-256 {actual[:12]}...)"
    except Exception as exc:
        return False, f"Integrity verification error: {exc}"


def get_active_vuln_db_path(explicit_path: str | Path | None = None, db_dir: str | Path | None = None) -> Path:
    """Return explicit DB path, verified active updated DB, or bundled offline DB."""
    if explicit_path:
        return Path(explicit_path)
    root = Path(db_dir) if db_dir else DEFAULT_VULN_DB_DIR
    active = root / "active_db.json"
    if active.is_file():
        ok, _msg = verify_vuln_db_integrity(root)
        if ok:
            return active
    return BUNDLED_OFFLINE_DB_PATH


def get_vuln_db_status(db_dir: str | Path | None = None) -> dict[str, Any]:
    """Inspect active vulnerability database provenance, freshness, counts, and rollback readiness."""
    root = Path(db_dir) if db_dir else DEFAULT_VULN_DB_DIR
    ok, msg = verify_vuln_db_integrity(root)
    active = root / "active_db.json"
    prev = root / "previous_db.json"
    db_file = active if (active.is_file() and ok) else BUNDLED_OFFLINE_DB_PATH
    raw = json.loads(db_file.read_text(encoding="utf-8"))
    advs = list(raw.get("advisories", []))
    ts_str = str(raw.get("database_timestamp", ""))
    age_days: int | None = None
    if ts_str:
        try:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            age_days = max(0, (datetime.now(timezone.utc) - dt).days)
        except ValueError:
            pass
    return {
        "active_path": str(db_file),
        "is_user_managed": db_file == active,
        "integrity_ok": ok if active.is_file() else True,
        "integrity_detail": msg,
        "database_timestamp": ts_str,
        "age_days": age_days,
        "advisory_count": len(advs),
        "active_count": sum(1 for a in advs if not a.get("withdrawn")),
        "kev_count": sum(1 for a in advs if a.get("kev") and not a.get("withdrawn")),
        "rollback_available": prev.is_file(),
        "sources": raw.get("sources") or [raw.get("source", "bundled")],
    }


def _atomic_write_db(root: Path, payload: dict[str, Any], sources: list[str]) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    active = root / "active_db.json"
    prev = root / "previous_db.json"
    manifest = root / "manifest.json"
    tmp_db = root / "active_db.json.tmp"
    tmp_man = root / "manifest.json.tmp"

    serialized = json.dumps(payload, indent=2).encode("utf-8")
    digest = hashlib.sha256(serialized).hexdigest()
    advs = payload.get("advisories", [])
    man_obj = {
        "schema_version": "2.0.0",
        "sha256": digest,
        "advisory_count": len(advs),
        "kev_count": sum(1 for a in advs if a.get("kev")),
        "sources": sources,
        "updated_at": payload["database_timestamp"],
    }

    tmp_db.write_bytes(serialized)
    tmp_man.write_text(json.dumps(man_obj, indent=2), encoding="utf-8")
    if active.is_file():
        prev_tmp = root / "previous_db.json.tmp"
        prev_tmp.write_bytes(active.read_bytes())
        prev_tmp.replace(prev)
    tmp_db.replace(active)
    tmp_man.replace(manifest)
    return man_obj


def update_vuln_db(
    *,
    source_files: list[str | Path] | None = None,
    osv_ecosystems: list[str] | None = None,
    include_kev: bool = False,
    epss_cves: list[str] | None = None,
    db_dir: str | Path | None = None,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Update local vulnerability DB atomically from local feeds and/or opt-in OSV/CISA KEV/EPSS."""
    root = Path(db_dir) if db_dir else DEFAULT_VULN_DB_DIR
    cur_path = get_active_vuln_db_path(db_dir=root)
    cur_raw = json.loads(cur_path.read_text(encoding="utf-8"))
    base_advs = list(cur_raw.get("advisories", []))
    incoming: list[dict[str, Any]] = []
    sources: list[str] = list(cur_raw.get("sources") or ["BinScope Bundled Curated DB"])
    kev_ids: set[str] = set()
    epss_scores: dict[str, float] = {}

    for sf in source_files or []:
        p = Path(sf)
        parsed = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and "advisories" in parsed:
            incoming.extend(list(parsed["advisories"]))
        elif isinstance(parsed, list):
            incoming.extend(list(parsed))
        elif isinstance(parsed, dict):
            incoming.append(parsed)
        sources.append(f"local:{p.name}")

    for eco in osv_ecosystems or []:
        clean_eco = eco.strip()
        if not clean_eco:
            continue
        zip_bytes = _https_get_bytes(
            "osv-vulnerabilities.storage.googleapis.com",
            f"/{clean_eco}/all.zip",
            timeout=timeout_seconds,
        )
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            for name in zf.namelist()[:2000]:
                if name.endswith(".json"):
                    obj = json.loads(zf.read(name).decode("utf-8"))
                    incoming.append(obj)
        sources.append(f"osv:{clean_eco}")

    if include_kev:
        kev_bytes = _https_get_bytes(
            "www.cisa.gov",
            "/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            timeout=timeout_seconds,
        )
        kev_obj = json.loads(kev_bytes.decode("utf-8"))
        for v in kev_obj.get("vulnerabilities", []):
            cid = str(v.get("cveID", "")).strip()
            if cid:
                kev_ids.add(cid)
        sources.append("cisa-kev")

    if epss_cves:
        batch = ",".join(c.strip() for c in epss_cves[:50] if c.strip())
        if batch:
            epss_bytes = _https_get_bytes("api.first.org", f"/data/v1/epss?cve={batch}", timeout=timeout_seconds)
            epss_obj = json.loads(epss_bytes.decode("utf-8"))
            for row in epss_obj.get("data", []):
                if row.get("cve") and row.get("epss"):
                    epss_scores[str(row["cve"])] = float(row["epss"])
            sources.append("first-epss")

    merged = merge_advisories(base_advs, incoming, kev_ids=kev_ids, epss_scores=epss_scores)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "schema_version": "2.0.0",
        "database_timestamp": now_iso,
        "source": "BinScope Managed Vulnerability Database",
        "sources": sorted(set(sources)),
        "advisories": merged,
    }
    man = _atomic_write_db(root, payload, payload["sources"])
    man["active_path"] = str(root / "active_db.json")
    return man


def rollback_vuln_db(db_dir: str | Path | None = None) -> dict[str, Any]:
    """Atomically roll back active_db.json to previous_db.json and re-sign manifest.json."""
    root = Path(db_dir) if db_dir else DEFAULT_VULN_DB_DIR
    prev = root / "previous_db.json"
    if not prev.is_file():
        raise FileNotFoundError(f"No previous_db.json snapshot available for rollback in '{root}'")
    prev_payload = json.loads(prev.read_text(encoding="utf-8"))
    if "advisories" not in prev_payload or "database_timestamp" not in prev_payload:
        raise ValueError("Backup previous_db.json failed schema validation")
    active = root / "active_db.json"
    serialized = json.dumps(prev_payload, indent=2).encode("utf-8")
    digest = hashlib.sha256(serialized).hexdigest()
    tmp_db = root / "active_db.json.tmp"
    tmp_man = root / "manifest.json.tmp"
    advs = prev_payload.get("advisories", [])
    man_obj = {
        "schema_version": "2.0.0",
        "sha256": digest,
        "advisory_count": len(advs),
        "kev_count": sum(1 for a in advs if a.get("kev")),
        "sources": prev_payload.get("sources", ["rollback"]),
        "updated_at": prev_payload["database_timestamp"],
    }
    tmp_db.write_bytes(serialized)
    tmp_man.write_text(json.dumps(man_obj, indent=2), encoding="utf-8")
    tmp_db.replace(active)
    tmp_man.replace(root / "manifest.json")
    return man_obj
