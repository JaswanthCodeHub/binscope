"""Core BinScope orchestration pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from binscope import __version__
from binscope.analyzers.apk import analyze_apk_or_zip
from binscope.analyzers.asar import analyze_asar
from binscope.analyzers.elf import analyze_elf
from binscope.analyzers.indicators import load_binary_file, scan_indicators
from binscope.analyzers.jar import analyze_jar
from binscope.analyzers.macho import analyze_macho
from binscope.analyzers.pe import analyze_pe
from binscope.analyzers.wasm import analyze_wasm
from binscope.integrations.rea import load_rea_evidence_bundle
from binscope.integrations.yara_engine import scan_with_yara
from binscope.models import ArtifactReport
from binscope.rules.capabilities import compute_risk_score, evaluate_all_rules, load_custom_rules
from binscope.safety import ArchiveBudget
from binscope.utils import (
    check_extension_mismatch,
    compute_hashes,
    detect_artifact_type,
    shannon_entropy,
)
from binscope.verify import verify_artifact_signature
from binscope.vuln.matcher import match_offline_vulnerabilities, query_osv_vulnerabilities

SCHEMA_VERSION = "1.1.0"
SUPPORTED_EXTENSIONS = {".exe", ".dll", ".pyd", ".sys", ".so", ".elf", ".dylib", ".node", ".asar", ".apk", ".jar", ".war", ".wasm", ".zip", ".whl"}


def analyze_bytes(
    data: bytes,
    target_name: str,
    target_path: str = "",
    custom_rules: list[dict[str, Any]] | None = None,
    depth: int = 0,
    budget: ArchiveBudget | None = None,
    yara_path: str | Path | None = None,
    yara_timeout: float = 10.0,
    cve_db_path: str | Path | None = None,
    online_osv: bool = False,
) -> ArtifactReport:
    """Analyze an in-memory artifact buffer and return a populated ArtifactReport."""
    active_budget = budget or ArchiveBudget()
    sha256, md5 = compute_hashes(data)
    atype = detect_artifact_type(target_name, data)
    mismatch = check_extension_mismatch(target_name, atype) if depth == 0 else None

    report = ArtifactReport(
        schema_version=SCHEMA_VERSION,
        tool_version=__version__,
        target_path=target_path or target_name,
        target_name=target_name,
        file_size=len(data),
        sha256=sha256,
        md5=md5,
        overall_entropy=shannon_entropy(data[: 4 * 1024 * 1024]),
        artifact_type=atype,
        format_mismatch=mismatch,
    )

    def _nested_cb(nested_data: bytes, nested_name: str) -> ArtifactReport:
        if depth + 1 > active_budget.max_nesting_depth:
            n_sha, n_md5 = compute_hashes(nested_data)
            active_budget.record_event(
                "ARCHIVE-MAX-DEPTH",
                nested_name,
                f"Exceeded max nested depth ({active_budget.max_nesting_depth})",
            )
            return ArtifactReport(
                schema_version=SCHEMA_VERSION,
                tool_version=__version__,
                target_path=nested_name,
                target_name=nested_name,
                file_size=len(nested_data),
                sha256=n_sha,
                md5=n_md5,
                overall_entropy=shannon_entropy(nested_data[: 1024 * 1024]),
                artifact_type=detect_artifact_type(nested_name, nested_data),
                warnings=["Max recursive archive depth reached"],
            )
        return analyze_bytes(
            nested_data,
            target_name=nested_name,
            target_path=nested_name,
            custom_rules=custom_rules,
            depth=depth + 1,
            budget=active_budget,
            cve_db_path=cve_db_path,
        )

    if atype == "pe":
        analyze_pe(data, report)
        auth = report.format_details.get("authenticode") or {}
        excluded: list[tuple[int, int]] = []
        if isinstance(auth, dict) and auth.get("offset") and auth.get("size"):
            excluded.append((int(auth["offset"]), int(auth["offset"]) + int(auth["size"])))
        report.indicators = scan_indicators(data, exclude_ranges=excluded)
    elif atype == "elf":
        analyze_elf(data, report)
        report.indicators = scan_indicators(data)
    elif atype == "macho":
        analyze_macho(data, report)
        report.indicators = scan_indicators(data)
    elif atype == "wasm":
        analyze_wasm(data, report)
    elif atype == "asar":
        analyze_asar(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype == "jar":
        analyze_jar(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype in {"apk", "whl", "zip"}:
        analyze_apk_or_zip(data, report, is_apk=(atype == "apk"), nested_analyzer=_nested_cb, budget=active_budget)
    else:
        report.indicators = scan_indicators(data)
        report.warnings.append("Unrecognized binary format; ran generic string/IOC scan")

    # Cryptographic signature verification (never confuses presence with validity)
    report.signature = verify_artifact_signature(
        data,
        atype,
        target_path=target_path if (depth == 0 and target_path) else None,
    )
    if report.signature.status in {"valid", "untrusted", "verification_unavailable"}:
        report.hardening.signed = True
    elif report.signature.status in {"unsigned", "invalid"}:
        report.hardening.signed = False

    # Optional YARA scanning
    if yara_path and depth == 0:
        try:
            report.yara_matches = scan_with_yara(data, yara_path, timeout_seconds=yara_timeout)
        except Exception as exc:
            report.warnings.append(f"YARA scan failed: {exc}")

    # Version-aware vulnerability matching (offline DB + optional opt-in OSV)
    all_components = list(report.components)
    for emb in report.embedded_artifacts:
        all_components.extend(emb.components)
    if all_components:
        vulns, db_meta = match_offline_vulnerabilities(all_components, db_path=cve_db_path)
        report.vulnerabilities.extend(vulns)
        report.format_details["cve_database"] = db_meta
        if db_meta.get("freshness_warning"):
            report.warnings.append(str(db_meta["freshness_warning"]))
        if online_osv and depth == 0:
            try:
                existing_ids = {(v.cve_id, v.component, v.installed_version) for v in report.vulnerabilities}
                for ov in query_osv_vulnerabilities(all_components):
                    if (ov.cve_id, ov.component, ov.installed_version) not in existing_ids:
                        report.vulnerabilities.append(ov)
            except Exception as exc:
                report.warnings.append(f"Opt-in OSV query failed: {exc}")

    report.findings = evaluate_all_rules(data, report, custom_rules=custom_rules)
    report.risk_score = compute_risk_score(report.findings)
    return report


def analyze_file(
    path: str | Path,
    rules_path: str | Path | None = None,
    rea_bundle_path: str | Path | None = None,
    yara_path: str | Path | None = None,
    yara_timeout: float = 10.0,
    cve_db_path: str | Path | None = None,
    online_osv: bool = False,
) -> ArtifactReport:
    """Load an artifact from disk safely, inspect it, and attach optional YARA/REA/CVE enrichment."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Artifact not found: {p}")

    custom_rules = load_custom_rules(rules_path) if rules_path else None
    data = load_binary_file(p)
    report = analyze_bytes(
        data,
        target_name=p.name,
        target_path=str(p.resolve()),
        custom_rules=custom_rules,
        yara_path=yara_path,
        yara_timeout=yara_timeout,
        cve_db_path=cve_db_path,
        online_osv=online_osv,
    )

    if rea_bundle_path:
        report.rea_references = load_rea_evidence_bundle(rea_bundle_path, report)
        report.risk_score = compute_risk_score(report.findings)

    return report


def scan_directory(
    dir_path: str | Path,
    rules_path: str | Path | None = None,
    max_files: int = 200,
    yara_path: str | Path | None = None,
    cve_db_path: str | Path | None = None,
) -> list[ArtifactReport]:
    """Recursively audit binary and package artifacts inside a directory."""
    root = Path(dir_path)
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    custom_rules = load_custom_rules(rules_path) if rules_path else None
    reports: list[ArtifactReport] = []

    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        suffix = candidate.suffix.lower()
        if suffix not in SUPPORTED_EXTENSIONS and suffix != "":
            continue
        try:
            data = load_binary_file(candidate)
        except (OSError, ValueError):
            continue
        if suffix == "" and detect_artifact_type(candidate, data) == "unknown":
            continue
        rel_name = str(candidate.relative_to(root)).replace("\\", "/")
        rep = analyze_bytes(
            data,
            target_name=rel_name,
            target_path=str(candidate.resolve()),
            custom_rules=custom_rules,
            yara_path=yara_path,
            cve_db_path=cve_db_path,
        )
        reports.append(rep)
        if len(reports) >= max_files:
            break
    return reports
