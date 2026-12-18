"""Core BinScope orchestration pipeline with streaming, caching, and parallel scanning."""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from collections.abc import Callable

from binscope import __version__
from binscope.analyzers.apk import analyze_apk_or_zip
from binscope.analyzers.asar import analyze_asar
from binscope.analyzers.containers import (
    analyze_aab,
    analyze_deb_package,
    analyze_dex_file,
    analyze_identified_container,
    analyze_tar_or_oci,
    analyze_zip_oci,
)
from binscope.analyzers.elf import analyze_elf
from binscope.analyzers.indicators import load_binary_file, scan_indicators
from binscope.analyzers.jar import analyze_jar
from binscope.analyzers.macho import analyze_macho
from binscope.analyzers.pe import analyze_pe
from binscope.analyzers.wasm import analyze_wasm
from binscope.cache import ScanCache
from binscope.integrations.rea import load_rea_evidence_bundle
from binscope.integrations.yara_engine import scan_with_yara
from binscope.intelligence import apply_suppressions, consolidate_and_calibrate_findings, load_suppressions
from binscope.models import ArtifactReport
from binscope.perf import (
    ScanCheckpoint,
    ScanController,
    get_logger,
    get_resource_profile,
    stream_all_hashes,
    stream_file_hashes,
)
from binscope.rules.capabilities import compute_risk_score, evaluate_all_rules, load_custom_rules
from binscope.safety import ArchiveBudget
from binscope.serialization import report_from_dict
from binscope.utils import (
    check_extension_mismatch,
    compute_all_hashes,
    compute_hashes,
    detect_artifact_type,
    shannon_entropy,
)
from binscope.verify import verify_artifact_signature
from binscope.vuln.matcher import match_offline_vulnerabilities, query_osv_vulnerabilities

SCHEMA_VERSION = "1.2.0"
SUPPORTED_EXTENSIONS = {
    ".exe",
    ".dll",
    ".pyd",
    ".sys",
    ".obj",
    ".so",
    ".elf",
    ".dylib",
    ".node",
    ".asar",
    ".apk",
    ".aab",
    ".dex",
    ".jar",
    ".war",
    ".wasm",
    ".zip",
    ".whl",
    ".tar",
    ".tgz",
    ".gz",
    ".bz2",
    ".xz",
    ".deb",
    ".rpm",
    ".7z",
    ".msi",
}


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
    precomputed_hashes: tuple[str, str] | tuple[str, str, str] | None = None,
) -> ArtifactReport:
    """Analyze an in-memory artifact buffer and return a populated ArtifactReport."""
    active_budget = budget or ArchiveBudget()
    if precomputed_hashes and len(precomputed_hashes) == 3:
        sha256, md5, sha512 = precomputed_hashes  # type: ignore[misc]
        extra_hashes: dict[str, str] = {}
    elif precomputed_hashes:
        sha256, md5 = precomputed_hashes  # type: ignore[misc]
        sha512 = ""
        extra_hashes = {}
    else:
        all_h = compute_all_hashes(data)
        sha256, md5, sha512 = all_h["sha256"], all_h["md5"], all_h["sha512"]
        extra_hashes = {"blake3": all_h["blake3"]} if "blake3" in all_h else {}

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
        sha512=sha512,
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
    elif atype == "dex":
        analyze_dex_file(data, report)
    elif atype == "asar":
        analyze_asar(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype == "jar":
        analyze_jar(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype == "aab":
        analyze_aab(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype == "deb":
        analyze_deb_package(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype == "tar":
        analyze_tar_or_oci(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype == "oci":
        if data[:2] == b"PK":
            analyze_zip_oci(data, report, nested_analyzer=_nested_cb, budget=active_budget)
        else:
            analyze_tar_or_oci(data, report, nested_analyzer=_nested_cb, budget=active_budget)
    elif atype in {"rpm", "7z", "msi", "coff"}:
        analyze_identified_container(data, report, atype)
    elif atype in {"apk", "whl", "zip"}:
        analyze_apk_or_zip(data, report, is_apk=(atype == "apk"), nested_analyzer=_nested_cb, budget=active_budget)
    else:
        report.indicators = scan_indicators(data)
        report.warnings.append("Unrecognized binary format; ran generic string/IOC scan")

    if extra_hashes:
        report.format_details.setdefault("hashes", {}).update(extra_hashes)

    report.signature = verify_artifact_signature(
        data,
        atype,
        target_path=target_path if (depth == 0 and target_path) else None,
    )
    if report.signature.status in {"valid", "untrusted", "verification_unavailable"}:
        report.hardening.signed = True
    elif report.signature.status in {"unsigned", "invalid"}:
        report.hardening.signed = False

    if yara_path and depth == 0:
        try:
            report.yara_matches = scan_with_yara(data, yara_path, timeout_seconds=yara_timeout)
        except Exception as exc:
            report.warnings.append(f"YARA scan failed: {exc}")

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

    report.findings = consolidate_and_calibrate_findings(evaluate_all_rules(data, report, custom_rules=custom_rules))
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
    *,
    profile_name: str = "balanced",
    use_cache: bool = False,
    cache_dir: str | Path | None = None,
    display_name: str | None = None,
    suppressions_path: str | Path | None = None,
    follow_symlinks: bool = False,
) -> ArtifactReport:
    """Stream-hash file, consult optional content-addressed cache, and run bounded analysis."""
    p = Path(path)
    if p.is_symlink() and not follow_symlinks:
        raise ValueError(f"Refusing to analyze symbolic link target '{p.name}' without follow_symlinks=True")
    if not p.is_file():
        raise FileNotFoundError(f"Artifact not found: {p}")

    profile = get_resource_profile(profile_name)
    sha256, md5, sha512, file_size, blake3_hex = stream_all_hashes(p)
    if file_size > profile.max_file_bytes:
        raise ValueError(
            f"File '{p.name}' ({file_size:,} bytes) exceeds profile '{profile.name}' limit ({profile.max_file_bytes:,} bytes)"
        )

    target_name = display_name or p.name
    resolved = str(p.resolve())
    cache = ScanCache(cache_dir=cache_dir, enabled=use_cache and not online_osv and not rea_bundle_path)

    cached = cache.get(
        sha256,
        rules_path=rules_path,
        yara_path=yara_path,
        cve_db_path=cve_db_path,
        target_name=target_name,
        target_path=resolved,
    )
    if cached is not None:
        return cached

    custom_rules = load_custom_rules(rules_path) if rules_path else None
    data = load_binary_file(p, max_bytes=profile.max_file_bytes)
    budget = ArchiveBudget(
        max_total_file_bytes=profile.max_file_bytes,
        max_cumulative_uncompressed=profile.max_cumulative_uncompressed,
    )
    report = analyze_bytes(
        data,
        target_name=target_name,
        target_path=resolved,
        custom_rules=custom_rules,
        budget=budget,
        yara_path=yara_path,
        yara_timeout=yara_timeout,
        cve_db_path=cve_db_path,
        online_osv=online_osv,
        precomputed_hashes=(sha256, md5, sha512),
    )
    if blake3_hex:
        report.format_details.setdefault("hashes", {})["blake3"] = blake3_hex

    if rea_bundle_path:
        report.rea_references = load_rea_evidence_bundle(rea_bundle_path, report)
        report.findings = consolidate_and_calibrate_findings(report.findings)
        report.risk_score = compute_risk_score(report.findings)
    else:
        cache.put(report, rules_path=rules_path, yara_path=yara_path, cve_db_path=cve_db_path)

    if suppressions_path:
        supp_rules = load_suppressions(suppressions_path)
        apply_suppressions(report, supp_rules)
        report.risk_score = compute_risk_score(report.findings)

    return report


def _build_partial_failure_report(path: Path, rel_name: str, detail: str) -> ArtifactReport:
    """Emit a safe partial-analysis report when a single artifact fails inside a batch scan."""
    return ArtifactReport(
        schema_version=SCHEMA_VERSION,
        tool_version=__version__,
        target_path=str(path),
        target_name=rel_name,
        file_size=0,
        sha256="0" * 64,
        md5="0" * 32,
        overall_entropy=0.0,
        artifact_type="unknown",
        warnings=[f"Partial analysis failure for '{rel_name}': {detail}"],
    )


def _isolated_scan_task(payload: dict[str, Any]) -> dict[str, Any]:
    """Picklable top-level worker entry point for ProcessPoolExecutor isolation."""
    rep = analyze_file(
        payload["path"],
        rules_path=payload["rules_path"],
        yara_path=payload["yara_path"],
        cve_db_path=payload["cve_db_path"],
        profile_name=payload["profile_name"],
        use_cache=payload["use_cache"],
        cache_dir=payload["cache_dir"],
        display_name=payload["rel_name"],
        follow_symlinks=payload["follow_symlinks"],
    )
    return rep.to_dict()


def scan_directory(
    dir_path: str | Path,
    rules_path: str | Path | None = None,
    max_files: int = 200,
    yara_path: str | Path | None = None,
    cve_db_path: str | Path | None = None,
    *,
    profile_name: str = "balanced",
    use_cache: bool = True,
    cache_dir: str | Path | None = None,
    timeout_seconds: float | None = None,
    controller: ScanController | None = None,
    progress_cb: Callable[[int, int, str], None] | None = None,
    json_logs: bool = False,
    isolated_workers: bool = False,
    follow_symlinks: bool = False,
    checkpoint: ScanCheckpoint | None = None,
) -> list[ArtifactReport]:
    """Audit a directory using bounded parallel workers, content-addressed cache, and duplicate deduplication."""
    root = Path(dir_path)
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    profile = get_resource_profile(profile_name)
    ctrl = controller or ScanController(timeout_seconds=timeout_seconds)
    logger = get_logger(json_logs=json_logs)

    candidates: list[tuple[Path, str]] = []
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        suffix = candidate.suffix.lower()
        if suffix not in SUPPORTED_EXTENSIONS and suffix != "":
            continue
        try:
            if candidate.stat().st_size > profile.max_file_bytes:
                continue
        except OSError:
            continue
        if suffix == "":
            # Peek magic bytes without reading whole file to skip extensionless text files
            try:
                with candidate.open("rb") as fh:
                    head = fh.read(512)
                if detect_artifact_type(candidate, head) == "unknown":
                    continue
            except OSError:
                continue
        rel_name = str(candidate.relative_to(root)).replace("\\", "/")
        candidates.append((candidate, rel_name))
        if len(candidates) >= max_files:
            break

    total = len(candidates)
    if total == 0:
        return []

    # Streaming SHA-256 deduplication across directory entries
    hashed_entries: list[tuple[Path, str, str]] = []
    unique_by_key: dict[tuple[str, str], tuple[Path, str]] = {}
    results_by_key: dict[tuple[str, str], ArtifactReport] = {}
    for cand, rel_name in candidates:
        if ctrl.is_cancelled:
            break
        try:
            sha, _md5, _sz = stream_file_hashes(cand)
        except OSError:
            continue
        dedup_key = (sha, cand.suffix.lower())
        hashed_entries.append((cand, rel_name, sha))
        if checkpoint is not None and checkpoint.is_done(rel_name, sha):
            cache_hit = ScanCache(cache_dir=cache_dir, enabled=use_cache).get(
                sha,
                rules_path=rules_path,
                yara_path=yara_path,
                cve_db_path=cve_db_path,
                target_name=rel_name,
                target_path=str(cand.resolve()),
            )
            if cache_hit is not None:
                results_by_key.setdefault(dedup_key, cache_hit)
                continue
        if dedup_key not in unique_by_key:
            unique_by_key[dedup_key] = (cand, rel_name)

    def _scan_unique(key: tuple[str, str], item: tuple[Path, str]) -> tuple[tuple[str, str], ArtifactReport | None]:
        if ctrl.is_cancelled:
            return key, None
        cand_path, rel_name = item
        try:
            rep = analyze_file(
                cand_path,
                rules_path=rules_path,
                yara_path=yara_path,
                cve_db_path=cve_db_path,
                profile_name=profile.name,
                use_cache=use_cache,
                cache_dir=cache_dir,
                display_name=rel_name,
                follow_symlinks=follow_symlinks,
            )
            return key, rep
        except Exception as exc:
            logger.warning("Isolated error recovering artifact '%s': %s", rel_name, exc)
            return key, _build_partial_failure_report(cand_path, rel_name, str(exc))

    completed = 0
    if profile.max_workers <= 1 or len(unique_by_key) <= 1:
        for key, item in unique_by_key.items():
            if ctrl.is_cancelled:
                break
            k, rep = _scan_unique(key, item)
            if rep is not None:
                results_by_key[k] = rep
                if checkpoint is not None:
                    checkpoint.mark_done(item[1], rep.sha256)
            completed += 1
            if progress_cb:
                progress_cb(completed, len(unique_by_key), item[1])
    elif isolated_workers:
        with ProcessPoolExecutor(max_workers=profile.max_workers) as proc_pool:
            p_futures = {}
            for k, (cand_path, rel_name) in unique_by_key.items():
                payload = {
                    "path": str(cand_path),
                    "rel_name": rel_name,
                    "rules_path": str(rules_path) if rules_path else None,
                    "yara_path": str(yara_path) if yara_path else None,
                    "cve_db_path": str(cve_db_path) if cve_db_path else None,
                    "profile_name": profile.name,
                    "use_cache": use_cache,
                    "cache_dir": str(cache_dir) if cache_dir else None,
                    "follow_symlinks": follow_symlinks,
                }
                p_futures[proc_pool.submit(_isolated_scan_task, payload)] = (k, (cand_path, rel_name))
            for fut in as_completed(p_futures):
                if ctrl.is_cancelled:
                    break
                k, (cand_path, rel_name) = p_futures[fut]
                try:
                    rep = report_from_dict(fut.result(timeout=profile.per_file_timeout_seconds))
                except Exception as exc:
                    logger.warning("Process worker error recovering artifact '%s': %s", rel_name, exc)
                    rep = _build_partial_failure_report(cand_path, rel_name, str(exc))
                results_by_key[k] = rep
                if checkpoint is not None:
                    checkpoint.mark_done(rel_name, rep.sha256)
                completed += 1
                if progress_cb:
                    progress_cb(completed, len(unique_by_key), rel_name)
    else:
        with ThreadPoolExecutor(max_workers=profile.max_workers) as pool:
            futures = {pool.submit(_scan_unique, k, v): (k, v) for k, v in unique_by_key.items()}
            for fut in as_completed(futures):
                if ctrl.is_cancelled:
                    break
                k, (cand_path, rel_name) = futures[fut]
                try:
                    _k, rep = fut.result(timeout=profile.per_file_timeout_seconds)
                except Exception as exc:
                    logger.warning("Worker timeout/error recovering artifact '%s': %s", rel_name, exc)
                    rep = _build_partial_failure_report(cand_path, rel_name, str(exc))
                if rep is not None:
                    results_by_key[k] = rep
                    if checkpoint is not None:
                        checkpoint.mark_done(rel_name, rep.sha256)
                completed += 1
                if progress_cb:
                    progress_cb(completed, len(unique_by_key), rel_name)

    # Expand unique results back across any duplicate files in deterministic sorted order
    reports: list[ArtifactReport] = []
    for cand, rel_name, sha in hashed_entries:
        dedup_key = (sha, cand.suffix.lower())
        base_rep = results_by_key.get(dedup_key)
        if base_rep is None:
            continue
        if base_rep.target_name == rel_name:
            reports.append(base_rep)
        else:
            cloned = report_from_dict(base_rep.to_dict())
            cloned.target_name = rel_name
            cloned.target_path = str(cand.resolve())
            reports.append(cloned)

    logger.debug(
        "scan_directory completed",
        extra={
            "fields": {
                "directory": str(root),
                "files_scanned": len(reports),
                "unique_hashes": len(unique_by_key),
                "elapsed_seconds": ctrl.elapsed_seconds(),
                "profile": profile.name,
            }
        },
    )
    return reports
