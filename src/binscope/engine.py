"""Core BinScope orchestration pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from binscope import __version__
from binscope.analyzers.apk import analyze_apk_or_zip
from binscope.analyzers.asar import analyze_asar
from binscope.analyzers.elf import analyze_elf
from binscope.analyzers.indicators import load_binary_file, scan_indicators
from binscope.analyzers.macho import analyze_macho
from binscope.analyzers.pe import analyze_pe
from binscope.integrations.rea import load_rea_evidence_bundle
from binscope.models import ArtifactReport
from binscope.rules.capabilities import compute_risk_score, evaluate_all_rules, load_custom_rules
from binscope.utils import compute_hashes, detect_artifact_type, shannon_entropy

SCHEMA_VERSION = "1.0.0"
MAX_NESTED_DEPTH = 2
SUPPORTED_EXTENSIONS = {".exe", ".dll", ".pyd", ".sys", ".so", ".elf", ".dylib", ".node", ".asar", ".apk", ".zip", ".whl"}


def scan_directory(
    dir_path: str | Path,
    rules_path: str | Path | None = None,
    max_files: int = 200,
) -> list[ArtifactReport]:
    """Recursively audit binary and package artifacts inside a directory."""
    root = Path(dir_path)
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    custom_rules = load_custom_rules(rules_path) if rules_path else None
    reports: list[ArtifactReport] = []

    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file():
            continue
        suffix = candidate.suffix.lower()
        # Inspect known binary extensions or extensionless ELF/Mach-O executables
        if suffix not in SUPPORTED_EXTENSIONS and suffix != "":
            continue
        try:
            data = load_binary_file(candidate)
        except OSError:
            continue
        if suffix == "" and detect_artifact_type(candidate, data) == "unknown":
            continue
        rel_name = str(candidate.relative_to(root)).replace("\\", "/")
        rep = analyze_bytes(
            data,
            target_name=rel_name,
            target_path=str(candidate.resolve()),
            custom_rules=custom_rules,
        )
        reports.append(rep)
        if len(reports) >= max_files:
            break
    return reports


def analyze_bytes(
    data: bytes,
    target_name: str,
    target_path: str = "",
    custom_rules: list[dict[str, Any]] | None = None,
    depth: int = 0,
) -> ArtifactReport:
    """Analyze an in-memory artifact buffer and return a populated ArtifactReport."""
    sha256, md5 = compute_hashes(data)
    atype = detect_artifact_type(target_name, data)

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
    )

    def _nested_cb(nested_data: bytes, nested_name: str) -> ArtifactReport:
        if depth + 1 > MAX_NESTED_DEPTH:
            n_sha, n_md5 = compute_hashes(nested_data)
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
    elif atype == "asar":
        analyze_asar(data, report, nested_analyzer=_nested_cb)
    elif atype in {"apk", "zip"}:
        analyze_apk_or_zip(data, report, is_apk=(atype == "apk"), nested_analyzer=_nested_cb)
    else:
        report.indicators = scan_indicators(data)
        report.warnings.append("Unrecognized binary format; ran generic string/IOC scan")

    report.findings = evaluate_all_rules(data, report, custom_rules=custom_rules)
    report.risk_score = compute_risk_score(report.findings)
    return report


def analyze_file(
    path: str | Path,
    rules_path: str | Path | None = None,
    rea_bundle_path: str | Path | None = None,
) -> ArtifactReport:
    """Load an artifact from disk, inspect it, and optionally enrich with custom rules or REA evidence."""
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
    )

    if rea_bundle_path:
        report.rea_references = load_rea_evidence_bundle(rea_bundle_path, report)
        report.risk_score = compute_risk_score(report.findings)

    return report
