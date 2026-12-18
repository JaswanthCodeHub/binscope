"""Version-to-version behavioral, hardening, and supply-chain diff engine."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from binscope.models import ArtifactReport, DiffReport
from binscope.rules.capabilities import RELRO_RANK


def _compare_hardening(base: ArtifactReport, curr: ArtifactReport) -> tuple[list[str], list[str]]:
    regressions: list[str] = []
    improvements: list[str] = []
    bh = base.hardening
    ch = curr.hardening

    bool_controls = [
        ("aslr", "ASLR"),
        ("dep_nx", "DEP/NX"),
        ("pie", "PIE"),
        ("stack_canary", "Stack Canary"),
        ("cfg", "Control Flow Guard"),
        ("signed", "Code/Package Signature"),
    ]
    for attr, label in bool_controls:
        old_val = getattr(bh, attr)
        new_val = getattr(ch, attr)
        if old_val is True and new_val is False:
            regressions.append(f"{label} was enabled in baseline and disabled in target")
        elif old_val is False and new_val is True:
            improvements.append(f"{label} enabled in target")

    if bh.relro and ch.relro:
        old_r = RELRO_RANK.get(bh.relro, -1)
        new_r = RELRO_RANK.get(ch.relro, -1)
        if new_r < old_r:
            regressions.append(f"RELRO downgraded from '{bh.relro}' to '{ch.relro}'")
        elif new_r > old_r:
            improvements.append(f"RELRO upgraded from '{bh.relro}' to '{ch.relro}'")

    return regressions, improvements


def diff_reports(baseline: ArtifactReport, target: ArtifactReport) -> DiffReport:
    """Compute a structured behavioral and security delta between baseline and target reports."""
    regressions, improvements = _compare_hardening(baseline, target)

    base_libs = {i.library for i in baseline.imports}
    curr_libs = {i.library for i in target.imports}

    base_imps = {i.qualified_name for i in baseline.imports}
    curr_imps = {i.qualified_name for i in target.imports}

    base_exps = set(baseline.exports)
    curr_exps = set(target.exports)

    base_inds = {i.key: asdict(i) for i in baseline.indicators}
    curr_inds = {i.key: asdict(i) for i in target.indicators}

    base_perms = set(baseline.permissions)
    curr_perms = set(target.permissions)

    base_files = set(baseline.format_details.get("file_paths", []))
    curr_files = set(target.format_details.get("file_paths", []))

    base_findings = {(f.rule_id, f.title): asdict(f) for f in baseline.findings}
    curr_findings = {(f.rule_id, f.title): asdict(f) for f in target.findings}

    base_vulns = {(v.cve_id, v.component, v.installed_version): asdict(v) for v in baseline.vulnerabilities}
    curr_vulns = {(v.cve_id, v.component, v.installed_version): asdict(v) for v in target.vulnerabilities}

    sig_change = None
    if baseline.signature.status != target.signature.status or baseline.signature.scheme != target.signature.scheme:
        sig_change = {
            "baseline": baseline.signature.status,
            "target": target.signature.status,
            "scheme": target.signature.scheme,
        }

    base_comps = {(c.ecosystem, c.name): c.version for c in baseline.components}
    curr_comps = {(c.ecosystem, c.name): c.version for c in target.components}
    added_comps = [f"{eco}:{nm}@{curr_comps[(eco, nm)]}" for (eco, nm) in sorted(set(curr_comps) - set(base_comps))]
    removed_comps = [f"{eco}:{nm}@{base_comps[(eco, nm)]}" for (eco, nm) in sorted(set(base_comps) - set(curr_comps))]
    changed_comps = [
        {"component": f"{eco}:{nm}", "baseline_version": base_comps[(eco, nm)], "target_version": curr_comps[(eco, nm)]}
        for (eco, nm) in sorted(set(base_comps) & set(curr_comps))
        if base_comps[(eco, nm)] != curr_comps[(eco, nm)]
    ]
    sbom_diff = {
        "added_components": added_comps,
        "removed_components": removed_comps,
        "changed_versions": changed_comps,
    }

    # Recursively diff matching embedded native binaries (e.g., lib/*.so inside APK or .node inside ASAR)
    base_emb = {e.target_name: e for e in baseline.embedded_artifacts}
    curr_emb = {e.target_name: e for e in target.embedded_artifacts}
    embedded_diffs: list[dict[str, Any]] = []
    for name in sorted(set(base_emb) & set(curr_emb)):
        if base_emb[name].sha256 != curr_emb[name].sha256:
            sub_diff = diff_reports(base_emb[name], curr_emb[name])
            embedded_diffs.append(sub_diff.to_dict())
            for reg in sub_diff.hardening_regressions:
                regressions.append(f"[{name}] {reg}")

    return DiffReport(
        schema_version=target.schema_version,
        tool_version=target.tool_version,
        baseline_name=baseline.target_name,
        baseline_sha256=baseline.sha256,
        target_name=target.target_name,
        target_sha256=target.sha256,
        artifact_type=target.artifact_type if baseline.artifact_type == target.artifact_type else f"{baseline.artifact_type} -> {target.artifact_type}",
        risk_score_delta=target.risk_score - baseline.risk_score,
        size_delta=target.file_size - baseline.file_size,
        hardening_regressions=regressions,
        hardening_improvements=improvements,
        added_libraries=sorted(curr_libs - base_libs),
        removed_libraries=sorted(base_libs - curr_libs),
        added_imports=sorted(curr_imps - base_imps),
        removed_imports=sorted(base_imps - curr_imps),
        added_exports=sorted(curr_exps - base_exps),
        removed_exports=sorted(base_exps - curr_exps),
        added_indicators=[curr_inds[k] for k in sorted(set(curr_inds) - set(base_inds))],
        removed_indicators=[base_inds[k] for k in sorted(set(base_inds) - set(curr_inds))],
        added_permissions=sorted(curr_perms - base_perms),
        removed_permissions=sorted(base_perms - curr_perms),
        added_files=sorted(curr_files - base_files),
        removed_files=sorted(base_files - curr_files),
        added_findings=[curr_findings[k] for k in sorted(set(curr_findings) - set(base_findings))],
        removed_findings=[base_findings[k] for k in sorted(set(base_findings) - set(curr_findings))],
        added_vulnerabilities=[curr_vulns[k] for k in sorted(set(curr_vulns) - set(base_vulns))],
        removed_vulnerabilities=[base_vulns[k] for k in sorted(set(base_vulns) - set(curr_vulns))],
        signature_change=sig_change,
        sbom_diff=sbom_diff,
        embedded_diffs=embedded_diffs,
    )
