"""Markdown report formatter for GitHub PR comments and audit documentation."""

from __future__ import annotations

from binscope.models import ArtifactReport, DiffReport


def _flag(val: bool | str | None) -> str:
    if val is True:
        return "Enabled"
    if val is False:
        return "Disabled"
    if isinstance(val, str):
        return val.upper()
    return "N/A"


def render_scan_markdown(report: ArtifactReport) -> str:
    lines: list[str] = [
        f"# BinScope Audit: `{report.target_name}`",
        "",
        "| Property | Value |",
        "|---|---|",
        f"| Artifact Type | `{report.artifact_type.upper()}` ({report.architecture}) |",
        f"| Size | {report.file_size:,} bytes |",
        f"| SHA-256 | `{report.sha256}` |",
        f"| Entropy | {report.overall_entropy:.2f} bits/byte |",
        f"| Risk Score | **{report.risk_score}/100** (Max severity: `{report.max_severity().upper()}`) |",
        "",
        "## Hardening Posture",
        "",
        "| Control | Status |",
        "|---|---|",
        f"| ASLR | {_flag(report.hardening.aslr)} |",
        f"| DEP / NX | {_flag(report.hardening.dep_nx)} |",
        f"| PIE | {_flag(report.hardening.pie)} |",
        f"| RELRO | {_flag(report.hardening.relro)} |",
        f"| Stack Canary | {_flag(report.hardening.stack_canary)} |",
        f"| CFG | {_flag(report.hardening.cfg)} |",
        f"| Signature / Integrity | {_flag(report.hardening.signed)} |",
        "",
        f"## Findings ({len(report.findings)})",
        "",
    ]
    if not report.findings:
        lines.append("No security or capability issues detected.")
    else:
        lines.extend(["| Severity | Rule ID | Title | Evidence |", "|---|---|---|---|"])
        for f in report.findings:
            ev_summary = "; ".join(f"`{e.location}`: {e.detail}" for e in f.evidence[:2]) or "-"
            lines.append(f"| `{f.severity.upper()}` | `{f.rule_id}` | {f.title} | {ev_summary} |")

    if report.indicators:
        lines.extend(["", f"## Extracted Indicators ({len(report.indicators)})", "", "| Kind | Value | Location |", "|---|---|---|"])
        for ind in report.indicators[:30]:
            loc = f"`{ind.context_file}` @ `{hex(ind.offset)}`" if ind.context_file else f"`{hex(ind.offset)}`"
            lines.append(f"| `{ind.kind}` | `{ind.value}` | {loc} |")

    return "\n".join(lines) + "\n"


def render_diff_markdown(diff: DiffReport) -> str:
    lines: list[str] = [
        f"# BinScope Release Diff: `{diff.baseline_name}` -> `{diff.target_name}`",
        "",
        "| Metric | Delta |",
        "|---|---|",
        f"| Format | `{diff.artifact_type.upper()}` |",
        f"| Baseline SHA-256 | `{diff.baseline_sha256[:16]}...` |",
        f"| Target SHA-256 | `{diff.target_sha256[:16]}...` |",
        f"| File Size Delta | `{diff.size_delta:+,}` bytes |",
        f"| Risk Score Delta | `{diff.risk_score_delta:+d}` |",
        "",
    ]

    if diff.hardening_regressions:
        lines.extend(["## Hardening Regressions", ""])
        for r in diff.hardening_regressions:
            lines.append(f"- **REGRESSION:** {r}")
        lines.append("")

    if diff.hardening_improvements:
        lines.extend(["## Hardening Improvements", ""])
        for imp in diff.hardening_improvements:
            lines.append(f"- **IMPROVED:** {imp}")
        lines.append("")

    lines.extend([f"## New Findings (+{len(diff.added_findings)})", ""])
    if diff.added_findings:
        lines.extend(["| Severity | Rule ID | Title |", "|---|---|---|"])
        for f in diff.added_findings:
            lines.append(f"| `{f['severity'].upper()}` | `{f['rule_id']}` | {f['title']} |")
    else:
        lines.append("No new findings introduced.")

    if diff.added_indicators:
        lines.extend(["", f"## New Network / IOC Indicators (+{len(diff.added_indicators)})", ""])
        for ind in diff.added_indicators[:25]:
            lines.append(f"- `{ind['kind']}`: `{ind['value']}`")

    if diff.added_permissions:
        lines.extend(["", f"## Added Permissions (+{len(diff.added_permissions)})", ""])
        for p in diff.added_permissions:
            lines.append(f"- `{p}`")

    sbom_d = diff.sbom_diff or {}
    if sbom_d.get("added_components") or sbom_d.get("removed_components") or sbom_d.get("changed_versions"):
        lines.extend(["", "## SBOM Component Changes", ""])
        for c in sbom_d.get("added_components", []):
            lines.append(f"- **Added:** `{c}`")
        for c in sbom_d.get("removed_components", []):
            lines.append(f"- **Removed:** `{c}`")
        for c in sbom_d.get("changed_versions", []):
            lines.append(f"- **Changed:** `{c['component']}` (`{c['baseline_version']}` -> `{c['target_version']}`)")

    return "\n".join(lines) + "\n"
