"""Terminal report formatter with Windows-safe ASCII formatting."""

from __future__ import annotations

from binscope.models import ArtifactReport, DiffReport


def _fmt_flag(val: bool | str | None) -> str:
    if val is True:
        return "ENABLED"
    if val is False:
        return "DISABLED"
    if isinstance(val, str):
        return val.upper()
    return "N/A"


def render_scan_terminal(report: ArtifactReport) -> str:
    lib_count = len({i.library for i in report.imports})
    sig_label = f"{report.signature.status.upper()} ({report.signature.scheme})"
    if report.signature.signer:
        sig_label += f" [{report.signature.signer}]"

    lines: list[str] = [
        "=" * 72,
        f"BinScope v{report.tool_version} - Artifact Audit Report",
        "=" * 72,
        f"Target      : {report.target_name}",
        f"Type / Arch : {report.artifact_type.upper()} / {report.architecture}",
        f"Size        : {report.file_size:,} bytes (entropy: {report.overall_entropy:.2f} bits/byte)",
        f"SHA-256     : {report.sha256}",
        f"Symbols     : {len(report.imports)} imports ({lib_count} libs) | {len(report.exports)} exports",
        f"Signature   : {sig_label}",
        f"Inventory   : {len(report.components)} components | {len(report.vulnerabilities)} CVE(s) | {len(report.yara_matches)} YARA",
        f"Risk Score  : {report.risk_score}/100 (max severity: {report.max_severity().upper()})",
        "",
        "Hardening Posture:",
        f"  ASLR: {_fmt_flag(report.hardening.aslr)} | DEP/NX: {_fmt_flag(report.hardening.dep_nx)} | "
        f"PIE: {_fmt_flag(report.hardening.pie)} | RELRO: {_fmt_flag(report.hardening.relro)}",
        f"  Canary: {_fmt_flag(report.hardening.stack_canary)} | CFG: {_fmt_flag(report.hardening.cfg)} | "
        f"Signed: {_fmt_flag(report.hardening.signed)}",
    ]

    pdb_path = report.format_details.get("pdb_path")
    if pdb_path:
        lines.append(f"  Debug PDB   : {pdb_path}")

    if report.sections:
        lines.extend(["", f"Sections / Segments ({len(report.sections)}):"])
        for sec in report.sections[:12]:
            flag_str = "".join(sec.flags) or "-"
            lines.append(
                f"  - {sec.name:<14} raw={sec.raw_size:>9}B  entropy={sec.entropy:>5.2f}  flags={flag_str}"
            )
        if len(report.sections) > 12:
            lines.append(f"  ... and {len(report.sections) - 12} more section(s)")

    lines.extend(["", f"Findings ({len(report.findings)}):"])
    if not report.findings:
        lines.append("  [OK] No issues or risky capabilities detected.")
    else:
        for f in report.findings:
            lines.append(f"  [{f.severity.upper():<8}] {f.rule_id}: {f.title}")
            for ev in f.evidence[:3]:
                lines.append(f"             -> ({ev.source_type}) {ev.location}: {ev.detail}")

    if report.indicators:
        lines.extend(["", f"Indicators ({len(report.indicators)}):"])
        for ind in report.indicators[:12]:
            ctx = f"{ind.context_file} " if ind.context_file else ""
            lines.append(f"  - [{ind.kind.upper():<7}] {ind.value} ({ctx}@ {hex(ind.offset)})")
        if len(report.indicators) > 12:
            lines.append(f"  ... and {len(report.indicators) - 12} more indicator(s)")

    if report.embedded_artifacts:
        lines.extend(["", f"Embedded Binaries ({len(report.embedded_artifacts)}):"])
        for emb in report.embedded_artifacts:
            lines.append(
                f"  - {emb.target_name} ({emb.artifact_type.upper()}/{emb.architecture}) "
                f"risk={emb.risk_score}/100 findings={len(emb.findings)}"
            )

    if report.warnings:
        lines.extend(["", "Warnings:"])
        for w in report.warnings:
            lines.append(f"  [!] {w}")

    lines.append("=" * 72)
    return "\n".join(lines)


def render_diff_terminal(diff: DiffReport) -> str:
    lines: list[str] = [
        "=" * 72,
        f"BinScope v{diff.tool_version} - Release Diff Report",
        "=" * 72,
        f"Baseline    : {diff.baseline_name} ({diff.baseline_sha256[:12]}...)",
        f"Target      : {diff.target_name} ({diff.target_sha256[:12]}...)",
        f"Format      : {diff.artifact_type.upper()}",
        f"Size Delta  : {diff.size_delta:+,} bytes",
        f"Risk Delta  : {diff.risk_score_delta:+d}",
    ]

    if diff.hardening_regressions:
        lines.extend(["", f"Hardening Regressions ({len(diff.hardening_regressions)}):"])
        for reg in diff.hardening_regressions:
            lines.append(f"  [!] {reg}")

    if diff.hardening_improvements:
        lines.extend(["", f"Hardening Improvements ({len(diff.hardening_improvements)}):"])
        for imp in diff.hardening_improvements:
            lines.append(f"  [+] {imp}")

    if diff.added_findings:
        lines.extend(["", f"New Findings ({len(diff.added_findings)}):"])
        for f in diff.added_findings:
            lines.append(f"  [+] [{f['severity'].upper():<8}] {f['rule_id']}: {f['title']}")

    if diff.added_indicators:
        lines.extend(["", f"New Indicators ({len(diff.added_indicators)}):"])
        for ind in diff.added_indicators[:15]:
            lines.append(f"  [+] [{ind['kind'].upper():<7}] {ind['value']}")

    if diff.added_permissions:
        lines.extend(["", f"New Permissions ({len(diff.added_permissions)}):"])
        for p in diff.added_permissions:
            lines.append(f"  [+] {p}")

    if diff.added_imports:
        lines.extend(["", f"New Imports ({len(diff.added_imports)}):"])
        for imp in diff.added_imports[:15]:
            lines.append(f"  [+] {imp}")

    if diff.added_files or diff.removed_files:
        lines.extend(
            [
                "",
                f"Archive Files: +{len(diff.added_files)} added / -{len(diff.removed_files)} removed",
            ]
        )

    lines.append("=" * 72)
    return "\n".join(lines)
