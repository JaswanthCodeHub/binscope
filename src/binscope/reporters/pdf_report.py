"""Pure-Python valid PDF 1.4 security report renderer (zero third-party PDF runtime dependencies)."""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone

from binscope.models import ArtifactReport, DiffReport


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("ascii", errors="replace").decode("ascii")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _paginate_lines(lines: list[str], lines_per_page: int = 44) -> list[list[str]]:
    wrapped: list[str] = []
    for raw in lines:
        if not raw:
            wrapped.append("")
            continue
        wrapped.extend(textwrap.wrap(raw, width=88, replace_whitespace=False) or [""])
    return [wrapped[i : i + lines_per_page] for i in range(0, len(wrapped), lines_per_page)] or [[""]]


def _build_pdf_document(pages: list[list[str]]) -> bytes:
    """Assemble a spec-compliant multi-page PDF 1.4 binary using Helvetica Type1 font."""
    objects: list[bytes] = []
    num_pages = len(pages)
    font_obj_id = 3 + num_pages * 2

    # 1: Catalog, 2: Pages
    page_ids = [3 + i * 2 for i in range(num_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {num_pages} >>".encode("ascii"))

    for i, page_lines in enumerate(pages):
        page_id = 3 + i * 2
        content_id = page_id + 1
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font_obj_id} 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
        )
        stream_cmds = ["BT", "/F1 10 Tf", "48 748 Td", "15 TL"]
        for ln in page_lines:
            stream_cmds.append(f"({_pdf_escape(ln)}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("ascii")
        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
        )

    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_id, body in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_id} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def render_scan_pdf(report: ArtifactReport) -> bytes:
    """Render an ArtifactReport into a structured multi-page PDF 1.4 audit report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        f"BinScope Security Audit Report (Tool v{report.tool_version})",
        f"Generated: {now}",
        "=" * 76,
        f"Artifact:      {report.target_name}",
        f"Type / Arch:   {report.artifact_type.upper()} / {report.architecture}",
        f"Size:          {report.file_size} bytes | Entropy: {report.overall_entropy:.3f}",
        f"Risk Score:    {report.risk_score}/100 (Max Severity: {report.max_severity().upper()})",
        f"SHA-256:       {report.sha256}",
        f"SHA-512:       {report.sha512[:64]}...",
        f"Signature:     {report.signature.status} ({report.signature.scheme}, trust_verified={report.signature.trust_verified})",
        "",
        f"Security Mitigations: ASLR={report.hardening.aslr}, DEP/NX={report.hardening.dep_nx}, "
        f"PIE={report.hardening.pie}, Canary={report.hardening.stack_canary}, RELRO={report.hardening.relro}, CFG={report.hardening.cfg}",
        "",
        f"Findings ({len(report.findings)}):",
        "-" * 76,
    ]
    if not report.findings:
        lines.append("  No findings recorded.")
    for f in report.findings[:60]:
        lines.append(f"[{f.severity.upper()} | conf={f.confidence_score:.2f} | {f.risk_category}] {f.rule_id}: {f.title}")
        if f.description:
            lines.append(f"  Detail: {f.description}")
        if f.recommendation:
            lines.append(f"  Fix:    {f.recommendation}")
        if f.limitations:
            lines.append(f"  Note:   {f.limitations}")
        lines.append("")

    lines.extend(["", f"Matched Vulnerabilities ({len(report.vulnerabilities)}):", "-" * 76])
    if not report.vulnerabilities:
        lines.append("  No version-verified CVE matches detected against active database.")
    for v in report.vulnerabilities[:40]:
        kev_tag = " [CISA KEV]" if v.kev else ""
        lines.append(f"{v.cve_id} ({v.severity.upper()}{kev_tag}) in {v.component}@{v.installed_version} -> fixed {v.fixed_version or 'N/A'}")
        if v.summary:
            lines.append(f"  Summary: {v.summary}")

    lines.extend(["", f"Extracted Components / SBOM ({len(report.components)}):", "-" * 76])
    for c in report.components[:40]:
        lines.append(f"- {c.ecosystem}:{c.name}@{c.version} ({c.purl or 'no purl'})")

    lines.extend(
        [
            "",
            "Analysis Limitations:",
            "- Static analysis never executes untrusted binaries.",
            "- Packed/encrypted payloads may require dynamic or interactive reverse engineering.",
        ]
    )
    return _build_pdf_document(_paginate_lines(lines))


def render_diff_pdf(diff: DiffReport) -> bytes:
    """Render a DiffReport into a structured PDF release regression report."""
    lines: list[str] = [
        "BinScope Release Security Comparison Report",
        "=" * 76,
        f"Baseline Artifact: {diff.baseline_name}",
        f"Target Artifact:   {diff.target_name}",
        f"Risk Score Delta:  {diff.risk_score_delta:+d}",
        "",
        f"Hardening Regressions ({len(diff.hardening_regressions)}):",
    ]
    for r in diff.hardening_regressions:
        lines.append(f"  - [REGRESSION] {r}")
    lines.extend(["", f"Added Findings ({len(diff.added_findings)}):"])
    for af in diff.added_findings[:40]:
        lines.append(f"  - [{str(af.get('severity', 'info')).upper()}] {af.get('rule_id')}: {af.get('title')}")
    lines.extend(["", f"Added Vulnerabilities ({len(diff.added_vulnerabilities)}):"])
    for av in diff.added_vulnerabilities[:40]:
        lines.append(f"  - {av.get('cve_id')} ({av.get('component')}@{av.get('installed_version')})")
    return _build_pdf_document(_paginate_lines(lines))
