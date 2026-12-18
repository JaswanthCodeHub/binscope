"""Release verification bundle generator for software builds and GitHub Releases."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from binscope import __version__
from binscope.diff import diff_reports
from binscope.engine import scan_directory
from binscope.models import SEVERITY_ORDER, ArtifactReport, DiffReport
from binscope.perf import stream_file_hashes
from binscope.reporters.html_report import render_scan_html
from binscope.reporters.markdown import render_diff_markdown
from binscope.reporters.sarif import SARIF_SCHEMA, SEVERITY_TO_SARIF_LEVEL
from binscope.reporters.sbom import render_cyclonedx_sbom


def _safe_filename(rel_name: str) -> str:
    return rel_name.replace("/", "__").replace("\\", "__")


def _combined_sarif(reports: list[ArtifactReport]) -> str:
    runs: list[dict[str, Any]] = []
    for report in reports:
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for f in report.findings:
            if f.rule_id not in rules_by_id:
                rules_by_id[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "defaultConfiguration": {"level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}. {f.description}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": report.target_name}}}],
                    "properties": {"sha256": report.sha256},
                }
            )
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": "BinScope",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        )
    return json.dumps({"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}, indent=2)


def _render_release_markdown(
    reports: list[ArtifactReport],
    diffs: list[DiffReport],
) -> str:
    lines: list[str] = [
        "# BinScope Release Verification Report",
        "",
        f"Audited **{len(reports)}** release artifact(s) with BinScope v{__version__}.",
        "",
        "| Artifact | Format | Arch | Size | Risk Score | Max Severity | Findings | SHA-256 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in reports:
        lines.append(
            f"| `{r.target_name}` | `{r.artifact_type.upper()}` | `{r.architecture}` | "
            f"{r.file_size:,} B | **{r.risk_score}/100** | `{r.max_severity().upper()}` | "
            f"{len(r.findings)} | `{r.sha256[:12]}...` |"
        )
    if not reports:
        lines.append("| *(none)* | - | - | - | - | - | 0 | - |")

    if diffs:
        lines.extend(["", "## Release-to-Release Diff Summary", ""])
        for d in diffs:
            lines.append(
                f"- `{d.baseline_name}` -> `{d.target_name}`: risk delta `{d.risk_score_delta:+d}`, "
                f"regressions={len(d.hardening_regressions)}, new findings={len(d.added_findings)}"
            )

    lines.extend(["", "## Checksums", "", "Verified SHA-256 digests are included in `SHA256SUMS.txt`."])
    return "\n".join(lines) + "\n"


def build_release_bundle(
    target_dir: str | Path,
    output_dir: str | Path,
    *,
    baseline_dir: str | Path | None = None,
    rules_path: str | Path | None = None,
    max_files: int = 200,
) -> dict[str, Any]:
    """Audit all release artifacts in target_dir and write checksums, SBOMs, SARIF, HTML, and Markdown."""
    t_root = Path(target_dir)
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    reports = scan_directory(t_root, rules_path=rules_path, max_files=max_files)

    # Also include SHA256SUMS for every non-hidden regular non-symlink file via streaming hash
    checksum_lines: list[str] = []
    for file_path in sorted(t_root.rglob("*")):
        if not file_path.is_file() or file_path.is_symlink():
            continue
        rel = str(file_path.relative_to(t_root)).replace("\\", "/")
        if rel == "SHA256SUMS.txt":
            continue
        digest, _md5, _size = stream_file_hashes(file_path)
        checksum_lines.append(f"{digest}  {rel}")

    checksum_path = out_root / "SHA256SUMS.txt"
    checksum_path.write_text("\n".join(checksum_lines) + ("\n" if checksum_lines else ""), encoding="utf-8")

    sbom_dir = out_root / "sboms"
    html_dir = out_root / "artifacts"
    sbom_dir.mkdir(exist_ok=True)
    html_dir.mkdir(exist_ok=True)

    for rep in reports:
        safe = _safe_filename(rep.target_name)
        (sbom_dir / f"{safe}.cdx.json").write_text(render_cyclonedx_sbom(rep), encoding="utf-8")
        (html_dir / f"{safe}.html").write_text(render_scan_html(rep), encoding="utf-8")

    diffs: list[DiffReport] = []
    if baseline_dir:
        b_reports = {Path(r.target_name).name: r for r in scan_directory(baseline_dir, rules_path=rules_path, max_files=max_files)}
        diff_sections: list[str] = []
        for rep in reports:
            base = b_reports.get(Path(rep.target_name).name)
            if base is not None:
                d = diff_reports(base, rep)
                diffs.append(d)
                diff_sections.append(render_diff_markdown(d))
        if diff_sections:
            (out_root / "release-diff.md").write_text("\n---\n\n".join(diff_sections), encoding="utf-8")

    # Main HTML entry points to first artifact if single, or index summary page linking all artifact reports
    if len(reports) == 1:
        main_html = render_scan_html(reports[0])
    else:
        links = "".join(
            f"<li><a href='artifacts/{html.escape(_safe_filename(r.target_name), quote=True)}.html'>"
            f"<code>{html.escape(r.target_name, quote=True)}</code></a> "
            f"({html.escape(r.artifact_type.upper(), quote=True)} / {html.escape(r.architecture, quote=True)}) "
            f"— Risk {r.risk_score}/100 ({len(r.findings)} findings)</li>"
            for r in reports
        )
        main_html = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<title>BinScope Release Audit</title></head>"
            "<body style='font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px'>"
            f"<h1>BinScope Release Bundle ({len(reports)} artifact(s))</h1>"
            f"<ul>{links or '<li>No binary artifacts scanned.</li>'}</ul></body></html>"
        )

    (out_root / "release-audit.html").write_text(main_html, encoding="utf-8")
    (out_root / "release-audit.md").write_text(_render_release_markdown(reports, diffs), encoding="utf-8")
    (out_root / "release-audit.sarif").write_text(_combined_sarif(reports), encoding="utf-8")
    (out_root / "release-audit.json").write_text(
        json.dumps([r.to_dict() for r in reports], indent=2),
        encoding="utf-8",
    )

    all_severities = [f.severity for r in reports for f in r.findings]
    has_regression = any(d.has_regressions() for d in diffs)
    return {
        "artifact_count": len(reports),
        "checksum_count": len(checksum_lines),
        "diff_count": len(diffs),
        "has_regression": has_regression,
        "max_severity": (
            max(all_severities, key=lambda s: SEVERITY_ORDER.get(s, 0)) if all_severities else "info"
        ),
        "all_severities": all_severities,
        "output_dir": str(out_root),
    }
