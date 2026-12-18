"""CSV exporter for BinScope findings, vulnerability alerts, and directory scans."""

from __future__ import annotations

import csv
import io

from binscope.models import ArtifactReport


def render_scan_csv(report: ArtifactReport) -> str:
    """Export findings from a single artifact report as RFC-4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "target",
            "sha256",
            "artifact_type",
            "rule_id",
            "severity",
            "category",
            "confidence",
            "confidence_score",
            "title",
            "evidence",
        ]
    )
    for f in report.findings:
        ev = "; ".join(f"{e.location}: {e.detail}" for e in f.evidence[:4])
        writer.writerow(
            [
                report.target_name,
                report.sha256,
                report.artifact_type,
                f.rule_id,
                f.severity,
                f.category,
                f.confidence,
                f.confidence_score,
                f.title,
                ev,
            ]
        )
    return buf.getvalue()


def render_dir_csv(reports: list[ArtifactReport]) -> str:
    """Export findings across all scanned artifacts in a directory as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "target",
            "sha256",
            "artifact_type",
            "architecture",
            "risk_score",
            "signature_status",
            "rule_id",
            "severity",
            "title",
        ]
    )
    for rep in reports:
        if not rep.findings:
            writer.writerow(
                [rep.target_name, rep.sha256, rep.artifact_type, rep.architecture, rep.risk_score, rep.signature.status, "", "info", "No findings"]
            )
            continue
        for f in rep.findings:
            writer.writerow(
                [rep.target_name, rep.sha256, rep.artifact_type, rep.architecture, rep.risk_score, rep.signature.status, f.rule_id, f.severity, f.title]
            )
    return buf.getvalue()
