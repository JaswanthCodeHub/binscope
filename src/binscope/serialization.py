"""Typed deserialization helpers for reconstructing ArtifactReport from cached JSON."""

from __future__ import annotations

from typing import Any

from binscope.models import (
    ArtifactReport,
    ComponentEntry,
    EvidenceItem,
    Finding,
    HardeningSummary,
    ImportEntry,
    Indicator,
    SectionInfo,
    SignatureVerification,
    VulnerabilityMatch,
    YaraMatch,
)


def report_from_dict(raw: dict[str, Any]) -> ArtifactReport:
    """Reconstruct a fully typed ArtifactReport from a serialized dictionary."""
    hard_raw = raw.get("hardening") or {}
    sig_raw = raw.get("signature") or {}

    findings = [
        Finding(
            rule_id=f["rule_id"],
            title=f["title"],
            severity=f["severity"],
            category=f["category"],
            description=f["description"],
            recommendation=f.get("recommendation", ""),
            confidence=f.get("confidence", "observed"),
            confidence_score=float(f.get("confidence_score", 0.9)),
            evidence=[EvidenceItem(**ev) for ev in f.get("evidence", [])],
            risk_category=f.get("risk_category", ""),
            limitations=f.get("limitations", ""),
        )
        for f in raw.get("findings", [])
    ]

    return ArtifactReport(
        schema_version=raw["schema_version"],
        tool_version=raw["tool_version"],
        target_path=raw.get("target_path", ""),
        target_name=raw["target_name"],
        file_size=int(raw["file_size"]),
        sha256=raw["sha256"],
        md5=raw["md5"],
        overall_entropy=float(raw["overall_entropy"]),
        artifact_type=raw["artifact_type"],
        architecture=raw.get("architecture", "unknown"),
        sha512=raw.get("sha512", ""),
        format_details=dict(raw.get("format_details", {})),
        hardening=HardeningSummary(**hard_raw),
        signature=SignatureVerification(**sig_raw),
        sections=[SectionInfo(**s) for s in raw.get("sections", [])],
        imports=[ImportEntry(**i) for i in raw.get("imports", [])],
        exports=list(raw.get("exports", [])),
        indicators=[Indicator(**ind) for ind in raw.get("indicators", [])],
        permissions=list(raw.get("permissions", [])),
        components=[ComponentEntry(**c) for c in raw.get("components", [])],
        vulnerabilities=[VulnerabilityMatch(**v) for v in raw.get("vulnerabilities", [])],
        yara_matches=[YaraMatch(**y) for y in raw.get("yara_matches", [])],
        findings=findings,
        embedded_artifacts=[report_from_dict(emb) for emb in raw.get("embedded_artifacts", [])],
        rea_references=list(raw.get("rea_references", [])),
        format_mismatch=raw.get("format_mismatch"),
        risk_score=int(raw.get("risk_score", 0)),
        warnings=list(raw.get("warnings", [])),
    )
