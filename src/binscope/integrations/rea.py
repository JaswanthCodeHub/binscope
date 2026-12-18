"""Optional integration with REA (reverse-engineer-anything) exported evidence bundles."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from binscope.models import ArtifactReport, EvidenceItem, Finding


def load_rea_evidence_bundle(bundle_path: str | Path, report: ArtifactReport) -> list[dict[str, Any]]:
    """Ingest an exported REA evidence JSON bundle and link matching findings."""
    raw = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    records: list[dict[str, Any]] = []

    if isinstance(raw, list):
        candidates = raw
    elif isinstance(raw, dict):
        candidates = (
            raw.get("records")
            or raw.get("evidence")
            or raw.get("findings")
            or raw.get("items")
            or ([raw] if "evidence_id" in raw or "id" in raw else [])
        )
    else:
        candidates = []

    bundle_sha = raw.get("target_sha256") if isinstance(raw, dict) else None
    if isinstance(bundle_sha, str) and bundle_sha.lower() != report.sha256.lower():
        report.warnings.append(
            f"REA bundle target SHA-256 ({bundle_sha[:12]}...) differs from scanned artifact ({report.sha256[:12]}...)."
        )

    for item in candidates:
        if not isinstance(item, dict):
            continue
        item_sha = item.get("target_sha256") or item.get("sha256")
        if isinstance(item_sha, str) and item_sha.lower() != report.sha256.lower():
            continue

        ev_id = str(item.get("evidence_id") or item.get("id") or "rea-unknown")
        op = str(item.get("operation") or item.get("tool") or "rea-analysis")
        addr = str(item.get("address") or item.get("procedure_address") or item.get("location") or "")
        summary = str(item.get("summary") or item.get("title") or item.get("conclusion") or op)
        records.append(
            {
                "evidence_id": ev_id,
                "operation": op,
                "address": addr,
                "summary": summary,
            }
        )

    if records:
        report.findings.append(
            Finding(
                rule_id="REA-EVIDENCE-LINKED",
                title=f"Linked {len(records)} deep RE evidence record(s) from REA bundle",
                severity="info",
                category="supply-chain",
                description="Decompilation or deep reverse-engineering evidence imported from REA session export.",
                recommendation="Review referenced Evidence IDs and function addresses in your RE investigation report.",
                confidence="observed",
                evidence=[
                    EvidenceItem(
                        "rea_bundle",
                        r["address"] or r["evidence_id"],
                        f"[{r['evidence_id']}] {r['operation']}: {r['summary'][:120]}",
                    )
                    for r in records[:12]
                ],
            )
        )

    return records


def build_rea_followup_plan(report: ArtifactReport) -> dict[str, Any]:
    """Generate a structured follow-up checklist for deep inspection in Ghidra/JADX/REA."""
    targets: list[dict[str, Any]] = []
    for finding in report.findings:
        if finding.severity in {"critical", "high", "medium"}:
            targets.append(
                {
                    "rule_id": finding.rule_id,
                    "severity": finding.severity,
                    "suggested_rea_tool": (
                        "inspect_android_package"
                        if report.artifact_type == "apk"
                        else "analyze_javascript_application"
                        if report.artifact_type == "asar"
                        else "analyze_function"
                    ),
                    "locations": [e.location for e in finding.evidence[:5]],
                }
            )
    return {
        "target_name": report.target_name,
        "sha256": report.sha256,
        "artifact_type": report.artifact_type,
        "recommended_next_steps": targets,
    }
