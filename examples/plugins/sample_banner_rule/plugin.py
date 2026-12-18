"""Sample BinScope rule plugin checking for debug PDB leak paths or non-production banners."""

from __future__ import annotations

from typing import Any


def evaluate(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Inspect parsed static report dictionaries without network or subprocess side effects."""
    findings: list[dict[str, Any]] = []
    pdb_path = str((report.get("format_details") or {}).get("pdb_path") or "")
    if pdb_path and ("\\builds\\" in pdb_path.lower() or "users" in pdb_path.lower()):
        findings.append(
            {
                "rule_id": "PLUGIN-PDB-PATH-EXPOSURE",
                "title": "Developer workstation/build path embedded in PE Debug PDB",
                "severity": "low",
                "category": "privacy",
                "description": f"Embedded PDB path references local build path: {pdb_path[:120]}",
                "recommendation": "Strip absolute developer paths from PDB metadata using /PDBALTPATH:%_PDB% during release linking.",
                "confidence": "high",
                "confidence_score": 0.9,
                "risk_category": "informational",
                "evidence_detail": f"pdb_path={pdb_path[:120]}",
            }
        )
    return findings
