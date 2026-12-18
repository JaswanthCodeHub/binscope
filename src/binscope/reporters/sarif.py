"""SARIF v2.1.0 exporter compatible with GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import Any

from binscope import __version__
from binscope.models import ArtifactReport, DiffReport

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_scan_sarif(report: ArtifactReport) -> str:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.recommendation or f.description},
                "defaultConfiguration": {"level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")},
                "properties": {"category": f.category, "severity": f.severity},
            }

        ev_text = "; ".join(f"{e.source_type}({e.location}): {e.detail}" for e in f.evidence[:5])
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {
                    "text": f"{f.title}. {f.description}" + (f" Evidence: {ev_text}" if ev_text else "")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target_name},
                        }
                    }
                ],
                "properties": {
                    "sha256": report.sha256,
                    "confidence": f.confidence,
                    "category": f.category,
                },
            }
        )

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BinScope",
                        "version": __version__,
                        "informationUri": "https://github.com/JaswanthCodeHub/binscope",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def render_diff_sarif(diff: DiffReport) -> str:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for reg in diff.hardening_regressions:
        rid = "DIFF-HARDENING-REGRESSION"
        rules_by_id[rid] = {
            "id": rid,
            "name": "Binary hardening regression detected across release versions",
            "shortDescription": {"text": "Binary hardening regression"},
            "defaultConfiguration": {"level": "error"},
        }
        results.append(
            {
                "ruleId": rid,
                "level": "error",
                "message": {"text": reg},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": diff.target_name}}}],
            }
        )

    for f in diff.added_findings:
        rid = str(f.get("rule_id", "DIFF-NEW-FINDING"))
        sev = str(f.get("severity", "medium"))
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": f.get("title", rid),
                "shortDescription": {"text": f.get("title", rid)},
                "defaultConfiguration": {"level": SEVERITY_TO_SARIF_LEVEL.get(sev, "warning")},
            }
        results.append(
            {
                "ruleId": rid,
                "level": SEVERITY_TO_SARIF_LEVEL.get(sev, "warning"),
                "message": {"text": f"Newly introduced in {diff.target_name}: {f.get('title')}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": diff.target_name}}}],
            }
        )

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BinScope-Diff",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
