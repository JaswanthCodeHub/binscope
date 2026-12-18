"""SPDX v2.3 JSON SBOM exporter backed by reverse-engineered binary evidence."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from binscope import __version__
from binscope.models import ArtifactReport


def _spdx_id(raw: str, idx: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9.-]", "-", raw).strip("-")
    return f"SPDXRef-{cleaned[:40] or 'Pkg'}-{idx}"


def render_spdx_sbom(report: ArtifactReport) -> str:
    """Build an SPDX 2.3 JSON SBOM from reverse-engineered components, libraries, and embedded artifacts."""
    packages: list[dict[str, Any]] = []
    relationships: list[dict[str, str]] = []
    root_id = "SPDXRef-RootApp"

    packages.append(
        {
            "name": report.target_name,
            "SPDXID": root_id,
            "versionInfo": str(
                (report.format_details.get("package_json") or {}).get("version")
                or (report.format_details.get("manifest") or {}).get("version_name")
                or "0.0.0"
            ),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "checksums": [
                {"algorithm": "SHA256", "checksumValue": report.sha256},
                {"algorithm": "MD5", "checksumValue": report.md5},
            ],
        }
    )
    relationships.append(
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_id,
        }
    )

    seen: set[tuple[str, str]] = set()
    idx = 1

    def add_pkg(name: str, version: str = "", sha256: str = "", comment: str = "") -> None:
        nonlocal idx
        key = (name, version)
        if key in seen:
            return
        seen.add(key)
        pid = _spdx_id(name, idx)
        idx += 1
        pkg: dict[str, Any] = {
            "name": name,
            "SPDXID": pid,
            "versionInfo": version or "NOASSERTION",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
        if sha256:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha256}]
        if comment:
            pkg["comment"] = comment
        packages.append(pkg)
        relationships.append(
            {
                "spdxElementId": root_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": pid,
            }
        )

    for comp in report.components:
        add_pkg(comp.name, comp.version, comment=f"ecosystem={comp.ecosystem}; source={comp.source}")
    for imp in report.imports:
        if imp.library not in {"dynamic", "android-dex", "npm"}:
            add_pkg(imp.library, comment=f"import from {report.artifact_type}")
    for emb in report.embedded_artifacts:
        add_pkg(emb.target_name, sha256=emb.sha256, comment=f"embedded {emb.artifact_type}/{emb.architecture}")

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"binscope-{report.target_name}",
        "documentNamespace": f"https://binscope.dev/spdx/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [f"Tool: BinScope-{__version__}"],
        },
        "packages": packages,
        "relationships": relationships,
    }
    return json.dumps(doc, indent=2)
