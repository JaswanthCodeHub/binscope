"""CycloneDX v1.5 SBOM generator backed by reverse-engineered binary evidence."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from binscope import __version__
from binscope.models import ArtifactReport


def render_cyclonedx_sbom(report: ArtifactReport) -> str:
    """Build a CycloneDX 1.5 JSON SBOM from reverse-engineered imports, libraries, and embedded binaries."""
    components: list[dict] = []
    seen_refs: set[str] = set()

    def add_component(name: str, comp_type: str, version: str = "", sha256: str = "", props: dict[str, str] | None = None) -> None:
        key = f"{comp_type}:{name}:{version}"
        if key in seen_refs:
            return
        seen_refs.add(key)
        comp: dict = {
            "type": comp_type,
            "bom-ref": f"pkg-{len(components) + 1}",
            "name": name,
        }
        if version:
            comp["version"] = version
        if sha256:
            comp["hashes"] = [{"alg": "SHA-256", "content": sha256}]
        if props:
            comp["properties"] = [{"name": k, "value": v} for k, v in props.items()]
        components.append(comp)

    # 1. Imported native libraries (PE DLLs, ELF DT_NEEDED, Mach-O dylibs, npm/dex refs)
    for imp in report.imports:
        if imp.library == "npm":
            add_component(imp.symbol, "library", props={"source": "asar:package.json"})
        elif imp.library not in {"dynamic", "android-dex"}:
            add_component(imp.library, "library", props={"source": f"{report.artifact_type}:import"})

    for lib in report.format_details.get("needed_libraries", []):
        add_component(lib, "library", props={"source": "elf:DT_NEEDED"})

    for dylib in report.format_details.get("dylibs", []):
        add_component(dylib, "library", props={"source": "macho:LC_LOAD_DYLIB"})

    # 2. Versioned software components extracted from manifests/resources
    for comp in report.components:
        add_component(
            comp.name,
            "library",
            version=comp.version,
            props={"ecosystem": comp.ecosystem, "source": comp.source, "confidence": str(comp.confidence)},
        )

    # 3. Embedded native artifacts (APK .so, ASAR .node/.dll)
    for emb in report.embedded_artifacts:
        add_component(
            emb.target_name,
            "library",
            sha256=emb.sha256,
            props={"format": emb.artifact_type, "architecture": emb.architecture},
        )
        for sub_comp in emb.components:
            add_component(
                sub_comp.name,
                "library",
                version=sub_comp.version,
                props={"ecosystem": sub_comp.ecosystem, "source": f"embedded:{emb.target_name}"},
            )
        for sub_imp in emb.imports:
            if sub_imp.library not in {"dynamic", "android-dex", "npm"}:
                add_component(sub_imp.library, "library", props={"source": f"embedded:{emb.target_name}"})

    root_version = ""
    if report.artifact_type == "asar":
        root_version = str((report.format_details.get("package_json") or {}).get("version") or "")
    elif report.artifact_type == "apk":
        root_version = str((report.format_details.get("manifest") or {}).get("version_name") or "")

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "BinScope",
                    "name": "binscope",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": report.target_name,
                **({"version": root_version} if root_version else {}),
                "hashes": [{"alg": "SHA-256", "content": report.sha256}],
                "properties": [
                    {"name": "binscope:artifact_type", "value": report.artifact_type},
                    {"name": "binscope:architecture", "value": report.architecture},
                    {"name": "binscope:risk_score", "value": str(report.risk_score)},
                ],
            },
        },
        "components": components,
    }
    return json.dumps(sbom, indent=2)
