"""Java JAR/WAR archive analyzer: MANIFEST.MF, Maven pom.properties, signatures, and risky gadgets."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from typing import Callable

from binscope.analyzers.indicators import scan_indicators
from binscope.models import ArtifactReport, ComponentEntry, HardeningSummary, ImportEntry
from binscope.safety import (
    ArchiveBudget,
    check_zip_member_metadata,
    is_unsafe_archive_path,
    is_zip_symlink,
    read_zip_member_safely,
)

JAVA_GADGET_MARKERS: list[tuple[str, bytes, str]] = [
    ("Runtime.exec", b"java/lang/Runtime", "Java Runtime OS execution"),
    ("ProcessBuilder", b"java/lang/ProcessBuilder", "Java ProcessBuilder execution"),
    ("ObjectInputStream", b"java/io/ObjectInputStream", "Java deserialization sink"),
    ("InitialContext.lookup", b"javax/naming/InitialContext", "JNDI lookup (potential injection sink)"),
    ("ScriptEngineManager", b"javax/script/ScriptEngineManager", "Dynamic scripting engine execution"),
    ("URLClassLoader", b"java/net/URLClassLoader", "Dynamic remote/local JAR class loading"),
]


def _parse_manifest_mf(raw_text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    last_key = ""
    for line in raw_text.splitlines():
        if line.startswith(" ") and last_key:
            fields[last_key] = fields[last_key] + line[1:]
        elif ":" in line:
            k, v = line.split(":", 1)
            last_key = k.strip()
            fields[last_key] = v.strip()
    return fields


def _parse_pom_properties(raw_text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def analyze_jar(
    data: bytes,
    report: ArtifactReport,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
    budget: ArchiveBudget | None = None,
) -> ArtifactReport:
    """Analyze a JAR/WAR archive for Maven components, signatures, native libs, and Java APIs."""
    active_budget = budget or ArchiveBudget()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, ValueError, OSError) as exc:
        report.warnings.append(f"Corrupt JAR container: {exc}")
        return report

    report.architecture = "jvm"
    with zf:
        infos = zf.infolist()
        names = [info.filename for info in infos]
        manifest_meta: dict[str, str] = {}
        sf_files: list[str] = []
        sig_blocks: list[str] = []
        java_apis: set[str] = set()
        seen_ind = set()

        for info in infos:
            fname = info.filename
            unsafe_reason = is_unsafe_archive_path(fname)
            if unsafe_reason:
                active_budget.record_event("ARCHIVE-PATH-TRAVERSAL", fname, unsafe_reason)
                continue
            if is_zip_symlink(info):
                active_budget.record_event("ARCHIVE-SYMLINK-ENTRY", fname, "ZIP entry is a symbolic link")
                continue
            if fname.endswith("/"):
                continue

            if not check_zip_member_metadata(info, active_budget):
                continue

            upper = fname.upper()
            if upper == "META-INF/MANIFEST.MF":
                raw_mf = read_zip_member_safely(zf, info, active_budget)
                if raw_mf is not None:
                    manifest_meta = _parse_manifest_mf(raw_mf.decode("utf-8", errors="replace"))
            elif upper.startswith("META-INF/") and upper.endswith(".SF"):
                sf_files.append(fname)
            elif upper.startswith("META-INF/") and upper.endswith((".RSA", ".DSA", ".EC")):
                sig_blocks.append(fname)
            elif fname.startswith("META-INF/maven/") and fname.endswith("/pom.properties"):
                raw_pom = read_zip_member_safely(zf, info, active_budget)
                if raw_pom is not None:
                    props = _parse_pom_properties(raw_pom.decode("utf-8", errors="replace"))
                    gid = props.get("groupId", "")
                    aid = props.get("artifactId", "")
                    ver = props.get("version", "")
                    if aid and ver:
                        comp_name = f"{gid}:{aid}" if gid else aid
                        report.components.append(
                            ComponentEntry(
                                name=comp_name,
                                version=ver,
                                ecosystem="maven",
                                source=fname,
                                confidence=0.95,
                            )
                        )
                        report.imports.append(ImportEntry(library="maven", symbol=f"{comp_name}@{ver}"))
            elif fname.endswith(".class"):
                cls_bytes = read_zip_member_safely(zf, info, active_budget)
                if cls_bytes is None:
                    continue
                for api_name, marker, _desc in JAVA_GADGET_MARKERS:
                    if marker in cls_bytes and api_name not in java_apis:
                        java_apis.add(api_name)
                        report.imports.append(ImportEntry(library="jvm", symbol=api_name))
                for ind in scan_indicators(cls_bytes, context_file=fname):
                    if ind.key not in seen_ind:
                        seen_ind.add(ind.key)
                        report.indicators.append(ind)
            elif fname.endswith((".so", ".dll", ".pyd", ".dylib", ".exe")) and len(report.embedded_artifacts) < 16:
                member_bytes = read_zip_member_safely(zf, info, active_budget)
                if member_bytes is not None and nested_analyzer is not None:
                    report.embedded_artifacts.append(nested_analyzer(member_bytes, fname))

        # Fallback component from MANIFEST.MF if pom.properties absent
        if not report.components and (manifest_meta.get("Implementation-Title") or manifest_meta.get("Bundle-SymbolicName")):
            cname = manifest_meta.get("Bundle-SymbolicName") or manifest_meta.get("Implementation-Title") or ""
            cver = manifest_meta.get("Implementation-Version") or manifest_meta.get("Bundle-Version") or ""
            if cname and cver:
                report.components.append(
                    ComponentEntry(
                        name=cname,
                        version=cver,
                        ecosystem="maven",
                        source="META-INF/MANIFEST.MF",
                        confidence=0.75,
                    )
                )

        is_signed = bool(sf_files and sig_blocks)
        report.format_details = {
            "file_count": len(names),
            "file_paths": names[:500],
            "manifest": manifest_meta,
            "jar_signature_files": sf_files,
            "jar_signature_blocks": sig_blocks,
            "java_api_markers": sorted(java_apis),
            "safety_events": active_budget.safety_events,
        }
        report.hardening = HardeningSummary(
            signed=is_signed,
            notes=[f"JAR signature blocks: {len(sig_blocks)}, SF manifests: {len(sf_files)}"],
        )
    return report
