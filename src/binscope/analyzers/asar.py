"""Electron ASAR archive parser and JavaScript/Electron capability scanner."""

from __future__ import annotations

import json
import re
import struct
from typing import Any, Callable

from binscope.analyzers.indicators import scan_text_indicators
from binscope.models import ArtifactReport, HardeningSummary, ImportEntry, SectionInfo
from binscope.utils import safe_slice, shannon_entropy

MAX_ASAR_FILES = 10000
MAX_SCRIPT_SCAN_BYTES = 2 * 1024 * 1024

JS_CAPABILITY_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("child_process", re.compile(r"""(?:require|from)\s*\(?['"](?:node:)?child_process['"]\)?"""), "Node child_process execution module"),
    ("eval_or_function", re.compile(r"""\b(?:eval\s*\(|new\s+Function\s*\()"""), "Dynamic JS code evaluation (eval / new Function)"),
    ("electron_node_integration", re.compile(r"""nodeIntegration\s*:\s*true"""), "Electron BrowserWindow nodeIntegration enabled"),
    ("electron_context_isolation_off", re.compile(r"""contextIsolation\s*:\s*false"""), "Electron BrowserWindow contextIsolation disabled"),
    ("electron_web_security_off", re.compile(r"""webSecurity\s*:\s*false"""), "Electron BrowserWindow webSecurity disabled"),
    ("electron_shell_open_external", re.compile(r"""shell\.openExternal\s*\("""), "Electron shell.openExternal invocation"),
    ("dynamic_require", re.compile(r"""\brequire\s*\(\s*[^'"\)\s]"""), "Dynamic runtime require() target"),
    ("vm_execution", re.compile(r"""(?:require|from)\s*\(?['"](?:node:)?vm['"]\)?"""), "Node vm dynamic code execution module"),
]


def _walk_asar_tree(
    node: dict[str, Any],
    prefix: str,
    entries: list[dict[str, Any]],
) -> None:
    if len(entries) >= MAX_ASAR_FILES:
        return
    files_map = node.get("files")
    if not isinstance(files_map, dict):
        return
    for name, meta in files_map.items():
        if not isinstance(meta, dict):
            continue
        rel_path = f"{prefix}/{name}" if prefix else name
        if "files" in meta:
            _walk_asar_tree(meta, rel_path, entries)
        else:
            offset_raw = meta.get("offset")
            size_raw = meta.get("size", 0)
            try:
                offset_val = int(offset_raw) if offset_raw is not None else -1
                size_val = int(size_raw)
            except (TypeError, ValueError):
                offset_val = -1
                size_val = 0
            entries.append(
                {
                    "path": rel_path,
                    "offset": offset_val,
                    "size": size_val,
                    "unpacked": bool(meta.get("unpacked", False)),
                    "integrity": meta.get("integrity"),
                }
            )
            if len(entries) >= MAX_ASAR_FILES:
                return


def analyze_asar(
    data: bytes,
    report: ArtifactReport,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
) -> ArtifactReport:
    """Parse an Electron ASAR archive and audit its JS bundles, manifests, and native addons."""
    if len(data) < 16:
        report.warnings.append("Truncated ASAR header")
        return report

    try:
        header_size_pickle, header_bytes_len = struct.unpack_from("<II", data, 0)
        _str_pickle_size, json_len = struct.unpack_from("<II", data, 8)
    except struct.error:
        report.warnings.append("Malformed ASAR pickle header")
        return report

    if header_size_pickle != 4 or 16 + json_len > len(data):
        report.warnings.append("Invalid ASAR header lengths")
        return report

    try:
        header_obj = json.loads(data[16 : 16 + json_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        report.warnings.append(f"Invalid ASAR JSON index: {exc}")
        return report

    payload_base = 8 + header_bytes_len
    report.architecture = "javascript/electron"

    entries: list[dict[str, Any]] = []
    _walk_asar_tree(header_obj, "", entries)

    package_meta: dict[str, Any] = {}
    js_capabilities: list[dict[str, Any]] = []
    native_addons: list[str] = []
    seen_indicators = set()

    for entry in entries:
        rel_path = entry["path"]
        size = entry["size"]
        offset = entry["offset"]
        if entry["unpacked"] or offset < 0 or size <= 0:
            continue

        abs_off = payload_base + offset
        blob = safe_slice(data, abs_off, min(size, MAX_SCRIPT_SCAN_BYTES))
        if not blob:
            continue

        lower = rel_path.lower()
        if lower == "package.json":
            try:
                pkg = json.loads(blob.decode("utf-8", errors="replace"))
                if isinstance(pkg, dict):
                    package_meta = {
                        "name": pkg.get("name"),
                        "version": pkg.get("version"),
                        "main": pkg.get("main"),
                        "dependencies": sorted(list((pkg.get("dependencies") or {}).keys())),
                        "scripts": list((pkg.get("scripts") or {}).keys()),
                    }
                    for dep in package_meta["dependencies"]:
                        report.imports.append(ImportEntry(library="npm", symbol=dep))
            except json.JSONDecodeError:
                report.warnings.append("Failed to parse root package.json in ASAR")

        if lower.endswith((".js", ".mjs", ".cjs", ".ts", ".json")):
            text = blob.decode("utf-8", errors="replace")
            for ind in scan_text_indicators(text, context_file=rel_path):
                if ind.key not in seen_indicators:
                    seen_indicators.add(ind.key)
                    report.indicators.append(ind)

            if not lower.endswith(".json"):
                for cap_id, pat, desc in JS_CAPABILITY_PATTERNS:
                    match = pat.search(text)
                    if match:
                        js_capabilities.append(
                            {
                                "capability": cap_id,
                                "file": rel_path,
                                "offset": abs_off + match.start(),
                                "detail": desc,
                            }
                        )

        elif lower.endswith((".node", ".dll", ".so", ".dylib", ".exe")) and size <= 12 * 1024 * 1024:
            native_addons.append(rel_path)
            if nested_analyzer is not None and len(report.embedded_artifacts) < 12:
                full_blob = safe_slice(data, abs_off, size)
                if full_blob:
                    report.embedded_artifacts.append(nested_analyzer(full_blob, rel_path))

    report.sections.append(
        SectionInfo(
            name="asar_header",
            virtual_address=0,
            virtual_size=json_len,
            raw_offset=16,
            raw_size=json_len,
            entropy=shannon_entropy(data[16 : 16 + json_len]),
            flags=["R"],
        )
    )
    report.sections.append(
        SectionInfo(
            name="asar_payload",
            virtual_address=0,
            virtual_size=max(0, len(data) - payload_base),
            raw_offset=payload_base,
            raw_size=max(0, len(data) - payload_base),
            entropy=shannon_entropy(data[payload_base : payload_base + min(len(data), 1024 * 1024)]),
            flags=["R"],
        )
    )

    has_integrity = any(bool(e.get("integrity")) for e in entries)
    report.format_details = {
        "file_count": len(entries),
        "file_paths": [e["path"] for e in entries[:500]],
        "package_json": package_meta,
        "native_addons": native_addons,
        "js_capabilities": js_capabilities,
        "unpacked_count": sum(1 for e in entries if e["unpacked"]),
    }

    report.hardening = HardeningSummary(
        signed=has_integrity if entries else None,
        notes=["ASAR entry integrity hashes present" if has_integrity else "No ASAR entry integrity hashes"],
    )
    return report
