"""Pure-Python WebAssembly (.wasm) binary section, import, export, and data-segment parser."""

from __future__ import annotations

import struct
from typing import Any

from binscope.analyzers.indicators import scan_indicators
from binscope.models import ArtifactReport, HardeningSummary, ImportEntry, SectionInfo
from binscope.utils import WASM_MAGIC, safe_slice, shannon_entropy

WASM_SECTION_NAMES: dict[int, str] = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "datacount",
}


def _read_uleb128(data: bytes, pos: int, limit: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    while pos < limit and shift <= 35:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    return None


def _read_wasm_name(data: bytes, pos: int, limit: int) -> tuple[str, int] | None:
    res = _read_uleb128(data, pos, limit)
    if res is None:
        return None
    length, pos = res
    if length < 0 or pos + length > limit:
        return None
    return data[pos : pos + length].decode("utf-8", errors="replace"), pos + length


def analyze_wasm(data: bytes, report: ArtifactReport) -> ArtifactReport:
    """Parse a WebAssembly binary module (sections, WASI/host imports, exports, and data IOCs)."""
    if len(data) < 8 or data[:4] != b"\x00asm":
        report.warnings.append("Invalid WebAssembly magic")
        return report

    version = struct.unpack_from("<I", data, 4)[0]
    if data[:8] != WASM_MAGIC:
        report.warnings.append(f"Unsupported WebAssembly binary version: {version}")
        return report

    report.architecture = "wasm32"
    pos = 8
    total = len(data)
    custom_sections: list[str] = []
    memory_limits: list[dict[str, int | None]] = []
    import_count = 0
    export_count = 0
    seen_ind = set()

    while pos < total:
        sec_id = data[pos]
        pos += 1
        sz_res = _read_uleb128(data, pos, total)
        if sz_res is None:
            report.warnings.append("Malformed WASM section size LEB128")
            break
        sec_size, payload_start = sz_res
        if sec_size < 0 or payload_start + sec_size > total:
            report.warnings.append("Truncated WASM section payload")
            break

        payload_end = payload_start + sec_size
        sec_bytes = safe_slice(data, payload_start, sec_size)
        sec_name = WASM_SECTION_NAMES.get(sec_id, f"unknown_{sec_id}")

        if sec_id == 0:
            nm = _read_wasm_name(data, payload_start, payload_end)
            if nm is not None:
                cname, c_end = nm
                sec_name = f"custom:{cname}"
                custom_sections.append(cname)
                for ind in scan_indicators(data[c_end:payload_end], context_file=sec_name):
                    if ind.key not in seen_ind:
                        seen_ind.add(ind.key)
                        report.indicators.append(ind)

        elif sec_id == 2:  # Import section
            cnt_res = _read_uleb128(data, payload_start, payload_end)
            if cnt_res is not None:
                count, p = cnt_res
                import_count = count
                for _ in range(min(count, 4096)):
                    mod_res = _read_wasm_name(data, p, payload_end)
                    if mod_res is None:
                        break
                    mod_name, p = mod_res
                    field_res = _read_wasm_name(data, p, payload_end)
                    if field_res is None or p >= payload_end:
                        break
                    field_name, p = field_res
                    if p >= payload_end:
                        break
                    kind = data[p]
                    p += 1
                    # Advance past import descriptor
                    if kind == 0:  # func typeidx
                        r = _read_uleb128(data, p, payload_end)
                        if r is None:
                            break
                        p = r[1]
                    elif kind == 1:  # table: elemtype(1) + limits
                        p += 1
                        if p >= payload_end:
                            break
                        has_max = data[p]
                        p += 1
                        r1 = _read_uleb128(data, p, payload_end)
                        if r1 is None:
                            break
                        p = r1[1]
                        if has_max & 1:
                            r2 = _read_uleb128(data, p, payload_end)
                            if r2 is None:
                                break
                            p = r2[1]
                    elif kind == 2:  # memory limits
                        if p >= payload_end:
                            break
                        has_max = data[p]
                        p += 1
                        r1 = _read_uleb128(data, p, payload_end)
                        if r1 is None:
                            break
                        p = r1[1]
                        if has_max & 1:
                            r2 = _read_uleb128(data, p, payload_end)
                            if r2 is None:
                                break
                            p = r2[1]
                    elif kind == 3:  # globaltype: valtype(1) + mut(1)
                        p += 2
                    report.imports.append(ImportEntry(library=mod_name, symbol=field_name))

        elif sec_id == 5:  # Memory section
            cnt_res = _read_uleb128(data, payload_start, payload_end)
            if cnt_res is not None:
                count, p = cnt_res
                for _ in range(min(count, 16)):
                    if p >= payload_end:
                        break
                    flags = data[p]
                    p += 1
                    r1 = _read_uleb128(data, p, payload_end)
                    if r1 is None:
                        break
                    initial, p = r1
                    maximum: int | None = None
                    if flags & 1:
                        r2 = _read_uleb128(data, p, payload_end)
                        if r2 is None:
                            break
                        maximum, p = r2
                    memory_limits.append({"initial_pages": initial, "max_pages": maximum})

        elif sec_id == 7:  # Export section
            cnt_res = _read_uleb128(data, payload_start, payload_end)
            if cnt_res is not None:
                count, p = cnt_res
                export_count = count
                for _ in range(min(count, 4096)):
                    nm_res = _read_wasm_name(data, p, payload_end)
                    if nm_res is None or p >= payload_end:
                        break
                    ename, p = nm_res
                    if p >= payload_end:
                        break
                    p += 1  # export kind
                    idx_res = _read_uleb128(data, p, payload_end)
                    if idx_res is None:
                        break
                    p = idx_res[1]
                    report.exports.append(ename)

        elif sec_id == 11:  # Data section
            for ind in scan_indicators(sec_bytes, context_file="wasm:data"):
                if ind.key not in seen_ind:
                    seen_ind.add(ind.key)
                    report.indicators.append(ind)

        report.sections.append(
            SectionInfo(
                name=sec_name,
                virtual_address=payload_start,
                virtual_size=sec_size,
                raw_offset=payload_start,
                raw_size=sec_size,
                entropy=shannon_entropy(sec_bytes),
                flags=["X"] if sec_id == 10 else ["R"],
                is_executable=(sec_id == 10),
                is_writable=False,
            )
        )
        pos = payload_end

    report.format_details = {
        "wasm_version": version,
        "custom_sections": custom_sections,
        "import_count": import_count,
        "export_count": export_count,
        "memory_limits": memory_limits,
    }
    report.hardening = HardeningSummary(
        notes=[f"WASM sections parsed: {len(report.sections)}, memory blocks: {len(memory_limits)}"],
    )
    return report
