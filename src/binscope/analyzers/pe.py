"""Pure-Python Windows PE/COFF (PE32 / PE32+) binary parser."""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from typing import Any

from binscope.models import ArtifactReport, ComponentEntry, HardeningSummary, ImportEntry, SectionInfo
from binscope.utils import read_cstring, safe_slice, shannon_entropy

PE_MACHINES: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x86_64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
    0x0200: "ia64",
}

PE_SUBSYSTEMS: dict[int, str] = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows CUI",
    5: "OS/2 CUI",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI Application",
    14: "Xbox",
    16: "Windows Boot Application",
}

# IMAGE_OPTIONAL_HEADER.DllCharacteristics
DLL_CHAR_HIGH_ENTROPY_VA = 0x0020
DLL_CHAR_DYNAMIC_BASE = 0x0040
DLL_CHAR_FORCE_INTEGRITY = 0x0080
DLL_CHAR_NX_COMPAT = 0x0100
DLL_CHAR_NO_SEH = 0x0400
DLL_CHAR_APPCONTAINER = 0x1000
DLL_CHAR_GUARD_CF = 0x4000

# IMAGE_SECTION_HEADER.Characteristics
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def _rva_to_offset(rva: int, sections: list[SectionInfo], size_of_headers: int) -> int | None:
    if rva == 0:
        return None
    if rva < size_of_headers:
        return rva
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            offset = (rva - sec.virtual_address) + sec.raw_offset
            return offset
    return None


def _parse_section_flags(characteristics: int) -> tuple[list[str], bool, bool]:
    flags: list[str] = []
    if characteristics & IMAGE_SCN_MEM_READ:
        flags.append("R")
    is_write = bool(characteristics & IMAGE_SCN_MEM_WRITE)
    if is_write:
        flags.append("W")
    is_exec = bool(characteristics & IMAGE_SCN_MEM_EXECUTE)
    if is_exec:
        flags.append("X")
    return flags, is_exec, is_write


def _parse_imports(
    data: bytes,
    import_rva: int,
    sections: list[SectionInfo],
    size_of_headers: int,
    is_pe64: bool,
) -> list[ImportEntry]:
    imports: list[ImportEntry] = []
    desc_off = _rva_to_offset(import_rva, sections, size_of_headers)
    if desc_off is None:
        return imports

    thunk_fmt = "<Q" if is_pe64 else "<I"
    thunk_size = 8 if is_pe64 else 4
    ordinal_flag = 1 << 63 if is_pe64 else 1 << 31
    max_descriptors = 512

    for i in range(max_descriptors):
        off = desc_off + i * 20
        if off + 20 > len(data):
            break
        orig_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, off)
        if orig_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break

        dll_off = _rva_to_offset(name_rva, sections, size_of_headers)
        dll_name = read_cstring(data, dll_off) if dll_off is not None else "<unknown>"

        thunk_rva = orig_thunk if orig_thunk != 0 else first_thunk
        thunk_off = _rva_to_offset(thunk_rva, sections, size_of_headers)
        if thunk_off is None:
            continue

        for j in range(4096):
            t_off = thunk_off + j * thunk_size
            if t_off + thunk_size > len(data):
                break
            thunk_val = struct.unpack_from(thunk_fmt, data, t_off)[0]
            if thunk_val == 0:
                break
            if thunk_val & ordinal_flag:
                ordinal = thunk_val & 0xFFFF
                imports.append(ImportEntry(library=dll_name, symbol=f"Ordinal#{ordinal}", ordinal=ordinal))
            else:
                hint_name_rva = thunk_val & 0x7FFFFFFF
                hn_off = _rva_to_offset(hint_name_rva, sections, size_of_headers)
                if hn_off is None or hn_off + 2 >= len(data):
                    continue
                hint = struct.unpack_from("<H", data, hn_off)[0]
                sym = read_cstring(data, hn_off + 2)
                if sym:
                    imports.append(ImportEntry(library=dll_name, symbol=sym, ordinal=hint))
    return imports


def _parse_exports(
    data: bytes,
    export_rva: int,
    sections: list[SectionInfo],
    size_of_headers: int,
) -> tuple[str | None, list[str]]:
    exp_off = _rva_to_offset(export_rva, sections, size_of_headers)
    if exp_off is None or exp_off + 40 > len(data):
        return None, []
    (
        _chars,
        _ts,
        _maj,
        _min,
        name_rva,
        _base,
        _num_funcs,
        num_names,
        _addr_funcs,
        addr_names_rva,
        _addr_ords,
    ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)

    dll_off = _rva_to_offset(name_rva, sections, size_of_headers)
    export_dll = read_cstring(data, dll_off) if dll_off is not None else None

    names_off = _rva_to_offset(addr_names_rva, sections, size_of_headers)
    if names_off is None:
        return export_dll, []

    exports: list[str] = []
    for i in range(min(num_names, 8192)):
        entry_off = names_off + i * 4
        if entry_off + 4 > len(data):
            break
        sym_rva = struct.unpack_from("<I", data, entry_off)[0]
        sym_off = _rva_to_offset(sym_rva, sections, size_of_headers)
        if sym_off is not None:
            sym = read_cstring(data, sym_off)
            if sym:
                exports.append(sym)
    return export_dll, exports


def _parse_debug_info(
    data: bytes,
    debug_rva: int,
    debug_size: int,
    sections: list[SectionInfo],
    size_of_headers: int,
) -> dict[str, Any]:
    info: dict[str, Any] = {}
    dbg_off = _rva_to_offset(debug_rva, sections, size_of_headers)
    if dbg_off is None or debug_size < 28:
        return info

    count = min(debug_size // 28, 32)
    for i in range(count):
        off = dbg_off + i * 28
        if off + 28 > len(data):
            break
        _chars, _ts, _maj, _min, dbg_type, raw_size, _raw_rva, raw_ptr = struct.unpack_from(
            "<IIHHIIII", data, off
        )
        # IMAGE_DEBUG_TYPE_CODEVIEW == 2
        if dbg_type == 2 and raw_ptr > 0 and raw_size >= 24 and raw_ptr + raw_size <= len(data):
            cv_data = data[raw_ptr : raw_ptr + raw_size]
            if cv_data[:4] == b"RSDS":
                d1, d2, d3 = struct.unpack_from("<IHH", cv_data, 4)
                d4 = cv_data[12:20].hex().upper()
                age = struct.unpack_from("<I", cv_data, 20)[0]
                pdb_path = read_cstring(cv_data, 24, max_len=260)
                info["pdb_path"] = pdb_path
                info["pdb_guid"] = f"{d1:08X}{d2:04X}{d3:04X}{d4}-{age}"
                break
    return info


def _parse_clr_info(
    data: bytes,
    clr_rva: int,
    sections: list[SectionInfo],
    size_of_headers: int,
) -> dict[str, Any]:
    clr_off = _rva_to_offset(clr_rva, sections, size_of_headers)
    if clr_off is None or clr_off + 72 > len(data):
        return {}
    cb, maj_rt, min_rt, meta_rva, meta_size, flags = struct.unpack_from("<IHHIII", data, clr_off)
    if cb < 72:
        return {}
    result: dict[str, Any] = {
        "is_dotnet": True,
        "clr_runtime_version": f"{maj_rt}.{min_rt}",
        "clr_flags": hex(flags),
    }
    meta_off = _rva_to_offset(meta_rva, sections, size_of_headers)
    if meta_off is not None and meta_off + 16 <= len(data) and data[meta_off : meta_off + 4] == b"BSJB":
        ver_len = struct.unpack_from("<I", data, meta_off + 12)[0]
        if 0 < ver_len <= 128 and meta_off + 16 + ver_len <= len(data):
            result["metadata_version"] = (
                data[meta_off + 16 : meta_off + 16 + ver_len].rstrip(b"\x00").decode("utf-8", errors="replace")
            )
    return result


def _parse_pe_version_info(
    data: bytes,
    rsrc_rva: int,
    sections: list[SectionInfo],
    size_of_headers: int,
) -> dict[str, str]:
    """Walk PE RT_VERSION (16) resource directory and extract UTF-16LE StringFileInfo metadata."""
    rsrc_off = _rva_to_offset(rsrc_rva, sections, size_of_headers)
    if rsrc_off is None or rsrc_off + 16 > len(data):
        return {}

    def walk_dir(dir_off: int) -> list[tuple[int, int, bool]]:
        if dir_off < 0 or dir_off + 16 > len(data):
            return []
        _chars, _ts, _maj, _min, named_cnt, id_cnt = struct.unpack_from("<IIHHHH", data, dir_off)
        total = min(named_cnt + id_cnt, 128)
        entries: list[tuple[int, int, bool]] = []
        for idx in range(total):
            e_off = dir_off + 16 + idx * 8
            if e_off + 8 > len(data):
                break
            name_or_id, offset_to_data = struct.unpack_from("<II", data, e_off)
            is_dir = bool(offset_to_data & 0x80000000)
            rel_off = offset_to_data & 0x7FFFFFFF
            entries.append((name_or_id, rel_off, is_dir))
        return entries

    # Level 1: Type == 16 (RT_VERSION)
    ver_data_rva = None
    ver_data_size = 0
    for type_id, rel_l2, is_dir in walk_dir(rsrc_off):
        if type_id == 16 and is_dir:
            for _name_id, rel_l3, is_dir2 in walk_dir(rsrc_off + rel_l2):
                if is_dir2:
                    for _lang_id, rel_leaf, is_dir3 in walk_dir(rsrc_off + rel_l3):
                        if not is_dir3 and rsrc_off + rel_leaf + 16 <= len(data):
                            ver_data_rva, ver_data_size, _cp, _res = struct.unpack_from(
                                "<IIII", data, rsrc_off + rel_leaf
                            )
                            break
                if ver_data_rva:
                    break
        if ver_data_rva:
            break

    if not ver_data_rva or ver_data_size <= 0 or ver_data_size > 128 * 1024:
        return {}
    blob_off = _rva_to_offset(ver_data_rva, sections, size_of_headers)
    if blob_off is None:
        return {}
    blob = safe_slice(data, blob_off, ver_data_size)
    if not blob:
        return {}

    # Extract standard StringTable keys from UTF-16LE VersionInfo resource safely.
    text = blob.decode("utf-16-le", errors="ignore")
    out: dict[str, str] = {}
    for key in ("ProductName", "ProductVersion", "FileVersion", "CompanyName", "OriginalFilename", "FileDescription"):
        marker = f"{key}\x00"
        pos = text.find(marker)
        if pos == -1:
            continue
        val_start = pos + len(marker)
        while val_start < len(text) and text[val_start] == "\x00":
            val_start += 1
        val_end = text.find("\x00", val_start)
        if val_end == -1:
            val_end = min(len(text), val_start + 128)
        val = text[val_start:val_end].strip()
        if val and all(ord(ch) >= 32 for ch in val[:40]):
            out[key] = val[:128]
    return out


def analyze_pe(data: bytes, report: ArtifactReport) -> ArtifactReport:
    """Populate ArtifactReport by parsing PE headers, sections, directories, and hardening."""
    if len(data) < 64 or data[:2] != b"MZ":
        report.warnings.append("Invalid DOS header")
        return report

    lfanew = struct.unpack_from("<I", data, 60)[0]
    if lfanew < 64 or lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\x00\x00":
        report.warnings.append("Invalid or out-of-bounds PE signature")
        return report

    coff_off = lfanew + 4
    machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    report.architecture = PE_MACHINES.get(machine, f"unknown(0x{machine:04x})")
    is_dll = bool(characteristics & 0x2000)

    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        report.warnings.append("Truncated PE optional header")
        return report

    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        report.warnings.append(f"Unsupported PE optional magic: 0x{magic:04x}")
        return report

    if is_pe64 and opt_off + 112 > len(data):
        report.warnings.append("Truncated PE32+ optional header")
        return report
    if not is_pe64 and opt_off + 96 > len(data):
        report.warnings.append("Truncated PE32 optional header")
        return report

    entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]

    if is_pe64:
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96

    data_dirs: list[tuple[int, int]] = []
    for idx in range(min(num_rva_and_sizes, 16)):
        entry = dd_off + idx * 8
        if entry + 8 <= len(data):
            data_dirs.append(struct.unpack_from("<II", data, entry))
        else:
            data_dirs.append((0, 0))

    sec_table_off = opt_off + opt_size
    for i in range(min(num_sections, 96)):
        s_off = sec_table_off + i * 40
        if s_off + 40 > len(data):
            break
        raw_name = data[s_off : s_off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr, _reloc, _lnum, _nreloc, _nln, sec_chars = struct.unpack_from(
            "<IIIIIIHHI", data, s_off + 8
        )
        sec_bytes = safe_slice(data, raw_ptr, raw_size)
        flags, is_exec, is_write = _parse_section_flags(sec_chars)
        report.sections.append(
            SectionInfo(
                name=raw_name or f"section_{i}",
                virtual_address=vaddr,
                virtual_size=vsize,
                raw_offset=raw_ptr,
                raw_size=raw_size,
                entropy=shannon_entropy(sec_bytes),
                flags=flags,
                is_executable=is_exec,
                is_writable=is_write,
            )
        )

    # Parse key data directories: Export(0), Import(1), Security(4), Debug(6), CLR(14)
    if len(data_dirs) > 1 and data_dirs[1][0] > 0:
        report.imports = _parse_imports(data, data_dirs[1][0], report.sections, size_of_headers, is_pe64)

    export_dll = None
    if len(data_dirs) > 0 and data_dirs[0][0] > 0:
        export_dll, report.exports = _parse_exports(data, data_dirs[0][0], report.sections, size_of_headers)

    # IMAGE_DIRECTORY_ENTRY_SECURITY uses raw file offset (not RVA).
    sec_off, sec_size = data_dirs[4] if len(data_dirs) > 4 else (0, 0)
    is_signed = False
    cert_info: dict[str, Any] = {}
    if sec_off > 0 and sec_size >= 8 and sec_off + 8 <= len(data):
        win_len, win_rev, win_type = struct.unpack_from("<IHH", data, sec_off)
        if win_len > 8:
            is_signed = True
            cert_info = {
                "offset": sec_off,
                "size": win_len,
                "revision": hex(win_rev),
                "cert_type": win_type,
            }

    debug_info: dict[str, Any] = {}
    if len(data_dirs) > 6 and data_dirs[6][0] > 0:
        debug_info = _parse_debug_info(data, data_dirs[6][0], data_dirs[6][1], report.sections, size_of_headers)

    clr_info: dict[str, Any] = {}
    if len(data_dirs) > 14 and data_dirs[14][0] > 0:
        clr_info = _parse_clr_info(data, data_dirs[14][0], report.sections, size_of_headers)

    version_info: dict[str, str] = {}
    if len(data_dirs) > 2 and data_dirs[2][0] > 0:
        version_info = _parse_pe_version_info(data, data_dirs[2][0], report.sections, size_of_headers)
        prod_name = version_info.get("ProductName") or version_info.get("OriginalFilename")
        prod_ver = version_info.get("ProductVersion") or version_info.get("FileVersion")
        if prod_name and prod_ver:
            clean_ver = prod_ver.split()[0].strip(",")
            report.components.append(
                ComponentEntry(
                    name=prod_name,
                    version=clean_ver,
                    ecosystem="windows-pe",
                    source="PE:VS_VERSION_INFO",
                    confidence=0.85,
                    purl=f"pkg:generic/{prod_name.lower().replace(' ', '-')}@{clean_ver}",
                )
            )

    try:
        compile_dt = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        compile_dt = str(timestamp)

    compiler_hints: list[str] = []
    dos_stub = data[64:lfanew] if lfanew > 64 else b""
    if b"Rich" in dos_stub:
        compiler_hints.append("MSVC Rich Header")
    if clr_info.get("is_dotnet"):
        compiler_hints.append(".NET CLR")
    if b"Go build" in data[: min(len(data), 1024 * 1024)]:
        compiler_hints.append("Go toolchain")
    if b"rustc" in data[: min(len(data), 1024 * 1024)]:
        compiler_hints.append("Rust (rustc)")

    report.format_details = {
        "pe_format": "PE32+" if is_pe64 else "PE32",
        "is_dll": is_dll,
        "subsystem": PE_SUBSYSTEMS.get(subsystem, f"Unknown({subsystem})"),
        "image_base": hex(image_base),
        "entry_point_rva": hex(entry_point_rva),
        "compile_timestamp": compile_dt,
        "export_dll_name": export_dll,
        "authenticode": cert_info,
        **({"compiler_hints": compiler_hints} if compiler_hints else {}),
        **({"version_info": version_info} if version_info else {}),
        **debug_info,
        **clr_info,
    }

    has_aslr = bool(dll_chars & DLL_CHAR_DYNAMIC_BASE)
    has_high_entropy = bool(dll_chars & DLL_CHAR_HIGH_ENTROPY_VA) if is_pe64 else None
    has_nx = bool(dll_chars & DLL_CHAR_NX_COMPAT)
    has_cfg = bool(dll_chars & DLL_CHAR_GUARD_CF)

    notes: list[str] = []
    if is_pe64 and has_aslr and not has_high_entropy:
        notes.append("PE32+ has ASLR enabled without HIGH_ENTROPY_VA")
    if dll_chars & DLL_CHAR_FORCE_INTEGRITY:
        notes.append("FORCE_INTEGRITY flag set")
    if clr_info.get("is_dotnet"):
        notes.append("Managed .NET assembly detected")

    report.hardening = HardeningSummary(
        aslr=has_aslr,
        dep_nx=has_nx,
        pie=has_aslr,
        relro=None,
        stack_canary=None,
        cfg=has_cfg,
        signed=is_signed,
        notes=notes,
    )
    return report
