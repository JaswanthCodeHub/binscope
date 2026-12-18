"""Pure-Python Linux/Android ELF (ELF32 / ELF64) binary parser."""

from __future__ import annotations

import re
import struct
from typing import Any

from binscope.models import ArtifactReport, ComponentEntry, HardeningSummary, ImportEntry, SectionInfo
from binscope.utils import read_cstring, safe_slice, shannon_entropy

ELF_MACHINES: dict[int, str] = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "arm64",
    243: "riscv",
}

ELF_TYPES: dict[int, str] = {
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable)",
    3: "ET_DYN (Shared Object / PIE)",
    4: "ET_CORE (Core Dump)",
}

# Program Header types
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

# Program Header flags
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# Section types & flags
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

# Dynamic tags
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SONAME = 14
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000


def _vaddr_to_offset(vaddr: int, load_segments: list[tuple[int, int, int]]) -> int | None:
    for p_vaddr, p_offset, p_filesz in load_segments:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return (vaddr - p_vaddr) + p_offset
    return None


def analyze_elf(data: bytes, report: ArtifactReport) -> ArtifactReport:
    """Populate ArtifactReport by parsing ELF headers, segments, dynamic table, and symbols."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        report.warnings.append("Invalid ELF magic")
        return report

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        report.warnings.append("Unsupported ELF class or endianness")
        return report

    is_64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"

    if is_64 and len(data) < 64:
        report.warnings.append("Truncated ELF64 header")
        return report

    if is_64:
        e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{end}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{end}HHIIIIIHHHHHH", data, 16
        )

    report.architecture = ELF_MACHINES.get(e_machine, f"unknown({e_machine})")

    # Parse Program Headers
    load_segments: list[tuple[int, int, int]] = []
    pt_dynamic_range: tuple[int, int] | None = None
    interp_path: str | None = None
    gnu_stack_flags: int | None = None
    has_relro = False
    rwx_segments: list[str] = []

    for i in range(min(e_phnum, 128)):
        off = e_phoff + i * e_phentsize
        if off < 0 or e_phentsize < (56 if is_64 else 32) or off + e_phentsize > len(data):
            break
        if is_64:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
                f"{end}IIQQQQQQ", data, off
            )
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(
                f"{end}IIIIIIII", data, off
            )

        if p_type == PT_LOAD:
            load_segments.append((p_vaddr, p_offset, p_filesz))
            if (p_flags & PF_W) and (p_flags & PF_X):
                rwx_segments.append(hex(p_vaddr))
        elif p_type == PT_DYNAMIC:
            pt_dynamic_range = (p_offset, p_filesz)
        elif p_type == PT_INTERP and p_filesz > 0:
            interp_path = safe_slice(data, p_offset, p_filesz).rstrip(b"\x00").decode("utf-8", errors="replace")
        elif p_type == PT_GNU_STACK:
            gnu_stack_flags = p_flags
        elif p_type == PT_GNU_RELRO:
            has_relro = True

    # Parse Section Headers
    raw_sections: list[dict[str, Any]] = []
    for i in range(min(e_shnum, 256)):
        off = e_shoff + i * e_shentsize
        if off < 0 or e_shentsize < (64 if is_64 else 40) or off + e_shentsize > len(data):
            break
        if is_64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = struct.unpack_from(
                f"{end}IIQQQQIIQQ", data, off
            )
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = struct.unpack_from(
                f"{end}IIIIIIIIII", data, off
            )
        raw_sections.append(
            {
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )

    shstrtab = b""
    if 0 <= e_shstrndx < len(raw_sections):
        st = raw_sections[e_shstrndx]
        shstrtab = safe_slice(data, st["offset"], st["size"])

    for idx, sec in enumerate(raw_sections):
        sec_name = read_cstring(shstrtab, sec["name_off"]) if shstrtab else f"section_{idx}"
        sec["name"] = sec_name or f"section_{idx}"
        sec_bytes = safe_slice(data, sec["offset"], sec["size"]) if sec["type"] != 8 else b""  # skip SHT_NOBITS
        flags: list[str] = []
        if sec["flags"] & SHF_ALLOC:
            flags.append("A")
        is_w = bool(sec["flags"] & SHF_WRITE)
        if is_w:
            flags.append("W")
        is_x = bool(sec["flags"] & SHF_EXECINSTR)
        if is_x:
            flags.append("X")
        report.sections.append(
            SectionInfo(
                name=sec["name"],
                virtual_address=sec["addr"],
                virtual_size=sec["size"],
                raw_offset=sec["offset"],
                raw_size=sec["size"],
                entropy=shannon_entropy(sec_bytes),
                flags=flags,
                is_executable=is_x,
                is_writable=is_w,
            )
        )

    # Locate dynamic string table (.dynstr) and dynamic entries
    dynstr_data = b""
    dyn_range = pt_dynamic_range
    for sec in raw_sections:
        if sec["name"] == ".dynstr" and sec["type"] == SHT_STRTAB:
            dynstr_data = safe_slice(data, sec["offset"], sec["size"])
        if sec["type"] == SHT_DYNAMIC and dyn_range is None:
            dyn_range = (sec["offset"], sec["size"])

    dyn_entries: list[tuple[int, int]] = []
    if dyn_range is not None:
        d_off, d_size = dyn_range
        step = 16 if is_64 else 8
        fmt = f"{end}qQ" if is_64 else f"{end}iI"
        for i in range(min(d_size // step, 512)):
            pos = d_off + i * step
            if pos + step > len(data):
                break
            d_tag, d_val = struct.unpack_from(fmt, data, pos)
            if d_tag == DT_NULL:
                break
            dyn_entries.append((d_tag, d_val))

    if not dynstr_data:
        for d_tag, d_val in dyn_entries:
            if d_tag == DT_STRTAB:
                str_off = _vaddr_to_offset(d_val, load_segments)
                if str_off is not None:
                    dynstr_data = data[str_off : min(len(data), str_off + 256 * 1024)]
                break

    needed_libs: list[str] = []
    rpaths: list[str] = []
    soname: str | None = None
    bind_now = False
    has_df1_pie = False

    for d_tag, d_val in dyn_entries:
        if d_tag == DT_NEEDED and dynstr_data:
            lib = read_cstring(dynstr_data, d_val)
            if lib:
                needed_libs.append(lib)
        elif d_tag in (DT_RPATH, DT_RUNPATH) and dynstr_data:
            rp = read_cstring(dynstr_data, d_val)
            if rp:
                rpaths.append(rp)
        elif d_tag == DT_SONAME and dynstr_data:
            soname = read_cstring(dynstr_data, d_val)
        elif d_tag == DT_BIND_NOW:
            bind_now = True
        elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
            bind_now = True
        elif d_tag == DT_FLAGS_1:
            if d_val & DF_1_NOW:
                bind_now = True
            if d_val & DF_1_PIE:
                has_df1_pie = True

    # Parse dynamic symbols (.dynsym) and optional .symtab
    imported_syms: list[str] = []
    exported_syms: list[str] = []
    all_sym_names: set[str] = set()

    for sec in raw_sections:
        if sec["type"] not in (SHT_DYNSYM, SHT_SYMTAB):
            continue
        link_idx = sec["link"]
        if not (0 <= link_idx < len(raw_sections)):
            continue
        str_sec = raw_sections[link_idx]
        sym_strtab = safe_slice(data, str_sec["offset"], str_sec["size"])
        entsize = sec["entsize"] or (24 if is_64 else 16)
        count = min(sec["size"] // entsize, 16384)
        for i in range(count):
            s_off = sec["offset"] + i * entsize
            if s_off + entsize > len(data):
                break
            if is_64:
                st_name, st_info, _other, st_shndx, _val, _size = struct.unpack_from(f"{end}IBBHQQ", data, s_off)
            else:
                st_name, _val, _size, st_info, _other, st_shndx = struct.unpack_from(f"{end}IIIBBH", data, s_off)
            sym_name = read_cstring(sym_strtab, st_name)
            if not sym_name:
                continue
            all_sym_names.add(sym_name)
            if sec["type"] == SHT_DYNSYM:
                bind = st_info >> 4
                if st_shndx == 0:
                    imported_syms.append(sym_name)
                elif bind in (1, 2):  # STB_GLOBAL or STB_WEAK
                    exported_syms.append(sym_name)

    # Record needed libs even if binary uses minimal symbols, plus symbol imports
    seen_imports: set[tuple[str, str]] = set()
    for sym in imported_syms:
        lib_label = needed_libs[0] if len(needed_libs) == 1 else "dynamic"
        if (lib_label, sym) not in seen_imports:
            seen_imports.add((lib_label, sym))
            report.imports.append(ImportEntry(library=lib_label, symbol=sym))

    # Also ensure every DT_NEEDED library appears as a dependency reference when no symbols map directly
    present_libs = {imp.library for imp in report.imports}
    for lib in needed_libs:
        if lib not in present_libs:
            report.imports.append(ImportEntry(library=lib, symbol="<DT_NEEDED>"))
        m = re.match(r"^([A-Za-z0-9_+.-]+)\.so\.(\d+(?:\.\d+)*)$", lib)
        if m:
            report.components.append(
                ComponentEntry(
                    name=m.group(1),
                    version=m.group(2),
                    ecosystem="elf-so",
                    source="ELF:DT_NEEDED",
                    confidence=0.65,
                    purl=f"pkg:generic/{m.group(1)}@{m.group(2)}",
                )
            )

    if soname:
        m_so = re.match(r"^([A-Za-z0-9_+.-]+)\.so\.(\d+(?:\.\d+)*)$", soname)
        if m_so:
            report.components.append(
                ComponentEntry(
                    name=m_so.group(1),
                    version=m_so.group(2),
                    ecosystem="elf-so",
                    source="ELF:DT_SONAME",
                    confidence=0.75,
                    purl=f"pkg:generic/{m_so.group(1)}@{m_so.group(2)}",
                )
            )

    report.exports = sorted(set(exported_syms))

    # Extract ELF Build-ID (.note.gnu.build-id / SHT_NOTE), compiler .comment, and DWARF sections
    build_id = ""
    compilers: list[str] = []
    dwarf_sections: list[str] = []
    for sec in raw_sections:
        sname = sec["name"]
        if sname.startswith((".debug_", ".zdebug_")):
            dwarf_sections.append(sname)
        elif sname == ".comment" and sec["size"] > 0:
            raw_cmt = safe_slice(data, sec["offset"], min(sec["size"], 8192))
            for part in raw_cmt.split(b"\x00"):
                txt = part.decode("utf-8", errors="replace").strip()
                if txt and len(compilers) < 12 and txt not in compilers:
                    compilers.append(txt[:160])
        elif sname == ".note.gnu.build-id" or sec["type"] == 7:
            note_bytes = safe_slice(data, sec["offset"], min(sec["size"], 4096))
            if len(note_bytes) >= 12:
                namesz, descsz, ntype = struct.unpack_from(f"{end}III", note_bytes, 0)
                name_end = 12 + ((namesz + 3) & ~3)
                if ntype == 3 and namesz <= 64 and name_end + descsz <= len(note_bytes):
                    note_name = note_bytes[12 : 12 + namesz].rstrip(b"\x00")
                    if note_name == b"GNU":
                        build_id = note_bytes[name_end : name_end + descsz].hex()

    is_pie = (e_type == 3) and (bool(interp_path) or has_df1_pie or e_entry != 0)
    dep_nx = None if gnu_stack_flags is None else not bool(gnu_stack_flags & PF_X)
    relro_mode = "full" if (has_relro and bind_now) else ("partial" if has_relro else "none")
    has_canary = ("__stack_chk_fail" in all_sym_names) or ("__stack_chk_guard" in all_sym_names)
    has_fortify = any(sym.endswith("_chk") for sym in all_sym_names)

    notes: list[str] = []
    if has_fortify:
        notes.append("FORTIFY_SOURCE *_chk symbols observed")
    if rwx_segments:
        notes.append(f"Writable + executable PT_LOAD segments at: {', '.join(rwx_segments)}")
    if rpaths:
        notes.append(f"RPATH/RUNPATH set: {', '.join(rpaths)}")
    if dwarf_sections:
        notes.append(f"DWARF debug symbols present ({len(dwarf_sections)} section(s))")

    report.format_details = {
        "elf_class": "ELF64" if is_64 else "ELF32",
        "endianness": "little" if ei_data == 1 else "big",
        "elf_type": ELF_TYPES.get(e_type, f"Unknown({e_type})"),
        "entry_point": hex(e_entry),
        "interpreter": interp_path,
        "soname": soname,
        "needed_libraries": needed_libs,
        "rpaths": rpaths,
        "rwx_segments": rwx_segments,
        "fortify_source": has_fortify,
        **({"build_id": build_id} if build_id else {}),
        **({"compilers": compilers} if compilers else {}),
        **({"dwarf_debug": {"present": True, "sections": sorted(set(dwarf_sections))[:20]}} if dwarf_sections else {}),
    }

    report.hardening = HardeningSummary(
        aslr=is_pie,
        dep_nx=dep_nx,
        pie=is_pie,
        relro=relro_mode,
        stack_canary=has_canary,
        cfg=None,
        signed=None,
        notes=notes,
    )
    return report
