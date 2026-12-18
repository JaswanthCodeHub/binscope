"""Pure-Python Mach-O (Thin & Universal Fat) binary parser."""

from __future__ import annotations

import struct

from binscope.models import ArtifactReport, HardeningSummary, ImportEntry, SectionInfo
from binscope.utils import MACHO_FAT_MAGICS, read_cstring, safe_slice, shannon_entropy

MACHO_CPUS: dict[int, str] = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
}

MACHO_FILETYPES: dict[int, str] = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
}

MH_PIE = 0x200000
MH_ALLOW_STACK_EXECUTION = 0x20000
MH_NO_HEAP_EXECUTION = 0x1000000

LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001C
LC_REEXPORT_DYLIB = 0x8000001F
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


def _parse_single_macho(slice_data: bytes, report: ArtifactReport, extra_archs: list[str] | None = None) -> ArtifactReport:
    if len(slice_data) < 28:
        report.warnings.append("Truncated Mach-O header")
        return report

    magic_bytes = slice_data[:4]
    if magic_bytes in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        end = ">"
        is_64 = magic_bytes == b"\xfe\xed\xfa\xcf"
    elif magic_bytes in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        end = "<"
        is_64 = magic_bytes == b"\xcf\xfa\xed\xfe"
    else:
        report.warnings.append("Unsupported Mach-O slice magic")
        return report

    hdr_size = 32 if is_64 else 28
    if len(slice_data) < hdr_size:
        report.warnings.append("Truncated Mach-O slice header")
        return report

    _magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, flags = struct.unpack_from(
        f"{end}IIIIIII", slice_data, 0
    )
    report.architecture = MACHO_CPUS.get(cputype, f"cpu(0x{cputype:x})")

    dylibs: list[str] = []
    rpaths: list[str] = []
    has_code_sig = False
    encrypted = False

    cmd_off = hdr_size
    for _ in range(min(ncmds, 512)):
        if cmd_off + 8 > len(slice_data):
            break
        cmd, cmdsize = struct.unpack_from(f"{end}II", slice_data, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > len(slice_data):
            break

        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB) and cmdsize >= 24:
            str_off = struct.unpack_from(f"{end}I", slice_data, cmd_off + 8)[0]
            if str_off < cmdsize:
                lib_name = read_cstring(slice_data, cmd_off + str_off, max_len=cmdsize - str_off)
                if lib_name:
                    dylibs.append(lib_name)
                    report.imports.append(ImportEntry(library=lib_name, symbol="<LC_LOAD_DYLIB>"))
        elif cmd == LC_RPATH and cmdsize >= 12:
            str_off = struct.unpack_from(f"{end}I", slice_data, cmd_off + 8)[0]
            if str_off < cmdsize:
                rp = read_cstring(slice_data, cmd_off + str_off, max_len=cmdsize - str_off)
                if rp:
                    rpaths.append(rp)
        elif cmd == LC_CODE_SIGNATURE:
            has_code_sig = True
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            cryptid = struct.unpack_from(f"{end}I", slice_data, cmd_off + 16)[0]
            if cryptid != 0:
                encrypted = True
        elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = slice_data[cmd_off + 8 : cmd_off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, _nsects, _sflags = struct.unpack_from(
                f"{end}QQQQIIII", slice_data, cmd_off + 24
            )
            seg_bytes = safe_slice(slice_data, fileoff, filesize)
            seg_flags: list[str] = []
            if initprot & 1:
                seg_flags.append("R")
            if initprot & 2:
                seg_flags.append("W")
            if initprot & 4:
                seg_flags.append("X")
            report.sections.append(
                SectionInfo(
                    name=segname or "__SEG",
                    virtual_address=vmaddr,
                    virtual_size=vmsize,
                    raw_offset=fileoff,
                    raw_size=filesize,
                    entropy=shannon_entropy(seg_bytes),
                    flags=seg_flags,
                    is_executable=bool(initprot & 4),
                    is_writable=bool(initprot & 2),
                )
            )
        elif cmd == LC_SEGMENT and cmdsize >= 56:
            segname = slice_data[cmd_off + 8 : cmd_off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, _nsects, _sflags = struct.unpack_from(
                f"{end}IIIIIIII", slice_data, cmd_off + 24
            )
            seg_bytes = safe_slice(slice_data, fileoff, filesize)
            seg_flags = [ch for bit, ch in ((1, "R"), (2, "W"), (4, "X")) if initprot & bit]
            report.sections.append(
                SectionInfo(
                    name=segname or "__SEG",
                    virtual_address=vmaddr,
                    virtual_size=vmsize,
                    raw_offset=fileoff,
                    raw_size=filesize,
                    entropy=shannon_entropy(seg_bytes),
                    flags=seg_flags,
                    is_executable=bool(initprot & 4),
                    is_writable=bool(initprot & 2),
                )
            )

        cmd_off += cmdsize

    is_pie = bool(flags & MH_PIE)
    allow_stack_exec = bool(flags & MH_ALLOW_STACK_EXECUTION)
    no_heap_exec = bool(flags & MH_NO_HEAP_EXECUTION)

    report.format_details = {
        "macho_format": "Mach-O 64-bit" if is_64 else "Mach-O 32-bit",
        "filetype": MACHO_FILETYPES.get(filetype, f"Unknown({filetype})"),
        "dylibs": dylibs,
        "rpaths": rpaths,
        "encrypted_FairPlay": encrypted,
        "architectures": extra_archs or [report.architecture],
    }

    report.hardening = HardeningSummary(
        aslr=is_pie,
        dep_nx=not allow_stack_exec and no_heap_exec,
        pie=is_pie,
        relro=None,
        stack_canary=None,
        cfg=None,
        signed=has_code_sig,
        notes=["MH_NO_HEAP_EXECUTION set" if no_heap_exec else "MH_NO_HEAP_EXECUTION not set"],
    )
    return report


def analyze_macho(data: bytes, report: ArtifactReport) -> ArtifactReport:
    """Parse Thin or Universal Fat Mach-O binaries."""
    if data[:4] in MACHO_FAT_MAGICS and len(data) >= 8:
        nfat = struct.unpack_from(">I", data, 4)[0]
        slices: list[tuple[str, int, int]] = []
        for i in range(min(nfat, 16)):
            off = 8 + i * 20
            if off + 20 > len(data):
                break
            cputype, _sub, offset, size, _align = struct.unpack_from(">IIIII", data, off)
            arch = MACHO_CPUS.get(cputype, f"cpu(0x{cputype:x})")
            slices.append((arch, offset, size))
        if not slices:
            report.warnings.append("Universal Mach-O contains no slices")
            return report
        arch_names = [s[0] for s in slices]
        _first_arch, s_off, s_size = slices[0]
        slice_bytes = safe_slice(data, s_off, s_size)
        return _parse_single_macho(slice_bytes, report, extra_archs=arch_names)

    return _parse_single_macho(data, report)
