"""Deterministic spec-compliant binary fixture builders for BinScope tests."""

from __future__ import annotations

import io
import json
import os
import struct
import zipfile


def build_pe64_fixture(
    *,
    aslr: bool = True,
    dep: bool = True,
    cfg: bool = True,
    signed: bool = False,
    imports: dict[str, list[str]] | None = None,
    exports: list[str] | None = None,
    pdb_path: str = "C:\\builds\\demo.pdb",
    extra_strings: list[bytes] | None = None,
    high_entropy_section: bool = False,
    rwx_text: bool = False,
) -> bytes:
    """Construct a valid minimal PE32+ executable with real Import, Export, and Debug tables."""
    if imports is None:
        imports = {"KERNEL32.dll": ["CreateProcessW"], "WS2_32.dll": ["WSAStartup"]}
    if exports is None:
        exports = ["DemoInit"]

    # Layout plan:
    # 0x000..0x400: headers
    # 0x400..0x800: .text (RVA 0x1000)
    # 0x800..0x1800: .rdata (RVA 0x2000) -> imports, exports, debug, strings
    # 0x1800..0x2000: optional high-entropy .packed (RVA 0x3000)
    # optional tail: WIN_CERTIFICATE
    size_of_headers = 0x400
    text_raw, text_rva, text_size = 0x400, 0x1000, 0x400
    rdata_raw, rdata_rva, rdata_size = 0x800, 0x2000, 0x1000

    rdata = bytearray(rdata_size)
    cursor = 0

    def alloc_rdata(blob: bytes) -> int:
        nonlocal cursor
        off = cursor
        rdata[off : off + len(blob)] = blob
        cursor = (off + len(blob) + 7) & ~7
        return off

    # 1. Build Import Directory inside .rdata
    import_dir_off = cursor
    num_dlls = len(imports)
    cursor += (num_dlls + 1) * 20
    cursor = (cursor + 7) & ~7

    for idx, (dll_name, funcs) in enumerate(imports.items()):
        dll_off = alloc_rdata(dll_name.encode("ascii") + b"\x00")
        thunk_off = cursor
        cursor += (len(funcs) + 1) * 8
        for f_idx, fn in enumerate(funcs):
            hn_off = alloc_rdata(b"\x00\x00" + fn.encode("ascii") + b"\x00")
            struct.pack_into("<Q", rdata, thunk_off + f_idx * 8, rdata_rva + hn_off)
        struct.pack_into(
            "<IIIII",
            rdata,
            import_dir_off + idx * 20,
            rdata_rva + thunk_off,
            0,
            0,
            rdata_rva + dll_off,
            rdata_rva + thunk_off,
        )

    import_rva = rdata_rva + import_dir_off
    import_dir_size = (num_dlls + 1) * 20

    # 2. Build Export Directory
    export_rva = 0
    export_size = 0
    if exports:
        exp_off = cursor
        cursor += 40
        exp_dll_off = alloc_rdata(b"demo.dll\x00")
        name_ptrs_off = cursor
        cursor += len(exports) * 4
        for e_idx, sym in enumerate(exports):
            sym_off = alloc_rdata(sym.encode("ascii") + b"\x00")
            struct.pack_into("<I", rdata, name_ptrs_off + e_idx * 4, rdata_rva + sym_off)
        struct.pack_into(
            "<IIHHIIIIIII",
            rdata,
            exp_off,
            0,
            0,
            0,
            0,
            rdata_rva + exp_dll_off,
            1,
            len(exports),
            len(exports),
            rdata_rva + name_ptrs_off,
            rdata_rva + name_ptrs_off,
            rdata_rva + name_ptrs_off,
        )
        export_rva = rdata_rva + exp_off
        export_size = 40

    # 3. Build CodeView RSDS Debug entry
    cv_blob = b"RSDS" + b"\x11" * 16 + struct.pack("<I", 1) + pdb_path.encode("utf-8") + b"\x00"
    cv_off = alloc_rdata(cv_blob)
    dbg_dir_off = cursor
    cursor += 28
    struct.pack_into(
        "<IIHHIIII",
        rdata,
        dbg_dir_off,
        0,
        0,
        0,
        0,
        2,  # IMAGE_DEBUG_TYPE_CODEVIEW
        len(cv_blob),
        rdata_rva + cv_off,
        rdata_raw + cv_off,
    )
    debug_rva = rdata_rva + dbg_dir_off
    debug_size = 28

    for blob in extra_strings or []:
        alloc_rdata(blob + b"\x00")

    sections_spec = [
        (b".text\x00\x00\x00", text_size, text_rva, text_size, text_raw, 0xE0000020 if rwx_text else 0x60000020),
        (b".rdata\x00\x00", rdata_size, rdata_rva, rdata_size, rdata_raw, 0x40000040),
    ]

    packed_bytes = b""
    if high_entropy_section:
        packed_raw = 0x1800
        packed_rva = 0x3000
        # Deterministic high-entropy pseudo-random bytes using PRNG-like mix
        packed_bytes = bytes((i * 131 + (i >> 3) * 17 + 73) & 0xFF for i in range(0x800))
        # Ensure high entropy via sha256 chaining
        import hashlib

        chunks = []
        seed = b"binscope-entropy-seed"
        for _ in range(64):
            seed = hashlib.sha256(seed).digest()
            chunks.append(seed)
        packed_bytes = b"".join(chunks)[:0x800]
        sections_spec.append((b".packed\x00", 0x800, packed_rva, 0x800, packed_raw, 0x40000040))

    total_body_size = size_of_headers + text_size + rdata_size + len(packed_bytes)
    buf = bytearray(total_body_size)

    # DOS Header
    buf[0:2] = b"MZ"
    lfanew = 0x80
    struct.pack_into("<I", buf, 60, lfanew)
    buf[lfanew : lfanew + 4] = b"PE\x00\x00"

    # COFF File Header (20 bytes)
    opt_size = 240  # PE32+ standard optional header with 16 data dirs
    struct.pack_into(
        "<HHIIIHH",
        buf,
        lfanew + 4,
        0x8664,  # AMD64
        len(sections_spec),
        1700000000,
        0,
        0,
        opt_size,
        0x0022,
    )

    # Optional Header (PE32+)
    opt_off = lfanew + 24
    dll_chars = 0
    if aslr:
        dll_chars |= 0x0040 | 0x0020
    if dep:
        dll_chars |= 0x0100
    if cfg:
        dll_chars |= 0x4000

    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 16, text_rva)
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    struct.pack_into("<I", buf, opt_off + 60, size_of_headers)
    struct.pack_into("<H", buf, opt_off + 68, 3)  # Windows CUI
    struct.pack_into("<H", buf, opt_off + 70, dll_chars)
    struct.pack_into("<I", buf, opt_off + 108, 16)

    dd_off = opt_off + 112
    struct.pack_into("<II", buf, dd_off + 0 * 8, export_rva, export_size)
    struct.pack_into("<II", buf, dd_off + 1 * 8, import_rva, import_dir_size)
    struct.pack_into("<II", buf, dd_off + 6 * 8, debug_rva, debug_size)

    # Section Headers
    sec_tbl_off = opt_off + opt_size
    for idx, (sname, vsz, va, rsz, roff, ch) in enumerate(sections_spec):
        struct.pack_into("<8sIIIIIIHHI", buf, sec_tbl_off + idx * 40, sname, vsz, va, rsz, roff, 0, 0, 0, 0, ch)

    buf[text_raw : text_raw + text_size] = b"\x90" * text_size
    buf[rdata_raw : rdata_raw + rdata_size] = rdata
    if packed_bytes:
        buf[0x1800 : 0x1800 + len(packed_bytes)] = packed_bytes

    cert_blob = b""
    if signed:
        import datetime as _dt
        import hashlib as _hl
        from cryptography import x509 as _x509
        from cryptography.hazmat.primitives import hashes as _hashes, serialization as _ser
        from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
        from cryptography.hazmat.primitives.serialization import pkcs7 as _pkcs7
        from cryptography.x509.oid import NameOID as _NameOID

        # Compute PE Authenticode SHA-256 digest over buf (excluding CheckSum and SECURITY dir)
        checksum_off = opt_off + 64
        sec_entry_off = dd_off + 4 * 8
        h = _hl.sha256()
        h.update(buf[:checksum_off])
        h.update(buf[checksum_off + 4 : sec_entry_off])
        h.update(buf[sec_entry_off + 8 :])
        pe_digest = h.digest()

        key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = _dt.datetime.now(_dt.timezone.utc)
        subj = _x509.Name([_x509.NameAttribute(_NameOID.COMMON_NAME, "BinScope Test Publisher")])
        cert = (
            _x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(subj)
            .public_key(key.public_key())
            .serial_number(_x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=30))
            .sign(key, _hashes.SHA256())
        )
        # Embed PE digest + CRL URL inside SignedData content (valid DER PKCS#7)
        cms_payload = pe_digest + b" http://crl.testca.example/ca.crl"
        pkcs7_der = (
            _pkcs7.PKCS7SignatureBuilder()
            .set_data(cms_payload)
            .add_signer(cert, key, _hashes.SHA256())
            .sign(_ser.Encoding.DER, [_pkcs7.PKCS7Options.Binary])
        )
        win_len = 8 + len(pkcs7_der)
        cert_blob = struct.pack("<IHH", win_len, 0x0200, 0x0002) + pkcs7_der
        struct.pack_into("<II", buf, sec_entry_off, total_body_size, win_len)

    return bytes(buf) + cert_blob


def build_elf64_fixture(
    *,
    pie: bool = True,
    nx_stack: bool = True,
    relro: str = "full",
    canary: bool = True,
    rpath: str = "",
    needed: list[str] | None = None,
    imported_syms: list[str] | None = None,
    exported_syms: list[str] | None = None,
    extra_strings: list[bytes] | None = None,
) -> bytes:
    """Construct a valid minimal ELF64 binary with Phdrs, Shdrs, .dynamic, and .dynsym."""
    if needed is None:
        needed = ["libc.so.6"]
    if imported_syms is None:
        imported_syms = ["socket", "connect"]
    if exported_syms is None:
        exported_syms = ["plugin_entry"]

    all_imports = list(imported_syms)
    if canary and "__stack_chk_fail" not in all_imports:
        all_imports.append("__stack_chk_fail")

    # Build .shstrtab
    shstrtab = bytearray(b"\x00")
    def add_shstr(name: str) -> int:
        off = len(shstrtab)
        shstrtab.extend(name.encode("ascii") + b"\x00")
        return off

    sh_text_name = add_shstr(".text")
    sh_dynstr_name = add_shstr(".dynstr")
    sh_dynsym_name = add_shstr(".dynsym")
    sh_dynamic_name = add_shstr(".dynamic")
    sh_shstr_name = add_shstr(".shstrtab")

    # Build .dynstr
    dynstr = bytearray(b"\x00")
    def add_dynstr(val: str) -> int:
        off = len(dynstr)
        dynstr.extend(val.encode("utf-8") + b"\x00")
        return off

    needed_offs = [add_dynstr(lib) for lib in needed]
    rpath_off = add_dynstr(rpath) if rpath else None
    imp_offs = [(sym, add_dynstr(sym)) for sym in all_imports]
    exp_offs = [(sym, add_dynstr(sym)) for sym in exported_syms]

    # Build .dynsym (24 bytes per Elf64_Sym)
    dynsym = bytearray(24)  # STN_UNDEF
    for _sym, noff in imp_offs:
        dynsym.extend(struct.pack("<IBBHQQ", noff, (1 << 4) | 2, 0, 0, 0, 0))
    for _sym, noff in exp_offs:
        dynsym.extend(struct.pack("<IBBHQQ", noff, (1 << 4) | 2, 0, 1, 0x1000, 16))

    # Build .dynamic (16 bytes per Elf64_Dyn)
    dynamic = bytearray()
    for noff in needed_offs:
        dynamic.extend(struct.pack("<qQ", 1, noff))  # DT_NEEDED
    if rpath_off is not None:
        dynamic.extend(struct.pack("<qQ", 29, rpath_off))  # DT_RUNPATH
    if relro == "full":
        dynamic.extend(struct.pack("<qQ", 30, 0x8))  # DT_FLAGS DF_BIND_NOW
    dynamic.extend(struct.pack("<qQ", 0x6FFFFFFB, 0x08000000 if pie else 0))  # DT_FLAGS_1
    dynamic.extend(struct.pack("<qQ", 0, 0))  # DT_NULL

    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"
    text_bytes = b"\xc3" * 64 + b"".join(s + b"\x00" for s in (extra_strings or []))

    # Layout
    ehsize = 64
    phnum = 4 if relro != "none" else 3
    phoff = ehsize
    phentsize = 56
    cur = phoff + phnum * phentsize

    interp_off = cur
    cur += len(interp_bytes)
    text_off = (cur + 15) & ~15
    cur = text_off + len(text_bytes)
    dynstr_off = (cur + 15) & ~15
    cur = dynstr_off + len(dynstr)
    dynsym_off = (cur + 15) & ~15
    cur = dynsym_off + len(dynsym)
    dynamic_off = (cur + 15) & ~15
    cur = dynamic_off + len(dynamic)
    shstr_off = (cur + 15) & ~15
    cur = shstr_off + len(shstrtab)
    shoff = (cur + 15) & ~15

    shnum = 6  # NULL, .text, .dynstr, .dynsym, .dynamic, .shstrtab
    total_size = shoff + shnum * 64
    buf = bytearray(total_size)

    # ELF64 Header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    buf[0:16] = e_ident
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3 if pie else 2,  # ET_DYN vs ET_EXEC
        62,  # x86_64
        1,
        0x1000,
        phoff,
        shoff,
        0,
        64,
        56,
        phnum,
        64,
        shnum,
        5,  # .shstrtab index
    )

    # Program Headers
    phdrs = [
        (1, 5, 0, 0, 0, total_size, total_size, 0x1000),  # PT_LOAD R+X
        (3, 4, interp_off, interp_off, interp_off, len(interp_bytes), len(interp_bytes), 1),  # PT_INTERP
        (0x6474E551, 6 if nx_stack else 7, 0, 0, 0, 0, 0, 16),  # PT_GNU_STACK
    ]
    if relro != "none":
        phdrs.append((0x6474E552, 4, dynamic_off, dynamic_off, dynamic_off, len(dynamic), len(dynamic), 8))

    for idx, ph in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", buf, phoff + idx * 56, *ph)

    buf[interp_off : interp_off + len(interp_bytes)] = interp_bytes
    buf[text_off : text_off + len(text_bytes)] = text_bytes
    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dynsym_off : dynsym_off + len(dynsym)] = dynsym
    buf[dynamic_off : dynamic_off + len(dynamic)] = dynamic
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab

    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_text_name, 1, 6, 0x1000, text_off, len(text_bytes), 0, 0, 16, 0),
        (sh_dynstr_name, 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (sh_dynsym_name, 11, 2, dynsym_off, dynsym_off, len(dynsym), 2, 1, 8, 24),
        (sh_dynamic_name, 6, 3, dynamic_off, dynamic_off, len(dynamic), 2, 0, 8, 16),
        (sh_shstr_name, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)

    return bytes(buf)


def build_macho64_fixture() -> bytes:
    """Construct a valid minimal 64-bit arm64 Mach-O executable with CodeDirectory signature."""
    import hashlib as _hl

    dylib_path = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_cmd_size = (24 + len(dylib_path) + 7) & ~7
    dylib_cmd = bytearray(dylib_cmd_size)
    struct.pack_into("<IIIIII", dylib_cmd, 0, 0xC, dylib_cmd_size, 24, 2, 1, 1)
    dylib_cmd[24 : 24 + len(dylib_path)] = dylib_path

    seg_cmd_size = 72
    seg_cmd = bytearray(seg_cmd_size)
    struct.pack_into("<II", seg_cmd, 0, 0x19, seg_cmd_size)
    seg_cmd[8:14] = b"__TEXT"
    struct.pack_into("<QQQQIIII", seg_cmd, 24, 0x100000000, 0x1000, 0, 512, 5, 5, 0, 0)

    sig_off = 256
    ident = b"com.binscope.demo\x00"
    hash_off = 44 + len(ident)
    cd_len = hash_off + 32
    sb_len = 12 + 8 + cd_len

    sig_cmd = struct.pack("<IIII", 0x1D, 16, sig_off, sb_len)
    cmds = bytes(seg_cmd) + bytes(dylib_cmd) + sig_cmd
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(cmds), 0x01200000, 0)

    buf = bytearray(sig_off + sb_len)
    buf[: len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(cmds)] = cmds

    page_hash = _hl.sha256(buf[:256]).digest()
    cd = bytearray(cd_len)
    struct.pack_into(
        ">IIIIIIIIIBBBB",
        cd,
        0,
        0xFADE0C02,
        cd_len,
        0x20100,
        0x0002,
        hash_off,
        44,
        0,
        1,
        256,
        32,
        2,
        0,
        8,
    )
    cd[44 : 44 + len(ident)] = ident
    cd[hash_off : hash_off + 32] = page_hash
    superblob = struct.pack(">III", 0xFADE0CC0, sb_len, 1) + struct.pack(">II", 0, 20) + bytes(cd)
    buf[sig_off : sig_off + sb_len] = superblob
    return bytes(buf)


def build_asar_fixture(files: dict[str, bytes], with_integrity: bool = False) -> bytes:
    """Construct a valid Electron ASAR archive using Chromium Pickle framing."""
    payload = bytearray()
    tree: dict[str, dict] = {"files": {}}

    for path, content in files.items():
        parts = path.split("/")
        cur = tree["files"]
        for folder in parts[:-1]:
            cur = cur.setdefault(folder, {"files": {}})["files"]
        node: dict = {"size": len(content), "offset": str(len(payload))}
        if with_integrity:
            import hashlib

            node["integrity"] = {
                "algorithm": "SHA256",
                "hash": hashlib.sha256(content).hexdigest(),
                "blockSize": 4194304,
                "blocks": [hashlib.sha256(content).hexdigest()],
            }
        cur[parts[-1]] = node
        payload.extend(content)

    json_bytes = json.dumps(tree).encode("utf-8")
    pad = (4 - (len(json_bytes) % 4)) % 4
    header_pickle_size = 8 + len(json_bytes) + pad
    str_pickle_size = header_pickle_size - 4
    header = struct.pack("<IIII", 4, header_pickle_size, str_pickle_size, len(json_bytes)) + json_bytes + b"\x00" * pad
    return header + bytes(payload)


def _encode_axml_utf8_pool(strings: list[str]) -> bytes:
    encoded_entries = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(encoded_entries))
        raw = s.encode("utf-8")
        encoded_entries.append(len(s) & 0x7F)
        encoded_entries.append(len(raw) & 0x7F)
        encoded_entries.extend(raw)
        encoded_entries.append(0)
    while len(encoded_entries) % 4 != 0:
        encoded_entries.append(0)

    header_size = 28
    strings_start = header_size + len(strings) * 4
    total_size = strings_start + len(encoded_entries)
    chunk = bytearray()
    chunk.extend(struct.pack("<HHI", 0x0001, header_size, total_size))
    chunk.extend(struct.pack("<IIIII", len(strings), 0, 0x100, strings_start, 0))
    for off in offsets:
        chunk.extend(struct.pack("<I", off))
    chunk.extend(encoded_entries)
    return bytes(chunk)


def build_binary_axml_manifest(
    *,
    package_name: str = "com.example.demo",
    permissions: list[str] | None = None,
    debuggable: bool = False,
    cleartext: bool = False,
    exported_activity: str | None = None,
) -> bytes:
    """Build a spec-compliant Android Binary XML (AXML) AndroidManifest.xml payload."""
    if permissions is None:
        permissions = ["android.permission.INTERNET"]

    # First string slots map 1-to-1 with Android resource IDs in RES_XML_RESOURCE_MAP_TYPE
    res_map = [
        ("name", 0x01010003),
        ("debuggable", 0x0101000F),
        ("exported", 0x01010010),
        ("usesCleartextTraffic", 0x0101053C),
    ]
    strings = [name for name, _rid in res_map]

    def sid(val: str) -> int:
        if val not in strings:
            strings.append(val)
        return strings.index(val)

    # Pre-register tags and string values
    sid("manifest")
    sid("package")
    sid(package_name)
    sid("uses-permission")
    for p in permissions:
        sid(p)
    sid("application")
    if exported_activity:
        sid("activity")
        sid(exported_activity)

    def start_elem(tag: str, attrs: list[tuple[str, int, int, int]]) -> bytes:
        # attrs item: (attr_name, raw_val_idx, dtype, dval)
        header_sz = 16
        body = struct.pack("<iiHHHHHH", -1, sid(tag), 20, 20, len(attrs), 0, 0, 0)
        attr_bytes = bytearray()
        for aname, raw_idx, dtype, dval in attrs:
            attr_bytes.extend(struct.pack("<iiiHBBI", -1, sid(aname), raw_idx, 8, 0, dtype, dval))
        total = header_sz + len(body) + len(attr_bytes)
        return struct.pack("<HHI", 0x0102, header_sz, total) + struct.pack("<II", 1, 0xFFFFFFFF) + body + bytes(attr_bytes)

    def end_elem(tag: str) -> bytes:
        return struct.pack("<HHIIIii", 0x0103, 16, 24, 1, 0xFFFFFFFF, -1, sid(tag))

    chunks = bytearray()
    chunks.extend(_encode_axml_utf8_pool(strings))
    res_ids_bytes = struct.pack(f"<{len(res_map)}I", *[rid for _, rid in res_map])
    chunks.extend(struct.pack("<HHI", 0x0180, 8, 8 + len(res_ids_bytes)) + res_ids_bytes)

    pkg_idx = sid(package_name)
    chunks.extend(start_elem("manifest", [("package", pkg_idx, 0x03, pkg_idx)]))
    for p in permissions:
        p_idx = sid(p)
        chunks.extend(start_elem("uses-permission", [("name", p_idx, 0x03, p_idx)]))
        chunks.extend(end_elem("uses-permission"))

    app_attrs = [
        ("debuggable", -1, 0x12, 1 if debuggable else 0),
        ("usesCleartextTraffic", -1, 0x12, 1 if cleartext else 0),
    ]
    chunks.extend(start_elem("application", app_attrs))
    if exported_activity:
        act_idx = sid(exported_activity)
        chunks.extend(
            start_elem("activity", [("name", act_idx, 0x03, act_idx), ("exported", -1, 0x12, 1)])
        )
        chunks.extend(end_elem("activity"))
    chunks.extend(end_elem("application"))
    chunks.extend(end_elem("manifest"))

    total_xml_size = 8 + len(chunks)
    return struct.pack("<HHI", 0x0003, 8, total_xml_size) + bytes(chunks)


def build_apk_fixture(
    *,
    permissions: list[str] | None = None,
    debuggable: bool = False,
    cleartext: bool = False,
    exported_activity: str | None = None,
    signed_v1: bool = True,
    dex_extra: bytes = b"",
    native_so: bytes | None = None,
) -> bytes:
    """Construct a valid minimal Android APK ZIP with binary AXML, DEX, and native .so."""
    manifest = build_binary_axml_manifest(
        permissions=permissions,
        debuggable=debuggable,
        cleartext=cleartext,
        exported_activity=exported_activity,
    )
    dex_blob = b"dex\n035\x00" + b"Ljava/lang/Runtime;->exec\x00okhttp3/\x00" + dex_extra

    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex_blob)
        if native_so is not None:
            zf.writestr("lib/arm64-v8a/libnative.so", native_so)
        if signed_v1:
            zf.writestr("META-INF/CERT.RSA", b"TEST-PKCS7-CERT")
    return bio.getvalue()
