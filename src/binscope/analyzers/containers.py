"""Analyzers for TAR/TGZ/TBZ2, DEB, Android AAB, standalone DEX, OCI image layouts, RPM, 7z, MSI, and COFF."""

from __future__ import annotations

import io
import json
import re
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from typing import Any

from binscope.analyzers.apk import DEX_API_MARKERS, parse_android_manifest
from binscope.analyzers.indicators import scan_indicators
from binscope.models import (
    ArtifactReport,
    ComponentEntry,
    ImportEntry,
    SectionInfo,
)
from binscope.safety import (
    ArchiveBudget,
    check_zip_member_metadata,
    is_unsafe_archive_path,
    is_zip_symlink,
    read_zip_member_safely,
)
from binscope.utils import redact_secret, shannon_entropy

NATIVE_SUFFIXES = (".so", ".dll", ".exe", ".dylib", ".pyd", ".node", ".wasm")


def _read_tar_member_safely(tf: tarfile.TarFile, member: tarfile.TarInfo, budget: ArchiveBudget) -> bytes | None:
    """Safely stream-read a tar member enforcing cumulative, member size, and compression ratio caps."""
    if member.size < 0 or member.size > budget.max_member_bytes:
        budget.record_event(
            "ARCHIVE-OVERSIZED-MEMBER",
            member.name,
            f"TAR member size {member.size} exceeds limit {budget.max_member_bytes}",
        )
        return None
    if not budget.consume(member.name, member.size, None):
        return None
    try:
        fh = tf.extractfile(member)
        if fh is None:
            return None
        with fh:
            chunks: list[bytes] = []
            total = 0
            reserved = max(0, member.size)
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > budget.max_member_bytes:
                    budget.record_event(
                        "ARCHIVE-HEADER-MISMATCH-BOMB",
                        member.name,
                        f"TAR stream exceeded {budget.max_member_bytes} bytes",
                    )
                    return None
                if total > reserved:
                    excess = total - reserved
                    if budget.consumed_uncompressed + excess > budget.max_cumulative_uncompressed:
                        budget.record_event(
                            "ARCHIVE-CUMULATIVE-LIMIT",
                            member.name,
                            "TAR cumulative extraction limit exceeded",
                        )
                        return None
                    budget.consumed_uncompressed += excess
                    reserved = total
                chunks.append(chunk)
            return b"".join(chunks)
    except (tarfile.TarError, EOFError, zlib.error, ValueError, OSError) as exc:
        budget.record_event("ARCHIVE-CORRUPT-MEMBER", member.name, f"Corrupt TAR member: {exc}")
        return None


def analyze_dex_file(data: bytes, report: ArtifactReport) -> ArtifactReport:
    """Parse standalone Dalvik Executable (.dex) header and dangerous API markers."""
    if len(data) < 0x70 or data[:4] != b"dex\n":
        report.warnings.append("Invalid DEX header")
        return report

    dex_ver = data[4:7].decode("ascii", errors="replace")
    checksum, _sha1 = struct.unpack_from("<I20s", data, 8)
    file_sz, hdr_sz, endian_tag = struct.unpack_from("<III", data, 32)
    str_cnt, type_cnt, proto_cnt, fld_cnt, mth_cnt, cls_cnt = struct.unpack_from("<6I", data, 56)

    report.architecture = "dalvik"
    report.format_details = {
        "analysis_scope": "header_and_bytecode_markers",
        "dex_version": dex_ver,
        "adler32_checksum": hex(checksum),
        "declared_file_size": file_sz,
        "header_size": hdr_sz,
        "endian_tag": hex(endian_tag),
        "string_ids_count": str_cnt,
        "type_ids_count": type_cnt,
        "method_ids_count": mth_cnt,
        "class_defs_count": cls_cnt,
    }
    if file_sz > len(data) + 64:
        report.warnings.append(f"DEX header file_size ({file_sz}) exceeds actual buffer length ({len(data)})")

    for api_name, marker, _desc in DEX_API_MARKERS:
        if marker in data:
            report.imports.append(ImportEntry(library="dex", symbol=api_name))

    report.indicators = scan_indicators(data)
    return report


def _inspect_oci_config_blob(cfg_bytes: bytes, report: ArtifactReport) -> None:
    try:
        cfg = json.loads(cfg_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return
    if not isinstance(cfg, dict):
        return
    report.architecture = str(cfg.get("architecture") or report.architecture or "unknown")
    c_inner = cfg.get("config") or {}
    env_redacted: list[str] = []
    for ev in (c_inner.get("Env") or [])[:40]:
        s = str(ev)
        if "=" in s:
            k, v = s.split("=", 1)
            if any(sec in k.upper() for sec in ("SECRET", "TOKEN", "PASSWORD", "KEY", "CREDENTIAL")):
                env_redacted.append(f"{k}={redact_secret(v)}")
                continue
        env_redacted.append(s)
    user = str(c_inner.get("User") or "")
    is_root = user in {"", "0", "root", "0:0"}
    oci_meta = {
        "os": cfg.get("os"),
        "architecture": cfg.get("architecture"),
        "user": user or "<default:root>",
        "runs_as_root": is_root,
        "entrypoint": c_inner.get("Entrypoint"),
        "cmd": c_inner.get("Cmd"),
        "exposed_ports": sorted((c_inner.get("ExposedPorts") or {}).keys()) if isinstance(c_inner.get("ExposedPorts"), dict) else [],
        "env": env_redacted,
        "layer_count": len((cfg.get("rootfs") or {}).get("diff_ids") or []),
    }
    report.format_details["oci_config"] = oci_meta


def analyze_tar_or_oci(
    data: bytes,
    report: ArtifactReport,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
    budget: ArchiveBudget | None = None,
) -> ArtifactReport:
    """Analyze TAR / TAR.GZ / TAR.BZ2 / TAR.XZ archives and OCI container layouts safely."""
    active_budget = budget or ArchiveBudget()
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, EOFError, ValueError, zlib.error, OSError) as exc:
        report.warnings.append(f"Corrupt TAR archive: {exc}")
        return report

    file_paths: list[str] = []
    suid_paths: list[str] = []
    is_oci = False
    oci_manifests: list[dict[str, Any]] = []
    json_blobs: dict[str, bytes] = {}

    with tf:
        for member in tf:
            raw_name = member.name
            if not raw_name:
                continue
            unsafe = is_unsafe_archive_path(raw_name)
            if unsafe:
                active_budget.record_event("ARCHIVE-PATH-TRAVERSAL", raw_name, unsafe)
                continue
            norm_name = raw_name[2:] if raw_name.startswith("./") else raw_name
            if not norm_name:
                continue
            if member.issym() or member.islnk():
                active_budget.record_event(
                    "ARCHIVE-SYMLINK-ENTRY",
                    norm_name,
                    f"Symbolic/hard link member points to '{member.linkname}'",
                )
                continue
            if not member.isfile():
                continue

            if len(file_paths) < 500:
                file_paths.append(norm_name)
            if member.mode & 0o6000:
                suid_paths.append(f"{norm_name} ({oct(member.mode & 0o7777)})")

            if norm_name == "oci-layout":
                is_oci = True

            low = norm_name.lower()
            is_interesting_json = low in {"oci-layout", "index.json", "package.json"} or low.startswith("blobs/sha256/")
            is_native = low.endswith(NATIVE_SUFFIXES + (".whl", ".apk", ".jar", ".dex"))
            if not (is_interesting_json or is_native):
                continue

            raw = _read_tar_member_safely(tf, member, active_budget)
            if raw is None:
                continue

            if low == "index.json":
                try:
                    idx_obj = json.loads(raw.decode("utf-8"))
                    oci_manifests = list(idx_obj.get("manifests") or [])[:16]
                    is_oci = True
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
            elif low.startswith("blobs/sha256/") and len(raw) <= 256 * 1024 and raw.lstrip().startswith(b"{"):
                json_blobs[norm_name] = raw
            elif low == "package.json":
                try:
                    pkg = json.loads(raw.decode("utf-8"))
                    pname = str(pkg.get("name", ""))
                    pver = str(pkg.get("version", ""))
                    if pname and pver:
                        report.components.append(
                            ComponentEntry(
                                name=pname,
                                version=pver,
                                ecosystem="npm",
                                source=f"TAR:{norm_name}",
                                confidence=0.9,
                                purl=f"pkg:npm/{pname}@{pver}",
                            )
                        )
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
            elif is_native and nested_analyzer and len(report.embedded_artifacts) < 24:
                report.embedded_artifacts.append(nested_analyzer(raw, norm_name))

    if is_oci:
        report.artifact_type = "oci"
        for _bname, blob in json_blobs.items():
            try:
                obj = json.loads(blob.decode("utf-8"))
                if isinstance(obj, dict) and "rootfs" in obj and "config" in obj:
                    _inspect_oci_config_blob(blob, report)
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass

    report.format_details.update(
        {
            "analysis_scope": "archive_extraction_and_nested_binaries",
            "entry_count": len(file_paths),
            "file_paths": file_paths,
            **({"suid_sgid_entries": suid_paths} if suid_paths else {}),
            **({"oci_manifest_count": len(oci_manifests)} if oci_manifests else {}),
        }
    )
    if active_budget.safety_events:
        report.format_details["safety_events"] = list(active_budget.safety_events)
    return report


def _parse_deb_control(text: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    last_k = ""
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and last_k:
            meta[last_k] = meta[last_k] + " " + line.strip()
        elif ":" in line:
            k, v = line.split(":", 1)
            last_k = k.strip().lower()
            meta[last_k] = v.strip()
    return meta


def analyze_deb_package(
    data: bytes,
    report: ArtifactReport,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
    budget: ArchiveBudget | None = None,
) -> ArtifactReport:
    """Parse UNIX `ar` structure of a Debian .deb package (`debian-binary`, `control.tar.*`, `data.tar.*`)."""
    active_budget = budget or ArchiveBudget()
    if len(data) < 8 or data[:8] != b"!<arch>\n":
        report.warnings.append("Invalid .deb ar magic")
        return report

    pos = 8
    members: list[dict[str, Any]] = []
    control_meta: dict[str, str] = {}
    data_files: list[str] = []
    suid_paths: list[str] = []

    while pos + 60 <= len(data) and len(members) < 32:
        hdr = data[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            report.warnings.append("Truncated or corrupt .deb ar member header")
            break
        name = hdr[:16].decode("latin-1", errors="replace").strip().rstrip("/")
        try:
            size = int(hdr[48:58].decode("ascii").strip())
        except ValueError:
            report.warnings.append(f"Invalid size in .deb member '{name}'")
            break
        pos += 60
        if size < 0 or pos + size > len(data):
            report.warnings.append(f"Overflowing size in .deb member '{name}'")
            break
        payload = data[pos : pos + size]
        pos += size + (size % 2)
        members.append({"name": name, "size": size})

        if name.startswith("control.tar") and len(payload) <= active_budget.max_member_bytes:
            try:
                with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
                    for m in tf:
                        if m.isfile() and m.name.lstrip("./") == "control":
                            raw_ctrl = _read_tar_member_safely(tf, m, active_budget)
                            if raw_ctrl:
                                control_meta = _parse_deb_control(raw_ctrl.decode("utf-8", errors="replace"))
            except (tarfile.TarError, EOFError, zlib.error, ValueError):
                report.warnings.append("Could not decompress DEB control archive")

        elif name.startswith("data.tar") and len(payload) <= active_budget.max_member_bytes:
            try:
                with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
                    for m in tf:
                        raw_mname = m.name
                        if not raw_mname:
                            continue
                        unsafe = is_unsafe_archive_path(raw_mname)
                        if unsafe:
                            active_budget.record_event("ARCHIVE-PATH-TRAVERSAL", raw_mname, unsafe)
                            continue
                        norm = raw_mname[2:] if raw_mname.startswith("./") else raw_mname
                        if not norm:
                            continue
                        if m.issym() or m.islnk():
                            active_budget.record_event("ARCHIVE-SYMLINK-ENTRY", norm, f"Symlink -> {m.linkname}")
                            continue
                        if not m.isfile():
                            continue
                        if len(data_files) < 500:
                            data_files.append(norm)
                        if m.mode & 0o6000:
                            suid_paths.append(f"{norm} ({oct(m.mode & 0o7777)})")
                        if norm.lower().endswith(NATIVE_SUFFIXES) and nested_analyzer and len(report.embedded_artifacts) < 24:
                            raw_bin = _read_tar_member_safely(tf, m, active_budget)
                            if raw_bin is not None:
                                report.embedded_artifacts.append(nested_analyzer(raw_bin, norm))
            except (tarfile.TarError, EOFError, zlib.error, ValueError):
                report.warnings.append("Could not decompress DEB data archive")

    pkg_name = control_meta.get("package", "")
    pkg_ver = control_meta.get("version", "")
    if control_meta.get("architecture"):
        report.architecture = control_meta["architecture"]
    if pkg_name:
        purl = f"pkg:deb/debian/{pkg_name}" + (f"@{pkg_ver}" if pkg_ver else "")
        report.components.append(
            ComponentEntry(
                name=pkg_name,
                version=pkg_ver,
                ecosystem="debian",
                source="DEB:control",
                confidence=0.98,
                purl=purl,
            )
        )
    report.format_details = {
        "analysis_scope": "ar_header_control_metadata_and_data_archive",
        "ar_members": members,
        "control": control_meta,
        "file_paths": data_files,
        **({"suid_sgid_entries": suid_paths} if suid_paths else {}),
    }
    if active_budget.safety_events:
        report.format_details["safety_events"] = list(active_budget.safety_events)
    return report


def analyze_aab(
    data: bytes,
    report: ArtifactReport,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
    budget: ArchiveBudget | None = None,
) -> ArtifactReport:
    """Analyze Android App Bundle (.aab): manifest metadata, DEX markers, ABIs, and embedded .so libraries."""
    active_budget = budget or ArchiveBudget()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, ValueError, OSError) as exc:
        report.warnings.append(f"Corrupt AAB archive: {exc}")
        return report

    with zf:
        infos = zf.infolist()
        abis: set[str] = set()
        dex_apis: set[str] = set()
        manifest_meta: dict[str, Any] = {}
        file_paths: list[str] = []

        for info in infos:
            fname = info.filename
            unsafe = is_unsafe_archive_path(fname)
            if unsafe:
                active_budget.record_event("ARCHIVE-PATH-TRAVERSAL", fname, unsafe)
                continue
            if is_zip_symlink(info):
                active_budget.record_event("ARCHIVE-SYMLINK-ENTRY", fname, "ZIP symlink inside AAB")
                continue
            if not check_zip_member_metadata(info, active_budget):
                continue
            if len(file_paths) < 500:
                file_paths.append(fname)

            if "/lib/" in f"/{fname}" and fname.endswith(".so"):
                parts = fname.split("/")
                if "lib" in parts:
                    idx = parts.index("lib")
                    if idx + 1 < len(parts):
                        abis.add(parts[idx + 1])

            if fname == "base/manifest/AndroidManifest.xml":
                raw = read_zip_member_safely(zf, info, active_budget)
                if raw:
                    manifest_meta = parse_android_manifest(raw)
                    report.permissions = sorted(set(manifest_meta.get("permissions", [])))
            elif fname.endswith(".dex"):
                raw = read_zip_member_safely(zf, info, active_budget)
                if raw:
                    for api_name, marker, _d in DEX_API_MARKERS:
                        if marker in raw:
                            dex_apis.add(api_name)
            elif fname.endswith(".so") and nested_analyzer and len(report.embedded_artifacts) < 24:
                raw = read_zip_member_safely(zf, info, active_budget)
                if raw:
                    report.embedded_artifacts.append(nested_analyzer(raw, fname))

        for api in sorted(dex_apis):
            report.imports.append(ImportEntry(library="dex", symbol=api))
        report.architecture = ", ".join(sorted(abis)) if abis else "dalvik/aab"
        pkg = manifest_meta.get("package")
        ver = manifest_meta.get("version_name") or manifest_meta.get("version_code")
        if pkg:
            report.components.append(
                ComponentEntry(
                    name=str(pkg),
                    version=str(ver or ""),
                    ecosystem="android",
                    source="AAB:AndroidManifest.xml",
                    confidence=0.9,
                    purl=f"pkg:apk/android/{pkg}" + (f"@{ver}" if ver else ""),
                )
            )
        report.format_details = {
            "analysis_scope": "aab_manifest_dex_and_native_so",
            "manifest": manifest_meta,
            "native_abis": sorted(abis),
            "file_paths": file_paths,
        }
        if active_budget.safety_events:
            report.format_details["safety_events"] = list(active_budget.safety_events)
    return report


def analyze_zip_oci(
    data: bytes,
    report: ArtifactReport,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
    budget: ArchiveBudget | None = None,
) -> ArtifactReport:
    """Inspect ZIP-packaged OCI container layout (index.json + JSON config blobs)."""
    active_budget = budget or ArchiveBudget()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, ValueError, OSError) as exc:
        report.warnings.append(f"Corrupt OCI ZIP container: {exc}")
        return report

    with zf:
        file_paths: list[str] = []
        for info in zf.infolist():
            unsafe = is_unsafe_archive_path(info.filename)
            if unsafe:
                active_budget.record_event("ARCHIVE-PATH-TRAVERSAL", info.filename, unsafe)
                continue
            if not check_zip_member_metadata(info, active_budget):
                continue
            file_paths.append(info.filename)
            if info.filename.startswith("blobs/sha256/") or info.filename.endswith(".json"):
                raw = read_zip_member_safely(zf, info, active_budget)
                if raw and raw.lstrip().startswith(b"{"):
                    try:
                        obj = json.loads(raw.decode("utf-8"))
                        if isinstance(obj, dict) and "rootfs" in obj and "config" in obj:
                            _inspect_oci_config_blob(raw, report)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass
        report.format_details.update(
            {
                "analysis_scope": "oci_layout_config_and_manifest_inspection",
                "file_paths": file_paths[:500],
            }
        )
    return report


def analyze_identified_container(data: bytes, report: ArtifactReport, atype: str) -> ArtifactReport:
    """Honest header-level metadata inspection for RPM, 7z, MSI, and standalone COFF formats."""
    if atype == "rpm" and len(data) >= 96:
        major, minor, rtype, rarch = struct.unpack_from(">BBHH", data, 4)
        rpm_name = data[10:76].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        os_num, _sig_type = struct.unpack_from(">HH", data, 76)
        report.architecture = {1: "x86_64", 19: "aarch64"}.get(rarch, f"rpm-arch({rarch})")
        report.format_details = {
            "analysis_scope": "header_identification_only",
            "rpm_version": f"{major}.{minor}",
            "rpm_type": "binary" if rtype == 0 else ("source" if rtype == 1 else str(rtype)),
            "rpm_name": rpm_name,
            "os_code": os_num,
        }
        m_nv = re.match(r"^([A-Za-z0-9._+-]+?)-(\d[^-]*)(?:-.*)?$", rpm_name)
        if m_nv:
            report.components.append(
                ComponentEntry(
                    name=m_nv.group(1),
                    version=m_nv.group(2),
                    ecosystem="rpm",
                    source="RPM:lead-header",
                    confidence=0.8,
                    purl=f"pkg:rpm/{m_nv.group(1)}@{m_nv.group(2)}",
                )
            )
        report.warnings.append(
            "RPM payload cpio extraction is not built-in; parsed RPM lead metadata and raw string IOCs only."
        )
    elif atype == "7z" and len(data) >= 32:
        maj, min_v = struct.unpack_from("<BB", data, 6)
        nxt_off, nxt_sz = struct.unpack_from("<QQ", data, 12)
        report.format_details = {
            "analysis_scope": "header_identification_only",
            "sevenzip_version": f"{maj}.{min_v}",
            "next_header_offset": nxt_off,
            "next_header_size": nxt_sz,
        }
        report.warnings.append(
            "7z LZMA stream extraction requires py7zr; validated 7z header bounds only."
        )
    elif atype == "msi" and len(data) >= 512:
        maj_v, min_v, sector_pow = struct.unpack_from("<HHH", data, 26)
        report.architecture = "windows-installer"
        report.format_details = {
            "analysis_scope": "ole2_header_metadata_and_strings",
            "cfb_version": f"{maj_v}.{min_v}",
            "sector_size": 1 << min(sector_pow, 16),
        }
        report.warnings.append(
            "MSI OLE2 stream tables are not fully unpacked; inspected CFB header and embedded string indicators."
        )
    elif atype == "coff" and len(data) >= 20:
        mach, nsec, ts, _sym, _nsym, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, 0)
        report.architecture = {0x014C: "x86", 0x8664: "x86_64", 0xAA64: "arm64", 0x01C4: "armv7"}.get(mach, hex(mach))
        sec_off = 20 + opt_sz
        for i in range(min(nsec, 96)):
            if sec_off + (i + 1) * 40 > len(data):
                break
            sname, _vsz, vaddr, rsz, rptr, _r1, _r2, _r3, _r4, s_ch = struct.unpack_from(
                "<8sIIIIIIHHI", data, sec_off + i * 40
            )
            nm = sname.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            raw_b = data[rptr : min(len(data), rptr + rsz)] if rptr and rsz else b""
            report.sections.append(
                SectionInfo(
                    name=nm,
                    virtual_address=vaddr,
                    virtual_size=rsz,
                    raw_offset=rptr,
                    raw_size=rsz,
                    entropy=shannon_entropy(raw_b),
                    is_executable=bool(s_ch & 0x20000000),
                    is_writable=bool(s_ch & 0x80000000),
                )
            )
        report.format_details = {
            "analysis_scope": "coff_object_header_and_sections",
            "timestamp": ts,
            "characteristics": hex(chars),
        }
    report.indicators = scan_indicators(data)
    return report
