"""Android APK, Binary XML (AXML), DEX, Python Wheel, and ZIP archive analyzer."""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib
from collections.abc import Callable
from typing import Any

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from binscope.analyzers.indicators import scan_indicators
from binscope.models import (
    ArtifactReport,
    ComponentEntry,
    HardeningSummary,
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
from binscope.utils import shannon_entropy

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

ANDROID_RES_ATTR_NAMES: dict[int, str] = {
    0x01010003: "name",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup",
    0x0101053C: "usesCleartextTraffic",
}

DEX_API_MARKERS: list[tuple[str, bytes, str]] = [
    ("DexClassLoader", b"DexClassLoader", "Dynamic DEX code loading"),
    ("Runtime.exec", b"Ljava/lang/Runtime;->exec", "Runtime OS command execution"),
    ("ProcessBuilder", b"Ljava/lang/ProcessBuilder;", "Process spawning API"),
    ("SmsManager", b"Landroid/telephony/SmsManager;", "SMS send/receive capability"),
    ("TelephonyManager", b"Landroid/telephony/TelephonyManager;", "Device/telephony identifier access"),
    ("WebView.addJavascriptInterface", b"addJavascriptInterface", "WebView JS-to-Java bridge"),
    ("WebView.setJavaScriptEnabled", b"setJavaScriptEnabled", "WebView JavaScript execution"),
    ("Cipher.getInstance", b"Ljavax/crypto/Cipher;->getInstance", "Cryptographic cipher usage"),
    ("HttpURLConnection", b"HttpURLConnection", "HTTP network client"),
    ("OkHttp", b"okhttp3/", "OkHttp network library"),
]

MAX_EMBEDDED_NATIVE_BINS = 24


def _decode_utf8_len(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        return 0, pos
    first = buf[pos]
    if first & 0x80:
        if pos + 1 >= len(buf):
            return 0, pos + 1
        return ((first & 0x7F) << 8) | buf[pos + 1], pos + 2
    return first, pos + 1


def _decode_utf16_len(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(buf):
        return 0, pos
    first = struct.unpack_from("<H", buf, pos)[0]
    if first & 0x8000:
        if pos + 4 > len(buf):
            return 0, pos + 2
        second = struct.unpack_from("<H", buf, pos + 2)[0]
        return ((first & 0x7FFF) << 16) | second, pos + 4
    return first, pos + 2


def _parse_string_pool(chunk: bytes) -> list[str]:
    if len(chunk) < 28:
        return []
    _ctype, header_size, _csize = struct.unpack_from("<HHI", chunk, 0)
    str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", chunk, 8)
    is_utf8 = bool(flags & 0x100)

    strings: list[str] = []
    offsets_base = header_size
    for i in range(min(str_count, 65535)):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > len(chunk):
            break
        rel_off = struct.unpack_from("<I", chunk, off_pos)[0]
        abs_off = strings_start + rel_off
        if abs_off < 0 or abs_off >= len(chunk):
            strings.append("")
            continue
        if is_utf8:
            _u16_len, p = _decode_utf8_len(chunk, abs_off)
            u8_len, p = _decode_utf8_len(chunk, p)
            raw = chunk[p : min(len(chunk), p + u8_len)]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            u16_len, p = _decode_utf16_len(chunk, abs_off)
            raw = chunk[p : min(len(chunk), p + u16_len * 2)]
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return strings


def _extract_manifest_from_plaintext_xml(raw: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "permissions": [],
        "debuggable": False,
        "allow_backup": None,
        "uses_cleartext_traffic": None,
        "exported_components": [],
    }
    raw_upper = raw.upper()
    if b"<!DOCTYPE" in raw_upper or b"<!ENTITY" in raw_upper:
        return meta
    try:
        root = SafeET.fromstring(raw.decode("utf-8", errors="replace"))
    except (DefusedXmlException, SafeET.ParseError, ValueError):
        return meta

    android_ns = "{http://schemas.android.com/apk/res/android}"
    meta["package"] = root.attrib.get("package")
    meta["version_code"] = root.attrib.get(f"{android_ns}versionCode")
    meta["version_name"] = root.attrib.get(f"{android_ns}versionName")

    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag == "uses-permission":
            perm = elem.attrib.get(f"{android_ns}name") or elem.attrib.get("name")
            if perm:
                meta["permissions"].append(perm)
        elif tag == "application":
            dbg = elem.attrib.get(f"{android_ns}debuggable")
            ab = elem.attrib.get(f"{android_ns}allowBackup")
            ct = elem.attrib.get(f"{android_ns}usesCleartextTraffic")
            if dbg is not None:
                meta["debuggable"] = dbg.lower() == "true"
            if ab is not None:
                meta["allow_backup"] = ab.lower() == "true"
            if ct is not None:
                meta["uses_cleartext_traffic"] = ct.lower() == "true"
        elif tag in {"activity", "service", "receiver", "provider"}:
            exported = elem.attrib.get(f"{android_ns}exported")
            comp_name = elem.attrib.get(f"{android_ns}name") or elem.attrib.get("name")
            if exported and exported.lower() == "true" and comp_name:
                meta["exported_components"].append(f"{tag}:{comp_name}")
    return meta


def parse_android_manifest(raw: bytes) -> dict[str, Any]:
    """Parse AndroidManifest.xml (supports both binary AXML and plain XML)."""
    stripped = raw.lstrip()
    if stripped.startswith((b"<", b"<?xml")):
        return _extract_manifest_from_plaintext_xml(raw)

    meta: dict[str, Any] = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "permissions": [],
        "debuggable": False,
        "allow_backup": None,
        "uses_cleartext_traffic": None,
        "exported_components": [],
    }
    if len(raw) < 8:
        return meta

    chunk_type, header_size, total_size = struct.unpack_from("<HHI", raw, 0)
    if chunk_type != RES_XML_TYPE:
        return meta

    strings: list[str] = []
    res_ids: list[int] = []
    pos = header_size
    limit = min(len(raw), total_size)

    while pos + 8 <= limit:
        ctype, cheader, csize = struct.unpack_from("<HHI", raw, pos)
        if csize < 8 or pos + csize > limit:
            break
        chunk = raw[pos : pos + csize]

        if ctype == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(chunk)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            count = max(0, (csize - cheader) // 4)
            res_ids = list(struct.unpack_from(f"<{count}I", chunk, cheader))
        elif ctype == RES_XML_START_ELEMENT_TYPE and len(chunk) >= cheader + 20:
            _ns_idx, name_idx, attr_start, attr_size, attr_count, _id_i, _cls_i, _sty_i = struct.unpack_from(
                "<iiHHHHHH", chunk, cheader
            )
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            attrs: dict[str, Any] = {}
            attr_base = cheader + attr_start if attr_start >= 20 else cheader + 20
            for idx in range(min(attr_count, 512)):
                a_off = attr_base + idx * max(attr_size, 20)
                if a_off + 20 > len(chunk):
                    break
                _ans, aname_idx, raw_val_idx, _tsize, _res0, dtype, dval = struct.unpack_from(
                    "<iiiHBBI", chunk, a_off
                )
                attr_name = strings[aname_idx] if 0 <= aname_idx < len(strings) else ""
                if 0 <= aname_idx < len(res_ids) and res_ids[aname_idx] in ANDROID_RES_ATTR_NAMES:
                    attr_name = ANDROID_RES_ATTR_NAMES[res_ids[aname_idx]]

                if dtype == TYPE_STRING and 0 <= dval < len(strings):
                    attr_val: Any = strings[dval]
                elif dtype == TYPE_INT_BOOLEAN:
                    attr_val = bool(dval != 0)
                elif dtype in (TYPE_INT_DEC, TYPE_INT_HEX):
                    attr_val = dval
                elif 0 <= raw_val_idx < len(strings):
                    attr_val = strings[raw_val_idx]
                elif dtype == TYPE_REFERENCE:
                    attr_val = f"@0x{dval:08x}"
                else:
                    attr_val = dval

                if attr_name:
                    attrs[attr_name] = attr_val

            if tag_name == "manifest":
                meta["package"] = attrs.get("package")
                meta["version_code"] = attrs.get("versionCode")
                meta["version_name"] = attrs.get("versionName")
            elif tag_name == "uses-permission":
                perm = attrs.get("name")
                if isinstance(perm, str) and perm:
                    meta["permissions"].append(perm)
            elif tag_name == "application":
                if "debuggable" in attrs:
                    meta["debuggable"] = bool(attrs["debuggable"])
                if "allowBackup" in attrs:
                    meta["allow_backup"] = bool(attrs["allowBackup"])
                if "usesCleartextTraffic" in attrs:
                    meta["uses_cleartext_traffic"] = bool(attrs["usesCleartextTraffic"])
            elif tag_name in {"activity", "service", "receiver", "provider"}:
                if attrs.get("exported") is True:
                    comp = attrs.get("name", "<unnamed>")
                    meta["exported_components"].append(f"{tag_name}:{comp}")

        pos += csize

    return meta


def _parse_wheel_metadata(raw_text: str) -> tuple[ComponentEntry | None, list[ComponentEntry]]:
    """Parse Python wheel .dist-info/METADATA into root and dependency components."""
    name = ""
    version = ""
    deps: list[ComponentEntry] = []
    for line in raw_text.splitlines():
        if line.startswith("Name: "):
            name = line[6:].strip()
        elif line.startswith("Version: "):
            version = line[9:].strip()
        elif line.startswith("Requires-Dist: "):
            req = line[15:].split(";", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:\(([^)]+)\)|([><=!~].+))?$", req)
            if m:
                dep_name = m.group(1)
                dep_ver_spec = (m.group(2) or m.group(3) or "").strip()
                exact_m = re.search(r"==\s*([A-Za-z0-9_.+-]+)", dep_ver_spec)
                deps.append(
                    ComponentEntry(
                        name=dep_name,
                        version=exact_m.group(1) if exact_m else "",
                        ecosystem="pypi",
                        source="WHL:METADATA",
                        confidence=0.9 if exact_m else 0.5,
                    )
                )
        elif line.strip() == "":
            break
    root_comp = (
        ComponentEntry(name=name, version=version, ecosystem="pypi", source="WHL:METADATA", confidence=0.95)
        if name
        else None
    )
    return root_comp, deps


def analyze_apk_or_zip(
    data: bytes,
    report: ArtifactReport,
    is_apk: bool,
    nested_analyzer: Callable[[bytes, str], ArtifactReport] | None = None,
    budget: ArchiveBudget | None = None,
) -> ArtifactReport:
    """Analyze an Android APK, Python Wheel, or generic ZIP package with strict archive safety checks."""
    active_budget = budget or ArchiveBudget()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, ValueError, OSError) as exc:
        report.warnings.append(f"Corrupt ZIP/APK container: {exc}")
        return report

    with zf:
        infos = zf.infolist()
        names = [info.filename for info in infos]
        native_abis: set[str] = set()
        dex_files: list[str] = []
        dex_apis: list[str] = []
        manifest_meta: dict[str, Any] = {}
        has_v1_sig = False
        has_v2_sig = b"APK Sig Block 42" in data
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
            if upper.startswith("META-INF/") and upper.endswith((".RSA", ".DSA", ".EC")):
                has_v1_sig = True

            if fname == "AndroidManifest.xml":
                manifest_raw = read_zip_member_safely(zf, info, active_budget)
                if manifest_raw is not None:
                    manifest_meta = parse_android_manifest(manifest_raw)
                    report.permissions = sorted(set(manifest_meta.get("permissions", [])))
                    if manifest_meta.get("package") and manifest_meta.get("version_name"):
                        report.components.append(
                            ComponentEntry(
                                name=str(manifest_meta["package"]),
                                version=str(manifest_meta["version_name"]),
                                ecosystem="android",
                                source="APK:AndroidManifest.xml",
                                confidence=0.95,
                            )
                        )

            elif fname.endswith(".dist-info/METADATA"):
                meta_raw = read_zip_member_safely(zf, info, active_budget)
                if meta_raw is not None:
                    root_comp, dep_comps = _parse_wheel_metadata(meta_raw.decode("utf-8", errors="replace"))
                    if root_comp:
                        report.components.append(root_comp)
                    for d in dep_comps:
                        report.imports.append(ImportEntry(library="pypi", symbol=d.name))
                        if d.version:
                            report.components.append(d)

            elif re.fullmatch(r"classes\d*\.dex", fname):
                dex_files.append(fname)
                dex_bytes = read_zip_member_safely(zf, info, active_budget)
                if dex_bytes is None:
                    continue
                report.sections.append(
                    SectionInfo(
                        name=fname,
                        virtual_address=0,
                        virtual_size=len(dex_bytes),
                        raw_offset=0,
                        raw_size=len(dex_bytes),
                        entropy=shannon_entropy(dex_bytes[: 512 * 1024]),
                        flags=["R"],
                    )
                )
                for api_name, marker, _desc in DEX_API_MARKERS:
                    if marker in dex_bytes and api_name not in dex_apis:
                        dex_apis.append(api_name)
                        report.imports.append(ImportEntry(library="android-dex", symbol=api_name))

                for ind in scan_indicators(dex_bytes, context_file=fname):
                    if ind.key not in seen_ind:
                        seen_ind.add(ind.key)
                        report.indicators.append(ind)

            elif fname.endswith((".so", ".dll", ".pyd", ".exe", ".node", ".dylib")) and len(report.embedded_artifacts) < MAX_EMBEDDED_NATIVE_BINS:
                parts = fname.split("/")
                if fname.startswith("lib/") and len(parts) >= 3:
                    native_abis.add(parts[1])
                if nested_analyzer is not None:
                    member_bytes = read_zip_member_safely(zf, info, active_budget)
                    if member_bytes is not None:
                        report.embedded_artifacts.append(nested_analyzer(member_bytes, fname))

            elif not is_apk and fname.endswith((".js", ".py", ".sh", ".json", ".xml", ".txt", ".yml", ".yaml")):
                member_bytes = read_zip_member_safely(zf, info, active_budget)
                if member_bytes is not None:
                    for ind in scan_indicators(member_bytes, context_file=fname):
                        if ind.key not in seen_ind:
                            seen_ind.add(ind.key)
                            report.indicators.append(ind)

        if is_apk:
            report.architecture = ", ".join(sorted(native_abis)) if native_abis else "dalvik/art (noarch)"
            report.format_details = {
                "file_count": len(names),
                "file_paths": names[:500],
                "dex_files": dex_files,
                "dex_api_markers": dex_apis,
                "native_abis": sorted(native_abis),
                "manifest": manifest_meta,
                "apk_signature_v1": has_v1_sig,
                "apk_signature_v2_plus": has_v2_sig,
                "safety_events": active_budget.safety_events,
            }
            report.hardening = HardeningSummary(
                signed=has_v1_sig or has_v2_sig,
                notes=[
                    f"APK signing: v1={has_v1_sig}, v2+={has_v2_sig}",
                    f"Exported components: {len(manifest_meta.get('exported_components', []))}",
                ],
            )
        else:
            report.architecture = "python/wheel" if report.artifact_type == "whl" else "archive"
            report.format_details = {
                "file_count": len(names),
                "file_paths": names[:500],
                "safety_events": active_budget.safety_events,
            }
    return report
