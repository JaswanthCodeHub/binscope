"""Low-level binary helpers: hashing, entropy, safe slicing, magic & mismatch detection."""

from __future__ import annotations

import hashlib
import io
import json
import math
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
}
MACHO_FAT_MAGICS = {
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
}

WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"

EXTENSION_EXPECTED_TYPES: dict[str, set[str]] = {
    ".exe": {"pe"},
    ".dll": {"pe"},
    ".pyd": {"pe"},
    ".sys": {"pe"},
    ".ocx": {"pe"},
    ".obj": {"coff"},
    ".elf": {"elf"},
    ".so": {"elf"},
    ".dylib": {"macho"},
    ".asar": {"asar"},
    ".apk": {"apk"},
    ".aab": {"aab"},
    ".dex": {"dex"},
    ".jar": {"jar"},
    ".war": {"jar"},
    ".wasm": {"wasm"},
    ".whl": {"whl", "zip"},
    ".zip": {"zip", "whl", "jar", "apk", "aab", "oci"},
    ".tar": {"tar", "oci"},
    ".tgz": {"tar", "oci"},
    ".gz": {"tar", "oci"},
    ".bz2": {"tar", "oci"},
    ".xz": {"tar", "oci"},
    ".deb": {"deb"},
    ".rpm": {"rpm"},
    ".7z": {"7z"},
    ".msi": {"msi"},
    ".pdf": set(),
    ".txt": set(),
    ".png": set(),
    ".jpg": set(),
    ".jpeg": set(),
    ".doc": set(),
    ".docx": {"zip"},
}


def compute_hashes(data: bytes) -> tuple[str, str]:
    """Return (sha256, md5) hex digests for the byte buffer (MD5 flagged non-security lookup only)."""
    return hashlib.sha256(data).hexdigest(), hashlib.md5(data, usedforsecurity=False).hexdigest()


def compute_all_hashes(data: bytes) -> dict[str, str]:
    """Return sha256, sha512, non-security md5, and optional blake3 hex digests."""
    out = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
    }
    try:
        import blake3 as _b3  # type: ignore[import-not-found]
        out["blake3"] = _b3.blake3(data).hexdigest()
    except ImportError:
        pass
    return out


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def safe_slice(data: bytes, offset: int, size: int) -> bytes:
    """Return a bounded slice without raising on negative or out-of-range offsets."""
    if offset < 0 or size <= 0 or offset >= len(data):
        return b""
    end = min(len(data), offset + size)
    return data[offset:end]


def read_cstring(data: bytes, offset: int, max_len: int = 512) -> str:
    """Read a null-terminated UTF-8/Latin-1 string starting at offset."""
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("utf-8", errors="replace")


def redact_secret(value: str) -> str:
    """Mask sensitive secrets before emitting reports or logs."""
    cleaned = value.strip()
    if "PRIVATE KEY" in cleaned:
        return "[REDACTED-PRIVATE-KEY]"
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def is_valid_asar_header(data: bytes) -> bool:
    """Validate Electron ASAR Pickle framing before classifying as ASAR."""
    if len(data) < 16:
        return False
    try:
        header_size_pickle, header_bytes_len = struct.unpack_from("<II", data, 0)
        string_pickle_size, json_len = struct.unpack_from("<II", data, 8)
    except struct.error:
        return False
    if header_size_pickle != 4 or string_pickle_size < 4:
        return False
    if header_bytes_len < 8 or json_len == 0 or 16 + json_len > len(data):
        return False
    try:
        header_obj = json.loads(data[16 : 16 + json_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(header_obj, dict) and "files" in header_obj


def _is_macho_fat(data: bytes) -> bool:
    """Distinguish Universal Mach-O (0xCAFEBABE) from Java .class files."""
    if len(data) < 8 or data[:4] not in MACHO_FAT_MAGICS:
        return False
    nfat = struct.unpack_from(">I", data, 4)[0]
    if not (1 <= nfat <= 20):
        return False
    needed = 8 + nfat * 20
    return len(data) >= needed


def detect_artifact_type(path: str | Path, data: bytes) -> str:
    """Detect artifact format strictly from binary headers and container structure."""
    suffix = Path(path).suffix.lower()

    if len(data) >= 64 and data[:2] == b"MZ":
        lfanew = struct.unpack_from("<I", data, 60)[0]
        if lfanew >= 64 and lfanew + 4 <= len(data) and data[lfanew : lfanew + 4] == b"PE\x00\x00":
            return "pe"

    if data[:4] == b"\x7fELF":
        return "elf"

    if data[:4] in MACHO_MAGICS or _is_macho_fat(data):
        return "macho"

    if data[:8] == WASM_MAGIC:
        return "wasm"

    if len(data) >= 32 and data[:4] == b"dex\n" and data[7:8] == b"\x00":
        return "dex"

    if data[:4] == b"\xed\xab\xee\xdb" and len(data) >= 96:
        return "rpm"

    if data[:6] == b"7z\xbc\xaf\x27\x1c" and len(data) >= 32:
        return "7z"

    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and len(data) >= 512:
        if suffix == ".msi" or b"Windows Installer" in data[:16384] or b"Root Entry" in data[:4096]:
            return "msi"

    if data[:8] == b"!<arch>\n" and b"debian-binary" in data[:128]:
        return "deb"

    if is_valid_asar_header(data):
        return "asar"

    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = set(zf.namelist())
                if "oci-layout" in names and "index.json" in names:
                    return "oci"
                if "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names:
                    return "aab"
                if "AndroidManifest.xml" in names:
                    return "apk"
                if any(n.endswith(".dist-info/METADATA") for n in names):
                    return "whl"
                if "META-INF/MANIFEST.MF" in names or any(n.endswith(".class") for n in names):
                    return "jar"
                if suffix == ".aab":
                    return "aab"
                if suffix == ".apk":
                    return "apk"
                if suffix in {".jar", ".war"}:
                    return "jar"
                if suffix == ".whl":
                    return "whl"
                return "zip"
        except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, ValueError, OSError):
            pass

    is_tar_magic = len(data) > 265 and data[257:262] == b"ustar"
    is_comp_magic = data[:3] == b"\x1f\x8b\x08" or data[:3] == b"BZh" or data[:6] == b"\xfd7zXZ\x00"
    if is_tar_magic or is_comp_magic:
        try:
            # Cap header scan bytes when peeking compressed archives for OCI layout
            with tarfile.open(fileobj=io.BytesIO(data[: 8 * 1024 * 1024]), mode="r:*") as tf:
                names_tar: set[str] = set()
                for _i, member in enumerate(tf):
                    names_tar.add(member.name.lstrip("./"))
                    if _i >= 256:
                        break
                if "oci-layout" in names_tar and "index.json" in names_tar:
                    return "oci"
                return "tar"
        except (tarfile.TarError, EOFError, ValueError, OSError, zlib.error):
            pass

    if suffix in {".obj", ".o"} and len(data) >= 20:
        mach, nsec, _ts, _sym, _nsym, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, 0)
        if mach in (0x014C, 0x8664, 0xAA64, 0x01C4) and 1 <= nsec <= 96 and opt_sz == 0:
            return "coff"

    if suffix == ".asar" and is_valid_asar_header(data):
        return "asar"

    return "unknown"


def check_extension_mismatch(path: str | Path, detected_type: str) -> dict[str, str] | None:
    """Detect spoofing where file extension contradicts actual detected binary magic."""
    suffix = Path(path).suffix.lower()
    if not suffix or detected_type == "unknown":
        return None
    if suffix not in EXTENSION_EXPECTED_TYPES:
        return None
    allowed = EXTENSION_EXPECTED_TYPES[suffix]
    if detected_type not in allowed:
        expected = ", ".join(sorted(allowed)) if allowed else "non-executable document/media"
        return {
            "extension": suffix,
            "expected_type": expected,
            "detected_type": detected_type,
        }
    return None
