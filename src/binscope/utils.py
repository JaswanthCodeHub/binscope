"""Low-level binary helpers: hashing, entropy, safe slicing, magic & mismatch detection."""

from __future__ import annotations

import hashlib
import io
import json
import math
import struct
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
    ".elf": {"elf"},
    ".so": {"elf"},
    ".dylib": {"macho"},
    ".asar": {"asar"},
    ".apk": {"apk"},
    ".jar": {"jar"},
    ".war": {"jar"},
    ".wasm": {"wasm"},
    ".whl": {"whl", "zip"},
    ".zip": {"zip", "whl", "jar", "apk"},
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

    if is_valid_asar_header(data):
        return "asar"

    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = set(zf.namelist())
                if "AndroidManifest.xml" in names:
                    return "apk"
                if any(n.endswith(".dist-info/METADATA") for n in names):
                    return "whl"
                if "META-INF/MANIFEST.MF" in names or any(n.endswith(".class") for n in names):
                    return "jar"
                if suffix == ".apk":
                    return "apk"
                if suffix in {".jar", ".war"}:
                    return "jar"
                if suffix == ".whl":
                    return "whl"
                return "zip"
        except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, ValueError, OSError):
            pass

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
