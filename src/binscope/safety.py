"""Parser safety budgets, Zip-Slip detection, symlink guards, and archive bomb protection."""

from __future__ import annotations

import os
import posixpath
import re
import stat
import zipfile
import zlib
from dataclasses import dataclass, field

DEFAULT_MAX_FILE_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_MEMBER_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_CUMULATIVE_UNCOMPRESSED = 64 * 1024 * 1024
DEFAULT_MAX_COMPRESSION_RATIO = 50.0
DEFAULT_MAX_ARCHIVE_ENTRIES = 10000
DEFAULT_MAX_NESTING_DEPTH = 2
DEFAULT_MAX_JSON_DEPTH = 32


@dataclass
class ArchiveBudget:
    """Cumulative resource limits shared across nested archive inspections."""

    max_total_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES
    max_cumulative_uncompressed: int = DEFAULT_MAX_CUMULATIVE_UNCOMPRESSED
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO
    max_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES
    max_nesting_depth: int = DEFAULT_MAX_NESTING_DEPTH
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH
    consumed_uncompressed: int = 0
    visited_entries: int = 0
    safety_events: list[dict[str, str]] = field(default_factory=list)

    def record_event(self, code: str, target: str, detail: str) -> None:
        if len(self.safety_events) < 100:
            self.safety_events.append({"code": code, "target": target, "detail": detail})

    def consume(self, member_name: str, declared_size: int, compressed_size: int | None = None) -> bool:
        """Check cumulative size, member cap, and compression ratio before reading member bytes."""
        self.visited_entries += 1
        if self.visited_entries > self.max_entries:
            self.record_event("ARCHIVE-MAX-ENTRIES", member_name, f"Exceeded max archive entries ({self.max_entries})")
            return False

        if declared_size < 0 or declared_size > self.max_member_bytes:
            self.record_event(
                "ARCHIVE-OVERSIZED-MEMBER",
                member_name,
                f"Member size {declared_size} exceeds limit {self.max_member_bytes}",
            )
            return False

        if compressed_size is not None and declared_size >= 16384:
            denom = max(1, compressed_size)
            ratio = declared_size / denom
            if ratio > self.max_compression_ratio:
                self.record_event(
                    "ARCHIVE-COMPRESSION-BOMB",
                    member_name,
                    f"Compression ratio {ratio:.1f}:1 exceeds {self.max_compression_ratio:.1f}:1",
                )
                return False

        if self.consumed_uncompressed + declared_size > self.max_cumulative_uncompressed:
            self.record_event(
                "ARCHIVE-CUMULATIVE-LIMIT",
                member_name,
                f"Cumulative uncompressed bytes exceeded {self.max_cumulative_uncompressed}",
            )
            return False

        self.consumed_uncompressed += declared_size
        return True


def is_unsafe_archive_path(raw_path: str) -> str | None:
    """Detect path traversal, absolute paths, drive letters, and null bytes in archive member names."""
    if not raw_path:
        return "Empty archive path"
    if "\x00" in raw_path:
        return "Null byte in archive path"
    normalized = raw_path.replace("\\", "/")
    if normalized.startswith("/"):
        return f"Absolute path '{raw_path}'"
    if re.match(r"^[A-Za-z]:", normalized):
        return f"Windows drive path '{raw_path}'"
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts:
        return f"Directory traversal segment '..' in '{raw_path}'"
    clean = posixpath.normpath(normalized)
    if clean.startswith("..") or os.path.isabs(clean):
        return f"Normalized traversal in '{raw_path}'"
    return None


def is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Return True if ZIP external attributes declare a Unix symbolic link (S_IFLNK)."""
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def check_zip_member_metadata(info: zipfile.ZipInfo, budget: ArchiveBudget) -> bool:
    """Enforce entry count, max member size, and compression ratio on any ZIP entry header."""
    if budget.visited_entries + 1 > budget.max_entries:
        budget.consume(info.filename, 0, None)
        return False
    if info.file_size > budget.max_member_bytes or info.file_size < 0:
        return budget.consume(info.filename, info.file_size, info.compress_size)
    if info.file_size >= 16384:
        ratio = info.file_size / max(1, info.compress_size)
        if ratio > budget.max_compression_ratio:
            return budget.consume(info.filename, info.file_size, info.compress_size)
    return True


def read_zip_member_safely(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: ArchiveBudget) -> bytes | None:
    """Stream-read a ZIP member enforcing member, cumulative, and actual compression-ratio caps."""
    if getattr(info, "header_offset", 0) < 0:
        budget.record_event("ARCHIVE-CORRUPT-MEMBER", info.filename, "Negative ZIP local header offset")
        return None
    if not budget.consume(info.filename, info.file_size, info.compress_size):
        return None
    reserved = max(0, info.file_size)
    chunks: list[bytes] = []
    total = 0
    limit = budget.max_member_bytes
    comp_size = max(1, info.compress_size)
    try:
        with zf.open(info, "r") as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    budget.record_event(
                        "ARCHIVE-HEADER-MISMATCH-BOMB",
                        info.filename,
                        f"Actual uncompressed stream exceeded {limit} bytes",
                    )
                    return None
                if total > reserved:
                    excess = total - reserved
                    if budget.consumed_uncompressed + excess > budget.max_cumulative_uncompressed:
                        budget.record_event(
                            "ARCHIVE-CUMULATIVE-LIMIT",
                            info.filename,
                            f"Actual uncompressed stream exceeded cumulative budget ({budget.max_cumulative_uncompressed} bytes)",
                        )
                        return None
                    budget.consumed_uncompressed += excess
                    reserved = total
                if total >= 16384 and (total / comp_size) > budget.max_compression_ratio:
                    budget.record_event(
                        "ARCHIVE-COMPRESSION-BOMB",
                        info.filename,
                        f"Actual compression ratio {total / comp_size:.1f}:1 exceeds {budget.max_compression_ratio:.1f}:1",
                    )
                    return None
                chunks.append(chunk)
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, ValueError, NotImplementedError, OSError) as exc:
        budget.record_event("ARCHIVE-CORRUPT-MEMBER", info.filename, f"Corrupt member stream: {exc}")
        return None
    return b"".join(chunks)
