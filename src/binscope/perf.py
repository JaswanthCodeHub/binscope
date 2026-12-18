"""Resource profiles, streaming chunk hashing, memory limits, and structured logging."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CHUNK_SIZE = 65536


@dataclass(frozen=True)
class ResourceProfile:
    """Bounded CPU, memory, and worker concurrency profile for ordinary laptops."""

    name: str
    max_workers: int
    max_file_bytes: int
    max_cumulative_uncompressed: int
    per_file_timeout_seconds: float


RESOURCE_PROFILES: dict[str, ResourceProfile] = {
    "low": ResourceProfile(
        name="low",
        max_workers=1,
        max_file_bytes=32 * 1024 * 1024,
        max_cumulative_uncompressed=32 * 1024 * 1024,
        per_file_timeout_seconds=15.0,
    ),
    "balanced": ResourceProfile(
        name="balanced",
        max_workers=min(4, max(1, os.cpu_count() or 2)),
        max_file_bytes=128 * 1024 * 1024,
        max_cumulative_uncompressed=64 * 1024 * 1024,
        per_file_timeout_seconds=30.0,
    ),
    "fast": ResourceProfile(
        name="fast",
        max_workers=min(8, max(2, os.cpu_count() or 4)),
        max_file_bytes=256 * 1024 * 1024,
        max_cumulative_uncompressed=128 * 1024 * 1024,
        per_file_timeout_seconds=60.0,
    ),
}


def get_resource_profile(name: str = "balanced") -> ResourceProfile:
    key = name.lower().strip()
    if key not in RESOURCE_PROFILES:
        raise ValueError(f"Unknown resource profile '{name}'. Choose from: {', '.join(RESOURCE_PROFILES)}")
    return RESOURCE_PROFILES[key]


def stream_all_hashes(path: str | Path, chunk_size: int = CHUNK_SIZE) -> tuple[str, str, str, int, str]:
    """Compute (sha256, md5, sha512, byte_size, optional_blake3) in one 64 KiB streaming pass."""
    try:
        import blake3 as _b3  # type: ignore[import-not-found]
        b3_hasher = _b3.blake3()
    except ImportError:
        b3_hasher = None

    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    sha512 = hashlib.sha512()
    total = 0
    with Path(path).open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            sha.update(buf)
            md5.update(buf)
            sha512.update(buf)
            if b3_hasher is not None:
                b3_hasher.update(buf)
            total += len(buf)
    b3_hex = b3_hasher.hexdigest() if b3_hasher is not None else ""
    return sha.hexdigest(), md5.hexdigest(), sha512.hexdigest(), total, b3_hex


def stream_file_hashes(path: str | Path, chunk_size: int = CHUNK_SIZE) -> tuple[str, str, int]:
    """Compute (sha256, md5, byte_size) via 64 KiB streaming reads without buffering entire file."""
    sha256, md5, _sha512, total, _b3 = stream_all_hashes(path, chunk_size=chunk_size)
    return sha256, md5, total


class StructuredJsonFormatter(logging.Formatter):
    """Emit structured JSON log lines for observability and CI troubleshooting."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)
        return json.dumps(payload)


def get_logger(json_logs: bool = False, level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger("binscope")
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(StructuredJsonFormatter() if json_logs else logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    return logger


class ScanController:
    """Thread-safe cancellation token and deadline tracker for directory and parallel scans."""

    def __init__(self, timeout_seconds: float | None = None) -> None:
        self._cancel_event = threading.Event()
        self._start = time.monotonic()
        self._deadline = (self._start + timeout_seconds) if timeout_seconds else None

    def cancel(self) -> None:
        self._cancel_event.set()

    @property
    def is_cancelled(self) -> bool:
        if self._cancel_event.is_set():
            return True
        if self._deadline is not None and time.monotonic() > self._deadline:
            return True
        return False

    def elapsed_seconds(self) -> float:
        return round(time.monotonic() - self._start, 4)


class ScanCheckpoint:
    """Persistent checkpoint tracker for interrupted multi-file directory scans."""

    def __init__(self, checkpoint_path: str | Path | None = None) -> None:
        self.path = Path(checkpoint_path) if checkpoint_path else None
        self.completed: dict[str, str] = {}
        if self.path and self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self.completed = {str(k): str(v) for k, v in raw.get("completed", {}).items()}
            except Exception:
                self.completed = {}

    def is_done(self, rel_name: str, sha256: str) -> bool:
        return self.completed.get(rel_name) == sha256

    def mark_done(self, rel_name: str, sha256: str) -> None:
        self.completed[rel_name] = sha256
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"completed": self.completed}), encoding="utf-8")
            tmp.replace(self.path)

    def clear(self) -> None:
        self.completed.clear()
        if self.path and self.path.exists():
            self.path.unlink(missing_ok=True)
