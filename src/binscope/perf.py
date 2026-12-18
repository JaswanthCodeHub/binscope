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


def stream_file_hashes(path: str | Path, chunk_size: int = CHUNK_SIZE) -> tuple[str, str, int]:
    """Compute (sha256, md5, byte_size) via 64 KiB streaming reads without buffering entire file."""
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    total = 0
    with Path(path).open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            sha.update(buf)
            md5.update(buf)
            total += len(buf)
    return sha.hexdigest(), md5.hexdigest(), total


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
