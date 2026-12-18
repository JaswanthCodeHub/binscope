"""Cross-format ASCII/UTF-16LE string extraction and IOC/secret detection."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from binscope.models import Indicator
from binscope.safety import DEFAULT_MAX_FILE_BYTES
from binscope.utils import redact_secret

# Cap raw string scans on very large binaries to keep triage deterministic and fast.
MAX_STRING_SCAN_BYTES = 24 * 1024 * 1024
MAX_INDICATORS_PER_ARTIFACT = 400

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,512}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,256}")

URL_RE = re.compile(r"(?:https?|wss?|ftp)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?!\s*(?:[\"')]|\[REDACTED\]))")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

COMMAND_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(?:cmd\.exe|powershell(?:\.exe)?|pwsh)\b", re.IGNORECASE),
    re.compile(r"(?:/bin/(?:sh|bash|zsh|ash)|/usr/bin/(?:curl|wget|python))"),
    re.compile(r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\s+https?://", re.IGNORECASE),
]

BENIGN_SCHEMA_HOSTS = {
    "schemas.android.com",
    "schemas.microsoft.com",
    "www.w3.org",
    "ns.adobe.com",
    "purl.org",
    "xmlpull.org",
}


def extract_strings_with_offsets(
    data: bytes,
    max_bytes: int = MAX_STRING_SCAN_BYTES,
) -> list[tuple[int, str, str]]:
    """Extract (offset, encoding, text) tuples from ASCII and UTF-16LE sequences."""
    window = data[:max_bytes]
    results: list[tuple[int, str, str]] = []
    for match in ASCII_RE.finditer(window):
        results.append((match.start(), "ascii", match.group(0).decode("ascii", errors="ignore")))
    for match in UTF16LE_RE.finditer(window):
        decoded = match.group(0).decode("utf-16-le", errors="ignore")
        results.append((match.start(), "utf-16le", decoded))
    return results


def _classify_string(
    text: str,
    offset: int,
    encoding: str,
    context_file: str,
) -> list[Indicator]:
    found: list[Indicator] = []

    for url_match in URL_RE.finditer(text):
        url = url_match.group(0).rstrip(".,;\"')")
        if any(host in url for host in BENIGN_SCHEMA_HOSTS):
            continue
        found.append(
            Indicator(
                kind="url",
                value=url,
                offset=offset,
                encoding=encoding,
                context_file=context_file,
                metadata={"scheme": url.split("://", 1)[0].lower()},
            )
        )

    for ip_match in IPV4_RE.finditer(text):
        ip_str = ip_match.group(0)
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        # Ignore common version-like zeros and loopback unless explicitly paired with URL.
        if ip_str.startswith("0.") or ip_str in {"255.255.255.255", "127.0.0.1"}:
            continue
        # Heuristic filter: reduce false positives on dotted version strings like 1.2.3.4
        if all(part == "0" or len(part) == 1 for part in ip_str.split(".")) and not ip_obj.is_private:
            continue
        found.append(
            Indicator(
                kind="ipv4",
                value=ip_str,
                offset=offset,
                encoding=encoding,
                context_file=context_file,
                metadata={"is_private": ip_obj.is_private},
            )
        )

    for secret_type, pattern in SECRET_PATTERNS:
        for sec_match in pattern.finditer(text):
            raw_secret = sec_match.group(0)
            found.append(
                Indicator(
                    kind="secret",
                    value=redact_secret(raw_secret),
                    offset=offset,
                    encoding=encoding,
                    context_file=context_file,
                    metadata={"secret_type": secret_type},
                )
            )

    for cmd_pat in COMMAND_PATTERNS:
        if cmd_pat.search(text):
            snippet = text[:160]
            found.append(
                Indicator(
                    kind="command",
                    value=snippet,
                    offset=offset,
                    encoding=encoding,
                    context_file=context_file,
                )
            )
            break

    return found


def scan_indicators(
    data: bytes,
    context_file: str = "",
    limit: int = MAX_INDICATORS_PER_ARTIFACT,
    exclude_ranges: list[tuple[int, int]] | None = None,
) -> list[Indicator]:
    """Scan binary or text content for URLs, IPs, secrets, and suspicious commands."""
    seen: set[tuple[str, str, str]] = set()
    indicators: list[Indicator] = []
    excluded = exclude_ranges or []

    for offset, encoding, text in extract_strings_with_offsets(data):
        if any(start <= offset < end for start, end in excluded):
            continue
        for ind in _classify_string(text, offset, encoding, context_file):
            if ind.key not in seen:
                seen.add(ind.key)
                indicators.append(ind)
                if len(indicators) >= limit:
                    return indicators

    return indicators


def scan_text_indicators(
    text: str,
    context_file: str,
    limit: int = MAX_INDICATORS_PER_ARTIFACT,
) -> list[Indicator]:
    """Scan decoded source or manifest text line by line with line-offset provenance."""
    seen: set[tuple[str, str, str]] = set()
    indicators: list[Indicator] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        for ind in _classify_string(line, offset, "utf-8", context_file):
            if ind.key not in seen:
                seen.add(ind.key)
                indicators.append(ind)
                if len(indicators) >= limit:
                    return indicators
        offset += len(line.encode("utf-8", errors="ignore"))
    return indicators


def load_binary_file(path: str | Path, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> bytes:
    """Read target artifact bytes safely with a hard upper size limit."""
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise ValueError(f"File '{p.name}' ({size:,} bytes) exceeds maximum safe read limit ({max_bytes:,} bytes)")
    return p.read_bytes()
