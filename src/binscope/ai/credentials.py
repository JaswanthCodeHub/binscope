"""OS-native secure credential management for Groq API keys without manual .env files."""

from __future__ import annotations

import ctypes
import logging
import os
import shutil
import subprocess
import sys
from typing import Any

_LOG = logging.getLogger("binscope.ai.credentials")

SERVICE_NAME = "BinScope"
ACCOUNT_NAME = "GroqAPIKey"
WIN_TARGET_NAME = "BinScope/GroqAPIKey"

# Ephemeral in-memory session storage used only when OS credential store is unavailable or disabled.
_SESSION_KEYS: dict[str, str] = {}


def mask_api_key(key: str | None) -> str:
    """Return a masked display string showing at most trailing 4 chars (never full key)."""
    if not key:
        return ""
    stripped = key.strip()
    if len(stripped) <= 6:
        return "*" * len(stripped)
    prefix = "gsk_" if stripped.startswith("gsk_") else ""
    return f"{prefix}****{stripped[-4:]}"


def _win_cred_write(secret: str) -> bool:
    from ctypes import wintypes

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    blob = secret.encode("utf-16-le")
    buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob) if blob else (ctypes.c_ubyte * 1)()
    cred = CREDENTIALW()
    cred.Type = 1  # CRED_TYPE_GENERIC
    cred.TargetName = WIN_TARGET_NAME
    cred.CredentialBlobSize = len(blob)
    cred.CredentialBlob = buf
    cred.Persist = 2  # CRED_PERSIST_LOCAL_MACHINE
    cred.UserName = ACCOUNT_NAME

    advapi = ctypes.windll.advapi32  # type: ignore[attr-defined]
    advapi.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), wintypes.DWORD]
    advapi.CredWriteW.restype = wintypes.BOOL
    return bool(advapi.CredWriteW(ctypes.byref(cred), 0))


def _win_cred_read() -> str | None:
    from ctypes import wintypes

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    advapi = ctypes.windll.advapi32  # type: ignore[attr-defined]
    advapi.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(CREDENTIALW))]
    advapi.CredReadW.restype = wintypes.BOOL
    advapi.CredFree.argtypes = [ctypes.c_void_p]

    ptr = ctypes.POINTER(CREDENTIALW)()
    if not advapi.CredReadW(WIN_TARGET_NAME, 1, 0, ctypes.byref(ptr)):
        return None
    try:
        sz = ptr.contents.CredentialBlobSize
        if sz <= 0:
            return ""
        raw = ctypes.string_at(ptr.contents.CredentialBlob, sz)
        return raw.decode("utf-16-le", errors="ignore")
    finally:
        advapi.CredFree(ptr)


def _win_cred_delete() -> bool:
    from ctypes import wintypes

    advapi = ctypes.windll.advapi32  # type: ignore[attr-defined]
    advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    advapi.CredDeleteW.restype = wintypes.BOOL
    return bool(advapi.CredDeleteW(WIN_TARGET_NAME, 1, 0))


def detect_credential_backend() -> str:
    if sys.platform == "win32":
        return "windows-credential-manager"
    if sys.platform == "darwin" and shutil.which("security"):
        return "macos-keychain"
    if shutil.which("secret-tool"):
        return "linux-secret-service"
    return "session-memory"


def set_groq_api_key(api_key: str, *, use_os_store: bool = True) -> dict[str, Any]:
    """Store Groq API key securely in OS credential store or session memory (never plaintext files)."""
    cleaned = api_key.strip()
    if not cleaned:
        raise ValueError("Groq API key cannot be empty")
    if "\n" in cleaned or "\r" in cleaned:
        raise ValueError("Groq API key must not contain newline characters")

    backend = "session-memory"
    if use_os_store:
        if sys.platform == "win32":
            if _win_cred_write(cleaned):
                backend = "windows-credential-manager"
        elif sys.platform == "darwin":
            sec = shutil.which("security")
            if sec:
                proc = subprocess.run(  # noqa: S603 - resolved system Keychain binary
                    [sec, "add-generic-password", "-U", "-s", SERVICE_NAME, "-a", ACCOUNT_NAME, "-w", cleaned],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    shell=False,
                )
                if proc.returncode == 0:
                    backend = "macos-keychain"
        else:
            st = shutil.which("secret-tool")
            if st:
                proc = subprocess.run(  # noqa: S603 - resolved system Secret Service CLI
                    [st, "store", "--label", "BinScope Groq API Key", "service", SERVICE_NAME, "account", ACCOUNT_NAME],
                    input=cleaned,
                    capture_output=True,
                    text=True,
                    timeout=8,
                    shell=False,
                )
                if proc.returncode == 0:
                    backend = "linux-secret-service"

    _SESSION_KEYS[ACCOUNT_NAME] = cleaned
    return {"configured": True, "backend": backend, "masked_key": mask_api_key(cleaned)}


def get_groq_api_key(*, include_env: bool = True) -> str | None:
    """Retrieve Groq API key from session memory, OS credential store, or GROQ_API_KEY env var."""
    if ACCOUNT_NAME in _SESSION_KEYS and _SESSION_KEYS[ACCOUNT_NAME]:
        return _SESSION_KEYS[ACCOUNT_NAME]
    if sys.platform == "win32":
        try:
            val = _win_cred_read()
            if val:
                _SESSION_KEYS[ACCOUNT_NAME] = val
                return val
        except OSError as exc:
            _LOG.debug("Windows Credential Manager read skipped: %s", exc)
    elif sys.platform == "darwin":
        sec = shutil.which("security")
        if sec:
            proc = subprocess.run(  # noqa: S603
                [sec, "find-generic-password", "-s", SERVICE_NAME, "-a", ACCOUNT_NAME, "-w"],
                capture_output=True,
                text=True,
                timeout=8,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
    else:
        st = shutil.which("secret-tool")
        if st:
            proc = subprocess.run(  # noqa: S603
                [st, "lookup", "service", SERVICE_NAME, "account", ACCOUNT_NAME],
                capture_output=True,
                text=True,
                timeout=8,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()

    if include_env:
        env_key = os.environ.get("GROQ_API_KEY", "").strip()
        if env_key:
            return env_key
    return None


def delete_groq_api_key() -> dict[str, Any]:
    """Delete Groq API key from session memory and OS credential store."""
    _SESSION_KEYS.pop(ACCOUNT_NAME, None)
    if sys.platform == "win32":
        try:
            _win_cred_delete()
        except OSError as exc:
            _LOG.debug("Windows Credential Manager delete skipped: %s", exc)
    elif sys.platform == "darwin":
        sec = shutil.which("security")
        if sec:
            subprocess.run(  # noqa: S603
                [sec, "delete-generic-password", "-s", SERVICE_NAME, "-a", ACCOUNT_NAME],
                capture_output=True,
                text=True,
                timeout=8,
                shell=False,
            )
    else:
        st = shutil.which("secret-tool")
        if st:
            subprocess.run(  # noqa: S603
                [st, "clear", "service", SERVICE_NAME, "account", ACCOUNT_NAME],
                capture_output=True,
                text=True,
                timeout=8,
                shell=False,
            )
    return {"configured": bool(get_groq_api_key()), "backend": detect_credential_backend(), "masked_key": mask_api_key(get_groq_api_key())}


def get_credential_status() -> dict[str, Any]:
    """Return non-secret credential availability metadata suitable for UI/logs."""
    key = get_groq_api_key()
    env_set = bool(os.environ.get("GROQ_API_KEY", "").strip())
    return {
        "configured": bool(key),
        "source": ("session_or_os_store" if (key and not env_set or ACCOUNT_NAME in _SESSION_KEYS) else ("env:GROQ_API_KEY" if env_set else "none")),
        "backend": detect_credential_backend(),
        "masked_key": mask_api_key(key),
    }
