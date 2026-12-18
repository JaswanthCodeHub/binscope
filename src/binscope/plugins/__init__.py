"""Validated, SHA-256 checked, permission-scoped plugin manager for BinScope."""

from __future__ import annotations

from binscope.plugins.manager import (
    ALLOWED_PLUGIN_KINDS,
    ALLOWED_PLUGIN_PERMISSIONS,
    PluginManifestError,
    PluginManager,
    PluginValidationResult,
)

__all__ = [
    "ALLOWED_PLUGIN_KINDS",
    "ALLOWED_PLUGIN_PERMISSIONS",
    "PluginManifestError",
    "PluginManager",
    "PluginValidationResult",
]
