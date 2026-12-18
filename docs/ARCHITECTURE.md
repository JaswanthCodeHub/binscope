# BinScope Architecture (`v1.0.0` Baseline -> `v2.0.0` Target)

## Overview

BinScope is an offline-first, cross-platform binary security analysis, software supply-chain auditing, release regression comparison, and Groq-powered AI security intelligence platform implemented in Python (`>=3.10`).

---

## Current `v1.0.0` Architecture

```text
+------------------------------------------------------------------------+
|                        Interfaces (CLI / Python SDK)                   |
|  binscope.cli (scan, scan-dir, diff, sbom, release, verify, dashboard) |
|  binscope.sdk (BinScopeClient)                                         |
+------------------------------------+-----------------------------------+
                                     |
                                     v
+------------------------------------------------------------------------+
|                Ingestion Safety & Orchestration Layer                  |
|  safety.py  (ArchiveBudget, Zip-Slip, symlink, compression-ratio caps) |
|  perf.py    (64 KiB streaming hash, low/balanced/fast profiles, ctrl)  |
|  cache.py   (content-addressed SQLite/JSON cache)                      |
|  engine.py  (analyze_bytes, analyze_file, scan_directory)              |
+------------------+----------------------------------+------------------+
                   |                                  |
                   v                                  v
+----------------------------------+  +----------------------------------+
|        Format Analyzers          |  | Verification, YARA, Vulns & Gate |
|  pe.py    (PE32/PE+, VS_VERSION) |  |  verify.py (Authenticode/codesign|
|  elf.py   (ELF32/64, RELRO/NX)   |  |            APK/JAR/Sigstore/SHA) |
|  macho.py (Thin + Universal Fat) |  |  integrations/yara_engine.py     |
|  apk.py   (APK/AXML/DEX/WHL/ZIP) |  |  vuln/{version,matcher}.py + DB  |
|  asar.py  (Electron ASAR + JS)   |  |  rules/capabilities.py           |
|  jar.py   (JAR/WAR/Maven POM)    |  |  intelligence.py (policy/explain)|
|  wasm.py  (LEB128 WASM/WASI)     |  |  diff.py & release.py            |
+------------------+---------------+  +------------------+---------------+
                   |                                     |
                   +------------------+------------------+
                                      |
                                      v
+------------------------------------------------------------------------+
|                   Storage, Dashboard & Reporter Layer                  |
|  storage.py (SQLite store) | dashboard/{server,ui}.py (12-page SPA)    |
|  reporters/: terminal, markdown, html, sarif, csv, cyclonedx, spdx     |
+------------------------------------------------------------------------+
```

---

## V2 Target Architecture Extensions (`v1.1.0` – `v2.0.0`)

1. **Worker & Parser Hardening (`v1.1.0`):**
   - Optional `ProcessPoolExecutor` worker isolation for untrusted binary parsing.
   - Pure recursive-descent YARA boolean evaluator (zero `eval()`), XXE-hardened XML parser, CSRF/Host/Path-Root hardened Dashboard API.
2. **Expanded Format & Vulnerability Intelligence (`v1.2.0`):**
   - Modular extractors for `.tar`/`.tgz`/`.tar.bz2`, `.aab`, standalone `.dex`, `.deb`, and OCI image layouts, tracked in `docs/FORMAT_MATRIX.md`.
   - `binscope.vuln.updater` (`binscope update-db`) for opt-in atomic incremental downloads from OSV/GHSA/CISA KEV/EPSS with rollback, SHA-256 checksums, and PURL matching.
3. **Groq-Only AI Assistant & Desktop App (`v1.3.0`):**
   - `src/binscope/ai/`:
     - `groq_client.py`: Official Groq API integration (`api.groq.com/openai/v1`).
     - `model_registry.py`: Dynamic `/models` discovery + strict Groq-only eligibility filter rejecting OpenAI (`gpt-*`, `gpt-oss*`), xAI (`grok*`), Gemini, Claude, OpenRouter, Ollama, and llama.cpp.
     - `router.py`: Task-based routing (fast, advanced reasoning, long-context, vision) with automatic multi-model failover to deterministic `offline_engine.py`.
     - `credentials.py`: OS keyring integration (Windows Credential Manager / macOS Keychain / Linux Secret Service) + `GROQ_API_KEY` env fallback.
     - `retrieval.py`: Local SQLite FTS5 grounded context retrieval & strict binary-data PII/secret redaction.
   - 20-page Light-First Cybersecurity UI + Native Desktop Launcher & cross-platform installers.
4. **Plugins, MCP Server & Enterprise (`v1.4.0`–`v2.0.0`):**
   - Sandboxed plugin loader (`binscope.plugins`), read-only MCP server (`binscope mcp`), optional RBAC/workspace multi-tenancy, PDF/SARIF/SBOM schema gates, and static documentation website.
