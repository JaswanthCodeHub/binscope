# BinScope Architecture

## Overview

BinScope is an offline-first, cross-platform binary security analysis, software supply-chain auditing, and release-comparison platform implemented in Python (`>=3.10`).

## Current Baseline Architecture (`v0.2.0`)

```text
+-------------------------------------------------------------------+
|                           CLI Layer                               |
|  binscope.cli: scan | scan-dir | diff | sbom | release | rules    |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                    Orchestration & Diff Layer                     |
|  binscope.engine  (analyze_file, analyze_bytes, scan_directory)   |
|  binscope.diff    (diff_reports: hardening, imports, IOCs, files) |
|  binscope.release (build_release_bundle: checksums, SBOMs, SARIF) |
+---------+-----------------------------------+---------------------+
          |                                   |
          v                                   v
+------------------------------+   +--------------------------------+
|     Format Analyzers         |   |    Rules & Integrations        |
|  analyzers/pe.py   (PE/PE+)  |   |  rules/capabilities.py         |
|  analyzers/elf.py  (ELF32/64)|   |  integrations/rea.py           |
|  analyzers/macho.py (Thin/Fat|   |                                |
|  analyzers/asar.py (Electron)|   +----------------+---------------+
|  analyzers/apk.py  (APK/AXML)|                    |
|  analyzers/indicators.py     |                    |
+--------------+---------------+                    |
               |                                    |
               +-----------------+------------------+
                                 |
                                 v
+-------------------------------------------------------------------+
|                        Reporter Layer                             |
|  terminal.py | markdown.py | sarif.py | html_report.py | sbom.py  |
+-------------------------------------------------------------------+
```

## Target v1.0.0 Layered Architecture

1. **Ingestion & Resource Safety Guard (`v0.3.0` + `v0.4.0`):**
   - Streaming chunk hasher, magic-vs-extension mismatch detector, cumulative archive decompression budgets, Zip-Slip / symlink / recursion guards, bounded memory limits.
2. **Format Parsers (`v0.3.0`):**
   - PE/DLL (plus `VS_VERSION_INFO` extraction), ELF, Mach-O (Thin + Universal Fat), APK/AXML, Electron ASAR, ZIP, Python Wheels (`.whl`), Java Archives (`.jar`), and WebAssembly (`.wasm`).
3. **Verification & Intelligence Engines (`v0.3.0`–`v0.6.0`):**
   - **Signature Verifier:** Distinguishes `valid`, `invalid`, `unsigned`, `untrusted`, `unsupported`, and `verification_unavailable` across Authenticode, Apple Code Signatures, APK signatures, Sigstore bundles, and `SHA256SUMS.txt`.
   - **YARA Engine:** Optional `yara-python` adapter + built-in offline YAML/YARA fallback with validation, metadata, confidence, and timeouts.
   - **Vulnerability Intelligence:** Version-aware CVE matcher backed by offline bundled + updatable DB with freshness timestamps and optional opt-in OSV/NVD sync.
   - **Explainable Policy & Triage Engine:** Suppression files (with reason & expiry), finding deduplication, confidence scoring, release policies (`.binscope-policy.yml`), and deterministic offline explanations (+ optional pluggable AI adapter treating all binary strings as untrusted data).
4. **Performance Engine (`v0.4.0`):**
   - Content-addressed SQLite/JSON cache, bounded worker pools, incremental directory diffs, cancellation/timeouts, and low/balanced/fast resource profiles.
5. **Local-First Dashboard & Developer Ecosystem (`v0.5.0`–`v0.7.0`):**
   - Localhost-bound web dashboard with 12 views, REST API, Python SDK, SPDX & CSV exports, GitLab CI, pre-commit hook, and VS Code extension package.
