# BinScope Security Audit (Baseline `v0.2.0`)

**Audit Date:** 2026-12-18  
**Audited Commit:** `9e86456` (`v0.2.0`)  
**Baseline Test Run:** `python -m unittest discover -s tests -v` — 12/12 passed (`0.101s`)

---

## Executive Summary

The `v0.2.0` baseline provides clean pure-Python parsing for PE, ELF, Mach-O, ASAR, APK/AXML, and ZIP/WHL alongside release diffing and SARIF/HTML/Markdown/CycloneDX output. However, before handling untrusted adversarial inputs at scale or functioning as an enterprise verification gate, several parser safety, signature-trust, and analytical accuracy gaps must be resolved in Phase 1 (`v0.3.0`).

---

## Identified Vulnerabilities & Weaknesses

### 1. Archive Bomb & Resource Exhaustion Risks (High)
- **File:** `src/binscope/analyzers/indicators.py` (`load_binary_file`)
  - Calls `Path(path).read_bytes()` without checking file size first. An oversized input file can exhaust host RAM.
- **File:** `src/binscope/analyzers/apk.py` (`analyze_apk_or_zip`)
  - Enforces per-member `MAX_ARCHIVE_SCAN_FILE_BYTES` (16 MiB), **but lacks**:
    - Cumulative uncompressed byte budget across all archive members (many 15 MiB members or nested archives still exhaust memory).
    - Compression ratio enforcement (classic Zip-bomb ratio e.g. `> 100:1`).
    - Zip-Slip path traversal detection (`..` segments, leading `/`, drive letters) and symlink entry checks (`external_attr` `S_IFLNK`).
- **File:** `src/binscope/analyzers/asar.py` (`analyze_asar`)
  - `_walk_asar_tree` recurses blindly on nested `files` JSON keys without a max tree-depth guard (`RecursionError` on adversarial deeply nested ASAR headers) and does not flag path-traversal keys (`../`).

### 2. Signature Presence vs. Cryptographic Validity Confusion (High)
- **File:** `src/binscope/analyzers/pe.py`, `macho.py`, `apk.py`
  - Currently collapses signatures into `hardening.signed: bool | None`.
  - In PE, `win_len > 8` sets `signed = True` without validating the PKCS#7 structure, Authenticode PE digest, certificate validity, or trust store.
  - In Mach-O, `LC_CODE_SIGNATURE` presence sets `signed = True` without inspecting `SuperBlob` / `CodeDirectory` hashes.
  - In APK, `META-INF/*.RSA` or `"APK Sig Block 42"` substring sets `signed = True` without checking APK Signing Block structural validity or manifest digest integrity.
  - **Fix:** Introduce structured `SignatureVerification` status (`valid`, `invalid`, `unsigned`, `untrusted`, `unsupported`, `verification_unavailable`) and dedicated verification routines.

### 3. Missing File Type Mismatch Detection (Medium)
- **File:** `src/binscope/utils.py`, `src/binscope/engine.py`
  - When a file's extension contradicts its magic bytes (e.g., an ELF or PE disguised as `.txt`, `.jpg`, `.pdf`, or `.apk`), BinScope parses by magic bytes but does not raise a format-mismatch finding.

### 4. Parser Edge Cases & Integer Bounds (Medium)
- **File:** `src/binscope/analyzers/pe.py`, `elf.py`, `macho.py`
  - Need explicit negative/overflow validation on `lfanew`, `e_phoff`, `e_shoff`, `p_offset + p_filesz`, `sh_offset + sh_size`, and Mach-O fat slice overlaps.
  - Need explicit PE `VS_VERSION_INFO` resource extraction so component versions can feed accurate CVE matching.

### 5. Missing Security Intelligence Capabilities (Functional Gaps)
- No YARA integration (local rule loading, metadata, timeout/limits, fallback).
- No version-aware CVE matching or offline vulnerability database with freshness tracking.
- No suppression policy (`reason`, `expiry`) or release policy engine (`.binscope-policy.yml`).
- No JAR or WebAssembly (`.wasm`) analyzers.

---

## Verified Existing Strengths (Preserved)
- Zero arbitrary code execution during static analysis (no `eval`, `exec`, `subprocess` execution of target binaries).
- HTML reports (`html_report.py`, `release.py`) escape dynamic strings via `html.escape(..., quote=True)` and verified via XSS regression test.
- Secrets extracted by `indicators.py` are redacted before storage/output (`redact_secret`).
- Authenticode byte range exclusion prevents false-positive HTTP endpoint alerts on Windows PKI CRL/OCSP URLs.
