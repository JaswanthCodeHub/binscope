# BinScope Threat Model

## Scope & Architecture Boundaries

BinScope is a static binary inspection, supply-chain auditing, and release-comparison platform. **BinScope never executes untrusted target binaries.**

## Assets & Trust Boundaries

1. **Untrusted Inputs:**
   - Binary executables, libraries, archives (`.exe`, `.dll`, `.so`, `.dylib`, `.apk`, `.jar`, `.asar`, `.wasm`, `.whl`, `.zip`).
   - Extracted strings, PDB paths, XML manifests, `package.json`, and archive filenames.
   - Custom YAML rules, YARA rules, and Sigstore/REA bundles supplied by operators.
2. **Protected Assets:**
   - Host filesystem, memory, and CPU availability.
   - Browser / viewer rendering HTML reports or the local dashboard.
   - Downstream CI/CD release verdicts and optional AI explanation providers.

## Threat Scenarios & Implemented Controls

| Threat | Mitigation Implemented in BinScope |
|---|---|
| **Archive Bombs / Memory Exhaustion** | `ArchiveBudget` enforces top-level `max_file_bytes` (32–256 MiB by profile), per-member cap (16 MiB), cumulative uncompressed byte cap (64 MiB), and pre-decompression compression-ratio threshold (`50:1`) plus streaming read cutoff in `read_zip_member_safely`. |
| **Zip-Slip Path Traversal & Symlinks** | `is_unsafe_archive_path` blocks `..`, absolute paths, Windows drive letters, and null bytes; `is_zip_symlink` skips symbolic link entries (`S_IFLNK`). |
| **Deeply Nested JSON / Header Loops** | `asar.py` bounds recursive `files` JSON traversal (`max_json_depth = 32`); PE/ELF/Mach-O/WASM parsers cap section/symbol counts and bounds-check every offset. |
| **Extension Spoofing** | `check_extension_mismatch` compares filename extension against verified magic bytes and raises `FORMAT-EXTENSION-MISMATCH`. |
| **Stored XSS via Malicious Binary Strings** | All dynamic fields in static HTML (`html_report.py`, `release.py`, `cli.py`) pass through `html.escape(..., quote=True)`. The web dashboard renders API values exclusively via DOM `textContent`, never `innerHTML`. |
| **Signature Spoofing / Presence Confusion** | `verify.py` verifies cryptographic digests/Page Hashes/PKCS#7 structure and separates `valid`, `invalid`, `untrusted`, `unsigned`, `unsupported`, and `verification_unavailable`. |
| **Prompt Injection in Extracted Strings** | `intelligence.py` strips control characters and filters instruction-override patterns (`sanitize_untrusted_text`), marks payloads as untrusted data, and rejects AI outputs citing non-existent CVEs (`validate_ai_explanation`). |
| **Unintended External Data Exposure** | All core commands operate 100% offline. Online OSV queries require explicit `--online-osv`. The dashboard binds to `127.0.0.1` by default and enforces a cryptographic Bearer token if bound to a non-loopback address. |

## Explicit Security Limitations

- **Static-only inspection:** Heavily obfuscated, encrypted, or packed runtime payloads cannot be deobfuscated statically without dedicated dynamic or manual reverse engineering (e.g., via Ghidra/JADX/REA).
- **Cross-OS root trust:** Full OS certificate chain verification (`WinVerifyTrust` on Windows, `codesign` on macOS) requires running on the target OS with its local trust store; on other hosts BinScope verifies cryptographic file digests cleanly and reports `verification_unavailable` for OS root trust.
- **Offline CVE DB scope:** Built-in `offline_cves.json` covers a curated advisory set unless updated or paired with `--online-osv`.
- **YAML rule parsing:** Custom rules and policies use `yaml.safe_load` only, never `yaml.load`.
