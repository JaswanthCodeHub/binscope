# BinScope Development Progress

## Current Phase
**Phase 1 — Security Hardening and Accuracy (`v0.3.0`)** — Implemented & tested; ready for PR #2 -> CI -> merge -> `v0.3.0` release, then Phase 2 (`v0.4.0`).

## Verified Checkpoints
- **Phase 0 (`c888e5a`, PR #1):** Merged after 6/6 CI checks passed. Baseline `v0.2.0` (`12/12` tests).
- **Phase 1 (`phase-1-security-hardening`):** `21/21` unit, integration, fuzz, archive-safety, YARA, CVE, and cryptographic signature verification tests passing (`0.436s`). Verified real Authenticode signatures on `git.exe` (`Johannes Schindelin`) and `python312.dll` (`Python Software Foundation`).

## Completed Tasks
- [x] Phase 0: Complete repository audit & baseline docs (`ARCHITECTURE.md`, `SECURITY_AUDIT.md`, `IMPLEMENTATION_PLAN.md`, `PROGRESS.md`).
- [x] Phase 1: Parser safety budgets (`ArchiveBudget`), Zip-Slip path traversal detection, symlink rejection, compression-ratio bomb checks, ASAR JSON recursion depth limit, file size read cap.
- [x] Phase 1: File extension vs magic mismatch detection (`FORMAT-EXTENSION-MISMATCH`).
- [x] Phase 1: New Java JAR/WAR analyzer (`analyzers/jar.py`) + WebAssembly binary analyzer (`analyzers/wasm.py`) + PE `VS_VERSION_INFO` & Wheel `METADATA` component extraction.
- [x] Phase 1: Cryptographic signature verification (`verify.py` + `binscope verify`) distinguishing `valid`, `invalid`, `unsigned`, `untrusted`, `unsupported`, and `verification_unavailable` across Authenticode, Mach-O CodeDirectory, APK, JAR, Sigstore bundles, and `SHA256SUMS.txt`.
- [x] Phase 1: YARA integration (`integrations/yara_engine.py`) with optional `yara-python` + built-in offline YARA parser fallback, rule validation, metadata, and timeouts.
- [x] Phase 1: Version-aware CVE matching (`vuln/`) with offline curated database, freshness checks, and optional opt-in OSV lookup.

## Pending Tasks
- [ ] Merge Phase 1 PR #2 and release `v0.3.0`.
- [ ] Phase 2 (`v0.4.0`): Streaming hashing, bounded parallel workers, content-addressed cache, incremental scanning, resource profiles, measured benchmarks.
- [ ] Phase 3 (`v0.5.0`): Local-first 12-page web dashboard + SQLite history store (`binscope dashboard`).
- [ ] Phase 4 (`v0.6.0`): Explainable risk engine, suppressions with expiry, policy evaluation, optional AI adapter.
- [ ] Phase 5–6 (`v0.7.0`): Advanced release policies, SPDX/CSV exports, Python SDK, GitLab CI, pre-commit, VS Code extension.
- [ ] Phase 7–10 (`v1.0.0`): Enterprise docs, 3-OS CI & coverage, production release `v1.0.0`.

## Changed Files (Branch `phase-1-security-hardening`)
- `pyproject.toml`, `README.md`, `docs/PROGRESS.md`, `docs/SECURITY_AUDIT.md`
- `src/binscope/__init__.py`, `models.py`, `safety.py`, `utils.py`, `engine.py`, `diff.py`, `verify.py`, `cli.py`, `release.py`
- `src/binscope/analyzers/` (`pe.py`, `elf.py`, `asar.py`, `apk.py`, `indicators.py`, `jar.py`, `wasm.py`)
- `src/binscope/integrations/yara_engine.py`
- `src/binscope/rules/capabilities.py`
- `src/binscope/reporters/` (`terminal.py`, `sbom.py`, `html_report.py`)
- `src/binscope/vuln/` (`__init__.py`, `version.py`, `matcher.py`, `data/offline_cves.json`)
- `tests/fixtures.py`, `tests/test_phase1_security.py`

## Known Limitations
- Offline Windows Authenticode OS root trust check (`WinVerifyTrust`) runs natively on Windows; on Linux/macOS hosts, Authenticode verifies the PE SHA-256/SHA-1 digest against PKCS#7 and reports `verification_unavailable` for OS root trust.
- Offline Mach-O verification validates `CodeDirectory` code-slot page hashes everywhere and invokes `codesign --verify` on macOS; non-macOS hosts cannot verify Apple CA chains offline.
- Offline CVE matching covers curated advisories unless `--online-osv` or a custom `--cve-db` is provided.

## Blockers
- None.

## Exact Next Action
Commit Phase 1 (`v0.3.0`) on `phase-1-security-hardening`, open PR #2, verify CI passes, merge to `main`, push tag `v0.3.0`, then begin Phase 2 (`v0.4.0`).
