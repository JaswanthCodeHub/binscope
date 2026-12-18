# BinScope Development Progress

## Current Phase
**Phase 2 — Performance Engine (`v0.4.0`)** — Implemented, tested (`24/24` passing), and benchmarked in `docs/BENCHMARKS.md`. Ready for PR #3 -> CI -> merge -> `v0.4.0`.

## Verified Checkpoints
- **Phase 0 (`c888e5a`, PR #1):** Merged (`12/12` tests, 6/6 CI jobs).
- **Phase 1 (`88c1fe7`, PR #2, `v0.3.0`):** Merged (`21/21` tests, 6/6 CI jobs).
- **Phase 2 (`phase-2-performance`):** `24/24` tests passing (`0.623s`). Real benchmarks captured in `docs/BENCHMARKS.md`.

## Completed Tasks
- [x] Phase 0: Baseline repository audit & planning docs.
- [x] Phase 1: Security hardening, JAR/WASM, YARA, versioned CVEs, cryptographic `binscope verify`, fuzzing & tamper tests (`v0.3.0`).
- [x] Phase 2: Streaming chunk hashing (`stream_file_hashes`), resource profiles (`low`, `balanced`, `fast`), content-addressed SHA-256 + extension cache (`cache.py`), bounded parallel directory scanning with duplicate deduplication, cancellation/timeout controller, structured JSON logger, `clear-cache` CLI command, and measured benchmarks (`docs/BENCHMARKS.md`).

## Pending Tasks
- [ ] Merge Phase 2 PR #3 and release `v0.4.0`.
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
