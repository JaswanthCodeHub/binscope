# BinScope Development Progress

## Current Phase
**Phase 4 — Intelligent Security Analysis (`v0.6.0`)** — Implemented & tested (`31/31` tests passing). Ready for PR #5 -> CI -> merge -> `v0.6.0`.

## Verified Checkpoints
- **Phase 0 (`c888e5a`, PR #1):** Merged (`12/12` tests, 6/6 CI jobs).
- **Phase 1 (`88c1fe7`, PR #2, `v0.3.0`):** Merged (`21/21` tests, 6/6 CI jobs).
- **Phase 2 (`1a26bed`, PR #3, `v0.4.0`):** Merged (`24/24` tests, 6/6 CI jobs, `docs/BENCHMARKS.md`).
- **Phase 3 (`db3915d`, PR #4, `v0.5.0`):** Merged (`27/27` tests, 6/6 CI jobs).
- **Phase 4 (`phase-4-intelligence`):** `31/31` tests passing (`intelligence.py`, suppressions with expiry, policy evaluation, deterministic offline explainability, AI untrusted-input sanitization).

## Completed Tasks
- [x] Phase 0–3 (`v0.2.0`–`v0.5.0`).
- [x] Phase 4: Finding consolidation & confidence calibration, time-bounded suppressions with mandatory reason (`--suppressions`), declarative security policies (`--policy`), offline deterministic explanation engine (`--explain`), prompt-injection sanitizer & grounded AI adapter validation.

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
