# BinScope Development Progress

## Current Phase
**Phases 5 & 6 — Advanced Release Security Intelligence & Developer Ecosystem (`v0.7.0`)** — Implemented & tested (`32/32` tests passing). Ready for PR #6 -> CI -> merge -> `v0.7.0`.

## Verified Checkpoints
- **Phase 0 (`c888e5a`, PR #1):** Merged (`12/12` tests, 6/6 CI jobs).
- **Phase 1 (`88c1fe7`, PR #2, `v0.3.0`):** Merged (`21/21` tests, 6/6 CI jobs).
- **Phase 2 (`1a26bed`, PR #3, `v0.4.0`):** Merged (`24/24` tests, 6/6 CI jobs, `docs/BENCHMARKS.md`).
- **Phase 3 (`db3915d`, PR #4, `v0.5.0`):** Merged (`27/27` tests, 6/6 CI jobs).
- **Phase 4 (`379f2bb`, PR #5, `v0.6.0`):** Merged (`31/31` tests, 6/6 CI jobs).
- **Phases 5–6 (`phase-5-6-ecosystem`):** `32/32` tests passing (`BinScopeClient` SDK, SPDX 2.3, CycloneDX 1.5, SARIF 2.1.0 schema checks, CSV, SBOM diff, GitLab CI, pre-commit, VS Code extension scaffold).

## Completed Tasks
- [x] Phase 0–4 (`v0.2.0`–`v0.6.0`).
- [x] Phases 5–6: Public `BinScopeClient` Python SDK (`sdk.py`), SPDX 2.3 (`spdx.py`), CSV (`csv_report.py`), `sbom_diff` inside `DiffReport`, reusable policies (`examples/policies/`), GitLab CI (`examples/gitlab-ci.yml`), `.pre-commit-hooks.yaml`, `docs/API.md`, VS Code extension (`integrations/vscode/`), and schema-validated export tests.

## Pending Tasks
- [ ] Merge Phases 5–6 PR #6 and release `v0.7.0`.
- [ ] Phases 7–10 (`v1.0.0`): Enterprise docs (`CHANGELOG.md`, `SUPPORT.md`, `docs/THREAT_MODEL.md`), 3-OS CI (`ubuntu-latest`, `windows-latest`, `macos-latest`) + coverage measurement + permission hardening, complete README & persona guides, and verified `v1.0.0` release.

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
