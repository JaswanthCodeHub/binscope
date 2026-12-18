# Changelog

All notable changes to **BinScope** are documented in this file.

## [1.1.0] - 2026-12-18

### Security & Hardening
- **YARA Evaluator Hardening (`yara_engine.py`):** Replaced `eval()` condition evaluation with a bounded recursive-descent parser (`_YaraConditionParser`) enforcing depth and token limits (`BS-SEC-001`).
- **XML Security (`analyzers/apk.py`):** Migrated plaintext `AndroidManifest.xml` parsing to `defusedxml` and blocked `<!DOCTYPE` / `<!ENTITY` payloads against XXE and entity-expansion attacks (`BS-SEC-002`).
- **Dashboard & REST API Hardening (`dashboard/server.py`, `storage.py`):** Added loopback `Host` (DNS-rebinding) validation, `Origin`/`Referer` CSRF protection, strict `application/json` body enforcement (`415`), `CSP`/`X-Frame-Options: DENY`/`Referrer-Policy` headers, `Content-Disposition` filename sanitization, configurable `--allowed-root` / `--allow-local-paths` filesystem sandboxing, and settings value validation (`BS-SEC-003`, `BS-SEC-004`).
- **Worker & Parser Isolation (`engine.py`, `verify.py`, `safety.py`):** Added `--isolated-workers` (`ProcessPoolExecutor`), batch scan partial-failure recovery so one malformed file cannot abort a directory scan, default symlink rejection on direct scans, streaming SHA-256 in release bundling, hardened `ZipFile` handling (`NotImplementedError`/CRC/negative-seek recovery discovered via mutation fuzzing), hardened `codesign` argument delimiters (`--`), and switched OSV opt-in client to direct `http.client.HTTPSConnection` (`BS-SEC-005`–`BS-SEC-010`).
- **CI Security Gates:** Added `ruff check src tests` and `bandit -r src --severity-level medium` enforcement in `.github/workflows/security.yml`, alongside `docs/SECURITY_REMEDIATION_REPORT.md`.

## [1.0.0] - 2026-12-18

### Added
- **Enterprise Governance & Security:** Added `docs/THREAT_MODEL.md`, `SUPPORT.md`, `CHANGELOG.md`, `docs/GUIDES.md`, and `.github/workflows/security.yml` self-audit workflow.
- **Cross-Platform 3-OS CI Matrix:** Expanded CI testing across `ubuntu-latest`, `windows-latest`, and `macos-latest` (`Python 3.10`, `3.11`, `3.12`) with explicit least-privilege workflow permissions.
- **Coverage & Hardening Verification:** Added `scripts/coverage_report.py` and expanded regression tests covering version constraints, policy gates, archive limits, and CLI workflows.
- **Verified Dashboard Showcase:** Added real captured dashboard UI preview (`docs/assets/dashboard-preview.png`) and fair comparisons against Ghidra, capa, Trivy, Syft, and VirusTotal in `README.md`.

## [0.7.0] - 2026-12-18

### Added
- **Public Python SDK:** `BinScopeClient` (`binscope.sdk` and exported from `binscope`).
- **SPDX 2.3 & CSV Exporters:** Added `binscope sbom --format spdx`, `binscope scan --format csv|spdx|cyclonedx`, `binscope scan-dir --format csv`, and dashboard export endpoints.
- **SBOM Component Diffing:** `DiffReport.sbom_diff` tracks added, removed, and version-changed components across releases.
- **Developer Ecosystem:** Added reusable policy templates (`examples/policies/`), `examples/gitlab-ci.yml`, `.pre-commit-hooks.yaml`, `docs/API.md`, and VS Code extension scaffold (`integrations/vscode/`).

## [0.6.0] - 2026-12-18

### Added
- **Explainable Security Engine (`intelligence.py`):** Finding consolidation, confidence calibration, offline narrative explanations (`--explain`), time-bounded suppressions with mandatory reason and expiry (`--suppressions`), declarative release policy evaluation (`--policy`), and prompt-injection-sanitized AI adapter interface.

## [0.5.0] - 2026-12-18

### Added
- **Local-First Web Security Dashboard (`binscope dashboard`):** 12-page responsive light/dark UI backed by SQLite report persistence (`storage.py`), retention purge, REST API, and bearer-token auth for non-loopback binds.

## [0.4.0] - 2026-12-18

### Added
- **Performance Engine (`perf.py`, `cache.py`):** 64 KiB streaming chunk hashing, `low`/`balanced`/`fast` resource profiles, content-addressed SHA-256 + extension disk cache, bounded parallel directory scanning with duplicate deduplication, cancellation/timeout controller, structured JSON logs, and measured benchmarks (`docs/BENCHMARKS.md`).

## [0.3.0] - 2026-12-18

### Added
- **Security Hardening & Format Expansion:** Archive bomb, Zip-Slip traversal, symlink, and recursion depth protections (`safety.py`); magic-vs-extension mismatch detection; Java JAR/WAR (`jar.py`) & WebAssembly (`wasm.py`) analyzers; PE `VS_VERSION_INFO` & Wheel `METADATA` component extraction.
- **Cryptographic Signature Verification (`verify.py`, `binscope verify`):** Distinct verification statuses across Authenticode, Mach-O CodeDirectory, APK, JAR, Sigstore bundles, and `SHA256SUMS.txt`.
- **YARA & CVE Intelligence:** Optional `yara-python` + offline fallback (`yara_engine.py`), version-aware CVE matching (`vuln/`) with curated offline DB, freshness warnings, and opt-in OSV lookup.

## [0.2.0] - 2026-12-18

### Added
- Batch release directory auditing (`binscope scan-dir`), CycloneDX v1.5 SBOM (`binscope sbom`), unified `binscope release` bundle generator, `Dockerfile`, and automated GitHub Release workflow.

## [0.1.0] - 2026-12-18

### Added
- Initial release with pure-Python PE, ELF, Mach-O, Electron ASAR, and Android APK/AXML parsers, release diff engine (`binscope diff`), custom YAML rules, REA bundle integration, GitHub Action, and Terminal/JSON/SARIF/Markdown/HTML reporters.
