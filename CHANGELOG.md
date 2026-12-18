# Changelog

All notable changes to **BinScope** are documented in this file.

## [1.5.0] - 2026-12-18

### Added & Enhanced
- **Optional Enterprise Workspaces, RBAC & Audit Logs (`src/binscope/enterprise/tenants.py`):** Added multi-workspace isolation, SHA-256 hashed API tokens (`bsk_*`) returned once on creation, role-based access control (`viewer`/`analyst`/`admin`), workspace bundle export, deletion, and immutable SQLite audit logs — strictly opt-in while preserving the zero-login local default.
- **Opt-In Redacted Enterprise Integrations (`src/binscope/enterprise/integrations.py`):** Added Jira, Slack, Common Event Format (CEF) SIEM event builders, secret/path redaction, HTTPS + SSRF-guarded webhook delivery (`allow_external=True` opt-in).
- **Pure-Python Valid PDF 1.4 Report Exporter (`src/binscope/reporters/pdf_report.py`):** Added `--format pdf` on `binscope scan` and `binscope diff`, HTTP `?format=pdf` export, and Page 14 `PDF` export button with zero external runtime dependencies.
- **Comprehensive Branch & Security Test Expansion (`tests/test_phase10_enterprise_pdf.py`, `tests/test_phase11_coverage_expansion.py`):** Expanded parser edge-case, signature, archive-safety, Groq failover/credentials, enterprise RBAC, and CLI/REST coverage.

## [1.4.0] - 2026-12-18

### Added & Enhanced
- **Extended Release Security Gates & Historical Trends (`intelligence.py`, `storage.py`):** Added policy checks for `require_sbom`, `require_fresh_db_days`, `blocked_purls`, `block_kev_cves`, `block_high_cves`, `block_incomplete_scans`, `require_hardening`, and `block_new_secrets`, plus `ReportStore.get_release_trends()` and `GET /api/trends`.
- **Validated & Permission-Scoped Plugin Ecosystem (`src/binscope/plugins/`, CLI `binscope plugin`, Dashboard Page 16):**
  - Added SHA-256 entrypoint digest verification, disabled-by-default installation quarantine, relative-path & symlink barriers, permission allowlists, isolated error boundaries, and hard Groq-only AI policy checks blocking non-Groq AI providers.
  - Added sample rule plugin (`examples/plugins/sample_banner_rule/`) and `docs/PLUGIN_DEVELOPMENT.md`.
- **Read-Only Workspace-Scoped MCP Server (`src/binscope/mcp_server.py`, `binscope mcp`):** Pure-Python JSON-RPC 2.0 stdio MCP server exposing 6 read-only tools (`binscope_scan`, `binscope_inspect_metadata`, `binscope_compare_releases`, `binscope_generate_sbom`, `binscope_verify_signature`, `binscope_explain_report`) with strict directory/symlink enforcement.
- **Developer Ecosystem, Formal Schemas & PyPI Prep:** Added formal JSON Schemas (`docs/schemas/`), Jenkins (`examples/ci/Jenkinsfile`) and Azure Pipelines (`examples/ci/azure-pipelines.yml`) templates, VS Code release-comparison & desktop commands, and OIDC PyPI Trusted Publishing workflow (`.github/workflows/pypi-publish.yml`). Note: checked `https://pypi.org/pypi/binscope/json` (HTTP 404 — package name available; publishing requires repository owner PyPI Trusted Publishing enrollment).

## [1.3.0] - 2026-12-18

### Added & Enhanced
- **Groq-Only AI Security Assistant (`src/binscope/ai/`):**
  - Strictly enforces Groq (`api.groq.com`) for external AI inference while keeping 100% of binary scanning and fallback explanations functional offline. Explicitly blocks OpenAI (`gpt-*`, `openai/gpt-oss-*`), xAI (`grok*`), Google Gemini, Anthropic Claude, OpenRouter, Ollama, and `llama.cpp`.
  - Dynamic Groq `/openai/v1/models` catalog discovery with family/capability eligibility filtering (`fast`, `reasoning`, `long_context`, `vision`) and automatic multi-model failover falling back safely to the deterministic **Offline Security Explanation Engine**.
  - Cross-platform OS Credential Manager key storage (Windows Credential Manager `CredWriteW`, macOS Keychain, Linux `secret-tool`, or session memory) — never requiring manual `.env` files or storing keys in SQLite/JSON/HTML outputs.
  - Local SQLite `FTS5` grounded retrieval (`retrieval.py`), privacy preview + secret/filesystem path redaction, and untrusted-string prompt-injection sanitization.
- **20-Page Light-First UI & Cross-Platform Desktop Application (`src/binscope/desktop/`, `dashboard/ui.py`):**
  - Upgraded the SPA from 12 to 20 interactive pages defaulting to a neutral, accessible professional light theme with optional dark theme toggle, drag-and-drop binary scanning, Release Comparison, Policy Manager, VulnDB updates, System Diagnostics, and Groq AI chat sidebar.
  - Added native `binscope desktop` launcher (`PySide6` QtWebEngine -> installed Edge/Chrome `--app` standalone shell -> browser fallback), native OS file/folder pickers, and Windows/macOS/Linux PyInstaller bundling specification (`scripts/build_desktop_package.py`).
- **CLI & REST API Additions:** Added `binscope ai (ask|status|configure|models|preview)` and `binscope desktop` CLI subcommands plus `/api/ai/*`, `/api/policy/evaluate`, `/api/vulndb*`, `/api/diagnostics`, and `/api/desktop/*` HTTP endpoints.

## [1.2.0] - 2026-12-18

### Added & Enhanced
- **Expanded Format Support & Matrix (`analyzers/containers.py`, `docs/FORMAT_MATRIX.md`):** Added deep extraction & inspection for `.tar`/`.tgz`/`.tar.bz2`/`.tar.xz`, Debian `.deb` (`ar` + `control.tar` + `data.tar` + SUID/SGID detection), Android `.aab` & standalone `.dex`, and OCI image layouts (`index.json`, root user flag, redacted env vars), alongside honest header-only metadata extraction for `.rpm`, `.7z`, `.msi`, and `.obj`/`.o` COFF objects.
- **Deep Static Metadata (`elf.py`, `pe.py`, `utils.py`, `perf.py`, `verify.py`):** Added single-pass streaming **SHA-512** (+ optional **BLAKE3**), ELF `.note.gnu.build-id`, `.comment` compiler signatures, DWARF debug detection, PE Rich header / compiler hints, Package URL (`purl`) extraction, and explicit `expired` / `revoked` cryptographic certificate status distinctions.
- **Vulnerability Database Engine (`vuln/updater.py`, `binscope update-db`):** Added atomic offline/opt-in database updates supporting OSV ecosystem feeds, CISA KEV flags, FIRST EPSS scores, local feed bundles, PURL/CPE matching, alias deduplication, withdrawn advisory filtering, SHA-256 integrity verification, 1-command rollback (`--rollback`), and cache invalidation on DB updates.
- **Risk Classification & Evaluation Corpus (`rules/capabilities.py`, `scripts/eval_corpus.py`, `docs/EVALUATION_METRICS.md`):** Separated findings into `confirmed_vulnerability`, `potential_vulnerability`, `suspicious_indicator`, `informational`, and `incomplete_analysis`, with non-malware caveats on heuristics and measured Precision/Recall/F1 metrics.
- **High-Scale Benchmarks & Checkpoints (`scripts/benchmark.py`, `docs/BENCHMARKS.md`, `perf.py`):** Added `ScanCheckpoint` directory resume tracking and measured Windows 11 benchmarks spanning 100 unique files, 1,000 mixed artifacts, an 8 MiB PE binary, cold vs. warm cache, and 100-artifact report generation.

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
