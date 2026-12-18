# BinScope Master Implementation Plan (`v0.2.0` -> `v1.0.0`)

## Baseline Checkpoint
- **Current Release:** `v0.2.0` (`9e86456`)
- **Baseline Tests:** 12/12 passing (`unittest`)
- **CI Status:** Passing across Ubuntu & Windows (`Python 3.10`, `3.11`, `3.12`)

---

## Phase 0 — Complete Repository Audit (Current)
- Audit repository structure, Git history, parsers, reporters, CI/CD, and tests.
- Produce `docs/ARCHITECTURE.md`, `docs/SECURITY_AUDIT.md`, `docs/IMPLEMENTATION_PLAN.md`, and `docs/PROGRESS.md`.
- Merge via isolated PR and record checkpoint.

## Phase 1 — Security Hardening and Accuracy (`v0.3.0`)
- **Parser Security Hardening:** Cumulative archive size budgets, compression-ratio bomb checks, Zip-Slip path traversal checks, symlink detection, JSON nesting depth caps, file size bounds, and malformed header fuzz/regression tests.
- **Format Coverage Expansion:**
  - Magic-vs-extension mismatch detection across all inputs.
  - PE `VS_VERSION_INFO` version metadata extraction.
  - New `analyzers/jar.py` (JAR/WAR `MANIFEST.MF`, `pom.properties`, JAR signatures, embedded native libs).
  - New `analyzers/wasm.py` (WebAssembly binary sections, LEB128 decoder, WASI/host imports, exports, memory limits, custom sections, data-segment IOCs).
- **Digital Signature Verification (`binscope/verify.py` + `binscope verify`):**
  - Distinct statuses: `valid`, `invalid`, `unsigned`, `untrusted`, `unsupported`, `verification_unavailable`.
  - Authenticode (`cryptography` CMS/PKCS#7 + PE authenticode hash verification + optional OS trust verify), Apple `LC_CODE_SIGNATURE` SuperBlob/CodeDirectory parser, APK v1/v2 block validator, Sigstore bundle verifier (`.sigstore` / `.bundle`), and `SHA256SUMS.txt` verifier.
- **YARA Integration (`binscope/integrations/yara_engine.py`):**
  - Optional `yara-python` engine + pure-Python offline YARA-subset fallback, rule directory loading, syntax validation, metadata, confidence, timeouts, and size limits.
- **Vulnerability Intelligence (`binscope/vuln/`):**
  - Offline bundled CVE knowledge base + freshness check (`database_timestamp`), version-aware semver/range matching (`version_in_range`), and optional opt-in OSV (`api.osv.dev`) / NVD adapter.
- Release `v0.3.0` after full tests and CI pass.

## Phase 2 — Performance Engine (`v0.4.0`)
- Streaming file hashing and chunked reads (`64 KiB` chunks).
- Bounded parallel worker scanning (`ThreadPoolExecutor` / `ProcessPoolExecutor` with configurable profiles: `low`, `balanced`, `fast`).
- Content-addressed disk cache (`~/.cache/binscope/` or configurable) and incremental directory scanning.
- Duplicate SHA-256 detection, structured JSON logging, scan cancellation & per-file timeouts.
- Real measured benchmarks published in `docs/BENCHMARKS.md`.
- Release `v0.4.0`.

## Phase 3 — Professional Security Dashboard (`v0.5.0`)
- Zero-heavy-dependency local-first web server (`binscope dashboard`, bound to `127.0.0.1` by default; optional token auth when bound non-locally).
- Local SQLite report store with configurable retention, deletion, and export.
- 12-view responsive dark/light UI: Security Overview, Binary Scanner, Directory Scanner, Release Comparison, Vulnerability Center, Binary Structure Explorer, SBOM Explorer, Signature Verification, YARA Rule Manager, Scan History, Security Reports, Settings.
- Automated HTTP API & UI smoke tests + real screenshots.
- Release `v0.5.0`.

## Phase 4 — Intelligent Security Analysis (`v0.6.0`)
- Evidence-based risk scoring, confidence calibration, duplicate finding consolidation, deterministic offline remediation explanations.
- Policy suppressions with justification and expiration dates (`--suppressions`).
- Pluggable AI explanation adapter (disabled by default, strict prompt-injection boundary treating all binary text as untrusted data, grounded strictly in Finding Evidence IDs).
- Release `v0.6.0`.

## Phase 5 & 6 — Advanced Release Intelligence & Developer Ecosystem (`v0.7.0`)
- Declarative `.binscope-policy.yml` release gates (block critical CVEs, invalid signatures, prohibited capabilities, unsigned warnings).
- Expanded exports: SPDX 2.3 JSON SBOM, CSV summary, plus schema validation tests for SARIF 2.1.0, CycloneDX 1.5, and SPDX 2.3.
- Clean public Python SDK (`binscope.sdk`), documented REST API (`docs/API.md`), GitLab CI template, pre-commit hook config (`.pre-commit-hooks.yaml`), and VS Code extension package (`integrations/vscode/`).
- Release `v0.7.0`.

## Phase 7, 8, 9 & 10 — Enterprise Security, Testing, Growth & Production (`v1.0.0`)
- macOS added to CI matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`), coverage measurement targeting >=90% on security-critical modules, parser fuzzing harness, SBOM/SARIF schema validation tests.
- Complete documentation suite (`CHANGELOG.md`, `SUPPORT.md`, `docs/THREAT_MODEL.md`, user-persona guides, fair comparison vs Ghidra/capa/Trivy/Syft/VirusTotal).
- Final verification checklist and `v1.0.0` production release.
