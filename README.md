# BinScope

[![CI](https://github.com/JaswanthCodeHub/binscope/actions/workflows/ci.yml/badge.svg)](https://github.com/JaswanthCodeHub/binscope/actions/workflows/ci.yml)
[![Security Self-Audit](https://github.com/JaswanthCodeHub/binscope/actions/workflows/security.yml/badge.svg)](https://github.com/JaswanthCodeHub/binscope/actions/workflows/security.yml)
[![Release](https://github.com/JaswanthCodeHub/binscope/actions/workflows/release.yml/badge.svg)](https://github.com/JaswanthCodeHub/binscope/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

**Offline-first binary security analysis, software supply-chain auditing, and release-comparison intelligence.**

BinScope inspects compiled executables, mobile apps, desktop bundles, Java archives, WebAssembly modules, and release directories **without requiring source code, cloud uploads, or paid APIs** — delivering grounded findings, cryptographic signature verification, CycloneDX/SPDX SBOMs, SARIF alerts, behavioral release diffs, and a local 12-page cybersecurity dashboard.

---

## What Is the Use of BinScope? (For Every User & Every Build)

| User Persona | How BinScope Helps |
|---|---|
| **Everyday Users & IT Admins** | Inspect downloaded `.exe`, `.apk`, or `.asar` apps locally before installing — review embedded URLs, Android permissions, leaked secrets, hardening flags, and signature status. |
| **Developers & Maintainers** | Run `binscope release ./dist` on every build to generate `SHA256SUMS.txt`, SARIF, HTML/Markdown audit summaries, and CycloneDX/SPDX SBOMs for GitHub Releases. |
| **DevSecOps & Release Teams** | Gate CI/CD releases with `binscope diff v1.0 v1.1 --policy strict-release.yml` to block hardening regressions, dropped signatures, critical CVEs, or unexpected network endpoints. |
| **Security & Reverse Engineers** | Triage PE, ELF, Mach-O, APK, ASAR, JAR, and WASM artifacts in seconds with optional YARA rules, then export `--rea-plan` or import `--rea-bundle` for deep Ghidra/JADX analysis. |

---

## Local Security Dashboard (`binscope dashboard`)

Launch a 100% offline, localhost-bound (`127.0.0.1:8420`) 12-page cybersecurity dashboard with light/dark themes, SQLite scan history, YARA rule validation, release comparison, SBOM explorer, and 1-click exports:

![BinScope Local Security Dashboard](docs/assets/dashboard-preview.png)

```bash
binscope dashboard --open-browser
```

---

## Architecture

```mermaid
flowchart LR
    A["Shipped Artifacts (PE / ELF / Mach-O / APK / ASAR / JAR / WASM / WHL)"] --> B["Safety Guard & Streaming Hasher"]
    B --> C["Format Parsers & Extension Mismatch Detector"]
    C --> D["Signature Verifier + YARA + Versioned CVE Matcher"]
    D --> E["Explainable Rules, Suppressions & Policy Engine"]
    E --> F["CLI / SARIF / HTML / Markdown / CSV / CycloneDX / SPDX"]
    E --> G["Release Diff & Bundle Generator"]
    E --> H["Localhost 12-Page Dashboard + SQLite Store"]
```

---

## How BinScope Compares (Complementary Positioning)

BinScope is designed as a **release security intelligence and binary triage layer** that complements specialized tools rather than claiming to replace them:

| Tool | Primary Strength | Where BinScope Complements It |
|---|---|---|
| **Ghidra** | Deep interactive decompilation, CFG recovery, and manual reverse engineering | BinScope provides fast automated triage, mitigation/SBOM extraction, CI release diffs, and `--rea-plan` entry points before opening Ghidra. |
| **capa** | Deep function/basic-block behavioral capability matching on native binaries | BinScope covers multi-format release bundles (APK Binary XML, Electron ASAR, JAR, WASM, WHL) alongside PE/ELF/Mach-O and release-to-release regression gates. |
| **Trivy / Syft** | Container/OS package/lockfile CVE & SBOM scanning | BinScope inspects compiled shipped artifacts when source lockfiles are missing, verifying PE/ELF/APK/ASAR headers, signatures, and binary release diffs. |
| **VirusTotal** | Cloud multi-AV reputation & dynamic sandbox intelligence | BinScope runs **100% offline** with zero external file uploads, suitable for proprietary/pre-release binaries and air-gapped environments. |

---

## Supported Binary & Package Formats

| Format | Extracted Reverse-Engineering Evidence |
|---|---|
| **Windows PE / COFF** (`.exe`, `.dll`, `.pyd`, `.sys`) | PE32/PE32+ headers, ASLR/DEP/CFG mitigations, section flags & entropy, RVA-resolved Import/Export tables, CodeView `RSDS` PDB paths, `.NET` `BSJB` metadata, `VS_VERSION_INFO`, Authenticode PKCS#7 & Windows `WinVerifyTrust` |
| **Linux / Android ELF** (ELF32/ELF64, `.so`) | Program & section headers, `PT_INTERP`, `PT_GNU_STACK` NX, PIE, Partial/Full RELRO, stack canaries, `FORTIFY_SOURCE`, `DT_NEEDED`, insecure `RPATH`/`RUNPATH`, RWX segments, `.dynsym` |
| **macOS Mach-O** (Thin & Universal Fat) | Multi-arch slices, `MH_PIE`, `MH_NO_HEAP_EXECUTION`, `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE` CodeDirectory page-hash verification & `codesign` on macOS |
| **Android APK** (`.apk`) | Pure-Python Binary XML (`AXML`) manifest parser, permissions, `debuggable`, `usesCleartextTraffic`, `allowBackup`, exported components, v1/v2+ signing validation, `classes*.dex` APIs, recursive ELF `.so` audits |
| **Electron ASAR** (`.asar`) | Chromium Pickle headers, `package.json` dependencies, Electron security flags (`nodeIntegration`, `contextIsolation: false`, `webSecurity: false`, `child_process`), recursive `.node`/`.dll`/`.so` inspection |
| **Java JAR / WAR** (`.jar`, `.war`) | `MANIFEST.MF`, Maven `pom.properties` components, `.SF`/PKCS#7 signatures, Java gadget bytecode (`InitialContext`, `ObjectInputStream`, `Runtime`), embedded native libs |
| **WebAssembly** (`.wasm`) | Pure-Python LEB128 section parser, `custom` sections, WASI/host imports, exports, memory page limits, data-segment IOCs |
| **Python Wheels & ZIP** (`.whl`, `.zip`) | `.dist-info/METADATA` dependencies, Zip-Slip/symlink/compression-bomb protection, recursive native `.pyd`/`.dll`/`.so` inspection |

---

## Release Comparison Demonstration (`binscope diff`)

Catch silent regressions before shipping `v1.1`:

```bash
binscope diff release-v1.0.exe release-v1.1.exe --policy examples/policies/strict-release.yml --format markdown
```

BinScope flags:
- Hardening regressions (`ASLR`, `DEP/NX`, `PIE`, `RELRO` downgrades, dropped signatures)
- Newly imported libraries/symbols and newly added Android permissions
- Added/removed/upgraded SBOM components (`sbom_diff`)
- Newly embedded URLs, public IPs, commands, and redacted secrets
- Version-matched CVEs introduced in updated components

---

## Quick Start & Installation

### Install

```bash
pip install git+https://github.com/JaswanthCodeHub/binscope.git@v1.0.0
```

Or from a local clone or GitHub Release wheel (`.whl`):

```bash
git clone https://github.com/JaswanthCodeHub/binscope.git
cd binscope
pip install -e .
```

### Core CLI Commands

```bash
# Single file or directory scan
binscope scan application.exe
binscope scan ./release --format sarif --output binscope.sarif --fail-on high

# Cryptographic signature & checksum verification
binscope verify application.exe --require-valid
binscope verify artifact.bin --sigstore artifact.sigstore.json
binscope verify artifact.bin --checksums SHA256SUMS.txt

# Release comparison & automated bundle generation
binscope diff old-release.apk new-release.apk --fail-on-regression
binscope release ./dist --output-dir ./release-bundle --baseline-dir ./prev-dist --fail-on-regression

# SBOM generation (CycloneDX v1.5 or SPDX v2.3)
binscope sbom ./release --format cyclonedx --output bom.cdx.json
binscope sbom ./release --format spdx --output bom.spdx.json

# YARA, custom YAML rules, offline CVE DB, suppressions, & explainability
binscope scan app.jar --yara rules/ --suppressions sup.yml --policy examples/policies/strict-release.yml --explain

# Local 12-page dashboard
binscope dashboard --open-browser
```

### Python SDK

```python
from binscope import BinScopeClient

client = BinScopeClient(profile="balanced", use_cache=True)
report = client.scan_file("dist/app.exe")
verdict = client.evaluate_policy(report, "examples/policies/strict-release.yml")
print(report.risk_score, report.signature.status, verdict.verdict)
```

---

## Verified Performance Benchmarks

Measured on Windows 11 (`Python 3.12.10`, 8 CPUs) over a 24-artifact mixed corpus (`PE`, `ELF`, `APK`, `ASAR`; 4 unique SHA-256 artifacts replicated 6x each — full methodology in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)):

| Scenario | Wall Time (s) | Throughput (files/s) | Peak Python Heap (KiB) |
|---|---|---|---|
| Cold Scan (`low`, 1 worker, no cache) | 0.1088 | 220.5 | 615.2 |
| Cold Scan (`fast`, parallel + dedup, cache write) | 0.0755 | 318.1 | 264.9 |
| Warm Incremental Scan (`balanced`, cache hit) | 0.0210 | 1141.1 | - |
| SARIF + HTML Report Generation (24 reports) | 0.0063 | 3819.6 | - |

---

## Security Limitations

- **Static inspection only:** Packed or encrypted runtime payloads require unpacking or dynamic/manual analysis (e.g., Ghidra, JADX, or REA).
- **OS signature root stores:** Full Windows `WinVerifyTrust` or macOS `codesign` root-chain validation requires running on that OS; cross-platform hosts verify file/CodeDirectory/PKCS#7 digests cleanly and report `verification_unavailable` when the OS trust store is absent.
- **Offline CVE scope:** Built-in `offline_cves.json` covers a curated advisory dataset unless supplemented with `--cve-db` or explicit opt-in `--online-osv`.

Read full details in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Ecosystem, Docs & Roadmap

- **Role Guides:** [docs/GUIDES.md](docs/GUIDES.md) · **API & SDK:** [docs/API.md](docs/API.md) · **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **CI/CD Templates:** [action.yml](action.yml), [examples/release-audit-workflow.yml](examples/release-audit-workflow.yml), [examples/gitlab-ci.yml](examples/gitlab-ci.yml), [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml)
- **IDE Integration:** [VS Code Extension](integrations/vscode/README.md) · **Container:** [Dockerfile](Dockerfile)
- **Governance:** [SECURITY.md](SECURITY.md) · [SUPPORT.md](SUPPORT.md) · [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

### Roadmap (`v1.0+`)
- Publish signed releases to PyPI via Trusted Publishing (`pypa/gh-action-pypi-publish`)
- Automated NVD/OSV offline advisory bundle updater CLI (`binscope update-db`)
- Expanded DWARF debug symbol & `.note.gnu.build-id` ELF analysis

## License

MIT License — see [LICENSE](LICENSE).
