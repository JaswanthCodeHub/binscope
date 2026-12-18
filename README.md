# BinScope

[![CI](https://github.com/JaswanthCodeHub/binscope/actions/workflows/ci.yml/badge.svg)](https://github.com/JaswanthCodeHub/binscope/actions/workflows/ci.yml)
[![Release](https://github.com/JaswanthCodeHub/binscope/actions/workflows/release.yml/badge.svg)](https://github.com/JaswanthCodeHub/binscope/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

**Open-source binary supply-chain, capability, SBOM, and release-verification auditor.**

BinScope reverse-engineers compiled and packaged software artifacts directly from their shipped bytes — **without requiring source code or heavy external disassemblers** — and produces offset-linked security findings, behavioral release diffs, CycloneDX v1.5 binary SBOMs, SARIF v2.1.0 alerts, SHA-256 release verification bundles, and interactive offline HTML reports.

---

## What Is the Use of BinScope? (For Every User & Every Build)

Every user build eventually ships as a binary or archive (`.exe`, `.dll`, `.pyd`, `.so`, Mach-O, `.asar`, `.apk`, `.whl`), yet almost all security tooling stops at source-level `package.json` or `requirements.txt` files. **BinScope inspects what you actually download, ship, or deploy:**

| Who Uses BinScope | Practical Use & Real-World Benefit |
|---|---|
| **Everyday Users & IT Admins** | Inspect downloaded `.exe`, `.apk`, or Electron `.asar` desktop apps before installing them — see embedded URLs/IPs, Android permissions, debug flags, signatures, and hidden secrets in one readable HTML or terminal report. |
| **Developers & Maintainers** | Run `binscope release ./dist` on every build to auto-generate **SHA-256 checksums, CycloneDX SBOMs, SARIF alerts, and audit summaries** ready to attach directly to your **GitHub Releases**. |
| **DevSecOps & Release Engineers** | Drop `binscope diff v1.0 v1.1 --fail-on-regression` into CI/CD to block builds that accidentally disable ASLR/DEP/RELRO/PIE, drop code signatures, or introduce suspicious imports and endpoints. |
| **Security Researchers & Reverse Engineers** | Save hours of repetitive initial triage across PE, ELF, Mach-O, ASAR, and APK artifacts, then export `--rea-plan` or import `--rea-bundle` for deep function-level analysis in Ghidra, JADX, or [REA](https://github.com/morluto/rea). |

---

## Comparison with Existing Tooling

| Capability | Source Lockfile Scanners (`npm audit`, `pip-audit`) | Full GUI Disassemblers (Ghidra, IDA, JADX) | **BinScope** |
|---|---|---|---|
| Audits compiled `.exe`, `.dll`, `.so`, Mach-O without source | No | Manual | **Automated CLI & CI** |
| Audits Electron `.asar`, Python `.whl`, & Android `.apk` (Binary AXML + nested `.so`) | Partial | Manual | **Built-in** |
| Catches silent capability & hardening regressions (`v1` vs `v2` diff) | No | Manual | **`binscope diff`** |
| Generates complete Release Verification Bundles (SHA-256 + SBOM + SARIF + HTML) | No | No | **`binscope release`** |
| Extracts binary-verified CycloneDX v1.5 SBOM | Manifest-only | No | **`binscope sbom`** |
| Bridges into deep decompilation sessions (REA / Ghidra / JADX) | No | Native | **`--rea-bundle` / `--rea-plan`** |

---

## Supported Artifact Formats

| Format | What BinScope Reverse-Engineers |
|---|---|
| **Windows PE / COFF** (`.exe`, `.dll`, `.pyd`, `.sys`) | PE32/PE32+ headers, ASLR / DEP(NX) / CFG mitigation flags, section permissions & Shannon entropy, RVA-resolved Import & Export tables, CodeView `RSDS` PDB paths, `.NET` `BSJB` metadata, Authenticode presence & boundary filtering |
| **Linux / Android ELF** (ELF32/ELF64, `.so`) | Program & section headers, PIE, `PT_GNU_STACK` NX, Partial/Full RELRO, stack canaries (`__stack_chk_fail`), `FORTIFY_SOURCE` (`*_chk`), `DT_NEEDED`, insecure `RPATH`/`RUNPATH`, RWX segments, `.dynsym` imports/exports |
| **macOS Mach-O** (Thin & Universal Fat) | Architecture slices, `MH_PIE`, `MH_NO_HEAP_EXECUTION`, `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`, FairPlay encryption flags |
| **Electron ASAR** (`.asar`) | Chromium Pickle binary headers, `package.json` dependencies & entrypoints, Electron security anti-patterns (`nodeIntegration`, `contextIsolation: false`, `webSecurity: false`, `child_process`, `eval`), recursive inspection of embedded `.node`/`.dll`/`.so` addons |
| **Android APK** (`.apk`) | Pure-Python Binary XML (`AXML`) `AndroidManifest.xml` parser (package, permissions, `debuggable`, `usesCleartextTraffic`, `allowBackup`, exported components), v1/v2+ signatures, `classes*.dex` API markers, recursive ELF `.so` auditing |
| **Java JAR / WAR** (`.jar`, `.war`) | `MANIFEST.MF`, Maven `pom.properties` components, `.SF`/PKCS#7 signatures, Java gadget bytecode (`InitialContext`, `ObjectInputStream`, `Runtime`), embedded native libs |
| **WebAssembly** (`.wasm`) | Pure-Python LEB128 section parser, `custom` sections, WASI/host imports, exports, memory page limits, data-segment IOCs |
| **Archives & Python Wheels** (`.zip`, `.whl`) | Package member inventory, `.dist-info/METADATA` components, Zip-Slip/symlink/bomb protection, recursive native `.pyd`/`.dll`/`.so` inspection |

---

## Example Output (`python312.dll`)

```text
========================================================================
BinScope v0.2.0 - Artifact Audit Report
========================================================================
Target      : python312.dll
Type / Arch : PE / x86_64
Size        : 6,945,272 bytes (entropy: 6.13 bits/byte)
SHA-256     : 9a0e3435aaa680d868150f87ab3e388ad2eebc22f87e036155c7b4eda8cd2120
Symbols     : 361 imports (19 libs) | 1706 exports
Risk Score  : 18/100 (max severity: MEDIUM)

Hardening Posture:
  ASLR: ENABLED | DEP/NX: ENABLED | PIE: ENABLED | RELRO: N/A
  Canary: N/A | CFG: DISABLED | Signed: ENABLED
  Debug PDB   : D:\a\1\b\bin\amd64\python312.pdb
```

---

## Quick Start

### Install from GitHub Releases or Source

Install directly from a published wheel on the [Releases page](https://github.com/JaswanthCodeHub/binscope/releases), or clone and install locally:

```bash
git clone https://github.com/JaswanthCodeHub/binscope.git
cd binscope
pip install -e .
```

### Run via Docker

```bash
docker build -t binscope .
docker run --rm -v "${PWD}:/work" binscope scan /work/app.apk --format html -o /work/report.html
```

### Core Commands

```bash
# 1. Audit a single binary or package
binscope scan path/to/app.exe
binscope scan path/to/app.apk --format sarif --output report.sarif --fail-on high
binscope scan path/to/app.asar --format html --output report.html

# 2. Generate a full Release Verification Bundle for any user build folder
#    Writes SHA256SUMS.txt, release-audit.{md,html,sarif,json}, per-artifact CycloneDX SBOMs, & optional release-diff.md
binscope release ./dist --output-dir ./release-bundle --baseline-dir ./prev-dist --fail-on-regression

# 3. Recursively audit a build/release folder
binscope scan-dir ./dist --format markdown --output release-audit.md --fail-on high

# 4. Compare two releases for regressions, new URLs, new imports, or new permissions
binscope diff release-v1.0.apk release-v1.1.apk --format markdown --fail-on-regression

# 5. Export a binary-verified CycloneDX v1.5 SBOM
binscope sbom path/to/app.exe --output bom.cdx.json

# 6. Verify cryptographic signatures (Authenticode, Mach-O, APK, JAR, Sigstore, SHA256SUMS)
binscope verify path/to/app.exe --require-valid
binscope verify path/to/artifact.bin --sigstore artifact.sigstore.json
binscope verify path/to/artifact.bin --checksums SHA256SUMS.txt

# 7. Scan with local YARA rules & version-aware offline CVE intelligence (or opt-in OSV)
binscope scan path/to/app.jar --yara rules/ --cve-db custom_cves.json
binscope scan path/to/app.asar --online-osv

# 8. Apply custom YAML rules & link REA (reverse-engineer-anything) evidence bundles
binscope scan vendor.dll --rules examples/custom_rules.yml
binscope scan target.exe --rea-bundle evidence.json --rea-plan next_steps.json

# 9. List built-in capability rules
binscope rules
```

---

## Releases Automation (For Your Projects & BinScope Itself)

1. **For your own repositories:** Copy [`examples/release-audit-workflow.yml`](examples/release-audit-workflow.yml) into `.github/workflows/release-audit.yml` in any project. Every time you publish a GitHub Release, BinScope automatically downloads your release binaries, verifies them with `binscope release`, and attaches `SHA256SUMS.txt`, `release-audit.md`, `release-audit.html`, and `release-audit.sarif` directly to your Release page.
2. **In CI pipelines via GitHub Action:**

```yaml
- name: Audit Release Binary
  uses: JaswanthCodeHub/binscope@main
  with:
    mode: scan
    target: dist/my-app.exe
    format: sarif
    output: binscope.sarif
    fail-on: high
```

3. **BinScope's own releases:** Every `v*` tag pushed to this repository triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), running the full test suite, building `.whl` and `.tar.gz` distributions, auditing `dist/` with `binscope release`, and publishing verified assets to [GitHub Releases](https://github.com/JaswanthCodeHub/binscope/releases).

---

## Tests & Contributing

```bash
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for guidelines and responsible disclosure.

## License

MIT License — see [LICENSE](LICENSE).
