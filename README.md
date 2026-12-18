# BinScope

[![CI](https://github.com/JaswanthCodeHub/binscope/actions/workflows/ci.yml/badge.svg)](https://github.com/JaswanthCodeHub/binscope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

**Open-source binary supply-chain, capability, SBOM, and release-diff auditor.**

BinScope reverse-engineers compiled and packaged software artifacts directly from their shipped bytes — **without requiring source code or heavy external disassemblers** — and produces offset-linked security findings, behavioral release diffs, CycloneDX v1.5 binary SBOMs, SARIF v2.1.0 alerts, Markdown summaries, and interactive offline HTML reports.

---

## Why BinScope?

| Capability | Source Lockfile Scanners (`npm audit`, `pip-audit`) | Full GUI Disassemblers (Ghidra, IDA, JADX) | **BinScope** |
|---|---|---|---|
| Audits compiled `.exe`, `.dll`, `.so`, Mach-O without source | No | Manual | **Automated CLI & CI** |
| Audits Electron `.asar` & Android `.apk` (Binary AXML + nested `.so`) | Partial | Manual | **Built-in** |
| Catches silent capability & hardening regressions (`v1` vs `v2` diff) | No | Manual | **`binscope diff`** |
| Extracts binary-verified CycloneDX v1.5 SBOM | Manifest-only | No | **`binscope sbom`** |
| Emits GitHub Code Scanning SARIF & self-contained HTML reports | Sometimes | No | **Built-in** |
| Bridges into deep decompilation sessions (REA / Ghidra / JADX) | No | Native | **`--rea-bundle` / `--rea-plan`** |

---

## Supported Artifact Formats

| Format | What BinScope Reverse-Engineers |
|---|---|
| **Windows PE / COFF** (`.exe`, `.dll`, `.sys`) | PE32/PE32+ headers, ASLR / DEP(NX) / CFG mitigation flags, section permissions & Shannon entropy, RVA-resolved Import & Export tables, CodeView `RSDS` PDB paths, `.NET` `BSJB` metadata, Authenticode presence & boundary filtering |
| **Linux / Android ELF** (ELF32/ELF64, `.so`) | Program & section headers, PIE, `PT_GNU_STACK` NX, Partial/Full RELRO, stack canaries (`__stack_chk_fail`), `FORTIFY_SOURCE` (`*_chk`), `DT_NEEDED`, insecure `RPATH`/`RUNPATH`, RWX segments, `.dynsym` imports/exports |
| **macOS Mach-O** (Thin & Universal Fat) | Architecture slices, `MH_PIE`, `MH_NO_HEAP_EXECUTION`, `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`, FairPlay encryption flags |
| **Electron ASAR** (`.asar`) | Chromium Pickle binary headers, `package.json` dependencies & entrypoints, Electron security anti-patterns (`nodeIntegration`, `contextIsolation: false`, `webSecurity: false`, `child_process`, `eval`), recursive inspection of embedded `.node`/`.dll`/`.so` addons |
| **Android APK** (`.apk`) | Pure-Python Binary XML (`AXML`) `AndroidManifest.xml` parser (package, permissions, `debuggable`, `usesCleartextTraffic`, `allowBackup`, exported components), v1/v2+ signatures, `classes*.dex` API markers, recursive ELF `.so` auditing |

---

## Example Output (`python312.dll`)

```text
========================================================================
BinScope v0.1.0 - Artifact Audit Report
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

### Install from Source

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

# 2. Recursively audit an entire build/release folder
binscope scan-dir ./dist --format markdown --output release-audit.md --fail-on high

# 3. Compare two releases for regressions, new URLs, new imports, or new permissions
binscope diff release-v1.0.apk release-v1.1.apk --format markdown --fail-on-regression

# 4. Generate a binary-verified CycloneDX v1.5 SBOM
binscope sbom path/to/app.exe --output bom.cdx.json

# 5. Apply custom YAML rules & link REA (reverse-engineer-anything) evidence bundles
binscope scan vendor.dll --rules examples/custom_rules.yml
binscope scan target.exe --rea-bundle evidence.json --rea-plan next_steps.json

# 6. List built-in capability rules
binscope rules
```

---

## GitHub Actions Integration

Drop BinScope into your release workflow using the included `action.yml`:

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

---

## Tests & Contributing

```bash
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for guidelines and responsible disclosure.

## License

MIT License — see [LICENSE](LICENSE).
