# BinScope

**Open-source binary supply-chain, capability, and release-diff auditor.**

BinScope reverse-engineers compiled and packaged software artifacts directly from their shipped bytes — **without requiring source code or heavy external toolchains** — and produces grounded, offset-linked security findings, behavioral release diffs, SARIF v2.1.0 alerts, Markdown summaries, and interactive offline HTML reports.

---

## Why BinScope?

Traditional dependency scanners only inspect manifests like `package.json` or `requirements.txt`. They cannot tell you what is actually inside a compiled `.exe`, `.dll`, Linux `.so`, macOS Mach-O, Electron `.asar` bundle, or Android `.apk` — or what silently changed between `v1.0` and `v1.1`.

BinScope fills that gap with pure-Python binary format parsers, capability detection rules, release-to-release diffing, and an optional integration bridge for deep decompilation workflows (such as [REA / Ghidra / JADX](https://github.com/morluto/rea)).

---

## Supported Artifact Formats

| Format | What BinScope Reverse-Engineers |
|---|---|
| **Windows PE / COFF** (`.exe`, `.dll`, `.sys`) | PE32/PE32+ headers, ASLR / DEP(NX) / CFG mitigation flags, section flags & Shannon entropy, Import/Export tables (via RVA translation), CodeView `RSDS` PDB paths, .NET CLR metadata (`BSJB`), Authenticode presence & boundary filtering |
| **Linux / Android ELF** (ELF32/ELF64, `.so`) | Program & section headers, PIE, `PT_GNU_STACK` NX, Partial/Full RELRO, stack canaries (`__stack_chk_fail`), `FORTIFY_SOURCE` (`*_chk`), `DT_NEEDED`, insecure `RPATH`/`RUNPATH`, RWX segments, `.dynsym` imports/exports |
| **macOS Mach-O** (Thin & Universal Fat) | Architecture slices, `MH_PIE`, `MH_NO_HEAP_EXECUTION`, `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`, FairPlay encryption flags |
| **Electron ASAR** (`.asar`) | Chromium Pickle binary header parsing, `package.json` dependency & entrypoint extraction, Electron security anti-patterns (`nodeIntegration`, `contextIsolation: false`, `webSecurity: false`, `child_process`, `eval`), recursive inspection of embedded `.node`/`.dll`/`.so` native addons |
| **Android APK** (`.apk`) | Pure-Python Binary XML (`AXML`) `AndroidManifest.xml` parser (package, permissions, `debuggable`, `usesCleartextTraffic`, `allowBackup`, exported components), v1/v2+ signature checks, `classes*.dex` API indicators, recursive ELF `.so` auditing |

---

## Quick Start

### Installation

```bash
pip install -e .
```

Or run directly from the repository root without installing:

```bash
PYTHONPATH=src python -m binscope --help
```

### Audit a Single Artifact

```bash
# Terminal summary
binscope scan path/to/app.exe

# Export SARIF v2.1.0 for GitHub Code Scanning
binscope scan path/to/app.apk --format sarif --output report.sarif --fail-on high

# Generate a self-contained interactive HTML report
binscope scan path/to/app.asar --format html --output report.html
```

### Compare Two Releases (`diff`)

Catch binary hardening regressions, newly embedded domains/IPs, new native imports, or newly added Android permissions between releases:

```bash
binscope diff release-v1.0.apk release-v1.1.apk --format markdown --fail-on-regression
```

### Custom YAML Rules & Deep RE Integration

```bash
# Apply custom YAML capability/IOC rules
binscope scan vendor.dll --rules examples/custom_rules.yml

# Link an exported REA (reverse-engineer-anything) JSON evidence bundle
binscope scan target.exe --rea-bundle evidence.json --rea-plan next_steps.json

# List built-in capability rules
binscope rules
```

---

## GitHub Actions Integration

Drop BinScope into your release pipeline using the included `action.yml`:

```yaml
- name: Audit Release Binary
  uses: ./
  with:
    mode: scan
    target: dist/my-app.exe
    format: sarif
    output: binscope.sarif
    fail-on: high
```

Or run in `diff` mode against your previous release artifact with `fail-on-regression: "true"`.

---

## Development & Tests

```bash
python -m unittest discover -s tests -v
```

---

## Project Structure

```text
binscope/
├── action.yml                        # Reusable GitHub Action
├── examples/custom_rules.yml         # Custom YAML rule template
├── src/binscope/
│   ├── analyzers/                    # PE, ELF, Mach-O, ASAR, APK/AXML & IOC scanners
│   ├── integrations/rea.py           # REA evidence bundle bridge & follow-up planner
│   ├── reporters/                    # Terminal, Markdown, SARIF v2.1.0, HTML5 reporters
│   ├── rules/capabilities.py         # Built-in hardening, capability & YAML rule engine
│   ├── diff.py                       # Release-to-release behavioral diff engine
│   ├── engine.py                     # Recursive analysis orchestrator
│   └── cli.py                        # CLI entry point & CI exit gates
└── tests/                            # Spec-compliant binary fixture builders & test suite
```

## License

MIT License — see [LICENSE](LICENSE).
