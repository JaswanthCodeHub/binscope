# BinScope V2 Baseline Audit (`v1.0.0`)

**Audit Date:** 2026-12-18  
**Audited Branch / Commit:** `main` at `448e6ee` (`feat(phase7-10): v1.0.0 Production Release & Enterprise Security (#7)`)  
**Published Release Verified:** [`v1.0.0`](https://github.com/JaswanthCodeHub/binscope/releases/tag/v1.0.0) (Release workflow run `50246447902` succeeded)  
**Operating Environment:** Windows 11, Python `3.12.10`, Node `v22.23.2`

---

## 1. Automated Verification Summary

| Check | Command | Measured Result |
|---|---|---|
| **Unit & Integration Tests** | `python -m unittest discover -s tests -v` | **41/41 passed** in `4.046s` |
| **Statement Coverage** | `python scripts/coverage_report.py` | **69.5% overall** (`2781 / 3999` statements) |
| **GitHub Actions CI (`main`)** | `gh run list --repo JaswanthCodeHub/binscope --limit 5` | CI (`50246437185`): **success**; Security Self-Audit (`50246437187`): **success**; Release (`50246447902`): **success** |
| **Static Security Linter (Ruff `S`)** | `python -m ruff check --select S src` | **7 security rule hits** (`S314`, `S324` ×2, `S108` ×2, `S603`, `S607`) |
| **Bandit SAST Scan** | `python -m bandit -r src -f txt` | **11 total issues** (High: `2`, Medium: `5`, Low: `4`, Lines scanned: `7881`, `0` skipped) |
| **Dependency Vulnerability Audit** | `python -m pip_audit` | **0 known vulnerabilities** in runtime environment dependencies (`PyYAML 6.0.4`, `cryptography 51.0.1`) |
| **Editable Package Metadata** | `pip show binscope` | Corrected stale local `0.1.0` editable metadata -> now `1.0.0` |

---

## 2. Module Coverage Breakdown (`v1.0.0` Baseline)

| Module | Covered / Total | Pct | Priority for V2 |
|---|---:|---:|---|
| `binscope/diff.py` | 56 / 61 | 91.8% | Maintain >=95% |
| `binscope/vuln/version.py` | 48 / 53 | 90.6% | Maintain >=95% |
| `binscope/rules/capabilities.py` | 191 / 216 | 88.4% | Expand to >=95% |
| `binscope/intelligence.py` | 123 / 141 | 87.2% | Expand to >=95% |
| `binscope/reporters/html_report.py` | 40 / 48 | 83.3% | Expand to >=90% |
| `binscope/vuln/matcher.py` | 56 / 70 | 80.0% | Expand to >=95% |
| `binscope/safety.py` | 64 / 82 | 78.0% | Expand to >=95% |
| `binscope/verify.py` | 278 / 362 | 76.8% | Expand to >=95% |
| `binscope/engine.py` | 143 / 200 | 71.5% | Expand to >=90% |
| `binscope/cli.py` | 175 / 272 | 64.3% | Expand to >=90% |
| `binscope/integrations/yara_engine.py` | 123 / 205 | 60.0% | Expand to >=95% |
| `binscope/dashboard/server.py` | 106 / 182 | 58.2% | Expand to >=90% |
| `binscope/analyzers/pe.py` | 159 / 285 | 55.8% | Expand to >=90% |
| `binscope/analyzers/apk.py` | 158 / 270 | 58.5% | Expand to >=90% |
| `binscope/analyzers/macho.py` | 64 / 109 | 58.7% | Expand to >=90% |

---

## 3. Baseline Deficiencies & Security Findings Requiring Remediation

1. **Restricted `eval()` in YARA Engine (`BS-SEC-001`):** `src/binscope/integrations/yara_engine.py:209` evaluates boolean condition expressions with `eval(...)` after regex validation. While constrained, using `eval()` violates Bandit `B307` and should be replaced with a pure-Python recursive-descent boolean parser.
2. **Untrusted XML Parsing in APK Manifest Fallback (`BS-SEC-002`):** `src/binscope/analyzers/apk.py:8,134` calls `xml.etree.ElementTree.fromstring(...)` on plaintext XML manifests without `defusedxml` or `DOCTYPE`/`ENTITY` rejection (Bandit `B314`/`B405`, Ruff `S314`).
3. **Dashboard Loopback CSRF, DNS-Rebinding, & Path-Traversal Exposure (`BS-SEC-003` / `BS-SEC-004`):** `src/binscope/dashboard/server.py` lacks `Host`/`Origin` validation for cross-origin mutation requests when bound to `127.0.0.1`, lacks `Content-Security-Policy` and `X-Frame-Options` headers, does not sanitize quotes/control bytes in `Content-Disposition`, and allows unrestricted `path`/`directory` scans over host paths without configurable `allowed_roots`.
4. **macOS `codesign` Partial Executable Path & Option Injection Risk (`BS-SEC-005`):** `src/binscope/verify.py:402-403` invokes `"codesign"` instead of resolving `shutil.which("codesign")` and omits `"--"` before `str(target_path)` (Bandit `B603`/`B607`, Ruff `S603`/`S607`).
5. **Unchecked Memory Read in `sdk.py verify()` & `release.py` (`BS-SEC-006`):** `BinScopeClient.verify()` (`src/binscope/sdk.py:96`) and `build_release_bundle()` (`src/binscope/release.py:118`) read full files into memory via `.read_bytes()`, and `analyze_file()` lacks an explicit symlink guard option.
6. **ZIP Header-Mismatch Bomb Cumulative Budget Gap (`BS-SEC-007`):** `safety.read_zip_member_safely()` checks per-member `max_member_bytes` during chunk reads, but if a malformed ZIP header under-declares `file_size`, the extra streamed bytes are not reconciled against `budget.consumed_uncompressed`.
7. **Batch Scan Partial Error Isolation (`BS-SEC-008`):** `engine.scan_directory()` raises if any parallel worker throws an unexpected exception instead of recording a partial-analysis error and completing healthy files, and lacks optional process isolation.
8. **Legacy MD5 Hashing Warning & OSV URL Guard (`BS-SEC-009`):** `utils.py:54` and `perf.py:65` invoke `hashlib.md5()` without `usedforsecurity=False` (`B324`/`S324`); `vuln/matcher.py:123` uses `urllib.request.urlopen` (`B310`).
9. **Dashboard Default Theme & Feature Gaps vs. V2 Target:** Current dashboard defaults to dark theme (`storage.py:66`) with 12 pages (`ui.py`), lacks a desktop application shell, has no Groq AI integration yet, and has only a sample offline CVE DB without `binscope update-db`.
