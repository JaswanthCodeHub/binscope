# BinScope Application & Parser Security Audit (V2 Baseline `v1.0.0`)

**Audit Date:** 2026-12-18  
**Audited Baseline:** `main` at `448e6ee` (`v1.0.0`)  
**Tools Executed:** `ruff check --select S src`, `bandit -r src -f txt`, `pip_audit`, manual security code review.

---

## Executive Summary

BinScope `v1.0.0` establishes strong foundational safety controls (non-execution of inspected artifacts, `ArchiveBudget` Zip-bomb guards, Zip-Slip & symlink checks in `safety.py`, HTML XSS escaping, secret redaction, and localhost binding for the dashboard). However, a V2 baseline audit identified **9 concrete application and parser security gaps** scheduled for remediation in **Phase 1 (`v1.1.0`)**.

---

## Verified Security Findings (To Remediate in `v1.1.0`)

| Finding ID | Severity | CWE / Rule | Affected Location | Evidence & Root Cause | Planned Remediation |
|---|---|---|---|---|---|
| **BS-SEC-001** | Medium | CWE-95 / Bandit `B307` | `src/binscope/integrations/yara_engine.py:209` | Evaluates YARA boolean conditions via `eval(expr, {"__builtins__": {}}, allowed_names)` after regex token validation. | Replace `eval()` completely with a bounded recursive-descent boolean & comparison parser (`max_depth=32`, no `eval`/`exec`). |
| **BS-SEC-002** | Medium | CWE-611 / Bandit `B314`,`B405` / Ruff `S314` | `src/binscope/analyzers/apk.py:8,134` | Calls stdlib `xml.etree.ElementTree.fromstring()` on untrusted plaintext `AndroidManifest.xml` inputs without entity-expansion guards. | Reject `<!DOCTYPE` / `<!ENTITY` declarations upfront and use `defusedxml.ElementTree` when installed (plus safe fallback). |
| **BS-SEC-003** | High | CWE-352, CWE-350 | `src/binscope/dashboard/server.py:57-237` | Loopback dashboard (`127.0.0.1`) allows unauthenticated mutating `POST`/`DELETE` requests without validating `Host` (DNS rebinding) or `Origin`/`Referer` (CSRF), and lacks CSP / `X-Frame-Options: DENY` headers. | Enforce strict loopback `Host` & same-origin `Origin` validation on mutating routes, add strict CSP/framing headers, and sanitize `Content-Disposition` filenames against quote/CR/LF injection. |
| **BS-SEC-004** | High | CWE-22 | `src/binscope/dashboard/server.py:193-206` | `POST /api/scan` (`path`) and `POST /api/scan-dir` (`directory`) accept arbitrary host paths over REST API without canonicalization or directory allowlist restrictions. | Enforce configurable `allowed_roots` sandboxing (defaulting to uploaded bytes or configured workspace root unless explicitly enabled via `--allow-local-paths`) and reject symlinks. |
| **BS-SEC-005** | Medium | CWE-78, CWE-88 / Bandit `B603`,`B607` / Ruff `S603`,`S607` | `src/binscope/verify.py:402-407` | Invokes partial executable `"codesign"` instead of resolved `shutil.which("codesign")` path, and passes `str(target_path)` without `"--"` argument terminator (option-injection risk on leading-dash filenames). | Resolve absolute executable via `shutil.which("codesign")`, validate resolved file path, and pass `["--verify", "--strict", "--", resolved_path]`. |
| **BS-SEC-006** | Medium | CWE-400, CWE-59 | `src/binscope/sdk.py:96`, `release.py:118`, `engine.py:187` | `BinScopeClient.verify()` and `build_release_bundle()` read entire files into memory (`read_bytes()`), `release.py` hashes symlinks inside `target_dir`, and `analyze_file()` lacks a `reject_symlinks` guard. | Stream hashes/capped reads (`max_file_bytes`), skip symlinks during release bundling, and add symlink guard/warning on direct `analyze_file()`. |
| **BS-SEC-007** | Medium | CWE-409 | `src/binscope/safety.py:119-144` | `read_zip_member_safely()` checks `total > budget.max_member_bytes` during stream read, but if a lying ZIP header declares `file_size=1`, extra streamed bytes are not added to `budget.consumed_uncompressed` or checked against `max_compression_ratio`. | Track actual streamed bytes against remaining cumulative budget and actual compression ratio per chunk in `read_zip_member_safely()`. |
| **BS-SEC-008** | Medium | CWE-755 | `src/binscope/engine.py:318-356` | In `scan_directory()`, `fut.result()` propagates per-file parse exceptions and aborts the remaining directory batch; no process-isolation worker option exists for untrusted parsers. | Catch per-file errors cleanly to emit structured partial-failure error reports without crashing batch scans, and add optional `ProcessPoolExecutor` isolation mode. |
| **BS-SEC-009** | Low | CWE-327, CWE-22 / Bandit `B324`,`B310` | `utils.py:54`, `perf.py:65`, `vuln/matcher.py:123` | `hashlib.md5()` omits `usedforsecurity=False` (`B324`/`S324`); `query_osv_vulnerabilities()` uses `urllib.request.urlopen` (`B310`) without explicit HTTPS scheme assertion. | Mark legacy MD5 fingerprint helper with `usedforsecurity=False`; enforce strict HTTPS URL check on `api.osv.dev` client. |

*Note on `Bandit B108 / Ruff S108` (`src/binscope/rules/capabilities.py:282`):* Flagged string literals `"/tmp"` and `"/var/tmp"` are **manual false positives** — they define ELF `RPATH`/`RUNPATH` detection signatures looking for insecure writable linker paths inside target ELF binaries, not temporary files created by BinScope itself.

---

## Automated Tool Metrics (`v1.0.0`)

- **Ruff Security (`ruff check --select S src`):** `7` findings (`S314` ×1, `S324` ×2, `S108` ×2, `S603` ×1, `S607` ×1).
- **Bandit (`bandit -r src`):** `11` findings (`2 High`, `5 Medium`, `4 Low`), `7881` LoC scanned, `0` `#nosec` bypasses.
- **`pip-audit`:** `0` known CVEs in installed dependencies.
