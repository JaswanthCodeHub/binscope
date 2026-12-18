# BinScope Known Limitations (`v1.0.0` Baseline)

This document intentionally discloses current technical boundaries so users and security teams never over-trust static triage results.

---

## 1. Analysis & Static Heuristic Boundaries

1. **No Dynamic Execution or Emulation:** BinScope performs static header/section/bytecode/string inspection only. Dynamically unpacked payloads, encrypted `.text` sections decrypted only at runtime, or heavily obfuscated bytecode require dedicated decompilation (Ghidra/JADX) or controlled sandboxing.
2. **Evidence != Malware Verdict:** Suspicious imports (e.g., `VirtualAlloc`, `CreateRemoteThread`, `Runtime.exec`), high Shannon entropy (`>= 7.2`), or embedded IP literals are reported as triage evidence with calibrated confidence scores — not as proof of maliciousness. Clean dual-use tools, installers, and anti-cheat/DRM drivers commonly trigger these indicators.
3. **Offline CVE Coverage in `v1.0.0`:** The default bundled database (`src/binscope/vuln/data/offline_cves.json`) currently holds a curated baseline reference set rather than the full NVD/OSV catalog until `binscope update-db` is added in `v1.2.0`. Furthermore, components lacking an extractable version string are intentionally excluded from CVE alerts to prevent false positives.

---

## 2. Signature & Platform Verification Boundaries

4. **Cross-OS Root Trust Chains:** Full OS certificate chain trust validation runs via Windows `WinVerifyTrust` on Windows and `codesign` on macOS. On Linux/cross-OS hosts, Authenticode and Mach-O verification validate structural integrity and embedded digests/page-hashes and accurately return `verification_unavailable` (instead of falsely claiming `valid`).
5. **No Online OCSP / CRL Revocation Checks Offline:** To preserve strict offline safety, `WinVerifyTrust` is invoked with `WTD_CACHE_ONLY_URL_RETRIEVAL` and `WTD_REVOKE_NONE`. Revoked certificates not present in local CRL caches cannot be detected without online OCSP/CRL queries.

---

## 3. Format & Parser Boundaries

6. **Formats Not Yet Parsed (`v1.0.0`):** `.tar`/`.tgz`/`.tar.bz2`, `.deb`, `.rpm`, `.7z`, `.msi`, `.aab`, standalone `.dex`, and OCI container layouts return `unknown` or rely on generic string scans until Phase 2 (`v1.2.0`).
7. **Built-In Offline YARA Fallback Scope:** When optional `yara-python` is not installed, `binscope.integrations.yara_engine` supports text/wide/nocase strings, fixed hex wildcards (`??`), regexes, `filesize`, `all/any/N of them`, prefix sets (`all of ($a*)`), and boolean logic, but does not implement advanced YARA modules (`pe.*`, `elf.*`, `math.*`, jump hex ranges `[1-4]`).

---

## 4. Test Coverage & Distribution Boundaries

8. **Test Coverage (`69.5%` Baseline):** Overall statement coverage on `v1.0.0` is `69.5%`; security-critical `diff.py` (`91.8%`) and `vuln/version.py` (`90.6%`) exceed 90%, while `pe.py` (`55.8%`), `apk.py` (`58.5%`), `macho.py` (`58.7%`), and `dashboard/server.py` (`58.2%`) need expanded branch, malformed-input, and fuzz testing toward the `>=90%` V2 goal.
9. **PyPI Publication Pending Authorization:** The `binscope` package installs locally via `pip install -e .` and builds PEP wheels/sdists in CI, but has not yet been uploaded to PyPI.org pending PyPI Trusted Publishing setup.
