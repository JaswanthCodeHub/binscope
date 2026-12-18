# BinScope Master Roadmap (V2: `v1.0.0` -> `v2.0.0`)

**Repository:** `https://github.com/JaswanthCodeHub/binscope`  
**Verified Baseline:** [`v1.0.0`](https://github.com/JaswanthCodeHub/binscope/releases/tag/v1.0.0) (commit `448e6ee`)  
**Product Identity:** Binary Security Analysis + Groq-Only AI Security Intelligence + Software Supply Chain Security + Release Regression Detection + Cross-Platform Desktop Application.

---

## Core Architectural & Policy Principles

1. **Offline-First Core:** All binary parsing, signature verification, YARA scanning, offline CVE matching, SBOM generation, release diffing, and deterministic explanations work without internet access or AI API keys.
2. **Strict Groq-Only AI Policy:** Groq (`https://api.groq.com/openai/v1/...`) is the **sole authorized external AI provider**. Eligible Groq-hosted open models (Llama, Qwen, Mistral, and other verified non-OpenAI/non-xAI models) are discovered dynamically via Groq's model catalog and automatically fail over to a deterministic **Offline Security Explanation Engine**. OpenAI (`gpt-*`, `gpt-oss*`), xAI (`grok*`), Gemini, Claude, OpenRouter, Ollama, and llama.cpp are strictly prohibited and enforced in code + tests.
3. **Never Execute Untrusted Binaries:** Static parsers operate on bounded byte buffers and isolated worker options without running inspected binaries. Raw binaries are never uploaded automatically to Groq or third-party clouds.
4. **Grounded Truth:** Every security finding, CVE match, benchmark, coverage statistic, and release asset is traceable to observable artifacts and automated verification.

---

## Release Milestones

| Target Version | Phase(s) | Scope & Exit Criteria |
|---|---|---|
| **Audit Checkpoint** | **Phase 0 (V2)** | Re-verify `v1.0.0` baseline (`41/41` tests, `69.5%` coverage, Bandit/Ruff/`pip-audit` scans), document verified features, gaps, threats, and known limitations. |
| **`v1.1.0`** | **Phase 1** | **Advanced Security Hardening & CI Guardrails:** Eliminate `eval()` in YARA evaluator, harden XML parser against XXE/entity bombs, add CSRF/Origin/Host/path-root sandboxing & CSP headers in Dashboard API, fix CLI argument-injection vector on `codesign` & symlink guards on `analyze_file`, enforce cumulative lying-header ZIP budgets, add isolated worker pool recovery, Hypothesis/synthetic fuzzing, and Bandit/Ruff SAST checks in CI. |
| **`v1.2.0`** | **Phases 2, 3 & 5** | **Binary Engine, CVE DB & Performance:** Expand format matrix & extractors (TAR/TGZ, AAB, standalone DEX, DEB, OCI container layouts, PE cert metadata, ELF `.note.gnu.build-id`/compiler fingerprint, SHA-512), `binscope update-db` atomic OSV/GHSA/CISA-KEV/EPSS updater with rollback & PURL matching, separated risk categories, evaluation corpus Precision/Recall/F1 metrics, and 100/1,000/large-directory benchmarks on CPU hardware. |
| **`v1.3.0`** | **Phases 4 & 6** | **Groq AI Assistant & Desktop App:** Full `binscope.ai` module (dynamic Groq catalog discovery, strict prohibited-model filter, fast/reasoning/long-context/vision routing, automatic failover to Offline Security Explanation Engine, Windows Credential Manager/Keychain/SecretService credential storage, prompt-injection sanitization, SQLite FTS5 evidence retrieval) + 20-page light-first Professional Desktop App & packaging/installers. |
| **`v1.4.0`** | **Phases 7, 8 & 9** | **Release Gates, Plugins, MCP & Packaging:** Advanced multi-target release gates & historical trends, sandboxed Plugin Manager (cannot bypass Groq-only policy), read-only MCP server (`binscope mcp`), Jenkins/Azure DevOps templates, enhanced VS Code integration, and PEP packaging/PyPI verification. |
| **`v1.5.0`** | **Phases 10 & 11** | **Enterprise Reporting & >=90% Test Coverage:** Optional multi-workspace/RBAC team mode, opt-in webhook/GitHub issue exports, PDF + validated SARIF/CycloneDX/SPDX/CSV reports, and >=90% overall / >=95% security-critical statement coverage. |
| **`v2.0.0`** | **Phases 12–14** | **Website, Global Docs & Production Release:** Static GitHub Pages project site, full governance/threat/Groq/plugin docs, fair tool comparisons, verified release gates, and signed/checksummed cross-platform release artifacts. |
