# BinScope Development Progress

## Current Phase
**V2 Phases 4 & 6 — Groq-Only AI Security Assistant, 20-Page Light UI & Desktop App (`v1.3.0`)** — Implemented & locally verified (`57/57` tests passing in `8.618s`, Ruff `0` errors, Bandit `0` Medium/High across `12,294` LoC, real Chromium/Edge screenshots captured). Opening PR -> CI -> `v1.3.0` release.

## Verified Checkpoints
- **V1 Milestones (`v0.2.0`–`v1.0.0`, PRs #1–#7):** Merged; `v1.0.0` released (`50246447902`).
- **V2 Phase 0 (`c619090`, PR #8):** Merged (`41/41` tests, 10/10 CI & Self-Audit checks passed).
- **V2 Phase 1 (`d282832`, PR #9, `v1.1.0`):** Merged & released (`v1.1.0` run `50257195920`, 7 release assets).
- **V2 Phases 2, 3 & 5 (`02989c9`, PR #10, `v1.2.0`):** Merged & released (8 release assets).
- **V2 Phases 4 & 6 (`v2-phase-4-6-groq-desktop`, `v1.3.0`):** `57/57` unit & integration tests passing (`8.618s`), Ruff `0` errors, Bandit `0` Medium/High, real UI screenshots verified (`docs/assets/dashboard-preview.png`, `docs/assets/groq-ai-preview.png`).

## Completed Tasks (V2)
- [x] **V2 Phase 0 (`v1.0.0` Audit):** Verified baseline, authored Phase 0 V2 docs.
- [x] **V2 Phase 1 (`v1.1.0` Security Hardening):** Remediated `BS-SEC-001`..`BS-SEC-010`, published `v1.1.0`.
- [x] **V2 Phases 2, 3 & 5 (`v1.2.0` Binary Engine, CVE DB & Benchmarks):** Expanded container/format engine, `binscope update-db`, KEV/EPSS, evaluation corpus, scaled benchmarks, published `v1.2.0`.
- [x] **V2 Phases 4 & 6 (`v1.3.0` Groq-Only AI Assistant & Desktop App):**
  - Built `src/binscope/ai/` (`policy.py`, `credentials.py`, `catalog.py`, `retrieval.py`, `offline_engine.py`, `groq_client.py`): strict Groq-only host & model eligibility (blocking OpenAI, GPT, GPT-OSS, xAI, Grok, Gemini, Claude, OpenRouter, Ollama), dynamic `/openai/v1/models` discovery, task-tier routing, multi-model failover falling back to the deterministic `Offline Security Explanation Engine`.
  - Built OS Credential Manager key storage (Windows Credential Manager `CredWriteW`, macOS Keychain, Linux `secret-tool`, or session memory) — never requiring `.env` files or persisting keys in config/logs.
  - Built local SQLite `FTS5` grounded retrieval, payload redaction/privacy preview, and prompt-injection neutralization.
  - Upgraded `dashboard/ui.py` to 20 accessible light-first cybersecurity pages with XSS-safe DOM Markdown formatting and drag-and-drop triage, plus native `binscope desktop` launcher (`src/binscope/desktop/app.py`) and `scripts/build_desktop_package.py`.
  - Documented REST/SDK & Groq policy in `docs/GROQ_AI.md`, `docs/API.md`, and `CHANGELOG.md`.

## Pending Tasks (V2 Roadmap)
- [ ] Merge `v2-phase-4-6-groq-desktop` PR after 3-OS CI (`ubuntu`, `windows`, `macos`) and `Security Self-Audit` pass; tag & publish verified `v1.3.0`.
- [ ] **Phases 7–9 (`v1.4.0`):** Extended release gates & historical trend comparison, validated sandboxed Plugin Architecture (preserving Groq-only AI policy), read-only stdio MCP server (`binscope mcp`), Jenkins/Azure DevOps CI examples, PyPI name/Trusted Publishing verification.
- [ ] **Phases 10–14 (`v1.5.0` -> `v2.0.0`):** Optional RBAC/workspaces + valid PDF reports, `>=90%` statement coverage (`>=95%` security-critical), static GitHub Pages website, governance/competitive docs, launch kit, and verified `v2.0.0` release.

## Changed Files (Branch `v2-phase-4-6-groq-desktop`)
- `pyproject.toml`, `CHANGELOG.md`
- `src/binscope/__init__.py`, `cli.py`, `storage.py`
- `src/binscope/ai/{__init__,policy,credentials,catalog,retrieval,offline_engine,groq_client}.py`
- `src/binscope/desktop/{__init__,app}.py`
- `src/binscope/dashboard/{server,ui}.py`
- `scripts/build_desktop_package.py`, `tests/test_phase4_6_groq_desktop.py`
- `docs/{GROQ_AI,API,PROGRESS}.md`, `docs/assets/{dashboard-preview,groq-ai-preview}.png`

## Exact Next Action
Push `v2-phase-4-6-groq-desktop`, open PR, inspect CI & Self-Audit across all OSes, merge to `main`, release `v1.3.0`, then begin **Phases 7–9 (`v1.4.0` — Release Gates, Plugins, MCP & Packaging)**.
