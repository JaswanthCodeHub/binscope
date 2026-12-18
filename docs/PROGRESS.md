# BinScope Development Progress

## Current Phase
**V2 Phases 10–11 — Enterprise Workspace Mode, Pure-Python PDF Reporting & >=90% Test Coverage (`v1.5.0`)** — Implemented & locally verified (`83/83` tests passing, **`90.1%` (`6244/6933`) overall statement coverage**, every security-critical module **`>=95.0%`**, Ruff `0` errors, Bandit `0` Medium/High). Opening PR -> CI -> `v1.5.0` release.

## Verified Checkpoints
- **V1 Milestones (`v0.2.0`–`v1.0.0`, PRs #1–#7):** Merged; `v1.0.0` released (`50246447902`).
- **V2 Phase 0 (`c619090`, PR #8):** Merged (`41/41` tests, 10/10 CI & Self-Audit checks passed).
- **V2 Phase 1 (`d282832`, PR #9, `v1.1.0`):** Merged & released (`50257195920`, 7 assets).
- **V2 Phases 2, 3 & 5 (`02989c9`, PR #10, `v1.2.0`):** Merged & released (`50259578532`, 8 assets).
- **V2 Phases 4 & 6 (`af19f75`, PR #11, `v1.3.0`):** Merged & released (`50261727010`, 8 assets).
- **V2 Phases 7–9 (`b7fc204`, PR #12, `v1.4.0`):** Merged & released (`50263538002`, 8 assets).
- **V2 Phases 10–11 (`v2-phase-10-11-enterprise-coverage`, `v1.5.0`):** `83/83` tests passing, **`90.1%` (`6244/6933`) overall statement coverage** (`safety.py` `99.0%`, `vuln/matcher.py` `98.0%`, `vuln/version.py` `96.2%`, `verify.py` `95.4%`, `intelligence.py` `95.2%`, `rules/capabilities.py` `95.1%`, `ai/policy.py` `100.0%`, `diff.py` `100.0%`, `enterprise/tenants.py` `100.0%`). Ruff `0` errors, Bandit `0` Medium/High.

## Completed Tasks (V2)
- [x] **V2 Phase 0–9 (`v1.0.0`–`v1.4.0`):** Verified baseline, hardened security parsers, expanded formats & CVE/KEV DB, scaled benchmarks, Groq-only AI Security Assistant, 20-page light UI & Desktop App, Release Gates, Sandboxed Plugins, Read-Only MCP, CI templates & PyPI workflow.
- [x] **V2 Phases 10–11 (`v1.5.0` Enterprise Controls, PDF Exporter & >=90% Coverage):**
  - Built optional SQLite multi-workspace & RBAC manager (`src/binscope/enterprise/tenants.py`) with salted PBKDF2-HMAC-SHA256 API tokens (`>100k` iterations), tenant isolation (`TenantAccessError`), immutable audit logs, and retention purge—preserving zero-login offline single-user defaults.
  - Built opt-in enterprise exporters (`src/binscope/enterprise/integrations.py`) for Jira issues, Slack Block Kit alerts, SIEM ArcSight CEF events, and strictly HTTPS redacted webhooks (`send_opt_in_webhook`).
  - Built pure-Python PDF 1.4 report & release diff generator (`src/binscope/reporters/pdf_report.py`), wired `binscope scan/diff -f pdf` and `/api/reports/{id}/export?format=pdf`.
  - Fixed stdlib `trace.Trace` module-basename collision in `scripts/coverage_report.py` via `_SrcOnlyTracer` filtering strictly inside `src/binscope/`.
  - Expanded test coverage from `69.5%` to **`90.1%` overall** and **`>=95.0%` across all security-critical modules** (`83/83` tests passing across 4 new Phase 10–11 suites).

## Pending Tasks (V2 Roadmap)
- [ ] Merge `v2-phase-10-11-enterprise-coverage` PR after 3-OS CI & Self-Audit pass; tag & publish verified `v1.5.0`.
- [ ] **Phases 12–14 (`v2.0.0`):** Static GitHub Pages website (`website/` + `.github/workflows/pages.yml`), full V2 docs (`GOVERNANCE.md`, `ROADMAP.md`, `docs/INSTALLATION.md`, `docs/TROUBLESHOOTING.md`, `docs/SECURITY_LIMITATIONS.md`, competitive evaluation across 9 tools, authentic `docs/LAUNCH_KIT.md`), README final upgrade, full release gates & verified `v2.0.0` release.

## Changed Files (Branch `v2-phase-10-11-enterprise-coverage`)
- `pyproject.toml`, `CHANGELOG.md`, `src/binscope/__init__.py`
- `src/binscope/enterprise/{__init__,tenants,integrations}.py`
- `src/binscope/reporters/pdf_report.py`, `src/binscope/cli.py`, `src/binscope/dashboard/{server,ui}.py`
- `scripts/coverage_report.py`, `docs/{API,PROGRESS}.md`
- `tests/test_phase10_enterprise_pdf.py`, `tests/test_phase11_coverage_expansion.py`, `tests/test_phase11_deep_branches.py`, `tests/test_phase11_90pct_push.py`, `tests/test_phase11_verify_and_edges.py`

## Exact Next Action
Push `v2-phase-10-11-enterprise-coverage`, open PR, inspect CI & Self-Audit across all OSes, merge to `main`, release `v1.5.0`, then begin **Phases 12–14 (`v2.0.0` — Static Website, Complete V2 Docs, Packaging Audit & Production Release)**.
