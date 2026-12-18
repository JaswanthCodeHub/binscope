# BinScope Development Progress

## Current Phase
**V2 Phases 7–9 — Release Gates, Sandboxed Plugins, Read-Only MCP & Packaging (`v1.4.0`)** — Implemented & locally verified (`62/62` tests passing in `9.033s`, Ruff `0` errors, Bandit `0` Medium/High across `13,066` LoC). Opening PR -> CI -> `v1.4.0` release.

## Verified Checkpoints
- **V1 Milestones (`v0.2.0`–`v1.0.0`, PRs #1–#7):** Merged; `v1.0.0` released (`50246447902`).
- **V2 Phase 0 (`c619090`, PR #8):** Merged (`41/41` tests, 10/10 CI & Self-Audit checks passed).
- **V2 Phase 1 (`d282832`, PR #9, `v1.1.0`):** Merged & released (`v1.1.0` run `50257195920`, 7 assets).
- **V2 Phases 2, 3 & 5 (`02989c9`, PR #10, `v1.2.0`):** Merged & released (`50259578532`, 8 assets).
- **V2 Phases 4 & 6 (`af19f75`, PR #11, `v1.3.0`):** Merged & released (`50261727010`, 8 assets).
- **V2 Phases 7–9 (`v2-phase-7-9-plugins-mcp`, `v1.4.0`):** `62/62` tests passing (`9.033s`), Ruff `0` errors, Bandit `0` Medium/High. Verified PyPI `binscope` package name availability via HTTPS (`pypi.org/pypi/binscope/json` -> `HTTP 404`); live PyPI publish workflow (`.github/workflows/pypi-publish.yml`) is ready for maintainer OIDC Trusted Publishing enrollment.

## Completed Tasks (V2)
- [x] **V2 Phase 0–6 (`v1.0.0`–`v1.3.0`):** Verified baseline, hardened security parsers, expanded formats & CVE/KEV DB, scaled benchmarks, Groq-only AI Security Assistant, 20-page light UI & Desktop App.
- [x] **V2 Phases 7–9 (`v1.4.0` Release Intelligence, Plugins, MCP & Packaging):**
  - Extended `intelligence.evaluate_policy()` with `require_sbom`, `require_fresh_db_days`, `blocked_purls`, `block_kev_cves`, `block_high_cves`, `block_incomplete_scans`, `require_hardening`, and `block_new_secrets`; added chronological `ReportStore.get_release_trends()` and `/api/trends`.
  - Built validated plugin system (`src/binscope/plugins/`, `binscope plugin`, Dashboard Page 16) with disabled-by-default install quarantine, SHA-256 entrypoint checksum verification, relative-path & symlink barriers, permission allowlists, isolated error boundaries, and strict Groq-only AI policy checks; shipped `examples/plugins/sample_banner_rule/` and `docs/PLUGIN_DEVELOPMENT.md`.
  - Built pure-Python read-only stdio JSON-RPC 2.0 MCP server (`src/binscope/mcp_server.py`, `binscope mcp`) scoped strictly to `--workspace-root` across 6 static tools.
  - Added formal JSON Schemas (`docs/schemas/`), Jenkins & Azure Pipelines CI templates (`examples/ci/`), enhanced VS Code commands (`integrations/vscode/`), and `.github/workflows/pypi-publish.yml`.

## Pending Tasks (V2 Roadmap)
- [ ] Merge `v2-phase-7-9-plugins-mcp` PR after 3-OS CI & Self-Audit pass; tag & publish verified `v1.4.0`.
- [ ] **Phases 10–11 (`v1.5.0`):** Optional multi-workspace/RBAC/audit-log enterprise module (preserving default offline single-user UX), opt-in redacted Jira/Slack/webhook exporters, pure-Python valid PDF report generation (`--format pdf`), and expansion of tests toward `>=90%` overall statement coverage (`>=95%` security-critical modules).
- [ ] **Phases 12–14 (`v2.0.0`):** Static GitHub Pages website (`website/`), full V2 docs (`GOVERNANCE.md`, `ROADMAP.md`, `INSTALLATION.md`, `TROUBLESHOOTING.md`, `SECURITY_LIMITATIONS.md`, competitive matrix, launch kit), README final upgrade, full release gates & verified `v2.0.0` release.

## Changed Files (Branch `v2-phase-7-9-plugins-mcp`)
- `.gitattributes`, `.github/workflows/pypi-publish.yml`, `pyproject.toml`, `CHANGELOG.md`
- `src/binscope/__init__.py`, `intelligence.py`, `storage.py`, `cli.py`, `mcp_server.py`
- `src/binscope/plugins/{__init__,manager}.py`, `dashboard/{server,ui}.py`
- `examples/plugins/sample_banner_rule/{manifest.json,plugin.py}`, `examples/ci/{Jenkinsfile,azure-pipelines.yml}`
- `integrations/vscode/{package.json,extension.js}`
- `docs/{PLUGIN_DEVELOPMENT,API,PROGRESS}.md`, `docs/schemas/*.schema.json`
- `tests/test_phase7_9_plugins_mcp.py`

## Exact Next Action
Push `v2-phase-7-9-plugins-mcp`, open PR, inspect CI & Self-Audit across all OSes, merge to `main`, release `v1.4.0`, then begin **Phases 10–11 (`v1.5.0` — Enterprise RBAC, PDF Reporting & >=90% Coverage)**.
