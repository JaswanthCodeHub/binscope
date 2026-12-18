# BinScope Dashboard REST API & Python SDK Reference

## Python SDK (`BinScopeClient`)

```python
from binscope import BinScopeClient

client = BinScopeClient(profile="balanced", use_cache=True)
report = client.scan_file("dist/app.exe")
print(report.risk_score, report.signature.status)

sbom_spdx = client.export_sbom(report, fmt="spdx")
verdict = client.evaluate_policy(report, "examples/policies/strict-release.yml")
```

## Dashboard HTTP REST API

Default base URL when running `binscope dashboard`: `http://127.0.0.1:8420`

When binding a non-loopback `--host`, pass `Authorization: Bearer <token>` on all `/api/*` requests.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Serves the 20-page Light-First Cybersecurity Dashboard & Desktop UI SPA |
| `/api/health` | `GET` | Returns service health, tool version, and offline status |
| `/api/reports` | `GET` | Lists stored scan summaries ordered newest-first |
| `/api/reports/<id>` | `GET` | Retrieves full stored JSON `ArtifactReport` |
| `/api/reports/<id>` | `DELETE` | Deletes a stored report |
| `/api/reports/<id>/export?format=json\|sarif\|markdown\|html\|pdf\|cyclonedx\|spdx\|csv` | `GET` | Downloads stored report in the selected export format |
| `/api/scan` | `POST` | Scans `{"path": "..."}` or `{"filename": "...", "content_base64": "..."}` |
| `/api/scan-dir` | `POST` | Scans `{"directory": "...", "profile": "balanced"}` |
| `/api/diff` | `POST` | Compares `{"baseline_id": 1, "target_id": 2}` |
| `/api/policy/evaluate` | `POST` | Evaluates policy (`report_id` or `diff`) against strict/custom policy rules |
| `/api/vulndb/status` | `GET` | Returns local vulnerability database status, source provenance, and advisory count |
| `/api/vulndb/update` | `POST` | Runs opt-in OSV/CISA-KEV/EPSS/offline bundle update |
| `/api/vulndb/rollback` | `POST` | Rolls back the local vulnerability database to the previous snapshot |
| `/api/trends` | `GET` | Returns chronological release risk/finding trend series (`?target=<name>`) |
| `/api/plugins` | `GET` | Lists installed plugins, SHA-256 verification status, and enabled/disabled state |
| `/api/plugins/install` | `POST` | Installs a local plugin into disabled quarantine (`{"path": "..."}` when local paths enabled) |
| `/api/plugins/enable` | `POST` | Validates SHA-256 + manifest + Groq-only policy and enables a plugin |
| `/api/plugins/disable` | `POST` | Disables an installed plugin |
| `/api/yara/validate` | `POST` | Validates YARA source `{"source": "..."}` |
| `/api/settings` | `GET`/`POST` | Reads or updates `retention_days`, `theme`, `default_profile`, `ai_external_opt_in`, `groq_selected_model` |
| `/api/retention/purge` | `POST` | Deletes reports older than configured `retention_days` |
| `/api/ai/status` | `GET` | Returns Groq-only policy status, masked API key availability, and Offline Fallback state |
| `/api/ai/groq/key` | `POST` | Saves or deletes the Groq API key via OS Credential Manager (`{"action": "save"\|"delete"}`) |
| `/api/ai/groq/refresh` | `POST` | Refreshes discovered eligible Groq models (excluding GPT, GPT-OSS, Grok, Gemini, Claude, OpenRouter, Ollama) |
| `/api/ai/preview` | `POST` | Returns exact redacted, sanitized payload sent before calling Groq |
| `/api/ai/chat` | `POST` | Queries Groq AI (with failover) or deterministic `Offline Security Explanation Engine` |
| `/api/ai/stream` | `POST` | Streams SSE chunks from Groq AI (or offline fallback chunks) |
| `/api/ai/conversations` | `GET`/`POST` | Lists or creates persistent AI assistant conversations |
| `/api/ai/conversations/<id>` | `GET`/`DELETE` | Reads or deletes a persistent AI conversation |
| `/api/diagnostics` | `GET` | Returns Python/OS runtime diagnostics, available desktop GUI backend, and cache metrics |
| `/api/desktop/pick-file` | `POST` | Opens native OS file picker when desktop picker mode is enabled |
| `/api/desktop/pick-folder` | `POST` | Opens native OS folder picker when desktop picker mode is enabled |
