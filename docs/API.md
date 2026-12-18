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
| `/` | `GET` | Serves the 12-page local-first Cybersecurity Dashboard SPA |
| `/api/health` | `GET` | Returns service health, tool version, and offline status |
| `/api/reports` | `GET` | Lists stored scan summaries ordered newest-first |
| `/api/reports/<id>` | `GET` | Retrieves full stored JSON `ArtifactReport` |
| `/api/reports/<id>` | `DELETE` | Deletes a stored report |
| `/api/reports/<id>/export?format=json\|sarif\|markdown\|html\|cyclonedx\|spdx\|csv` | `GET` | Downloads stored report in the selected export format |
| `/api/scan` | `POST` | Scans `{"path": "..."}` or `{"filename": "...", "content_base64": "..."}` |
| `/api/scan-dir` | `POST` | Scans `{"directory": "...", "profile": "balanced"}` |
| `/api/diff` | `POST` | Compares `{"baseline_id": 1, "target_id": 2}` |
| `/api/yara/validate` | `POST` | Validates YARA source `{"source": "..."}` |
| `/api/settings` | `GET`/`POST` | Reads or updates `retention_days`, `theme`, `default_profile` |
| `/api/retention/purge` | `POST` | Deletes reports older than configured `retention_days` |
