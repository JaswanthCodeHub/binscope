# BinScope Plugin Development & Security Guide

BinScope supports local, permission-scoped, SHA-256 verified plugins without sacrificing binary analysis safety or the **Groq-only AI provider policy**.

## Security & Isolation Guarantees
1. **Disabled by Default (`enabled: false`):** Installing a plugin (`binscope plugin install <dir>`) copies non-symlink files into `~/.binscope/plugins/<id>/` in disabled quarantine. Installation **never** executes plugin code.
2. **SHA-256 Integrity Check:** `manifest.json` must declare the exact SHA-256 digest of its `entrypoint` `.py` file. Both `enable` and execution verify the checksum against actual file bytes; any modified or tampered plugin is blocked before loading.
3. **Path & Symlink Barriers:** Entrypoint paths must remain strictly inside the plugin root; `..`, absolute paths, and symlinks are rejected.
4. **Groq-Only AI Enforcement:** Plugins cannot declare or load OpenAI, GPT, GPT-OSS, xAI, Grok, Gemini, Claude, OpenRouter, Ollama, or `llama.cpp` providers (`ProhibitedProviderError` disables offending plugins automatically).
5. **Documented Isolation Limitation:** Enabled plugins execute in-process inside bounded Python `try/except` error handlers rather than inside a hardware VM/OS container. **Only enable trusted and code-reviewed plugins.**

## Allowed Kinds & Permissions
- **Kinds:** `parser`, `rule`, `reporter`, `vuln_provider`, `policy_evaluator`, `verifier`, `dashboard_widget`
- **Permissions:** `read_artifact_bytes`, `emit_finding`, `emit_component`, `render_report`, `read_advisory_bundle`

## Quick Start (`examples/plugins/sample_banner_rule/`)

```json
{
  "id": "sample-banner-rule",
  "name": "Sample PDB Path Exposure Rule",
  "version": "1.0.0",
  "binscope_min_version": "1.4.0",
  "kind": "rule",
  "entrypoint": "plugin.py",
  "sha256": "<64-hex-sha256-of-plugin.py>",
  "permissions": ["emit_finding"]
}
```

```bash
binscope plugin install examples/plugins/sample_banner_rule
binscope plugin validate sample-banner-rule
binscope plugin enable sample-banner-rule
binscope scan app.exe --use-plugins
```
