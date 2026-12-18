# BinScope Groq AI Security Assistant Architecture & User Guide

**Provider Policy:** Groq ONLY (for optional external LLM inference) + **Offline Security Explanation Engine** (deterministic local fallback).

BinScope works **100% offline** by default for all binary analysis, CVE matching, SBOM generation, signature verification, YARA scanning, and release comparisons. External AI assistance is strictly **opt-in**, routes exclusively to approved Groq endpoints, and **never uploads raw binaries**.

---

## 1. Strict AI Provider Policy (`binscope.ai.policy`)

BinScope enforces a hard technical allow/deny policy at the network, catalog, assistant, and UI layers:

### Allowed External Provider & Families
- **Host:** `api.groq.com` (`/openai/v1/models`, `/openai/v1/chat/completions`) over TLS (`HTTPSConnection`).
- **Eligible Families Hosted on Groq:**
  - `Llama` (e.g., `llama-3.1-8b-instant`, `llama-3.3-70b-versatile`)
  - `Qwen` (e.g., `qwen/qwen3-32b`)
  - `Mistral` / `Mixtral`
  - `DeepSeek` distilled Llama models hosted natively by Groq
- **Deterministic Offline Engine:** Always available with zero API key, zero internet access, and zero local model downloads — labeled clearly in outputs as `Offline Security Explanation Engine`.

### Strictly Prohibited Providers & Model Origins
Requests specifying or resolving to any of the following raise `ProhibitedProviderError` and are dropped before catalog inclusion or inference:
- OpenAI API and all `gpt-*` / `o1*` / `o3*` / `o4*` models
- **OpenAI-origin models hosted on Groq** (including `openai/gpt-oss-20b`, `openai/gpt-oss-120b`, `gpt-oss-*`)
- xAI API and all `grok*` models (do not confuse Groq with Grok)
- Google Gemini API (`gemini*`)
- Anthropic Claude API (`claude*`)
- OpenRouter, Ollama, `llama.cpp`, or unverified custom endpoints

---

## 2. Credentials Without Manual `.env` Files (`binscope.ai.credentials`)

Desktop and dashboard users configure their Groq API key securely from **Application Settings** inside the UI or via `binscope ai configure`:

| OS | Storage Mechanism | Fallback |
|---|---|---|
| Windows | Windows Credential Manager (`CredWriteW` / `CredReadW` / `CredDeleteW` via `advapi32.dll`, target `binscope:groq_api_key`) | In-process session-only memory |
| macOS | macOS Keychain (`security add-generic-password` / `find-generic-password`) | In-process session-only memory |
| Linux | `secret-tool` (Freedesktop Secret Service) when available | In-process session-only memory |
| Headless CLI / CI | Optional `GROQ_API_KEY` environment variable | Session-only memory |

Security guarantees:
- API keys are **never** written to SQLite config tables, JSON reports, HTML exports, plaintext `.env` files, or logs.
- All HTTP responses return only masked prefixes/suffixes (e.g., `gsk_ab****yz`).
- Clearing credentials overwrites memory and deletes the OS keyring entry.

---

## 3. Dynamic Catalog Discovery, Routing & Failover

Instead of trusting a frozen static list of models:
1. **Discovery (`catalog.py`):** Queries `GET https://api.groq.com/openai/v1/models`, filters every entry through `validate_groq_model()`, tags task capabilities (`fast`, `reasoning`, `long_context`, `vision`), and returns only models actively available to the configured account.
2. **Task Routing:**
   - **Short summaries / simple metadata:** `fast` tier
   - **Vulnerability correlation / release regressions / remediation:** `reasoning` tier
   - **Large multi-artifact reports (> 16k chars):** `long_context` tier
   - **Authorized screenshots / images:** `vision` tier (disabled when no eligible Groq vision model is available)
3. **Automatic Failover Chain (`groq_client.py`):**
   1. Explicit user-selected eligible Groq model (unless invalid/prohibited)
   2. Preferred task-tier Groq model
   3. Secondary eligible Groq model
   4. Lightweight fast Groq model
   5. **Offline Security Explanation Engine** (automatic fail-safe if rate-limited `429`, timed out, offline, or expired key)

Permanent authentication failures (`401`/`403`) do **not** burn retry loops; transient `429`/`5xx` apply bounded cooldown tracking (`ModelCooldownTracker`).

---

## 4. Privacy Redaction, Evidence Grounding & Prompt Injection Defense

Before transmitting context to Groq (only after explicit **opt-in** toggle):
- **Raw Binaries Never Uploaded:** Only compact structured metadata, findings, dependencies, signature summary, and diff counts are included.
- **Secret & Path Redaction:** Bearer tokens, `gsk_*` / GitHub / AWS-like keys, email addresses, private filesystem paths (`C:\Users\...`, `/home/...`), and high-risk strings are redacted (`[REDACTED_SECRET]`, `<USER_HOME>`).
- **Privacy Preview:** Both the UI (`Show Payload Preview`) and `POST /api/ai/preview` let you inspect the exact sanitized JSON payload before sending a question externally.
- **Prompt Injection Defense:** Embedded strings inside analyzed binaries, filenames, or advisories are normalized, stripped of control characters/imperative override markers, truncated (`MAX_PROMPT_CONTEXT_CHARS = 24000`), and wrapped inside explicit `<untrusted_binary_evidence>` XML delimiters in prompts.
- **Local FTS5 Evidence Grounding (`retrieval.py`):** SQLite `FTS5` indexes stored report metadata, findings, and CVEs locally; cited evidence IDs are validated against known finding/CVE/component IDs, and unverified IDs are flagged separately rather than hallucinated as facts.

---

## 5. CLI & API Quick Reference

```bash
# Deterministic offline explanation (no API key needed)
binscope ai ask --question "Summarize findings and mitigations"

# Inspect Groq catalog eligibility policy & configured key status
binscope ai status

# Store key securely in OS Credential Manager (or pass stdin interactively)
binscope ai configure --save --opt-in

# Launch the cross-platform 20-page Desktop Application
binscope desktop
```
