"""Strict Groq-only external AI provider policy and model eligibility rules."""

from __future__ import annotations

from urllib.parse import urlparse

APPROVED_GROQ_HOST = "api.groq.com"
APPROVED_GROQ_MODELS_PATH = "/openai/v1/models"
APPROVED_GROQ_CHAT_PATH = "/openai/v1/chat/completions"

PROHIBITED_PROVIDER_KEYWORDS = (
    "openai",
    "xai",
    "x-ai",
    "grok",
    "gemini",
    "google-genai",
    "generativelanguage",
    "anthropic",
    "claude",
    "openrouter",
    "ollama",
    "llama.cpp",
    "llamacpp",
)

PROHIBITED_MODEL_PATTERNS = (
    "gpt-oss",
    "gpt-",
    "openai/",
    "chatgpt",
    "o1-",
    "o3-",
    "o4-",
    "grok",
    "xai/",
    "x-ai/",
    "gemini",
    "claude",
    "palm",
    "bard",
    "ollama",
)

ELIGIBLE_GROQ_FAMILIES = (
    "llama",
    "meta-llama",
    "qwen",
    "mistral",
    "mixtral",
    "deepseek-r1-distill-llama",
)

NON_CHAT_MODEL_MARKERS = (
    "whisper",
    "tts",
    "playai",
    "distil-whisper",
    "prompt-guard",
    "llama-guard",
    "safeguard",
)

DISALLOWED_OWNERS = {"openai", "xai", "x-ai", "anthropic", "google", "openrouter", "ollama"}


class ProhibitedProviderError(ValueError):
    """Raised when configuration or caller attempts to use a disallowed AI provider or model."""


def assert_groq_endpoint(url_or_host: str) -> str:
    """Enforce that all external AI traffic strictly targets https://api.groq.com."""
    raw = str(url_or_host).strip()
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() != APPROVED_GROQ_HOST:
            raise ProhibitedProviderError(
                f"Prohibited AI endpoint '{raw}'. BinScope exclusively authorizes https://{APPROVED_GROQ_HOST}."
            )
        return raw
    if raw.lower() != APPROVED_GROQ_HOST:
        raise ProhibitedProviderError(
            f"Prohibited AI host '{raw}'. BinScope exclusively authorizes {APPROVED_GROQ_HOST}."
        )
    return raw


def assert_allowed_provider_name(provider_name: str) -> None:
    low = str(provider_name).strip().lower()
    if low in {"groq", "offline"}:
        return
    raise ProhibitedProviderError(
        f"Provider '{provider_name}' is prohibited by policy. Only Groq or Offline Security Explanation Engine is permitted."
    )


def validate_groq_model(
    model_id: str,
    *,
    owned_by: str = "",
    active: bool = True,
    context_window: int = 0,
    for_chat: bool = True,
) -> tuple[bool, str]:
    """Validate whether a Groq catalog model satisfies BinScope's strict Groq-only eligibility policy."""
    mid = str(model_id or "").strip()
    low = mid.lower()
    owner_low = str(owned_by or "").strip().lower()

    if not mid:
        return False, "Empty model identifier"
    if not active:
        return False, f"Model '{mid}' is marked inactive by Groq"

    if any(tok in low for tok in PROHIBITED_MODEL_PATTERNS):
        return False, f"Rejected by Groq-Only Policy: '{mid}' matches prohibited OpenAI/xAI/external model family"

    if owner_low and (owner_low in DISALLOWED_OWNERS or any(p in owner_low for p in PROHIBITED_PROVIDER_KEYWORDS)):
        return False, f"Rejected by Groq-Only Policy: owner '{owned_by}' is a prohibited provider origin"

    if for_chat and any(tok in low for tok in NON_CHAT_MODEL_MARKERS):
        return False, f"Model '{mid}' is audio/guard/specialized non-chat and excluded from assistant routing"

    # Normalize publisher prefix like meta-llama/llama-4-... or qwen/qwen3-...
    base_name = low.split("/", 1)[-1]
    if not any(low.startswith(fam) or base_name.startswith(fam) for fam in ELIGIBLE_GROQ_FAMILIES):
        return False, (
            f"Model '{mid}' rejected: origin family could not be verified in approved Groq open-model families "
            f"({', '.join(ELIGIBLE_GROQ_FAMILIES)})"
        )

    if context_window and context_window < 1024:
        return False, f"Model '{mid}' context window ({context_window}) too small for security analysis"

    return True, "Eligible Groq open-weight security assistant model"
