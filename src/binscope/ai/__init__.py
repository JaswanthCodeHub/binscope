"""Groq-only AI Security Assistant package with strict provider/model enforcement and offline fallback."""

from binscope.ai.catalog import (
    GroqModelDescriptor,
    ModelCooldownTracker,
    classify_task_tier,
    discover_groq_models,
    filter_groq_catalog,
    select_failover_chain,
)
from binscope.ai.credentials import (
    delete_groq_api_key,
    get_credential_status,
    get_groq_api_key,
    mask_api_key,
    set_groq_api_key,
)
from binscope.ai.groq_client import GroqAuthError, GroqRateLimitError, GroqSecurityAssistant
from binscope.ai.offline_engine import OFFLINE_MODE_LABEL, OfflineSecurityAssistant
from binscope.ai.policy import (
    APPROVED_GROQ_HOST,
    ProhibitedProviderError,
    assert_allowed_provider_name,
    assert_groq_endpoint,
    validate_groq_model,
)
from binscope.ai.retrieval import (
    LocalEvidenceRetriever,
    sanitize_report_for_ai,
    validate_grounded_citations,
)

__all__ = [
    "APPROVED_GROQ_HOST",
    "GroqAuthError",
    "GroqModelDescriptor",
    "GroqRateLimitError",
    "GroqSecurityAssistant",
    "LocalEvidenceRetriever",
    "ModelCooldownTracker",
    "OFFLINE_MODE_LABEL",
    "OfflineSecurityAssistant",
    "ProhibitedProviderError",
    "assert_allowed_provider_name",
    "assert_groq_endpoint",
    "classify_task_tier",
    "delete_groq_api_key",
    "discover_groq_models",
    "filter_groq_catalog",
    "get_credential_status",
    "get_groq_api_key",
    "mask_api_key",
    "sanitize_report_for_ai",
    "select_failover_chain",
    "set_groq_api_key",
    "validate_grounded_citations",
    "validate_groq_model",
]
