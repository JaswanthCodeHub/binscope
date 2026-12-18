"""Dynamic Groq model catalog discovery, capability classification, and task-based router."""

from __future__ import annotations

import http.client
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from binscope import __version__
from binscope.ai.policy import APPROVED_GROQ_HOST, APPROVED_GROQ_MODELS_PATH, validate_groq_model


@dataclass
class GroqModelDescriptor:
    """Normalized metadata for a model discovered in the account's live Groq catalog."""

    id: str
    owned_by: str
    context_window: int
    active: bool
    eligible: bool
    reason: str
    tiers: list[str] = field(default_factory=list)
    supports_vision: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_model_capabilities(model_id: str, context_window: int) -> tuple[list[str], bool]:
    """Infer fast / reasoning / long_context / vision capabilities purely from catalog metadata."""
    low = model_id.lower()
    tiers: list[str] = []
    supports_vision = "vision" in low or "vl" in low or "scout" in low
    if supports_vision:
        tiers.append("vision")
    if any(k in low for k in ("8b", "instant", "3b", "7b", "9b", "fast")):
        tiers.append("fast")
    if any(k in low for k in ("70b", "72b", "32b", "405b", "maverick", "r1", "reasoning", "large", "qwen")):
        tiers.append("reasoning")
    if context_window >= 32768 or "128k" in low or "maverick" in low or "scout" in low:
        tiers.append("long_context")
    if not tiers:
        tiers.append("fast")
    return sorted(set(tiers)), supports_vision


def filter_groq_catalog(raw_models: list[dict[str, Any]]) -> tuple[list[GroqModelDescriptor], list[GroqModelDescriptor]]:
    """Classify and filter raw Groq /models items into (eligible_models, rejected_models)."""
    eligible: list[GroqModelDescriptor] = []
    rejected: list[GroqModelDescriptor] = []

    for item in raw_models:
        if not isinstance(item, dict):
            continue
        mid = str(item.get("id", "")).strip()
        owner = str(item.get("owned_by", ""))
        active = bool(item.get("active", True))
        ctx = int(item.get("context_window") or 8192)
        ok, reason = validate_groq_model(mid, owned_by=owner, active=active, context_window=ctx, for_chat=True)
        tiers, vis = classify_model_capabilities(mid, ctx)
        desc = GroqModelDescriptor(
            id=mid,
            owned_by=owner,
            context_window=ctx,
            active=active,
            eligible=ok,
            reason=reason,
            tiers=tiers if ok else [],
            supports_vision=vis if ok else False,
        )
        if ok:
            eligible.append(desc)
        else:
            rejected.append(desc)

    eligible.sort(key=lambda m: (-m.context_window, m.id))
    rejected.sort(key=lambda m: m.id)
    return eligible, rejected


def discover_groq_models(api_key: str, *, timeout: float = 10.0) -> tuple[list[GroqModelDescriptor], list[GroqModelDescriptor]]:
    """Query live Groq /openai/v1/models endpoint and enforce strict Groq-only model eligibility."""
    if not api_key or not api_key.strip():
        raise ValueError("Groq API key is required to discover account models")
    conn = http.client.HTTPSConnection(APPROVED_GROQ_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            APPROVED_GROQ_MODELS_PATH,
            headers={
                "Authorization": f"Bearer {api_key.strip()}",
                "User-Agent": f"BinScope/{__version__}",
            },
        )
        resp = conn.getresponse()
        raw_body = resp.read(2 * 1024 * 1024)
        if resp.status in (401, 403):
            raise PermissionError(f"Groq authentication failed (HTTP {resp.status}): check API key")
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"Groq catalog request failed (HTTP {resp.status}): {raw_body.decode('utf-8', errors='replace')[:200]}")
    finally:
        conn.close()

    parsed = json.loads(raw_body.decode("utf-8"))
    data = parsed.get("data") if isinstance(parsed, dict) else None
    if not isinstance(data, list):
        raise ValueError("Unexpected Groq /models response payload")
    return filter_groq_catalog(data)


def classify_task_tier(question: str, context_chars: int = 0, *, has_image: bool = False) -> str:
    """Select target model capability tier based on prompt complexity and payload size."""
    if has_image:
        return "vision"
    if context_chars > 18000:
        return "long_context"
    q = question.lower()
    complex_markers = ("compare", "diff", "regression", "cve", "false positive", "correlate", "remediat", "executive", "policy", "architecture")
    if any(k in q for k in complex_markers) or len(q) > 220:
        return "reasoning"
    return "fast"


class ModelCooldownTracker:
    """Circuit breaker tracking per-model rate-limit cooldowns and permanent retirements."""

    def __init__(self) -> None:
        self._cooldown_until: dict[str, float] = {}
        self._retired: set[str] = set()

    def mark_cooldown(self, model_id: str, seconds: float = 30.0) -> None:
        self._cooldown_until[model_id] = time.monotonic() + max(1.0, seconds)

    def mark_retired(self, model_id: str) -> None:
        self._retired.add(model_id)

    def is_available(self, model_id: str) -> bool:
        if model_id in self._retired:
            return False
        until = self._cooldown_until.get(model_id, 0.0)
        return time.monotonic() >= until


def select_failover_chain(
    eligible_models: list[GroqModelDescriptor],
    *,
    task_tier: str,
    selected_model: str | None = None,
    cooldowns: ModelCooldownTracker | None = None,
) -> list[GroqModelDescriptor]:
    """Build ordered failover list: selected -> preferred tier -> secondary -> lightweight."""
    ordered: list[GroqModelDescriptor] = []
    seen: set[str] = set()

    def _add(m: GroqModelDescriptor) -> None:
        if m.id in seen:
            return
        if cooldowns and not cooldowns.is_available(m.id):
            return
        seen.add(m.id)
        ordered.append(m)

    if selected_model and selected_model.lower() != "auto":
        for m in eligible_models:
            if m.id == selected_model:
                if task_tier != "vision" or m.supports_vision:
                    _add(m)

    if task_tier == "vision":
        for m in eligible_models:
            if m.supports_vision:
                _add(m)
        return ordered  # Never pretend non-vision text models support images

    for m in eligible_models:
        if task_tier in m.tiers:
            _add(m)

    if task_tier == "long_context":
        for m in sorted(eligible_models, key=lambda x: -x.context_window):
            _add(m)

    for m in eligible_models:
        if "reasoning" in m.tiers:
            _add(m)

    for m in eligible_models:
        if "fast" in m.tiers:
            _add(m)

    for m in eligible_models:
        _add(m)

    return ordered
