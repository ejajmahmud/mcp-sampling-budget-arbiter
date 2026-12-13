"""Core MCP sampling/createMessage governance, budgeting, redaction, and HITL policy engine."""
import copy
import math
import re
import secrets
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple


SENSITIVE_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


class SamplingArbiterError(Exception):
    """Raised when sampling request structure or policy validation fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ServerBudgetPolicy:
    """Per-server quota, model allowlist, redaction, and HITL gate configuration."""

    server_id: str
    max_calls_per_window: int = 30
    max_tokens_per_window: int = 20000
    max_tokens_per_request: int = 2048
    window_seconds: float = 60.0
    allowed_models: Tuple[str, ...] = ("gemini-2.5-flash", "claude-3-5-haiku")
    secret_policy: str = "redact"  # "redact" or "block"
    hitl_token_threshold: int = 1000
    require_hitl_for_context: bool = True


@dataclass(frozen=True)
class ArbiterDecision:
    """Arbitration verdict for an MCP sampling/createMessage request."""

    status: str  # "approved", "pending_approval", "denied"
    server_id: str
    selected_model: Optional[str]
    estimated_input_tokens: int
    reserved_total_tokens: int
    redaction_count: int
    redacted_categories: Tuple[str, ...]
    sanitized_request: Dict[str, Any]
    reason: str
    approval_id: Optional[str] = None


@dataclass
class _UsageEntry:
    timestamp: float
    tokens: int


def estimate_tokens(text: str) -> int:
    """Deterministic ~4 chars/token estimator for budgeting."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4.0))


def redact_sensitive_text(text: str) -> Tuple[str, Tuple[str, ...], int]:
    """Redact secrets and PII from text, returning (sanitized_text, categories, count)."""
    if not text:
        return text, (), 0
    updated = text
    categories: List[str] = []
    total_hits = 0
    for cat, pat in SENSITIVE_PATTERNS:
        updated, count = pat.subn(f"[REDACTED:{cat}]", updated)
        if count > 0:
            categories.append(cat)
            total_hits += count
    return updated, tuple(categories), total_hits


class McpSamplingBudgetArbiter:
    """Enforces MCP sampling/createMessage security, quotas, and HITL approvals."""

    def __init__(self, policies: Dict[str, ServerBudgetPolicy]) -> None:
        self.policies = dict(policies)
        self._usage: Dict[str, Deque[_UsageEntry]] = {}
        self._pending_approvals: Dict[str, Tuple[str, int, Dict[str, Any], Optional[str]]] = {}

    def _prune_window(self, server_id: str, window_seconds: float, now: float) -> Deque[_UsageEntry]:
        q = self._usage.setdefault(server_id, deque())
        cutoff = now - window_seconds
        while q and q[0].timestamp < cutoff:
            q.popleft()
        return q

    def _resolve_model(self, prefs: Any, policy: ServerBudgetPolicy) -> str:
        if not policy.allowed_models:
            raise SamplingArbiterError("no_allowed_models", f"Server '{policy.server_id}' has no allowed models.")
        if prefs is None:
            return policy.allowed_models[0]
        if not isinstance(prefs, dict):
            raise SamplingArbiterError("invalid_model_preferences", "modelPreferences must be an object.")
        for prio_key in ("costPriority", "speedPriority", "intelligencePriority"):
            if prio_key in prefs:
                val = prefs[prio_key]
                if not isinstance(val, (int, float)) or not (0.0 <= float(val) <= 1.0):
                    raise SamplingArbiterError("invalid_priority", f"{prio_key} must be between 0 and 1.")

        hints = prefs.get("hints") or []
        if not isinstance(hints, list):
            raise SamplingArbiterError("invalid_model_preferences", "modelPreferences.hints must be a list.")
        allowed_set = set(policy.allowed_models)
        for h in hints:
            name = h.get("name") if isinstance(h, dict) else None
            if isinstance(name, str):
                if name in allowed_set:
                    return name
                for allowed in policy.allowed_models:
                    if name in allowed or allowed in name:
                        return allowed
        if hints:
            raise SamplingArbiterError("model_not_allowed", "None of the requested model hints are in the server allowlist.")
        return policy.allowed_models[0]

    def evaluate(
        self,
        server_id: str,
        request: Dict[str, Any],
        now: float = 0.0,
    ) -> ArbiterDecision:
        policy = self.policies.get(server_id)
        if policy is None:
            raise SamplingArbiterError("unknown_server", f"No sampling policy configured for '{server_id}'.")

        if not isinstance(request, dict):
            raise SamplingArbiterError("invalid_request", "Sampling request must be a dict.")
        messages = request.get("messages")
        if not isinstance(messages, list) or not messages:
            raise SamplingArbiterError("invalid_messages", "Sampling request requires non-empty messages list.")

        max_tokens = request.get("maxTokens")
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise SamplingArbiterError("invalid_max_tokens", "maxTokens must be a positive integer.")
        if max_tokens > policy.max_tokens_per_request:
            return ArbiterDecision(
                status="denied",
                server_id=server_id,
                selected_model=None,
                estimated_input_tokens=0,
                reserved_total_tokens=0,
                redaction_count=0,
                redacted_categories=(),
                sanitized_request={},
                reason=f"maxTokens {max_tokens} exceeds per-request limit {policy.max_tokens_per_request}.",
            )

        selected_model = self._resolve_model(request.get("modelPreferences"), policy)

        sanitized = copy.deepcopy(request)
        total_redactions = 0
        cats: List[str] = []
        input_tokens = 0

        if isinstance(sanitized.get("systemPrompt"), str):
            new_sys, c, hits = redact_sensitive_text(sanitized["systemPrompt"])
            sanitized["systemPrompt"] = new_sys
            total_redactions += hits
            cats.extend(c)
            input_tokens += estimate_tokens(new_sys)

        for msg in sanitized["messages"]:
            if not isinstance(msg, dict):
                raise SamplingArbiterError("invalid_messages", "Each message must be an object.")
            content = msg.get("content")
            if isinstance(content, dict) and content.get("type") == "text" and isinstance(content.get("text"), str):
                new_txt, c, hits = redact_sensitive_text(content["text"])
                content["text"] = new_txt
                total_redactions += hits
                cats.extend(c)
                input_tokens += estimate_tokens(new_txt)

        unique_cats = tuple(sorted(set(cats)))
        if total_redactions > 0 and policy.secret_policy == "block":
            return ArbiterDecision(
                status="denied",
                server_id=server_id,
                selected_model=selected_model,
                estimated_input_tokens=input_tokens,
                reserved_total_tokens=0,
                redaction_count=total_redactions,
                redacted_categories=unique_cats,
                sanitized_request=sanitized,
                reason=f"Blocked due to sensitive content categories: {', '.join(unique_cats)}.",
            )

        reserved = input_tokens + max_tokens
        window = self._prune_window(server_id, policy.window_seconds, now)
        used_calls = len(window)
        used_tokens = sum(entry.tokens for entry in window)
        if used_calls + 1 > policy.max_calls_per_window or used_tokens + reserved > policy.max_tokens_per_window:
            return ArbiterDecision(
                status="denied",
                server_id=server_id,
                selected_model=selected_model,
                estimated_input_tokens=input_tokens,
                reserved_total_tokens=0,
                redaction_count=total_redactions,
                redacted_categories=unique_cats,
                sanitized_request=sanitized,
                reason="Server sampling call or token window budget exhausted.",
            )

        include_ctx = str(request.get("includeContext", "none"))
        needs_hitl = (
            (policy.require_hitl_for_context and include_ctx in ("thisServer", "allServers"))
            or reserved >= policy.hitl_token_threshold
            or total_redactions > 0
        )
        if needs_hitl:
            approval_id = f"hitl_{secrets.token_urlsafe(12)}"
            self._pending_approvals[approval_id] = (server_id, reserved, sanitized, selected_model)
            return ArbiterDecision(
                status="pending_approval",
                server_id=server_id,
                selected_model=selected_model,
                estimated_input_tokens=input_tokens,
                reserved_total_tokens=reserved,
                redaction_count=total_redactions,
                redacted_categories=unique_cats,
                sanitized_request=sanitized,
                reason="Human-in-the-loop approval required before sampling execution.",
                approval_id=approval_id,
            )

        window.append(_UsageEntry(timestamp=now, tokens=reserved))
        return ArbiterDecision(
            status="approved",
            server_id=server_id,
            selected_model=selected_model,
            estimated_input_tokens=input_tokens,
            reserved_total_tokens=reserved,
            redaction_count=total_redactions,
            redacted_categories=unique_cats,
            sanitized_request=sanitized,
            reason="Approved within budget and allowlist.",
        )

    def approve_pending(self, approval_id: str, approved: bool, now: float = 0.0) -> ArbiterDecision:
        entry = self._pending_approvals.pop(approval_id, None)
        if entry is None:
            raise SamplingArbiterError("unknown_approval", f"Pending approval '{approval_id}' not found.")
        server_id, reserved, sanitized, model = entry
        if not approved:
            return ArbiterDecision(
                status="denied",
                server_id=server_id,
                selected_model=model,
                estimated_input_tokens=0,
                reserved_total_tokens=0,
                redaction_count=0,
                redacted_categories=(),
                sanitized_request=sanitized,
                reason="Denied by human reviewer.",
                approval_id=approval_id,
            )
        policy = self.policies[server_id]
        window = self._prune_window(server_id, policy.window_seconds, now)
        window.append(_UsageEntry(timestamp=now, tokens=reserved))
        return ArbiterDecision(
            status="approved",
            server_id=server_id,
            selected_model=model,
            estimated_input_tokens=0,
            reserved_total_tokens=reserved,
            redaction_count=0,
            redacted_categories=(),
            sanitized_request=sanitized,
            reason="Approved by human reviewer.",
            approval_id=approval_id,
        )
