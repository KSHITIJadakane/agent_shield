"""Monitoring, Token-Bucket Rate Limiter (slows Best-of-N probing) & Secret-Redacted Audit Logger."""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from typing import Any

from .models import AuditEvent, DecisionAction, LayerName, RiskSignal
from .policy_engine import SECRET_PATTERNS


def redact_metadata(value: Any) -> Any:
    """Recursively scrub secrets before writing audit metadata (OWASP safe logging)."""
    if isinstance(value, str):
        scrubbed = value
        for label, pattern in SECRET_PATTERNS:
            scrubbed = pattern.sub(f"[REDACTED_{label}]", scrubbed)
        return scrubbed[:500]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if any(tok in k.lower() for tok in ("password", "secret", "api_key", "token", "authorization", "cookie")):
                out[k] = "[REDACTED_KEY]"
            else:
                out[k] = redact_metadata(v)
        return out
    if isinstance(value, list):
        return [redact_metadata(item) for item in value[:25]]
    return value


class TokenBucketRateLimiter:
    """Per-session / per-user token bucket to blunt Best-of-N and automated probing attacks."""

    def __init__(self, *, capacity: int = 60, refill_per_sec: float = 2.0) -> None:
        self._capacity = float(capacity)
        self._refill_per_sec = float(refill_per_sec)
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str, cost: float = 1.0) -> tuple[bool, float]:
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (self._capacity, now))
        elapsed = max(0.0, now - last)
        tokens = min(self._capacity, tokens + elapsed * self._refill_per_sec)
        if tokens >= cost:
            tokens -= cost
            self._buckets[key] = (tokens, now)
            return True, tokens
        self._buckets[key] = (tokens, now)
        return False, tokens


class AuditLogger:
    """Structured JSONL + in-memory ring-buffer audit trail with automatic secret redaction."""

    def __init__(self, log_path: str | None = None, *, max_memory_events: int = 2000) -> None:
        self._log_path = Path(log_path) if log_path else None
        self._events: list[AuditEvent] = []
        self._max_memory = max_memory_events
        if self._log_path:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        *,
        session_id: str,
        layer: LayerName,
        action: DecisionAction,
        summary: str,
        risk_score: float = 0.0,
        signals: list[RiskSignal] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            event_id=f"evt_{secrets.token_hex(4)}",
            session_id=session_id,
            layer=layer,
            action=action,
            risk_score=max(0.0, min(1.0, risk_score)),
            summary=str(redact_metadata(summary)),
            signals=list(signals or []),
            metadata=redact_metadata(metadata or {}),
        )
        self._events.append(event)
        if len(self._events) > self._max_memory:
            self._events = self._events[-self._max_memory :]
        if self._log_path:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event.model_dump(mode="json")) + "\n")
        return event

    def get_events(self, session_id: str | None = None) -> list[AuditEvent]:
        if session_id is None:
            return list(self._events)
        return [e for e in self._events if e.session_id == session_id]

    def clear(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._events.clear()
        else:
            self._events = [e for e in self._events if e.session_id != session_id]
