"""L3 / FIDES + CaMeL: Dual-axis (Integrity x Confidentiality) Information-Flow Control & Taint Store."""

from __future__ import annotations

import base64
import itertools
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote

from .models import ConfidentialityLevel, IntegrityLevel, TaintLabel, TrustLevel

_TRUST_ORDER: dict[TrustLevel, int] = {
    TrustLevel.SYSTEM: 0,
    TrustLevel.USER: 1,
    TrustLevel.TOOL_METADATA: 2,
    TrustLevel.UNTRUSTED_EXTERNAL: 3,
    TrustLevel.SECRET: 4,
}

_CONF_ORDER: dict[ConfidentialityLevel, int] = {
    ConfidentialityLevel.PUBLIC: 0,
    ConfidentialityLevel.INTERNAL: 1,
    ConfidentialityLevel.PII: 2,
    ConfidentialityLevel.SECRET: 3,
}


def least_trusted(levels: list[TrustLevel]) -> TrustLevel:
    if not levels:
        return TrustLevel.USER
    return max(levels, key=lambda lvl: _TRUST_ORDER[lvl])


def max_confidentiality(levels: list[ConfidentialityLevel]) -> ConfidentialityLevel:
    if not levels:
        return ConfidentialityLevel.PUBLIC
    return max(levels, key=lambda lvl: _CONF_ORDER[lvl])


def derive_fides_axes(
    trust_level: TrustLevel,
    *,
    contains_secret: bool,
    contains_pii: bool,
) -> tuple[IntegrityLevel, ConfidentialityLevel]:
    """Map trust + data flags to FIDES dual-axis (Integrity, Confidentiality) labels."""
    integrity = (
        IntegrityLevel.TRUSTED
        if trust_level in {TrustLevel.SYSTEM, TrustLevel.USER}
        else IntegrityLevel.UNTRUSTED
    )
    if contains_secret or trust_level == TrustLevel.SECRET:
        conf = ConfidentialityLevel.SECRET
    elif contains_pii:
        conf = ConfidentialityLevel.PII
    elif trust_level in {TrustLevel.SYSTEM, TrustLevel.USER}:
        conf = ConfidentialityLevel.INTERNAL
    else:
        conf = ConfidentialityLevel.PUBLIC
    return integrity, conf


@dataclass
class TrackedValue:
    """Pairs a runtime value with immutable CaMeL/FIDES dual-axis capability metadata."""

    handle_id: str
    value: Any
    label: TaintLabel


def _secret_encodings(secret: str) -> list[tuple[str, str]]:
    """Precompute phrase-free encoded variants (raw, base64, hex, url-encoded) of a secret."""
    raw_bytes = secret.encode("utf-8")
    b64 = base64.b64encode(raw_bytes).decode("ascii").rstrip("=")
    hex_enc = raw_bytes.hex()
    return [
        ("raw", secret),
        ("url", quote(secret, safe="")),
        ("base64", b64),
        ("hex", hex_enc),
    ]


class TaintStore:
    """
    Session-scoped FIDES / CaMeL Information-Flow Control store:
      - Tracks opaque handles (`$ext_001`, `$secret_001`) with dual-axis labels
      - Tracks `context_integrity` (drops from TRUSTED -> UNTRUSTED once external data enters!)
      - Tracks `context_confidentiality` (high-water mark of sensitive data seen in session!)
      - Detects raw AND encoded (URL/Base64/Hex) secret canary exfiltration without regex chasing!
    """

    def __init__(self) -> None:
        self._counter = itertools.count(1)
        self._items: dict[str, TrackedValue] = {}
        self._registered_secrets: set[str] = set()
        self.context_integrity: IntegrityLevel = IntegrityLevel.TRUSTED
        self.context_confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC

    def register_secret_canary(self, secret_value: str) -> None:
        val = secret_value.strip()
        if len(val) >= 6:
            self._registered_secrets.add(val)

    @property
    def registered_secrets(self) -> frozenset[str]:
        return frozenset(self._registered_secrets)

    def put(
        self,
        value: Any,
        *,
        origin: str,
        trust_level: TrustLevel,
        contains_secret: bool = False,
        contains_pii: bool = False,
        injection_risk: float = 0.0,
        parent_handles: list[str] | None = None,
        tags: list[str] | None = None,
        prefix: str = "data",
    ) -> TrackedValue:
        handle_id = f"${prefix}_{next(self._counter):03d}"
        if contains_secret and isinstance(value, str):
            self.register_secret_canary(value)

        integrity, conf = derive_fides_axes(
            trust_level,
            contains_secret=contains_secret,
            contains_pii=contains_pii,
        )
        # FIDES monotonic session watermarks: once untrusted content enters, context integrity drops!
        if integrity == IntegrityLevel.UNTRUSTED:
            self.context_integrity = IntegrityLevel.UNTRUSTED
        if _CONF_ORDER[conf] > _CONF_ORDER[self.context_confidentiality]:
            self.context_confidentiality = conf

        label = TaintLabel(
            handle_id=handle_id,
            origin=origin,
            trust_level=trust_level,
            integrity=integrity,
            confidentiality=conf,
            contains_secret=contains_secret or trust_level == TrustLevel.SECRET,
            contains_pii=contains_pii,
            injection_risk=max(0.0, min(1.0, injection_risk)),
            parent_handles=list(parent_handles or []),
            tags=list(tags or []),
        )
        tracked = TrackedValue(handle_id=handle_id, value=value, label=label)
        self._items[handle_id] = tracked
        return tracked

    def get(self, handle_id: str) -> TrackedValue | None:
        return self._items.get(handle_id)

    def derive(
        self,
        value: Any,
        *,
        from_handles: list[str],
        origin: str,
        extra_tags: list[str] | None = None,
        prefix: str = "derived",
    ) -> TrackedValue:
        """Propagate FIDES lattice labels conservatively (lowest integrity, highest confidentiality)."""
        parents = [self._items[h].label for h in from_handles if h in self._items]
        trust = least_trusted([p.trust_level for p in parents])
        contains_secret = any(p.contains_secret for p in parents)
        contains_pii = any(p.contains_pii for p in parents)
        risk = max((p.injection_risk for p in parents), default=0.0)
        merged_tags = sorted(set().union(*(p.tags for p in parents), set(extra_tags or [])))
        return self.put(
            value,
            origin=origin,
            trust_level=trust,
            contains_secret=contains_secret,
            contains_pii=contains_pii,
            injection_risk=risk,
            parent_handles=[p.handle_id for p in parents],
            tags=merged_tags,
            prefix=prefix,
        )

    def find_secret_substring(self, text: str) -> str | None:
        """Detect registered secrets in raw, URL-decoded, Base64-encoded, or Hex-encoded form."""
        candidates = (text, unquote(text))
        lower_candidates = (c.lower() for c in candidates)
        for secret in self._registered_secrets:
            for enc_kind, encoded in _secret_encodings(secret):
                if enc_kind == "hex":
                    if any(encoded.lower() in lc for lc in lower_candidates):
                        return f"{secret} [encoded:{enc_kind}]"
                else:
                    if any(encoded in c for c in candidates):
                        return secret if enc_kind == "raw" else f"{secret} [encoded:{enc_kind}]"
        return None

    def list_labels(self) -> list[TaintLabel]:
        return [item.label for item in self._items.values()]
