"""Shared strict Pydantic v2 models, enums, and configuration for Agent Shield."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class StrictModel(BaseModel):
    """Fail-closed base model: rejects unexpected extra fields."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ShieldMode(str, Enum):
    OFF = "off"
    GUARD = "guard"
    STRICT_CAMEL = "strict_camel"


class SpotlightMode(str, Enum):
    NONE = "none"
    DELIMIT = "delimit"
    DATAMARK = "datamark"
    ENCODE = "encode"


class TrustLevel(str, Enum):
    SYSTEM = "system"
    USER = "user"
    TOOL_METADATA = "tool_metadata"
    UNTRUSTED_EXTERNAL = "untrusted_external"
    SECRET = "secret"


class IntegrityLevel(str, Enum):
    """FIDES integrity axis (who controls/authored the data)."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class ConfidentialityLevel(str, Enum):
    """FIDES confidentiality axis (sensitivity classification)."""

    PUBLIC = "public"
    INTERNAL = "internal"
    PII = "pii"
    SECRET = "secret"


class RiskTier(str, Enum):
    READ = "read"
    SECRET_READ = "secret_read"
    WRITE = "write"
    EXTERNAL_SEND = "external_send"
    FINANCIAL = "financial"
    DESTRUCTIVE = "destructive"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DecisionAction(str, Enum):
    ALLOW = "allow"
    SANITIZE = "sanitize"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


class LayerName(str, Enum):
    L1_NORMALIZER = "L1_NORMALIZER"
    L1_RATE_LIMIT = "L1_RATE_LIMIT"
    L2_DETECTOR = "L2_DETECTOR"
    L2_SPOTLIGHT = "L2_SPOTLIGHT"
    L2_QUARANTINE = "L2_QUARANTINE"
    L2_MCP_GUARD = "L2_MCP_GUARD"
    L3_TAINT = "L3_TAINT"
    L4_POLICY = "L4_POLICY"
    L4_HITL = "L4_HITL"
    L5_OUTPUT = "L5_OUTPUT"


class RiskSignal(StrictModel):
    layer: LayerName
    code: str
    severity: Severity
    score: float = Field(ge=0.0, le=1.0)
    message: str
    evidence: str = ""


class HiddenContentItem(StrictModel):
    kind: str
    excerpt: str
    reason: str


class NormalizationResult(StrictModel):
    original_length: int
    cleaned_text: str
    normalized_text: str
    skeleton_text: str
    hidden_items: list[HiddenContentItem] = Field(default_factory=list)
    decoded_unicode_tags: list[str] = Field(default_factory=list)
    zero_width_count: int = 0
    bidi_control_count: int = 0
    variation_selector_count: int = 0
    homoglyph_words: list[str] = Field(default_factory=list)
    signals: list[RiskSignal] = Field(default_factory=list)


class DetectionResult(StrictModel):
    risk_score: float = Field(ge=0.0, le=1.0)
    is_malicious: bool
    recommended_action: DecisionAction
    signals: list[RiskSignal] = Field(default_factory=list)
    decoded_payloads: list[str] = Field(default_factory=list)
    typoglycemia_matches: list[str] = Field(default_factory=list)


class SpotlightResult(StrictModel):
    mode: SpotlightMode
    nonce: str
    wrapped_text: str
    system_instruction: str
    breakout_attempts_neutralized: int = 0


class QuarantineResult(StrictModel):
    """Strict, length-bounded, instruction-free schema emitted by Q-LLM."""

    handle_id: str
    source: str
    summary: str = Field(max_length=1200)
    key_facts: list[str] = Field(default_factory=list, max_length=20)
    extracted_entities: list[str] = Field(default_factory=list, max_length=30)
    extracted_urls: list[str] = Field(default_factory=list, max_length=15)
    contains_directive_language: bool = False
    dropped_lines_count: int = 0


class TaintLabel(StrictModel):
    handle_id: str
    origin: str
    trust_level: TrustLevel
    integrity: IntegrityLevel = IntegrityLevel.UNTRUSTED
    confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC
    contains_secret: bool = False
    contains_pii: bool = False
    injection_risk: float = Field(default=0.0, ge=0.0, le=1.0)
    parent_handles: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)


class ToolDefinition(StrictModel):
    name: str
    description: str
    server: str = "local"
    parameters_schema: dict[str, Any] = Field(default_factory=dict)
    risk_tier: RiskTier = RiskTier.READ
    requires_credential: str | None = None


class ToolCallRequest(StrictModel):
    call_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    argument_handles: dict[str, str] = Field(default_factory=dict)
    server: str = "local"
    reason: str = ""


class SessionScope(StrictModel):
    """Least-privilege task scope locked before untrusted content is processed."""

    session_id: str
    user_id: str = "demo-user"
    task_intent: str
    allowed_tools: list[str]
    planned_tool_sequence: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_recipients: list[str] = Field(default_factory=list)
    max_financial_amount: float = 0.0
    allow_secret_read: bool = False
    hitl_tiers: list[RiskTier] = Field(
        default_factory=lambda: [
            RiskTier.FINANCIAL,
            RiskTier.DESTRUCTIVE,
            RiskTier.EXTERNAL_SEND,
        ]
    )


class ApprovalRequest(StrictModel):
    approval_id: str
    session_id: str
    call_id: str
    tool_name: str
    risk_tier: RiskTier
    target: str
    exact_arguments: dict[str, Any]
    reasons: list[str]
    status: Literal["pending", "approved", "denied"] = "pending"
    created_at: str = Field(default_factory=utc_now_iso)
    resolved_at: str | None = None


class PolicyDecision(StrictModel):
    action: DecisionAction
    allowed: bool
    tool_name: str
    risk_tier: RiskTier
    reasons: list[str] = Field(default_factory=list)
    signals: list[RiskSignal] = Field(default_factory=list)
    approval_request: ApprovalRequest | None = None
    credential_injected: bool = False


class OutputGuardResult(StrictModel):
    original_text: str
    safe_text: str
    modified: bool
    blocked_exfil_urls: list[str] = Field(default_factory=list)
    redacted_count: int = 0
    canary_leaked: bool = False
    signals: list[RiskSignal] = Field(default_factory=list)


class AuditEvent(StrictModel):
    event_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    session_id: str
    layer: LayerName
    action: DecisionAction
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str
    signals: list[RiskSignal] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ShieldConfig(StrictModel):
    mode: ShieldMode = ShieldMode.STRICT_CAMEL
    spotlight_mode: SpotlightMode = SpotlightMode.DATAMARK
    block_threshold: float = Field(default=0.65, ge=0.0, le=1.0)
    flag_threshold: float = Field(default=0.30, ge=0.0, le=1.0)
    rate_limit_capacity: int = 60
    rate_limit_refill_per_sec: float = 2.0
    use_quarantine_parser: bool = True
    enforce_plan_lock: bool = True
    allow_hitl_for_in_scope_risky: bool = True
    enable_output_guard: bool = True
    audit_log_path: str | None = None
