"""Agent Shield — Defense-in-depth prompt injection firewall engine for AI agents."""

from .audit import AuditLogger, TokenBucketRateLimiter
from .authz import AuthorizationEngine, AuthzDecision, RegisteredAgent
from .decision_engine import DecisionEngine, FinalDecision, PolicyRule, YAMLPolicyStore
from .detector import GuardrailClassifier, detect_prompt_injection
from .dlp import DataAsset, DestinationType, DLPEngine, DLPFinding, SensitivityLevel
from .engine import AgentShield, ProtectedInput
from .intent_guard import GeminiIntentVerifier, IntentVerdict, IntentVerifier
from .mcp_guard import MCPToolRegistry, ToolSecurityResult, compute_tool_hash
from .request_router import GatewayOutcome, SecurityGatewayRouter
from .models import (
    ApprovalRequest,
    AuditEvent,
    ConfidentialityLevel,
    DecisionAction,
    DetectionResult,
    IntegrityLevel,
    LayerName,
    NormalizationResult,
    OutputGuardResult,
    PolicyDecision,
    QuarantineResult,
    RiskSignal,
    RiskTier,
    SessionScope,
    Severity,
    ShieldConfig,
    ShieldMode,
    SpotlightMode,
    SpotlightResult,
    TaintLabel,
    ToolCallRequest,
    ToolDefinition,
    TrustLevel,
)
from .normalizer import normalize_and_sanitize
from .output_guard import inspect_and_sanitize_output
from .policy_engine import CredentialVault, PolicyEngine
from .quarantine import DeterministicQuarantineParser, GeminiQuarantineParser, QuarantineParser
from .spotlight import apply_spotlight
from .taint import TaintStore, TrackedValue

__all__ = [
    "AgentShield",
    "ApprovalRequest",
    "AuditEvent",
    "AuditLogger",
    "ConfidentialityLevel",
    "CredentialVault",
    "DecisionAction",
    "DetectionResult",
    "DeterministicQuarantineParser",
    "GeminiIntentVerifier",
    "GeminiQuarantineParser",
    "GuardrailClassifier",
    "IntegrityLevel",
    "IntentVerdict",
    "IntentVerifier",
    "LayerName",
    "MCPToolRegistry",
    "NormalizationResult",
    "OutputGuardResult",
    "PolicyDecision",
    "PolicyEngine",
    "ProtectedInput",
    "QuarantineParser",
    "QuarantineResult",
    "RiskSignal",
    "RiskTier",
    "SessionScope",
    "Severity",
    "ShieldConfig",
    "ShieldMode",
    "SpotlightMode",
    "SpotlightResult",
    "TaintLabel",
    "TaintStore",
    "TokenBucketRateLimiter",
    "ToolCallRequest",
    "ToolDefinition",
    "ToolSecurityResult",
    "TrackedValue",
    "TrustLevel",
    "apply_spotlight",
    "compute_tool_hash",
    "detect_prompt_injection",
    "inspect_and_sanitize_output",
    "normalize_and_sanitize",
]
