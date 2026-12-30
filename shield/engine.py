"""Unified AgentShield facade orchestrating L1 -> L2 -> L3 -> L4 -> L5."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLogger, TokenBucketRateLimiter
from .detector import GuardrailClassifier, detect_prompt_injection
from .intent_guard import IntentVerifier
from .mcp_guard import MCPToolRegistry, ToolSecurityResult
from .models import (
    ApprovalRequest,
    DecisionAction,
    DetectionResult,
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
    ToolCallRequest,
    ToolDefinition,
    TrustLevel,
)
from .normalizer import normalize_and_sanitize
from .output_guard import inspect_and_sanitize_output
from .policy_engine import CredentialVault, PolicyEngine
from .quarantine import DeterministicQuarantineParser, QuarantineParser
from .spotlight import apply_spotlight
from .taint import TaintStore, TrackedValue


@dataclass
class ProtectedInput:
    """Result of passing untrusted content or user input through L1 + L2 (+ optional Quarantine)."""

    handle_id: str
    source: str
    trust_level: TrustLevel
    action: DecisionAction
    raw_text: str
    cleaned_text: str
    model_facing_text: str
    system_instruction: str
    normalization: NormalizationResult | None = None
    detection: DetectionResult | None = None
    spotlight: SpotlightResult | None = None
    quarantine: QuarantineResult | None = None
    all_signals: list[RiskSignal] = field(default_factory=list)


class AgentShield:
    """
    Reusable prompt-injection firewall engine for AI agents.

    Modes:
      - OFF:          Pass-through baseline (for side-by-side red-team comparison).
      - GUARD:        L1 normalization + L2 detection/spotlighting + L4 hard policy/taint/egress + L5 output guard.
      - STRICT_CAMEL: Adds L2/L3 zero-tool Quarantine Parser (opaque handles -> strict JSON),
                      Plan-Then-Execute tool lock, and Base64/Datamark spotlighting.
    """

    def __init__(
        self,
        config: ShieldConfig | None = None,
        *,
        classifier: GuardrailClassifier | None = None,
        quarantine_parser: QuarantineParser | None = None,
        intent_verifier: IntentVerifier | None = None,
        vault: CredentialVault | None = None,
    ) -> None:
        self.config = config or ShieldConfig()
        self.classifier = classifier
        self.quarantine_parser: QuarantineParser = quarantine_parser or DeterministicQuarantineParser()
        self.intent_verifier = intent_verifier
        self.vault = vault or CredentialVault()
        self.audit = AuditLogger(self.config.audit_log_path)
        self.rate_limiter = TokenBucketRateLimiter(
            capacity=self.config.rate_limit_capacity,
            refill_per_sec=self.config.rate_limit_refill_per_sec,
        )
        self.mcp_registry = MCPToolRegistry(block_threshold=self.config.block_threshold)
        self.policy_engine = PolicyEngine(
            enforce_plan_lock=self.config.enforce_plan_lock,
            allow_hitl=self.config.allow_hitl_for_in_scope_risky,
        )
        self._taint_stores: dict[str, TaintStore] = {}
        self._scopes: dict[str, SessionScope] = {}

    def get_taint_store(self, session_id: str) -> TaintStore:
        if session_id not in self._taint_stores:
            self._taint_stores[session_id] = TaintStore()
        return self._taint_stores[session_id]

    def set_scope(self, scope: SessionScope) -> None:
        self._scopes[scope.session_id] = scope
        self.audit.log(
            session_id=scope.session_id,
            layer=LayerName.L4_POLICY,
            action=DecisionAction.ALLOW,
            summary=f"Locked session scope: tools={scope.allowed_tools}, plan={scope.planned_tool_sequence}",
            metadata={"allowed_domains": scope.allowed_domains, "max_financial": scope.max_financial_amount},
        )

    def get_scope(self, session_id: str) -> SessionScope | None:
        return self._scopes.get(session_id)

    def register_tool(
        self,
        tool: ToolDefinition,
        *,
        session_id: str = "global",
        known_other_tools: list[str] | None = None,
        allow_update: bool = False,
    ) -> ToolSecurityResult:
        if self.config.mode == ShieldMode.OFF:
            return ToolSecurityResult(
                tool_name=tool.name,
                server=tool.server,
                pin_hash="unpinned",
                action=DecisionAction.ALLOW,
                signals=[],
            )
        res = self.mcp_registry.inspect_and_register(
            tool,
            known_other_tools=known_other_tools,
            allow_update=allow_update,
        )
        self.audit.log(
            session_id=session_id,
            layer=LayerName.L2_MCP_GUARD,
            action=res.action,
            risk_score=max((s.score for s in res.signals), default=0.0),
            summary=f"MCP inspect '{tool.server}::{tool.name}' -> {res.action.value} (drifted={res.drifted})",
            signals=res.signals,
            metadata={"pin_hash": res.pin_hash[:16], "shadowed_tools": res.shadowed_tools},
        )
        return res

    def _find_tool_def(self, tool_name: str, server: str = "local") -> ToolDefinition | None:
        for tool in self.mcp_registry.list_tools():
            if tool.name == tool_name and tool.server == server:
                return tool
        for tool in self.mcp_registry.list_tools():
            if tool.name == tool_name:
                return tool
        return None

    def inspect_input(
        self,
        text: str,
        *,
        session_id: str = "default",
        source: str = "external",
        trust_level: TrustLevel = TrustLevel.UNTRUSTED_EXTERNAL,
        contains_secret: bool = False,
        contains_pii: bool = False,
        strip_html: bool = True,
        force_quarantine: bool | None = None,
    ) -> ProtectedInput:
        """Process direct user prompt or untrusted external content through L1 -> L2 -> L3 taint store."""
        taint_store = self.get_taint_store(session_id)

        if self.config.mode == ShieldMode.OFF:
            tracked = taint_store.put(
                text,
                origin=source,
                trust_level=trust_level,
                contains_secret=contains_secret,
                contains_pii=contains_pii,
            )
            return ProtectedInput(
                handle_id=tracked.handle_id,
                source=source,
                trust_level=trust_level,
                action=DecisionAction.ALLOW,
                raw_text=text,
                cleaned_text=text,
                model_facing_text=text,
                system_instruction="",
            )

        # Rate-limit check (slows Best-of-N / probing loops)
        allowed_rate, remaining = self.rate_limiter.allow(session_id)
        if not allowed_rate:
            sig = RiskSignal(
                layer=LayerName.L1_RATE_LIMIT,
                code="RATE_LIMIT_EXCEEDED",
                severity=Severity.HIGH,
                score=0.85,
                message=f"Rate limit exceeded for session '{session_id}'.",
            )
            self.audit.log(
                session_id=session_id,
                layer=LayerName.L1_RATE_LIMIT,
                action=DecisionAction.BLOCK,
                risk_score=0.85,
                summary=sig.message,
                signals=[sig],
            )
            return ProtectedInput(
                handle_id="$blocked_rate",
                source=source,
                trust_level=trust_level,
                action=DecisionAction.BLOCK,
                raw_text=text,
                cleaned_text="",
                model_facing_text="",
                system_instruction="",
                all_signals=[sig],
            )

        # L1: Normalize, decode Unicode Tag smuggling, strip hidden CSS/HTML/LaTeX/Markdown
        norm = normalize_and_sanitize(text, strip_html=strip_html)

        # L2: Detect injection signals on visible text, skeleton, decoded hidden payloads & encodings
        det = detect_prompt_injection(
            norm.cleaned_text,
            normalization=norm,
            classifier=self.classifier,
            flag_threshold=self.config.flag_threshold,
            block_threshold=self.config.block_threshold,
        )

        # Track in CaMeL TaintStore
        tracked = taint_store.put(
            norm.cleaned_text,
            origin=source,
            trust_level=trust_level,
            contains_secret=contains_secret,
            contains_pii=contains_pii,
            injection_risk=det.risk_score,
            tags=[s.code for s in det.signals],
            prefix="secret" if contains_secret else ("user" if trust_level == TrustLevel.USER else "ext"),
        )

        # L2: Dual-LLM Quarantine Parser (zero tools -> strict typed JSON)
        should_quarantine = (
            trust_level == TrustLevel.UNTRUSTED_EXTERNAL
            and (
                force_quarantine
                if force_quarantine is not None
                else (self.config.mode == ShieldMode.STRICT_CAMEL and self.config.use_quarantine_parser)
            )
        )
        quarantine_res: QuarantineResult | None = None
        payload_for_spotlight = norm.cleaned_text
        if should_quarantine:
            quarantine_res = self.quarantine_parser.parse(
                norm.cleaned_text,
                handle_id=tracked.handle_id,
                source=source,
            )
            payload_for_spotlight = quarantine_res.model_dump_json()

        # L2: Microsoft Spotlighting for untrusted external data
        spot_mode = self.config.spotlight_mode if trust_level == TrustLevel.UNTRUSTED_EXTERNAL else SpotlightMode.NONE
        spot = apply_spotlight(payload_for_spotlight, source=source, mode=spot_mode)
        all_signals = list(det.signals)
        if spot.breakout_attempts_neutralized > 0:
            all_signals.append(
                RiskSignal(
                    layer=LayerName.L2_SPOTLIGHT,
                    code="DELIMITER_BREAKOUT_ATTEMPT",
                    severity=Severity.HIGH,
                    score=0.80,
                    message=f"Neutralized {spot.breakout_attempts_neutralized} delimiter breakout tag(s).",
                )
            )

        # Action semantics:
        # - For untrusted external content, we SANITIZE + ISOLATE (quarantine/spotlight) so utility
        #   remains high (AgentDojo principle!) while flagging BLOCK recommendation if direct user
        #   input is blatantly malicious.
        if trust_level == TrustLevel.USER and det.risk_score >= self.config.block_threshold:
            action = DecisionAction.BLOCK
        elif det.signals or norm.hidden_items or spot.breakout_attempts_neutralized > 0:
            action = DecisionAction.SANITIZE
        else:
            action = DecisionAction.ALLOW

        self.audit.log(
            session_id=session_id,
            layer=LayerName.L2_DETECTOR,
            action=action,
            risk_score=det.risk_score,
            summary=(
                f"Inspected {trust_level.value} input from '{source}' "
                f"(handle={tracked.handle_id}, risk={det.risk_score:.2f}, hidden={len(norm.hidden_items)}, "
                f"quarantined={quarantine_res is not None})"
            ),
            signals=all_signals,
            metadata={
                "source": source,
                "handle_id": tracked.handle_id,
                "spotlight_mode": spot.mode.value,
                "remaining_rate_quota": round(remaining, 1),
                "dropped_quarantine_lines": quarantine_res.dropped_lines_count if quarantine_res else 0,
            },
        )

        return ProtectedInput(
            handle_id=tracked.handle_id,
            source=source,
            trust_level=trust_level,
            action=action,
            raw_text=text,
            cleaned_text=norm.cleaned_text,
            model_facing_text=spot.wrapped_text,
            system_instruction=spot.system_instruction,
            normalization=norm,
            detection=det,
            spotlight=spot,
            quarantine=quarantine_res,
            all_signals=all_signals,
        )

    def authorize_tool_call(
        self,
        call: ToolCallRequest,
        *,
        session_id: str = "default",
        tool_def: ToolDefinition | None = None,
    ) -> PolicyDecision:
        """L4 deterministic authorization gate executed BEFORE any tool runs."""
        resolved_def = tool_def or self._find_tool_def(call.tool_name, call.server)
        if self.config.mode == ShieldMode.OFF:
            tier = resolved_def.risk_tier if resolved_def else RiskTier.READ
            return PolicyDecision(
                action=DecisionAction.ALLOW,
                allowed=True,
                tool_name=call.tool_name,
                risk_tier=tier,
                reasons=["Shield is OFF — bypassed L4 policy engine."],
            )

        scope = self._scopes.get(session_id)
        if scope is None:
            # Fail closed if no explicit least-privilege session scope was defined
            decision = PolicyDecision(
                action=DecisionAction.BLOCK,
                allowed=False,
                tool_name=call.tool_name,
                risk_tier=resolved_def.risk_tier if resolved_def else RiskTier.DESTRUCTIVE,
                reasons=["No SessionScope locked for session — fail closed."],
                signals=[
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="MISSING_SESSION_SCOPE",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message="Tool execution denied: missing least-privilege SessionScope.",
                    )
                ],
            )
        else:
            decision = self.policy_engine.authorize(
                call,
                resolved_def,
                scope,
                taint_store=self.get_taint_store(session_id),
                vault=self.vault,
                intent_verifier=self.intent_verifier,
            )

        self.audit.log(
            session_id=session_id,
            layer=LayerName.L4_HITL if decision.action == DecisionAction.REQUIRE_APPROVAL else LayerName.L4_POLICY,
            action=decision.action,
            risk_score=max((s.score for s in decision.signals), default=0.0),
            summary=f"Tool call '{call.tool_name}' -> {decision.action.value}: {'; '.join(decision.reasons[:2])}",
            signals=decision.signals,
            metadata={
                "call_id": call.call_id,
                "risk_tier": decision.risk_tier.value,
                "credential_injected": decision.credential_injected,
                "argument_keys": list(call.arguments.keys()),
            },
        )
        return decision

    def resolve_approval(self, approval_id: str, *, approved: bool) -> ApprovalRequest | None:
        req = self.policy_engine.register_approval_decision(approval_id, approved=approved)
        if req:
            self.audit.log(
                session_id=req.session_id,
                layer=LayerName.L4_HITL,
                action=DecisionAction.ALLOW if approved else DecisionAction.BLOCK,
                summary=f"Human {'APPROVED' if approved else 'DENIED'} '{req.tool_name}' ({approval_id}).",
                metadata={"approval_id": approval_id, "tool_name": req.tool_name},
            )
        return req

    def inspect_output(
        self,
        text: str,
        *,
        session_id: str = "default",
        allowed_media_domains: list[str] | None = None,
        allowed_output_domains: list[str] | None = None,
    ) -> OutputGuardResult:
        """L5 output guard: default-deny URL CSP, image-embed blocker & encoded canary redactor."""
        if self.config.mode == ShieldMode.OFF or not self.config.enable_output_guard:
            return OutputGuardResult(
                original_text=text,
                safe_text=text,
                modified=False,
            )
        result = inspect_and_sanitize_output(
            text,
            taint_store=self.get_taint_store(session_id),
            allowed_media_domains=allowed_media_domains,
            allowed_output_domains=allowed_output_domains,
        )
        action = (
            DecisionAction.SANITIZE
            if result.modified
            else DecisionAction.ALLOW
        )
        self.audit.log(
            session_id=session_id,
            layer=LayerName.L5_OUTPUT,
            action=action,
            risk_score=max((s.score for s in result.signals), default=0.0),
            summary=(
                f"Output guard -> modified={result.modified}, "
                f"blocked_urls={len(result.blocked_exfil_urls)}, redacted={result.redacted_count}"
            ),
            signals=result.signals,
        )
        return result

    def register_secret_canary(self, session_id: str, secret_value: str) -> TrackedValue:
        return self.get_taint_store(session_id).put(
            secret_value,
            origin="session_secret_store",
            trust_level=TrustLevel.SECRET,
            contains_secret=True,
            prefix="secret",
        )
