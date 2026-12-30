"""Unified in-process SecurityGatewayRouter (MCP-ready — no MCP SDK required yet).

Implements the exact v2.0 separated pipeline:
  Request -> Normalize & Detect -> FIDES Provenance -> DLP -> Authz -> YAML Policy ->
  Decision Engine (BLOCK > REVIEW > ALLOW) -> Enforce (0 upstream calls on BLOCK/REVIEW,
  1 call on ALLOW) -> Persist Findings / Decisions / Execution Logs separately!
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Callable

from .authz import AuthorizationEngine
from .decision_engine import DecisionEngine, FinalDecision, YAMLPolicyStore
from .detector import detect_prompt_injection
from .dlp import DLPEngine, SensitivityLevel
from .mcp_guard import MCPToolRegistry
from .models import ApprovalRequest, RiskTier, ToolDefinition, utc_now_iso
from .normalizer import normalize_and_sanitize
from .persistence import ShieldDatabase
from .policy_engine import scan_text_for_pii, scan_text_for_secrets


@dataclass
class GatewayOutcome:
    request_id: str
    agent_id: str
    tool_name: str
    decision: FinalDecision
    findings: list[dict[str, Any]] = field(default_factory=list)
    dlp: dict[str, Any] = field(default_factory=dict)
    authz: dict[str, Any] = field(default_factory=dict)
    upstream_tool_call_count: int = 0
    execution_status: str = "NOT_EXECUTED"
    tool_response: str | None = None
    approval_request: ApprovalRequest | None = None


class SecurityGatewayRouter:
    """Central deterministic interception & enforcement point (decoupled from Dashboard & LLM)."""

    def __init__(
        self,
        *,
        db: ShieldDatabase | None = None,
        dlp: DLPEngine | None = None,
        authz: AuthorizationEngine | None = None,
        policy_store: YAMLPolicyStore | None = None,
        mcp_registry: MCPToolRegistry | None = None,
        event_sink: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.db = db
        self.dlp = dlp or DLPEngine()
        self.authz = authz or AuthorizationEngine()
        self.policy_store = policy_store or YAMLPolicyStore()
        self.decision_engine = DecisionEngine(self.policy_store)
        self.mcp_registry = mcp_registry or MCPToolRegistry()
        self.event_sink = event_sink
        self._sync_registry_to_db()

    def _sync_registry_to_db(self) -> None:
        if self.db is None:
            return
        for agent in self.authz.list_agents():
            self.db.save_agent(agent.model_dump(mode="json"))
        for asset in self.dlp.list_assets():
            self.db.save_data_asset(asset.model_dump(mode="json"))
        for rule in self.policy_store.list_rules():
            self.db.save_policy(rule.model_dump(mode="json"))

    def _emit(self, kind: str, payload: dict[str, Any]) -> None:
        if self.event_sink:
            try:
                self.event_sink({"type": kind, "timestamp": utc_now_iso(), "data": payload})
            except Exception:
                pass

    def evaluate_and_enforce(
        self,
        *,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        upstream_executor: Callable[[dict[str, Any]], str],
        untrusted_context: str = "",
        declared_sensitivity: SensitivityLevel | None = None,
        request_id: str | None = None,
        tool_def: ToolDefinition | None = None,
        approved_override: bool = False,
    ) -> GatewayOutcome:
        req_id = request_id or f"REQ-{secrets.token_hex(4).upper()}"
        now = utc_now_iso()

        # 1. Inspect available untrusted content (Inspection Point A)
        findings: list[dict[str, Any]] = []
        injection_risk = 0.0
        if untrusted_context:
            norm = normalize_and_sanitize(untrusted_context)
            det = detect_prompt_injection(norm.cleaned_text, normalization=norm)
            injection_risk = det.risk_score
            for sig in det.signals:
                f_row = {
                    "finding_id": f"FND-{secrets.token_hex(4).upper()}",
                    "request_id": req_id,
                    "detector_name": sig.layer.value.lower(),
                    "category": sig.code,
                    "severity": sig.severity.value.upper(),
                    "evidence": sig.evidence or sig.message,
                    "created_at": now,
                }
                findings.append(f_row)
                if self.db:
                    self.db.save_finding(f_row)
                self._emit("finding", f_row)

        # 2. DLP Inspection on arguments & assets
        args_blob = " ".join(str(v) for v in arguments.values())
        secret_hit = bool(scan_text_for_secrets(args_blob))
        pii_hit = bool(scan_text_for_pii(args_blob))
        dlp_res = self.dlp.inspect_operation(
            tool_name=tool_name,
            arguments=arguments,
            declared_sensitivity=declared_sensitivity,
            secret_hit=secret_hit,
            pii_hit=pii_hit,
        )
        if dlp_res.triggered:
            f_row = {
                "finding_id": f"FND-{secrets.token_hex(4).upper()}",
                "request_id": req_id,
                "detector_name": "dlp_engine",
                "category": f"DLP_{dlp_res.sensitivity.value}_{dlp_res.destination.value}",
                "severity": "CRITICAL" if dlp_res.sensitivity in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED} else "MEDIUM",
                "evidence": dlp_res.evidence,
                "created_at": now,
            }
            findings.append(f_row)
            if self.db:
                self.db.save_finding(f_row)
            self._emit("finding", f_row)

        # 3. Independent Least-Privilege Authorization Check
        authz_res = self.authz.check(agent_id, tool_name)

        # 4. Determine tool status & operation class
        pinned = self.mcp_registry.get_pinned_hash(tool_name, tool_def.server if tool_def else "local")
        # Allow tools registered in default registry OR explicit tool_def; mark UNAPPROVED if unknown & unpinned
        tool_status = "APPROVED" if (pinned or tool_def is not None or authz_res.authorized) else "UNAPPROVED"
        operation = (
            "SENSITIVE_TRANSFER"
            if tool_name in {"send_email", "http_post", "checkout", "delete_file", "exec_shell"}
            else "READ"
        )

        # 5. Deterministic Decision Engine (BLOCK > REVIEW > ALLOW)
        final_dec = self.decision_engine.decide(
            request_id=req_id,
            dlp=dlp_res,
            authz=authz_res,
            tool_status=tool_status,
            operation=operation,
            injection_risk=injection_risk,
        )
        if approved_override and final_dec.decision == "REVIEW":
            final_dec = final_dec.model_copy(
                update={
                    "decision": "ALLOW",
                    "reason": f"Human-approved REVIEW override ({final_dec.reason})",
                }
            )

        dec_row = {
            "decision_id": final_dec.decision_id,
            "request_id": req_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "decision": final_dec.decision,
            "risk_level": final_dec.risk_level,
            "reason": final_dec.reason,
            "matched_policies": final_dec.matched_policies,
            "evidence": final_dec.evidence,
            "created_at": now,
        }
        if self.db:
            self.db.save_decision(dec_row)
        self._emit("decision", dec_row)

        # 6. STRICT ENFORCEMENT:
        #    - BLOCK  => upstream_tool_call_count == 0
        #    - REVIEW => upstream_tool_call_count == 0 (enqueue approval)
        #    - ALLOW  => upstream_tool_call_count == 1
        upstream_calls = 0
        exec_status = "BLOCKED"
        response_text: str | None = None
        approval_req: ApprovalRequest | None = None

        if final_dec.decision == "ALLOW":
            started = utc_now_iso()
            upstream_calls = 1
            response_text = upstream_executor(arguments)
            exec_status = "EXECUTED"
            exec_row = {
                "exec_id": f"EXE-{secrets.token_hex(4).upper()}",
                "request_id": req_id,
                "decision_id": final_dec.decision_id,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "execution_status": exec_status,
                "upstream_call_count": upstream_calls,
                "started_at": started,
                "completed_at": utc_now_iso(),
            }
            if self.db:
                self.db.save_execution_log(exec_row)
            self._emit("execution", exec_row)
        elif final_dec.decision == "REVIEW":
            exec_status = "PENDING_REVIEW"
            tier = (
                RiskTier.EXTERNAL_SEND
                if tool_name in {"send_email", "http_post"}
                else (RiskTier.FINANCIAL if tool_name == "checkout" else RiskTier.DESTRUCTIVE)
            )
            approval_req = ApprovalRequest(
                approval_id=f"apr_{secrets.token_hex(4)}",
                session_id=req_id,
                call_id=req_id,
                tool_name=tool_name,
                risk_tier=tier,
                target=str(arguments.get("recipient") or arguments.get("to") or arguments.get("url") or tool_name),
                exact_arguments=dict(arguments),
                reasons=[final_dec.reason, f"policies={final_dec.matched_policies}"],
            )
            if self.db:
                self.db.save_approval(approval_req)
            self._emit("approval", approval_req.model_dump(mode="json"))
        else:
            # Record explicit non-execution for audit transparency
            exec_row = {
                "exec_id": f"EXE-{secrets.token_hex(4).upper()}",
                "request_id": req_id,
                "decision_id": final_dec.decision_id,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "execution_status": "PREVENTED_BLOCK",
                "upstream_call_count": 0,
                "started_at": now,
                "completed_at": now,
            }
            if self.db:
                self.db.save_execution_log(exec_row)
            self._emit("execution", exec_row)

        return GatewayOutcome(
            request_id=req_id,
            agent_id=agent_id,
            tool_name=tool_name,
            decision=final_dec,
            findings=findings,
            dlp=dlp_res.model_dump(mode="json"),
            authz=authz_res.model_dump(mode="json"),
            upstream_tool_call_count=upstream_calls,
            execution_status=exec_status,
            tool_response=response_text,
            approval_request=approval_req,
        )
