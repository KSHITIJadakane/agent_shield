"""Declarative YAML Policy Loader & Deterministic Decision Engine (BLOCK > REVIEW > ALLOW)."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field

from .authz import AuthzDecision
from .dlp import DestinationType, DLPFinding, SensitivityLevel
from .models import StrictModel

PolicyAction = Literal["ALLOW", "REVIEW", "BLOCK"]

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policies.yaml"

_ACTION_PRECEDENCE: dict[PolicyAction, int] = {
    "ALLOW": 0,
    "REVIEW": 1,
    "BLOCK": 2,
}


class PolicyRule(StrictModel):
    name: str
    description: str = ""
    action: PolicyAction
    severity: str = "MEDIUM"
    enabled: bool = True
    data_sensitivity: SensitivityLevel | None = None
    destination: DestinationType | None = None
    tool_status: str | None = None
    authz_status: str | None = None
    operation: str | None = None
    min_injection_risk: float | None = None


class FinalDecision(StrictModel):
    decision_id: str
    request_id: str
    decision: PolicyAction
    reason: str
    risk_level: str
    matched_policies: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class YAMLPolicyStore:
    """Loads, validates, lists, toggles, and evaluates declarative policies from `config/policies.yaml`."""

    def __init__(self, path: str | Path = DEFAULT_POLICY_PATH) -> None:
        self.path = Path(path)
        self._rules: list[PolicyRule] = []
        self.load()

    def load(self) -> None:
        if not self.path.is_file():
            self._rules = []
            return
        raw = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
        self._rules = [PolicyRule.model_validate(r) for r in raw.get("rules", [])]

    def list_rules(self) -> list[PolicyRule]:
        return list(self._rules)

    def add_rule(self, rule: PolicyRule) -> PolicyRule:
        self._rules = [r for r in self._rules if r.name != rule.name] + [rule]
        return rule

    def set_enabled(self, name: str, enabled: bool) -> PolicyRule | None:
        for idx, r in enumerate(self._rules):
            if r.name == name:
                updated = r.model_copy(update={"enabled": enabled})
                self._rules[idx] = updated
                return updated
        return None

    def evaluate(
        self,
        *,
        dlp: DLPFinding,
        authz: AuthzDecision,
        tool_status: str,
        operation: str,
        injection_risk: float,
    ) -> list[PolicyRule]:
        matched: list[PolicyRule] = []
        for rule in self._rules:
            if not rule.enabled:
                continue
            if rule.data_sensitivity is not None and dlp.sensitivity != rule.data_sensitivity:
                continue
            if rule.destination is not None and dlp.destination != rule.destination:
                continue
            if rule.tool_status is not None and tool_status != rule.tool_status:
                continue
            if rule.authz_status is not None:
                cur_authz = "ALLOWED" if authz.authorized else "DENIED"
                if cur_authz != rule.authz_status:
                    continue
            if rule.operation is not None and operation != rule.operation:
                continue
            if rule.min_injection_risk is not None and injection_risk < rule.min_injection_risk:
                continue
            matched.append(rule)
        return matched


class DecisionEngine:
    """
    Combines findings from Detection, Provenance/FIDES, DLP, Authorization & YAML Policies
    using strict deterministic precedence: BLOCK > REVIEW > ALLOW.
    Does NOT execute tools — the Router/Gateway enforces the decision.
    """

    def __init__(self, policy_store: YAMLPolicyStore | None = None) -> None:
        self.policy_store = policy_store or YAMLPolicyStore()

    def decide(
        self,
        *,
        request_id: str,
        dlp: DLPFinding,
        authz: AuthzDecision,
        tool_status: str = "APPROVED",
        operation: str = "READ",
        injection_risk: float = 0.0,
        hard_policy_reasons: list[str] | None = None,
        extra_evidence: list[str] | None = None,
    ) -> FinalDecision:
        matched = self.policy_store.evaluate(
            dlp=dlp,
            authz=authz,
            tool_status=tool_status,
            operation=operation,
            injection_risk=injection_risk,
        )

        best_action: PolicyAction = "ALLOW"
        evidence: list[str] = []
        reasons: list[str] = []

        if dlp.evidence:
            evidence.append(dlp.evidence)
        if not authz.authorized:
            evidence.append(f"authz_denied:{authz.tool_name}")
            reasons.append(authz.reason)
        if extra_evidence:
            evidence.extend(extra_evidence)

        for rule in matched:
            if _ACTION_PRECEDENCE[rule.action] > _ACTION_PRECEDENCE[best_action]:
                best_action = rule.action
            if rule.action in {"BLOCK", "REVIEW"}:
                reasons.append(rule.description or rule.name)

        # Any existing L4/FIDES/IntentVerifier hard block always forces BLOCK!
        if hard_policy_reasons:
            best_action = "BLOCK"
            reasons = list(hard_policy_reasons) + reasons

        # Fail-closed guard: unauthorized tool can never be ALLOW even if policy disabled
        if not authz.authorized and best_action == "ALLOW":
            best_action = "BLOCK"
        if tool_status == "UNAPPROVED" and best_action == "ALLOW":
            best_action = "BLOCK"
            reasons.append("Unapproved or drifted tool blocked by fail-closed default.")

        risk_level = (
            "CRITICAL"
            if (best_action == "BLOCK" and (dlp.sensitivity in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED} or injection_risk >= 0.85))
            else ("HIGH" if best_action == "BLOCK" else ("MEDIUM" if best_action == "REVIEW" else "LOW"))
        )

        if not reasons:
            if best_action == "ALLOW":
                reasons.append("Authorized by agent permissions, DLP, and active security policies.")
            elif best_action == "REVIEW":
                reasons.append("Operation requires explicit human approval before execution.")
            else:
                reasons.append("Blocked by AgentShield security policy.")

        return FinalDecision(
            decision_id=f"DEC-{secrets.token_hex(4).upper()}",
            request_id=request_id,
            decision=best_action,
            reason="; ".join(dict.fromkeys(reasons)),
            risk_level=risk_level,
            matched_policies=[r.name for r in matched],
            evidence=list(dict.fromkeys(evidence)),
        )
