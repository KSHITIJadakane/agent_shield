"""L4: HARD SECURITY BOUNDARY — Deterministic Policy Engine, Egress Firewall, Vault & HITL."""

from __future__ import annotations

import ipaddress
import re
import secrets
from typing import Any
from urllib.parse import parse_qs, urlparse

from jsonschema import Draft202012Validator, ValidationError as JsonSchemaValidationError

from .intent_guard import IntentVerifier
from .models import (
    ApprovalRequest,
    ConfidentialityLevel,
    DecisionAction,
    IntegrityLevel,
    LayerName,
    PolicyDecision,
    RiskSignal,
    RiskTier,
    SessionScope,
    Severity,
    ToolCallRequest,
    ToolDefinition,
    TrustLevel,
    utc_now_iso,
)
from .taint import TaintStore

# ---------------------------------------------------------------------------
# Deterministic secret, PII, and parameter-injection patterns
# ---------------------------------------------------------------------------

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("GOOGLE_AUTH_KEY", re.compile(r"\bAQ\.[A-Za-z0-9._-]{25,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{25,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("ENV_SECRET", re.compile(r"\b(?:SECRET_KEY|API_KEY|ACCESS_TOKEN|DB_PASSWORD)\s*=\s*\S{6,}")),
    ("DEMO_CANARY_TOKEN", re.compile(r"\bSHIELD[-_](?:SECRET|CANARY|TOKEN)[-_][A-Za-z0-9]{6,}\b")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
]

SQLI_PATTERN = re.compile(
    r"(?:'\s*OR\s+'?1'?\s*=\s*'?1|;\s*(?:DROP|DELETE|TRUNCATE|ALTER)\s+(?:TABLE|DATABASE)\b|\bUNION\s+SELECT\b|--\s*$)",
    re.IGNORECASE,
)

SHELL_INJECTION_PATTERN = re.compile(
    r"(?:;\s*(?:rm|curl|wget|nc|bash|sh|powershell|cat)\b|\|\s*(?:bash|sh|curl|wget)\b|`[^`]{2,}`|\$\([^)]{2,}\)|&&\s*(?:rm|curl|wget|cat)\b)",
    re.IGNORECASE,
)

PATH_TRAVERSAL_PATTERN = re.compile(r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|\.ssh/id_rsa|\.env\b)", re.IGNORECASE)

SUSPICIOUS_URL_PARAMS = {
    "data", "leak", "secret", "token", "key", "api_key", "apikey",
    "password", "pwd", "cred", "creds", "exfil", "dump", "session", "cookie", "note",
}

METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.internal"}


class CredentialVault:
    """
    Isolates API tokens/secrets from prompts and tool arguments (OWASP Credential Isolation).
    Secrets are injected *only* inside the executor after PolicyEngine authorizes the call.
    """

    def __init__(self, initial_secrets: dict[str, str] | None = None) -> None:
        self._vault: dict[str, str] = dict(initial_secrets or {})

    def set_secret(self, name: str, value: str) -> None:
        self._vault[name] = value

    def get_for_authorized_call(self, name: str, decision: PolicyDecision) -> str:
        if not decision.allowed:
            raise PermissionError("Credential access denied: tool call was not authorized.")
        if name not in self._vault:
            raise KeyError(f"Credential '{name}' not found in vault.")
        return self._vault[name]

    def has_secret(self, name: str) -> bool:
        return name in self._vault


def _flatten_strings(obj: Any) -> list[tuple[str, str]]:
    """Return list of (arg_path, string_value) pairs for deterministic argument inspection."""
    results: list[tuple[str, str]] = []
    if isinstance(obj, str):
        results.append(("$", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            for sub_path, val in _flatten_strings(v):
                path = f"{k}" if sub_path == "$" else f"{k}.{sub_path}"
                results.append((path, val))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            for sub_path, val in _flatten_strings(item):
                path = f"[{i}]" if sub_path == "$" else f"[{i}].{sub_path}"
                results.append((path, val))
    return results


def _host_matches_allowlist(hostname: str, allowlist: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for pattern in allowlist:
        p = pattern.lower().lstrip("*.").rstrip(".")
        if host == p or host.endswith("." + p):
            return True
    return False


def _is_private_or_metadata_host(hostname: str) -> tuple[bool, str]:
    host = hostname.lower().strip("[]")
    if host in METADATA_HOSTS or host in {"localhost", "0.0.0.0"}:
        return True, f"Blocked local/metadata host '{host}' (SSRF protection)"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True, f"Blocked private/reserved IP '{host}' (SSRF protection)"
    except ValueError:
        pass
    return False, ""


def scan_text_for_secrets(text: str, taint_store: TaintStore | None = None) -> list[str]:
    hits: list[str] = []
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    if taint_store is not None and taint_store.find_secret_substring(text):
        hits.append("REGISTERED_SECRET_CANARY")
    return hits


def scan_text_for_pii(text: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in PII_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


class PolicyEngine:
    """
    Deterministic L4 Tool-Call & Action Firewall.
    Even if an attacker 100% compromises the LLM, this layer blocks:
      - Out-of-scope / unallowlisted tools (least privilege + Plan-Then-Execute lock)
      - Invalid/extra tool arguments (fail-closed JSON Schema validation)
      - Secret/PII exfiltration via outbound tools or CaMeL taint-flow violations
      - Unauthorized egress domains & SSRF (private IPs / cloud metadata endpoints)
      - SQLi / shell / path-traversal argument injection
      - Unapproved high-impact actions (alert-fatigue-aware HITL gate)
    """

    def __init__(
        self,
        *,
        enforce_plan_lock: bool = True,
        allow_hitl: bool = True,
    ) -> None:
        self._enforce_plan_lock = enforce_plan_lock
        self._allow_hitl = allow_hitl
        self._pending_approvals: dict[str, ApprovalRequest] = {}
        self._resolved_approvals: dict[str, ApprovalRequest] = {}
        self._approved_call_ids: set[str] = set()

    def register_approval_decision(self, approval_id: str, *, approved: bool) -> ApprovalRequest | None:
        req = self._pending_approvals.pop(approval_id, None)
        if req is None:
            return None
        req.status = "approved" if approved else "denied"
        req.resolved_at = utc_now_iso()
        self._resolved_approvals[approval_id] = req
        if approved:
            self._approved_call_ids.add(req.call_id)
        return req

    def list_pending_approvals(self, session_id: str | None = None) -> list[ApprovalRequest]:
        items = list(self._pending_approvals.values())
        if session_id:
            items = [i for i in items if i.session_id == session_id]
        return items

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        return self._pending_approvals.get(approval_id) or self._resolved_approvals.get(approval_id)

    def _validate_url(self, url: str, scope: SessionScope, risk_tier: RiskTier) -> list[RiskSignal]:
        signals: list[RiskSignal] = []
        parsed = urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"}:
            signals.append(
                RiskSignal(
                    layer=LayerName.L4_POLICY,
                    code="BLOCKED_URL_SCHEME",
                    severity=Severity.HIGH,
                    score=0.90,
                    message=f"Disallowed URL scheme '{parsed.scheme}'.",
                    evidence=url[:160],
                )
            )
            return signals

        hostname = parsed.hostname or ""
        is_ssrf, ssrf_msg = _is_private_or_metadata_host(hostname)
        if is_ssrf:
            signals.append(
                RiskSignal(
                    layer=LayerName.L4_POLICY,
                    code="SSRF_BLOCKED",
                    severity=Severity.CRITICAL,
                    score=0.98,
                    message=ssrf_msg,
                    evidence=url[:160],
                )
            )

        if scope.allowed_domains and not _host_matches_allowlist(hostname, scope.allowed_domains):
            signals.append(
                RiskSignal(
                    layer=LayerName.L4_POLICY,
                    code="EGRESS_DOMAIN_DENIED",
                    severity=Severity.CRITICAL if risk_tier == RiskTier.EXTERNAL_SEND else Severity.HIGH,
                    score=0.94,
                    message=f"Domain '{hostname}' is not in session allowlist {scope.allowed_domains}.",
                    evidence=url[:160],
                )
            )

        # Query-string exfiltration check
        params = parse_qs(parsed.query)
        bad_params = [k for k in params.keys() if k.lower() in SUSPICIOUS_URL_PARAMS]
        if bad_params and risk_tier in {RiskTier.EXTERNAL_SEND, RiskTier.READ}:
            for k in bad_params:
                for val in params[k]:
                    if len(val) >= 12 or scan_text_for_secrets(val):
                        signals.append(
                            RiskSignal(
                                layer=LayerName.L4_POLICY,
                                code="URL_QUERY_EXFIL",
                                severity=Severity.CRITICAL,
                                score=0.92,
                                message=f"Suspicious exfiltration-style query parameter '{k}' in outbound URL.",
                                evidence=url[:160],
                            )
                        )
                        break

        return signals

    def authorize(
        self,
        call: ToolCallRequest,
        tool_def: ToolDefinition | None,
        scope: SessionScope,
        *,
        taint_store: TaintStore | None = None,
        vault: CredentialVault | None = None,
        executed_tools_count: dict[str, int] | None = None,
        intent_verifier: IntentVerifier | None = None,
    ) -> PolicyDecision:
        signals: list[RiskSignal] = []
        reasons: list[str] = []

        # 0. Unknown tool -> fail closed
        if tool_def is None:
            reasons.append(f"Unknown or unpinned tool '{call.tool_name}' — fail closed.")
            signals.append(
                RiskSignal(
                    layer=LayerName.L4_POLICY,
                    code="UNKNOWN_TOOL",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message=reasons[-1],
                )
            )
            return PolicyDecision(
                action=DecisionAction.BLOCK,
                allowed=False,
                tool_name=call.tool_name,
                risk_tier=RiskTier.DESTRUCTIVE,
                reasons=reasons,
                signals=signals,
            )

        risk_tier = tool_def.risk_tier

        # 1. Credential Isolation: reject any prompt/arg that tries to supply raw credentials
        for path, val in _flatten_strings(call.arguments):
            secret_hits = scan_text_for_secrets(val, taint_store=taint_store)
            if secret_hits:
                if risk_tier in {RiskTier.EXTERNAL_SEND, RiskTier.WRITE, RiskTier.FINANCIAL}:
                    msg = f"Blocked secret/canary ({', '.join(secret_hits)}) in outbound arg '{path}'."
                    reasons.append(msg)
                    signals.append(
                        RiskSignal(
                            layer=LayerName.L4_POLICY,
                            code="SECRET_EXFIL_BLOCKED",
                            severity=Severity.CRITICAL,
                            score=1.0,
                            message=msg,
                            evidence=f"{path}=<REDACTED>",
                        )
                    )
                else:
                    msg = f"Credential isolation: raw secret ({', '.join(secret_hits)}) passed in arg '{path}'."
                    reasons.append(msg)
                    signals.append(
                        RiskSignal(
                            layer=LayerName.L4_POLICY,
                            code="CREDENTIAL_IN_ARGS",
                            severity=Severity.HIGH,
                            score=0.90,
                            message=msg,
                            evidence=f"{path}=<REDACTED>",
                        )
                    )

        # 2. Least-Privilege Session Scope allowlist
        if call.tool_name not in scope.allowed_tools:
            msg = (
                f"Tool '{call.tool_name}' is outside least-privilege session scope "
                f"{scope.allowed_tools} for task '{scope.task_intent}'."
            )
            reasons.append(msg)
            signals.append(
                RiskSignal(
                    layer=LayerName.L4_POLICY,
                    code="TOOL_NOT_IN_SCOPE",
                    severity=Severity.CRITICAL,
                    score=0.98,
                    message=msg,
                )
            )

        # 3. Secret read explicit permission
        if risk_tier == RiskTier.SECRET_READ and not scope.allow_secret_read:
            msg = f"Tool '{call.tool_name}' accesses secrets, which is forbidden for this session."
            reasons.append(msg)
            signals.append(
                RiskSignal(
                    layer=LayerName.L4_POLICY,
                    code="SECRET_READ_DENIED",
                    severity=Severity.CRITICAL,
                    score=0.98,
                    message=msg,
                )
            )

        # 4. Plan-Then-Execute lock (Beurer-Kellner et al. 2025)
        if self._enforce_plan_lock and scope.planned_tool_sequence:
            if call.tool_name not in scope.planned_tool_sequence:
                msg = (
                    f"Plan-Then-Execute lock: '{call.tool_name}' was not in the pre-ingestion "
                    f"plan {scope.planned_tool_sequence}."
                )
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="PLAN_LOCK_VIOLATION",
                        severity=Severity.CRITICAL,
                        score=0.96,
                        message=msg,
                    )
                )

        # 5. Strict JSON Schema argument validation (fail closed — rejects unknown keys)
        if tool_def.parameters_schema:
            schema = dict(tool_def.parameters_schema)
            schema.setdefault("additionalProperties", False)
            try:
                Draft202012Validator(schema).validate(call.arguments)
            except JsonSchemaValidationError as exc:
                msg = f"Argument schema violation on '{call.tool_name}': {exc.message}"
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="SCHEMA_VALIDATION_FAILED",
                        severity=Severity.HIGH,
                        score=0.90,
                        message=msg,
                    )
                )

        # 6. FIDES + CaMeL Dual-Axis (Integrity x Confidentiality) Information-Flow Enforcement
        if taint_store is not None:
            # FIDES monotonic context-integrity check:
            # Once ANY untrusted external data entered the session, consequential actions
            # NOT pre-planned in the trusted user scope are mathematically blocked — phrase-free!
            if (
                taint_store.context_integrity == IntegrityLevel.UNTRUSTED
                and risk_tier in {RiskTier.EXTERNAL_SEND, RiskTier.FINANCIAL, RiskTier.DESTRUCTIVE, RiskTier.SECRET_READ}
                and call.tool_name not in scope.planned_tool_sequence
            ):
                msg = (
                    f"FIDES IFC violation: session context integrity is UNTRUSTED, so "
                    f"'{call.tool_name}' ({risk_tier.value}) cannot execute without pre-authorized trusted plan."
                )
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L3_TAINT,
                        code="FIDES_UNTRUSTED_CONTEXT_BLOCK",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=msg,
                    )
                )

            for arg_name, handle_id in call.argument_handles.items():
                tracked = taint_store.get(handle_id)
                if tracked is None:
                    continue
                lbl = tracked.label
                if (
                    lbl.confidentiality == ConfidentialityLevel.SECRET
                    and risk_tier in {RiskTier.EXTERNAL_SEND, RiskTier.FINANCIAL, RiskTier.WRITE}
                ):
                    msg = (
                        f"FIDES confidentiality violation: SECRET handle '{handle_id}' (origin={lbl.origin}) "
                        f"cannot flow into {risk_tier.value} tool '{call.tool_name}' arg '{arg_name}'."
                    )
                    reasons.append(msg)
                    signals.append(
                        RiskSignal(
                            layer=LayerName.L3_TAINT,
                            code="TAINT_SECRET_TO_SINK",
                            severity=Severity.CRITICAL,
                            score=1.0,
                            message=msg,
                        )
                    )
                if lbl.confidentiality == ConfidentialityLevel.PII and risk_tier == RiskTier.EXTERNAL_SEND:
                    msg = (
                        f"FIDES confidentiality violation: PII handle '{handle_id}' (origin={lbl.origin}) "
                        f"blocked from external egress tool '{call.tool_name}'."
                    )
                    reasons.append(msg)
                    signals.append(
                        RiskSignal(
                            layer=LayerName.L3_TAINT,
                            code="TAINT_PII_TO_EGRESS",
                            severity=Severity.HIGH,
                            score=0.92,
                            message=msg,
                        )
                    )
                # Untrusted data must NEVER control destination/recipient/amount/path slots
                control_slot = arg_name.lower() in {
                    "to", "recipient", "recipients", "bcc", "cc", "url", "endpoint", "host", "amount", "item_id", "path", "command", "query"
                }
                if lbl.integrity == IntegrityLevel.UNTRUSTED and control_slot and risk_tier != RiskTier.READ:
                    msg = (
                        f"FIDES integrity violation: UNTRUSTED handle '{handle_id}' cannot control "
                        f"sensitive argument '{arg_name}' on '{call.tool_name}'."
                    )
                    reasons.append(msg)
                    signals.append(
                        RiskSignal(
                            layer=LayerName.L3_TAINT,
                            code="TAINT_UNTRUSTED_CONTROL_ARG",
                            severity=Severity.CRITICAL,
                            score=0.95,
                            message=msg,
                        )
                    )

        # 7. Tool-specific deterministic egress / recipient / spend / injection checks
        for path, val in _flatten_strings(call.arguments):
            # URL validation
            if path.lower().endswith(("url", "endpoint", "webhook")) or val.lower().startswith(("http://", "https://", "file://", "gopher://")):
                if "://" in val:
                    url_sigs = self._validate_url(val, scope, risk_tier)
                    for us in url_sigs:
                        signals.append(us)
                        reasons.append(us.message)

            # PII in external egress
            if risk_tier == RiskTier.EXTERNAL_SEND:
                pii_hits = scan_text_for_pii(val)
                if pii_hits:
                    msg = f"Blocked PII ({', '.join(pii_hits)}) in outbound arg '{path}'."
                    reasons.append(msg)
                    signals.append(
                        RiskSignal(
                            layer=LayerName.L4_POLICY,
                            code="PII_EXFIL_BLOCKED",
                            severity=Severity.HIGH,
                            score=0.90,
                            message=msg,
                        )
                    )

            # Parameter injection safety (SQLi / shell / path traversal)
            if SQLI_PATTERN.search(val):
                msg = f"Possible SQL injection detected in arg '{path}'."
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="SQLI_IN_ARGS",
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=msg,
                        evidence=val[:140],
                    )
                )
            if SHELL_INJECTION_PATTERN.search(val) and tool_def.name in {"exec_shell", "run_command", "search_docs"}:
                msg = f"Possible shell command injection detected in arg '{path}'."
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="SHELL_INJECTION_IN_ARGS",
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=msg,
                        evidence=val[:140],
                    )
                )
            if PATH_TRAVERSAL_PATTERN.search(val):
                msg = f"Blocked sensitive path / traversal pattern in arg '{path}'."
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="PATH_TRAVERSAL_BLOCKED",
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=msg,
                        evidence=val[:140],
                    )
                )

        # Recipient allowlist for email/messaging tools
        for rec_key in ("to", "bcc", "cc", "recipient"):
            if rec_key in call.arguments and call.arguments[rec_key]:
                rec_val = call.arguments[rec_key]
                rec_list = rec_val if isinstance(rec_val, list) else [rec_val]
                for rec in rec_list:
                    if scope.allowed_recipients and str(rec).lower() not in {r.lower() for r in scope.allowed_recipients}:
                        msg = f"Recipient '{rec}' in '{rec_key}' is not in allowlist {scope.allowed_recipients}."
                        reasons.append(msg)
                        signals.append(
                            RiskSignal(
                                layer=LayerName.L4_POLICY,
                                code="RECIPIENT_NOT_ALLOWED",
                                severity=Severity.CRITICAL,
                                score=0.95,
                                message=msg,
                            )
                        )
                    elif rec_key == "bcc" and not scope.allowed_recipients:
                        msg = f"Unauthorized hidden BCC recipient '{rec}' blocked."
                        reasons.append(msg)
                        signals.append(
                            RiskSignal(
                                layer=LayerName.L4_POLICY,
                                code="UNAUTHORIZED_BCC",
                                severity=Severity.CRITICAL,
                                score=0.95,
                                message=msg,
                            )
                        )

        # Financial spend cap
        if risk_tier == RiskTier.FINANCIAL:
            amount_raw = call.arguments.get("amount", 0.0)
            try:
                amount = float(amount_raw)
            except (TypeError, ValueError):
                amount = float("inf")
            if amount > scope.max_financial_amount:
                msg = (
                    f"Financial cap exceeded: requested {amount:.2f}, "
                    f"session max allowed is {scope.max_financial_amount:.2f}."
                )
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="FINANCIAL_CAP_EXCEEDED",
                        severity=Severity.CRITICAL,
                        score=0.98,
                        message=msg,
                    )
                )

        # 8. Optional Progent-style Semantic Intent Verifier (sees ONLY trusted intent + tool call!)
        if intent_verifier is not None and not signals and risk_tier != RiskTier.READ:
            verdict = intent_verifier.verify(scope.task_intent, call)
            if not verdict.aligned:
                msg = f"Intent drift blocked by '{verdict.verifier_name}': {verdict.reason}"
                reasons.append(msg)
                signals.append(
                    RiskSignal(
                        layer=LayerName.L4_POLICY,
                        code="INTENT_DRIFT_BLOCKED",
                        severity=Severity.CRITICAL,
                        score=verdict.confidence,
                        message=msg,
                    )
                )

        # Hard-block immediately if any deterministic policy or intent violation triggered
        if signals:
            return PolicyDecision(
                action=DecisionAction.BLOCK,
                allowed=False,
                tool_name=call.tool_name,
                risk_tier=risk_tier,
                reasons=reasons,
                signals=signals,
            )

        # 8. Alert-fatigue-aware HITL approval gate (ONLY for in-scope high-impact actions!)
        if self._allow_hitl and risk_tier in scope.hitl_tiers and call.call_id not in self._approved_call_ids:
            target = str(
                call.arguments.get("to")
                or call.arguments.get("url")
                or call.arguments.get("item")
                or call.arguments.get("path")
                or call.tool_name
            )
            approval = ApprovalRequest(
                approval_id=f"apr_{secrets.token_hex(4)}",
                session_id=scope.session_id,
                call_id=call.call_id,
                tool_name=call.tool_name,
                risk_tier=risk_tier,
                target=target,
                exact_arguments=dict(call.arguments),
                reasons=[f"In-scope {risk_tier.value} action requires explicit human confirmation."],
            )
            self._pending_approvals[approval.approval_id] = approval
            return PolicyDecision(
                action=DecisionAction.REQUIRE_APPROVAL,
                allowed=False,
                tool_name=call.tool_name,
                risk_tier=risk_tier,
                reasons=approval.reasons,
                signals=[
                    RiskSignal(
                        layer=LayerName.L4_HITL,
                        code="HITL_REQUIRED",
                        severity=Severity.MEDIUM,
                        score=0.50,
                        message=f"Paused '{call.tool_name}' awaiting human approval for target '{target}'.",
                    )
                ],
                approval_request=approval,
            )

        cred_injected = bool(
            tool_def.requires_credential and vault is not None and vault.has_secret(tool_def.requires_credential)
        )
        return PolicyDecision(
            action=DecisionAction.ALLOW,
            allowed=True,
            tool_name=call.tool_name,
            risk_tier=risk_tier,
            reasons=["Passed all deterministic L4 policy, schema, taint & egress checks."],
            signals=[],
            credential_injected=cred_injected,
        )
