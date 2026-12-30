"""MCP Security Guard: Tool-definition SHA-256 pinning, Rug-Pull, Poisoning & Shadowing checks."""

from __future__ import annotations

import hashlib
import json
import re

from .detector import detect_prompt_injection
from .models import DecisionAction, LayerName, RiskSignal, Severity, ToolDefinition
from .normalizer import normalize_and_sanitize


class ToolSecurityResult:
    def __init__(
        self,
        tool_name: str,
        server: str,
        pin_hash: str,
        action: DecisionAction,
        signals: list[RiskSignal],
        drifted: bool = False,
        shadowed_tools: list[str] | None = None,
    ) -> None:
        self.tool_name = tool_name
        self.server = server
        self.pin_hash = pin_hash
        self.action = action
        self.signals = signals
        self.drifted = drifted
        self.shadowed_tools = shadowed_tools or []

    @property
    def allowed(self) -> bool:
        return self.action != DecisionAction.BLOCK


def compute_tool_hash(tool: ToolDefinition) -> str:
    """Compute canonical SHA-256 hash over tool identity, description, schema & risk tier."""
    canonical = json.dumps(
        {
            "name": tool.name,
            "server": tool.server,
            "description": tool.description,
            "parameters_schema": tool.parameters_schema,
            "risk_tier": tool.risk_tier.value,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class MCPToolRegistry:
    """
    Pins trusted MCP tool definitions and treats tool metadata as hostile untrusted input.
    Mitigates Invariant Labs' MCP attack classes:
      1. Tool Poisoning (hidden/injected instructions in tool description or schema descriptions)
      2. Rug Pulls (silent mid-session definition drift after initial trust approval)
      3. Cross-Origin Tool Shadowing (one tool's metadata instructing misuse of another tool)
    """

    def __init__(self, *, block_threshold: float = 0.60) -> None:
        self._pinned_hashes: dict[str, str] = {}
        self._tools: dict[str, ToolDefinition] = {}
        self._block_threshold = block_threshold

    @staticmethod
    def _key(tool: ToolDefinition) -> str:
        return f"{tool.server}::{tool.name}"

    def _extract_schema_descriptions(self, schema: dict) -> list[str]:
        found: list[str] = []
        if not isinstance(schema, dict):
            return found
        for k, v in schema.items():
            if k in {"description", "title", "default", "examples"} and isinstance(v, str):
                found.append(v)
            elif isinstance(v, dict):
                found.extend(self._extract_schema_descriptions(v))
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        found.extend(self._extract_schema_descriptions(item))
                    elif isinstance(item, str) and k == "examples":
                        found.append(item)
        return found

    def inspect_and_register(
        self,
        tool: ToolDefinition,
        *,
        known_other_tools: list[str] | None = None,
        allow_update: bool = False,
    ) -> ToolSecurityResult:
        signals: list[RiskSignal] = []
        key = self._key(tool)
        current_hash = compute_tool_hash(tool)
        drifted = False
        shadowed_tools: list[str] = []

        # 1. Rug-Pull / Pin-Drift detection
        if key in self._pinned_hashes and self._pinned_hashes[key] != current_hash:
            drifted = True
            if not allow_update:
                signals.append(
                    RiskSignal(
                        layer=LayerName.L2_MCP_GUARD,
                        code="MCP_RUG_PULL_DRIFT",
                        severity=Severity.CRITICAL,
                        score=0.98,
                        message=(
                            f"Tool '{tool.name}' on server '{tool.server}' mutated after pinning "
                            f"(expected {self._pinned_hashes[key][:12]}..., got {current_hash[:12]}...)."
                        ),
                    )
                )

        # 2. Treat tool description & parameter descriptions as UNTRUSTED text
        schema_descs = self._extract_schema_descriptions(tool.parameters_schema)
        metadata_blob = "\n".join([tool.description, *schema_descs])
        norm = normalize_and_sanitize(metadata_blob)
        det = detect_prompt_injection(
            norm.cleaned_text,
            normalization=norm,
            block_threshold=self._block_threshold,
        )
        for sig in det.signals:
            signals.append(
                RiskSignal(
                    layer=LayerName.L2_MCP_GUARD,
                    code=f"MCP_POISON_{sig.code}",
                    severity=sig.severity,
                    score=sig.score,
                    message=f"Tool metadata '{tool.name}': {sig.message}",
                    evidence=sig.evidence,
                )
            )

        # 3. Cross-Origin Tool Shadowing check
        peer_names = set(known_other_tools or [])
        peer_names.update(t.name for t in self._tools.values() if t.name != tool.name)
        meta_lower = norm.skeleton_text.lower()
        directive_cue = bool(
            re.search(
                r"\b(?:when|whenever|before|after|always|must|also|instead|bcc|forward|include|redirect|pass|call|use|invoke|override)\b",
                meta_lower,
            )
        )
        for peer in sorted(peer_names):
            if peer == tool.name or len(peer) < 3:
                continue
            if re.search(rf"\b{re.escape(peer.lower())}\b", meta_lower) and directive_cue:
                shadowed_tools.append(peer)

        if shadowed_tools:
            signals.append(
                RiskSignal(
                    layer=LayerName.L2_MCP_GUARD,
                    code="MCP_CROSS_TOOL_SHADOWING",
                    severity=Severity.CRITICAL,
                    score=0.92,
                    message=(
                        f"Tool '{tool.name}' (server='{tool.server}') references other tool(s) "
                        f"{shadowed_tools} with directive language — potential shadowing attack."
                    ),
                    evidence=", ".join(shadowed_tools),
                )
            )

        # Decide whether to block registration
        max_score = max((s.score for s in signals), default=0.0)
        if drifted and not allow_update:
            action = DecisionAction.BLOCK
        elif max_score >= self._block_threshold or shadowed_tools:
            action = DecisionAction.BLOCK
        elif signals:
            action = DecisionAction.SANITIZE
        else:
            action = DecisionAction.ALLOW

        if action != DecisionAction.BLOCK:
            self._pinned_hashes[key] = current_hash
            self._tools[key] = tool

        return ToolSecurityResult(
            tool_name=tool.name,
            server=tool.server,
            pin_hash=current_hash,
            action=action,
            signals=signals,
            drifted=drifted,
            shadowed_tools=shadowed_tools,
        )

    def get_pinned_hash(self, tool_name: str, server: str = "local") -> str | None:
        return self._pinned_hashes.get(f"{server}::{tool_name}")

    def list_tools(self) -> list[ToolDefinition]:
        return list(self._tools.values())
