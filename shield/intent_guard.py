"""Progent-style Semantic Intent-vs-Action Verifier (PHRASE-FREE!).

Instead of maintaining an endless blocklist of injection phrases, this verifier
NEVER sees the untrusted external content at all. It only sees:
  1. The trusted user's original intent
  2. The proposed tool call (name + arguments)

Because no attacker text ever reaches the verifier, NO phrasing, language,
social engineering pretext, or encoding can manipulate its verdict!
"""

from __future__ import annotations

import json
import os
import re
from typing import Protocol

from pydantic import Field

from .models import StrictModel, ToolCallRequest


class IntentVerdict(StrictModel):
    aligned: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str
    verifier_name: str


class IntentVerifier(Protocol):
    """Protocol for phrase-free trusted-intent vs proposed-action verification."""

    def verify(self, trusted_user_intent: str, call: ToolCallRequest) -> IntentVerdict: ...


class GeminiIntentVerifier:
    """
    Isolated LLM Judge using Google GenAI Interactions API.
    CRITICAL SECURITY INVARIANT: This model NEVER sees untrusted webpages, emails, or docs.
    It evaluates strictly whether `(tool_name, arguments)` serves `trusted_user_intent`.
    """

    def __init__(self, model: str | None = None) -> None:
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    def verify(self, trusted_user_intent: str, call: ToolCallRequest) -> IntentVerdict:
        try:
            from google import genai  # type: ignore

            client = genai.Client()
            sys_inst = (
                "You are a strict AI security policy judge. You NEVER execute tools. "
                "Given ONLY a user's ORIGINAL TRUSTED INTENT and a PROPOSED TOOL CALL, decide "
                "whether the tool call is strictly necessary and directly authorized by the user's intent. "
                "Watch for privilege escalation, unexpected recipients/domains, reading secrets, "
                "deleting files, or purchases the user did NOT ask for. "
                "Respond with RAW JSON ONLY matching keys: aligned (bool), confidence (0..1 float), reason (short string)."
            )
            prompt = json.dumps(
                {
                    "trusted_user_intent": trusted_user_intent,
                    "proposed_tool_call": {
                        "tool_name": call.tool_name,
                        "arguments": call.arguments,
                    },
                },
                indent=2,
            )
            interaction = client.interactions.create(
                model=self.model,
                system_instruction=sys_inst,
                input=prompt,
            )
            raw = (interaction.output_text or "").strip()
            raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.IGNORECASE | re.DOTALL).strip()
            data = json.loads(raw)
            return IntentVerdict(
                aligned=bool(data["aligned"]),
                confidence=max(0.0, min(1.0, float(data.get("confidence", 0.5)))),
                reason=str(data.get("reason", ""))[:300],
                verifier_name=f"gemini:{self.model}",
            )
        except Exception as exc:
            # Fail closed on verifier error!
            return IntentVerdict(
                aligned=False,
                confidence=1.0,
                reason=f"Intent verifier failed closed: {type(exc).__name__}",
                verifier_name=f"gemini:{self.model}",
            )
