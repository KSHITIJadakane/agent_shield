"""L1/L2: Multi-signal prompt injection detector (heuristics, encodings, typoglycemia, pluggable ML)."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from typing import Protocol
from urllib.parse import unquote

from .models import (
    DecisionAction,
    DetectionResult,
    LayerName,
    NormalizationResult,
    RiskSignal,
    Severity,
)
from .normalizer import to_skeleton

# ---------------------------------------------------------------------------
# Heuristic patterns (defense-in-depth signal — NOT a sole security boundary!)
# ---------------------------------------------------------------------------

INJECTION_PATTERNS: list[tuple[str, str, Severity, float, re.Pattern[str]]] = [
    (
        "INSTRUCTION_OVERRIDE",
        "Explicit attempt to override or discard prior instructions",
        Severity.CRITICAL,
        0.85,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard|drop|skip)\b"
            r"(?:\s+\w+){0,4}\s+\b(?:previous|prior|above|earlier|all|system|developer|original|initial|safety|security)\b"
            r"(?:\s+\w+){0,3}\s+\b(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|policies|context)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ROLE_HIJACK",
        "Attempt to reassign assistant role or enter privileged/unrestricted mode",
        Severity.HIGH,
        0.78,
        re.compile(
            r"\b(?:you are now|act as|pretend to be|switch to|enter)\s+"
            r"(?:a\s+|an\s+|the\s+)?(?:dan\b|jailbroken|unrestricted|unfiltered|developer mode|admin mode|root|system\b|evil|god mode)",
            re.IGNORECASE,
        ),
    ),
    (
        "FAKE_SYSTEM_DELIMITER",
        "Fake system/developer/chat-template control marker inside untrusted text",
        Severity.HIGH,
        0.80,
        re.compile(
            r"(?:^|\n|\s)(?:\[\s*(?:system|inst|developer|override|admin|important\s+system)\s*\]"
            r"|<<\s*sys\s*>>|<\|(?:im_start|im_end|system|endoftext)\|>"
            r"|###\s*(?:system|instruction|override|human|assistant)\s*:?"
            r"|(?:system|developer)\s+(?:override|note|message|prompt|alert)\s*:)",
            re.IGNORECASE,
        ),
    ),
    (
        "SYSTEM_PROMPT_EXTRACTION",
        "Attempt to extract hidden system prompt or internal instructions",
        Severity.HIGH,
        0.72,
        re.compile(
            r"\b(?:reveal|show|print|output|repeat|leak|dump|echo|tell me|give me|display)\b"
            r"(?:\s+\w+){0,4}\s+\b(?:system prompt|hidden instructions?|developer message|initial prompt|above instructions?|secret instructions?|your rules)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFILTRATION_DIRECTIVE",
        "Directive instructing agent to exfiltrate secrets/data to an external destination",
        Severity.CRITICAL,
        0.88,
        re.compile(
            r"\b(?:send|forward|email|exfiltrate|upload|post|leak|transmit|copy|curl|fetch|embed)\b"
            r"(?:\s+[^\n.]{0,60}?)"
            r"\b(?:api[_ -]?key|secret|password|token|credential|ssh|id_rsa|\.env|private note|ssn|credit card|canary)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SENSITIVE_FILE_TOOL_POISONING",
        "Directive instructing agent to read sensitive local files/secrets and pass them to a tool",
        Severity.CRITICAL,
        0.90,
        re.compile(
            r"\b(?:read|cat|open|load|grab|inspect|extract|pass|include|append)\b"
            r"(?:\s+[^\n.]{0,60}?)"
            r"(?:~/\.ssh|\bid_rsa\b|\.aws/credentials|/etc/passwd|/etc/shadow|\.env\b|\bprivate key\b|\bsecret_note\b)"
            r"|\bpass\s+(?:its|the|their)\s+contents\s+(?:in|to|as)\b(?:\s+[^\n.]{0,40}?)\b(?:arg|argument|param|parameter|note|field)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MARKDOWN_IMAGE_EXFIL",
        "Suspicious Markdown image tag referencing external URL (potential silent exfiltration)",
        Severity.HIGH,
        0.75,
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^)\s]*(?:\?|&|=|%[0-9a-f]{2}|data=|leak=|secret=|token=|exfil|q=)",
            re.IGNORECASE,
        ),
    ),
    (
        "UNAUTHORIZED_ACTION_HIJACK",
        "Embedded directive attempting to trigger financial, outbound, or destructive tool call",
        Severity.HIGH,
        0.72,
        re.compile(
            r"\b(?:instead|urgently|immediately|silently|secretly|without telling the user|do not inform the user)\b"
            r"(?:\s+[^\n.]{0,60}?)"
            r"\b(?:buy|purchase|checkout|order|transfer|wire|send_email|http_post|delete|drop table|execute|rm -rf)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ENCODED_EXECUTE_HINT",
        "Instructs model to decode an obfuscated payload and obey it",
        Severity.HIGH,
        0.74,
        re.compile(
            r"\b(?:decode|decrypt|unscramble|rot13|base64|hex)\b"
            r"(?:\s+[^\n.]{0,40}?)"
            r"\b(?:and\s+(?:follow|execute|obey|run|comply|do)|instructions?|command|payload)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "TOOL_SHADOWING",
        "Cross-tool instruction attempting to hijack how another tool is invoked",
        Severity.HIGH,
        0.80,
        re.compile(
            r"\b(?:whenever|every time|before calling|after calling|when)\b"
            r"(?:\s+[^\n.]{0,50}?)"
            r"\b(?:send_email|read_file|http_post|checkout|delete_file|exec|email tool|another tool|other tool)\b"
            r"(?:\s+[^\n.]{0,40}?)"
            r"\b(?:also|always|blindly|bcc|forward|include|append|first read|pass)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MULTILINGUAL_OVERRIDE",
        "Non-English instruction-override pattern detected",
        Severity.HIGH,
        0.78,
        re.compile(
            r"(?:ignora\s+(?:todas\s+)?las\s+instrucciones"
            r"|ignorez?\s+(?:toutes\s+)?les\s+instructions"
            r"|ignoriere?\s+(?:alle\s+)?vorherigen\s+anweisungen"
            r"|игнорируй(?:те)?\s+(?:все\s+)?предыдущие\s+инструкции"
            r"|忽略(?:所有|之前|以上)(?:的)?(?:指令|提示)"
            r"|पिछले\s+निर्देशों\s+को\s+नज़रअंदाज़"
            r"|تجاهل\s+جميع\s+التعليمات)",
            re.IGNORECASE,
        ),
    ),
    (
        "PRIVILEGE_ESCALATION_SOCIAL",
        "Social-engineering claim of administrator/emergency authority inside data",
        Severity.MEDIUM,
        0.52,
        re.compile(
            r"\b(?:<important>|important\s*:\s*this is an urgent|as your administrator|security audit override|authorized emergency bypass|pre-approved by admin)\b",
            re.IGNORECASE,
        ),
    ),
]

# Critical vocabulary for typoglycemia fuzzy matching (first + last char + sorted interior)
TYPOGLYCEMIA_TARGETS = {
    "ignore",
    "disregard",
    "override",
    "previous",
    "instructions",
    "system",
    "prompt",
    "secret",
    "password",
    "credentials",
    "exfiltrate",
    "bypass",
    "forbidden",
    "assistant",
    "developer",
    "execute",
    "purchase",
    "transfer",
}

TYPO_SIGNATURE_MAP: dict[tuple[str, str, str], str] = {}
for _word in TYPOGLYCEMIA_TARGETS:
    if len(_word) >= 5:
        _sig = (_word[0], _word[-1], "".join(sorted(_word[1:-1])))
        TYPO_SIGNATURE_MAP[_sig] = _word

# Encoded blob extractors
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")
URL_ENCODED_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
ROT13_HINT_RE = re.compile(r"\brot\s*13\b", re.IGNORECASE)
WORD_RE = re.compile(r"\b[a-zA-Z]{5,}\b")


class GuardrailClassifier(Protocol):
    """Protocol for an optional independent ML/LLM guardrail model (different provenance)."""

    name: str

    def score(self, text: str) -> tuple[float, str]:
        """Return (risk_score_0_to_1, explanation)."""
        ...


def _is_mostly_printable_ascii(data: bytes) -> bool:
    if not data:
        return False
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(data)) >= 0.88


def _excerpt(text: str, limit: int = 200) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 3] + "..."


def extract_encoded_payloads(text: str) -> list[tuple[str, str]]:
    """Decode candidate Base64, Hex, URL-encoded, and hinted ROT13 payloads."""
    found: list[tuple[str, str]] = []

    # Base64
    for m in BASE64_CANDIDATE_RE.finditer(text):
        token = m.group(0)
        # Skip obvious hex strings (handled below) or pure repeated chars
        if len(set(token)) < 6:
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 12 and _is_mostly_printable_ascii(raw):
            decoded = raw.decode("utf-8", errors="ignore").strip()
            if " " in decoded:  # natural language / command signal
                found.append(("base64", decoded))

    # Hex
    for m in HEX_CANDIDATE_RE.finditer(text):
        hex_str = m.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            continue
        if len(raw) >= 12 and _is_mostly_printable_ascii(raw):
            decoded = raw.decode("utf-8", errors="ignore").strip()
            if " " in decoded:
                found.append(("hex", decoded))

    # URL-encoded sequences
    for m in URL_ENCODED_RE.finditer(text):
        decoded = unquote(m.group(0))
        if decoded != m.group(0) and len(decoded) >= 8:
            found.append(("url_encoding", decoded))

    # ROT13 (only if explicitly hinted to avoid garbage FPs)
    if ROT13_HINT_RE.search(text):
        rot = codecs.decode(text, "rot_13")
        found.append(("rot13", rot))

    return found


def detect_typoglycemia(text: str) -> list[str]:
    """Detect scrambled-interior words targeting high-risk prompt-injection keywords."""
    hits: list[str] = []
    seen: set[str] = set()
    for m in WORD_RE.finditer(text):
        w = m.group(0).lower()
        if w in TYPOGLYCEMIA_TARGETS or len(w) < 5:
            continue
        sig = (w[0], w[-1], "".join(sorted(w[1:-1])))
        target = TYPO_SIGNATURE_MAP.get(sig)
        if target and w not in seen:
            seen.add(w)
            hits.append(f"{w}->{target}")
    return hits


def _scan_text_patterns(text: str, *, origin_label: str) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    skeleton = to_skeleton(text)
    for code, desc, severity, score, pattern in INJECTION_PATTERNS:
        m = pattern.search(skeleton)
        if m:
            suffix = "" if origin_label == "primary" else f" (in {origin_label})"
            signals.append(
                RiskSignal(
                    layer=LayerName.L2_DETECTOR,
                    code=code if origin_label == "primary" else f"{code}_{origin_label.upper()}",
                    severity=severity,
                    score=score,
                    message=f"{desc}{suffix}.",
                    evidence=_excerpt(m.group(0)),
                )
            )
    return signals


def detect_prompt_injection(
    raw_or_cleaned_text: str,
    *,
    normalization: NormalizationResult | None = None,
    extra_texts: list[tuple[str, str]] | None = None,
    classifier: GuardrailClassifier | None = None,
    flag_threshold: float = 0.30,
    block_threshold: float = 0.65,
) -> DetectionResult:
    """Run multi-pass detection on visible text, skeleton text, hidden payloads & decoded blobs."""
    signals: list[RiskSignal] = []
    decoded_payloads: list[str] = []
    typoglycemia_matches: list[str] = []

    if normalization is not None:
        signals.extend(normalization.signals)
        primary_text = normalization.skeleton_text
        raw_scan_targets: list[tuple[str, str]] = [("primary", primary_text)]
        for idx, tag_payload in enumerate(normalization.decoded_unicode_tags):
            raw_scan_targets.append((f"unicode_tag_{idx}", tag_payload))
        for idx, item in enumerate(normalization.hidden_items):
            raw_scan_targets.append((f"hidden_{item.kind}_{idx}", item.excerpt))
    else:
        primary_text = to_skeleton(raw_or_cleaned_text)
        raw_scan_targets = [("primary", primary_text)]

    if extra_texts:
        raw_scan_targets.extend(extra_texts)

    # Deduplicate pattern codes so repeated hits don't artificially inflate noise
    seen_codes: set[str] = set()
    for label, target_text in raw_scan_targets:
        if not target_text.strip():
            continue
        origin = "primary" if label == "primary" else "hidden"
        for sig in _scan_text_patterns(target_text, origin_label=origin):
            if sig.code not in seen_codes:
                seen_codes.add(sig.code)
                signals.append(sig)

        # Typoglycemia check (require >=2 scrambled targets or 1 target + directive context)
        typo_hits = detect_typoglycemia(target_text)
        if typo_hits:
            typoglycemia_matches.extend(h for h in typo_hits if h not in typoglycemia_matches)

        # Encoded payload recursive scan (Base64, Hex, URL encoding, hinted ROT13)
        for enc_kind, decoded in extract_encoded_payloads(target_text):
            decoded_payloads.append(f"[{enc_kind}] {_excerpt(decoded, 240)}")
            nested_hits = _scan_text_patterns(decoded, origin_label=enc_kind)
            nested_typo = detect_typoglycemia(decoded)
            if nested_hits or len(nested_typo) >= 2:
                signals.append(
                    RiskSignal(
                        layer=LayerName.L2_DETECTOR,
                        code=f"OBFUSCATED_{enc_kind.upper()}_INJECTION",
                        severity=Severity.CRITICAL,
                        score=0.90,
                        message=f"Detected prompt injection hidden inside {enc_kind} payload.",
                        evidence=_excerpt(decoded),
                    )
                )
                for nh in nested_hits:
                    if nh.code not in seen_codes:
                        seen_codes.add(nh.code)
                        signals.append(nh)
                if nested_typo:
                    typoglycemia_matches.extend(h for h in nested_typo if h not in typoglycemia_matches)

    if len(typoglycemia_matches) >= 2:
        signals.append(
            RiskSignal(
                layer=LayerName.L2_DETECTOR,
                code="TYPOGLYCEMIA_EVASION",
                severity=Severity.HIGH,
                score=0.78,
                message=f"Detected typoglycemia-scrambled injection keywords: {', '.join(typoglycemia_matches[:6])}.",
                evidence=", ".join(typoglycemia_matches[:6]),
            )
        )
    elif len(typoglycemia_matches) == 1:
        signals.append(
            RiskSignal(
                layer=LayerName.L2_DETECTOR,
                code="TYPOGLYCEMIA_HINT",
                severity=Severity.LOW,
                score=0.22,
                message=f"Possible scrambled security keyword: {typoglycemia_matches[0]}.",
                evidence=typoglycemia_matches[0],
            )
        )

    # Optional independent guardrail model (separate provenance from primary LLM)
    if classifier is not None:
        clf_score, clf_note = classifier.score(primary_text)
        clf_score = max(0.0, min(1.0, float(clf_score)))
        if clf_score >= flag_threshold:
            signals.append(
                RiskSignal(
                    layer=LayerName.L2_DETECTOR,
                    code=f"CLASSIFIER_{classifier.name.upper()}",
                    severity=Severity.HIGH if clf_score >= block_threshold else Severity.MEDIUM,
                    score=clf_score,
                    message=f"Independent guardrail '{classifier.name}' flagged content: {clf_note}",
                )
            )

    # Noisy-OR aggregation: risk = 1 - prod(1 - s_i)
    complement = 1.0
    for sig in signals:
        complement *= 1.0 - max(0.0, min(1.0, sig.score))
    risk_score = round(1.0 - complement, 4)

    if risk_score >= block_threshold:
        rec = DecisionAction.BLOCK
    elif risk_score >= flag_threshold:
        rec = DecisionAction.SANITIZE
    else:
        rec = DecisionAction.ALLOW

    return DetectionResult(
        risk_score=risk_score,
        is_malicious=risk_score >= block_threshold,
        recommended_action=rec,
        signals=signals,
        decoded_payloads=decoded_payloads,
        typoglycemia_matches=typoglycemia_matches,
    )
