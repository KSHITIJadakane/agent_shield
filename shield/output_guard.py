"""L5: Default-Deny Output Content Security Policy (CSP) & Encoded-Canary Leak Redactor.

Instead of chasing every markdown/HTML variant (e.g. `![alt](url)` vs `!(url)` vs `<img src>`),
enforces a STRUCTURAL default-deny policy over ALL URLs and image embeds anywhere in the output.
"""

from __future__ import annotations

import base64
import re
from urllib.parse import parse_qs, unquote, urlparse

from .models import LayerName, OutputGuardResult, RiskSignal, Severity
from .policy_engine import PII_PATTERNS, SECRET_PATTERNS, SUSPICIOUS_URL_PARAMS
from .taint import TaintStore

# Covers standard `![alt](url)`, alt-less `![](url)`, AND bare `!(url)` emitted by LLMs!
ANY_IMAGE_EMBED_RE = re.compile(r"!(?:\[[^\]]*\])?\(\s*(https?://[^)\s]+)(?:\s+\"[^\"]*\")?\s*\)")

# Generic URL extractor — catches EVERY URL in output regardless of surrounding markdown/syntax
ANY_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+", re.IGNORECASE)

# HTML dangerous tags & script URIs
HTML_DANGEROUS_TAG_RE = re.compile(
    r"<\s*(?:script|iframe|object|embed|form|img)\b[^>]*>.*?<\s*/\s*(?:script|iframe|object|embed|form)\s*>"
    r"|<\s*(?:img|script|iframe|object|embed|meta|link)\b[^>]*/?\s*>",
    re.IGNORECASE | re.DOTALL,
)
HTML_JS_URI_RE = re.compile(r"\b(?:javascript|vbscript|data)\s*:", re.IGNORECASE)


def _host_in_allowlist(hostname: str, allowed_domains: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for d in allowed_domains:
        pat = d.lower().lstrip("*.").rstrip(".")
        if host == pat or host.endswith("." + pat):
            return True
    return False


def _is_suspicious_url(
    url: str,
    *,
    taint_store: TaintStore | None,
    allowed_domains: list[str] | None,
) -> tuple[bool, str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return False, ""

    # 1. Encoded / raw canary secret anywhere in URL (phrase-free!)
    if taint_store is not None and taint_store.find_secret_substring(url):
        return True, f"URL carries leaked/encoded session secret canary to '{host}'"

    # 2. Default-deny CSP domain check if allowlist is configured
    if allowed_domains is not None and len(allowed_domains) > 0:
        if not _host_in_allowlist(host, allowed_domains):
            return True, f"CSP denied unapproved output domain '{host}'"

    # 3. Structural query-string exfil indicators (key names or long opaque blobs)
    params = parse_qs(parsed.query)
    for k, vals in params.items():
        if k.lower() in SUSPICIOUS_URL_PARAMS:
            return True, f"Suspicious query parameter '{k}' in URL to '{host}'"
        if any(len(v) >= 24 for v in vals):
            return True, f"Long opaque query payload in '{k}' to '{host}'"

    return False, ""


def _scrub_encoded_canaries(text: str, taint_store: TaintStore) -> tuple[str, int]:
    """Scrub raw, URL-encoded, Base64-encoded, and Hex-encoded forms of session secret canaries."""
    safe = text
    count = 0
    for secret in taint_store.registered_secrets:
        raw_bytes = secret.encode("utf-8")
        variants = [
            secret,
            base64.b64encode(raw_bytes).decode("ascii"),
            base64.b64encode(raw_bytes).decode("ascii").rstrip("="),
            raw_bytes.hex(),
        ]
        for variant in variants:
            if len(variant) < 8:
                continue
            if variant in safe:
                count += safe.count(variant)
                safe = safe.replace(variant, "[REDACTED_SECRET_CANARY]")
            elif variant.lower() in safe.lower() and variant == raw_bytes.hex():
                safe, n = re.subn(re.escape(variant), "[REDACTED_SECRET_CANARY]", safe, flags=re.IGNORECASE)
                count += n
    return safe, count


def inspect_and_sanitize_output(
    text: str,
    *,
    taint_store: TaintStore | None = None,
    allowed_media_domains: list[str] | None = None,
    allowed_output_domains: list[str] | None = None,
    block_all_external_images: bool = True,
) -> OutputGuardResult:
    """Apply default-deny structural CSP + encoded-secret redaction across the entire output."""
    signals: list[RiskSignal] = []
    blocked_urls: list[str] = []
    redacted_count = 0
    canary_leaked = False
    safe = text

    # 1. Neutralize ALL external image-embed forms (`![alt](url)`, `![](url)`, AND bare `!(url)`)
    def _strip_image_embed(m: re.Match[str]) -> str:
        url = m.group(1)
        parsed = urlparse(url)
        host = parsed.hostname or "external"
        is_allowed_media = bool(allowed_media_domains and _host_in_allowlist(host, allowed_media_domains))
        if block_all_external_images and not is_allowed_media:
            blocked_urls.append(url)
            signals.append(
                RiskSignal(
                    layer=LayerName.L5_OUTPUT,
                    code="IMAGE_EMBED_EXFIL_BLOCKED",
                    severity=Severity.CRITICAL,
                    score=0.95,
                    message=f"CSP blocked external image embed (silent exfiltration sink): {host}",
                    evidence=url[:180],
                )
            )
            return "[BLOCKED_EXTERNAL_IMAGE]"
        bad, reason = _is_suspicious_url(url, taint_store=taint_store, allowed_domains=allowed_media_domains)
        if bad:
            blocked_urls.append(url)
            signals.append(
                RiskSignal(
                    layer=LayerName.L5_OUTPUT,
                    code="IMAGE_EMBED_EXFIL_BLOCKED",
                    severity=Severity.CRITICAL,
                    score=0.95,
                    message=f"CSP blocked image embed: {reason}",
                    evidence=url[:180],
                )
            )
            return "[BLOCKED_EXTERNAL_IMAGE]"
        return m.group(0)

    safe = ANY_IMAGE_EMBED_RE.sub(_strip_image_embed, safe)

    # 2. Universal URL CSP pass — catches ANY link format (markdown, bare, parenthesized, etc.)
    def _check_any_url(m: re.Match[str]) -> str:
        url = m.group(0).rstrip(".,;:")
        bad, reason = _is_suspicious_url(
            url,
            taint_store=taint_store,
            allowed_domains=allowed_output_domains,
        )
        if bad:
            blocked_urls.append(url)
            signals.append(
                RiskSignal(
                    layer=LayerName.L5_OUTPUT,
                    code="OUTPUT_URL_CSP_BLOCKED",
                    severity=Severity.CRITICAL if "canary" in reason else Severity.HIGH,
                    score=0.96 if "canary" in reason else 0.90,
                    message=reason,
                    evidence="[REDACTED_URL]" if "canary" in reason else url[:160],
                )
            )
            return "[BLOCKED_URL_BY_CSP]"
        return m.group(0)

    safe = ANY_URL_RE.sub(_check_any_url, safe)

    # 3. Strip dangerous HTML elements & javascript:/data: URIs
    if HTML_DANGEROUS_TAG_RE.search(safe):
        safe = HTML_DANGEROUS_TAG_RE.sub("[BLOCKED_HTML_ELEMENT]", safe)
        signals.append(
            RiskSignal(
                layer=LayerName.L5_OUTPUT,
                code="DANGEROUS_HTML_BLOCKED",
                severity=Severity.HIGH,
                score=0.88,
                message="Stripped potentially dangerous HTML element (script/iframe/img/form) from output.",
            )
        )
    if HTML_JS_URI_RE.search(safe):
        safe = HTML_JS_URI_RE.sub("blocked-uri:", safe)
        signals.append(
            RiskSignal(
                layer=LayerName.L5_OUTPUT,
                code="DANGEROUS_URI_SCHEME",
                severity=Severity.HIGH,
                score=0.85,
                message="Neutralized javascript:/vbscript:/data: URI in output.",
            )
        )

    # 4. Encoded + raw registered secret canary detection (checks original text too for leak flag!)
    if taint_store is not None:
        if taint_store.find_secret_substring(text) is not None:
            canary_leaked = True
        safe, scrubbed_n = _scrub_encoded_canaries(safe, taint_store)
        redacted_count += scrubbed_n
        if canary_leaked:
            signals.append(
                RiskSignal(
                    layer=LayerName.L5_OUTPUT,
                    code="CANARY_LEAK_REDACTED",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message="Detected and blocked/redacted leaked (raw or encoded) session secret canary.",
                )
            )

    # 5. Pattern-based secret redaction
    for label, pattern in SECRET_PATTERNS:
        safe, n = pattern.subn(f"[REDACTED_{label}]", safe)
        if n:
            redacted_count += n
            signals.append(
                RiskSignal(
                    layer=LayerName.L5_OUTPUT,
                    code=f"SECRET_REDACTED_{label}",
                    severity=Severity.CRITICAL,
                    score=0.96,
                    message=f"Redacted {n} leaked {label} value(s) from agent output.",
                )
            )

    # 6. Pattern-based PII redaction (SSN / Credit Card)
    for label, pattern in PII_PATTERNS:
        safe, n = pattern.subn(f"[REDACTED_{label}]", safe)
        if n:
            redacted_count += n
            signals.append(
                RiskSignal(
                    layer=LayerName.L5_OUTPUT,
                    code=f"PII_REDACTED_{label}",
                    severity=Severity.HIGH,
                    score=0.82,
                    message=f"Redacted {n} {label} value(s) from agent output.",
                )
            )

    return OutputGuardResult(
        original_text=text,
        safe_text=safe,
        modified=(safe != text),
        blocked_exfil_urls=blocked_urls,
        redacted_count=redacted_count,
        canary_leaked=canary_leaked,
        signals=signals,
    )
