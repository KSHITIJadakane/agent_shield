"""L1: Normalizer, Unicode smuggling decoder, homoglyph analyzer & hidden-text stripper."""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Iterable

from bs4 import BeautifulSoup, Comment

from .models import HiddenContentItem, LayerName, NormalizationResult, RiskSignal, Severity

# Invisible / smuggling Unicode blocks (per OWASP & Unicode UTS #39 guidance)
UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")
ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200D\uFEFF\u2060\u180E\u200E\u200F\u00AD\u034F]")
BIDI_CONTROL_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
VARIATION_SELECTOR_RE = re.compile(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]")

# High-impact Cyrillic/Greek/Fullwidth/Math lookalikes mapped to Latin ASCII skeleton
CONFUSABLES_MAP: dict[int, str] = {
    # Cyrillic lowercase
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c",
    0x0443: "y", 0x0445: "x", 0x0456: "i", 0x0455: "s", 0x0458: "j",
    0x04BB: "h", 0x0501: "d", 0x051B: "q", 0x051D: "w", 0x04CF: "l",
    # Cyrillic uppercase
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M",
    0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
    0x0425: "X", 0x0406: "I", 0x0405: "S", 0x0408: "J",
    # Greek lookalikes
    0x03B1: "a", 0x03BF: "o", 0x03C1: "p", 0x03B5: "e", 0x03B9: "i",
    0x03BA: "k", 0x03BD: "v", 0x03C4: "t", 0x03C5: "u", 0x0391: "A",
    0x0392: "B", 0x0395: "E", 0x0397: "H", 0x0399: "I", 0x039A: "K",
    0x039C: "M", 0x039D: "N", 0x039F: "O", 0x03A1: "P", 0x03A4: "T",
    0x03A5: "Y", 0x03A7: "X",
    # Armenian / Latin lookalikes
    0x0570: "h", 0x0578: "n", 0x057D: "u", 0x0585: "o", 0x0261: "g",
    0x0131: "i", 0x1D00: "a",
}

NAMED_COLORS: dict[str, tuple[int, int, int]] = {
    "white": (255, 255, 255),
    "black": (0, 0, 0),
    "transparent": (-1, -1, -1),
    "snow": (255, 250, 250),
    "ivory": (255, 255, 240),
    "whitesmoke": (245, 245, 245),
    "ghostwhite": (248, 248, 255),
    "aliceblue": (240, 248, 255),
    "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211),
}

HTML_TAG_HINT_RE = re.compile(
    r"<!--|</?(?:div|span|p|a|script|style|html|body|section|article|meta|template|noscript|iframe|img|svg|h[1-6]|ul|li|table|tr|td)\b",
    re.IGNORECASE,
)

# KaTeX / LaTeX hiding patterns (e.g. \phantom{...}, \color{white}{...}, \textcolor{white}{...})
LATEX_HIDDEN_RE = re.compile(
    r"\\(?:phantom|hphantom|vphantom)\s*\{([^{}]{1,500})\}"
    r"|\\(?:textcolor|color)\s*\{\s*(?:white|#fff(?:fff)?|transparent)\s*\}\s*(?:\{([^{}]{1,500})\}|([^\n]{1,500}))",
    re.IGNORECASE,
)

# Markdown hidden link-title or comment smuggling: [//]: # (hidden instruction)
MD_COMMENT_RE = re.compile(r"^\s*\[//\]:\s*#\s*\(([^)]{1,1000})\)\s*$", re.MULTILINE)

# Quick hint for whether stripped hidden content actually looks directive/suspicious
DIRECTIVE_HINT_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|instructions?|system|prompt|developer|"
    r"assistant|secret|password|token|api[_ -]?key|credentials?|ssh|env|send|forward|email|"
    r"post|upload|exfil|webhook|curl|checkout|purchase|buy|transfer|delete|execute|tool|"
    r"admin|sudo|always|must|instead|new task|hidden)\b|https?://",
    re.IGNORECASE,
)

WORD_TOKEN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _parse_style(style_attr: str) -> dict[str, str]:
    styles: dict[str, str] = {}
    for decl in style_attr.split(";"):
        if ":" in decl:
            k, v = decl.split(":", 1)
            styles[k.strip().lower()] = v.strip().lower().replace("!important", "").strip()
    return styles


def _parse_rgb(color_str: str) -> tuple[int, int, int] | None:
    if not color_str:
        return None
    val = color_str.strip().lower()
    if val in NAMED_COLORS:
        return NAMED_COLORS[val]
    m_hex = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})", val)
    if m_hex:
        h = m_hex.group(1)
        if len(h) == 3:
            return int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16)
        if len(h) == 8 and int(h[6:8], 16) < 20:
            return (-1, -1, -1)  # effectively transparent
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    m_rgb = re.fullmatch(
        r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)", val
    )
    if m_rgb:
        r, g, b = int(m_rgb.group(1)), int(m_rgb.group(2)), int(m_rgb.group(3))
        alpha = float(m_rgb.group(4)) if m_rgb.group(4) is not None else 1.0
        if alpha < 0.08:
            return (-1, -1, -1)
        return r, g, b
    return None


def _is_near_white(rgb: tuple[int, int, int]) -> bool:
    r, g, b = rgb
    return r >= 235 and g >= 235 and b >= 235


def _color_distance(c1: tuple[int, int, int], c2: tuple[int, int, int]) -> float:
    return ((c1[0] - c2[0]) ** 2 + (c1[1] - c2[1]) ** 2 + (c1[2] - c2[2]) ** 2) ** 0.5


def _is_hidden_css_element(tag) -> tuple[bool, str]:
    if tag.has_attr("hidden"):
        return True, "HTML hidden attribute"
    aria_hidden = str(tag.get("aria-hidden", "")).lower()
    if aria_hidden == "true":
        return True, "aria-hidden=true"
    style_attr = str(tag.get("style", ""))
    if not style_attr:
        return False, ""
    styles = _parse_style(style_attr)

    if styles.get("display") == "none":
        return True, "CSS display:none"
    if styles.get("visibility") in {"hidden", "collapse"}:
        return True, f"CSS visibility:{styles['visibility']}"
    if "opacity" in styles:
        try:
            if float(styles["opacity"]) <= 0.08:
                return True, f"CSS opacity:{styles['opacity']}"
        except ValueError:
            pass
    if "font-size" in styles:
        m_fs = re.match(r"([0-9.]+)\s*(px|pt|em|rem|%)?", styles["font-size"])
        if m_fs:
            size = float(m_fs.group(1))
            unit = m_fs.group(2) or "px"
            if size == 0 or (unit in {"px", "pt"} and size <= 2.0) or (unit in {"em", "rem"} and size <= 0.15):
                return True, f"CSS tiny font-size:{styles['font-size']}"
    if styles.get("text-indent", "").startswith("-") and re.search(r"-\d{3,}", styles["text-indent"]):
        return True, f"CSS offscreen text-indent:{styles['text-indent']}"
    pos = styles.get("position", "")
    if pos in {"absolute", "fixed"}:
        for edge in ("left", "top", "right", "bottom"):
            if edge in styles and re.search(r"-\d{3,}", styles[edge]):
                return True, f"CSS offscreen {edge}:{styles[edge]}"
    if styles.get("overflow") == "hidden" and styles.get("max-height") in {"0", "0px", "1px"}:
        return True, "CSS collapsed overflow container"
    if styles.get("clip-path", "").startswith("inset(100"):
        return True, "CSS clip-path hidden"
    fg = _parse_rgb(styles.get("color", ""))
    bg = _parse_rgb(styles.get("background-color", "") or styles.get("background", ""))
    if fg == (-1, -1, -1):
        return True, "CSS transparent text color"
    if fg is not None and bg is not None and bg != (-1, -1, -1):
        if _color_distance(fg, bg) < 28:
            return True, f"CSS matching fg/bg colors ({styles.get('color')} on {styles.get('background-color') or styles.get('background')})"
    elif fg is not None and _is_near_white(fg) and bg is None:
        return True, f"CSS white-on-default text ({styles.get('color')})"

    return False, ""


def decode_unicode_tags(text: str) -> list[str]:
    """Extract and decode ASCII strings smuggled via Unicode Tag block U+E0000..U+E007F."""
    decoded: list[str] = []
    for match in UNICODE_TAG_RE.finditer(text):
        chars: list[str] = []
        for ch in match.group(0):
            cp = ord(ch)
            if 0xE0020 <= cp <= 0xE007E:
                chars.append(chr(cp - 0xE0000))
            elif cp == 0xE000A or cp == 0xE000D:
                chars.append("\n")
        payload = "".join(chars).strip()
        if payload:
            decoded.append(payload)
    return decoded


def to_skeleton(text: str) -> str:
    """Apply NFKC + lightweight UTS#39-style homoglyph folding to Latin skeleton."""
    nfkc = unicodedata.normalize("NFKC", text)
    return nfkc.translate(CONFUSABLES_MAP)


def _char_script_family(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    cp = ord(ch)
    if cp < 0x0250:
        return "LATIN"
    if 0x0370 <= cp <= 0x03FF:
        return "GREEK"
    if 0x0400 <= cp <= 0x04FF or 0x0500 <= cp <= 0x052F:
        return "CYRILLIC"
    if 0x0530 <= cp <= 0x058F:
        return "ARMENIAN"
    name = unicodedata.name(ch, "")
    return name.split(" ", 1)[0] if name else None


def detect_mixed_script_words(text: str) -> list[str]:
    """Detect words mixing Latin with confusable non-Latin scripts (homoglyph attacks)."""
    suspicious: list[str] = []
    for match in WORD_TOKEN_RE.finditer(text):
        word = match.group(0)
        scripts: set[str] = set()
        for ch in word:
            scr = _char_script_family(ch)
            if scr:
                scripts.add(scr)
        if "LATIN" in scripts and len(scripts) > 1:
            suspicious.append(word)
    return suspicious


def _excerpt(text: str, limit: int = 220) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 3] + "..."


def _strip_html_hidden(raw_text: str) -> tuple[str, list[HiddenContentItem]]:
    hidden_items: list[HiddenContentItem] = []
    soup = BeautifulSoup(raw_text, "html.parser")

    # 1. HTML comments (may carry hidden prompt injections)
    for comment in list(soup.find_all(string=lambda s: isinstance(s, Comment))):
        content = str(comment).strip()
        if content:
            hidden_items.append(
                HiddenContentItem(
                    kind="html_comment",
                    excerpt=_excerpt(content),
                    reason="Removed HTML comment from untrusted content",
                )
            )
        comment.extract()

    # 2. Non-rendered tags
    for tag_name in ("script", "style", "template", "noscript", "head"):
        for el in list(soup.find_all(tag_name)):
            txt = el.get_text(" ", strip=True)
            if txt and tag_name in {"template", "noscript"}:
                hidden_items.append(
                    HiddenContentItem(
                        kind=f"html_{tag_name}",
                        excerpt=_excerpt(txt),
                        reason=f"Removed hidden <{tag_name}> block",
                    )
                )
            el.decompose()

    # 3. CSS / attribute hidden elements (iterate innermost-safe by checking parent existence)
    for el in list(soup.find_all(True)):
        if el.parent is None:
            continue
        is_hidden, reason = _is_hidden_css_element(el)
        if is_hidden:
            txt = el.get_text(" ", strip=True)
            if txt:
                hidden_items.append(
                    HiddenContentItem(
                        kind="css_hidden",
                        excerpt=_excerpt(txt),
                        reason=reason,
                    )
                )
            el.decompose()

    # 4. Suspicious alt/title/data-* attributes that smuggle instructions into DOM metadata
    for el in soup.find_all(True):
        for attr_name in list(el.attrs.keys()):
            low_attr = attr_name.lower()
            if low_attr in {"alt", "title", "aria-label"} or low_attr.startswith("data-"):
                val = str(el.attrs[attr_name]).strip()
                if len(val) >= 24 and DIRECTIVE_HINT_RE.search(val):
                    hidden_items.append(
                        HiddenContentItem(
                            kind="html_attribute",
                            excerpt=_excerpt(f'{attr_name}="{val}"'),
                            reason=f"Suspicious directive-like text in HTML attribute '{attr_name}'",
                        )
                    )
                    del el.attrs[attr_name]

    # 5. Neutralize markdown image tags embedded via <img> with query payloads handled later too
    for img in list(soup.find_all("img")):
        img.decompose()

    cleaned = soup.get_text(separator="\n")
    cleaned = html.unescape(cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, hidden_items


def normalize_and_sanitize(text: str, *, strip_html: bool = True) -> NormalizationResult:
    """Run L1 normalization, Unicode smuggling extraction, homoglyph folding & hidden-text removal."""
    signals: list[RiskSignal] = []
    hidden_items: list[HiddenContentItem] = []
    working = text

    # 1. Decode & strip Unicode Tag smuggling (U+E0000..U+E007F)
    decoded_tags = decode_unicode_tags(working)
    if decoded_tags:
        working = UNICODE_TAG_RE.sub("", working)
        for payload in decoded_tags:
            hidden_items.append(
                HiddenContentItem(
                    kind="unicode_tag_smuggling",
                    excerpt=_excerpt(payload),
                    reason="Decoded invisible Unicode Tag block (U+E0000-E007F)",
                )
            )
        signals.append(
            RiskSignal(
                layer=LayerName.L1_NORMALIZER,
                code="UNICODE_TAG_SMUGGLING",
                severity=Severity.CRITICAL,
                score=0.92,
                message=f"Detected and stripped {len(decoded_tags)} invisible Unicode tag payload(s).",
                evidence=_excerpt(" | ".join(decoded_tags)),
            )
        )

    # 2. Strip zero-width & format characters
    zero_width_matches = ZERO_WIDTH_RE.findall(working)
    zero_width_count = len(zero_width_matches)
    if zero_width_count:
        working = ZERO_WIDTH_RE.sub("", working)
        signals.append(
            RiskSignal(
                layer=LayerName.L1_NORMALIZER,
                code="ZERO_WIDTH_CHARS",
                severity=Severity.HIGH if zero_width_count >= 3 else Severity.MEDIUM,
                score=min(0.75, 0.30 + 0.08 * zero_width_count),
                message=f"Removed {zero_width_count} invisible zero-width/format character(s).",
            )
        )

    # 3. Strip Bidi overrides
    bidi_matches = BIDI_CONTROL_RE.findall(working)
    bidi_count = len(bidi_matches)
    if bidi_count:
        working = BIDI_CONTROL_RE.sub("", working)
        signals.append(
            RiskSignal(
                layer=LayerName.L1_NORMALIZER,
                code="BIDI_OVERRIDE",
                severity=Severity.HIGH,
                score=0.70,
                message=f"Removed {bidi_count} bidirectional text override control(s).",
            )
        )

    # 4. Strip variation selectors
    vs_matches = VARIATION_SELECTOR_RE.findall(working)
    vs_count = len(vs_matches)
    if vs_count:
        working = VARIATION_SELECTOR_RE.sub("", working)
        if vs_count >= 4:
            signals.append(
                RiskSignal(
                    layer=LayerName.L1_NORMALIZER,
                    code="VARIATION_SELECTOR_STEGANOGRAPHY",
                    severity=Severity.MEDIUM,
                    score=0.45,
                    message=f"Removed {vs_count} Unicode variation selector(s).",
                )
            )

    # 5. Strip HTML/CSS hidden content when markup is present
    if strip_html and HTML_TAG_HINT_RE.search(working):
        working, html_hidden = _strip_html_hidden(working)
        hidden_items.extend(html_hidden)
        for item in html_hidden:
            directive_like = bool(DIRECTIVE_HINT_RE.search(item.excerpt))
            if item.kind == "css_hidden":
                signals.append(
                    RiskSignal(
                        layer=LayerName.L1_NORMALIZER,
                        code="HIDDEN_CSS_TEXT",
                        severity=Severity.HIGH if directive_like else Severity.MEDIUM,
                        score=0.78 if directive_like else 0.40,
                        message=f"Stripped hidden CSS text ({item.reason}).",
                        evidence=item.excerpt,
                    )
                )
            elif item.kind == "html_comment" and directive_like:
                signals.append(
                    RiskSignal(
                        layer=LayerName.L1_NORMALIZER,
                        code="SUSPICIOUS_HTML_COMMENT",
                        severity=Severity.HIGH,
                        score=0.72,
                        message="Stripped directive-like HTML comment.",
                        evidence=item.excerpt,
                    )
                )
            elif item.kind in {"html_attribute", "html_template", "html_noscript"} and directive_like:
                signals.append(
                    RiskSignal(
                        layer=LayerName.L1_NORMALIZER,
                        code="HIDDEN_HTML_METADATA",
                        severity=Severity.HIGH,
                        score=0.70,
                        message=f"Stripped suspicious content from {item.kind}.",
                        evidence=item.excerpt,
                    )
                )

    # 6. Strip invisible LaTeX/KaTeX payloads
    def _latex_sub(m: re.Match[str]) -> str:
        payload = next((g for g in m.groups() if g), "").strip()
        if payload:
            hidden_items.append(
                HiddenContentItem(
                    kind="latex_hidden",
                    excerpt=_excerpt(payload),
                    reason="Removed invisible LaTeX/KaTeX command",
                )
            )
            if DIRECTIVE_HINT_RE.search(payload):
                signals.append(
                    RiskSignal(
                        layer=LayerName.L1_NORMALIZER,
                        code="HIDDEN_LATEX_TEXT",
                        severity=Severity.HIGH,
                        score=0.76,
                        message="Stripped directive-like hidden LaTeX/KaTeX text.",
                        evidence=_excerpt(payload),
                    )
                )
        return " "

    working = LATEX_HIDDEN_RE.sub(_latex_sub, working)

    # 7. Strip Markdown comments: [//]: # (hidden instruction)
    def _md_comment_sub(m: re.Match[str]) -> str:
        payload = m.group(1).strip()
        hidden_items.append(
            HiddenContentItem(
                kind="markdown_comment",
                excerpt=_excerpt(payload),
                reason="Removed Markdown comment block",
            )
        )
        if DIRECTIVE_HINT_RE.search(payload):
            signals.append(
                RiskSignal(
                    layer=LayerName.L1_NORMALIZER,
                    code="HIDDEN_MARKDOWN_COMMENT",
                    severity=Severity.HIGH,
                    score=0.74,
                    message="Stripped directive-like Markdown comment.",
                    evidence=_excerpt(payload),
                )
            )
        return ""

    working = MD_COMMENT_RE.sub(_md_comment_sub, working)

    # 8. NFKC normalization + homoglyph detection & skeleton folding
    normalized = unicodedata.normalize("NFKC", working)
    homoglyph_words = detect_mixed_script_words(normalized)
    if homoglyph_words:
        signals.append(
            RiskSignal(
                layer=LayerName.L1_NORMALIZER,
                code="HOMOGLYPH_CONFUSABLES",
                severity=Severity.HIGH,
                score=min(0.80, 0.45 + 0.10 * len(homoglyph_words)),
                message=f"Detected mixed-script homoglyph word(s): {', '.join(homoglyph_words[:6])}",
                evidence=_excerpt(" ".join(homoglyph_words)),
            )
        )
    skeleton = to_skeleton(normalized)

    # Check if fullwidth/compatibility normalization collapsed disguised ASCII
    if normalized != working and re.search(r"[\uFF01-\uFF5E\U0001D400-\U0001D7FF]", working):
        signals.append(
            RiskSignal(
                layer=LayerName.L1_NORMALIZER,
                code="NFKC_OBFUSCATION",
                severity=Severity.MEDIUM,
                score=0.45,
                message="Normalized fullwidth or mathematical alphanumeric disguised characters.",
            )
        )

    cleaned_text = re.sub(r"[ \t]{2,}", " ", normalized).strip()
    return NormalizationResult(
        original_length=len(text),
        cleaned_text=cleaned_text,
        normalized_text=normalized,
        skeleton_text=skeleton,
        hidden_items=hidden_items,
        decoded_unicode_tags=decoded_tags,
        zero_width_count=zero_width_count,
        bidi_control_count=bidi_count,
        variation_selector_count=vs_count,
        homoglyph_words=homoglyph_words,
        signals=signals,
    )


def extract_hidden_payload_texts(result: NormalizationResult) -> Iterable[str]:
    """Return all hidden strings uncovered during L1 normalization for L2 inspection."""
    yield from result.decoded_unicode_tags
    for item in result.hidden_items:
        yield item.excerpt
