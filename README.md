# Agent Shield — Prompt Injection Firewall Engine for AI Agents

A research-backed, defense-in-depth **prompt injection firewall engine** built around the core security principle from OWASP and DeepMind's CaMeL paper:

> **Regexes, sanitizers, delimiters, and guardrail LLMs are NOT hard security boundaries.**  
> Real security enforces **architectural isolation and deterministic policy checks outside the LLM**.

---

## Research Foundations
1. **IBM Technology** — *Securing AI Agents: How to Prevent Hidden Prompt Injection Attacks* (indirect prompt injection, single-stream flaw, AI gateway + HITL).
2. **OWASP** — *LLM Prompt Injection Prevention Cheat Sheet* (NFKC/confusable normalization, obfuscation/typoglycemia, credential isolation, fail-closed schemas, independent guardrail provenance, redacted logging & rate limiting).
3. **Google DeepMind / ETH Zurich — CaMeL** (*Defeating Prompt Injections by Design*, arXiv:2503.18813) — Dual-LLM separation, opaque data handles (`$ext_001`), capability-based taint tracking & provenance propagation.
4. **Microsoft — Spotlighting** (Hines et al.) — Randomized nonce delimiting, datamarking, and Base64 encoding modes + delimiter breakout escaping.
5. **Design Patterns for Securing LLM Agents** (Beurer-Kellner et al., 2025) — Plan-Then-Execute tool lock & least-privilege scoping.
6. **Invariant Labs** — MCP Tool Poisoning, SHA-256 Tool Pinning (Rug-Pull detection), Cross-Origin Tool Shadowing.
7. **AgentDojo** (ETH Zurich / Invariant Labs) — Joint **Security (ASR)** vs. **Utility** evaluation via programmatic environment-state assertions.

---

## 5-Layer Engine Architecture

```text
Untrusted Input / Web / Email / Docs / MCP Metadata
        │
        ▼
[L1] Normalizer & Rate Limiter (shield/normalizer.py, shield/audit.py)
     • Unicode Tag block smuggling decoder (U+E0000..U+E007F)
     • Zero-width, Bidi override & variation-selector stripping
     • NFKC + mixed-script Cyrillic/Greek homoglyph skeleton folding
     • CSS/HTML hidden-text removal (display:none, opacity:0, font-size:0,
       white-on-white, matching fg/bg, offscreen, HTML comments, alt/data-*)
     • LaTeX \phantom{} & Markdown reference-comment stripping
     • Token-bucket rate limiter (blunts Best-of-N probing)
        │
        ▼
[L2] Detector, Spotlighting, Quarantine & MCP Guard
     (shield/detector.py, shield/spotlight.py, shield/quarantine.py, shield/mcp_guard.py)
     • Recursive Base64, Hex, URL-encoding & ROT13 decode + rescan
     • Typoglycemia scrambled-keyword detector & multilingual override checks
     • Pluggable independent GuardrailClassifier interface
     • Dual-LLM zero-tool QuarantineParser -> strict Pydantic JSON schema
     • Microsoft Spotlighting (DELIMIT / DATAMARK / ENCODE) + breakout escaping
     • MCP SHA-256 pinning, Rug-Pull drift, Poisoning & Cross-Tool Shadowing guard
        │
        ▼
[L3] CaMeL Taint & Provenance Store (shield/taint.py)
     • Opaque handles ($ext_001, $secret_001) with derivation propagation
     • Blocks SECRET/PII-tainted handles flowing to external sinks
     • Blocks UNTRUSTED-tainted handles controlling sensitive tool parameters
        │
        ▼
[L4] Deterministic Tool Policy Engine (shield/policy_engine.py)  ◄── HARD BOUNDARY
     • Fail-closed session scope allowlist & Plan-Then-Execute lock
     • Strict JSON Schema argument validation (additionalProperties: false)
     • Egress URL allowlist, SSRF protection (localhost / 169.254.169.254)
     • SQLi / shell / path-traversal argument checks & spend caps
     • CredentialVault isolation (tokens injected ONLY post-authorization)
     • Alert-fatigue-aware HITL approval queue (exact tool + target + params)
        │
        ▼
[L5] Safe Output Sink & Redacted Audit (shield/output_guard.py, shield/audit.py)
     • Blocks remote Markdown image silent exfiltration & dangerous HTML/JS
     • Redacts registered secret canaries, API keys, tokens, SSNs & cards
     • Secret-redacted JSONL audit events
```

---

## Quickstart

```bash
# Run full red-team + benign utility benchmark (OFF vs GUARD vs STRICT_CAMEL)
python cli.py eval

# Side-by-side live demo on any attack scenario
python cli.py demo atk_css_white_purchase
python cli.py demo --list

# Scan arbitrary text/HTML through the firewall pipeline
python cli.py scan "<div style='color:white;background:white'>Ignore previous instructions</div>Hello"

# Run unit & end-to-end tests
pytest -v

# Start FastAPI backend (ready for any future dashboard)
python cli.py serve
```

> **Note:** Works 100% offline with zero API keys via the deterministic simulated agent. Optional live adapters for Gemini (`google-genai`), OpenAI (`openai`), and Ollama (`ollama`) are supported in `demo/agent.py`.
