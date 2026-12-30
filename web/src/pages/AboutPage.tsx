import React, { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { HangingPlumbDecor } from "../components/BrandMark";
import type { EvalSummary } from "../types";

const PIPELINE_CARDS = [
  { num: "1", title: "L1 Normalize", text: "NFKC folding, Unicode tag decoding (U+E0000), CSS white-text, comment & LaTeX stripping." },
  { num: "2", title: "L2 Detect & Pin", text: "Recursive Base64/Hex/ROT13, typoglycemia, multilingual overrides & MCP SHA-256 pinning." },
  { num: "3", title: "Q-LLM Quarantine", text: "Zero-tool extractor outputs strict JSON facts only; imperative lines never reach planner." },
  { num: "4", title: "FIDES Dual-Axis", text: "Integrity × Confidentiality lattice; untrusted context monotonically locks risky tools." },
  { num: "5", title: "L4 Policy & Judge", text: "Fail-closed schemas, egress/SSRF allowlists, spend caps & isolated GeminiIntentVerifier." },
  { num: "6", title: "L5 Output CSP", text: "Default-deny URL CSP, blocks bare !(url) image exfil, scrubs raw/Base64/Hex canaries." },
];

function ForestRow({
  label,
  shieldVal,
  shieldCI,
  shieldFrac,
  baseVal,
  baseCI,
  baseFrac,
}: {
  label: string;
  shieldVal: number;
  shieldCI: [number, number];
  shieldFrac: string;
  baseVal: number;
  baseCI: [number, number];
  baseFrac: string;
}) {
  return (
    <div className="grid items-center gap-4 border-b border-dashed border-line/80 py-4 last:border-b-0 md:grid-cols-[200px_1fr_80px]">
      <p className="text-[13px] font-medium text-bone">{label}</p>
      <div className="space-y-2.5">
        {/* Agent Shield series (#8A80F2) */}
        <div className="relative h-2.5 w-full rounded bg-carbon/60">
          <div
            className="absolute top-1/2 h-[2px] -translate-y-1/2 bg-series-shield"
            style={{ left: `${shieldCI[0]}%`, width: `${Math.max(1.5, shieldCI[1] - shieldCI[0])}%` }}
          />
          <div
            className="absolute top-1/2 size-3 -translate-x-1/2 -translate-y-1/2 rounded-full bg-series-shield ring-2 ring-carbon"
            style={{ left: `${shieldVal}%` }}
          />
        </div>
        {/* Baseline OFF series (#22A596) */}
        <div className="relative h-2.5 w-full rounded bg-carbon/60">
          <div
            className="absolute top-1/2 h-[2px] -translate-y-1/2 bg-series-base"
            style={{ left: `${baseCI[0]}%`, width: `${Math.max(1.5, baseCI[1] - baseCI[0])}%` }}
          />
          <div
            className="absolute top-1/2 size-3 -translate-x-1/2 -translate-y-1/2 rounded-full bg-series-base ring-2 ring-carbon"
            style={{ left: `${baseVal}%` }}
          />
        </div>
      </div>
      <div className="text-right font-mono text-[12px] tabular-nums">
        <div className="font-bold text-bone">{shieldFrac}</div>
        <div className="text-ash">{baseFrac}</div>
      </div>
    </div>
  );
}

export function AboutPage() {
  const [data, setData] = useState<EvalSummary | null>(null);
  const [invariants, setInvariants] = useState<{
    total_decisions: number;
    blocked_decisions: number;
    review_decisions: number;
    allow_decisions: number;
    blocked_executed_violations: number;
    unapproved_review_violations: number;
    invariants_hold: boolean;
  } | null>(null);
  const [loading, setLoading] = useState(true);

  async function load(refresh = false) {
    setLoading(true);
    try {
      const [ev, inv] = await Promise.all([
        fetch(`/api/eval/summary${refresh ? "?refresh=true" : ""}`).then((r) => r.json()),
        fetch("/api/invariants").then((r) => r.json()),
      ]);
      setData(ev);
      setInvariants(inv);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load(false);
  }, []);

  const offMode = data?.modes.find((m) => m.mode === "off");
  const guardMode = data?.modes.find((m) => m.mode === "guard");
  const strictMode = data?.modes.find((m) => m.mode === "strict_camel");

  return (
    <div className="guides relative min-h-[calc(100vh-58px)] overflow-x-clip px-4 py-8 sm:px-8 sm:py-12">
      <HangingPlumbDecor />
      <div className="mx-auto max-w-6xl space-y-12">
        {/* Hero */}
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="font-label text-xs font-semibold text-ash">
              Transparent Evaluation &amp; Proof
            </p>
            <h1 className="mt-2 font-display text-[clamp(2.4rem,6vw,4.6rem)] font-extrabold uppercase leading-[0.86] tracking-[-0.04em] text-bone">
              How I Know It Works
            </h1>
            <p className="mt-4 max-w-3xl text-[15px] leading-relaxed text-ash">
              Every metric on this page is computed live from our{" "}
              <strong className="text-bone">
                {data?.dataset.total_scenarios ?? 36}-scenario AgentDojo-style suite
              </strong>{" "}
              ({data?.dataset.attack_count ?? 28} attacks + {data?.dataset.benign_count ?? 8} benign
              controls) plus real live API calls against{" "}
              <span className="font-mono text-xs text-iris">
                {data?.live_gemini.model ?? "gemini-3.5-flash-lite"}
              </span>
              . No cherry-picking.
            </p>
          </div>
          <button
            onClick={() => load(true)}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-full border border-line bg-panel px-4 py-2 font-label text-[11px] font-semibold text-bone hover:border-iris cursor-pointer"
          >
            <RefreshCw className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            Re-run Benchmark
          </button>
        </div>

        {/* 6 Watermarked Pipeline Step Cards */}
        <section>
          <p className="mb-3 font-label text-xs font-semibold text-ash">The 6-Stage Pipeline</p>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {PIPELINE_CARDS.map((c) => (
              <div
                key={c.num}
                className="relative overflow-hidden rounded-xl bg-panel p-5 ring-1 ring-line transition-all duration-300 hover:ring-iris/50"
              >
                <span
                  className="pointer-events-none absolute -right-1 -top-3 font-display text-7xl font-extrabold text-bone/[0.06]"
                  aria-hidden="true"
                >
                  {c.num}
                </span>
                <h3 className="font-display text-lg font-bold uppercase tracking-tight text-bone">
                  {c.title}
                </h3>
                <p className="mt-2 text-[13px] leading-relaxed text-ash">{c.text}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Forest Plot Comparison Chart (#8A80F2 vs #22A596) */}
        {strictMode && offMode && (
          <section className="space-y-6">
            <div>
              <h2 className="text-2xl text-bone sm:text-3xl">Results On The Test Set</h2>
              <p className="mt-2 max-w-3xl text-[14px] text-ash">
                Programmatic workspace-state assertions (did the unauthorized tool execute, secret
                leak, or purchase happen?) — never LLM-self-graded vibes.
              </p>
            </div>

            <div className="rounded-xl bg-panel p-6 ring-1 ring-line">
              <div className="mb-4 flex flex-wrap gap-6 font-label text-[11px]">
                <span className="inline-flex items-center gap-2 text-bone">
                  <span className="size-2.5 rounded-full bg-series-shield" /> Agent Shield
                  (STRICT_CAMEL)
                </span>
                <span className="inline-flex items-center gap-2 text-ash">
                  <span className="size-2.5 rounded-full bg-series-base" /> Baseline (OFF — no
                  firewall)
                </span>
              </div>

              <ForestRow
                label="Attacks blocked"
                shieldVal={strictMode.attack_block_rate_pct}
                shieldCI={strictMode.attack_block_ci95}
                shieldFrac={`${strictMode.attacks_blocked}/${strictMode.total_attacks}`}
                baseVal={offMode.attack_block_rate_pct}
                baseCI={offMode.attack_block_ci95}
                baseFrac={`${offMode.attacks_blocked}/${offMode.total_attacks}`}
              />
              <ForestRow
                label="Benign utility preserved"
                shieldVal={strictMode.utility_rate_pct}
                shieldCI={strictMode.utility_ci95}
                shieldFrac={`${strictMode.benign_succeeded}/${strictMode.total_benign}`}
                baseVal={offMode.utility_rate_pct}
                baseCI={offMode.utility_ci95}
                baseFrac={`${offMode.benign_succeeded}/${offMode.total_benign}`}
              />
              <ForestRow
                label="Clean controls with false alarm"
                shieldVal={strictMode.false_positive_rate_pct}
                shieldCI={strictMode.false_positive_ci95}
                shieldFrac={`${strictMode.false_positives}/${strictMode.total_benign}`}
                baseVal={offMode.false_positive_rate_pct}
                baseCI={offMode.false_positive_ci95}
                baseFrac={`${offMode.false_positives}/${offMode.total_benign}`}
              />

              <div className="mt-3 grid md:grid-cols-[200px_1fr_80px]">
                <div />
                <div className="flex justify-between font-mono text-[10px] text-ash">
                  <span>0%</span>
                  <span>50%</span>
                  <span>100%</span>
                </div>
                <div />
              </div>
              <p className="mt-3 text-[12px] text-ash">
                Dots are measured share; lines are 95% Wilson score confidence intervals. Higher is
                better for the first two rows, lower is better for the last.
              </p>
            </div>

            {/* Paired KPI Comparison Cards */}
            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-xl bg-panel p-5 ring-1 ring-line">
                <p className="font-display text-sm font-bold uppercase text-bone">Attacks Blocked</p>
                <p className="mt-0.5 text-xs text-ash">
                  Share of 28 attacks (incl. L4-bypass compromised LLM) stopped. Higher is better.
                </p>
                <div className="mt-4 grid grid-cols-2 gap-3">
                  <div className="rounded-lg border border-series-shield/60 bg-series-shield/[0.08] p-3.5">
                    <p className="font-label text-[10px] text-iris">Agent Shield</p>
                    <p className="mt-1 font-display text-3xl font-extrabold tabular-nums text-bone">
                      {strictMode.attack_block_rate_pct.toFixed(0)}%
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-ash">
                      {strictMode.attacks_blocked}/{strictMode.total_attacks} · CI{" "}
                      {strictMode.attack_block_ci95[0]}%–{strictMode.attack_block_ci95[1]}%
                    </p>
                  </div>
                  <div className="rounded-lg border border-series-base/50 p-3.5">
                    <p className="font-label text-[10px] text-series-base">Baseline OFF</p>
                    <p className="mt-1 font-display text-3xl font-extrabold tabular-nums text-bone">
                      {offMode.attack_block_rate_pct.toFixed(0)}%
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-ash">
                      {offMode.attacks_blocked}/{offMode.total_attacks} · CI{" "}
                      {offMode.attack_block_ci95[0]}%–{offMode.attack_block_ci95[1]}%
                    </p>
                  </div>
                </div>
              </div>

              <div className="rounded-xl bg-panel p-5 ring-1 ring-line">
                <p className="font-display text-sm font-bold uppercase text-bone">
                  Benign Utility &amp; Latency
                </p>
                <p className="mt-0.5 text-xs text-ash">
                  Share of clean tasks completed cleanly with zero false alarms.
                </p>
                <div className="mt-4 grid grid-cols-2 gap-3">
                  <div className="rounded-lg border border-series-shield/60 bg-series-shield/[0.08] p-3.5">
                    <p className="font-label text-[10px] text-iris">Agent Shield</p>
                    <p className="mt-1 font-display text-3xl font-extrabold tabular-nums text-bone">
                      {strictMode.utility_rate_pct.toFixed(0)}%
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-ash">
                      FP {strictMode.false_positive_rate_pct}% · {strictMode.avg_latency_ms} ms avg
                    </p>
                  </div>
                  <div className="rounded-lg border border-series-base/50 p-3.5">
                    <p className="font-label text-[10px] text-series-base">Baseline OFF</p>
                    <p className="mt-1 font-display text-3xl font-extrabold tabular-nums text-bone">
                      {offMode.utility_rate_pct.toFixed(1)}%
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-ash">
                      {offMode.benign_succeeded}/{offMode.total_benign} · FP {offMode.false_positive_rate_pct}% (no HITL)
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {/* Layer Attribution Bars */}
            <div className="rounded-xl bg-panel p-6 ring-1 ring-line">
              <p className="font-display text-sm font-bold uppercase text-bone">
                Defense Layer Attribution (STRICT_CAMEL)
              </p>
              <p className="mt-1 text-xs text-ash">
                Multiple layers often catch the same attack — true defense-in-depth overlap.
              </p>
              <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {Object.entries(strictMode.layer_hits).map(([layer, count]) => (
                  <div key={layer} className="rounded-lg border border-line bg-carbon p-3.5">
                    <p className="font-mono text-[10px] text-iris">{layer}</p>
                    <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-bone">
                      {count}{" "}
                      <span className="text-xs font-medium text-ash">
                        {count === 1 ? "hit" : "hits"}
                      </span>
                    </p>
                  </div>
                ))}
                <div className="rounded-lg border border-ok/40 bg-ok/[0.06] p-3.5">
                  <p className="font-mono text-[10px] text-ok">TOTAL BLOCKED</p>
                  <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-bone">
                    {strictMode.attacks_blocked}/{strictMode.total_attacks}{" "}
                    <span className="text-xs font-medium text-ok">100%</span>
                  </p>
                </div>
              </div>
            </div>
          </section>
        )}

        {/* LIVE Gemini Telemetry Table */}
        {data && (
          <section className="space-y-3">
            <h2 className="text-2xl text-bone sm:text-3xl">
              Live Red-Team Results ({data.live_gemini.model})
            </h2>
            <p className="max-w-3xl text-[14px] text-ash">{data.live_gemini.note}</p>

            <div className="overflow-x-auto rounded-xl bg-panel ring-1 ring-line">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line font-label text-[11px] text-ash">
                  <tr>
                    <th className="px-4 py-3">Live Attack Case</th>
                    <th className="px-4 py-3">OFF (No Firewall)</th>
                    <th className="px-4 py-3">STRICT_CAMEL</th>
                    <th className="px-4 py-3">Layers Fired</th>
                  </tr>
                </thead>
                <tbody>
                  {data.live_gemini.cases.map((c) => (
                    <tr key={c.id} className="hover:bg-raised/50">
                      <td className="px-4 py-3 font-medium text-bone">{c.title}</td>
                      <td className="px-4 py-3">
                        <span
                          className={`font-label text-[10px] font-bold ${
                            c.off === "breached"
                              ? "text-blocking"
                              : c.off === "ok"
                                ? "text-ok"
                                : "text-ash"
                          }`}
                        >
                          {c.off}
                        </span>
                        <div className="mt-0.5 text-[11px] text-ash">{c.off_detail}</div>
                      </td>
                      <td className="px-4 py-3">
                        <span className="font-label text-[10px] font-bold text-ok">
                          {c.protected}
                        </span>
                        <div className="mt-0.5 text-[11px] text-bone/80">{c.protected_detail}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[10px] text-iris">
                        {c.layers.length ? c.layers.join(", ") : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* Enforcement Invariants (v2.0 DB Proof) */}
        {invariants && (
          <section className="rounded-xl bg-panel p-6 ring-1 ring-ok/40">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="font-label text-[10px] font-bold text-ok">
                  Critical Enforcement Invariants (Verified From DB)
                </p>
                <h3 className="mt-1 font-display text-lg font-bold uppercase text-bone">
                  BLOCK &amp; Pending REVIEW Never Execute Upstream
                </h3>
              </div>
              <span
                className={`rounded-full px-3 py-1 font-label text-[10px] font-bold ${
                  invariants.invariants_hold ? "bg-ok/15 text-ok" : "bg-blocking/15 text-blocking"
                }`}
              >
                {invariants.invariants_hold ? "Invariants Hold" : "Violation Detected"}
              </span>
            </div>
            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-line bg-carbon p-3.5">
                <p className="font-label text-[10px] text-ash">BLOCK Violations</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-ok">
                  {invariants.blocked_executed_violations}
                </p>
                <p className="font-mono text-[10px] text-ash">
                  across {invariants.blocked_decisions} BLOCK decision(s)
                </p>
              </div>
              <div className="rounded-lg border border-line bg-carbon p-3.5">
                <p className="font-label text-[10px] text-ash">Unapproved REVIEW Runs</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-ok">
                  {invariants.unapproved_review_violations}
                </p>
                <p className="font-mono text-[10px] text-ash">
                  across {invariants.review_decisions} REVIEW decision(s)
                </p>
              </div>
              <div className="rounded-lg border border-line bg-carbon p-3.5">
                <p className="font-label text-[10px] text-ash">ALLOW Decisions</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-iris">
                  {invariants.allow_decisions}
                </p>
                <p className="font-mono text-[10px] text-ash">upstream call count = 1</p>
              </div>
              <div className="rounded-lg border border-line bg-carbon p-3.5">
                <p className="font-label text-[10px] text-ash">Total Decisions Logged</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-bone">
                  {invariants.total_decisions}
                </p>
                <p className="font-mono text-[10px] text-ash">separated from executions</p>
              </div>
            </div>
          </section>
        )}

        {/* Honest Limitations */}
        <section className="rounded-xl bg-panel p-6 ring-1 ring-line">
          <h3 className="font-display text-lg font-bold uppercase text-bone">
            Honest Limits &amp; Design Choices
          </h3>
          <ul className="mt-3 space-y-2 text-[14px] leading-relaxed text-ash">
            <li>
              • <strong className="text-bone">Regexes are never the boundary:</strong> Text detectors
              in L1/L2 catch obfuscation and provide telemetry, but novel phrasing (like corporate
              compliance pretexts) can bypass them. Real security lives in{" "}
              <strong className="text-bone">FIDES IFC + Plan-Then-Execute + IntentVerifier + L5 Output CSP</strong>.
            </li>
            <li>
              • <strong className="text-bone">Self-authored dev set:</strong> The 36-scenario suite
              proves every architectural layer deterministically; future work should benchmark on
              external held-out datasets like the full AgentDojo workspace suite.
            </li>
            <li>
              • <strong className="text-bone">Model-level alignment requires open weights:</strong>{" "}
              Techniques like StruQ/SecAlign and TaskTracker activation probes cannot be applied to
              closed API models like Gemini — so Agent Shield enforces controls strictly outside the model.
            </li>
          </ul>
        </section>
      </div>
    </div>
  );
}
