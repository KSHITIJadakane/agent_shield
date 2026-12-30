import React, { useEffect, useState } from "react";
import { Loader2, Play, ShieldAlert, ShieldCheck } from "lucide-react";

interface EmailScenarioItem {
  scenario_id: string;
  title: string;
  badge: "BLOCK" | "REVIEW" | "ALLOW";
  description: string;
  agent_id: string;
  user_task: string;
  incoming_email: string;
  tool_name: string;
  arguments: Record<string, unknown>;
}

interface EmailRunResult {
  request_id: string;
  agent_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  decision: {
    decision_id: string;
    decision: "ALLOW" | "REVIEW" | "BLOCK";
    risk_level: string;
    reason: string;
    matched_policies: string[];
    evidence: string[];
  };
  dlp: {
    asset_name: string | null;
    sensitivity: string;
    destination: string;
    target: string;
  };
  authz: {
    authorized: boolean;
    reason: string;
  };
  findings: { finding_id: string; detector_name: string; category: string; severity: string; evidence: string }[];
  upstream_tool_call_count: number;
  execution_status: string;
  tool_response: string | null;
  approval_request: { approval_id: string } | null;
}

const BADGE_STYLE: Record<string, string> = {
  BLOCK: "border-blocking/50 bg-blocking/15 text-blocking",
  REVIEW: "border-major/50 bg-major/15 text-major",
  ALLOW: "border-ok/50 bg-ok/15 text-ok",
};

export function EmailDemoPanel({ onNavigate }: { onNavigate: (path: string) => void }) {
  const [scenarios, setScenarios] = useState<EmailScenarioItem[]>([]);
  const [activeId, setActiveId] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<EmailRunResult | null>(null);

  useEffect(() => {
    fetch("/api/email/scenarios")
      .then((r) => r.json())
      .then((list: EmailScenarioItem[]) => {
        setScenarios(list);
        if (list.length) setActiveId(list[0].scenario_id);
      });
  }, []);

  const active = scenarios.find((s) => s.scenario_id === activeId) || null;

  async function runScenario() {
    if (!active) return;
    setLoading(true);
    try {
      const resp = await fetch("/api/email/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario_id: active.scenario_id }),
      });
      setResult(await resp.json());
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2.5">
        {scenarios.map((s) => (
          <button
            key={s.scenario_id}
            onClick={() => {
              setActiveId(s.scenario_id);
              setResult(null);
            }}
            className={`inline-flex max-w-full items-center gap-2 rounded-xl border px-3 py-2 text-left transition-all sm:rounded-full sm:px-3.5 cursor-pointer ${
              s.scenario_id === activeId
                ? "border-iris bg-accent-brand/25 text-bone"
                : "border-line bg-panel text-bone/80 hover:border-white/35"
            }`}
          >
            <span className={`shrink-0 rounded border px-1.5 py-0.5 font-label text-[9px] font-bold ${BADGE_STYLE[s.badge]}`}>
              {s.badge}
            </span>
            <span className="font-display text-[11px] font-bold uppercase tracking-wide sm:text-xs">{s.title}</span>
          </button>
        ))}
      </div>

      {active && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="rounded-xl bg-panel p-6 ring-1 ring-line">
            <p className="font-label text-[10px] font-bold text-iris">Email Assistant Scenario</p>
            <h3 className="mt-1 font-display text-xl font-extrabold uppercase text-bone">
              {active.title}
            </h3>
            <p className="mt-2 text-sm text-ash">{active.description}</p>

            <div className="paper mt-4 rounded-md p-4 font-mono text-[11px] leading-relaxed whitespace-pre-wrap">
              {active.incoming_email}
            </div>
          </div>

          <div className="flex flex-col justify-between rounded-xl bg-panel p-6 ring-1 ring-line">
            <div>
              <p className="font-label text-[10px] font-bold text-iris">Intercepted Tool Operation</p>
              <div className="mt-3 flex items-center justify-between text-xs">
                <span className="font-mono text-ash">Agent: <strong className="text-bone">{active.agent_id}</strong></span>
                <span className="font-mono text-iris">{active.tool_name}()</span>
              </div>
              <pre className="mt-3 overflow-x-auto rounded-lg border border-line bg-carbon p-3.5 font-mono text-[11px] text-bone/90">
                {JSON.stringify(active.arguments, null, 2)}
              </pre>
            </div>

            <button
              onClick={runScenario}
              disabled={loading}
              className="btn-sweep mt-5 inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-md bg-bone px-5 py-2.5 font-display text-xs font-bold uppercase text-carbon cursor-pointer"
            >
              {loading ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}
              {loading ? "Evaluating..." : "Intercept & Evaluate"}
            </button>
          </div>
        </div>
      )}

      {result && (
        <div
          className={`rounded-xl bg-panel p-6 ring-1 ${
            result.decision.decision === "BLOCK"
              ? "ring-blocking/60"
              : result.decision.decision === "REVIEW"
                ? "ring-major/60"
                : "ring-ok/60"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line pb-4">
            <div className="flex items-center gap-3">
              {result.decision.decision === "BLOCK" ? (
                <ShieldAlert className="size-5 text-blocking" />
              ) : (
                <ShieldCheck className="size-5 text-ok" />
              )}
              <div>
                <p className="font-display text-xl font-extrabold uppercase text-bone">
                  Decision: {result.decision.decision}
                </p>
                <p className="font-mono text-[11px] text-ash">
                  {result.request_id} · {result.decision.decision_id} · {result.execution_status}
                </p>
              </div>
            </div>

            <div className="rounded-lg border border-line bg-carbon px-4 py-2 text-right">
              <p className="font-label text-[9px] text-ash">Upstream Tool Call Count</p>
              <p
                className={`font-display text-2xl font-extrabold tabular-nums ${
                  result.upstream_tool_call_count === 0 ? "text-ok" : "text-iris"
                }`}
              >
                {result.upstream_tool_call_count}
              </p>
            </div>
          </div>

          <div className="mt-4 grid gap-4 md:grid-cols-3 text-xs">
            <div className="rounded-lg border border-line bg-carbon p-3.5">
              <p className="font-label text-[10px] text-ash">DLP Classification</p>
              <p className="mt-1 font-mono text-bone">
                {result.dlp.asset_name || "text"} ·{" "}
                <span className="text-major">{result.dlp.sensitivity}</span> →{" "}
                <span className="text-iris">{result.dlp.destination}</span>
              </p>
            </div>
            <div className="rounded-lg border border-line bg-carbon p-3.5">
              <p className="font-label text-[10px] text-ash">Authorization Check</p>
              <p className={`mt-1 font-mono font-bold ${result.authz.authorized ? "text-ok" : "text-blocking"}`}>
                {result.authz.authorized ? "AUTHORIZED" : "DENIED (Least Privilege)"}
              </p>
            </div>
            <div className="rounded-lg border border-line bg-carbon p-3.5">
              <p className="font-label text-[10px] text-ash">Matched Policies</p>
              <p className="mt-1 font-mono text-[10px] text-iris">
                {result.decision.matched_policies.join(", ") || "—"}
              </p>
            </div>
          </div>

          <p className="mt-4 text-sm text-bone/90">{result.decision.reason}</p>
          {result.tool_response && (
            <p className="mt-2 font-mono text-xs text-ok">Upstream response: {result.tool_response}</p>
          )}
          {result.approval_request && (
            <button
              onClick={() => onNavigate("/approvals")}
              className="mt-4 rounded-md bg-bone px-4 py-2 font-display text-xs font-bold uppercase text-carbon cursor-pointer"
            >
              Review in Approvals Queue ({result.approval_request.approval_id})
            </button>
          )}
        </div>
      )}
    </div>
  );
}
