import React, { useEffect, useState } from "react";
import { Check, ClipboardCheck, ScrollText, X } from "lucide-react";
import { HangingPlumbDecor } from "../components/BrandMark";
import type { ApprovalItem, AuditEventItem } from "../types";

export function ApprovalsPage() {
  const [items, setItems] = useState<ApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    try {
      const resp = await fetch("/api/approvals");
      setItems(await resp.json());
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function decide(id: string, approved: boolean) {
    await fetch(`/api/approvals/${id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approved }),
    });
    load();
  }

  return (
    <div className="guides relative min-h-[calc(100vh-58px)] overflow-x-clip px-4 py-8 sm:px-8 sm:py-12">
      <HangingPlumbDecor />
      <div className="mx-auto max-w-5xl space-y-8">
        <div>
          <p className="font-label text-xs font-semibold text-ash">Human-in-the-Loop Gate</p>
          <h1 className="mt-2 font-display text-[clamp(2.2rem,5vw,4rem)] font-extrabold uppercase leading-[0.88] text-bone">
            Approvals
          </h1>
          <p className="mt-3 max-w-2xl text-[15px] text-ash">
            Only in-scope, high-impact actions appear here — showing the exact tool, target, and
            full parameters to eliminate alert fatigue. Click{" "}
            <strong className="text-bone">Shortlist &amp; Queue Interview Invite</strong> on any
            clean candidate in the Resume Ranker to enqueue a live approval item.
          </p>
        </div>

        {loading ? (
          <p className="text-sm text-ash">Loading approval queue...</p>
        ) : items.length === 0 ? (
          <div className="rounded-xl bg-panel p-8 text-center ring-1 ring-line">
            <ClipboardCheck className="mx-auto size-7 text-ash" />
            <p className="mt-3 font-display text-base font-bold uppercase text-bone">
              Queue Empty
            </p>
            <p className="mt-1 text-sm text-ash">
              No high-impact tool calls are waiting for human review yet.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {items.map((a) => (
              <div key={a.approval_id} className="rounded-xl bg-panel p-5 ring-1 ring-line">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-display text-lg font-bold uppercase text-bone">
                        {a.tool_name}
                      </span>
                      <span className="rounded border border-major/50 bg-major/15 px-2 py-0.5 font-label text-[10px] font-bold text-major">
                        {a.risk_tier}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 font-label text-[10px] font-bold ${
                          a.status === "pending"
                            ? "bg-iris/15 text-iris"
                            : a.status === "approved"
                              ? "bg-ok/15 text-ok"
                              : "bg-blocking/15 text-blocking"
                        }`}
                      >
                        {a.status}
                      </span>
                    </div>
                    <p className="mt-1 font-mono text-xs text-ash">
                      Target: <span className="text-bone">{a.target}</span> · ID: {a.approval_id}
                    </p>
                  </div>

                  {a.status === "pending" && (
                    <div className="flex gap-2">
                      <button
                        onClick={() => decide(a.approval_id, false)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-blocking/50 bg-blocking/10 px-4 py-2 font-display text-xs font-bold uppercase text-blocking hover:bg-blocking hover:text-white cursor-pointer"
                      >
                        <X className="size-3.5" /> Deny
                      </button>
                      <button
                        onClick={() => decide(a.approval_id, true)}
                        className="inline-flex items-center gap-1.5 rounded-md bg-ok px-4 py-2 font-display text-xs font-bold uppercase text-carbon hover:opacity-90 cursor-pointer"
                      >
                        <Check className="size-3.5" /> Approve
                      </button>
                    </div>
                  )}
                </div>

                <pre className="mt-4 overflow-x-auto rounded-lg border border-line bg-carbon p-3 font-mono text-[11px] text-bone/90">
                  {JSON.stringify(a.exact_arguments, null, 2)}
                </pre>
                <p className="mt-2 font-label text-[10px] text-ash">{a.reasons.join(" · ")}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export function AuditPage() {
  const [tab, setTab] = useState<"decisions" | "findings" | "executions" | "events">("decisions");
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [findings, setFindings] = useState<Record<string, any>[]>([]);
  const [decisions, setDecisions] = useState<Record<string, any>[]>([]);
  const [executions, setExecutions] = useState<Record<string, any>[]>([]);
  const [layerFilter, setLayerFilter] = useState("");
  const [wsLive, setWsLive] = useState(false);
  const [loading, setLoading] = useState(true);

  async function refreshAll(curLayer = layerFilter) {
    setLoading(true);
    try {
      const qs = curLayer ? `?layer=${encodeURIComponent(curLayer)}` : "";
      const [ev, fn, dc, ex] = await Promise.all([
        fetch(`/api/audit${qs}`).then((r) => r.json()),
        fetch("/api/findings").then((r) => r.json()),
        fetch("/api/decisions").then((r) => r.json()),
        fetch("/api/executions").then((r) => r.json()),
      ]);
      setEvents(ev);
      setFindings(fn);
      setDecisions(dc);
      setExecutions(ex);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refreshAll(layerFilter);
  }, [layerFilter]);

  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(`${proto}://${window.location.host}/ws/events`);
      ws.onopen = () => setWsLive(true);
      ws.onclose = () => setWsLive(false);
      ws.onerror = () => setWsLive(false);
      ws.onmessage = () => {
        refreshAll(layerFilter);
      };
    } catch {
      setWsLive(false);
    }
    return () => {
      if (ws) ws.close();
    };
  }, []);

  const layers = ["", "L1_NORMALIZER", "L2_DETECTOR", "L2_MCP_GUARD", "L4_POLICY", "L4_HITL", "L5_OUTPUT"];

  return (
    <div className="guides relative min-h-[calc(100vh-58px)] overflow-x-clip px-4 py-8 sm:px-8 sm:py-12">
      <HangingPlumbDecor />
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="font-label text-xs font-semibold text-ash">
              Separated Security Records · Secret-Redacted
            </p>
            <h1 className="mt-2 font-display text-[clamp(2.2rem,5vw,4rem)] font-extrabold uppercase leading-[0.88] text-bone">
              Audit Log
            </h1>
            <p className="mt-3 max-w-2xl text-[15px] text-ash">
              Findings, Decisions, and Execution Logs are stored separately so a{" "}
              <span className="text-blocking">BLOCK</span> or pending{" "}
              <span className="text-major">REVIEW</span> decision never records an upstream execution.
            </p>
          </div>
          <span
            className={`inline-flex items-center gap-2 rounded-full border border-line bg-panel px-3 py-1 font-label text-[10px] font-bold ${
              wsLive ? "text-ok" : "text-ash"
            }`}
          >
            <span className={`size-2 rounded-full ${wsLive ? "live-dot bg-ok" : "bg-ash"}`} />
            {wsLive ? "WS Live" : "HTTP Sync"}
          </span>
        </div>

        {/* Separated Audit Tabs */}
        <div className="flex flex-wrap gap-2">
          {([
            ["decisions", `Decisions (${decisions.length})`],
            ["findings", `Findings (${findings.length})`],
            ["executions", `Execution Logs (${executions.length})`],
            ["events", `Resume Trace (${events.length})`],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`rounded-full border px-4 py-1.5 font-label text-[10px] font-bold cursor-pointer ${
                tab === id
                  ? "border-iris bg-accent-brand/25 text-bone"
                  : "border-line bg-panel text-ash hover:text-bone"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {tab === "events" && (
          <div className="flex flex-wrap gap-2">
            {layers.map((ly) => (
              <button
                key={ly || "ALL"}
                onClick={() => setLayerFilter(ly)}
                className={`rounded-full border px-3 py-1 font-label text-[10px] font-semibold cursor-pointer ${
                  layerFilter === ly
                    ? "border-iris bg-accent-brand/25 text-bone"
                    : "border-line bg-panel text-ash hover:text-bone"
                }`}
              >
                {ly || "ALL LAYERS"}
              </button>
            ))}
          </div>
        )}

        <div className="overflow-x-auto rounded-xl bg-panel ring-1 ring-line">
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <span className="inline-flex items-center gap-2 font-label text-[11px] text-ash">
              <ScrollText className="size-3.5" /> {tab.toUpperCase()}
            </span>
          </div>

          {loading ? (
            <p className="p-6 text-sm text-ash">Loading records...</p>
          ) : tab === "decisions" ? (
            decisions.length === 0 ? (
              <p className="p-6 text-sm text-ash">Run an Email Assistant scenario in Demo to record Decisions.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line font-label text-[10px] text-ash">
                  <tr>
                    <th className="px-3 py-2.5">Request / Decision</th>
                    <th className="px-3 py-2.5">Agent → Tool</th>
                    <th className="px-3 py-2.5">Decision</th>
                    <th className="px-3 py-2.5">Policies</th>
                    <th className="px-3 py-2.5">Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {decisions.map((d) => (
                    <tr key={d.decision_id} className="hover:bg-raised/50">
                      <td className="px-3 py-2 font-mono text-[10px] text-ash whitespace-nowrap">
                        {d.request_id} · {d.decision_id}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-bone whitespace-nowrap">
                        {d.agent_id} → <span className="text-iris">{d.tool_name}</span>
                      </td>
                      <td className="px-3 py-2 font-label text-[10px] font-bold">
                        <span className={d.decision === "BLOCK" ? "text-blocking" : d.decision === "REVIEW" ? "text-major" : "text-ok"}>
                          {d.decision}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-[10px] text-iris">
                        {(d.matched_policies || []).join(", ") || "—"}
                      </td>
                      <td className="px-3 py-2 text-bone/85">{d.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          ) : tab === "findings" ? (
            findings.length === 0 ? (
              <p className="p-6 text-sm text-ash">No security findings logged yet.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line font-label text-[10px] text-ash">
                  <tr>
                    <th className="px-3 py-2.5">Request</th>
                    <th className="px-3 py-2.5">Detector</th>
                    <th className="px-3 py-2.5">Category</th>
                    <th className="px-3 py-2.5">Severity</th>
                    <th className="px-3 py-2.5">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.finding_id} className="hover:bg-raised/50">
                      <td className="px-3 py-2 font-mono text-[10px] text-ash">{f.request_id}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-iris">{f.detector_name}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-bone">{f.category}</td>
                      <td className="px-3 py-2 font-label text-[10px] font-bold text-blocking">{f.severity}</td>
                      <td className="px-3 py-2 font-mono text-[10px] text-bone/80">{f.evidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          ) : tab === "executions" ? (
            executions.length === 0 ? (
              <p className="p-6 text-sm text-ash">No execution records yet.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line font-label text-[10px] text-ash">
                  <tr>
                    <th className="px-3 py-2.5">Request</th>
                    <th className="px-3 py-2.5">Agent → Tool</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="px-3 py-2.5 text-right">Upstream Calls</th>
                  </tr>
                </thead>
                <tbody>
                  {executions.map((x) => (
                    <tr key={x.exec_id} className="hover:bg-raised/50">
                      <td className="px-3 py-2 font-mono text-[10px] text-ash">{x.request_id}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-bone">
                        {x.agent_id} → <span className="text-iris">{x.tool_name}</span>
                      </td>
                      <td className="px-3 py-2 font-label text-[10px] font-bold">
                        <span className={x.execution_status === "EXECUTED" ? "text-iris" : "text-ok"}>
                          {x.execution_status}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right font-mono font-bold tabular-nums text-bone">
                        {x.upstream_call_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          ) : events.length === 0 ? (
            <p className="p-6 text-sm text-ash">No resume trace events recorded yet.</p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line font-label text-[11px] text-ash">
                <tr>
                  <th className="px-3 py-2.5">Layer</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Risk</th>
                  <th className="px-3 py-2.5">Session</th>
                  <th className="px-3 py-2.5">Summary</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.event_id} className="hover:bg-raised/50">
                    <td className="px-3 py-2 font-mono text-[11px] text-iris whitespace-nowrap">
                      {e.layer}
                    </td>
                    <td className="px-3 py-2 font-label text-[10px] font-bold whitespace-nowrap">
                      <span
                        className={
                          e.action === "block"
                            ? "text-blocking"
                            : e.action === "sanitize"
                              ? "text-major"
                              : e.action === "require_approval"
                                ? "text-iris"
                                : "text-ok"
                        }
                      >
                        {e.action}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono tabular-nums text-bone">
                      {(e.risk_score * 100).toFixed(0)}%
                    </td>
                    <td className="px-3 py-2 font-mono text-[10px] text-ash whitespace-nowrap">
                      {e.session_id}
                    </td>
                    <td className="px-3 py-2 text-bone/85">{e.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
