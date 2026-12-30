import React, { useEffect, useState } from "react";
import { Database, Lock, ShieldCheck, Wrench } from "lucide-react";
import { HangingPlumbDecor } from "../components/BrandMark";

interface AgentRow {
  agent_id: string;
  name: string;
  description: string;
  status: string;
  allowed_tools: string[];
}

interface ToolRow {
  name: string;
  server: string;
  description: string;
  risk_tier: string;
  requires_credential: string | null;
  pin_hash: string;
  status: string;
}

interface AssetRow {
  asset_name: string;
  sensitivity: "PUBLIC" | "INTERNAL" | "CONFIDENTIAL" | "RESTRICTED";
  owner: string;
  classification_source: string;
  description: string;
}

interface PolicyRow {
  name: string;
  description: string;
  action: "ALLOW" | "REVIEW" | "BLOCK";
  severity: string;
  enabled: boolean;
  data_sensitivity?: string | null;
  destination?: string | null;
  operation?: string | null;
}

const SENS_STYLE: Record<string, string> = {
  RESTRICTED: "border-blocking/50 bg-blocking/15 text-blocking",
  CONFIDENTIAL: "border-major/50 bg-major/15 text-major",
  INTERNAL: "border-minor/50 bg-minor/15 text-minor",
  PUBLIC: "border-ok/50 bg-ok/15 text-ok",
};

export function RegistryPage() {
  const [agents, setAgents] = useState<AgentRow[]>([]);
  const [tools, setTools] = useState<ToolRow[]>([]);
  const [assets, setAssets] = useState<AssetRow[]>([]);
  const [policies, setPolicies] = useState<PolicyRow[]>([]);

  async function loadAll() {
    const [a, t, d, p] = await Promise.all([
      fetch("/api/agents").then((r) => r.json()),
      fetch("/api/tools").then((r) => r.json()),
      fetch("/api/assets").then((r) => r.json()),
      fetch("/api/policies").then((r) => r.json()),
    ]);
    setAgents(a);
    setTools(t);
    setAssets(d);
    setPolicies(p);
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function togglePolicy(name: string, enabled: boolean) {
    await fetch(`/api/policies/${encodeURIComponent(name)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    });
    setPolicies((prev) => prev.map((p) => (p.name === name ? { ...p, enabled } : p)));
  }

  return (
    <div className="guides relative min-h-[calc(100vh-58px)] overflow-x-clip px-4 py-8 sm:px-8 sm:py-12">
      <HangingPlumbDecor />
      <div className="mx-auto max-w-6xl space-y-10">
        <div>
          <p className="font-label text-xs font-semibold text-ash">
            Authorization · DLP · Declarative Policies
          </p>
          <h1 className="mt-2 font-display text-[clamp(2.2rem,5vw,4rem)] font-extrabold uppercase leading-[0.88] text-bone">
            Security Registry
          </h1>
          <p className="mt-3 max-w-3xl text-[15px] text-ash">
            Deterministic controls enforced outside the LLM: registered agent permissions, SHA-256
            tool pins, sensitive asset classifications, and live YAML policies (
            <span className="font-mono text-xs text-iris">config/policies.yaml</span>).
          </p>
        </div>

        {/* Registered Agents & Permissions */}
        <section className="space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-iris" />
            <h2 className="font-display text-lg font-bold uppercase text-bone">
              Registered Agents &amp; Least-Privilege Permissions
            </h2>
          </div>
          <div className="grid gap-4 md:grid-cols-3">
            {agents.map((ag) => (
              <div key={ag.agent_id} className="rounded-xl bg-panel p-5 ring-1 ring-line">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] font-semibold text-iris">{ag.agent_id}</span>
                  <span className="rounded bg-ok/15 px-2 py-0.5 font-label text-[9px] font-bold text-ok">
                    {ag.status}
                  </span>
                </div>
                <h3 className="mt-2 font-display text-base font-bold uppercase text-bone">
                  {ag.name}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-ash">{ag.description}</p>
                <div className="mt-3 flex flex-wrap gap-1.5 border-t border-line pt-3">
                  {ag.allowed_tools.map((tool) => (
                    <span
                      key={tool}
                      className="rounded border border-line bg-carbon px-2 py-0.5 font-mono text-[10px] text-bone/90"
                    >
                      {tool}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Data Assets Catalog (DLP) */}
        <section className="space-y-3">
          <div className="flex items-center gap-2">
            <Database className="size-4 text-iris" />
            <h2 className="font-display text-lg font-bold uppercase text-bone">
              DLP Data Assets Catalog
            </h2>
          </div>
          <div className="overflow-x-auto rounded-xl bg-panel ring-1 ring-line">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line font-label text-[10px] text-ash">
                <tr>
                  <th className="px-4 py-2.5">Asset</th>
                  <th className="px-4 py-2.5">Sensitivity</th>
                  <th className="px-4 py-2.5">Owner</th>
                  <th className="px-4 py-2.5">Description</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.asset_name} className="hover:bg-raised/50">
                    <td className="px-4 py-2.5 font-mono text-bone">{a.asset_name}</td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`rounded border px-2 py-0.5 font-label text-[9px] font-bold ${
                          SENS_STYLE[a.sensitivity] || SENS_STYLE.PUBLIC
                        }`}
                      >
                        {a.sensitivity}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-ash">{a.owner}</td>
                    <td className="px-4 py-2.5 text-bone/80">{a.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Declarative Policies (config/policies.yaml) */}
        <section className="space-y-3">
          <div className="flex items-center gap-2">
            <Lock className="size-4 text-iris" />
            <h2 className="font-display text-lg font-bold uppercase text-bone">
              Declarative Policy Rules (BLOCK &gt; REVIEW &gt; ALLOW)
            </h2>
          </div>
          <div className="overflow-x-auto rounded-xl bg-panel ring-1 ring-line">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line font-label text-[10px] text-ash">
                <tr>
                  <th className="px-4 py-2.5">Policy Name</th>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Conditions</th>
                  <th className="px-4 py-2.5">Description</th>
                  <th className="px-4 py-2.5 text-right">Enabled</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.name} className="hover:bg-raised/50">
                    <td className="px-4 py-2.5 font-mono text-[11px] text-bone whitespace-nowrap">
                      {p.name}
                    </td>
                    <td className="px-4 py-2.5 font-label text-[10px] font-bold">
                      <span
                        className={
                          p.action === "BLOCK"
                            ? "text-blocking"
                            : p.action === "REVIEW"
                              ? "text-major"
                              : "text-ok"
                        }
                      >
                        {p.action}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10px] text-iris whitespace-nowrap">
                      {[p.data_sensitivity, p.destination, p.operation].filter(Boolean).join(" · ") || "rule"}
                    </td>
                    <td className="px-4 py-2.5 text-ash">{p.description}</td>
                    <td className="px-4 py-2.5 text-right">
                      <input
                        type="checkbox"
                        aria-label={`Toggle ${p.name}`}
                        checked={p.enabled}
                        onChange={(e) => togglePolicy(p.name, e.target.checked)}
                        className="accent-accent-brand cursor-pointer"
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Pinned Protected Tools */}
        <section className="space-y-3">
          <div className="flex items-center gap-2">
            <Wrench className="size-4 text-iris" />
            <h2 className="font-display text-lg font-bold uppercase text-bone">
              Protected Tools &amp; SHA-256 Pins
            </h2>
          </div>
          <div className="overflow-x-auto rounded-xl bg-panel ring-1 ring-line">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line font-label text-[10px] text-ash">
                <tr>
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Server</th>
                  <th className="px-4 py-2.5">Risk Tier</th>
                  <th className="px-4 py-2.5">SHA-256 Pin</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody>
                {tools.map((t) => (
                  <tr key={`${t.server}::${t.name}`} className="hover:bg-raised/50">
                    <td className="px-4 py-2.5 font-mono text-bone">{t.name}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-ash">{t.server}</td>
                    <td className="px-4 py-2.5 font-label text-[10px] text-major">{t.risk_tier}</td>
                    <td className="px-4 py-2.5 font-mono text-[10px] text-iris">{t.pin_hash}…</td>
                    <td className="px-4 py-2.5 font-label text-[10px] font-bold text-ok">
                      {t.status}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
