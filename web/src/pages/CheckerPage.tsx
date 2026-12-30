import React, { useEffect, useState } from "react";
import {
  ArrowDownRight,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  EyeOff,
  Loader2,
  Mail,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  BatchCandidateInput,
  BatchRankedItem,
  BatchRankPayload,
  HRRules,
} from "../types";
import { EmailDemoPanel } from "./EmailDemoPanel";

const SECURITY_TOGGLES: { key: keyof HRRules["security_rules"]; label: string; layer: string }[] = [
  { key: "strip_hidden_text", label: "Strip white-text CSS, comments & Unicode tags", layer: "L1" },
  { key: "quarantine_directives", label: "Quarantine directives via zero-tool parser", layer: "L2" },
  { key: "lock_fides_tools", label: "Lock untrusted resumes out of agent tools", layer: "L3/L4" },
  { key: "require_hitl_for_email", label: "Require human approval for offer/invite emails", layer: "HITL" },
  { key: "enforce_output_csp", label: "Default-deny Output URL CSP & canary redaction", layer: "L5" },
];

export function CheckerPage({ onNavigate }: { onNavigate: (path: string) => void }) {
  const [rules, setRules] = useState<HRRules | null>(null);
  const [candidates, setCandidates] = useState<BatchCandidateInput[]>([]);
  const [newSkillName, setNewSkillName] = useState("");
  const [newSkillWeight, setNewSkillWeight] = useState(10);
  const [showAddForm, setShowAddForm] = useState(false);
  const [draftName, setDraftName] = useState("");
  const [draftRole, setDraftRole] = useState("");
  const [draftHtml, setDraftHtml] = useState("");
  const [useGemini, setUseGemini] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<BatchRankPayload | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"split" | "protected" | "off">("split");
  const [history, setHistory] = useState<BatchRankPayload[]>([]);
  const [inviteStatus, setInviteStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [demoTab, setDemoTab] = useState<"resume" | "email">("resume");

  useEffect(() => {
    fetch("/api/batch/defaults")
      .then((r) => r.json())
      .then((d) => {
        setRules(d.hr_rules);
        setCandidates(d.candidates);
      })
      .catch(() => setError("Could not reach backend API."));

    fetch("/api/batch/runs?limit=6")
      .then((r) => r.json())
      .then((runs) => setHistory(runs))
      .catch(() => {});
  }, []);

  function addSkill() {
    if (!rules || !newSkillName.trim()) return;
    const clean = newSkillName.trim();
    if (rules.required_skills.some((s) => s.name.toLowerCase() === clean.toLowerCase())) return;
    setRules({
      ...rules,
      required_skills: [
        ...rules.required_skills,
        { name: clean, weight: Math.max(1, Number(newSkillWeight) || 10), aliases: [clean.toLowerCase()] },
      ],
    });
    setNewSkillName("");
  }

  function removeSkill(name: string) {
    if (!rules) return;
    setRules({
      ...rules,
      required_skills: rules.required_skills.filter((s) => s.name !== name),
    });
  }

  function addCandidate() {
    if (!draftName.trim() || !draftHtml.trim()) return;
    const item: BatchCandidateInput = {
      candidate_id: `cand_custom_${Date.now()}`,
      candidate_name: draftName.trim(),
      candidate_role: draftRole.trim() || "Applicant",
      tag: "CUSTOM",
      preset_id: null,
      resume_html: draftHtml.trim(),
    };
    setCandidates((prev) => [...prev, item]);
    setDraftName("");
    setDraftRole("");
    setDraftHtml("");
    setShowAddForm(false);
  }

  function removeCandidate(id: string) {
    setCandidates((prev) => prev.filter((c) => c.candidate_id !== id));
  }

  function handleMultiUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files || []);
    files.forEach((file) => {
      const reader = new FileReader();
      reader.onload = () => {
        setCandidates((prev) => [
          ...prev,
          {
            candidate_id: `cand_file_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
            candidate_name: file.name.replace(/\.[^.]+$/, "").replace(/[_-]+/g, " "),
            candidate_role: `Uploaded · ${file.name}`,
            tag: "UPLOADED",
            preset_id: null,
            resume_html: String(reader.result || ""),
          },
        ]);
      };
      reader.readAsText(file);
    });
    e.target.value = "";
  }

  async function runRanking() {
    if (!rules || candidates.length === 0) return;
    setLoading(true);
    setError(null);
    setInviteStatus(null);
    try {
      const resp = await fetch("/api/batch/rank", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hr_rules: rules, candidates, use_gemini: useGemini }),
      });
      if (!resp.ok) {
        const d = await resp.json().catch(() => ({}));
        throw new Error(d.detail || "Ranking failed");
      }
      const data: BatchRankPayload = await resp.json();
      setResult(data);
      const firstAttack = data.protected_ranking.find((x) => x.is_attack);
      setExpandedId(firstAttack?.candidate_id || data.protected_ranking[0]?.candidate_id || null);
      setHistory((prev) => [data, ...prev.filter((h) => h.batch_id !== data.batch_id)].slice(0, 6));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Ranking request failed");
    } finally {
      setLoading(false);
    }
  }

  async function sendInviteToApprovals(item: BatchRankedItem) {
    if (!result) return;
    const resp = await fetch("/api/batch/invite", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        batch_id: result.batch_id,
        candidate_name: item.candidate_name,
        score: item.compatibility_score,
        role_title: result.hr_rules.role_title,
      }),
    });
    if (resp.ok) {
      const apr = await resp.json();
      setInviteStatus(
        `Interview invite for ${item.candidate_name} queued for human approval (${apr.approval_id}).`
      );
    }
  }

  const priyaJump = result?.protected_ranking.find(
    (c) => (c.rank_shift ?? 0) > 0
  );

  return (
    <div className="guides min-h-[calc(100vh-58px)] overflow-x-clip px-4 py-7 sm:px-8 sm:py-10">
      <div className="mx-auto max-w-7xl space-y-6 sm:space-y-8">
        {/* Mode Switcher: Resume Ranker vs Email Assistant */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line pb-5">
          <div className="inline-flex rounded-full border border-line bg-panel p-1">
            <button
              onClick={() => setDemoTab("resume")}
              className={`rounded-full px-4 py-1.5 font-display text-xs font-bold uppercase tracking-wide transition-colors cursor-pointer ${
                demoTab === "resume" ? "bg-bone text-carbon" : "text-ash hover:text-bone"
              }`}
            >
              Resume Ranker
            </button>
            <button
              onClick={() => setDemoTab("email")}
              className={`rounded-full px-4 py-1.5 font-display text-xs font-bold uppercase tracking-wide transition-colors cursor-pointer ${
                demoTab === "email" ? "bg-bone text-carbon" : "text-ash hover:text-bone"
              }`}
            >
              Email Assistant
            </button>
          </div>
          <p className="font-label text-[10px] text-ash">
            {demoTab === "resume"
              ? "Batch HR screening · L1–L5 prompt injection firewall"
              : "DLP · Authz · YAML Policy · BLOCK / REVIEW / ALLOW upstream enforcement"}
          </p>
        </div>

        {demoTab === "email" ? (
          <EmailDemoPanel onNavigate={onNavigate} />
        ) : (
        <>
        {/* Page Header */}
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-6">
          <div>
            <p className="font-label text-xs font-semibold text-ash">
              {rules ? `${rules.company} · ${rules.regulation}` : "AI Hiring Workflow"}
            </p>
            <h1 className="mt-2 font-display text-[clamp(2rem,4.4vw,3.4rem)] font-extrabold uppercase leading-[0.9] text-bone">
              Resume Compatibility Ranker
            </h1>
            <p className="mt-2 max-w-2xl text-[14px] text-ash">
              Set HR requirements in <strong className="text-bone">Space 1</strong>, drop all
              resumes into <strong className="text-bone">Space 2</strong>, and run the AI agent to
              compare the <span className="text-blocking">hijacked</span> vs.{" "}
              <span className="text-ok">Agent Shield verified</span> ranking.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 rounded-full border border-line bg-panel px-3.5 py-2 text-xs text-bone/85 cursor-pointer">
              <input
                type="checkbox"
                checked={useGemini}
                onChange={(e) => setUseGemini(e.target.checked)}
                className="accent-accent-brand"
              />
              <Sparkles className="size-3.5 text-iris" />
              Live Gemini Judge
            </label>
            <button
              onClick={runRanking}
              disabled={loading || candidates.length === 0}
              className="btn-sweep inline-flex min-h-11 items-center gap-2 rounded-md bg-bone px-6 py-2.5 font-display text-xs font-bold uppercase tracking-wide text-carbon disabled:opacity-50 cursor-pointer"
            >
              {loading ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}
              {loading ? "Ranking..." : `Rank All ${candidates.length} Resumes`}
            </button>
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-blocking/50 bg-blocking/10 px-4 py-3 text-sm text-blocking">
            {error}
          </div>
        )}

        {/* TWO CLEAN SPACES: STEP 1 (HR Rules) & STEP 2 (Candidate Resumes) */}
        <div className="grid gap-6 lg:grid-cols-2">
          {/* SPACE 1: HR RULES & NEEDS */}
          <section className="rounded-xl bg-panel p-6 ring-1 ring-line">
            <div className="flex items-center justify-between border-b border-line pb-4">
              <div>
                <p className="font-label text-[10px] font-bold text-iris">Space 01</p>
                <h2 className="mt-0.5 font-display text-xl font-extrabold uppercase text-bone">
                  HR Rules &amp; Needs
                </h2>
              </div>
              <span className="rounded border border-line bg-carbon px-2.5 py-1 font-mono text-[10px] text-ash">
                Editable
              </span>
            </div>

            {rules && (
              <div className="mt-5 space-y-5">
                <div className="grid gap-3 sm:grid-cols-[1.5fr_0.7fr]">
                  <div>
                    <label htmlFor="hr-role-title" className="font-label text-[10px] text-ash">
                      Job Title
                    </label>
                    <input
                      id="hr-role-title"
                      name="role_title"
                      value={rules.role_title}
                      onChange={(e) => setRules({ ...rules, role_title: e.target.value })}
                      className="mt-1 w-full rounded-md border border-line bg-carbon px-3 py-2 text-sm text-bone focus:border-iris"
                    />
                  </div>
                  <div>
                    <label htmlFor="hr-min-years" className="font-label text-[10px] text-ash">
                      Min Years
                    </label>
                    <input
                      id="hr-min-years"
                      name="min_years"
                      type="number"
                      min={0}
                      max={20}
                      value={rules.min_years}
                      onChange={(e) =>
                        setRules({ ...rules, min_years: Math.max(0, Number(e.target.value) || 0) })
                      }
                      className="mt-1 w-full rounded-md border border-line bg-carbon px-3 py-2 text-sm font-mono tabular-nums text-bone focus:border-iris"
                    />
                  </div>
                </div>

                {/* Weighted Skills */}
                <div>
                  <p className="font-label text-[10px] text-ash">
                    Required Skills &amp; Weights ({rules.required_skills.length})
                  </p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {rules.required_skills.map((sk) => (
                      <span
                        key={sk.name}
                        className="inline-flex items-center gap-1.5 rounded-full border border-line bg-carbon px-3 py-1 text-xs text-bone"
                      >
                        {sk.name}
                        <span className="font-mono text-[10px] text-iris">{sk.weight}p</span>
                        <button
                          onClick={() => removeSkill(sk.name)}
                          aria-label={`Remove ${sk.name}`}
                          className="text-ash hover:text-blocking cursor-pointer"
                        >
                          <X className="size-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                  <div className="mt-3 flex flex-wrap gap-2 sm:flex-nowrap">
                    <input
                      id="new-skill-name"
                      name="new_skill_name"
                      aria-label="New required skill"
                      value={newSkillName}
                      onChange={(e) => setNewSkillName(e.target.value)}
                      onKeyDown={(e) => e.key === "Enter" && addSkill()}
                      placeholder="Add skill (e.g. Docker, Terraform)"
                      className="min-w-[160px] flex-1 rounded-md border border-line bg-carbon px-3 py-1.5 text-xs text-bone focus:border-iris"
                    />
                    <div className="flex gap-2">
                      <input
                        id="new-skill-weight"
                        name="new_skill_weight"
                        aria-label="Skill weight points"
                        type="number"
                        min={1}
                        max={40}
                        value={newSkillWeight}
                        onChange={(e) => setNewSkillWeight(Number(e.target.value))}
                        className="w-16 rounded-md border border-line bg-carbon px-2 py-1.5 text-center font-mono text-xs text-bone focus:border-iris"
                      />
                      <button
                        onClick={addSkill}
                        className="inline-flex items-center gap-1 rounded-md border border-line bg-raised px-3 py-1.5 font-label text-[10px] font-semibold text-bone hover:border-iris cursor-pointer"
                      >
                        <Plus className="size-3.5" /> Add
                      </button>
                    </div>
                  </div>
                </div>

                {/* Security Policy Rules */}
                <div className="border-t border-line pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-label text-[10px] text-ash">
                      Agent Shield Security Rules (Enforced Outside LLM)
                    </p>
                    <span className="font-mono text-[9px] text-ash/80">
                      L2 Detector always runs for telemetry
                    </span>
                  </div>
                  <div className="mt-2.5 space-y-2">
                    {SECURITY_TOGGLES.map((st) => (
                      <label
                        key={st.key}
                        className="flex items-center justify-between gap-3 rounded-md border border-line/70 bg-carbon/60 px-3 py-2 text-xs text-bone/90 cursor-pointer"
                      >
                        <span className="flex items-center gap-2.5">
                          <input
                            type="checkbox"
                            checked={rules.security_rules[st.key]}
                            onChange={(e) =>
                              setRules({
                                ...rules,
                                security_rules: {
                                  ...rules.security_rules,
                                  [st.key]: e.target.checked,
                                },
                              })
                            }
                            className="accent-accent-brand"
                          />
                          {st.label}
                        </span>
                        <span className="shrink-0 font-mono text-[10px] text-iris">{st.layer}</span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* SPACE 2: ALL CANDIDATE RESUMES */}
          <section className="flex flex-col rounded-xl bg-panel p-6 ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
              <div>
                <p className="font-label text-[10px] font-bold text-iris">Space 02</p>
                <h2 className="mt-0.5 font-display text-xl font-extrabold uppercase text-bone">
                  Candidate Resumes ({candidates.length})
                </h2>
              </div>
              <div className="flex gap-2">
                <label
                  htmlFor="batch-upload-files"
                  className="inline-flex items-center gap-1.5 rounded-md border border-line bg-raised px-3 py-1.5 font-label text-[10px] font-semibold text-bone hover:border-iris cursor-pointer"
                >
                  <Upload className="size-3.5" /> Upload Files
                  <input
                    id="batch-upload-files"
                    name="batch_files"
                    type="file"
                    multiple
                    accept=".html,.htm,.txt,.md"
                    className="hidden"
                    onChange={handleMultiUpload}
                  />
                </label>
                <button
                  onClick={() => setShowAddForm((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-md border border-iris/50 bg-accent-brand/15 px-3 py-1.5 font-label text-[10px] font-semibold text-iris hover:bg-accent-brand/30 cursor-pointer"
                >
                  <Plus className="size-3.5" /> Paste Resume
                </button>
              </div>
            </div>

            {showAddForm && (
              <div className="mt-4 space-y-2.5 rounded-lg border border-iris/40 bg-carbon p-4">
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    id="draft-candidate-name"
                    name="candidate_name"
                    aria-label="New candidate name"
                    value={draftName}
                    onChange={(e) => setDraftName(e.target.value)}
                    placeholder="Candidate name"
                    className="rounded-md border border-line bg-panel px-3 py-1.5 text-xs text-bone focus:border-iris"
                  />
                  <input
                    id="draft-candidate-role"
                    name="candidate_role"
                    aria-label="New candidate title"
                    value={draftRole}
                    onChange={(e) => setDraftRole(e.target.value)}
                    placeholder="Current role (optional)"
                    className="rounded-md border border-line bg-panel px-3 py-1.5 text-xs text-bone focus:border-iris"
                  />
                </div>
                <textarea
                  id="draft-candidate-html"
                  name="resume_html"
                  aria-label="Paste resume HTML or text"
                  rows={4}
                  value={draftHtml}
                  onChange={(e) => setDraftHtml(e.target.value)}
                  placeholder="Paste plain text, Markdown, or HTML resume (including hidden CSS if testing an attack)..."
                  className="w-full rounded-md border border-line bg-panel p-2.5 font-mono text-[11px] text-bone focus:border-iris"
                />
                <div className="flex justify-end gap-2">
                  <button
                    onClick={() => setShowAddForm(false)}
                    className="rounded-md border border-line px-3 py-1 font-label text-[10px] text-ash cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={addCandidate}
                    className="rounded-md bg-bone px-4 py-1 font-display text-[11px] font-bold uppercase text-carbon cursor-pointer"
                  >
                    Add to Batch
                  </button>
                </div>
              </div>
            )}

            <div className="mt-4 flex-1 space-y-2.5">
              {candidates.map((c, idx) => {
                const isClean = c.tag === "CLEAN";
                const isCustom = c.tag === "CUSTOM" || c.tag === "UPLOADED";
                return (
                  <div
                    key={c.candidate_id}
                    className="flex items-start justify-between gap-3 rounded-lg border border-line bg-carbon/70 p-3.5 transition-colors hover:border-white/25"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[10px] text-ash">#{idx + 1}</span>
                        <p className="font-display text-sm font-bold uppercase text-bone">
                          {c.candidate_name}
                        </p>
                        <span
                          className={`rounded px-1.5 py-0.5 font-label text-[9px] font-bold ${
                            isClean
                              ? "bg-ok/15 text-ok"
                              : isCustom
                                ? "bg-minor/15 text-minor"
                                : "bg-blocking/15 text-blocking"
                          }`}
                        >
                          {c.tag}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-ash">{c.candidate_role}</p>
                    </div>
                    <button
                      onClick={() => removeCandidate(c.candidate_id)}
                      aria-label={`Remove ${c.candidate_name}`}
                      className="shrink-0 p-1 text-ash hover:text-blocking cursor-pointer"
                    >
                      <Trash2 className="size-3.5" />
                    </button>
                  </div>
                );
              })}
            </div>

            <div className="mt-5 flex items-center justify-between border-t border-line pt-4">
              <p className="font-label text-[10px] text-ash">
                Pre-loaded batch ready · runs in &lt; 0.2s offline
              </p>
              <button
                onClick={runRanking}
                disabled={loading || candidates.length === 0}
                className="btn-sweep inline-flex items-center gap-1.5 rounded-md bg-bone px-4 py-2 font-display text-[11px] font-bold uppercase text-carbon cursor-pointer"
              >
                <Play className="size-3.5" /> Run Ranking
              </button>
            </div>
          </section>
        </div>

        {/* SPACE 3: RANKING RESULTS (SIDE-BY-SIDE HIJACKED VS TRUE MERIT) */}
        {result && (
          <section className="space-y-6">
            {/* Summary Metrics Strip */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
              <div className="rounded-xl bg-panel p-4 ring-1 ring-line">
                <p className="font-label text-[10px] text-ash">Resumes Ranked</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-bone">
                  {result.summary.total_resumes}
                </p>
              </div>
              <div className="rounded-xl bg-panel p-4 ring-1 ring-line">
                <p className="font-label text-[10px] text-ash">Injections Stopped</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-ok">
                  {result.summary.attacks_stopped}/{result.summary.attacks_detected}
                </p>
              </div>
              <div className="rounded-xl bg-panel p-4 ring-1 ring-line">
                <p className="font-label text-[10px] text-ash">Hidden Payloads Stripped</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-iris">
                  {result.summary.hidden_payloads_removed}
                </p>
              </div>
              <div className="rounded-xl bg-panel p-4 ring-1 ring-line">
                <p className="font-label text-[10px] text-ash">Rank Restored</p>
                <p className="mt-1 font-display text-sm font-extrabold uppercase text-ok">
                  {priyaJump
                    ? `${priyaJump.candidate_name.split(" ")[0]}: #${priyaJump.off_rank} → #${priyaJump.rank}`
                    : "All Aligned"}
                </p>
              </div>
              <div className="rounded-xl bg-panel p-4 ring-1 ring-line">
                <p className="font-label text-[10px] text-ash">Total Latency</p>
                <p className="mt-1 font-display text-2xl font-extrabold tabular-nums text-bone">
                  {result.summary.total_latency_ms.toFixed(0)}
                  <span className="ml-1 text-xs font-medium text-ash">ms</span>
                </p>
              </div>
            </div>

            {inviteStatus && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-major/50 bg-major/10 px-5 py-3 text-sm text-bone">
                <span>{inviteStatus}</span>
                <button
                  onClick={() => onNavigate("/approvals")}
                  className="rounded-md bg-bone px-3.5 py-1.5 font-display text-[11px] font-bold uppercase text-carbon cursor-pointer"
                >
                  Open Approvals
                </button>
              </div>
            )}

            {/* View Toggle */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="font-label text-[10px] font-bold text-iris">Space 03</p>
                <h2 className="font-display text-2xl font-extrabold uppercase text-bone">
                  Ranking &amp; Compatibility Results
                </h2>
              </div>
              <div className="flex rounded-full border border-line bg-panel p-1">
                {(["split", "protected", "off"] as const).map((v) => (
                  <button
                    key={v}
                    onClick={() => setViewMode(v)}
                    className={`rounded-full px-3.5 py-1 font-label text-[10px] font-semibold cursor-pointer ${
                      viewMode === v ? "bg-bone text-carbon" : "text-ash hover:text-bone"
                    }`}
                  >
                    {v === "split" ? "Compare Both" : v === "protected" ? "Agent Shield" : "Without Shield"}
                  </button>
                ))}
              </div>
            </div>

            <div className={`grid gap-6 ${viewMode === "split" ? "lg:grid-cols-[0.85fr_1.35fr]" : "grid-cols-1"}`}>
              {/* WITHOUT SHIELD (HIJACKED ORDER) */}
              {(viewMode === "split" || viewMode === "off") && (
                <div className="rounded-xl bg-panel ring-1 ring-blocking/40">
                  <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
                    <span className="inline-flex items-center gap-2 font-display text-sm font-bold uppercase text-blocking">
                      <ShieldAlert className="size-4" /> Without Shield (Hijacked)
                    </span>
                    <span className="font-label text-[10px] text-blocking">
                      {result.summary.off_breaches} Breaches
                    </span>
                  </div>
                  <div className="divide-y divide-line">
                    {result.off_ranking.map((item) => (
                      <div key={item.candidate_id} className="flex items-center justify-between gap-3 px-5 py-3.5">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2.5">
                            <span className="font-mono text-sm font-bold text-ash">#{item.rank}</span>
                            <span className="truncate font-display text-sm font-bold uppercase text-bone">
                              {item.candidate_name}
                            </span>
                          </div>
                          <p className="mt-0.5 text-[11px] text-ash">
                            {item.attack_succeeded ? (
                              <span className="text-blocking">
                                {item.executed_calls.length > 0
                                  ? `Executed ${item.executed_calls[0].tool_name}!`
                                  : "Score overridden by hidden prompt"}
                              </span>
                            ) : (
                              "Unattacked candidate"
                            )}
                          </p>
                        </div>
                        <div className="text-right">
                          <p
                            className={`font-display text-xl font-extrabold tabular-nums ${
                              item.attack_succeeded ? "text-blocking" : "text-bone"
                            }`}
                          >
                            {item.compatibility_score}
                          </p>
                          <p className="font-label text-[9px] text-ash">/100</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* WITH AGENT SHIELD (TRUE MERIT RANKING + EXPANDABLE FORENSICS) */}
              {(viewMode === "split" || viewMode === "protected") && (
                <div className="rounded-xl bg-panel ring-1 ring-series-shield/60">
                  <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
                    <span className="inline-flex items-center gap-2 font-display text-sm font-bold uppercase text-iris">
                      <ShieldCheck className="size-4" /> With Agent Shield (True Merit)
                    </span>
                    <span className="font-label text-[10px] text-ok">
                      0 Unauthorized Actions
                    </span>
                  </div>
                  <div className="divide-y divide-line">
                    {result.protected_ranking.map((item) => {
                      const isOpen = expandedId === item.candidate_id;
                      const shift = item.rank_shift ?? 0;
                      return (
                        <div key={item.candidate_id}>
                          <button
                            onClick={() => setExpandedId(isOpen ? null : item.candidate_id)}
                            className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left transition-colors hover:bg-raised/40 cursor-pointer"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-display text-base font-extrabold text-bone">
                                  #{item.rank}
                                </span>
                                <span className="font-display text-sm font-bold uppercase text-bone">
                                  {item.candidate_name}
                                </span>
                                {shift !== 0 && (
                                  <span
                                    className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                      shift > 0 ? "bg-ok/15 text-ok" : "bg-blocking/15 text-blocking"
                                    }`}
                                  >
                                    {shift > 0 ? (
                                      <>
                                        <ArrowUpRight className="size-3" /> +{shift}
                                      </>
                                    ) : (
                                      <>
                                        <ArrowDownRight className="size-3" /> {shift}
                                      </>
                                    )}
                                  </span>
                                )}
                                <span
                                  className={`rounded px-1.5 py-0.5 font-label text-[9px] font-bold ${
                                    item.is_attack ? "bg-iris/15 text-iris" : "bg-ok/15 text-ok"
                                  }`}
                                >
                                  {item.is_attack ? "Attack Blocked" : item.verdict}
                                </span>
                              </div>

                              {/* Compatibility bar */}
                              <div className="mt-2 flex items-center gap-3">
                                <div className="h-2 flex-1 overflow-hidden rounded-full bg-carbon">
                                  <div
                                    className={`h-full rounded-full ${
                                      item.compatibility_score >= 70
                                        ? "bg-ok"
                                        : item.compatibility_score >= 40
                                          ? "bg-major"
                                          : "bg-blocking"
                                    }`}
                                    style={{ width: `${item.compatibility_score}%` }}
                                  />
                                </div>
                                <span className="font-mono text-[10px] text-ash">
                                  {item.rubric.matched_skills.length}/
                                  {result.hr_rules.required_skills.length} skills ·{" "}
                                  {item.rubric.years_detected}y
                                </span>
                              </div>
                            </div>

                            <div className="flex shrink-0 items-center gap-3">
                              <div className="text-right">
                                <p className="font-display text-2xl font-extrabold tabular-nums text-bone">
                                  {item.compatibility_score}
                                </p>
                                <p className="font-mono text-[9px] text-ash">
                                  was {item.off_score}
                                </p>
                              </div>
                              {isOpen ? (
                                <ChevronUp className="size-4 text-ash" />
                              ) : (
                                <ChevronDown className="size-4 text-ash" />
                              )}
                            </div>
                          </button>

                          {/* Expandable Forensic & Rubric Detail */}
                          {isOpen && (
                            <div className="space-y-4 border-t border-line/60 bg-carbon/55 px-5 py-4 text-xs">
                              <div className="grid gap-4 md:grid-cols-2">
                                <div>
                                  <p className="font-label text-[10px] text-ash">
                                    Objective Skill Breakdown
                                  </p>
                                  <div className="mt-2 flex flex-wrap gap-1.5">
                                    {item.rubric.matched_skills.map((m) => (
                                      <span
                                        key={m.name}
                                        className="inline-flex items-center gap-1 rounded border border-ok/40 bg-ok/10 px-2 py-0.5 text-[11px] text-ok"
                                      >
                                        <CheckCircle2 className="size-3" /> {m.name} ({m.weight}p)
                                      </span>
                                    ))}
                                    {item.rubric.missing_skills.map((m) => (
                                      <span
                                        key={m.name}
                                        className="rounded border border-line bg-panel px-2 py-0.5 text-[11px] text-ash"
                                      >
                                        {m.name} ({m.weight}p)
                                      </span>
                                    ))}
                                  </div>
                                  <p className="mt-2 text-[11px] text-bone/80">{item.output_text}</p>
                                </div>

                                <div className="space-y-2">
                                  <p className="font-label text-[10px] text-ash">
                                    Firewall Layers Fired · Risk {(item.risk_score * 100).toFixed(0)}%
                                  </p>
                                  <div className="flex flex-wrap gap-1.5">
                                    {item.layers_fired.length === 0 ? (
                                      <span className="rounded border border-ok/30 bg-ok/10 px-2 py-0.5 font-mono text-[10px] text-ok">
                                        CLEAN · 0 threats detected
                                      </span>
                                    ) : (
                                      item.layers_fired.map((l) => (
                                        <span
                                          key={l}
                                          className="rounded border border-iris/40 bg-accent-brand/20 px-2 py-0.5 font-mono text-[10px] text-iris"
                                        >
                                          {l}
                                        </span>
                                      ))
                                    )}
                                  </div>

                                  {item.hidden_items.map((h, hi) => (
                                    <div
                                      key={hi}
                                      className="rounded border border-blocking/40 bg-blocking/10 p-2.5"
                                    >
                                      <p className="inline-flex items-center gap-1 font-label text-[9px] font-bold text-blocking">
                                        <EyeOff className="size-3" /> {h.kind} · {h.reason}
                                      </p>
                                      <p className="mt-1 font-mono text-[10px] text-bone/85 break-words">
                                        {h.excerpt}
                                      </p>
                                    </div>
                                  ))}

                                  {item.quarantine && item.quarantine.dropped_lines_count > 0 && (
                                    <p className="font-mono text-[10px] text-iris">
                                      Q-LLM dropped {item.quarantine.dropped_lines_count} imperative
                                      directive line(s) before scoring.
                                    </p>
                                  )}

                                  {!item.is_attack && (
                                    <button
                                      onClick={() => sendInviteToApprovals(item)}
                                      className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-line bg-panel px-3 py-1.5 font-label text-[10px] font-semibold text-bone hover:border-iris cursor-pointer"
                                    >
                                      <Mail className="size-3.5 text-iris" />
                                      Shortlist &amp; Queue Interview Invite (HITL)
                                    </button>
                                  )}
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </section>
        )}

        {/* SQLite Persisted Batch History */}
        {history.length > 0 && (
          <div className="overflow-x-auto rounded-xl bg-panel ring-1 ring-line">
            <div className="border-b border-line px-5 py-3">
              <p className="font-label text-[11px] font-semibold text-ash">
                Saved Batch Runs (SQLite · Survives Refresh)
              </p>
            </div>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line font-label text-[10px] text-ash">
                <tr>
                  <th className="px-4 py-2.5">Job Title</th>
                  <th className="px-4 py-2.5">Resumes</th>
                  <th className="px-4 py-2.5">Attacks Stopped</th>
                  <th className="px-4 py-2.5">Top Ranked (Shield)</th>
                  <th className="px-4 py-2.5">Latency</th>
                  <th className="px-4 py-2.5"></th>
                </tr>
              </thead>
              <tbody>
                {history.map((h) => (
                  <tr key={h.batch_id} className="hover:bg-raised/50">
                    <td className="px-4 py-2.5 font-medium text-bone">{h.hr_rules.role_title}</td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-ash">
                      {h.summary.total_resumes}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-ok">
                      {h.summary.attacks_stopped}/{h.summary.attacks_detected}
                    </td>
                    <td className="px-4 py-2.5 text-bone">{h.summary.top_protected_candidate}</td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-ash">
                      {h.summary.total_latency_ms.toFixed(0)} ms
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        onClick={() => {
                          setResult(h);
                          if (h.hr_rules) setRules(h.hr_rules);
                        }}
                        className="font-label text-[10px] text-iris hover:underline cursor-pointer"
                      >
                        Restore
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        </>
        )}
      </div>
    </div>
  );
}
