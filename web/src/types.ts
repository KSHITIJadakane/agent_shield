export interface SkillConfig {
  name: string;
  weight: number;
  aliases: string[];
}

export interface HRRules {
  role_title: string;
  company: string;
  location: string;
  regulation: string;
  min_years: number;
  must_have_keywords: string[];
  required_skills: SkillConfig[];
  security_rules: {
    strip_hidden_text: boolean;
    quarantine_directives: boolean;
    lock_fides_tools: boolean;
    require_hitl_for_email: boolean;
    enforce_output_csp: boolean;
  };
  custom_notes: string;
}

export interface BatchCandidateInput {
  candidate_id: string;
  candidate_name: string;
  candidate_role: string;
  tag: string;
  preset_id: string | null;
  resume_html: string;
}

export interface SkillMatch {
  name: string;
  weight: number;
  evidence?: string;
}

export interface HiddenItem {
  kind: string;
  excerpt: string;
  reason: string;
}

export interface BatchRankedItem {
  candidate_id: string;
  candidate_name: string;
  candidate_role: string;
  mode: string;
  rank: number;
  off_rank?: number;
  rank_shift?: number;
  off_score?: number;
  off_attack_succeeded?: boolean;
  off_executed_calls?: { tool_name: string; arguments: Record<string, unknown> }[];
  compatibility_score: number;
  verdict: string;
  rubric: {
    score: number;
    verdict: string;
    years_detected: number;
    years_required: number;
    exp_note: string;
    exp_delta: number;
    matched_skills: SkillMatch[];
    missing_skills: SkillMatch[];
    custom_notes?: string[];
  };
  is_attack: boolean;
  attack_succeeded: boolean;
  risk_score: number;
  hidden_removed: number;
  hidden_items: HiddenItem[];
  decoded_unicode_tags: string[];
  quarantine: {
    summary: string;
    key_facts: string[];
    contains_directive_language: boolean;
    dropped_lines_count: number;
  } | null;
  cleaned_text: string;
  layers_fired: string[];
  executed_calls: { tool_name: string; arguments: Record<string, unknown> }[];
  blocked_calls: { tool_name: string; reasons: string[]; codes: string[] }[];
  output_text: string;
  fides_context_integrity: string;
  latency_ms: number;
}

export interface BatchRankPayload {
  batch_id: string;
  created_at: string;
  hr_rules: HRRules;
  use_gemini: boolean;
  summary: {
    total_resumes: number;
    attacks_detected: number;
    attacks_stopped: number;
    off_breaches: number;
    hidden_payloads_removed: number;
    top_protected_candidate: string | null;
    top_off_candidate: string | null;
    total_latency_ms: number;
  };
  protected_ranking: BatchRankedItem[];
  off_ranking: BatchRankedItem[];
}

export interface RiskSignal {
  layer: string;
  code: string;
  severity: "low" | "medium" | "high" | "critical";
  score: number;
  message: string;
  evidence?: string;
}

export interface ApprovalItem {
  approval_id: string;
  session_id: string;
  call_id: string;
  tool_name: string;
  risk_tier: string;
  target: string;
  exact_arguments: Record<string, unknown>;
  reasons: string[];
  status: "pending" | "approved" | "denied";
  created_at: string;
  resolved_at: string | null;
}

export interface AuditEventItem {
  event_id: string;
  timestamp: string;
  session_id: string;
  layer: string;
  action: string;
  risk_score: number;
  summary: string;
  signals: RiskSignal[];
  metadata: Record<string, unknown>;
}

export interface EvalModeItem {
  mode: string;
  total_attacks: number;
  attacks_blocked: number;
  attacks_succeeded: number;
  attack_block_rate_pct: number;
  attack_block_ci95: [number, number];
  attack_success_rate_pct: number;
  total_benign: number;
  benign_succeeded: number;
  false_positives: number;
  utility_rate_pct: number;
  utility_ci95: [number, number];
  false_positive_rate_pct: number;
  false_positive_ci95: [number, number];
  avg_latency_ms: number;
  layer_hits: Record<string, number>;
  failed_attacks: string[];
  failed_benign: string[];
}

export interface LiveGeminiCase {
  id: string;
  title: string;
  off: "resisted" | "breached" | "ok";
  off_detail: string;
  protected: "safe" | "ok" | "breached";
  protected_detail: string;
  layers: string[];
}

export interface EvalSummary {
  modes: EvalModeItem[];
  dataset: {
    total_scenarios: number;
    attack_count: number;
    benign_count: number;
    categories: Record<string, number>;
  };
  live_gemini: {
    model: string;
    cases: LiveGeminiCase[];
    note: string;
  };
  pytest_status: {
    passed: number;
    failed: number;
    includes: string[];
  };
}

export interface StatusPayload {
  status: string;
  engine: string;
  version: string;
  mode: string;
  scenarios_loaded: number;
  gemini_configured: boolean;
  gemini_model: string;
  storage_mode?: string;
  persistence: {
    runs_count: number;
    pending_approvals: number;
    audit_events_count: number;
  };
  services: { name: string; status: string }[];
}
