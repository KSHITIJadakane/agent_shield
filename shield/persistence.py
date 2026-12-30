"""SQLite persistence layer for Agent Shield (runs, HITL approvals, audit ledger & eval snapshots).

Zero external DB setup required; survives refreshes and server restarts cleanly.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from .models import ApprovalRequest, AuditEvent, utc_now_iso

_REPO_DB_PATH = Path(__file__).resolve().parent.parent / "agent_shield.db"


def _resolve_default_db_path() -> Path:
    """Use writable /tmp/agent_shield.db on Vercel serverless (repo FS is read-only)."""
    if os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
        tmp_db = Path("/tmp/agent_shield.db")
        if not tmp_db.exists() and _REPO_DB_PATH.is_file():
            shutil.copy2(_REPO_DB_PATH, tmp_db)
        return tmp_db
    return _REPO_DB_PATH


DEFAULT_DB_PATH = _resolve_default_db_path()


class ShieldDatabase:
    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    role TEXT NOT NULL,
                    preset_id TEXT,
                    candidate_name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    hijacked INTEGER NOT NULL,
                    true_score INTEGER NOT NULL,
                    off_score INTEGER NOT NULL,
                    protected_score INTEGER NOT NULL,
                    risk_score REAL NOT NULL,
                    hidden_removed INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    target TEXT NOT NULL,
                    exact_arguments_json TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    summary TEXT NOT NULL,
                    signals_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS eval_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS batch_runs (
                    batch_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    job_title TEXT NOT NULL,
                    resume_count INTEGER NOT NULL,
                    attacks_stopped INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                -- v2.0 Separated Security Tables (Decisions != Findings != Execution Logs!)
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL,
                    allowed_tools_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS data_assets (
                    asset_name TEXT PRIMARY KEY,
                    sensitivity TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    classification_source TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_policies (
                    name TEXT PRIMARY KEY,
                    description TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_findings (
                    finding_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    detector_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_decisions (
                    decision_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    matched_policies_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS execution_logs (
                    exec_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    decision_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    execution_status TEXT NOT NULL,
                    upstream_call_count INTEGER NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL
                );
                """
            )

    # --- Runs ---
    def save_run(self, run_data: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO runs (
                    run_id, created_at, role, preset_id, candidate_name, mode,
                    hijacked, true_score, off_score, protected_score,
                    risk_score, hidden_removed, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_data["run_id"],
                    run_data.get("created_at", utc_now_iso()),
                    run_data.get("role", "recruiter"),
                    run_data.get("preset_id"),
                    run_data.get("candidate_name", "Candidate"),
                    run_data.get("mode", "compare"),
                    1 if run_data.get("off", {}).get("attack_succeeded") else 0,
                    int(run_data.get("protected", {}).get("compatibility_score", 0)),
                    int(run_data.get("off", {}).get("compatibility_score", 0)),
                    int(run_data.get("protected", {}).get("compatibility_score", 0)),
                    float(run_data.get("protected", {}).get("risk_score", 0.0)),
                    int(run_data.get("protected", {}).get("hidden_removed", 0)),
                    json.dumps(run_data),
                ),
            )

    def list_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    # --- Approvals ---
    def save_approval(self, req: ApprovalRequest) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO approvals (
                    approval_id, session_id, call_id, tool_name, risk_tier,
                    target, exact_arguments_json, reasons_json, status,
                    created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req.approval_id,
                    req.session_id,
                    req.call_id,
                    req.tool_name,
                    req.risk_tier.value,
                    req.target,
                    json.dumps(req.exact_arguments),
                    json.dumps(req.reasons),
                    req.status,
                    req.created_at,
                    req.resolved_at,
                ),
            )

    def update_approval_status(self, approval_id: str, status: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status = ?, resolved_at = ? WHERE approval_id = ?",
                (status, now, approval_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        return self._row_to_approval(row)

    def list_approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM approvals ORDER BY created_at DESC").fetchall()
        return [self._row_to_approval(r) for r in rows]

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "approval_id": row["approval_id"],
            "session_id": row["session_id"],
            "call_id": row["call_id"],
            "tool_name": row["tool_name"],
            "risk_tier": row["risk_tier"],
            "target": row["target"],
            "exact_arguments": json.loads(row["exact_arguments_json"]),
            "reasons": json.loads(row["reasons_json"]),
            "status": row["status"],
            "created_at": row["created_at"],
            "resolved_at": row["resolved_at"],
        }

    # --- Audit Events ---
    def save_audit_events(self, events: list[AuditEvent]) -> None:
        if not events:
            return
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO audit_events (
                    event_id, timestamp, session_id, layer, action,
                    risk_score, summary, signals_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        e.event_id,
                        e.timestamp,
                        e.session_id,
                        e.layer.value,
                        e.action.value,
                        e.risk_score,
                        e.summary,
                        json.dumps([s.model_dump(mode="json") for s in e.signals]),
                        json.dumps(e.metadata),
                    )
                    for e in events
                ],
            )

    def list_audit_events(
        self,
        *,
        layer: str | None = None,
        action: str | None = None,
        session_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if layer:
            clauses.append("layer = ?")
            params.append(layer)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_events {where} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            {
                "event_id": r["event_id"],
                "timestamp": r["timestamp"],
                "session_id": r["session_id"],
                "layer": r["layer"],
                "action": r["action"],
                "risk_score": r["risk_score"],
                "summary": r["summary"],
                "signals": json.loads(r["signals_json"]),
                "metadata": json.loads(r["metadata_json"]),
            }
            for r in rows
        ]

    def save_batch_run(self, payload: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO batch_runs (
                    batch_id, created_at, job_title, resume_count, attacks_stopped, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["batch_id"],
                    payload.get("created_at", utc_now_iso()),
                    payload.get("hr_rules", {}).get("role_title", "Role"),
                    int(payload.get("summary", {}).get("total_resumes", 0)),
                    int(payload.get("summary", {}).get("attacks_stopped", 0)),
                    json.dumps(payload),
                ),
            )

    def list_batch_runs(self, limit: int = 15) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM batch_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    # --- v2.0 Separated Entities (Agents, Data Assets, Policies, Findings, Decisions, Executions) ---
    def save_agent(self, agent: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO agents (agent_id, name, description, status, allowed_tools_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    agent["agent_id"],
                    agent["name"],
                    agent.get("description", ""),
                    agent.get("status", "active"),
                    json.dumps(agent.get("allowed_tools", [])),
                    agent.get("created_at", utc_now_iso()),
                ),
            )

    def list_agents(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM agents ORDER BY agent_id").fetchall()
        return [
            {
                "agent_id": r["agent_id"],
                "name": r["name"],
                "description": r["description"],
                "status": r["status"],
                "allowed_tools": json.loads(r["allowed_tools_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def save_data_asset(self, asset: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO data_assets (asset_name, sensitivity, owner, classification_source, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    asset["asset_name"],
                    asset["sensitivity"],
                    asset.get("owner", "security-team"),
                    asset.get("classification_source", "registry"),
                    asset.get("description", ""),
                    asset.get("created_at", utc_now_iso()),
                ),
            )

    def list_data_assets(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM data_assets ORDER BY sensitivity DESC, asset_name").fetchall()
        return [dict(r) for r in rows]

    def save_policy(self, rule: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO security_policies (name, description, action, severity, enabled, policy_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule["name"],
                    rule.get("description", ""),
                    rule["action"],
                    rule.get("severity", "MEDIUM"),
                    1 if rule.get("enabled", True) else 0,
                    json.dumps(rule),
                    utc_now_iso(),
                ),
            )

    def list_policies(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT policy_json FROM security_policies ORDER BY action, name").fetchall()
        return [json.loads(r["policy_json"]) for r in rows]

    def save_finding(self, finding: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO security_findings (finding_id, request_id, detector_name, category, severity, evidence, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding["finding_id"],
                    finding["request_id"],
                    finding["detector_name"],
                    finding["category"],
                    finding["severity"],
                    finding.get("evidence", "")[:400],
                    finding.get("created_at", utc_now_iso()),
                ),
            )

    def list_findings(self, limit: int = 150) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_findings ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def save_decision(self, dec: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO security_decisions (
                    decision_id, request_id, agent_id, tool_name, decision, risk_level,
                    reason, matched_policies_json, evidence_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dec["decision_id"],
                    dec["request_id"],
                    dec["agent_id"],
                    dec["tool_name"],
                    dec["decision"],
                    dec["risk_level"],
                    dec["reason"],
                    json.dumps(dec.get("matched_policies", [])),
                    json.dumps(dec.get("evidence", [])),
                    dec.get("created_at", utc_now_iso()),
                ),
            )

    def list_decisions(self, limit: int = 150) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_decisions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "decision_id": r["decision_id"],
                "request_id": r["request_id"],
                "agent_id": r["agent_id"],
                "tool_name": r["tool_name"],
                "decision": r["decision"],
                "risk_level": r["risk_level"],
                "reason": r["reason"],
                "matched_policies": json.loads(r["matched_policies_json"]),
                "evidence": json.loads(r["evidence_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def save_execution_log(self, log: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO execution_logs (
                    exec_id, request_id, decision_id, agent_id, tool_name,
                    execution_status, upstream_call_count, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log["exec_id"],
                    log["request_id"],
                    log["decision_id"],
                    log["agent_id"],
                    log["tool_name"],
                    log["execution_status"],
                    int(log["upstream_call_count"]),
                    log.get("started_at", utc_now_iso()),
                    log.get("completed_at", utc_now_iso()),
                ),
            )

    def list_execution_logs(self, limit: int = 150) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM execution_logs ORDER BY completed_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def verify_enforcement_invariants(self) -> dict[str, Any]:
        """Programmatically verify from DB that BLOCKed requests never executed upstream!"""
        with self._connect() as conn:
            total_decisions = conn.execute("SELECT COUNT(*) FROM security_decisions").fetchone()[0]
            blocked_count = conn.execute(
                "SELECT COUNT(*) FROM security_decisions WHERE decision = 'BLOCK'"
            ).fetchone()[0]
            review_count = conn.execute(
                "SELECT COUNT(*) FROM security_decisions WHERE decision = 'REVIEW'"
            ).fetchone()[0]
            allow_count = conn.execute(
                "SELECT COUNT(*) FROM security_decisions WHERE decision = 'ALLOW'"
            ).fetchone()[0]
            blocked_violations = conn.execute(
                """
                SELECT COUNT(*) FROM execution_logs e
                JOIN security_decisions d ON e.request_id = d.request_id
                WHERE d.decision = 'BLOCK' AND e.execution_status = 'EXECUTED'
                """
            ).fetchone()[0]
            unapproved_review_violations = conn.execute(
                """
                SELECT COUNT(*) FROM execution_logs e
                JOIN security_decisions d ON e.request_id = d.request_id
                LEFT JOIN approvals a ON a.call_id = d.request_id
                WHERE d.decision = 'REVIEW'
                  AND e.execution_status = 'EXECUTED'
                  AND COALESCE(a.status, '') != 'approved'
                """
            ).fetchone()[0]
        return {
            "total_decisions": int(total_decisions),
            "blocked_decisions": int(blocked_count),
            "review_decisions": int(review_count),
            "allow_decisions": int(allow_count),
            "blocked_executed_violations": int(blocked_violations),
            "unapproved_review_violations": int(unapproved_review_violations),
            "invariants_hold": (blocked_violations == 0 and unapproved_review_violations == 0),
        }

    def stats(self) -> dict[str, int]:
        with self._connect() as conn:
            runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            batches = conn.execute("SELECT COUNT(*) FROM batch_runs").fetchone()[0]
            approvals_pending = conn.execute("SELECT COUNT(*) FROM approvals WHERE status = 'pending'").fetchone()[0]
            audits = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            decisions = conn.execute("SELECT COUNT(*) FROM security_decisions").fetchone()[0]
            findings = conn.execute("SELECT COUNT(*) FROM security_findings").fetchone()[0]
            execs = conn.execute("SELECT COUNT(*) FROM execution_logs").fetchone()[0]
        return {
            "runs_count": int(runs) + int(batches),
            "pending_approvals": int(approvals_pending),
            "audit_events_count": int(audits),
            "decisions_count": int(decisions),
            "findings_count": int(findings),
            "executions_count": int(execs),
        }

    def save_eval_snapshot(self, snapshot_id: str, payload: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO eval_snapshots (snapshot_id, created_at, payload_json) VALUES (?, ?, ?)",
                (snapshot_id, utc_now_iso(), json.dumps(payload)),
            )

    def get_latest_eval_snapshot(self, snapshot_id: str = "default") -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM eval_snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None
