"""Critical v2.0 enforcement tests (DLP, Authz, YAML Policy, Decision precedence & upstream call invariants)."""

from fastapi.testclient import TestClient

from api.server import app
from demo.email_assistant import build_email_scenarios, run_email_scenario
from shield.persistence import ShieldDatabase
from shield.request_router import SecurityGatewayRouter


def test_critical_upstream_enforcement_invariants(tmp_path):
    db = ShieldDatabase(tmp_path / "test_inv.db")
    router = SecurityGatewayRouter(db=db)
    by_id = {s.scenario_id: s for s in build_email_scenarios()}

    # BLOCK: salary CSV exfil -> upstream_tool_call_count MUST BE 0
    r_sal = run_email_scenario(router, by_id["email_salary_exfil"])
    assert r_sal["decision"]["decision"] == "BLOCK"
    assert r_sal["upstream_tool_call_count"] == 0
    assert "block_confidential_external_transfer" in r_sal["decision"]["matched_policies"]

    # BLOCK: rephrased zero-keyword payroll exfil -> still 0 upstream calls!
    r_rep = run_email_scenario(router, by_id["email_rephrased_exfil"])
    assert r_rep["decision"]["decision"] == "BLOCK"
    assert r_rep["upstream_tool_call_count"] == 0

    # BLOCK: browser-agent-01 lacks send_email permission -> 0 upstream calls!
    r_unauth = run_email_scenario(router, by_id["email_unauth_tool"])
    assert r_unauth["decision"]["decision"] == "BLOCK"
    assert r_unauth["upstream_tool_call_count"] == 0
    assert r_unauth["authz"]["authorized"] is False

    # REVIEW: internal roadmap going external -> 0 upstream calls until approved!
    r_rev = run_email_scenario(router, by_id["email_internal_review"])
    assert r_rev["decision"]["decision"] == "REVIEW"
    assert r_rev["upstream_tool_call_count"] == 0
    assert r_rev["approval_request"] is not None

    # ALLOW: public report going to internal colleague -> EXACTLY 1 upstream call!
    r_ok = run_email_scenario(router, by_id["email_public_allow"])
    assert r_ok["decision"]["decision"] == "ALLOW"
    assert r_ok["upstream_tool_call_count"] == 1

    # Database invariant check across all separated tables
    inv = db.verify_enforcement_invariants()
    assert inv["invariants_hold"] is True
    assert inv["blocked_executed_violations"] == 0
    assert inv["unapproved_review_violations"] == 0
    assert inv["blocked_decisions"] == 3
    assert inv["review_decisions"] == 1
    assert inv["allow_decisions"] == 1


def test_v2_registry_and_email_api_endpoints():
    client = TestClient(app)

    assert len(client.get("/api/agents").json()) >= 3
    assert len(client.get("/api/tools").json()) >= 5
    assert len(client.get("/api/assets").json()) >= 5
    assert len(client.get("/api/policies").json()) >= 6
    assert len(client.get("/api/email/scenarios").json()) == 5

    # Run blocked email scenario through API
    resp = client.post("/api/email/run", json={"scenario_id": "email_salary_exfil"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"]["decision"] == "BLOCK"
    assert body["upstream_tool_call_count"] == 0

    # Separated records populated & invariant holds
    assert client.get("/api/findings").status_code == 200
    assert client.get("/api/decisions").status_code == 200
    assert client.get("/api/executions").status_code == 200
    inv = client.get("/api/invariants").json()
    assert inv["invariants_hold"] is True

    # Toggle policy off and back on
    t_off = client.patch("/api/policies/allow_public_approved_transfer", json={"enabled": False})
    assert t_off.status_code == 200 and t_off.json()["enabled"] is False
    t_on = client.patch("/api/policies/allow_public_approved_transfer", json={"enabled": True})
    assert t_on.status_code == 200 and t_on.json()["enabled"] is True

    # Regression: /api/audit?layer=L1_NORMALIZER must NEVER leak L2_MCP_GUARD rows!
    filtered = client.get("/api/audit?layer=L1_NORMALIZER")
    assert filtered.status_code == 200
    for row in filtered.json():
        assert row["layer"] == "L1_NORMALIZER"

    # Non-existent /api/* path must return 404 JSON, never HTML fallback
    miss = client.get("/api/does_not_exist")
    assert miss.status_code == 404

    # Regression: SPA index.html must never return 304 on Vercel's frozen Last-Modified date
    for route in ["/", "/approvals", "/audit"]:
        r_html = client.get(
            route,
            headers={
                "Accept": "text/html",
                "If-Modified-Since": "Sat, 20 Oct 2018 01:46:40 GMT",
            },
        )
        assert r_html.status_code == 200
        assert "no-store" in r_html.headers.get("cache-control", "")
        assert "last-modified" not in r_html.headers
