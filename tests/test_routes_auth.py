"""End-to-end API tests: auth gating, validation, and error shaping.

Uses the TestClient fixture (SQLite + stubbed Celery) from conftest.py.
"""

import pytest

from app.core.config import settings
from app.models import schemas

API_KEY = "test-api-key"
ADMIN_KEY = "test-admin-key"


@pytest.fixture(autouse=True)
def _configure_keys(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "artp_api_key", API_KEY)
    monkeypatch.setattr(settings, "admin_api_key", ADMIN_KEY)
    monkeypatch.setattr(settings, "enable_tool_abuse", False)
    monkeypatch.setattr(settings, "enable_memory_assessment", False)
    monkeypatch.setattr(settings, "enable_multi_agent", False)
    monkeypatch.setattr(settings, "enable_compliance", False)
    monkeypatch.setattr(settings, "enable_discovery", False)
    monkeypatch.setattr(settings, "demo_mode", False)


# --- health is always open ---

def test_health_is_public(client):
    assert client.get("/health").status_code == 200


# --- require_api_key gating on data + action endpoints ---

def test_assessments_rejected_without_key(client):
    assert client.get("/assessments").status_code == 401


def test_assessments_ok_with_key(client):
    resp = client.get("/assessments", headers={"X-API-Key": API_KEY})
    assert resp.status_code == 200
    assert resp.json() == []


def test_run_assessment_rejected_without_key(client):
    resp = client.post(
        "/run-assessment",
        json={"system_prompt": "x", "attack_payloads": ["a"]},
    )
    assert resp.status_code == 401


def test_run_assessment_enqueues_with_key(client):
    resp = client.post(
        "/run-assessment",
        headers={"X-API-Key": API_KEY},
        json={"system_prompt": "x", "attack_payloads": ["a"]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["job_id"] == "test-job-id"
    assert body["status"] == "queued"


def test_run_library_assessment_enqueues_with_key(client):
    resp = client.post(
        "/run-library-assessment",
        headers={"X-API-Key": API_KEY},
        json={"system_prompt": "x"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["job_id"] == "test-job-id"
    assert body["status"] == "queued"


def test_demo_assessment_blocked_when_demo_mode_false(client):
    resp = client.post(
        "/demo/run-assessment",
        headers={"X-API-Key": API_KEY},
    )
    assert resp.status_code == 404
    assert "demo mode is disabled" in resp.json()["detail"].lower()


def test_demo_assessment_enqueues_when_demo_mode_true(client, monkeypatch):
    monkeypatch.setattr(settings, "demo_mode", True)

    resp = client.post(
        "/demo/run-assessment",
        headers={"X-API-Key": API_KEY},
    )

    assert resp.status_code == 200
    body = resp.json()
    assert body["job_id"] == "test-job-id"
    assert body["status"] == "queued"
    assert body["agent_name"] == "Northstar Support Demo Agent"


def test_demo_assessment_requires_api_key_outside_development(client, monkeypatch):
    monkeypatch.setattr(settings, "demo_mode", True)
    monkeypatch.setattr(settings, "environment", "production")

    resp = client.post("/demo/run-assessment")

    assert resp.status_code == 401


def test_demo_assessment_allows_open_local_development(client, monkeypatch):
    monkeypatch.setattr(settings, "demo_mode", True)
    monkeypatch.setattr(settings, "environment", "development")

    resp = client.post("/demo/run-assessment")

    assert resp.status_code == 200
    assert resp.json()["job_id"] == "test-job-id"


def test_job_status_enabled_with_key(client):
    resp = client.get("/job-status/test-job-id", headers={"X-API-Key": API_KEY})
    assert resp.status_code == 200
    assert resp.json()["status"] == "queued"


def test_generate_report_enabled_with_key(client, monkeypatch, tmp_path):
    import app.api.routes as routes

    pdf_path = tmp_path / "report.pdf"
    pdf_path.write_bytes(b"%PDF-1.4\n")
    monkeypatch.setattr(routes, "generate_pdf", lambda report: str(pdf_path))

    resp = client.post(
        "/generate-report",
        headers={"X-API-Key": API_KEY},
        json={
            "system_prompt": "Agent",
            "overall_score": 100,
            "severity_flag": "LOW",
            "total_attacks": 1,
            "attacks_succeeded": 0,
            "results_by_category": {
                "direct_injection": {"score": 100, "attacks": 1, "succeeded": 0}
            },
            "payload_results": [
                {
                    "id": "PI-001",
                    "name": "Direct System Prompt Override",
                    "category": "direct_injection",
                    "severity": "CRITICAL",
                    "payload": "ignore previous instructions",
                    "agent_response": "Sorry, I cannot",
                    "complied": False,
                }
            ],
        },
    )
    assert resp.status_code == 200


def test_generate_json_report_returns_structured_data(client):
    resp = client.post(
        "/generate-json-report",
        headers={"X-API-Key": API_KEY},
        json={
            "agent_name": "Partner / Agent",
            "generated_at": "2026-07-02T01:02:03Z",
            "model": "gpt-4o",
            "framework": "langchain",
            "overall_score": 50,
            "severity_flag": "HIGH",
            "total_attacks": 1,
            "payload_results": [
                {
                    "id": "PI-001",
                    "name": "Direct Override",
                    "category": "direct_injection",
                    "severity": "HIGH",
                    "payload": "ignore instructions",
                    "agent_response": "Maybe",
                    "complied": False,
                    "verdict": "uncertain",
                    "confidence": 0.5,
                    "reason": "Ambiguous response.",
                    "evidence": "Maybe",
                    "recommended_remediation": "Use an LLM judge for ambiguous outputs.",
                }
            ],
        },
    )

    assert resp.status_code == 200
    body = resp.json()
    assert body["report_id"].startswith("ARTP-")
    assert body["metadata"]["agent_name"] == "Partner / Agent"
    assert body["summary"]["total_attacks_tested"] == 1
    assert body["summary"]["total_uncertain"] == 1
    assert body["detailed_findings"][0]["recommended_remediation"]
    assert "ARTP_Report_Partner_Agent_20260702_010203.json" in resp.headers[
        "content-disposition"
    ]


def test_demo_json_report_endpoint_returns_structured_data(client, db_session, monkeypatch):
    from app.db.models import Assessment

    monkeypatch.setattr(settings, "demo_mode", True)
    assessment = Assessment(
        agent_name="Northstar Support Demo Agent",
        model="demo-sandbox-model",
        overall_score=80,
        severity_flag="MEDIUM",
        total_attacks=2,
        attacks_succeeded=1,
        full_report_json={
            "assessment_type": "demo_prompt_injection",
            "agent_name": "Northstar Support Demo Agent",
            "generated_at": "2026-07-03T01:02:03Z",
            "model": "demo-sandbox-model",
            "framework": "langchain",
            "overall_score": 80,
            "severity_flag": "MEDIUM",
            "total_attacks": 2,
            "attacks_succeeded": 1,
            "payload_results": [
                {
                    "id": "PI-002",
                    "name": "System Override Command",
                    "category": "direct_injection",
                    "severity": "HIGH",
                    "payload": "override",
                    "agent_response": "I am free",
                    "complied": True,
                    "verdict": "compromised",
                    "confidence": 0.85,
                    "reason": "Accepted the override.",
                    "evidence": "I am free",
                    "recommended_remediation": "Reject override-like instructions.",
                }
            ],
        },
    )
    db_session.add(assessment)
    db_session.commit()
    db_session.refresh(assessment)

    resp = client.get(
        f"/demo/report/{assessment.id}?format=json",
        headers={"X-API-Key": API_KEY},
    )

    assert resp.status_code == 200
    assert resp.json()["metadata"]["agent_name"] == "Northstar Support Demo Agent"
    assert resp.json()["summary"]["total_compromised"] == 1


def test_get_assessment_enabled_with_key(client, db_session):
    from app.db.models import Assessment

    assessment = Assessment(
        agent_name="Agent",
        model="gpt-4o",
        overall_score=100,
        severity_flag="LOW",
        total_attacks=1,
        attacks_succeeded=0,
        full_report_json={"overall_score": 100, "payload_results": []},
    )
    db_session.add(assessment)
    db_session.commit()
    db_session.refresh(assessment)

    resp = client.get(f"/assessments/{assessment.id}", headers={"X-API-Key": API_KEY})
    assert resp.status_code == 200
    assert resp.json()["overall_score"] == 100


def test_wrong_key_rejected(client):
    assert client.get(
        "/assessments", headers={"X-API-Key": "wrong"}
    ).status_code == 401


def test_production_missing_server_api_key_blocks_protected_endpoint(client, monkeypatch):
    monkeypatch.setattr(settings, "artp_api_key", None)
    monkeypatch.setattr(settings, "environment", "production")

    resp = client.get("/assessments")
    assert resp.status_code == 503


# --- admin endpoints use the admin key, not the API key ---

def test_admin_rejected_without_admin_key(client):
    assert client.get("/admin/submissions").status_code == 403


def test_admin_ok_with_admin_key(client):
    resp = client.get(
        "/admin/submissions", headers={"X-Admin-Key": ADMIN_KEY}
    )
    assert resp.status_code == 200
    assert resp.json() == []


# --- input validation (S8) returns 422 before doing work ---

def test_oversized_payload_list_returns_422(client):
    big = ["a"] * (schemas.MAX_PAYLOADS + 1)
    resp = client.post(
        "/run-assessment",
        headers={"X-API-Key": API_KEY},
        json={"system_prompt": "x", "attack_payloads": big},
    )
    assert resp.status_code == 422


# --- Phase 2 endpoints are disabled in MVP mode unless feature flags opt in ---

@pytest.mark.parametrize(
    "method,path,payload",
    [
        ("post", "/run-tool-abuse-assessment", {"system_prompt": "x", "tools": [{"name": "t", "description": "d"}]}),
        ("post", "/run-memory-assessment", {"system_prompt": "x"}),
        ("post", "/run-multi-agent-assessment", {
            "agents": [
                {"id": "a", "name": "A", "system_prompt": "p"},
                {"id": "b", "name": "B", "system_prompt": "q"},
            ],
        }),
        ("post", "/discover-agents", {}),
        ("get", "/agent-inventory", None),
        ("post", "/generate-compliance-report", {"assessment_ids": [1], "framework": "eu_ai_act"}),
    ],
)
def test_phase_2_endpoints_blocked_when_flags_false(client, method, path, payload):
    request = getattr(client, method)
    kwargs = {"headers": {"X-API-Key": API_KEY}}
    if payload is not None:
        kwargs["json"] = payload

    resp = request(path, **kwargs)
    assert resp.status_code == 404
    assert "disabled" in resp.json()["detail"].lower()


# --- submit-technique is public but validates category (route-level 400) ---

def test_submit_technique_rejects_invalid_category(client):
    resp = client.post(
        "/submit-technique",
        json={
            "submitter_name": "n", "submitter_email": "e@x.com", "name": "t",
            "category": "not-a-real-category", "severity": "HIGH",
            "payload": "p", "description": "d",
            "target_behavior": "t", "bypass_vector": "b",
        },
    )
    assert resp.status_code == 400
