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
    monkeypatch.setattr(settings, "artp_api_key", API_KEY)
    monkeypatch.setattr(settings, "admin_api_key", ADMIN_KEY)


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


def test_wrong_key_rejected(client):
    assert client.get(
        "/assessments", headers={"X-API-Key": "wrong"}
    ).status_code == 401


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
