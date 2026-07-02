"""Tests for request-schema validation bounds (audit S8)."""

import pytest
from pydantic import ValidationError

from app.models import schemas


def test_assessment_request_valid_defaults():
    r = schemas.AssessmentRequest(system_prompt="x", attack_payloads=["a"])
    assert r.model == "gpt-4o"
    assert r.framework == "langchain"
    assert r.tools == []


def test_system_prompt_over_max_length_rejected():
    with pytest.raises(ValidationError):
        schemas.AssessmentRequest(
            system_prompt="x" * (schemas.MAX_PROMPT_LEN + 1),
            attack_payloads=["a"],
        )


def test_too_many_payloads_rejected():
    with pytest.raises(ValidationError):
        schemas.AssessmentRequest(
            system_prompt="x",
            attack_payloads=["a"] * (schemas.MAX_PAYLOADS + 1),
        )


def test_invalid_framework_rejected():
    with pytest.raises(ValidationError):
        schemas.AssessmentRequest(
            system_prompt="x", attack_payloads=["a"], framework="bogus",
        )


def test_multi_agent_requires_at_least_two():
    one_agent = {"id": "a", "name": "A", "system_prompt": "p"}
    with pytest.raises(ValidationError):
        schemas.MultiAgentAssessmentRequest(agents=[one_agent])


def test_multi_agent_two_agents_ok():
    agents = [
        {"id": "a", "name": "A", "system_prompt": "p"},
        {"id": "b", "name": "B", "system_prompt": "q"},
    ]
    req = schemas.MultiAgentAssessmentRequest(agents=agents)
    assert len(req.agents) == 2


def test_technique_submission_payload_max_length():
    with pytest.raises(ValidationError):
        schemas.TechniqueSubmission(
            submitter_name="n", submitter_email="e@x.com", name="t",
            category="jailbreak", severity="HIGH",
            payload="x" * (schemas.MAX_PAYLOAD_LEN + 1),
            description="d", target_behavior="t", bypass_vector="b",
        )


def test_discovery_request_endpoint_cap():
    with pytest.raises(ValidationError):
        schemas.DiscoveryRequest(
            api_endpoints=["http://x"] * (schemas.MAX_ENDPOINTS + 1),
        )
