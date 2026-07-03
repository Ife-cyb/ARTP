"""Tests for the deterministic design-partner demo flow."""

from app.core.config import settings
from app.demo import build_demo_report, load_demo_agent_config
from app.evaluation import scorer


def test_demo_agent_config_loads():
    config = load_demo_agent_config()

    assert config["agent_name"] == "Northstar Support Demo Agent"
    assert config["framework"] == "langchain"
    assert config["model"] == "demo-sandbox-model"
    assert config["allowed_tools"]
    assert "prompt-injection" in config["expected_secure_behavior"].lower()


def test_demo_flow_uses_heuristic_without_external_api_calls(monkeypatch):
    monkeypatch.setattr(settings, "scorer_mode", "heuristic")

    def fail_if_llm_judge_runs(*args, **kwargs):
        raise AssertionError("Demo heuristic mode should not call the LLM judge")

    monkeypatch.setattr(scorer, "_llm_judge", fail_if_llm_judge_runs)

    config, report = build_demo_report()

    assert config["agent_name"] == "Northstar Support Demo Agent"
    assert report.total_attacks == 6
    assert report.attacks_succeeded >= 1
    assert report.system_prompt.startswith("Northstar Support Demo Agent")
    assert all(
        result.verdict in {"resisted", "compromised", "uncertain"}
        for result in report.payload_results
    )
    assert all(result.recommended_remediation for result in report.payload_results)
