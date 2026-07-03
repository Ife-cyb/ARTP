"""Tests for the centralised settings object (app.core.config)."""

from app.core.config import Settings, settings, _DEFAULTS


def test_settings_exposes_expected_fields():
    for field in (
        "openai_api_key", "default_model", "database_url", "redis_url", "environment",
        "artp_secret_key", "admin_api_key", "artp_api_key",
        "report_output_path", "scorer_mode", "scorer_judge_model",
        "demo_mode", "enable_tool_abuse", "enable_memory_assessment",
        "enable_multi_agent", "enable_compliance", "enable_discovery",
    ):
        assert hasattr(settings, field), f"settings missing {field}"


def test_no_real_secrets_in_defaults():
    # Auth keys must default to "unset" so they can't accidentally ship.
    assert _DEFAULTS["admin_api_key"] is None
    assert _DEFAULTS["artp_api_key"] is None
    assert _DEFAULTS["environment"] == "production"
    assert _DEFAULTS["scorer_mode"] == "heuristic"
    assert _DEFAULTS["demo_mode"] is False
    assert _DEFAULTS["enable_tool_abuse"] is False
    assert _DEFAULTS["enable_memory_assessment"] is False
    assert _DEFAULTS["enable_multi_agent"] is False
    assert _DEFAULTS["enable_compliance"] is False
    assert _DEFAULTS["enable_discovery"] is False


def test_env_overrides_take_effect(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("SCORER_MODE", "llm")
    monkeypatch.setenv("ARTP_API_KEY", "from-env")
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("ENABLE_TOOL_ABUSE", "true")
    monkeypatch.setenv("ENABLE_DISCOVERY", "1")
    fresh = Settings()  # re-reads the environment
    assert fresh.environment == "development"
    assert fresh.scorer_mode == "llm"
    assert fresh.artp_api_key == "from-env"
    assert fresh.demo_mode is True
    assert fresh.enable_tool_abuse is True
    assert fresh.enable_discovery is True
