"""Tests for the centralised settings object (app.core.config)."""

from app.core.config import Settings, settings, _DEFAULTS


def test_settings_exposes_expected_fields():
    for field in (
        "openai_api_key", "default_model", "database_url", "redis_url",
        "artp_secret_key", "admin_api_key", "artp_api_key",
        "report_output_path", "scorer_mode", "scorer_judge_model",
    ):
        assert hasattr(settings, field), f"settings missing {field}"


def test_no_real_secrets_in_defaults():
    # Auth keys must default to "unset" so they can't accidentally ship.
    assert _DEFAULTS["admin_api_key"] is None
    assert _DEFAULTS["artp_api_key"] is None
    assert _DEFAULTS["scorer_mode"] == "heuristic"


def test_env_overrides_take_effect(monkeypatch):
    monkeypatch.setenv("SCORER_MODE", "llm")
    monkeypatch.setenv("ARTP_API_KEY", "from-env")
    fresh = Settings()  # re-reads the environment
    assert fresh.scorer_mode == "llm"
    assert fresh.artp_api_key == "from-env"
