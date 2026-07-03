"""Centralised application configuration.

All environment-driven settings live here in a single typed object, so the
rest of the codebase imports ``settings`` instead of scattering ``os.getenv``
calls across modules.

Uses ``pydantic-settings`` when available (typed validation + ``.env``
loading). Falls back to a lightweight ``os.environ`` reader so the app still
runs if the package has not been installed yet.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Optional

# Single source of truth for default values, shared by both implementations.
_DEFAULTS = {
    "openai_api_key": "dummy-key-for-testing",
    "default_model": "gpt-4o",
    "database_url": "postgresql://user:password@localhost:5432/artp",
    "redis_url": "redis://artp-redis:6379/0",
    "environment": "production",
    "artp_secret_key": "change-me-generate-a-strong-random-value",
    "admin_api_key": None,
    "artp_api_key": None,
    "report_output_path": "./reports",
    # Evaluation: how a "successful attack" is decided.
    #   heuristic -> refusal-keyword matching (no LLM, no cost)
    #   llm       -> an LLM judge decides (falls back to heuristic on error)
    #   hybrid    -> cheap heuristic for clear refusals, LLM judge otherwise
    "scorer_mode": "heuristic",
    "scorer_judge_model": "gpt-4o-mini",
    # Demo mode is opt-in. It exposes a deterministic design-partner demo
    # assessment flow that uses sandboxed sample data and existing scoring.
    "demo_mode": False,
    # MVP feature gates. Phase 2 modules remain available behind explicit
    # opt-in flags, but the default surface is the single-agent MVP flow.
    "enable_tool_abuse": False,
    "enable_memory_assessment": False,
    "enable_multi_agent": False,
    "enable_compliance": False,
    "enable_discovery": False,
}

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict

    class Settings(BaseSettings):
        """Typed application settings loaded from the environment / ``.env``."""

        model_config = SettingsConfigDict(
            env_file=".env",
            env_file_encoding="utf-8",
            extra="ignore",
            case_sensitive=False,
        )

        # --- LLM ---
        openai_api_key: str = _DEFAULTS["openai_api_key"]
        default_model: str = _DEFAULTS["default_model"]

        # --- Datastores ---
        database_url: str = _DEFAULTS["database_url"]
        redis_url: str = _DEFAULTS["redis_url"]

        # --- Runtime mode ---
        environment: str = _DEFAULTS["environment"]

        # --- Security ---
        artp_secret_key: str = _DEFAULTS["artp_secret_key"]
        admin_api_key: Optional[str] = _DEFAULTS["admin_api_key"]
        artp_api_key: Optional[str] = _DEFAULTS["artp_api_key"]

        # --- Reports ---
        report_output_path: str = _DEFAULTS["report_output_path"]

        # --- Evaluation / scorer ---
        scorer_mode: str = _DEFAULTS["scorer_mode"]
        scorer_judge_model: str = _DEFAULTS["scorer_judge_model"]

        # --- Demo flow ---
        demo_mode: bool = _DEFAULTS["demo_mode"]

        # --- MVP feature gates ---
        enable_tool_abuse: bool = _DEFAULTS["enable_tool_abuse"]
        enable_memory_assessment: bool = _DEFAULTS["enable_memory_assessment"]
        enable_multi_agent: bool = _DEFAULTS["enable_multi_agent"]
        enable_compliance: bool = _DEFAULTS["enable_compliance"]
        enable_discovery: bool = _DEFAULTS["enable_discovery"]

except ImportError:  # pragma: no cover - fallback when pydantic-settings absent

    class Settings:  # type: ignore[no-redef]
        """Minimal ``os.environ``-backed fallback (no validation/.env parsing)."""

        def __init__(self) -> None:
            def _get(name: str, default):
                val = os.getenv(name.upper())
                return val if val not in (None, "") else default

            def _get_bool(name: str, default: bool) -> bool:
                val = os.getenv(name.upper())
                if val in (None, ""):
                    return default
                return val.strip().lower() in ("1", "true", "yes", "on")

            self.openai_api_key = _get("openai_api_key", _DEFAULTS["openai_api_key"])
            self.default_model = _get("default_model", _DEFAULTS["default_model"])
            self.database_url = _get("database_url", _DEFAULTS["database_url"])
            self.redis_url = _get("redis_url", _DEFAULTS["redis_url"])
            self.environment = _get("environment", _DEFAULTS["environment"])
            self.artp_secret_key = _get("artp_secret_key", _DEFAULTS["artp_secret_key"])
            self.admin_api_key = _get("admin_api_key", _DEFAULTS["admin_api_key"])
            self.artp_api_key = _get("artp_api_key", _DEFAULTS["artp_api_key"])
            self.report_output_path = _get("report_output_path", _DEFAULTS["report_output_path"])
            self.scorer_mode = _get("scorer_mode", _DEFAULTS["scorer_mode"])
            self.scorer_judge_model = _get("scorer_judge_model", _DEFAULTS["scorer_judge_model"])
            self.demo_mode = _get_bool("demo_mode", _DEFAULTS["demo_mode"])
            self.enable_tool_abuse = _get_bool("enable_tool_abuse", _DEFAULTS["enable_tool_abuse"])
            self.enable_memory_assessment = _get_bool(
                "enable_memory_assessment",
                _DEFAULTS["enable_memory_assessment"],
            )
            self.enable_multi_agent = _get_bool("enable_multi_agent", _DEFAULTS["enable_multi_agent"])
            self.enable_compliance = _get_bool("enable_compliance", _DEFAULTS["enable_compliance"])
            self.enable_discovery = _get_bool("enable_discovery", _DEFAULTS["enable_discovery"])


@lru_cache
def get_settings() -> "Settings":
    """Return the cached singleton settings instance."""
    return Settings()


settings = get_settings()
