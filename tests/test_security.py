"""Tests for the auth dependencies (app.core.security).

The dependencies are called directly with explicit header values (bypassing
FastAPI's injection) to unit-test the comparison logic.
"""

import pytest
from fastapi import HTTPException

from app.core import security
from app.core.config import settings


# --- require_api_key (X-API-Key) ---

def test_api_key_open_when_unset_in_development(monkeypatch):
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "artp_api_key", None)
    # Open mode: must not raise even with no key supplied.
    assert security.require_api_key(x_api_key=None) is None


def test_api_key_required_by_default_in_production(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "artp_api_key", None)

    with pytest.raises(HTTPException) as exc:
        security.require_api_key(x_api_key=None)
    assert exc.value.status_code == 503


def test_api_key_enforced_when_set(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "artp_api_key", "secret")

    with pytest.raises(HTTPException) as missing:
        security.require_api_key(x_api_key=None)
    assert missing.value.status_code == 401

    with pytest.raises(HTTPException) as wrong:
        security.require_api_key(x_api_key="nope")
    assert wrong.value.status_code == 401

    # Correct key passes.
    assert security.require_api_key(x_api_key="secret") is None


# --- verify_admin_key (X-Admin-Key) ---

def test_admin_key_not_configured_returns_503(monkeypatch):
    monkeypatch.setattr(settings, "admin_api_key", None)
    with pytest.raises(HTTPException) as exc:
        security.verify_admin_key(x_admin_key="anything")
    assert exc.value.status_code == 503


def test_admin_key_enforced_when_set(monkeypatch):
    monkeypatch.setattr(settings, "admin_api_key", "adm")

    with pytest.raises(HTTPException) as missing:
        security.verify_admin_key(x_admin_key=None)
    assert missing.value.status_code == 403

    with pytest.raises(HTTPException) as wrong:
        security.verify_admin_key(x_admin_key="bad")
    assert wrong.value.status_code == 403

    assert security.verify_admin_key(x_admin_key="adm") is None
