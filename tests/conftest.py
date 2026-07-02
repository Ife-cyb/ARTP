"""Shared pytest fixtures for the ARTP test suite.

The suite is designed to run without a live Postgres, Redis, Celery worker, or
OpenAI key:

* ``get_db`` is overridden with an in-memory SQLite session.
* The Celery task objects are replaced with stubs whose ``.delay`` returns a
  fake job id (no broker needed).
* LLM calls are never made (scorer tests run in heuristic mode or monkeypatch
  the judge).
"""

import os
import sys
import types

import pytest


# ---------------------------------------------------------------------------
# Opt-in integration tier: tests marked @pytest.mark.integration are skipped
# unless --run-integration is passed. They exercise the real adapters and the
# Celery pipeline (still against a stubbed LLM / SQLite — no live services).
# ---------------------------------------------------------------------------

def pytest_addoption(parser):
    parser.addoption(
        "--run-integration",
        action="store_true",
        default=False,
        help="run the opt-in integration test tier (adapters + Celery eager)",
    )


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "integration: heavier tests (adapters, Celery eager); opt in with --run-integration",
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-integration"):
        return
    skip_integration = pytest.mark.skip(reason="integration test; pass --run-integration to run")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip_integration)

# Make the project root importable when pytest is run from anywhere.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.database import Base, get_db
import app.db.models  # noqa: F401  (registers tables on Base.metadata)


@pytest.fixture()
def db_session():
    """A fresh in-memory SQLite session with all tables created.

    ``StaticPool`` keeps a single shared connection so the in-memory database
    (and its tables) persists across ``create_all`` and request sessions.
    """
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


class _StubTask:
    """Stand-in for a Celery task: ``.delay`` returns a fake AsyncResult."""

    def delay(self, *args, **kwargs):
        return types.SimpleNamespace(id="test-job-id")


@pytest.fixture()
def client(db_session, monkeypatch):
    """A FastAPI TestClient with the DB and Celery enqueue stubbed out."""
    from fastapi.testclient import TestClient
    from app.main import app
    import app.api.routes as routes

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    for task_name in (
        "run_assessment_task",
        "run_library_assessment_task",
        "run_tool_abuse_assessment_task",
        "run_memory_assessment_task",
        "run_multi_agent_assessment_task",
    ):
        monkeypatch.setattr(routes, task_name, _StubTask())

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
