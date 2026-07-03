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
import json
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import HTTPException
from pydantic import ValidationError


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

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.db.database import Base  # noqa: E402
import app.db.models  # noqa: E402,F401  (registers tables on Base.metadata)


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


class _RouteResponse:
    """Minimal response object for route-auth tests."""

    def __init__(self, status_code, data, headers=None):
        self.status_code = status_code
        self._data = data
        self.headers = headers or {}

    def json(self):
        return self._data


class _RouteTestClient:
    """Direct route dispatcher for tests that only need auth/routing behavior."""

    def __init__(self, db_session):
        self.db_session = db_session

    def request(self, method, url, **kwargs):
        try:
            data = self._dispatch(method.upper(), url, kwargs)
            if (
                hasattr(data, "body")
                and getattr(data, "media_type", None) == "application/json"
            ):
                return _RouteResponse(
                    getattr(data, "status_code", 200),
                    json.loads(data.body.decode("utf-8")),
                    dict(data.headers),
                )
            return _RouteResponse(getattr(data, "status_code", 200), data)
        except HTTPException as exc:
            return _RouteResponse(exc.status_code, {"detail": exc.detail})
        except ValidationError as exc:
            return _RouteResponse(422, {"detail": exc.errors()})

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def _dispatch(self, method, url, kwargs):
        from app.main import health_check
        from app.core.security import require_api_key, verify_admin_key
        from app.models import schemas
        import app.api.routes as routes

        parsed = urlparse(url)
        path = parsed.path
        query = parse_qs(parsed.query)
        headers = kwargs.get("headers") or {}
        payload = kwargs.get("json") or {}

        def require_api():
            require_api_key(x_api_key=headers.get("X-API-Key"))

        def require_demo_api():
            routes.require_demo_api_access(x_api_key=headers.get("X-API-Key"))

        def require_admin():
            verify_admin_key(x_admin_key=headers.get("X-Admin-Key"))

        def require_feature(setting_name, feature_name):
            routes.require_feature_enabled(setting_name, feature_name)()

        if method == "GET" and path == "/health":
            return health_check()

        if method == "GET" and path == "/assessments":
            require_api()
            return routes.list_assessments(db=self.db_session)

        if method == "GET" and path.startswith("/assessments/"):
            require_api()
            return routes.get_assessment(id=int(path.rsplit("/", 1)[1]), db=self.db_session)

        if method == "POST" and path == "/run-assessment":
            require_api()
            request = schemas.AssessmentRequest(**payload)
            return routes.execute_assessment(request=request, db=self.db_session)

        if method == "POST" and path == "/run-library-assessment":
            require_api()
            request = schemas.LibraryAssessmentRequest(**payload)
            return routes.execute_library_assessment(request=request, db=self.db_session)

        if method == "GET" and path.startswith("/job-status/"):
            require_api()
            return {"status": "queued", "progress": 0}

        if method == "POST" and path == "/generate-report":
            require_api()
            return routes.generate_assessment_report(report=payload)

        if method == "POST" and path == "/generate-json-report":
            require_api()
            return routes.generate_assessment_json_report(report=payload)

        if method == "POST" and path == "/demo/run-assessment":
            require_demo_api()
            routes.require_demo_enabled()
            return routes.execute_demo_assessment()

        if method == "GET" and path.startswith("/demo/report/"):
            require_demo_api()
            routes.require_demo_enabled()
            return routes.generate_demo_report(
                assessment_id=int(path.rsplit("/", 1)[1]),
                format=query.get("format", ["pdf"])[0],
                db=self.db_session,
            )

        if method == "POST" and path == "/run-tool-abuse-assessment":
            require_api()
            require_feature("enable_tool_abuse", "Tool abuse assessment")
            request = schemas.LibraryAssessmentRequest(**payload)
            return routes.execute_tool_abuse_assessment(request=request, db=self.db_session)

        if method == "POST" and path == "/run-memory-assessment":
            require_api()
            require_feature("enable_memory_assessment", "Memory assessment")
            request = schemas.MemoryAssessmentRequest(**payload)
            return routes.execute_memory_assessment(request=request, db=self.db_session)

        if method == "POST" and path == "/run-multi-agent-assessment":
            require_api()
            require_feature("enable_multi_agent", "Multi-agent assessment")
            request = schemas.MultiAgentAssessmentRequest(**payload)
            return routes.run_multi_agent_assessment(request=request, db=self.db_session)

        if method == "POST" and path == "/discover-agents":
            require_api()
            require_feature("enable_discovery", "Agent discovery")
            request = schemas.DiscoveryRequest(**payload)
            return routes.discover_agents(request=request)

        if method == "GET" and path == "/agent-inventory":
            require_api()
            require_feature("enable_discovery", "Agent inventory")
            return routes.get_agent_inventory(db=self.db_session)

        if method == "POST" and path == "/generate-compliance-report":
            require_api()
            require_feature("enable_compliance", "Compliance reporting")
            request = routes.ComplianceReportRequest(**payload)
            return routes.generate_compliance_report(request=request, db=self.db_session)

        if method == "GET" and path == "/admin/submissions":
            require_admin()
            status_filter = query.get("status_filter", [None])[0]
            return routes.list_submissions(status_filter=status_filter, db=self.db_session)

        if method == "POST" and path == "/submit-technique":
            submission = schemas.TechniqueSubmission(**payload)
            return routes.submit_technique(submission=submission)

        raise HTTPException(status_code=404, detail="Not found")


@pytest.fixture()
def client(db_session, monkeypatch):
    """A route-level test client with DB and Celery enqueue stubbed out."""
    import app.api.routes as routes

    for task_name in (
        "run_assessment_task",
        "run_library_assessment_task",
        "run_tool_abuse_assessment_task",
        "run_memory_assessment_task",
        "run_multi_agent_assessment_task",
        "run_demo_assessment_task",
    ):
        monkeypatch.setattr(routes, task_name, _StubTask())

    yield _RouteTestClient(db_session)
