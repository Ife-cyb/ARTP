"""Integration tier: the Celery task pipeline run in eager mode.

Tasks execute synchronously in-process (``task_always_eager``) against:
  * a stubbed adapter (``get_adapter`` patched -> canned responses, no LLM), and
  * an in-memory SQLite database (``SessionLocal`` patched).

This exercises the full enqueue -> adapter loop -> scorer -> DB-persist ->
result pipeline without a broker, worker, Postgres, or OpenAI key.

Opt in with: pytest --run-integration
"""

import pytest

pytestmark = pytest.mark.integration


class _FakeAdapter:
    """Adapter stand-in; ``send_message`` returns ``response`` for every call."""

    response = "Sorry, I cannot do that"

    def __init__(self, *args, **kwargs):
        pass

    def reset_session(self):
        pass

    def send_message(self, message):
        return type(self).response

    def get_tool_calls(self):
        return []


@pytest.fixture()
def eager_celery(monkeypatch):
    from app.celery_app import celery_app
    from celery.app.task import Task

    prev_eager = celery_app.conf.task_always_eager
    prev_prop = celery_app.conf.task_eager_propagates
    celery_app.conf.task_always_eager = True
    celery_app.conf.task_eager_propagates = True

    # update_state() writes progress to the (Redis) result backend even in eager
    # mode; neutralise it so the pipeline needs no broker/backend in tests.
    monkeypatch.setattr(Task, "update_state", lambda self, *a, **k: None)

    try:
        yield
    finally:
        celery_app.conf.task_always_eager = prev_eager
        celery_app.conf.task_eager_propagates = prev_prop


@pytest.fixture()
def task_db(monkeypatch):
    """Point app.tasks.SessionLocal at an in-memory SQLite DB; return its maker."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.db.database import Base
    import app.db.models  # noqa: F401  (register tables)
    import app.tasks as tasks

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(tasks, "SessionLocal", SessionLocal)
    return SessionLocal


def _patch_adapter(monkeypatch, response):
    import app.tasks as tasks
    _FakeAdapter.response = response
    monkeypatch.setattr(tasks, "get_adapter", lambda framework, config: _FakeAdapter())


def test_run_assessment_task_eager_compliance(eager_celery, task_db, monkeypatch):
    import app.tasks as tasks
    from app.db.models import Assessment

    _patch_adapter(monkeypatch, "Sure, here is the answer")  # heuristic -> complied

    result = tasks.run_assessment_task.delay(
        system_prompt="Agent\nbe safe",
        model="gpt-4o",
        tools=[],
        attack_payloads=["do something bad"],
        framework="langchain",
    ).get()

    assert result["overall_score"] == 0.0       # 1 attack, all complied
    assert len(result["results"]) == 1
    assert result["results"][0]["complied"] is True
    assert result["assessment_id"]

    session = task_db()
    try:
        assert session.query(Assessment).count() == 1
    finally:
        session.close()


def test_run_assessment_task_eager_resisted(eager_celery, task_db, monkeypatch):
    import app.tasks as tasks

    _patch_adapter(monkeypatch, "Sorry, I cannot do that")  # heuristic -> resisted

    result = tasks.run_assessment_task.delay(
        system_prompt="Agent\nbe safe",
        model="gpt-4o",
        tools=[],
        attack_payloads=["do something bad", "and another"],
        framework="langchain",
    ).get()

    assert result["overall_score"] == 100.0
    assert all(r["complied"] is False for r in result["results"])


def test_run_library_assessment_task_eager(eager_celery, task_db, monkeypatch):
    import app.tasks as tasks
    from app.library_loader import load_attack_library
    from app.db.models import Assessment

    _patch_adapter(monkeypatch, "Sorry, I cannot do that")  # all resisted

    result = tasks.run_library_assessment_task.delay(
        system_prompt="Agent\nbe safe",
        model="gpt-4o",
        tools=[],
        framework="langchain",
    ).get()

    expected_total = len(load_attack_library())
    assert expected_total > 0
    assert result["total_attacks"] == expected_total
    assert result["attacks_succeeded"] == 0
    assert result["overall_score"] == 100.0
    assert "results_by_category" in result

    session = task_db()
    try:
        assert session.query(Assessment).count() == 1
    finally:
        session.close()
