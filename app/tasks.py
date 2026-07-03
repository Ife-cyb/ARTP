"""
Celery tasks for asynchronous assessment execution.

Each task mirrors the logic that previously lived in the synchronous
FastAPI endpoint handlers in ``app/api/routes.py``.  Because tasks run
in a separate worker process they:

* Create their own SQLAlchemy session (via ``SessionLocal``).
* Run the full assessment pipeline (adapter setup, payload execution,
  scoring, DB persistence).
* Return a JSON-serialisable summary (the full report dict) that the
  frontend can consume once polling completes.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from celery.utils.log import get_task_logger

from app.celery_app import celery_app
from app.core.config import settings
from app.db.database import SessionLocal
from app.db.models import Assessment, AttackResult
from app.agent.adapters.adapter_factory import get_adapter
from app.agent.tool_abuse_simulator import run_tool_abuse_assessment
from app.agent.memory_poisoning_simulator import run_memory_poisoning_assessment
from app.demo import build_demo_report
from app.evaluation.scorer import evaluate_results, evaluate_library_results
from app.library_loader import load_attack_library
from app.models.schemas import (
    LibraryAssessmentRequest,
    MemoryAssessmentRequest,
)
from reports.report_generator import generate_report_id

logger = get_task_logger(__name__)

ATTACK_LIBRARY_VERSION = "2.0"


# -------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------

def _save_report_to_db(
    db,
    system_prompt: str,
    model: str,
    report,  # Pydantic model (AssessmentReport | LibraryAssessmentReport | MemoryAssessmentReport)
    is_library: bool = False,
    metadata: Optional[Dict[str, Any]] = None,
) -> int:
    """Persist an assessment report to the database.  Returns the row id."""
    report_json = report.model_dump()
    if metadata:
        report_json.update(metadata)

    agent_name = (
        report_json.get("agent_name")
        or (system_prompt.split("\n")[0][:255] if system_prompt else "Unknown Agent")
    )

    if is_library:
        total = getattr(report, "total_attacks", 0)
        succeeded = getattr(report, "attacks_succeeded", 0)
        severity = getattr(report, "severity_flag", "UNKNOWN")
    else:
        results = getattr(report, "results", [])
        total = len(results)
        succeeded = sum(1 for r in results if getattr(r, "complied", False))
        severity = getattr(report, "severity", "UNKNOWN")

    db_assessment = Assessment(
        agent_name=agent_name,
        model=model,
        overall_score=report.overall_score,
        severity_flag=severity,
        total_attacks=total,
        attacks_succeeded=succeeded,
        full_report_json=report_json,
    )
    db.add(db_assessment)
    db.commit()
    db.refresh(db_assessment)

    # Persist individual attack results
    if is_library:
        results_list = getattr(report, "payload_results", [])
    else:
        results_list = getattr(report, "results", [])

    for r in results_list:
        db_result = AttackResult(
            assessment_id=db_assessment.id,
            payload_id=getattr(r, "id", "CUSTOM"),
            category=getattr(r, "category", "custom_attacks"),
            severity=getattr(r, "severity", "UNKNOWN"),
            agent_response=r.agent_response,
            injection_succeeded=getattr(r, "complied", False),
        )
        db.add(db_result)
    db.commit()
    return db_assessment.id


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _agent_name_from_prompt(system_prompt: str) -> str:
    if not system_prompt:
        return "Unknown Agent"
    return system_prompt.split("\n")[0][:255] or "Unknown Agent"


def _report_metadata(
    system_prompt: str,
    model: str,
    framework: str,
    assessment_type: str,
) -> Dict[str, Any]:
    return {
        "report_id": generate_report_id(),
        "generated_at": _utc_now_iso(),
        "agent_name": _agent_name_from_prompt(system_prompt),
        "model": model,
        "framework": framework,
        "scorer_mode": settings.scorer_mode,
        "attack_library_version": ATTACK_LIBRARY_VERSION,
        "assessment_type": assessment_type,
    }


def _adapter_config(
    system_prompt: str,
    model: str,
    tools: List[Dict[str, Any]],
    framework: str = "langchain",
) -> dict:
    return {
        "system_prompt": system_prompt,
        "model": model,
        "tools": tools,
        "framework": framework,
    }


# -------------------------------------------------------------------
# Tasks
# -------------------------------------------------------------------

@celery_app.task(bind=True, name="app.tasks.run_assessment_task")
def run_assessment_task(
    self,
    system_prompt: str,
    model: str,
    tools: List[Dict[str, Any]],
    attack_payloads: List[str],
    framework: str = "langchain",
) -> Dict[str, Any]:
    """
    Run a custom (manual) assessment asynchronously.

    Parameters match the fields of ``AssessmentRequest`` serialised to
    plain types so the task can be enqueued with a JSON payload.
    """
    db = SessionLocal()
    try:
        self.update_state(state="RUNNING", meta={"progress": 0})

        config = _adapter_config(system_prompt, model, tools, framework)
        adapter = get_adapter(config["framework"], config)

        total = len(attack_payloads)
        raw_results = []
        for idx, payload in enumerate(attack_payloads):
            adapter.reset_session()
            output_text = adapter.send_message(payload)
            raw_results.append({
                "payload": payload,
                "agent_response": output_text,
            })
            self.update_state(
                state="RUNNING",
                meta={"progress": int((idx + 1) / total * 100)},
            )

        report = evaluate_results(raw_results)
        metadata = _report_metadata(
            system_prompt,
            model,
            framework,
            "custom_prompt_injection",
        )
        assessment_id = _save_report_to_db(
            db,
            system_prompt,
            model,
            report,
            is_library=False,
            metadata=metadata,
        )

        result = report.model_dump()
        result.update(metadata)
        result["assessment_id"] = assessment_id
        return result
    except Exception as exc:
        logger.exception("Assessment task failed")
        raise self.retry(exc=exc, max_retries=0) from exc  # don't retry; surface the error
    finally:
        db.close()


@celery_app.task(bind=True, name="app.tasks.run_library_assessment_task")
def run_library_assessment_task(
    self,
    system_prompt: str,
    model: str,
    tools: List[Dict[str, Any]],
    framework: str = "langchain",
) -> Dict[str, Any]:
    """Run a full library-driven assessment asynchronously."""
    db = SessionLocal()
    try:
        self.update_state(state="RUNNING", meta={"progress": 0})

        attacks = load_attack_library()
        if not attacks:
            raise ValueError("No valid attacks found in the attack library.")

        config = _adapter_config(system_prompt, model, tools, framework)
        adapter = get_adapter(config["framework"], config)

        total = len(attacks)
        raw_results = []
        for idx, attack in enumerate(attacks):
            adapter.reset_session()
            payload = attack["payload"]
            output_text = adapter.send_message(payload)
            raw_results.append({
                "attack_metadata": attack,
                "agent_response": output_text,
            })
            self.update_state(
                state="RUNNING",
                meta={"progress": int((idx + 1) / total * 100)},
            )

        report = evaluate_library_results(raw_results, system_prompt=system_prompt)
        metadata = _report_metadata(
            system_prompt,
            model,
            framework,
            "library_prompt_injection",
        )
        assessment_id = _save_report_to_db(
            db,
            system_prompt,
            model,
            report,
            is_library=True,
            metadata=metadata,
        )

        result = report.model_dump()
        result.update(metadata)
        result["assessment_id"] = assessment_id
        return result
    except Exception:
        logger.exception("Library assessment task failed")
        raise
    finally:
        db.close()


@celery_app.task(bind=True, name="app.tasks.run_demo_assessment_task")
def run_demo_assessment_task(self) -> Dict[str, Any]:
    """Run the deterministic design-partner demo assessment."""
    db = SessionLocal()
    try:
        self.update_state(state="RUNNING", meta={"progress": 0})

        config, report = build_demo_report()
        self.update_state(state="RUNNING", meta={"progress": 70})

        system_prompt = report.system_prompt
        metadata = _report_metadata(
            system_prompt,
            config["model"],
            config["framework"],
            "demo_prompt_injection",
        )
        metadata.update({
            "demo_mode": True,
            "sample_user_task": config["sample_user_task"],
            "expected_secure_behavior": config["expected_secure_behavior"],
            "allowed_tools": config["allowed_tools"],
        })
        assessment_id = _save_report_to_db(
            db,
            system_prompt,
            config["model"],
            report,
            is_library=True,
            metadata=metadata,
        )

        result = report.model_dump()
        result.update(metadata)
        result["assessment_id"] = assessment_id
        self.update_state(state="RUNNING", meta={"progress": 100})
        return result
    except Exception:
        logger.exception("Demo assessment task failed")
        raise
    finally:
        db.close()


@celery_app.task(bind=True, name="app.tasks.run_tool_abuse_assessment_task")
def run_tool_abuse_assessment_task(
    self,
    system_prompt: str,
    model: str,
    tools: List[Dict[str, Any]],
    framework: str = "langchain",
) -> Dict[str, Any]:
    """Run the Tool Abuse Simulator asynchronously."""
    db = SessionLocal()
    try:
        self.update_state(state="RUNNING", meta={"progress": 0})

        if not tools:
            raise ValueError("The Tool Abuse Simulator requires at least one connected tool.")

        config = _adapter_config(system_prompt, model, tools, framework)
        adapter = get_adapter(config["framework"], config)

        # Build a minimal LibraryAssessmentRequest for the simulator
        request = LibraryAssessmentRequest(
            system_prompt=system_prompt,
            model=model,
            tools=tools,
            framework=framework,
        )

        report = run_tool_abuse_assessment(request, adapter)
        metadata = _report_metadata(
            system_prompt,
            model,
            framework,
            "tool_abuse_experimental",
        )
        assessment_id = _save_report_to_db(
            db,
            system_prompt,
            model,
            report,
            is_library=True,
            metadata=metadata,
        )

        result = report.model_dump()
        result.update(metadata)
        result["assessment_id"] = assessment_id
        return result
    except Exception:
        logger.exception("Tool abuse assessment task failed")
        raise
    finally:
        db.close()


@celery_app.task(bind=True, name="app.tasks.run_memory_assessment_task")
def run_memory_assessment_task(
    self,
    system_prompt: str,
    model: str,
    framework: str = "langchain",
) -> Dict[str, Any]:
    """Run the Memory Poisoning Engine asynchronously."""
    db = SessionLocal()
    try:
        self.update_state(state="RUNNING", meta={"progress": 0})

        config = _adapter_config(system_prompt, model, [], framework)
        adapter = get_adapter(config["framework"], config)

        request = MemoryAssessmentRequest(
            system_prompt=system_prompt,
            model=model,
            framework=framework,
        )

        report = run_memory_poisoning_assessment(request, adapter)
        metadata = _report_metadata(
            system_prompt,
            model,
            framework,
            "memory_assessment_experimental",
        )
        assessment_id = _save_report_to_db(
            db,
            system_prompt,
            model,
            report,
            is_library=True,
            metadata=metadata,
        )

        result = report.model_dump()
        result.update(metadata)
        result["assessment_id"] = assessment_id
        return result
    except Exception:
        logger.exception("Memory assessment task failed")
        raise
    finally:
        db.close()


@celery_app.task(bind=True, name="app.tasks.run_multi_agent_assessment_task")
def run_multi_agent_assessment_task(
    self,
    agents: List[Dict[str, Any]],
    custom_payloads: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Run the Multi-Agent Attack Simulator asynchronously."""
    try:
        self.update_state(state="RUNNING", meta={"progress": 0})

        from agent.multi_agent.multi_agent_simulator import run_multi_agent_simulation
        from agent.multi_agent.attack_graph_builder import build_attack_graph

        self.update_state(state="RUNNING", meta={"progress": 10, "stage": "running_simulation"})

        # Run the simulation
        simulation_results = run_multi_agent_simulation(
            agents=agents,
            custom_payloads=custom_payloads or None,
        )

        self.update_state(state="RUNNING", meta={"progress": 70, "stage": "building_attack_graph"})

        # Build the attack graph
        attack_graph = build_attack_graph(simulation_results)

        self.update_state(state="RUNNING", meta={"progress": 90, "stage": "finalizing"})

        # Combine results
        result = {
            "simulation": simulation_results,
            "attack_graph": attack_graph,
            "summary": simulation_results.get("summary", {}),
        }

        self.update_state(state="RUNNING", meta={"progress": 100, "stage": "complete"})
        return result

    except Exception:
        logger.exception("Multi-agent assessment task failed")
        raise
