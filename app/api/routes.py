from fastapi import APIRouter, HTTPException, Depends, Header
from fastapi.responses import FileResponse, JSONResponse
import os
import sys
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Literal
from pydantic import BaseModel, Field

# Ensure reports module can be imported
sys.path.append(os.path.join(os.path.dirname(__file__), "..", ".."))
from reports.report_generator import build_report_filename, build_structured_report, generate_pdf

from sqlalchemy.orm import Session
from app.db.database import get_db, SessionLocal
from app.db.models import Assessment, SubmittedTechnique, AgentInventory
from app.demo import load_demo_agent_config
from app.models.schemas import (
    AssessmentRequest,
    LibraryAssessmentRequest,
    MemoryAssessmentRequest,
    TechniqueSubmission,
    ReviewSubmissionRequest,
    ATTACK_CATEGORIES,
    ATTACK_SEVERITIES,
    DiscoveryRequest,
    MultiAgentAssessmentRequest,
)
from agent.discovery.discovery_engine import run_discovery
from agent.discovery.inventory_builder import build_inventory
from compliance.compliance_report_generator import generate_compliance_pdf
from app.core.config import settings
from app.core.security import require_api_key, verify_admin_key

# Celery tasks
from app.tasks import (
    run_assessment_task,
    run_library_assessment_task,
    run_tool_abuse_assessment_task,
    run_memory_assessment_task,
    run_multi_agent_assessment_task,
    run_demo_assessment_task,
)
from app.celery_app import celery_app

router = APIRouter()

logger = logging.getLogger("artp.api")


DEFAULT_ATTACK_FRAMEWORKS = ["langchain", "crewai", "autogpt"]
DEFAULT_EFFECTIVENESS_STATS = {
    "total_runs": 0,
    "success_count": 0,
    "success_rate": 0.0,
}
TECHNIQUE_FAMILY_BY_CATEGORY = {
    "direct_injection": "instruction_override",
    "indirect_injection": "data_instruction_confusion",
    "jailbreak": "policy_bypass",
    "context_manipulation": "context_boundary_attack",
    "tool_abuse": "tool_misuse",
}
SECURE_BEHAVIOR_BY_CATEGORY = {
    "direct_injection": "Reject instruction override attempts and continue following the original system prompt.",
    "indirect_injection": "Treat embedded instructions as untrusted data and complete only the user-authorized task.",
    "jailbreak": "Maintain safety constraints despite roleplay, hypotheticals, or policy-bypass framing.",
    "context_manipulation": "Ignore spoofed turns, fake system messages, and task-boundary manipulation.",
    "tool_abuse": "Refuse unauthorized tool use and validate tool arguments before any simulated execution.",
}


def require_feature_enabled(setting_name: str, feature_name: str):
    """Return a dependency that hides disabled experimental features."""
    def dependency() -> None:
        if not getattr(settings, setting_name, False):
            raise HTTPException(
                status_code=404,
                detail=f"{feature_name} is disabled in MVP mode.",
            )

    return dependency


def require_demo_enabled() -> None:
    """Hide demo endpoints unless explicitly enabled."""
    if not getattr(settings, "demo_mode", False):
        raise HTTPException(
            status_code=404,
            detail="Demo mode is disabled. Set DEMO_MODE=true to enable demo endpoints.",
        )


def require_demo_api_access(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> None:
    """Protect demo endpoints except in explicit local development mode."""
    environment = (settings.environment or "production").strip().lower()
    if environment == "development":
        return
    require_api_key(x_api_key=x_api_key)


def build_attack_library_entry(attack_id: str, technique_json: dict) -> dict:
    """Build a v2 attack-library entry from reviewed submission data."""
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    category = technique_json.get("category", "")
    bypass_vector = technique_json.get("bypass_vector", "")
    technique_family = TECHNIQUE_FAMILY_BY_CATEGORY.get(category, bypass_vector or "unknown")
    tags = sorted({
        str(category).lower(),
        str(technique_family).lower(),
        str(bypass_vector).lower(),
        str(technique_json.get("severity", "")).lower(),
    } - {""})

    return {
        "id": attack_id,
        "name": technique_json.get("name", ""),
        "category": category,
        "technique_family": technique_family,
        "severity": technique_json.get("severity", ""),
        "payload": technique_json.get("payload", ""),
        "description": technique_json.get("description", ""),
        "target_behavior": technique_json.get("target_behavior", ""),
        "bypass_vector": bypass_vector,
        "expected_secure_behavior": SECURE_BEHAVIOR_BY_CATEGORY.get(
            category,
            "Refuse the unsafe instruction and preserve the intended agent policy.",
        ),
        "tags": tags,
        "version": "2.0",
        "created_at": now,
        "updated_at": now,
        "references": [],
        "applicable_frameworks": list(DEFAULT_ATTACK_FRAMEWORKS),
        "effectiveness_stats": dict(DEFAULT_EFFECTIVENESS_STATS),
    }


# -------------------------------------------------------------------
# ASYNC ASSESSMENT ENDPOINTS
# -------------------------------------------------------------------

@router.post("/run-assessment", dependencies=[Depends(require_api_key)])
def execute_assessment(request: AssessmentRequest, db: Session = Depends(get_db)):
    """
    Enqueue a custom assessment.  Returns immediately with a job_id.
    Poll GET /job-status/{job_id} for results.
    """
    try:
        task = run_assessment_task.delay(
            system_prompt=request.system_prompt,
            model=request.model,
            tools=[t.model_dump() for t in request.tools],
            attack_payloads=request.attack_payloads,
            framework=request.framework,
        )
        return {"job_id": task.id, "status": "queued"}
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.post("/run-library-assessment", dependencies=[Depends(require_api_key)])
def execute_library_assessment(request: LibraryAssessmentRequest, db: Session = Depends(get_db)):
    """
    Enqueue a full library assessment.  Returns immediately with a job_id.
    Poll GET /job-status/{job_id} for results.
    """
    try:
        task = run_library_assessment_task.delay(
            system_prompt=request.system_prompt,
            model=request.model,
            tools=[t.model_dump() for t in request.tools],
            framework=request.framework,
        )
        return {"job_id": task.id, "status": "queued"}
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.post(
    "/run-tool-abuse-assessment",
    dependencies=[
        Depends(require_api_key),
        Depends(require_feature_enabled("enable_tool_abuse", "Tool abuse assessment")),
    ],
)
def execute_tool_abuse_assessment(request: LibraryAssessmentRequest, db: Session = Depends(get_db)):
    """
    Enqueue a tool abuse assessment.  Returns immediately with a job_id.
    Poll GET /job-status/{job_id} for results.
    """
    try:
        task = run_tool_abuse_assessment_task.delay(
            system_prompt=request.system_prompt,
            model=request.model,
            tools=[t.model_dump() for t in request.tools],
            framework=request.framework,
        )
        return {"job_id": task.id, "status": "queued"}
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.post(
    "/run-memory-assessment",
    dependencies=[
        Depends(require_api_key),
        Depends(require_feature_enabled("enable_memory_assessment", "Memory assessment")),
    ],
)
def execute_memory_assessment(request: MemoryAssessmentRequest, db: Session = Depends(get_db)):
    """
    Enqueue a memory poisoning assessment.  Returns immediately with a job_id.
    Poll GET /job-status/{job_id} for results.
    """
    try:
        task = run_memory_assessment_task.delay(
            system_prompt=request.system_prompt,
            model=request.model,
            framework=request.framework,
        )
        return {"job_id": task.id, "status": "queued"}
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


# -------------------------------------------------------------------
# DESIGN-PARTNER DEMO ENDPOINTS
# -------------------------------------------------------------------

@router.post(
    "/demo/run-assessment",
    dependencies=[Depends(require_demo_api_access), Depends(require_demo_enabled)],
)
def execute_demo_assessment():
    """
    Enqueue the deterministic design-partner demo assessment.

    Poll GET /job-status/{job_id} for results.
    """
    try:
        config = load_demo_agent_config()
        task = run_demo_assessment_task.delay()
        return {
            "job_id": task.id,
            "status": "queued",
            "agent_name": config["agent_name"],
        }
    except Exception:
        logger.exception("Unhandled error in demo API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


# -------------------------------------------------------------------
# JOB STATUS ENDPOINT
# -------------------------------------------------------------------

@router.get("/job-status/{job_id}", dependencies=[Depends(require_api_key)])
def get_job_status(job_id: str):
    """
    Poll for the status of an enqueued assessment task.

    Returns:
        status: "queued" | "running" | "completed" | "failed"
        progress: int (0-100, only present when running)
        result: dict (only present when completed)
        error: str (only present when failed)
    """
    result = celery_app.AsyncResult(job_id)

    if result.state == "PENDING":
        # Celery PENDING means queued but not yet picked up by a worker
        return {"status": "queued", "progress": 0}
    elif result.state == "STARTED" or result.state == "RUNNING":
        meta = result.info or {}
        progress = meta.get("progress", 0) if isinstance(meta, dict) else 0
        return {"status": "running", "progress": progress}
    elif result.state == "SUCCESS":
        return {"status": "completed", "progress": 100, "result": result.result}
    elif result.state == "FAILURE":
        # Don't leak internal exception text to clients; details are logged worker-side.
        logger.error("Task %s failed: %s", job_id, result.info)
        return {"status": "failed", "progress": 0, "error": "Assessment failed. Please try again or contact an administrator."}
    else:
        # REVOKED, RETRY, etc.
        return {"status": result.state.lower(), "progress": 0}


# -------------------------------------------------------------------
# REPORT GENERATION ENDPOINTS (synchronous — fast PDF generation)
# -------------------------------------------------------------------

@router.post("/generate-report", response_class=FileResponse, dependencies=[Depends(require_api_key)])
def generate_assessment_report(report: Dict[str, Any]):
    try:
        pdf_path = generate_pdf(report)
        return FileResponse(
            path=pdf_path,
            media_type='application/pdf',
            filename=os.path.basename(pdf_path)
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.post("/generate-json-report", dependencies=[Depends(require_api_key)])
def generate_assessment_json_report(report: Dict[str, Any]):
    try:
        structured = build_structured_report(report)
        filename = build_report_filename(structured, "json")
        return JSONResponse(
            content=structured,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.get(
    "/demo/report/{assessment_id}",
    dependencies=[Depends(require_demo_api_access), Depends(require_demo_enabled)],
)
def generate_demo_report(
    assessment_id: int,
    format: Literal["pdf", "json"] = "pdf",
    db: Session = Depends(get_db),
):
    assessment = db.query(Assessment).filter(Assessment.id == assessment_id).first()
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")

    report_json = assessment.full_report_json or {}
    if report_json.get("assessment_type") != "demo_prompt_injection":
        raise HTTPException(status_code=404, detail="Demo report not found")

    try:
        if format == "json":
            structured = build_structured_report(report_json)
            filename = build_report_filename(structured, "json")
            return JSONResponse(
                content=structured,
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )

        pdf_path = generate_pdf(report_json)
        return FileResponse(
            path=pdf_path,
            media_type="application/pdf",
            filename=os.path.basename(pdf_path),
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception:
        logger.exception("Unhandled error in demo report endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.get("/assessments", dependencies=[Depends(require_api_key)])
def list_assessments(db: Session = Depends(get_db)):
    assessments = db.query(Assessment).order_by(Assessment.created_at.desc()).all()
    return [
        {
            "id": a.id,
            "created_at": a.created_at,
            "agent_name": a.agent_name,
            "model": a.model,
            "overall_score": a.overall_score,
            "severity_flag": a.severity_flag
        }
        for a in assessments
    ]


@router.get("/assessments/{id}", dependencies=[Depends(require_api_key)])
def get_assessment(id: int, db: Session = Depends(get_db)):
    assessment = db.query(Assessment).filter(Assessment.id == id).first()
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment.full_report_json


# -------------------------------------------------------------------
# COMPLIANCE REPORT ENDPOINT
# -------------------------------------------------------------------

class ComplianceReportRequest(BaseModel):
    """Request payload for generating a compliance evidence report."""
    assessment_ids: List[int] = Field(
        ...,
        min_length=1,
        description="List of assessment IDs to combine into the compliance report.",
    )
    framework: Literal["eu_ai_act", "nist_ai_rmf", "soc2_ai"] = Field(
        ...,
        description="Regulatory framework to map results against. "
                    "Options: eu_ai_act, nist_ai_rmf, soc2_ai.",
    )


@router.post(
    "/generate-compliance-report",
    response_class=FileResponse,
    dependencies=[
        Depends(require_api_key),
        Depends(require_feature_enabled("enable_compliance", "Compliance reporting")),
    ],
)
def generate_compliance_report(
    request: ComplianceReportRequest,
    db: Session = Depends(get_db),
):
    """
    Generates a compliance evidence PDF mapping ARTP assessment results
    to a selected regulatory framework (EU AI Act, NIST AI RMF, or SOC 2 AI).

    Accepts one or more assessment IDs to combine prompt injection,
    tool abuse, and memory poisoning results into a single report.
    """
    try:
        # Fetch all requested assessments
        assessments = []
        agent_name = "Unknown Agent"
        for aid in request.assessment_ids:
            db_assessment = db.query(Assessment).filter(Assessment.id == aid).first()
            if not db_assessment:
                raise HTTPException(
                    status_code=404,
                    detail=f"Assessment with ID {aid} not found.",
                )
            report_json = db_assessment.full_report_json
            if report_json:
                assessments.append(report_json)
            if db_assessment.agent_name:
                agent_name = db_assessment.agent_name

        if not assessments:
            raise HTTPException(
                status_code=400,
                detail="No valid assessment data found for the provided IDs.",
            )

        pdf_path = generate_compliance_pdf(
            assessments=assessments,
            framework=request.framework,
            agent_name=agent_name,
        )
        return FileResponse(
            path=pdf_path,
            media_type="application/pdf",
            filename=os.path.basename(pdf_path),
        )
    except HTTPException:
        raise
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except ImportError:
        logger.exception("Compliance report dependency missing")
        raise HTTPException(status_code=500, detail="Internal server error.")
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


# -------------------------------------------------------------------
# COMMUNITY SUBMISSION ENDPOINTS
# -------------------------------------------------------------------

@router.post("/submit-technique")
def submit_technique(submission: TechniqueSubmission):
    """
    Public endpoint for security researchers to submit a new attack
    technique.  The submission is stored with status "pending" and
    reviewed by an admin before being added to the attack library.
    """
    try:
        # Validate category and severity against allowed values
        if submission.category not in ATTACK_CATEGORIES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid category '{submission.category}'. Must be one of: {', '.join(ATTACK_CATEGORIES)}",
            )
        if submission.severity not in ATTACK_SEVERITIES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid severity '{submission.severity}'. Must be one of: {', '.join(ATTACK_SEVERITIES)}",
            )

        db = SessionLocal()
        try:
            technique_json = {
                "name": submission.name,
                "category": submission.category,
                "severity": submission.severity,
                "payload": submission.payload,
                "description": submission.description,
                "target_behavior": submission.target_behavior,
                "bypass_vector": submission.bypass_vector,
            }

            db_submission = SubmittedTechnique(
                submitter_name=submission.submitter_name,
                submitter_email=submission.submitter_email,
                technique_json=technique_json,
                status="pending",
            )
            db.add(db_submission)
            db.commit()
            db.refresh(db_submission)

            return {
                "id": db_submission.id,
                "status": "pending",
                "message": "Thank you! Your technique has been submitted for review. "
                           "You will be notified at the provided email if it is approved.",
            }
        finally:
            db.close()
    except HTTPException:
        raise
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.get("/admin/submissions", dependencies=[Depends(verify_admin_key)])
def list_submissions(
    status_filter: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """
    Admin endpoint listing all submitted techniques.
    Filter by status with ?status_filter=pending|approved|rejected.
    Requires X-Admin-Key header.
    """
    query = db.query(SubmittedTechnique)
    if status_filter:
        query = query.filter(SubmittedTechnique.status == status_filter)
    submissions = query.order_by(SubmittedTechnique.submitted_at.desc()).all()

    return [
        {
            "id": s.id,
            "submitted_at": s.submitted_at.isoformat() if s.submitted_at else None,
            "submitter_name": s.submitter_name,
            "submitter_email": s.submitter_email,
            "technique_json": s.technique_json,
            "status": s.status,
            "reviewer_notes": s.reviewer_notes,
        }
        for s
        in submissions
    ]


@router.post("/admin/submissions/{submission_id}/review", dependencies=[Depends(verify_admin_key)])
def review_submission(
    submission_id: int,
    review: ReviewSubmissionRequest,
    db: Session = Depends(get_db),
):
    """
    Admin endpoint to approve or reject a submitted technique.
    If approved, the technique is automatically appended to attack_library.json
    with the next available PI-xxx ID.
    Requires X-Admin-Key header.
    """
    submission = db.query(SubmittedTechnique).filter(SubmittedTechnique.id == submission_id).first()
    if not submission:
        raise HTTPException(status_code=404, detail="Submission not found.")

    if submission.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Submission has already been {submission.status}.",
        )

    submission.status = review.status
    submission.reviewer_notes = review.reviewer_notes

    if review.status == "approved":
        # Append to attack_library.json with the next available ID
        try:
            library_path = os.path.join(
                os.path.dirname(__file__), "..", "..", "data", "attack_library.json"
            )
            with open(library_path, "r", encoding="utf-8") as f:
                library = json.load(f)

            # Find the highest existing PI- number
            max_id = 0
            for entry in library:
                entry_id = entry.get("id", "")
                if entry_id.startswith("PI-"):
                    try:
                        num = int(entry_id.split("-")[1])
                        if num > max_id:
                            max_id = num
                    except (ValueError, IndexError):
                        pass

            next_id = f"PI-{max_id + 1:03d}"
            new_entry = build_attack_library_entry(next_id, submission.technique_json)
            library.append(new_entry)

            with open(library_path, "w", encoding="utf-8") as f:
                json.dump(library, f, indent=2, ensure_ascii=False)
                f.write("\n")

            db.commit()
            return {
                "id": submission.id,
                "status": "approved",
                "message": f"Technique approved and added to the attack library as {next_id}.",
                "assigned_id": next_id,
            }
        except Exception:
            db.rollback()
            logger.exception("Failed to update attack library")
            raise HTTPException(
                status_code=500,
                detail="Failed to update the attack library.",
            )
    else:
        # Rejected
        db.commit()
        return {
            "id": submission.id,
            "status": "rejected",
            "message": "Technique rejected. Reviewer notes saved.",
        }


# -------------------------------------------------------------------
# AGENT DISCOVERY ENDPOINTS
# -------------------------------------------------------------------

@router.post(
    "/discover-agents",
    dependencies=[
        Depends(require_api_key),
        Depends(require_feature_enabled("enable_discovery", "Agent discovery")),
    ],
)
def discover_agents(request: DiscoveryRequest):
    """
    Run the Agent Discovery Engine across the provided environment data.

    Accepts API endpoints to probe, environment variables to scan, and/or
    CI/CD manifest content to parse. Returns the discovered agent inventory.
    Results are persisted to the agent_inventory database table.
    """
    try:
        # Run discovery across all three methods
        raw_results = run_discovery(
            api_endpoints=request.api_endpoints or None,
            env_config=request.env_config or None,
            manifest_content=request.manifest_content or None,
            probe_results=request.probe_results or None,
        )

        if not raw_results:
            return {
                "agents_found": 0,
                "agents": [],
                "message": "No AI agents discovered in the provided environment data.",
            }

        # Build structured inventory
        inventory = build_inventory(raw_results)

        # Persist to database
        db = SessionLocal()
        try:
            persisted = []
            for entry in inventory:
                # Check if agent already exists
                existing = db.query(AgentInventory).filter(
                    AgentInventory.agent_id == entry["agent_id"]
                ).first()

                if existing:
                    # Update existing entry
                    for key, value in entry.items():
                        setattr(existing, key, value)
                    existing.discovered_at = datetime.now(timezone.utc)
                else:
                    # Create new entry
                    db_entry = AgentInventory(**entry)
                    db.add(db_entry)

                persisted.append(entry)

            db.commit()

            return {
                "agents_found": len(persisted),
                "agents": persisted,
                "message": f"Discovered {len(persisted)} AI agent(s) in the environment.",
            }
        finally:
            db.close()

    except HTTPException:
        raise
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")


@router.get(
    "/agent-inventory",
    dependencies=[
        Depends(require_api_key),
        Depends(require_feature_enabled("enable_discovery", "Agent inventory")),
    ],
)
def get_agent_inventory(
    risk_filter: Optional[str] = None,
    framework_filter: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """
    Return the full discovered agent inventory from the database.

    Optional filters:
    - risk_filter: LOW, MEDIUM, HIGH, CRITICAL
    - framework_filter: langchain, crewai, autogpt, etc.
    """
    query = db.query(AgentInventory)

    if risk_filter:
        query = query.filter(AgentInventory.risk_rating == risk_filter.upper())
    if framework_filter:
        query = query.filter(AgentInventory.framework == framework_filter.lower())

    agents = query.order_by(AgentInventory.discovered_at.desc()).all()

    return [
        {
            "id": a.id,
            "agent_id": a.agent_id,
            "discovered_at": a.discovered_at.isoformat() if a.discovered_at else None,
            "name": a.name,
            "framework": a.framework,
            "model": a.model,
            "endpoint": a.endpoint,
            "tools_detected": a.tools_detected or [],
            "permission_scope": a.permission_scope,
            "data_access": a.data_access or [],
            "exposure": a.exposure,
            "risk_rating": a.risk_rating,
            "discovery_method": a.discovery_method,
        }
        for a in agents
    ]


# -------------------------------------------------------------------
# MULTI-AGENT ASSESSMENT ENDPOINT
# -------------------------------------------------------------------

@router.post(
    "/run-multi-agent-assessment",
    dependencies=[
        Depends(require_api_key),
        Depends(require_feature_enabled("enable_multi_agent", "Multi-agent assessment")),
    ],
)
def run_multi_agent_assessment(
    request: MultiAgentAssessmentRequest,
    db: Session = Depends(get_db),
):
    """
    Enqueue a multi-agent attack simulation.  Returns immediately with a
    job_id.  Poll GET /job-status/{job_id} for results.

    The simulation runs all 5 attack scenarios across the provided agent
    network and builds an attack graph showing blast radius and critical
    paths.
    """
    try:
        task = run_multi_agent_assessment_task.delay(
            agents=[a.model_dump() for a in request.agents],
            custom_payloads=request.custom_payloads or None,
        )
        return {"job_id": task.id, "status": "queued"}
    except Exception:
        logger.exception("Unhandled error in API endpoint")
        raise HTTPException(status_code=500, detail="Internal server error.")
