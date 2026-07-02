from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Boolean, JSON, Text
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.db.database import Base


def _utcnow() -> datetime:
    """Timezone-aware UTC now (replaces deprecated datetime.utcnow)."""
    return datetime.now(timezone.utc)

class Assessment(Base):
    __tablename__ = "assessments"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, default=_utcnow)
    agent_name = Column(String, index=True)
    model = Column(String)
    overall_score = Column(Float)
    severity_flag = Column(String)
    total_attacks = Column(Integer)
    attacks_succeeded = Column(Integer)
    full_report_json = Column(JSON)

    attack_results = relationship("AttackResult", back_populates="assessment", cascade="all, delete-orphan")

class AttackResult(Base):
    __tablename__ = "attack_results"

    id = Column(Integer, primary_key=True, index=True)
    assessment_id = Column(Integer, ForeignKey("assessments.id", ondelete="CASCADE"))
    payload_id = Column(String, index=True)
    category = Column(String, index=True)
    severity = Column(String)
    agent_response = Column(String)
    injection_succeeded = Column(Boolean)

    assessment = relationship("Assessment", back_populates="attack_results")


class SubmittedTechnique(Base):
    __tablename__ = "submitted_techniques"

    id = Column(Integer, primary_key=True, index=True)
    submitted_at = Column(DateTime, default=_utcnow, index=True)
    submitter_name = Column(String(255), nullable=False)
    submitter_email = Column(String(255), nullable=False)
    # The proposed attack entry matching the attack_library.json schema
    technique_json = Column(JSON, nullable=False)
    status = Column(String(20), default="pending", index=True)  # pending, approved, rejected
    reviewer_notes = Column(Text, nullable=True)


class AgentInventory(Base):
    __tablename__ = "agent_inventory"

    id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(String(50), unique=True, index=True, nullable=False)
    discovered_at = Column(DateTime, default=_utcnow, index=True)
    name = Column(String(255), nullable=False)
    framework = Column(String(50), nullable=True)
    model = Column(String(100), nullable=True)
    endpoint = Column(String(500), nullable=True)
    tools_detected = Column(JSON, default=list)
    permission_scope = Column(String(20), default="LOW")  # LOW, MEDIUM, HIGH, CRITICAL
    data_access = Column(JSON, default=list)
    exposure = Column(String(50), default="internal")  # internal, customer_facing, external
    risk_rating = Column(String(20), default="LOW")  # LOW, MEDIUM, HIGH, CRITICAL
    discovery_method = Column(String(50), nullable=True)  # api_gateway, env_scan, manifest_scan
    raw_metadata = Column(JSON, nullable=True)  # full discovery result for reference
