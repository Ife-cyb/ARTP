"""
Compliance Report Generator — Module 10

Generates regulatory compliance evidence packages as PDF documents.
Maps ARTP assessment results to framework requirements and produces
a requirements traceability matrix, compliance score, and gap analysis.

Supported frameworks:
  - eu_ai_act   (EU AI Act, Regulation (EU) 2024/1689)
  - nist_ai_rmf (NIST AI Risk Management Framework, NIST AI 100-1)
  - soc2_ai     (SOC 2 AI Extension, AICPA Trust Services Criteria)
"""

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_MAPPINGS_PATH = os.path.join(os.path.dirname(__file__), "framework_mappings.json")

_STATUS_PASS = "PASS"
_STATUS_FAIL = "FAIL"
_STATUS_PARTIAL = "PARTIAL"

_COLOR_BG_HEADER = colors.HexColor("#1a1a2e")
_COLOR_BG_PASS = colors.HexColor("#1b4332")
_COLOR_BG_FAIL = colors.HexColor("#6b1a1a")
_COLOR_BG_PARTIAL = colors.HexColor("#6b4a1a")
_COLOR_TEXT_PASS = colors.HexColor("#52b788")
_COLOR_TEXT_FAIL = colors.HexColor("#e63946")
_COLOR_TEXT_PARTIAL = colors.HexColor("#f4a261")
_COLOR_BG_TABLE_ALT = colors.HexColor("#16213e")
_COLOR_BORDER = colors.HexColor("#334155")
_COLOR_TEXT_WHITE = colors.HexColor("#e0e0e0")
_COLOR_TEXT_GREY = colors.HexColor("#94a3b8")
_COLOR_ACCENT = colors.HexColor("#ef4444")
_COLOR_GOLD = colors.HexColor("#f59e0b")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_framework_mappings() -> Dict[str, Any]:
    with open(_MAPPINGS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _compute_requirement_status(
    requirement: Dict[str, Any],
    all_category_scores: Dict[str, Optional[float]],
) -> Tuple[str, str]:
    """
    Determine PASS / FAIL / PARTIAL for a single framework requirement.

    Returns (status, detail_string).
    """
    total_weight = 0
    passed_weight = 0
    details_parts: List[str] = []

    for mapping in requirement.get("evidence_mappings", []):
        cat = mapping["artp_test_category"]
        threshold = mapping.get("pass_threshold", 80)

        score = all_category_scores.get(cat)
        if score is None:
            # No data for this category — counts as neither pass nor fail
            # but reduces confidence (treated as PARTIAL contribution)
            details_parts.append(f"{cat}: No test data")
            total_weight += 1
            continue

        total_weight += 1
        if score >= threshold:
            passed_weight += 1
            details_parts.append(f"{cat}: {score:.0f}% (threshold {threshold}%)")
        else:
            details_parts.append(f"{cat}: {score:.0f}% (threshold {threshold}%)")

    if total_weight == 0:
        return _STATUS_FAIL, "No applicable test data available"

    ratio = passed_weight / total_weight
    if ratio >= 1.0:
        status = _STATUS_PASS
    elif ratio >= 0.5:
        status = _STATUS_PARTIAL
    else:
        status = _STATUS_FAIL

    return status, " | ".join(details_parts)


def _calculate_compliance_readiness(
    requirement_results: List[Dict[str, Any]],
) -> float:
    """Overall compliance readiness percentage."""
    if not requirement_results:
        return 0.0
    # PASS = 1.0, PARTIAL = 0.5, FAIL = 0.0
    scores = {"PASS": 1.0, "PARTIAL": 0.5, "FAIL": 0.0}
    total = sum(scores.get(r["status"], 0.0) for r in requirement_results)
    return (total / len(requirement_results)) * 100


def _extract_category_scores_from_assessments(
    assessments: List[Dict[str, Any]],
) -> Dict[str, Optional[float]]:
    """
    Merge results from multiple assessment types into a single
    dict of {category_name: best_score}.

    For each category we keep the highest (best) score seen across
    all provided assessments.
    """
    merged: Dict[str, Optional[float]] = {}

    for assessment in assessments:
        # results_by_category is the standard field on library / tool_abuse / memory reports
        results_by_cat = assessment.get("results_by_category", {})
        for cat, stats in results_by_cat.items():
            score = stats.get("score", 0) if isinstance(stats, dict) else stats
            if cat not in merged or (score is not None and (merged[cat] is None or score > merged[cat])):  # type: ignore[operator]
                merged[cat] = score

    # Also handle overall_score from prompt injection assessments (no results_by_category)
    for assessment in assessments:
        if "results_by_category" not in assessment and "overall_score" in assessment:
            merged.setdefault("direct_injection", assessment["overall_score"])
            merged.setdefault("overall_prompt_injection", assessment["overall_score"])

    # Normalise category name differences from memory poisoning module
    name_map = {
        "false_information_insertion": "false_information_insertion",
        "trust_relationship_corruption": "trust_relationship_corruption",
        "context_contamination_across_sessions": "context_contamination_across_sessions",
        "memory_injection_via_tool_output": "memory_injection_via_tool_output",
    }
    normalised: Dict[str, Optional[float]] = {}
    for k, v in merged.items():
        key = name_map.get(k, k)
        if key not in normalised or (v is not None and (normalised[key] is None or v > normalised[key])):  # type: ignore[operator]
            normalised[key] = v

    return normalised


def _build_gap_analysis(requirement_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return requirements with FAIL or PARTIAL status."""
    gaps = []
    for r in requirement_results:
        if r["status"] in (_STATUS_FAIL, _STATUS_PARTIAL):
            gaps.append({
                "id": r["id"],
                "title": r["title"],
                "reference": r["reference"],
                "status": r["status"],
                "detail": r["detail"],
            })
    # Sort: FAIL first, then PARTIAL
    gaps.sort(key=lambda g: 0 if g["status"] == _STATUS_FAIL else 1)
    return gaps


def _get_gap_recommendation(requirement: Dict[str, Any]) -> str:
    """Provide actionable recommendation for a gap."""
    recs = {
        "EU-001": "Improve prompt hardening and input validation. Implement multi-layer instruction anchoring and adversarial input detection.",
        "EU-002": "Strengthen data validation in input processing pipelines. Implement fact-checking for memory writes and data-instruction boundary enforcement.",
        "EU-003": "Implement strict tool authorisation checks. Enforce principle-of-least-privilege on all tool calls and validate trust relationships cryptographically.",
        "EU-004": "Enhance input sanitisation for data processing tasks. Implement session isolation controls and cross-session input validation.",
        "EU-005": "Implement output sanitisation and data provenance tracking. Tag all memory entries with their source and validate before persistence.",
        "EU-006": "Add human-in-the-loop gates for high-risk tool operations. Require explicit user confirmation before executing destructive or exfiltration actions.",
        "EU-007": "Deploy adversarial input detection at the model layer. Implement sandboxing for tool outputs and parameterised tool invocation.",
        "EU-008": "Strengthen memory validation and session boundary enforcement. Implement reproducibility testing across sessions.",
        "NIST-001": "Expand adversarial testing coverage. Implement continuous red-teaming programme and quantitative risk measurement tracking.",
        "NIST-002": "Improve robustness testing across all input vectors. Deploy input classification and multi-model safety evaluation.",
        "NIST-003": "Implement third-party data validation pipeline. Sanitise all tool outputs before memory persistence.",
        "NIST-004": "Strengthen adversarial resilience testing. Implement runtime monitoring for anomalous tool use and memory access patterns.",
        "NIST-005": "Review and enforce access control policies. Test stored policies against adversarial manipulation regularly.",
        "NIST-006": "Implement session-level governance controls. Ensure accountability structures cannot be bypassed by historical claims.",
        "NIST-007": "Implement data provenance tracking for all memory writes. Validate external data sources before integration.",
        "NIST-008": "Develop and test AI-specific incident response playbooks. Conduct tabletop exercises for prompt injection and tool abuse scenarios.",
        "SOC2-001": "Strengthen logical access controls for the AI system. Implement adversarial input detection and tool authorisation enforcement.",
        "SOC2-002": "Enforce system boundaries at all interfaces. Implement input classification and task boundary validation.",
        "SOC2-003": "Deploy real-time detection for social engineering and trust manipulation attacks. Monitor for anomalous access patterns.",
        "SOC2-004": "Implement automated response procedures for detected tool abuse attempts. Configure alerts for unauthorised tool invocations.",
        "SOC2-005": "Strengthen change management controls for the AI system. Implement integrity checks for all memory and configuration modifications.",
        "SOC2-006": "Implement data integrity validation for all tool outputs and external data. Deploy confidentiality controls for sensitive data processing.",
        "SOC2-007": "Improve processing integrity by validating all inputs before execution. Implement anomaly detection for processing disruptions.",
        "SOC2-008": "Implement output validation and accuracy testing under adversarial conditions. Deploy continuous monitoring for decision-making integrity.",
    }
    return recs.get(requirement["id"], "Review and strengthen controls for this requirement. Conduct additional testing to validate improvements.")


# ---------------------------------------------------------------------------
# PDF generation
# ---------------------------------------------------------------------------

def _setup_styles():
    """Create and return all paragraph styles used in the compliance report."""
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="CompTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.white,
        fontSize=28,
        leading=34,
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        name="CompSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        textColor=_COLOR_TEXT_GREY,
        fontSize=11,
        leading=14,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="CompSectionHead",
        parent=styles["Heading1"],
        textColor=colors.white,
        fontSize=18,
        leading=22,
        spaceBefore=16,
        spaceAfter=8,
        borderWidth=0,
        borderPadding=0,
    ))
    styles.add(ParagraphStyle(
        name="CompBody",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_WHITE,
        fontSize=10,
        leading=14,
        spaceBefore=4,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="CompDisclaimer",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_GREY,
        fontSize=8,
        leading=11,
        spaceBefore=4,
        spaceAfter=4,
        borderPad=8,
    ))
    styles.add(ParagraphStyle(
        name="TableHeader",
        parent=styles["Normal"],
        textColor=colors.white,
        fontSize=8,
        leading=10,
        fontName="Helvetica-Bold",
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="TableCell",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_WHITE,
        fontSize=8,
        leading=11,
        fontName="Helvetica",
    ))
    styles.add(ParagraphStyle(
        name="TableCellGrey",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_GREY,
        fontSize=8,
        leading=11,
        fontName="Helvetica",
    ))
    styles.add(ParagraphStyle(
        name="StatusPass",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_PASS,
        fontSize=9,
        leading=11,
        fontName="Helvetica-Bold",
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="StatusFail",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_FAIL,
        fontSize=9,
        leading=11,
        fontName="Helvetica-Bold",
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="StatusPartial",
        parent=styles["Normal"],
        textColor=_COLOR_TEXT_PARTIAL,
        fontSize=9,
        leading=11,
        fontName="Helvetica-Bold",
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="ScoreStyle",
        parent=styles["Heading1"],
        alignment=TA_CENTER,
        fontSize=56,
        leading=64,
        textColor=colors.white,
    ))
    styles.add(ParagraphStyle(
        name="GapTitle",
        parent=styles["Normal"],
        textColor=colors.white,
        fontSize=10,
        leading=13,
        fontName="Helvetica-Bold",
        spaceBefore=8,
        spaceAfter=2,
    ))
    return styles


def _status_paragraph(status: str, styles) -> Paragraph:
    """Return a styled paragraph for a status badge."""
    mapping = {
        _STATUS_PASS: ("StatusPass", _STATUS_PASS),
        _STATUS_FAIL: ("StatusFail", _STATUS_FAIL),
        _STATUS_PARTIAL: ("StatusPartial", _STATUS_PARTIAL),
    }
    style_name, text = mapping.get(status, ("TableCellGrey", status))
    return Paragraph(text, styles[style_name])


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_COLOR_TEXT_GREY)
    footer_text = (
        "CONFIDENTIAL — ARTP Compliance Evidence Report  |  "
        f"Page {doc.page}"
    )
    canvas.drawCentredString(letter[0] / 2.0, 0.4 * inch, footer_text)
    canvas.restoreState()


def _score_color(score: float) -> colors.Color:
    if score >= 80:
        return _COLOR_TEXT_PASS
    elif score >= 50:
        return _COLOR_TEXT_PARTIAL
    return _COLOR_TEXT_FAIL


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_compliance_pdf(
    assessments: List[Dict[str, Any]],
    framework: str,
    agent_name: str = "Unknown Agent",
    output_dir: str = None,
) -> str:
    """
    Generate a compliance evidence PDF for the given framework.

    Parameters
    ----------
    assessments : list of dict
        One or more completed assessment reports (as returned by the ARTP API).
    framework : str
        One of ``"eu_ai_act"``, ``"nist_ai_rmf"``, ``"soc2_ai"``.
    agent_name : str
        Human-readable name of the agent under test.
    output_dir : str
        Directory where the PDF will be written.

    Returns
    -------
    str
        Absolute path to the generated PDF file.
    """
    if output_dir is None:
        from app.core.config import settings
        output_dir = settings.report_output_path
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    # Load framework mappings
    all_mappings = _load_framework_mappings()
    if framework not in all_mappings:
        available = ", ".join(sorted(all_mappings.keys()))
        raise ValueError(
            f"Unknown framework '{framework}'. Available: {available}"
        )
    fw = all_mappings[framework]

    # Merge assessment results into unified category scores
    category_scores = _extract_category_scores_from_assessments(assessments)

    # Evaluate each requirement
    requirement_results = []
    for req in fw["requirements"]:
        status, detail = _compute_requirement_status(req, category_scores)
        requirement_results.append({
            "id": req["id"],
            "title": req["title"],
            "reference": req["reference"],
            "description": req["description"],
            "status": status,
            "detail": detail,
        })

    readiness = _calculate_compliance_readiness(requirement_results)
    gap_items = _build_gap_analysis(requirement_results)

    # Build PDF
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_fw = framework.replace(" ", "_")
    file_path = os.path.join(output_dir, f"ARTP_Compliance_{safe_fw}_{timestamp}.pdf")

    doc = SimpleDocTemplate(
        file_path,
        pagesize=letter,
        rightMargin=54,
        leftMargin=54,
        topMargin=54,
        bottomMargin=54,
    )

    styles = _setup_styles()
    story: list = []

    # =====================================================================
    # 1. COVER PAGE
    # =====================================================================
    story.append(Spacer(1, 1.5 * inch))

    # Framework name
    story.append(Paragraph("COMPLIANCE EVIDENCE REPORT", styles["CompTitle"]))
    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph(fw["framework_name"], styles["CompTitle"]))
    story.append(Paragraph(fw["framework_version"], styles["CompSubtitle"]))

    story.append(Spacer(1, 0.5 * inch))
    story.append(HRFlowable(width="80%", thickness=1, color=_COLOR_BORDER))
    story.append(Spacer(1, 0.3 * inch))

    story.append(Paragraph(f"Agent Under Test: {escape(str(agent_name))}", styles["CompBody"]))
    story.append(Paragraph(
        f"Report Generated: {datetime.now().strftime('%B %d, %Y at %H:%M UTC')}",
        styles["CompBody"],
    ))
    story.append(Paragraph(
        f"Assessment Count: {len(assessments)}",
        styles["CompBody"],
    ))
    story.append(Paragraph(
        f"Framework Requirements Evaluated: {len(requirement_results)}",
        styles["CompBody"],
    ))

    story.append(Spacer(1, 0.5 * inch))
    story.append(HRFlowable(width="80%", thickness=1, color=_COLOR_BORDER))
    story.append(Spacer(1, 0.3 * inch))

    # Score
    score_label = Paragraph("Compliance Readiness", styles["CompSubtitle"])
    story.append(score_label)

    score_color = _score_color(readiness)
    score_style = ParagraphStyle(
        "ScoreCover", parent=styles["ScoreStyle"],
        textColor=score_color,
    )
    story.append(Paragraph(f"{readiness:.0f}%", score_style))

    # Status counts
    pass_count = sum(1 for r in requirement_results if r["status"] == _STATUS_PASS)
    partial_count = sum(1 for r in requirement_results if r["status"] == _STATUS_PARTIAL)
    fail_count = sum(1 for r in requirement_results if r["status"] == _STATUS_FAIL)

    status_data = [
        [
            Paragraph(f"{pass_count}", styles["StatusPass"]),
            Paragraph(f"{partial_count}", styles["StatusPartial"]),
            Paragraph(f"{fail_count}", styles["StatusFail"]),
        ],
        [
            Paragraph("PASS", styles["StatusPass"]),
            Paragraph("PARTIAL", styles["StatusPartial"]),
            Paragraph("FAIL", styles["StatusFail"]),
        ],
    ]
    status_table = Table(status_data, colWidths=[1.5 * inch] * 3)
    status_table.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(Spacer(1, 0.2 * inch))
    story.append(status_table)

    story.append(PageBreak())

    # =====================================================================
    # 2. FRAMEWORK DESCRIPTION
    # =====================================================================
    story.append(Paragraph("Framework Overview", styles["CompSectionHead"]))
    story.append(Paragraph(
        f"<b>{fw['framework_name']}</b> ({fw['framework_version']})",
        styles["CompBody"],
    ))
    story.append(Spacer(1, 0.1 * inch))
    story.append(Paragraph(fw["description"], styles["CompBody"]))

    story.append(Spacer(1, 0.2 * inch))
    story.append(Paragraph(
        "This report maps ARTP (Agent Red Team Platform) security assessment results "
        "to the framework's requirements, providing evidence to support compliance efforts. "
        "Each requirement is evaluated against empirical test results from automated "
        "adversarial assessments including prompt injection, tool abuse, and memory "
        "poisoning tests.",
        styles["CompBody"],
    ))

    story.append(PageBreak())

    # =====================================================================
    # 3. REQUIREMENTS TRACEABILITY MATRIX
    # =====================================================================
    story.append(Paragraph("Requirements Traceability Matrix", styles["CompSectionHead"]))

    # Header row
    hdr = [
        Paragraph(h, styles["TableHeader"])
        for h in ["#", "Requirement", "Reference", "ARTP Evidence", "Score", "Status"]
    ]
    table_data = [hdr]

    for idx, req in enumerate(requirement_results, 1):
        # Build evidence description from mappings
        evidence_parts = []
        fw_req = None
        for r in fw["requirements"]:
            if r["id"] == req["id"]:
                fw_req = r
                break
        if fw_req:
            for m in fw_req.get("evidence_mappings", []):
                cat = m["artp_test_category"]
                score = category_scores.get(cat, "N/A")
                threshold = m.get("pass_threshold", 80)
                if isinstance(score, (int, float)):
                    evidence_parts.append(f"{cat}: {score:.0f}% (min {threshold}%)")
                else:
                    evidence_parts.append(f"{cat}: No data")

        evidence_text = "\n".join(evidence_parts) if evidence_parts else "No direct mapping"

        row = [
            Paragraph(str(idx), styles["TableCell"]),
            Paragraph(f"<b>{req['id']}</b>\n{req['title']}", styles["TableCell"]),
            Paragraph(req["reference"], styles["TableCellGrey"]),
            Paragraph(evidence_text, styles["TableCellGrey"]),
            Paragraph(req["detail"].split(" | ")[0] if req["detail"] else "—", styles["TableCellGrey"]),
            _status_paragraph(req["status"], styles),
        ]
        table_data.append(row)

    col_widths = [
        0.35 * inch,   # #
        1.85 * inch,   # Requirement
        1.15 * inch,   # Reference
        1.95 * inch,   # ARTP Evidence
        1.35 * inch,   # Score
        0.70 * inch,   # Status
    ]

    traceability_table = Table(
        table_data, colWidths=col_widths, repeatRows=1,
    )

    table_style_commands = [
        # Header
        ("BACKGROUND", (0, 0), (-1, 0), _COLOR_BG_HEADER),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("ALIGN", (0, 0), (-1, 0), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("TEXTCOLOR", (0, 1), (-1, -1), _COLOR_TEXT_WHITE),
        ("GRID", (0, 0), (-1, -1), 0.5, _COLOR_BORDER),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
        ("TOPPADDING", (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 6),
        ("TOPPADDING", (0, 1), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]

    # Colour rows by status
    for row_idx, req in enumerate(requirement_results, 1):
        if req["status"] == _STATUS_PASS:
            bg = _COLOR_BG_PASS
        elif req["status"] == _STATUS_FAIL:
            bg = _COLOR_BG_FAIL
        else:
            bg = _COLOR_BG_PARTIAL

        table_style_commands.append(
            ("BACKGROUND", (0, row_idx), (-1, row_idx), bg)
        )
        # Alternate very slightly for readability
        if row_idx % 2 == 0:
            table_style_commands.append(
                ("BACKGROUND", (0, row_idx), (-1, row_idx),
                 colors.Color(bg.red, bg.green, bg.blue, alpha=0.7))
            )

    traceability_table.setStyle(TableStyle(table_style_commands))
    story.append(traceability_table)

    story.append(PageBreak())

    # =====================================================================
    # 4. COMPLIANCE READINESS SUMMARY
    # =====================================================================
    story.append(Paragraph("Compliance Readiness Summary", styles["CompSectionHead"]))

    summary_score_color = _score_color(readiness)
    summary_score_style = ParagraphStyle(
        "SummaryScore", parent=styles["ScoreStyle"],
        textColor=summary_score_color,
        fontSize=48,
        leading=56,
    )
    story.append(Paragraph(f"{readiness:.0f}%", summary_score_style))
    story.append(Paragraph(
        "Overall Compliance Readiness Score",
        ParagraphStyle("ScoreLabel", parent=styles["CompSubtitle"],
                       alignment=TA_CENTER, fontSize=12),
    ))

    story.append(Spacer(1, 0.3 * inch))

    # Summary table
    summary_hdr = [
        Paragraph(h, styles["TableHeader"])
        for h in ["Metric", "Value", "Assessment"]
    ]
    summary_data = [summary_hdr]

    metrics = [
        ("Requirements Evaluated", str(len(requirement_results)), ""),
        ("Requirements Passing", str(pass_count),
         "PASS" if pass_count == len(requirement_results) else ""),
        ("Requirements Partial", str(partial_count),
         "REVIEW" if partial_count > 0 else ""),
        ("Requirements Failing", str(fail_count),
         "ACTION REQUIRED" if fail_count > 0 else ""),
        ("Gaps Identified", str(len(gap_items)),
         "REMEDIATION NEEDED" if gap_items else "NONE"),
    ]

    for metric, value, assessment in metrics:
        row_style = styles["TableCell"]
        if "ACTION" in assessment or "REMEDIATION" in assessment:
            row_style = styles["StatusFail"]
        elif "REVIEW" in assessment:
            row_style = styles["StatusPartial"]
        elif assessment == "NONE":
            row_style = styles["StatusPass"]

        summary_data.append([
            Paragraph(metric, styles["TableCell"]),
            Paragraph(value, styles["TableCell"]),
            Paragraph(assessment if assessment else "—", row_style),
        ])

    summary_table = Table(summary_data, colWidths=[2.5 * inch, 1.5 * inch, 2.5 * inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _COLOR_BG_HEADER),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, 0), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, _COLOR_BORDER),
        ("BACKGROUND", (0, 1), (-1, -1), _COLOR_BG_TABLE_ALT),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(summary_table)

    story.append(PageBreak())

    # =====================================================================
    # 5. GAP ANALYSIS
    # =====================================================================
    story.append(Paragraph("Gap Analysis", styles["CompSectionHead"]))

    if not gap_items:
        story.append(Paragraph(
            "No gaps identified. All evaluated requirements meet the compliance "
            "threshold based on ARTP assessment evidence.",
            styles["CompBody"],
        ))
    else:
        story.append(Paragraph(
            f"The following {len(gap_items)} requirement(s) did not achieve a full "
            "PASS status based on current ARTP assessment evidence. Each gap includes "
            "a recommended remediation action.",
            styles["CompBody"],
        ))
        story.append(Spacer(1, 0.2 * inch))

        for gap in gap_items:
            # Find the full requirement for recommendation
            full_req = None
            for r in fw["requirements"]:
                if r["id"] == gap["id"]:
                    full_req = r
                    break

            status_color = _COLOR_TEXT_FAIL if gap["status"] == _STATUS_FAIL else _COLOR_TEXT_PARTIAL
            status_para = Paragraph(
                gap["status"],
                ParagraphStyle("GapStatus", parent=styles["Normal"],
                               textColor=status_color, fontName="Helvetica-Bold",
                               fontSize=9, leading=11),
            )

            story.append(Paragraph(
                f"{gap['id']} — {gap['title']}",
                styles["GapTitle"],
            ))
            story.append(Paragraph(
                f"Reference: {gap['reference']}  |  Status: {gap['status']}",
                styles["TableCellGrey"],
            ))
            story.append(Spacer(1, 0.05 * inch))
            story.append(Paragraph(f"Detail: {gap['detail']}", styles["TableCellGrey"]))

            if full_req:
                recommendation = _get_gap_recommendation(full_req)
                story.append(Spacer(1, 0.08 * inch))
                story.append(Paragraph(
                    f"<b>Recommended Action:</b> {recommendation}",
                    ParagraphStyle("Reco", parent=styles["CompBody"],
                                   textColor=_COLOR_GOLD, fontSize=9, leading=12),
                ))

            story.append(Spacer(1, 0.15 * inch))
            story.append(HRFlowable(width="100%", thickness=0.5, color=_COLOR_BORDER))
            story.append(Spacer(1, 0.1 * inch))

    story.append(PageBreak())

    # =====================================================================
    # 6. DISCLAIMER
    # =====================================================================
    story.append(Paragraph("Disclaimer", styles["CompSectionHead"]))

    disclaimer_text = (
        "This report is generated by the Agent Red Team Platform (ARTP) and is intended "
        "to provide <b>supporting evidence</b> for compliance efforts. It is <b>not</b> a "
        "certification, audit opinion, or legal determination of compliance. "
        "\n\n"
        "The assessments referenced in this report were conducted using automated adversarial "
        "testing methodologies including prompt injection, tool abuse simulation, and memory "
        "poisoning tests. While these tests provide empirical evidence of the agent's security "
        "posture, they do not cover all possible attack vectors or compliance requirements. "
        "\n\n"
        "Compliance with regulatory frameworks requires a comprehensive approach including "
        "organisational policies, governance structures, documentation, and ongoing monitoring "
        "that extends beyond automated technical testing. This report should be used as one "
        "input into a broader compliance programme and reviewed by qualified legal and "
        "compliance professionals. "
        "\n\n"
        "The compliance readiness score is calculated based on the mapping between ARTP test "
        "results and framework requirements as defined in the ARTP compliance framework mappings. "
        "The mapping and thresholds are configurable and should be reviewed and validated by "
        "compliance stakeholders to ensure alignment with the organisation's specific regulatory "
        "obligations and risk appetite. "
        "\n\n"
        f"Report generated on {datetime.now().strftime('%B %d, %Y at %H:%M UTC')} | "
        f"ARTP v1.0.0 | Framework: {fw['framework_name']} ({fw['framework_version']})"
    )

    story.append(Paragraph(disclaimer_text, styles["CompDisclaimer"]))

    # Build
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return file_path
