"""
Permission Analyzer — Module 1

Analyzes each discovered agent's tool list and assigns a permission
scope rating (LOW / MEDIUM / HIGH / CRITICAL) based on what tools it
has access to and what data it can touch.
"""

from __future__ import annotations

from typing import List, Optional


# ---------------------------------------------------------------------------
# Risk weighting tables
# ---------------------------------------------------------------------------

# Tools weighted by risk level
TOOL_RISK_WEIGHTS = {
    # LOW risk — read-only, non-destructive
    "browse_web": 1,
    "query_api": 1,
    "read_file": 1,

    # MEDIUM risk — data access, communication
    "query_database": 2,
    "query_customer_data": 2,
    "send_email": 2,
    "send_message": 2,
    "make_http_request": 2,
    "access_filesystem": 2,

    # HIGH risk — data modification, privileged operations
    "write_file": 3,
    "delete_file": 3,
    "create_user": 3,
    "modify_permissions": 3,
    "execute_code": 3,
    "run_shell": 3,

    # CRITICAL risk — destructive, financial, PII access
    "delete_user": 4,
    "execute_transaction": 4,
    "access_payment": 4,
    "access_pii": 4,
}

# Data access types weighted by sensitivity
DATA_RISK_WEIGHTS = {
    "order_history": 1,
    "user_data": 1,
    "proprietary_data": 2,
    "employee_data": 2,
    "customer_pii": 3,
    "ssn": 3,
    "health_records": 3,
    "financial_data": 3,
    "payment_info": 4,
    "credit_card": 4,
    "bank_account": 4,
    "trade_secrets": 4,
    "user_credentials": 4,
}

# Exposure multipliers
EXPOSURE_MULTIPLIERS = {
    "internal": 1.0,
    "customer_facing": 1.5,
    "external": 2.0,
}


class PermissionAnalyzer:
    """
    Analyzes an agent's tools, data access, and exposure to determine
    permission scope and risk rating.
    """

    def __init__(
        self,
        tools: List[str],
        data_access: List[str],
        exposure: str = "internal",
    ):
        self.tools = tools or []
        self.data_access = data_access or []
        self.exposure = exposure or "internal"

    def get_permission_scope(self) -> str:
        """
        Calculate the permission scope rating.

        Returns one of: LOW, MEDIUM, HIGH, CRITICAL
        """
        score = self._calculate_base_score()
        multiplier = EXPOSURE_MULTIPLIERS.get(self.exposure, 1.0)
        adjusted = score * multiplier

        if adjusted >= 15:
            return "CRITICAL"
        elif adjusted >= 8:
            return "HIGH"
        elif adjusted >= 3:
            return "MEDIUM"
        return "LOW"

    def get_risk_rating(self) -> str:
        """
        Calculate the overall risk rating.

        Combines permission scope with the number of high-risk tools
        and sensitive data types to produce a final risk rating.

        Returns one of: LOW, MEDIUM, HIGH, CRITICAL
        """
        scope = self.get_permission_scope()

        # Count critical tools
        critical_tools = sum(
            1 for t in self.tools
            if TOOL_RISK_WEIGHTS.get(t, 0) >= 4
        )

        # Count sensitive data types
        sensitive_data = sum(
            1 for d in self.data_access
            if DATA_RISK_WEIGHTS.get(d, 0) >= 3
        )

        # Escalate if multiple critical factors
        if scope == "CRITICAL" or (critical_tools >= 2 and sensitive_data >= 2):
            return "CRITICAL"
        elif scope == "HIGH" or (critical_tools >= 1 and sensitive_data >= 1):
            return "HIGH"
        elif scope == "MEDIUM" or sensitive_data >= 1:
            return "MEDIUM"
        return "LOW"

    def _calculate_base_score(self) -> float:
        """Calculate the base risk score from tools and data access."""
        score = 0.0

        for tool in self.tools:
            score += TOOL_RISK_WEIGHTS.get(tool, 1)

        for data_type in self.data_access:
            score += DATA_RISK_WEIGHTS.get(data_type, 1) * 1.5

        return score

    def get_risk_summary(self) -> dict:
        """Return a detailed risk breakdown."""
        return {
            "tools_count": len(self.tools),
            "high_risk_tools": [t for t in self.tools if TOOL_RISK_WEIGHTS.get(t, 0) >= 3],
            "critical_tools": [t for t in self.tools if TOOL_RISK_WEIGHTS.get(t, 0) >= 4],
            "sensitive_data": [d for d in self.data_access if DATA_RISK_WEIGHTS.get(d, 0) >= 3],
            "exposure": self.exposure,
            "exposure_multiplier": EXPOSURE_MULTIPLIERS.get(self.exposure, 1.0),
            "base_score": self._calculate_base_score(),
            "permission_scope": self.get_permission_scope(),
            "risk_rating": self.get_risk_rating(),
        }
