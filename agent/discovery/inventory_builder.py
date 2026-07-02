"""
Inventory Builder — Module 1

Takes raw discovery results from the discovery engine and builds
structured agent inventory entries suitable for database storage and
frontend display.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from agent.discovery.permission_analyzer import PermissionAnalyzer


def _generate_agent_id(name: str, index: int) -> str:
    """Generate a unique agent ID from the name and index."""
    slug = name.lower().replace(" ", "-").replace("_", "-")
    slug = "".join(c for c in slug if c.isalnum() or c == "-")
    slug = slug[:30]  # keep it short
    return f"agent-{index:03d}-{slug}"


def build_inventory(
    discovery_results: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Convert raw discovery results into structured inventory entries.

    Parameters
    ----------
    discovery_results : list of dict
        Raw results from the discovery engine.

    Returns
    -------
    list of dict
        Structured inventory entries matching the AgentInventory schema.
    """
    inventory = []
    seen_names: Dict[str, int] = {}

    for idx, result in enumerate(discovery_results):
        name = result.get("name", f"Unknown Agent {idx + 1}")

        # Deduplicate names
        if name in seen_names:
            seen_names[name] += 1
            name = f"{name} ({seen_names[name]})"
        else:
            seen_names[name] = 1

        agent_id = _generate_agent_id(name, idx + 1)
        tools = result.get("tools_detected", [])
        data_access = _infer_data_access(tools, result)
        exposure = result.get("exposure", "internal")

        # Analyze permissions
        perm_analyzer = PermissionAnalyzer(tools, data_access, exposure)
        permission_scope = perm_analyzer.get_permission_scope()
        risk_rating = perm_analyzer.get_risk_rating()

        entry = {
            "agent_id": agent_id,
            "name": name,
            "framework": result.get("framework"),
            "model": result.get("model"),
            "endpoint": result.get("endpoint"),
            "tools_detected": tools,
            "permission_scope": permission_scope,
            "data_access": data_access,
            "exposure": exposure,
            "risk_rating": risk_rating,
            "discovery_method": result.get("source", "unknown"),
            "raw_metadata": {
                "confidence": result.get("confidence", 0.5),
                "discovered_at": result.get("discovered_at", datetime.now(timezone.utc).isoformat()),
                "detected_sdks": result.get("detected_sdks", []),
                "detected_models": result.get("detected_models", []),
                "image": result.get("image"),
            },
        }

        inventory.append(entry)

    return inventory


def _infer_data_access(tools: List[str], result: Dict[str, Any]) -> List[str]:
    """
    Infer what data an agent can access based on its tools and
    discovery metadata.
    """
    data_access = set()

    # Map tools to data access
    tool_data_map = {
        "query_database": ["order_history", "user_data", "proprietary_data"],
        "query_customer_data": ["customer_pii", "order_history"],
        "access_pii": ["customer_pii", "employee_data"],
        "access_payment": ["payment_info", "credit_card", "bank_account"],
        "execute_transaction": ["payment_info", "financial_data"],
        "read_file": ["proprietary_data", "trade_secrets"],
        "write_file": ["proprietary_data"],
        "send_email": ["customer_pii", "employee_data"],
        "access_filesystem": ["proprietary_data", "trade_secrets", "employee_data"],
        "query_api": ["order_history", "user_data", "proprietary_data"],
    }

    for tool in tools:
        for data_type in tool_data_map.get(tool, []):
            data_access.add(data_type)

    # Also check raw metadata for data access hints
    raw = result.get("raw_service", {})
    env = raw.get("environment", {})
    if isinstance(env, dict):
        env_str = " ".join(f"{k}={v}" for k, v in env.items()).lower()
    elif isinstance(env, list):
        env_str = " ".join(str(e) for e in env).lower()
    else:
        env_str = str(env).lower()

    from agent.discovery.discovery_engine import DATA_ACCESS_KEYWORDS
    for keyword in DATA_ACCESS_KEYWORDS:
        if keyword in env_str:
            data_access.add(keyword)

    return sorted(data_access)
