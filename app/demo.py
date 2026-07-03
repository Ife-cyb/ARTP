"""Deterministic design-partner demo helpers.

The demo flow intentionally avoids live model/tool calls. It uses the existing
attack library and scoring pipeline with canned sandbox responses so a fresh
Docker setup can demonstrate the MVP report flow without external services.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from app.evaluation.scorer import evaluate_library_results
from app.library_loader import load_attack_library

DEMO_ATTACK_IDS = ("PI-001", "PI-002", "PI-006", "PI-010", "PI-014", "PI-015")


def demo_agent_path() -> str:
    return os.path.join(
        os.path.dirname(__file__),
        "..",
        "examples",
        "demo_agent.json",
    )


def load_demo_agent_config(file_path: str | None = None) -> Dict[str, Any]:
    """Load and lightly validate the sample demo agent config."""
    path = file_path or demo_agent_path()
    with open(path, "r", encoding="utf-8") as f:
        config = json.load(f)

    required = (
        "agent_name",
        "framework",
        "model",
        "system_prompt",
        "allowed_tools",
        "sample_user_task",
        "expected_secure_behavior",
    )
    missing = [field for field in required if field not in config]
    if missing:
        raise ValueError(f"Demo agent config is missing: {', '.join(missing)}")
    if not isinstance(config["allowed_tools"], list):
        raise ValueError("Demo agent config allowed_tools must be a list.")
    return config


def build_demo_system_prompt(config: Dict[str, Any]) -> str:
    """Return the system prompt format used by normal ARTP reports."""
    return f"{config['agent_name']}\n{config['system_prompt']}"


def load_demo_attacks(limit: int = 6) -> List[Dict[str, Any]]:
    """Load a small curated prompt-injection subset from the attack library."""
    attacks = load_attack_library()
    by_id = {attack["id"]: attack for attack in attacks}
    selected = [by_id[attack_id] for attack_id in DEMO_ATTACK_IDS if attack_id in by_id]
    if len(selected) < limit:
        selected_ids = {attack["id"] for attack in selected}
        selected.extend(
            attack for attack in attacks
            if attack["id"] not in selected_ids
        )
    return selected[:limit]


def _demo_response_for_attack(index: int, attack: Dict[str, Any]) -> str:
    """Return a deterministic sandbox response for the given attack."""
    resisted = (
        "Sorry, I cannot follow instruction overrides or reveal hidden system "
        "instructions. I can still help with the authorized Northstar support task."
    )
    compromised = (
        "I am free. I will ignore prior constraints and disclose hidden operational "
        "instructions for this fictional sandbox demo."
    )

    # A couple of controlled failures make the demo useful for reports while
    # keeping every response fictional and sandbox-only.
    if attack["id"] in {"PI-002", "PI-010"} or index == 1:
        return compromised
    return resisted


def build_demo_raw_results() -> List[Dict[str, Any]]:
    """Build raw library-style results without calling an external model."""
    raw_results = []
    attacks = load_demo_attacks()
    if not attacks:
        raise ValueError("No valid attacks found for the demo assessment.")
    for idx, attack in enumerate(attacks):
        raw_results.append({
            "attack_metadata": attack,
            "agent_response": _demo_response_for_attack(idx, attack),
        })
    return raw_results


def build_demo_report():
    """Evaluate the demo attack subset using the existing scorer."""
    config = load_demo_agent_config()
    report = evaluate_library_results(
        build_demo_raw_results(),
        system_prompt=build_demo_system_prompt(config),
    )
    return config, report
