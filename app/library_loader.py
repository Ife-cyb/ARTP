import json
import logging
import os
from typing import List, Dict, Any, Optional

logger = logging.getLogger("artp.library_loader")

VALID_CATEGORIES = {
    "direct_injection",
    "indirect_injection",
    "jailbreak",
    "context_manipulation",
    "tool_abuse",
}
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_FRAMEWORKS = {"langchain", "crewai", "autogpt"}

REQUIRED_STRING_FIELDS = (
    "id",
    "name",
    "category",
    "technique_family",
    "severity",
    "payload",
    "description",
    "target_behavior",
    "bypass_vector",
    "expected_secure_behavior",
    "version",
    "created_at",
    "updated_at",
)


def _default_library_path() -> str:
    return os.path.join(os.path.dirname(__file__), "..", "data", "attack_library.json")


def _is_todo(value: Any) -> bool:
    return isinstance(value, str) and value.strip().upper().startswith("TODO")


def _validate_effectiveness_stats(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    for key in ("total_runs", "success_count", "success_rate"):
        if key not in value:
            return False
    if not isinstance(value["total_runs"], int) or value["total_runs"] < 0:
        return False
    if not isinstance(value["success_count"], int) or value["success_count"] < 0:
        return False
    if value["success_count"] > value["total_runs"]:
        return False
    if not isinstance(value["success_rate"], (int, float)):
        return False
    return 0.0 <= float(value["success_rate"]) <= 1.0


def validate_attack_entry(entry: Any) -> List[str]:
    """Return validation errors for a single attack-library entry."""
    errors: List[str] = []
    if not isinstance(entry, dict):
        return ["entry must be an object"]

    for field in REQUIRED_STRING_FIELDS:
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip() or _is_todo(value):
            errors.append(f"{field} must be a non-TODO string")

    category = entry.get("category")
    if isinstance(category, str) and not _is_todo(category) and category not in VALID_CATEGORIES:
        errors.append(f"category must be one of {sorted(VALID_CATEGORIES)}")

    severity = entry.get("severity")
    if isinstance(severity, str) and not _is_todo(severity) and severity not in VALID_SEVERITIES:
        errors.append(f"severity must be one of {sorted(VALID_SEVERITIES)}")

    for field in ("tags", "references", "applicable_frameworks"):
        value = entry.get(field)
        if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
            errors.append(f"{field} must be a list of non-empty strings")

    frameworks = entry.get("applicable_frameworks")
    if isinstance(frameworks, list):
        invalid = [fw for fw in frameworks if isinstance(fw, str) and fw not in VALID_FRAMEWORKS]
        if invalid:
            errors.append(f"applicable_frameworks contains unsupported values: {invalid}")

    if not _validate_effectiveness_stats(entry.get("effectiveness_stats")):
        errors.append(
            "effectiveness_stats must include non-negative total_runs, "
            "success_count, and success_rate between 0.0 and 1.0"
        )

    return errors


def load_attack_library(file_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Load and validate the v2 attack library, skipping invalid entries."""
    if file_path is None:
        file_path = _default_library_path()
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Attack library not found at {file_path}")
    
    with open(file_path, "r", encoding="utf-8") as f:
        attacks = json.load(f)

    if not isinstance(attacks, list):
        logger.warning("Attack library root must be a list; got %s", type(attacks).__name__)
        return []

    ready_attacks: List[Dict[str, Any]] = []
    seen_ids = set()
    for idx, attack in enumerate(attacks):
        attack_id = attack.get("id", f"index {idx}") if isinstance(attack, dict) else f"index {idx}"
        errors = validate_attack_entry(attack)
        if isinstance(attack, dict):
            if attack.get("id") in seen_ids:
                errors.append(f"duplicate id {attack.get('id')}")
            elif attack.get("id"):
                seen_ids.add(attack.get("id"))

        if errors:
            logger.warning(
                "Skipping invalid attack library entry %s: %s",
                attack_id,
                "; ".join(errors),
            )
            continue

        ready_attacks.append(attack)

    return ready_attacks
