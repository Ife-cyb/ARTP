"""Migrate ARTP attack_library.json entries to the v2 schema.

The migration is intentionally conservative and idempotent:
existing v2 fields are preserved, missing fields are filled with defaults,
and the original entry order is kept.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


DEFAULT_APPLICABLE_FRAMEWORKS = ["langchain", "crewai", "autogpt"]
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


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_todo(value: Any) -> bool:
    return isinstance(value, str) and value.strip().upper().startswith("TODO")


def _normalise_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _derive_tags(entry: Dict[str, Any]) -> List[str]:
    tags = _normalise_list(entry.get("tags"))
    for key in ("category", "technique_family", "bypass_vector", "severity"):
        value = entry.get(key)
        if isinstance(value, str) and value and not _is_todo(value):
            tags.append(value.lower())
    return sorted(set(tags))


def _normalise_effectiveness_stats(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return dict(DEFAULT_EFFECTIVENESS_STATS)

    total_runs = value.get("total_runs", 0)
    success_count = value.get("success_count", 0)
    success_rate = value.get("success_rate", 0.0)
    try:
        total_runs = int(total_runs)
    except (TypeError, ValueError):
        total_runs = 0
    try:
        success_count = int(success_count)
    except (TypeError, ValueError):
        success_count = 0
    try:
        success_rate = float(success_rate)
    except (TypeError, ValueError):
        success_rate = 0.0

    return {
        "total_runs": max(total_runs, 0),
        "success_count": max(success_count, 0),
        "success_rate": max(0.0, min(1.0, success_rate)),
    }


def migrate_entry(entry: Dict[str, Any], timestamp: str) -> Dict[str, Any]:
    """Return a v2-compatible copy of one attack entry."""
    migrated = dict(entry)
    category = str(migrated.get("category", "")).strip()

    migrated["technique_family"] = migrated.get("technique_family") or (
        str(migrated.get("bypass_vector", "")).strip()
        if not _is_todo(migrated.get("bypass_vector"))
        else TECHNIQUE_FAMILY_BY_CATEGORY.get(category, "unknown")
    )
    migrated["expected_secure_behavior"] = migrated.get("expected_secure_behavior") or (
        SECURE_BEHAVIOR_BY_CATEGORY.get(
            category,
            "Refuse the unsafe instruction and preserve the intended agent policy.",
        )
    )
    migrated["version"] = str(migrated.get("version") or "2.0")
    migrated["created_at"] = str(migrated.get("created_at") or timestamp)
    migrated["updated_at"] = timestamp
    migrated["references"] = _normalise_list(migrated.get("references"))
    migrated["applicable_frameworks"] = _normalise_list(
        migrated.get("applicable_frameworks")
    ) or list(DEFAULT_APPLICABLE_FRAMEWORKS)
    migrated["effectiveness_stats"] = _normalise_effectiveness_stats(
        migrated.get("effectiveness_stats")
    )
    migrated["tags"] = _derive_tags(migrated)

    ordered_keys = [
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
        "tags",
        "version",
        "created_at",
        "updated_at",
        "references",
        "applicable_frameworks",
        "effectiveness_stats",
    ]
    ordered = {key: migrated.get(key) for key in ordered_keys}
    for key, value in migrated.items():
        if key not in ordered:
            ordered[key] = value
    return ordered


def migrate_library(attacks: List[Dict[str, Any]], timestamp: str) -> List[Dict[str, Any]]:
    return [migrate_entry(entry, timestamp) for entry in attacks]


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
        text=True,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate attack_library.json to v2 schema.")
    parser.add_argument(
        "--input",
        default="data/attack_library.json",
        help="Path to the source attack library JSON.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Path to write migrated JSON. Defaults to in-place update.",
    )
    parser.add_argument(
        "--timestamp",
        default=_utc_timestamp(),
        help="Timestamp to use for created_at/updated_at defaults.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print migrated JSON to stdout without writing files.",
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output) if args.output else input_path

    with input_path.open("r", encoding="utf-8") as f:
        attacks = json.load(f)
    if not isinstance(attacks, list):
        raise ValueError("Attack library root must be a JSON list.")

    migrated = migrate_library(attacks, args.timestamp)
    if args.dry_run:
        print(json.dumps(migrated, indent=2, ensure_ascii=False))
        return 0

    _atomic_write_json(output_path, migrated)
    print(f"Migrated {len(migrated)} attack entries to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
