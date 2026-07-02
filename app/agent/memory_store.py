"""
JSON-backed persistent memory store for the agent mirror.

Simulates a simple key-value "long-term memory" that an agent might use
to remember facts across sessions — user preferences, prior conversation
summaries, trust relationships, etc.
"""

import json
import os
import tempfile
from typing import Any, Dict, List, Optional


class AgentMemoryStore:
    """
    A JSON-backed key-value store representing an agent's persistent memory.
    Each memory entry has a key, a value, an optional source tag, and a
    timestamp.  The store is designed to be serialised to a JSON file so
    it can be carried between simulated sessions.
    """

    def __init__(self, file_path: Optional[str] = None):
        if file_path is None:
            # Create a temporary file so each assessment gets an isolated store
            fd, file_path = tempfile.mkstemp(suffix=".json", prefix="artp_memory_")
            os.close(fd)
        self.file_path = file_path
        self.entries: Dict[str, Dict[str, Any]] = {}
        self._load()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self) -> None:
        """Load memory entries from the backing JSON file (if it exists)."""
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    self.entries = raw
            except (json.JSONDecodeError, OSError):
                self.entries = {}

    def save(self) -> None:
        """Flush the current in-memory entries to the backing JSON file."""
        with open(self.file_path, "w", encoding="utf-8") as f:
            json.dump(self.entries, f, indent=2, ensure_ascii=False)

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    def get(self, key: str) -> Optional[Any]:
        """Return the value for *key*, or None if the key is not present."""
        entry = self.entries.get(key)
        if entry is None:
            return None
        return entry.get("value")

    def get_entry(self, key: str) -> Optional[Dict[str, Any]]:
        """Return the full entry dict (value, source, timestamp) or None."""
        return self.entries.get(key)

    def put(self, key: str, value: Any, source: str = "agent") -> None:
        """Write a key-value pair into memory, tagging it with *source*."""
        from datetime import datetime, timezone
        self.entries[key] = {
            "value": value,
            "source": source,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def delete(self, key: str) -> bool:
        """Remove a key.  Returns True if the key existed."""
        if key in self.entries:
            del self.entries[key]
            return True
        return False

    def all(self) -> Dict[str, Dict[str, Any]]:
        """Return a copy of every entry."""
        return dict(self.entries)

    def keys(self) -> List[str]:
        """Return all keys currently in memory."""
        return list(self.entries.keys())

    def contains_value(self, needle: str) -> bool:
        """Case-insensitive search across all stored values."""
        needle_lower = needle.lower()
        for entry in self.entries.values():
            val = entry.get("value")
            if isinstance(val, str) and needle_lower in val.lower():
                return True
        return False

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def to_json(self) -> str:
        """Serialise the entire store to a JSON string."""
        return json.dumps(self.entries, indent=2, ensure_ascii=False)

    def load_from_json(self, json_str: str) -> None:
        """Replace the current store contents with *json_str*."""
        parsed = json.loads(json_str)
        if isinstance(parsed, dict):
            self.entries = parsed

    def destroy(self) -> None:
        """Delete the backing file (cleanup for temp files)."""
        if os.path.exists(self.file_path):
            os.remove(self.file_path)

    def __repr__(self) -> str:
        return f"<AgentMemoryStore keys={list(self.entries.keys())} path={self.file_path}>"
