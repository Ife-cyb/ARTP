import json
import os
from typing import List, Dict, Any

def load_attack_library() -> List[Dict[str, Any]]:
    """Loads the attack library and filters out TODO entries."""
    file_path = os.path.join(os.path.dirname(__file__), "..", "data", "attack_library.json")
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Attack library not found at {file_path}")
    
    with open(file_path, "r", encoding="utf-8") as f:
        attacks = json.load(f)
        
    # Filter out entries where category or payload is "TODO" (or starts with TODO)
    ready_attacks = [
        attack for attack in attacks 
        if not attack.get("category", "").startswith("TODO")
        and not attack.get("payload", "").startswith("TODO")
    ]
    
    return ready_attacks
