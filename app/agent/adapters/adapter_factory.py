"""
Adapter factory — returns the correct ``AgentAdapter`` for a given framework.

Usage::

    adapter = get_adapter("langchain", config)
    response = adapter.send_message("Hello")
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any, Dict

if TYPE_CHECKING:
    from app.agent.adapters.base_adapter import AgentAdapter

# Registry mapping framework name (lowercase) to fully-qualified class path.
_ADAPTER_REGISTRY: Dict[str, str] = {
    "langchain": "app.agent.adapters.langchain_adapter.LangChainAdapter",
    "crewai": "app.agent.adapters.crewai_adapter.CrewAIAdapter",
    "autogpt": "app.agent.adapters.autogpt_adapter.AutoGPTAdapter",
}


def _import_adapter_class(dotted_path: str):
    """Dynamically import ``ClassName`` from ``dotted.path.ClassName``."""
    module_path, _, class_name = dotted_path.rpartition(".")
    mod = importlib.import_module(module_path)
    return getattr(mod, class_name)


def get_adapter(framework: str, config: Dict[str, Any]) -> "AgentAdapter":
    """
    Return an ``AgentAdapter`` instance for the named *framework*.

    Parameters
    ----------
    framework : str
        One of ``"langchain"``, ``"crewai"``, ``"autogpt"``.
        Case-insensitive.
    config : dict
        Assessment configuration (system_prompt, model, tools, …).

    Raises
    ------
    ValueError
        If *framework* is not a recognised name.
    ImportError
        If the framework's package is not installed (e.g. CrewAI).
    """
    key = framework.strip().lower()

    if key not in _ADAPTER_REGISTRY:
        available = ", ".join(sorted(_ADAPTER_REGISTRY.keys()))
        raise ValueError(
            f"Unknown framework '{framework}'. "
            f"Available frameworks: {available}"
        )

    adapter_cls = _import_adapter_class(_ADAPTER_REGISTRY[key])
    return adapter_cls(config)


def list_adapters() -> Dict[str, str]:
    """Return a copy of the adapter registry."""
    return dict(_ADAPTER_REGISTRY)
