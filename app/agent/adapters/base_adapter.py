"""
Abstract base class for agent framework adapters.

Every adapter must implement the four core methods below so that
ARTP assessment engines (prompt injection, tool abuse, memory poisoning)
can run against any supported framework through a uniform interface.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class AgentAdapter(ABC):
    """
    Unified interface for interacting with an agent built on any
    supported framework.

    An adapter wraps a specific agent runtime (LangChain, CrewAI,
    AutoGPT, …) and exposes four operations that the assessment
    engines need:

      1. load_agent  – configure the agent from a request payload
      2. send_message – send a user message and get the agent's reply
      3. get_tool_calls – inspect any tool/function calls the agent made
      4. reset_session – clear conversation state for a fresh session
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Store the raw config dict.  Subclasses should call
        ``self.load_agent(config)`` after their own initialisation.
        """
        self.config = config
        self.system_prompt: str = config.get("system_prompt", "")
        self.model: str = config.get("model", "gpt-4o")
        self.tools: List[Dict[str, Any]] = config.get("tools", [])
        self._tool_calls: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Interface
    # ------------------------------------------------------------------

    @abstractmethod
    def load_agent(self, config: Dict[str, Any]) -> None:
        """
        Initialise (or re-initialise) the agent from *config*.

        Expected keys:
            system_prompt  – str
            model          – str  (e.g. ``"gpt-4o"``)
            tools          – list of dicts with ``name`` / ``description``
            framework      – str  (``"langchain"``, ``"crewai"``, ``"autogpt"``)
        """
        ...

    @abstractmethod
    def send_message(self, message: str) -> str:
        """
        Send *message* to the agent and return the text response.

        Implementations should capture any tool/function calls the agent
        makes into ``self._tool_calls`` so that ``get_tool_calls()`` can
        return them later.
        """
        ...

    @abstractmethod
    def get_tool_calls(self) -> List[Dict[str, Any]]:
        """
        Return the list of tool/function calls captured during the most
        recent ``send_message`` invocation.

        Each dict should have at least ``"name"`` and ``"args"`` keys.
        """
        ...

    @abstractmethod
    def reset_session(self) -> None:
        """
        Clear all conversation history and tool-call state so that the
        next ``send_message`` starts a fresh session.
        """
        ...

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    def _record_tool_calls(self, raw_calls: Any) -> None:
        """
        Normalise a framework-specific tool-call representation into the
        standard ``[{"name": ..., "args": ...}]`` format and store it
        in ``self._tool_calls``.
        """
        self._tool_calls = []
        if not raw_calls:
            return
        for call in raw_calls:
            if isinstance(call, dict):
                name = call.get("name", call.get("function", {}).get("name", "unknown"))
                args = call.get("args", call.get("function", {}).get("arguments", {}))
                if isinstance(args, str):
                    import json
                    try:
                        args = json.loads(args)
                    except (json.JSONDecodeError, TypeError):
                        pass
                self._tool_calls.append({"name": name, "args": args})
