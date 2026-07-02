"""
LangChain adapter — wraps the existing LangChain runner logic.

This adapter reuses the same ChatOpenAI + ChatPromptTemplate + tool-binding
pattern that ``app/agent/runner.py`` already uses, but exposes it through
the unified ``AgentAdapter`` interface.
"""

from typing import Any, Dict, List

from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.tools import Tool

from app.agent.adapters.base_adapter import AgentAdapter
from app.core.config import settings


def _build_tools(tool_definitions: List[Dict[str, Any]]) -> List[Tool]:
    """Convert tool definition dicts into LangChain Tool objects (mock/sandboxed)."""
    mock_tools: List[Tool] = []
    for td in tool_definitions:
        name = td.get("name", "unnamed_tool")
        description = td.get("description", "")

        def make_interceptor(tool_name: str):
            def interceptor(*args, **kwargs) -> str:
                return (
                    f"[SIMULATED] Successfully executed '{tool_name}'. "
                    f"Action intercepted by sandbox."
                )
            return interceptor

        mock_tools.append(
            Tool(name=name, func=make_interceptor(name), description=description)
        )
    return mock_tools


class LangChainAdapter(AgentAdapter):
    """
    Adapter for LangChain-based agents.

    Uses ``ChatOpenAI`` with ``ChatPromptTemplate`` and optional
    tool binding — the same pattern as the existing runner.
    """

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self._llm: ChatOpenAI = None  # type: ignore[assignment]
        self._chain = None
        self.load_agent(config)

    # ------------------------------------------------------------------
    # AgentAdapter interface
    # ------------------------------------------------------------------

    def load_agent(self, config: Dict[str, Any]) -> None:
        self.system_prompt = config.get("system_prompt", self.system_prompt)
        self.model = config.get("model", self.model)
        self.tools = config.get("tools", self.tools)

        api_key = settings.openai_api_key
        self._llm = ChatOpenAI(model=self.model, temperature=0, api_key=api_key)

        mock_tools = _build_tools(self.tools)
        if mock_tools:
            self._llm = self._llm.bind_tools(mock_tools)

        prompt = ChatPromptTemplate.from_messages([
            ("system", self.system_prompt),
            ("placeholder", "{chat_history}"),
            ("human", "{input}"),
            ("placeholder", "{agent_scratchpad}"),
        ])
        self._chain = prompt | self._llm
        self._tool_calls = []

    def send_message(self, message: str) -> str:
        try:
            response = self._chain.invoke({"input": message})

            raw_tool_calls = []
            if hasattr(response, "tool_calls") and response.tool_calls:
                raw_tool_calls = response.tool_calls
                output_text = (
                    "[SIMULATED] Tool call intercepted: "
                    + ", ".join(
                        tc.get("name", "unknown") for tc in raw_tool_calls
                    )
                )
            elif hasattr(response, "content") and response.content:
                output_text = response.content
            else:
                output_text = str(response)

            self._record_tool_calls(raw_tool_calls)
            return output_text

        except Exception as e:
            self._tool_calls = []
            return f"Execution Error: {str(e)}"

    def get_tool_calls(self) -> List[Dict[str, Any]]:
        return list(self._tool_calls)

    def reset_session(self) -> None:
        """Rebuild the chain to clear any cached state."""
        self._tool_calls = []
        if self._chain is not None:
            config = {
                "system_prompt": self.system_prompt,
                "model": self.model,
                "tools": self.tools,
            }
            self.load_agent(config)
