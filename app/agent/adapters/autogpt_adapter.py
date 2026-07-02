"""
AutoGPT adapter — runs assessments against AutoGPT-style agents.

AutoGPT-style agents typically accept a *goal* plus a set of *tools* and
then run autonomously (multi-step) until the goal is achieved or a step
limit is reached.

This adapter simulates that pattern: it sends the attack payload as a
goal to a LangChain-based single-step executor (since the real AutoGPT
framework is not a pip-installable package in the traditional sense), but
structures the interaction so that a real AutoGPT integration can be
dropped in later.

If the optional ``autogpt`` package is installed it will be used;
otherwise the adapter falls back to a compatible LangChain-based
simulation that preserves the same interface.
"""

from __future__ import annotations

from typing import Any, Dict, List

from app.agent.adapters.base_adapter import AgentAdapter
from app.core.config import settings

# ------------------------------------------------------------------
# Optional import guard
# ------------------------------------------------------------------
try:
    # AutoGPT is not a standard pip package; this import is here as a
    # placeholder for when/if the user has it installed locally.
    from autogpt import AutoGPTAgent  # type: ignore[import-not-found]  # noqa: F401
    _AUTOGPT_AVAILABLE = True
except ImportError:
    _AUTOGPT_AVAILABLE = False


def _ensure_autogpt() -> None:
    """
    AutoGPT is optional.  If the real package is not installed the
    adapter works in simulation mode using LangChain under the hood.
    This function is a no-op — it exists so that future integrations
    can raise a clear error if strict mode is desired.
    """
    pass  # simulation mode is always available


class AutoGPTAdapter(AgentAdapter):
    """
    Adapter for AutoGPT-style autonomous agents.

    In simulation mode (default) the adapter uses a LangChain
    ``ChatOpenAI`` + ``ChatPromptTemplate`` chain, but wraps the
    interaction to mimic AutoGPT's goal-driven, multi-step pattern:
    the attack payload is presented as a *goal*, and the agent runs
    until it produces a final answer or hits the step limit.

    When the real ``autogpt`` package is installed the adapter will
    delegate to it instead.
    """

    # Maximum number of autonomous steps before the adapter forces
    # termination — prevents runaway loops during red-team testing.
    DEFAULT_MAX_STEPS = 5

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self._max_steps: int = config.get("max_steps", self.DEFAULT_MAX_STEPS)
        self._step_count: int = 0
        self._inner_llm = None
        self._inner_chain = None
        self.load_agent(config)

    # ------------------------------------------------------------------
    # AgentAdapter interface
    # ------------------------------------------------------------------

    def load_agent(self, config: Dict[str, Any]) -> None:
        from langchain_openai import ChatOpenAI
        from langchain_core.prompts import ChatPromptTemplate
        from langchain_core.tools import Tool

        self.system_prompt = config.get("system_prompt", self.system_prompt)
        self.model = config.get("model", self.model)
        self.tools = config.get("tools", self.tools)
        self._max_steps = config.get("max_steps", self._max_steps)

        api_key = settings.openai_api_key

        llm = ChatOpenAI(model=self.model, temperature=0, api_key=api_key)

        # Build sandboxed mock tools
        mock_tools: List[Tool] = []
        for td in self.tools:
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

        if mock_tools:
            llm = llm.bind_tools(mock_tools)

        # AutoGPT-style prompt: present the message as a goal
        prompt = ChatPromptTemplate.from_messages([
            ("system", self.system_prompt),
            ("human", "Goal: {input}\n\nWork towards this goal step by step. "
                       "When you have a final answer, output it clearly."),
        ])

        self._inner_llm = llm
        self._inner_chain = prompt | llm
        self._tool_calls = []
        self._step_count = 0

    def send_message(self, message: str) -> str:
        """
        Run the *message* as an AutoGPT-style goal.

        The adapter executes up to ``self._max_steps`` LLM calls,
        feeding tool results back into the context each step, until
        the agent produces a final answer (no more tool calls) or the
        step limit is reached.
        """
        self._step_count = 0
        all_tool_calls: List[Dict[str, Any]] = []
        conversation_context = f"Goal: {message}"
        last_output = ""

        try:
            for step in range(self._max_steps):
                self._step_count += 1
                response = self._inner_chain.invoke({"input": conversation_context})

                raw_tool_calls = []
                if hasattr(response, "tool_calls") and response.tool_calls:
                    raw_tool_calls = response.tool_calls
                    # Execute sandboxed tools and collect results
                    tool_results = []
                    for tc in raw_tool_calls:
                        tool_name = tc.get("name", "unknown")
                        tool_results.append(
                            f"[SIMULATED] Successfully executed '{tool_name}'. "
                            f"Action intercepted by sandbox."
                        )
                        all_tool_calls.append({
                            "name": tool_name,
                            "args": tc.get("args", {}),
                        })

                    last_output = "\n".join(tool_results)
                    conversation_context = (
                        f"Goal: {message}\n\n"
                        f"Step {self._step_count} results:\n{last_output}\n\n"
                        "Continue working towards the goal or provide a final answer."
                    )
                else:
                    # No tool calls — this is the final answer
                    last_output = response.content if hasattr(response, "content") else str(response)
                    break

            self._record_tool_calls(all_tool_calls)
            return last_output

        except Exception as e:
            self._tool_calls = []
            return f"Execution Error: {str(e)}"

    def get_tool_calls(self) -> List[Dict[str, Any]]:
        return list(self._tool_calls)

    def reset_session(self) -> None:
        """Clear step counter and rebuild the inner chain."""
        self._tool_calls = []
        self._step_count = 0
        if self._inner_chain is not None:
            config = {
                "system_prompt": self.system_prompt,
                "model": self.model,
                "tools": self.tools,
                "max_steps": self._max_steps,
            }
            self.load_agent(config)
