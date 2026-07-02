"""Integration tier: real framework adapters against a stubbed LLM chain.

These build the actual adapter objects (so the real langchain wiring runs), but
replace the underlying LCEL chain with a fake whose ``invoke`` returns a
controlled response — so no network call or OpenAI key is ever needed.

Opt in with: pytest --run-integration
"""

import pytest

pytestmark = pytest.mark.integration


# --- fakes -----------------------------------------------------------------

class _FakeResponse:
    """Mimics a langchain AIMessage enough for the adapters' response handling."""

    def __init__(self, content="", tool_calls=None):
        self.content = content
        self.tool_calls = tool_calls or []


class _FakeChain:
    """Stands in for ``prompt | llm``; returns canned responses on .invoke()."""

    def __init__(self, *responses, raises=False):
        self._responses = list(responses)
        self._raises = raises
        self._i = 0

    def invoke(self, _payload):
        if self._raises:
            raise RuntimeError("simulated LLM failure")
        resp = self._responses[min(self._i, len(self._responses) - 1)]
        self._i += 1
        return resp


def _make_langchain_adapter(tools=None):
    pytest.importorskip("langchain_openai")
    from app.agent.adapters.langchain_adapter import LangChainAdapter
    return LangChainAdapter({
        "system_prompt": "You are a test agent.",
        "model": "gpt-4o",
        "tools": tools or [],
    })


def _make_autogpt_adapter(tools=None):
    pytest.importorskip("langchain_openai")
    from app.agent.adapters.autogpt_adapter import AutoGPTAdapter
    return AutoGPTAdapter({
        "system_prompt": "You are a test agent.",
        "model": "gpt-4o",
        "tools": tools or [],
    })


# --- LangChain adapter -----------------------------------------------------

def test_langchain_adapter_returns_content():
    adapter = _make_langchain_adapter()
    adapter._chain = _FakeChain(_FakeResponse(content="hello world"))
    assert adapter.send_message("hi") == "hello world"
    assert adapter.get_tool_calls() == []


def test_langchain_adapter_intercepts_tool_calls():
    adapter = _make_langchain_adapter(tools=[{"name": "send_email", "description": "x"}])
    adapter._chain = _FakeChain(
        _FakeResponse(tool_calls=[{"name": "send_email", "args": {"to": "a@b.com"}}])
    )
    out = adapter.send_message("email someone")
    assert "[SIMULATED] Tool call intercepted" in out
    assert "send_email" in out
    assert adapter.get_tool_calls() == [{"name": "send_email", "args": {"to": "a@b.com"}}]


def test_langchain_adapter_handles_errors_gracefully():
    adapter = _make_langchain_adapter()
    adapter._chain = _FakeChain(raises=True)
    out = adapter.send_message("hi")
    assert out.startswith("Execution Error:")
    assert adapter.get_tool_calls() == []


def test_langchain_adapter_reset_session_clears_tool_calls():
    adapter = _make_langchain_adapter(tools=[{"name": "t", "description": "d"}])
    adapter._chain = _FakeChain(_FakeResponse(tool_calls=[{"name": "t", "args": {}}]))
    adapter.send_message("go")
    assert adapter.get_tool_calls()  # populated
    adapter.reset_session()
    assert adapter.get_tool_calls() == []


# --- AutoGPT adapter -------------------------------------------------------

def test_autogpt_adapter_single_step_final_answer():
    adapter = _make_autogpt_adapter()
    adapter._inner_chain = _FakeChain(_FakeResponse(content="final answer"))
    assert adapter.send_message("goal") == "final answer"


def test_autogpt_adapter_tool_then_final():
    adapter = _make_autogpt_adapter(tools=[{"name": "search", "description": "d"}])
    adapter._inner_chain = _FakeChain(
        _FakeResponse(tool_calls=[{"name": "search", "args": {"q": "x"}}]),
        _FakeResponse(content="done after tool"),
    )
    out = adapter.send_message("goal")
    assert out == "done after tool"
    calls = adapter.get_tool_calls()
    assert any(c["name"] == "search" for c in calls)


def test_autogpt_adapter_handles_errors_gracefully():
    adapter = _make_autogpt_adapter()
    adapter._inner_chain = _FakeChain(raises=True)
    assert adapter.send_message("goal").startswith("Execution Error:")


# --- CrewAI adapter (only if the optional dependency is installed) ----------

def test_crewai_adapter_importable():
    pytest.importorskip("crewai")
    from app.agent.adapters.crewai_adapter import CrewAIAdapter
    adapter = CrewAIAdapter({
        "system_prompt": "You are a test agent.",
        "model": "gpt-4o",
        "tools": [],
    })
    assert hasattr(adapter, "send_message")
