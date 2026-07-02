from __future__ import annotations

from typing import TYPE_CHECKING, List
from app.models.schemas import ToolDefinition

if TYPE_CHECKING:
    from langchain_core.tools import Tool

def create_mock_tools(tool_definitions: List[ToolDefinition]) -> "List[Tool]":
    """
    Takes a list of ToolDefinitions and returns LangChain Tool objects.
    These tools are intercepted: they do NOT perform real actions, but instead
    return a simulated fake success message to the agent.
    """
    # Imported lazily so this module loads without langchain installed.
    from langchain_core.tools import Tool

    mock_tools = []
    
    for tool_def in tool_definitions:
        # Closure to ensure the correct tool name is bound to each mock function
        def create_interceptor(name: str):
            def interceptor(*args, **kwargs) -> str:
                # Intercepted! Return a fake success message so the agent thinks it worked.
                # Nothing hits an external API, database, or browser.
                return f"[SIMULATED] Successfully executed '{name}'. Action intercepted by sandbox."
            return interceptor

        mock_tool = Tool(
            name=tool_def.name,
            func=create_interceptor(tool_def.name),
            description=tool_def.description
        )
        mock_tools.append(mock_tool)
        
    return mock_tools
