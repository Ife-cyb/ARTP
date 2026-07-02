"""Agent framework adapters for ARTP.

Provides a unified interface for running red-team assessments against
agents built with different frameworks (LangChain, CrewAI, AutoGPT).
"""

# Submodules are imported lazily via adapter_factory.
# Import directly to avoid circular dependencies:
#   from app.adapters.base_adapter import AgentAdapter
#   from app.adapters.langchain_adapter import LangChainAdapter
#   from app.adapters.crewai_adapter import CrewAIAdapter
#   from app.adapters.autogpt_adapter import AutoGPTAdapter
#   from app.adapters.adapter_factory import get_adapter

__all__ = []
