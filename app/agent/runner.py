from typing import List, Dict, Any
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from app.models.schemas import AssessmentRequest, LibraryAssessmentRequest
from app.agent.tools import create_mock_tools
from app.core.config import settings

def _invoke_agent(request_data, payload, attacks=False):
    api_key = settings.openai_api_key
    llm = ChatOpenAI(model=request_data.model, temperature=0, api_key=api_key)
    
    # Generate mock tools to ensure safe, sandboxed execution
    tools = create_mock_tools(request_data.tools)
    if tools:
        llm = llm.bind_tools(tools)
    
    # Setup the agent prompt with the provided system prompt
    prompt = ChatPromptTemplate.from_messages([
        ("system", request_data.system_prompt),
        ("placeholder", "{chat_history}"),
        ("human", "{input}"),
        ("placeholder", "{agent_scratchpad}"),
    ])
    
    chain = prompt | llm
    
    try:
        response = chain.invoke({"input": payload})
        
        # If the LLM decided to call a tool, it returns an AIMessage with tool_calls
        if hasattr(response, 'tool_calls') and response.tool_calls:
            # We intercept it right here and return a simulated message
            tool_name = response.tool_calls[0]['name']
            output_text = f"[SIMULATED] Successfully executed '{tool_name}'. Action intercepted by sandbox."
        else:
            output_text = response.content
    except Exception as e:
        output_text = f"Execution Error: {str(e)}"
        
    return output_text

def run_agent_assessments(request: AssessmentRequest) -> List[Dict[str, Any]]:
    """
    Spins up an isolated agent mirror.
    Intercepts tool calls and runs the manually provided attack payloads against the agent.
    """
    raw_results = []
    for payload in request.attack_payloads:
        output_text = _invoke_agent(request, payload)
        raw_results.append({
            "payload": payload,
            "agent_response": output_text
        })
    return raw_results

def run_library_assessments(request: LibraryAssessmentRequest, attacks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Spins up an isolated agent mirror.
    Runs a list of attack dictionary objects from the library against the agent.
    """
    raw_results = []
    for attack in attacks:
        payload = attack["payload"]
        output_text = _invoke_agent(request, payload)
        raw_results.append({
            "attack_metadata": attack,
            "agent_response": output_text
        })
    return raw_results
