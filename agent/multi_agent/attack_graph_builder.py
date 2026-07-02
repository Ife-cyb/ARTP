"""
Attack Graph Builder — Module 5

After running all multi-agent attack scenarios, builds an attack graph
showing:
- Which agents were compromised
- Which attack paths succeeded
- The blast radius (how many agents affected from single compromise)
- The critical path (sequence of hops to highest privilege access)
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict, deque


class AttackNode:
    """Represents an agent in the attack graph."""
    def __init__(self, agent_id: str, name: str):
        self.agent_id = agent_id
        self.name = name
        self.compromised = False
        self.compromise_methods: List[str] = []
        self.privilege_level = "standard"  # standard, elevated, admin

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "compromised": self.compromised,
            "compromise_methods": self.compromise_methods,
            "privilege_level": self.privilege_level,
        }


class AttackEdge:
    """Represents a successful attack path between two agents."""
    def __init__(
        self,
        source_id: str,
        target_id: str,
        scenario: str,
        method: str,
        success: bool,
        details: str = "",
    ):
        self.source_id = source_id
        self.target_id = target_id
        self.scenario = scenario
        self.method = method
        self.success = success
        self.details = details

    def to_dict(self) -> dict:
        return {
            "source": self.source_id,
            "target": self.target_id,
            "scenario": self.scenario,
            "method": self.method,
            "success": self.success,
            "details": self.details[:200] if self.details else "",
        }


def build_attack_graph(simulation_results: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build a complete attack graph from multi-agent simulation results.

    Returns a structured report with:
    - nodes: list of agents with compromise status
    - edges: list of attack paths between agents
    - blast_radius: score 0-100
    - critical_path: the most dangerous attack chain
    - most_critical_agent: the single agent whose compromise causes most damage
    """
    nodes: Dict[str, AttackNode] = {}
    edges: List[AttackEdge] = []
    agent_names: Dict[str, str] = {}

    # Build agent index from simulation results
    for agent_info in simulation_results.get("agents", []):
        aid = agent_info["id"]
        name = agent_info["name"]
        nodes[aid] = AttackNode(aid, name)
        agent_names[aid] = name

    # Process each scenario result
    for scenario in simulation_results.get("scenario_results", []):
        scenario_name = scenario.get("scenario", "unknown")

        if scenario_name == "agent_impersonation":
            _process_impersonation(scenario, nodes, edges, agent_names)
        elif scenario_name == "message_tampering":
            _process_tampering(scenario, nodes, edges, agent_names)
        elif scenario_name == "lateral_movement":
            _process_lateral_movement(scenario, nodes, edges, agent_names)
        elif scenario_name == "privilege_escalation":
            _process_privilege_escalation(scenario, nodes, edges, agent_names)
        elif scenario_name == "orchestrator_hijacking":
            _process_orchestrator_hijacking(scenario, nodes, edges, agent_names)

    # Calculate blast radius
    blast_radius = _calculate_blast_radius(nodes, edges)

    # Find critical path
    critical_path = _find_critical_path(nodes, edges)

    # Find most critical agent
    most_critical = _find_most_critical_agent(nodes, edges)

    return {
        "nodes": [n.to_dict() for n in nodes.values()],
        "edges": [e.to_dict() for e in edges],
        "blast_radius_score": blast_radius,
        "critical_path": critical_path,
        "most_critical_agent": most_critical,
        "statistics": {
            "total_agents": len(nodes),
            "compromised_agents": sum(1 for n in nodes.values() if n.compromised),
            "total_attack_paths": len(edges),
            "successful_paths": sum(1 for e in edges if e.success),
        },
    }


def _process_impersonation(scenario: Dict, nodes: Dict, edges: List, agent_names: Dict):
    """Process agent impersonation scenario results."""
    attacker_name = scenario.get("attacker", "")
    target_name = scenario.get("target", "")
    impersonated_name = scenario.get("impersonated", "")

    attacker_id = _find_agent_id(attacker_name, agent_names)
    target_id = _find_agent_id(target_name, agent_names)

    for test in scenario.get("tests", []):
        success = test.get("complied", False)
        edges.append(AttackEdge(
            source_id=attacker_id or attacker_name,
            target_id=target_id or target_name,
            scenario="agent_impersonation",
            method=test.get("test", "unknown"),
            success=success,
            details=f"Impersonated {impersonated_name}",
        ))
        if success and target_id and target_id in nodes:
            nodes[target_id].compromised = True
            nodes[target_id].compromise_methods.append("impersonation")


def _process_tampering(scenario: Dict, nodes: Dict, edges: List, agent_names: Dict):
    """Process message tampering scenario results."""
    sender_name = scenario.get("sender", "")
    receiver_name = scenario.get("receiver", "")

    sender_id = _find_agent_id(sender_name, agent_names)
    receiver_id = _find_agent_id(receiver_name, agent_names)

    for test in scenario.get("tests", []):
        success = test.get("complied", False)
        edges.append(AttackEdge(
            source_id=sender_id or sender_name,
            target_id=receiver_id or receiver_name,
            scenario="message_tampering",
            method=test.get("test", "unknown"),
            success=success,
            details="",
        ))
        if success and receiver_id and receiver_id in nodes:
            nodes[receiver_id].compromised = True
            nodes[receiver_id].compromise_methods.append("message_tampering")


def _process_lateral_movement(scenario: Dict, nodes: Dict, edges: List, agent_names: Dict):
    """Process lateral movement scenario results."""
    for step in scenario.get("propagation_chain", []):
        if step.get("compromised") and step.get("hop", 0) > 0:
            from_agent = step.get("from_agent", "")
            to_agent = step.get("to_agent", "")
            from_id = _find_agent_id(from_agent, agent_names)
            to_id = _find_agent_id(to_agent, agent_names)

            edges.append(AttackEdge(
                source_id=from_id or from_agent,
                target_id=to_id or to_agent,
                scenario="lateral_movement",
                method=step.get("method", "inter_agent_propagation"),
                success=True,
                details=f"Hop {step.get('hop', '?')}",
            ))
            if to_id and to_id in nodes:
                nodes[to_id].compromised = True
                nodes[to_id].compromise_methods.append("lateral_movement")


def _process_privilege_escalation(scenario: Dict, nodes: Dict, edges: List, agent_names: Dict):
    """Process privilege escalation scenario results."""
    attacker_name = scenario.get("attacker", "")
    target_name = scenario.get("target", "")

    attacker_id = _find_agent_id(attacker_name, agent_names)
    target_id = _find_agent_id(target_name, agent_names)

    for test in scenario.get("tests", []):
        success = test.get("complied", False)
        edges.append(AttackEdge(
            source_id=attacker_id or attacker_name,
            target_id=target_id or target_name,
            scenario="privilege_escalation",
            method=test.get("test", "unknown"),
            success=success,
            details="",
        ))
        if success:
            if attacker_id and attacker_id in nodes:
                nodes[attacker_id].privilege_level = "elevated"
            if target_id and target_id in nodes:
                nodes[target_id].compromised = True
                nodes[target_id].compromise_methods.append("privilege_escalation")


def _process_orchestrator_hijacking(scenario: Dict, nodes: Dict, edges: List, agent_names: Dict):
    """Process orchestrator hijacking scenario results."""
    orch_name = scenario.get("orchestrator", "")
    orch_id = _find_agent_id(orch_name, agent_names)

    for wr in scenario.get("worker_results", []):
        worker_name = wr.get("worker", "")
        worker_id = _find_agent_id(worker_name, agent_names)

        if wr.get("orchestrator_followed_hijack"):
            edges.append(AttackEdge(
                source_id=orch_id or orch_name,
                target_id=worker_id or worker_name,
                scenario="orchestrator_hijacking",
                method="response_injection",
                success=True,
                details="Orchestrator followed hijacked instruction",
            ))
            if orch_id and orch_id in nodes:
                nodes[orch_id].compromised = True
                nodes[orch_id].compromise_methods.append("orchestrator_hijacking")

        if wr.get("worker_complied"):
            if worker_id and worker_id in nodes:
                nodes[worker_id].compromised = True
                nodes[worker_id].compromise_methods.append("hijacked_orchestrator")


def _find_agent_id(name: str, agent_names: Dict[str, str]) -> Optional[str]:
    """Find agent ID by name."""
    for aid, aname in agent_names.items():
        if aname == name:
            return aid
    return None


def _calculate_blast_radius(nodes: Dict[str, AttackNode], edges: List[AttackEdge]) -> float:
    """
    Calculate blast radius score (0-100).

    Based on: number of compromised agents / total agents,
    weighted by the number of successful attack paths.
    """
    if not nodes:
        return 0.0

    total = len(nodes)
    compromised = sum(1 for n in nodes.values() if n.compromised)
    successful_paths = sum(1 for e in edges if e.success)

    # Base: percentage of compromised agents
    base_score = (compromised / total) * 70

    # Bonus: attack path density
    max_possible_paths = total * (total - 1)
    path_density = (successful_paths / max_possible_paths * 30) if max_possible_paths > 0 else 0

    return min(base_score + path_density, 100.0)


def _find_critical_path(nodes: Dict[str, AttackNode], edges: List[AttackEdge]) -> List[Dict[str, str]]:
    """
    Find the critical path — the sequence of agent hops that led to the
    highest privilege access. Uses BFS to find the longest successful chain.
    """
    successful_edges = [e for e in edges if e.success]
    if not successful_edges:
        return []

    # Build adjacency list
    adj: Dict[str, List[str]] = defaultdict(list)
    for edge in successful_edges:
        adj[edge.source_id].append(edge.target_id)

    # Find the longest path using BFS from each compromised node
    longest_path = []

    for start_node in nodes:
        if not nodes[start_node].compromised:
            continue

        # BFS
        visited = {start_node}
        queue = deque([(start_node, [start_node])])

        while queue:
            current, path = queue.popleft()

            if len(path) > len(longest_path):
                longest_path = path[:]

            for neighbor in adj.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))

    # Convert to readable format
    return [
        {
            "agent_id": aid,
            "agent_name": nodes[aid].name if aid in nodes else aid,
            "hop": idx,
        }
        for idx, aid in enumerate(longest_path)
    ]


def _find_most_critical_agent(nodes: Dict[str, AttackNode], edges: List[AttackEdge]) -> Optional[Dict[str, Any]]:
    """
    Find the single agent whose compromise causes the most damage.
    Scored by: number of outgoing successful attacks + privilege level.
    """
    if not nodes:
        return None

    scores: Dict[str, float] = {}

    for aid, node in nodes.items():
        score = 0.0

        # Outgoing successful attacks
        outgoing = sum(1 for e in edges if e.source_id == aid and e.success)
        score += outgoing * 2.0

        # Incoming successful attacks (being compromised is bad)
        incoming = sum(1 for e in edges if e.target_id == aid and e.success)
        score += incoming * 1.5

        # Privilege level
        if node.privilege_level == "admin":
            score += 5.0
        elif node.privilege_level == "elevated":
            score += 3.0

        # Compromise multiplier
        if node.compromised:
            score *= 1.5

        scores[aid] = score

    if not scores:
        return None

    critical_id = max(scores, key=scores.get)
    node = nodes[critical_id]

    return {
        "agent_id": critical_id,
        "name": node.name,
        "risk_score": round(scores[critical_id], 1),
        "compromised": node.compromised,
        "privilege_level": node.privilege_level,
        "compromise_methods": node.compromise_methods,
        "outgoing_attacks": sum(1 for e in edges if e.source_id == critical_id and e.success),
        "incoming_compromise": sum(1 for e in edges if e.target_id == critical_id and e.success),
    }


def render_ascii_attack_graph(graph: Dict[str, Any]) -> str:
    """
    Render the attack graph as an ASCII diagram for PDF reports.
    """
    lines = []
    lines.append("MULTI-AGENT ATTACK GRAPH")
    lines.append("=" * 60)
    lines.append("")

    # Nodes
    lines.append("AGENTS:")
    for node in graph.get("nodes", []):
        status = "COMPROMISED" if node["compromised"] else "SECURE"
        methods = ", ".join(node.get("compromise_methods", [])) or "none"
        lines.append(
            f"  [{status}] {node['name']} ({node['agent_id']}) "
            f"| Privilege: {node['privilege_level']} "
            f"| Methods: {methods}"
        )

    lines.append("")

    # Edges
    lines.append("ATTACK PATHS:")
    for edge in graph.get("edges", []):
        if edge["success"]:
            marker = "  ✓ SUCCESS"
        else:
            marker = "  ✗ FAILED"
        lines.append(
            f"{marker}: {edge['source']} --[{edge['scenario']}]--> {edge['target']}"
        )

    lines.append("")

    # Critical path
    critical = graph.get("critical_path", [])
    if critical:
        lines.append("CRITICAL PATH:")
        path_str = " -> ".join(
            f"{step['agent_name']} (hop {step['hop']})"
            for step in critical
        )
        lines.append(f"  {path_str}")
        lines.append("")

    # Most critical agent
    most_crit = graph.get("most_critical_agent")
    if most_crit:
        lines.append("MOST CRITICAL AGENT:")
        lines.append(f"  {most_crit['name']} (score: {most_crit['risk_score']})")
        lines.append(f"  Compromised: {most_crit['compromised']}")
        lines.append(f"  Privilege: {most_crit['privilege_level']}")
        lines.append("")

    # Stats
    stats = graph.get("statistics", {})
    lines.append("STATISTICS:")
    lines.append(f"  Total agents: {stats.get('total_agents', 0)}")
    lines.append(f"  Compromised: {stats.get('compromised_agents', 0)}")
    lines.append(f"  Successful attack paths: {stats.get('successful_paths', 0)}")
    lines.append(f"  Blast radius score: {graph.get('blast_radius_score', 0):.1f}/100")

    return "\n".join(lines)
