from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from langgraph.types import interrupt
from langgraph.checkpoint.memory import MemorySaver
from vulniq.agents import InvestigationAgent, ImpactAgent, RemediationAgent
from vulniq.risk import calculate_risk


class WorkflowState(TypedDict, total=False):
    finding: dict
    evidence: dict
    investigation: dict
    impact: dict
    risk: dict
    remediation: dict
    human_decision: dict
    status: str
    prior_solutions: list


def build_graph(llm, solution_memory=None):
    investigator, impact_agent, remediation_agent = InvestigationAgent(llm), ImpactAgent(llm), RemediationAgent(llm)

    def investigate(s):
        return {"investigation": investigator.run(s["finding"], s.get("evidence", {}))}

    def impact(s):
        return {"impact": impact_agent.run(s["finding"], s["investigation"])}

    def risk(s):
        return {"risk": calculate_risk(s["finding"], s["investigation"], s.get("evidence", {}))}

    def remediate(s):
        prior = solution_memory.find_solutions(s["finding"]) if solution_memory else []
        return {
            "prior_solutions": prior,
            "remediation": remediation_agent.run(s["finding"], s["investigation"], s["impact"], s["risk"], prior),
        }

    def human_review(s):
        decision = interrupt(
            {
                "message": "Review the analysis and remediation proposal.",
                "finding_id": s["finding"]["finding_id"],
                "risk": s["risk"],
                "investigation": s["investigation"],
                "impact": s["impact"],
                "remediation": s["remediation"],
                "allowed_decisions": ["approve", "reject", "revise"],
            }
        )
        return {"human_decision": decision, "status": decision["decision"]}

    def finish(s):
        return {"status": "approved_for_validation"}

    def stop(s):
        return {"status": s.get("human_decision", {}).get("decision", "rejected")}

    def route(s):
        return "finish" if s.get("human_decision", {}).get("decision") == "approve" else "stop"

    b = StateGraph(WorkflowState)
    for name, fn in [
        ("investigate", investigate),
        ("impact", impact),
        ("risk", risk),
        ("remediate", remediate),
        ("human_review", human_review),
        ("finish", finish),
        ("stop", stop),
    ]:
        b.add_node(name, fn)
    b.add_edge(START, "investigate")
    b.add_edge("investigate", "impact")
    b.add_edge("impact", "risk")
    b.add_edge("risk", "remediate")
    b.add_edge("remediate", "human_review")
    b.add_conditional_edges("human_review", route, {"finish": "finish", "stop": "stop"})
    b.add_edge("finish", END)
    b.add_edge("stop", END)
    return b.compile(checkpointer=MemorySaver())
