from vulniq import prompts
from vulniq.schemas import Impact, Investigation, Remediation


class InvestigationAgent:
    def __init__(self, llm):
        self.llm = llm

    def run(self, finding, evidence):
        return self.llm.generate_structured(
            prompts.INVESTIGATION,
            {"finding": finding, "external_evidence": evidence},
            Investigation,
        ).model_dump()


class ImpactAgent:
    def __init__(self, llm):
        self.llm = llm

    def run(self, finding, investigation):
        return self.llm.generate_structured(
            prompts.IMPACT,
            {
                "finding": finding,
                "investigation": investigation,
                "business_context": finding.get("business_context", {}),
            },
            Impact,
        ).model_dump()


class RemediationAgent:
    def __init__(self, llm):
        self.llm = llm

    def run(self, finding, investigation, impact, risk):
        return self.llm.generate_structured(
            prompts.REMEDIATION,
            {
                "finding": finding,
                "investigation": investigation,
                "impact": impact,
                "risk": risk,
            },
            Remediation,
        ).model_dump()
