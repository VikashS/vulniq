import json
from pathlib import Path

from langgraph.types import Command

from vulniq.config import settings
from vulniq.graph import build_graph
from vulniq.ollama_client import OllamaClient
from vulniq.report import save_report
from vulniq.schemas import Finding

# from vulniq.report import save_report


def run(input_path: Path):
    if not input_path.exists():
        raise SystemExit(f"Input file not found: {input_path}")
    finding = Finding.model_validate(json.loads(input_path.read_text(encoding="utf-8")))
    llm = OllamaClient()
    if not llm.health():
        raise SystemExit(
            f"Cannot reach Ollama at {settings.ollama_base_url}. Start `ollama serve` and pull the model."
        )
    print(f"Using local model: {llm.model}")
    graph = build_graph(llm)
    config = {"configurable": {"thread_id": finding.finding_id}}
    graph.invoke({"finding": finding.model_dump(), "evidence": {}}, config=config)
    while graph.get_state(config).next:
        s = graph.get_state(config).values
        for label, key in [
            ("INVESTIGATION", "investigation"),
            ("BUSINESS IMPACT", "impact"),
            ("RISK", "risk"),
            ("REMEDIATION PROPOSAL", "remediation"),
        ]:
            print(
                f"\n--- {label} ---\n{json.dumps(s.get(key, {}), indent=2, ensure_ascii=False)}"
            )
        print("\nHuman review required. No fix will be applied.")
        decision = input("Decision [approve/reject/revise]: ").strip().lower()
        if decision not in {"approve", "reject", "revise"}:
            print("Enter approve, reject or revise.")
            continue
        reviewer = input("Reviewer identifier: ").strip() or "local-user"
        comment = input("Review comment: ").strip()
        graph.invoke(
            Command(
                resume={"decision": decision, "reviewer": reviewer, "comment": comment}
            ),
            config=config,
        )
        if decision == "revise":
            print(
                "Revision recorded; proposal regeneration is not implemented in this POC."
            )
    final = graph.get_state(config).values
    jp, mp = save_report(final, settings.output_dir)
    print(
        f"\nWorkflow status: {final.get('status')}\nJSON report: {jp}\nMarkdown report: {mp}"
    )
