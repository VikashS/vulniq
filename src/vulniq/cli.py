import argparse
import json
import re
from pathlib import Path

from langgraph.types import Command
from vulniq.schemas import Finding
from vulniq.ollama_client import OllamaClient
from vulniq.graph import build_graph
from vulniq.config import settings
from vulniq.report import save_report
from vulniq.trivy_scanner import run_trivy_scan
from vulniq.solution_memory import SQLiteSolutionMemory


def _review_one(finding: Finding, llm: OllamaClient, evidence: dict | None = None):
    print(f"\nAnalysing: {finding.title}")
    print(f"Finding ID: {finding.finding_id} | Severity: {finding.scanner_severity} | CVSS: {finding.cvss}")
    memory = SQLiteSolutionMemory(Path(settings.output_dir) / "vulniq_memory.db")
    graph = build_graph(llm, solution_memory=memory)
    config = {"configurable": {"thread_id": finding.finding_id}}
    graph.invoke({"finding": finding.model_dump(), "evidence": evidence or {}}, config=config)
    while graph.get_state(config).next:
        state = graph.get_state(config).values
        for label, key in [
            ("INVESTIGATION", "investigation"),
            ("BUSINESS IMPACT", "impact"),
            ("RISK", "risk"),
            ("REMEDIATION PROPOSAL", "remediation"),
        ]:
            print(f"\n--- {label} ---\n{json.dumps(state.get(key, {}), indent=2, ensure_ascii=False)}")
        print("\nHuman review required. No fix will be applied.")
        decision = input("Decision [approve/reject/revise]: ").strip().lower()
        if decision not in {"approve", "reject", "revise"}:
            print("Enter approve, reject or revise.")
            continue
        reviewer = input("Reviewer identifier: ").strip() or "local-user"
        comment = input("Review comment: ").strip()
        graph.invoke(Command(resume={"decision": decision, "reviewer": reviewer, "comment": comment}), config=config)
        if decision == "revise":
            print("Revision recorded; proposal regeneration is not implemented in this POC.")
    final_state = graph.get_state(config).values
    json_path, markdown_path = save_report(final_state, settings.output_dir)
    print(f"\nWorkflow status: {final_state.get('status')}\nJSON report: {json_path}\nReadable report: {markdown_path}")
    if final_state.get("status") == "approved_for_validation":
        answer = (
            input("Have you applied the fix AND completed a clean post-fix scan and regression tests? [yes/no]: ")
            .strip()
            .lower()
        )
        if answer == "yes":
            reviewer = (final_state.get("human_decision") or {}).get("reviewer", "local-user")
            note = input("Record validation evidence (e.g. post-scan report path, CI run, test result): ").strip()
            memory.save_validated_solution(
                final_state["finding"],
                final_state["remediation"],
                reviewer,
                note or "Reviewer attested that post-fix scan and regression tests passed.",
            )
            print("Saved as a human-attested validated precedent in outputs/vulniq_memory.db")
        else:
            print("Not saved as a validated solution. Approval alone is not validation.")
    return final_state


def run(input_path: Path):
    if not input_path.exists():
        raise SystemExit(f"Input file not found: {input_path}")
    finding = Finding.model_validate(json.loads(input_path.read_text(encoding="utf-8")))
    _run_health_check_and_review([finding])


def run_image_scan(image: str, limit: int, output_path: Path | None = None):
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", image)[:80]
    scan_path = output_path or (Path(settings.output_dir) / "scans" / f"trivy_{safe_name}.json")
    print(f"Scanning public/local image with Trivy: {image}")
    findings = run_trivy_scan(image, scan_path)
    normalised_path = scan_path.with_name(scan_path.stem + "_normalised.json")
    normalised_path.write_text(
        json.dumps([f.model_dump() for f in findings], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\nTrivy raw report: {scan_path}")
    print(f"Normalised findings: {normalised_path}")
    print(f"Total vulnerability findings: {len(findings)}")
    if not findings:
        print("No vulnerability records were returned by Trivy for this image.")
        return
    findings.sort(
        key=lambda f: ({"critical": 4, "high": 3, "medium": 2, "low": 1}.get(f.scanner_severity, 0), f.cvss or 0),
        reverse=True,
    )
    print("\nTop findings:")
    for index, finding in enumerate(findings[: min(limit, len(findings))]):
        print(
            f"[{index}] {finding.scanner_severity.upper():8} CVSS={finding.cvss!s:4} {finding.vulnerability_id or finding.cve_id} | {finding.package} {finding.installed_version} -> {finding.fixed_version or 'no fix listed'}"
        )
    selected = findings[:limit]
    print(f"\nStarting VulnIQ multi-agent analysis for {len(selected)} finding(s).")
    _run_health_check_and_review(selected)


def _run_health_check_and_review(findings: list[Finding]):
    llm = OllamaClient()
    if not llm.health():
        raise SystemExit(
            f"Cannot reach Ollama at {settings.ollama_base_url}. Start `ollama serve` and pull the configured model."
        )
    print(f"Using local model: {llm.model}")
    for finding in findings:
        _review_one(finding, llm)


def main():
    parser = argparse.ArgumentParser(description="VulnIQ local vulnerability multi-agent POC")
    parser.add_argument("--input", type=Path, help="Analyse an existing normalised Finding JSON")
    parser.add_argument("--scan-image", help="Run Trivy against an image, e.g. python:3.10-slim")
    parser.add_argument(
        "--limit", type=int, default=1, help="Maximum number of findings to send through the LLM workflow (default: 1)"
    )
    parser.add_argument("--trivy-output", type=Path, help="Optional path for raw Trivy JSON report")
    args = parser.parse_args()
    if args.scan_image:
        run_image_scan(args.scan_image, max(1, args.limit), args.trivy_output)
    elif args.input:
        run(args.input)
    else:
        parser.error("Provide either --input FINDING.json or --scan-image IMAGE")
