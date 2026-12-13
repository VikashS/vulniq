import json
from pathlib import Path
from datetime import datetime, timezone


def _bullets(items):
    if not items:
        return "- Not supplied."
    return "\n".join(f"- {item}" for item in items)


def save_report(state: dict, output_dir="outputs"):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    fid = state["finding"]["finding_id"].replace("/", "_")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = out / f"{fid}_{stamp}"
    jp, mp = base.with_suffix(".json"), base.with_suffix(".md")
    jp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")

    f = state.get("finding", {})
    inv = state.get("investigation", {})
    impact = state.get("impact", {})
    risk = state.get("risk", {})
    fix = state.get("remediation", {})
    decision = state.get("human_decision", {})
    evidence = f.get("evidence", [])
    parts = [
        "# VulnIQ — Vulnerability remediation report",
        "",
        f"> **Workflow status:** `{state.get('status', 'unknown')}`  ",
        f"> **Finding:** `{f.get('finding_id', '')}`  ",
        f"> **Generated (UTC):** {stamp}",
        "",
        "## 1. What was found",
        "",
        f"**{f.get('title', 'Untitled finding')}**",
        "",
        f"- Vulnerability ID: `{f.get('vulnerability_id') or f.get('cve_id') or 'Not supplied'}`",
        f"- Image / application: `{f.get('application', 'Unknown')}`",
        f"- Package: `{f.get('package') or 'Unknown'}`",
        f"- Installed version: `{f.get('installed_version') or 'Unknown'}`",
        f"- Fixed version reported by scanner: `{f.get('fixed_version') or 'No fixed version reported'}`",
        f"- Scanner severity: **{str(f.get('scanner_severity', 'unknown')).upper()}**",
        f"- CVSS: **{f.get('cvss') if f.get('cvss') is not None else 'Not supplied'}**",
        "",
        "### Description",
        "",
        f.get("description") or "No description supplied by scanner.",
        "",
        "## 2. Why it matters",
        "",
        f"**Investigation assessment:** {inv.get('status', 'not assessed')}",
        "",
        inv.get("summary", "No investigation summary supplied."),
        "",
        "### Potential technical consequences",
        "",
        _bullets(impact.get("technical_consequences", [])),
        "",
        "### Potential business consequences",
        "",
        _bullets(impact.get("business_consequences", [])),
        "",
        "### Assumptions and unknowns",
        "",
        _bullets(impact.get("assumptions", []) + impact.get("unknowns", [])),
        "",
        "## 3. Risk prioritisation",
        "",
        f"**{str(risk.get('priority', 'unknown')).upper()} — {risk.get('score', 'N/A')}/100**",
        "",
        _bullets(risk.get("reasons", [])),
        "",
        f"> {risk.get('limitations', 'Risk score limitations not supplied.')}",
        "",
        "## 4. Recommended fix",
        "",
        fix.get("recommendation", "No remediation recommendation supplied."),
        "",
        "### Implementation steps",
        "",
        _bullets(fix.get("steps", [])),
        "",
        f"**Proposed fixed version:** `{fix.get('proposed_fixed_version') or f.get('fixed_version') or 'Not confirmed by scanner'}`",
        "",
        "### Compatibility risks",
        "",
        _bullets(fix.get("compatibility_risks", [])),
        "",
        "## 5. How to verify the fix",
        "",
        _bullets(fix.get("verification_tests", [])),
        "",
        "After implementing the change, rebuild the image and run Trivy against the resulting image digest. Confirm that this vulnerability is no longer present and that application regression tests pass.",
        "",
        "## 6. Rollback plan",
        "",
        _bullets(fix.get("rollback_plan", [])),
        "",
        "## 7. Evidence and references",
        "",
        _bullets(evidence),
        "",
        "### Evidence gaps",
        "",
        _bullets(inv.get("evidence_gaps", [])),
        "",
        "### Prior validated solutions retrieved",
        "",
        _bullets(
            [
                f"{x.get('vulnerability_id')} / {x.get('package')} — fixed version {x.get('fixed_version')}; reviewer {x.get('reviewer')}; source image {x.get('source_image')}. Validate applicability before reuse."
                for x in state.get("prior_solutions", [])
            ]
        ),
        "",
        "## 8. Human review",
        "",
        f"- Decision: `{decision.get('decision', 'not recorded')}`",
        f"- Reviewer: `{decision.get('reviewer', 'not recorded')}`",
        f"- Comment: {decision.get('comment', 'None')}",
        "",
        "## Important limitations",
        "",
        "This is an AI-assisted recommendation based on scanner output and supplied context. Scanner severity does not prove exploitability. Verify the vendor advisory and compatibility in your environment. No fix was executed by VulnIQ. Approval is not proof of remediation; only a post-change scan and application tests can establish validation.",
    ]
    mp.write_text("\n".join(parts), encoding="utf-8")
    return jp, mp
