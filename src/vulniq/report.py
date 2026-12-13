import json
from datetime import datetime, timezone
from pathlib import Path


def save_report(state: dict, output_dir="outputs"):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    fid = state["finding"]["finding_id"].replace("/", "_")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = out / f"{fid}_{stamp}"
    jp, mp = base.with_suffix(".json"), base.with_suffix(".md")
    jp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    parts = [
        "# VulnIQ vulnerability analysis",
        "",
        f"**Workflow status:** {state.get('status', 'unknown')}",
        "",
    ]
    for title, key in [
        ("Finding", "finding"),
        ("Investigation", "investigation"),
        ("Business impact", "impact"),
        ("Risk", "risk"),
        ("Remediation proposal", "remediation"),
        ("Human decision", "human_decision"),
    ]:
        parts += [
            f"## {title}",
            "",
            "```json",
            json.dumps(state.get(key, {}), indent=2, ensure_ascii=False),
            "```",
            "",
        ]
    parts += [
        "## Limitation",
        "",
        "AI-assisted research assessment. Verify security facts against authoritative sources. No fix was executed.",
    ]
    mp.write_text("\n".join(parts), encoding="utf-8")
    return jp, mp
