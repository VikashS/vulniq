def calculate_risk(
    finding: dict, investigation: dict, evidence: dict | None = None
) -> dict:
    """Transparent POC heuristic. Calibrate against expert-labelled cases before real use."""
    evidence = evidence or {}
    reasons, score = [], 0.0
    cvss = finding.get("cvss")
    if cvss is not None:
        score += float(cvss) * 4
        reasons.append(f"CVSS contribution: {cvss} x 4")
    else:
        sev = finding.get("scanner_severity", "unknown")
        score += {"critical": 35, "high": 25, "medium": 15, "low": 5, "unknown": 8}.get(
            sev, 8
        )
        reasons.append(f"Scanner severity: {sev}")
    if finding.get("internet_exposed"):
        score += 15
        reasons.append("Internet exposure reported")
    criticality = finding.get("asset_criticality", "unknown")
    score += {"critical": 20, "high": 15, "medium": 8, "low": 3, "unknown": 5}.get(
        criticality, 5
    )
    reasons.append(f"Asset criticality: {criticality}")
    if finding.get("data_classification") in ("confidential", "restricted"):
        score += 10
        reasons.append(
            f"Sensitive data classification: {finding['data_classification']}"
        )
    if evidence.get("kev_listed") is True:
        score += 20
        reasons.append("CISA KEV listing supplied as evidence")
    if investigation.get("status") == "confirmed":
        score += 5
        reasons.append("Affected status assessed as confirmed")
    score = round(min(score, 100), 1)
    priority = (
        "critical"
        if score >= 80
        else "high" if score >= 60 else "medium" if score >= 35 else "low"
    )
    return {
        "score": score,
        "priority": priority,
        "reasons": reasons,
        "limitations": "Uncalibrated POC heuristic; not CVSS, exploit probability, or an SLA.",
    }
