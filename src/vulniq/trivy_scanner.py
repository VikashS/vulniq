"""Run Trivy against a container image and normalise its JSON findings."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from vulniq.schemas import Finding


def _cvss_score(vulnerability: dict[str, Any]) -> float | None:
    """Extract a CVSS v3/v4 score from common Trivy JSON layouts."""
    cvss = vulnerability.get("CVSS") or {}
    candidates = []
    if isinstance(cvss, dict):
        for source in ("nvd", "redhat", "ghsa", "ubuntu", "alpine", "amazon"):
            item = cvss.get(source)
            if isinstance(item, dict):
                candidates.extend([item.get("V3Score"), item.get("V4Score"), item.get("V2Score")])
        for item in cvss.values():
            if isinstance(item, dict):
                candidates.extend([item.get("V3Score"), item.get("V4Score"), item.get("V2Score")])
    for value in candidates:
        if isinstance(value, (int, float)) and 0 <= float(value) <= 10:
            return float(value)
    return None


def _safe_id(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)[:128]


def parse_trivy_report(report: dict[str, Any], image: str) -> list[Finding]:
    """Convert Trivy image JSON into the existing VulnIQ Finding contract."""
    findings: list[Finding] = []
    metadata = report.get("Metadata") or {}
    image_id = metadata.get("ImageID") or metadata.get("RepoDigests") or image
    if isinstance(image_id, list):
        image_id = ",".join(image_id)

    for result in report.get("Results") or []:
        target = result.get("Target") or "unknown-target"
        result_class = result.get("Class") or "os-pkgs"
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = vuln.get("VulnerabilityID") or "UNKNOWN-ID"
            package = vuln.get("PkgName") or "unknown-package"
            installed = vuln.get("InstalledVersion") or "unknown"
            fixed = vuln.get("FixedVersion") or None
            severity = str(vuln.get("Severity") or "unknown").lower()
            if severity not in {"critical", "high", "medium", "low"}:
                severity = "unknown"
            title = vuln.get("Title") or f"{vuln_id} in {package}"
            description = vuln.get("Description") or "No description supplied by Trivy."
            primary_url = vuln.get("PrimaryURL") or ""
            data_source = (vuln.get("DataSource") or {}).get("Name") or "Trivy vulnerability database"
            pkg_path = vuln.get("PkgPath") or ""
            cvss = _cvss_score(vuln)
            finding_id = _safe_id(f"{image}-{vuln_id}-{package}-{installed}")
            evidence = [
                f"Scanner: Trivy; result class: {result_class}; target: {target}",
                f"Image reference: {image}; image identifier: {image_id}",
                f"Package: {package}; installed version: {installed}; fixed version: {fixed or 'not supplied'}",
                f"Advisory source reported by Trivy: {data_source}",
            ]
            if primary_url:
                evidence.append(f"Primary advisory URL: {primary_url}")
            if pkg_path:
                evidence.append(f"Package path: {pkg_path}")
            if vuln.get("Layer"):
                evidence.append(f"Image layer: {vuln['Layer']}")
            findings.append(
                Finding(
                    finding_id=finding_id,
                    source="Trivy",
                    finding_type="container",
                    title=title,
                    description=description,
                    vulnerability_id=vuln_id,
                    cve_id=vuln_id if vuln_id.startswith("CVE-") else None,
                    package=package,
                    installed_version=installed,
                    fixed_version=fixed,
                    resource_id=str(image_id),
                    application=image,
                    scanner_severity=severity,
                    cvss=cvss,
                    evidence=evidence,
                    business_context={
                        "image": image,
                        "target": target,
                        "result_class": result_class,
                        "primary_url": primary_url,
                        "advisory_source": data_source,
                        "package_path": pkg_path,
                        "image_id": image_id,
                    },
                )
            )
    return findings


def run_trivy_scan(image: str, output_json: Path) -> list[Finding]:
    """Execute Trivy safely (no shell) and return normalised findings."""
    executable = shutil.which("trivy")
    if not executable:
        raise RuntimeError("Trivy was not found. Install it first, for example: brew install trivy")
    output_json.parent.mkdir(parents=True, exist_ok=True)
    command = [executable, "image", "--scanners", "vuln", "--format", "json", "--output", str(output_json), image]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise RuntimeError(
            "Trivy scan failed.\n" f"Command: {' '.join(command)}\n" f"stderr: {completed.stderr[-4000:]}"
        )
    if not output_json.exists():
        raise RuntimeError("Trivy completed but did not create its JSON report.")
    report = json.loads(output_json.read_text(encoding="utf-8"))
    return parse_trivy_report(report, image)
