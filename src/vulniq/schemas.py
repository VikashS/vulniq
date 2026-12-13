from typing import Literal
from pydantic import BaseModel, Field, ConfigDict


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: str = Field(min_length=1, max_length=128)
    source: str
    finding_type: Literal["sast", "dast", "sca", "container", "cloud_config", "other"]
    title: str
    description: str = ""
    vulnerability_id: str | None = None
    cve_id: str | None = None  # retained for compatibility with the original POC
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    resource_id: str
    application: str
    scanner_severity: Literal["critical", "high", "medium", "low", "unknown"] = "unknown"
    cvss: float | None = Field(default=None, ge=0, le=10)
    internet_exposed: bool = False
    asset_criticality: Literal["critical", "high", "medium", "low", "unknown"] = "unknown"
    data_classification: Literal["public", "internal", "confidential", "restricted", "unknown"] = "unknown"
    evidence: list[str] = Field(default_factory=list)
    business_context: dict = Field(default_factory=dict)


class Investigation(BaseModel):
    status: Literal["confirmed", "likely", "unconfirmed", "not_affected"]
    summary: str
    affected_conditions: list[str] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    references_to_verify: list[str] = Field(default_factory=list)


class Impact(BaseModel):
    technical_consequences: list[str] = Field(default_factory=list)
    business_consequences: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)


class Remediation(BaseModel):
    recommendation: str
    steps: list[str] = Field(default_factory=list)
    proposed_fixed_version: str | None = None
    compatibility_risks: list[str] = Field(default_factory=list)
    verification_tests: list[str] = Field(default_factory=list)
    rollback_plan: list[str] = Field(default_factory=list)
    evidence_to_confirm: list[str] = Field(default_factory=list)
