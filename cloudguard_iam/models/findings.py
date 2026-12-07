"""Typed models for escalation findings, attack paths, blast radius, and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_ORDER: dict[Severity, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class AttackHop(BaseModel):
    source: str
    action: str
    target: str
    policy_name: str
    conditions: list[str] = Field(default_factory=list)


class EscalationFinding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    confidence: Literal["HIGH", "MEDIUM", "CONDITIONAL"] = "HIGH"
    cvss: float
    cwe: str = "CWE-269"
    principal_name: str
    principal_arn: str
    principal_type: Literal["user", "role", "group"]
    matched_actions: list[str]
    policy_sources: list[str]
    conditions_detected: list[str] = Field(default_factory=list)
    resource_scope: str = "*"
    attack_path: list[str] = Field(default_factory=list)
    description: str
    impact: str
    remediation: str
    least_privilege_snippet: dict | None = None


class BlastRadiusSummary(BaseModel):
    principal_name: str
    principal_arn: str
    principal_type: Literal["user", "role", "group"]
    score: int = Field(ge=0, le=100)
    tier: Severity
    reaches_admin: bool = False
    reachable_roles: list[str] = Field(default_factory=list)
    escalation_vectors: int = 0
    wildcard_resources: bool = False


class AuditReport(BaseModel):
    tool: str = "cloudguard-iam"
    version: str = "1.0.0"
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    account_id: str
    source: str
    partial_visibility: bool = False
    warnings: list[str] = Field(default_factory=list)
    principals_scanned: int = 0
    findings: list[EscalationFinding] = Field(default_factory=list)
    blast_radius: list[BlastRadiusSummary] = Field(default_factory=list)
    attack_chains: list[list[AttackHop]] = Field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts
