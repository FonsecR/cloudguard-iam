"""Structured JSON exporter."""

from __future__ import annotations

from cloudguard_iam.models import AuditReport


def to_json(report: AuditReport) -> str:
    return report.model_dump_json(indent=2)
