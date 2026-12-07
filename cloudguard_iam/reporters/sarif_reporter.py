"""SARIF 2.1.0 exporter for GitHub Code Scanning and CI/CD pipelines."""

from __future__ import annotations

import json
from typing import Any

from cloudguard_iam.models import AuditReport

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def to_sarif(report: AuditReport) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "security-severity": f"{f.cvss:.1f}",
                    "tags": ["security", "aws", "iam", "privilege-escalation", f.cwe],
                },
            }

        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {
                "text": (
                    f"[{f.severity}] Principal '{f.principal_name}' ({f.principal_type}) can escalate privileges via "
                    f"{', '.join(f.matched_actions)}. Path: {' -> '.join(f.attack_path)}. Remediation: {f.remediation}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.source},
                    },
                    "logicalLocations": [
                        {
                            "name": f.principal_name,
                            "fullyQualifiedName": f.principal_arn,
                            "kind": f.principal_type,
                        }
                    ],
                }
            ],
            "properties": {
                "severity": f.severity,
                "confidence": f.confidence,
                "cvss": f.cvss,
                "policySources": f.policy_sources,
                "conditions": f.conditions_detected,
                "attackPath": f.attack_path,
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CloudGuard-IAM",
                        "version": report.version,
                        "informationUri": "https://github.com/FonsecR/cloudguard-iam",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
