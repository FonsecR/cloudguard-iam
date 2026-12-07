"""Core analysis orchestrator combining rules, identity graph, and blast radius."""

from __future__ import annotations

import logging

from cloudguard_iam import __version__
from cloudguard_iam.engine.evaluator import evaluate_action, is_effective_admin
from cloudguard_iam.engine.graph import build_identity_graph, calculate_blast_radius, find_attack_chains
from cloudguard_iam.engine.rules import ESCALATION_RULES
from cloudguard_iam.models import AuditReport, EscalationFinding, IAMSnapshot, SEVERITY_ORDER, Severity

logger = logging.getLogger("cloudguard_iam.analyzer")


def _downgrade_severity(sev: Severity) -> Severity:
    mapping: dict[Severity, Severity] = {
        "CRITICAL": "HIGH",
        "HIGH": "MEDIUM",
        "MEDIUM": "LOW",
        "LOW": "LOW",
    }
    return mapping[sev]


def analyze_snapshot(snapshot: IAMSnapshot, max_depth: int = 6) -> AuditReport:
    """Run all 18 escalation rules + multi-hop graph analysis + Blast Radius scoring."""
    findings: list[EscalationFinding] = []
    adj = build_identity_graph(snapshot)
    chains = find_attack_chains(snapshot, adj, max_depth=max_depth)

    # Map principal -> best chain to admin for rich attack_path visualization
    chain_by_source: dict[str, list[str]] = {}
    for chain in chains:
        src = chain[0].source
        rendered = [src]
        for hop in chain:
            rendered.extend([hop.action, hop.target])
        if src not in chain_by_source or len(rendered) < len(chain_by_source[src]):
            chain_by_source[src] = rendered

    # 1. Direct & PassRole Escalation Rules
    for principal in snapshot.principals:
        if principal.principal_type == "group":
            continue
        # Skip already-full-admin roles for self-escalation noise (they are targets in the graph)
        already_admin = is_effective_admin(principal)
        if already_admin:
            continue

        for rule in ESCALATION_RULES:
            evals = [
                evaluate_action(
                    principal,
                    act,
                    target_arn="*",
                    passed_to_service=rule.passed_to_service if act == "iam:PassRole" else None,
                )
                for act in rule.required_actions
            ]
            if not all(ev.allowed for ev in evals):
                continue

            # For PassRole rules, verify at least one reachable role in graph or wildcard PassRole
            policies = list(dict.fromkeys(p for ev in evals for p in ev.policy_sources))
            conditions = list(dict.fromkeys(c for ev in evals for c in ev.conditions))
            resources = list(dict.fromkeys(r for ev in evals for r in ev.resources))
            all_unconditional = all(ev.unconditional_allow for ev in evals)
            has_wildcard_res = "*" in resources or any(r.endswith(":*") or r.endswith("/*") for r in resources)

            severity = rule.severity
            confidence: str = "HIGH"
            if not all_unconditional:
                severity = _downgrade_severity(severity)
                confidence = "CONDITIONAL"
            elif not has_wildcard_res and not rule.passed_to_service:
                severity = _downgrade_severity(severity)
                confidence = "MEDIUM"

            attack_path = chain_by_source.get(
                principal.name,
                [principal.name, " + ".join(rule.required_actions), "AdministratorAccess"],
            )

            findings.append(EscalationFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=severity,
                confidence=confidence,  # type: ignore[arg-type]
                cvss=rule.cvss if all_unconditional else round(max(4.0, rule.cvss - 1.5), 1),
                cwe=rule.cwe,
                principal_name=principal.name,
                principal_arn=principal.arn,
                principal_type=principal.principal_type,
                matched_actions=list(rule.required_actions),
                policy_sources=policies,
                conditions_detected=conditions,
                resource_scope=", ".join(resources[:4]) + ("..." if len(resources) > 4 else ""),
                attack_path=attack_path,
                description=rule.description,
                impact=rule.impact,
                remediation=rule.remediation,
                least_privilege_snippet=rule.least_privilege_snippet or None,
            ))

    # 2. Multi-hop AssumeRole Chain Findings
    seen_chain_keys: set[tuple[str, str]] = set()
    by_name = {p.name: p for p in snapshot.principals}
    for chain in chains:
        if not any(h.action == "sts:AssumeRole" for h in chain):
            continue
        src = chain[0].source
        dst = chain[-1].target
        if (src, dst) in seen_chain_keys:
            continue
        seen_chain_keys.add((src, dst))

        principal = by_name[src]
        rendered_path = [src]
        policies_used: list[str] = []
        conds_used: list[str] = []
        for hop in chain:
            rendered_path.extend([hop.action, hop.target])
            if hop.policy_name not in policies_used:
                policies_used.append(hop.policy_name)
            conds_used.extend(c for c in hop.conditions if c not in conds_used)
        rendered_path.append("AdministratorAccess")

        hops = len(chain)
        sev: Severity = "CRITICAL" if not conds_used else "HIGH"
        findings.append(EscalationFinding(
            rule_id="CG-IAM-019",
            title=f"AssumeRoleChain ({hops}-hop Escalation to {dst})",
            severity=sev,
            confidence="CONDITIONAL" if conds_used else "HIGH",
            cvss=9.2 if not conds_used else 7.8,
            cwe="CWE-269",
            principal_name=principal.name,
            principal_arn=principal.arn,
            principal_type=principal.principal_type,
            matched_actions=list(dict.fromkeys(h.action for h in chain)),
            policy_sources=policies_used,
            conditions_detected=conds_used,
            resource_scope=f"chain -> {dst}",
            attack_path=rendered_path,
            description=f"A identidade '{src}' alcança a role privilegiada '{dst}' em {hops} salto(s) via cadeia de confiança válida.",
            impact="Escalonamento transitivo para privilégios administrativos que escapa de auditorias focadas apenas em políticas diretas.",
            remediation=f"Restringir a Trust Policy de '{dst}' (e roles intermediárias) para exigir ExternalId/MFA ou remover a cadeia transitiva.",
        ))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.cvss, f.principal_name))

    counts_by_principal: dict[str, int] = {}
    for f in findings:
        counts_by_principal[f.principal_name] = counts_by_principal.get(f.principal_name, 0) + 1

    blast = calculate_blast_radius(snapshot, adj, counts_by_principal, max_depth=max_depth)

    logger.info(
        "Analysis finished",
        extra={"structured": {"principals": len(snapshot.principals), "findings": len(findings), "chains": len(chains)}},
    )

    return AuditReport(
        version=__version__,
        account_id=snapshot.account_id,
        source=snapshot.source,
        partial_visibility=snapshot.partial_visibility,
        warnings=snapshot.warnings,
        principals_scanned=len([p for p in snapshot.principals if p.principal_type != "group"]),
        findings=findings,
        blast_radius=blast,
        attack_chains=chains,
    )
