"""Identity graph builder (AssumeRole + PassRole) and Blast Radius calculator."""

from __future__ import annotations

from collections import deque

from cloudguard_iam.engine.evaluator import (
    evaluate_action,
    is_effective_admin,
    trust_policy_allows_principal,
    trust_policy_allows_service,
)
from cloudguard_iam.models import AttackHop, BlastRadiusSummary, IAMPrincipal, IAMSnapshot, Severity

PASSROLE_SERVICES: tuple[tuple[str, str], ...] = (
    ("lambda:CreateFunction", "lambda.amazonaws.com"),
    ("ec2:RunInstances", "ec2.amazonaws.com"),
    ("cloudformation:CreateStack", "cloudformation.amazonaws.com"),
    ("glue:CreateDevEndpoint", "glue.amazonaws.com"),
)


def build_identity_graph(snapshot: IAMSnapshot) -> dict[str, list[AttackHop]]:
    """Build directed adjacency list of verified AssumeRole and PassRole transitions."""
    roles = [p for p in snapshot.principals if p.principal_type == "role"]
    adj: dict[str, list[AttackHop]] = {p.name: [] for p in snapshot.principals}

    for principal in snapshot.principals:
        if principal.principal_type == "group":
            continue

        for target_role in roles:
            if target_role.name == principal.name:
                continue

            # 1. Bidirectional sts:AssumeRole edge
            assume_eval = evaluate_action(principal, "sts:AssumeRole", target_role.arn)
            if assume_eval.allowed:
                trusted, trust_conds = trust_policy_allows_principal(
                    target_role.trust_policy, principal, snapshot.account_id
                )
                if trusted:
                    adj[principal.name].append(AttackHop(
                        source=principal.name,
                        action="sts:AssumeRole",
                        target=target_role.name,
                        policy_name=", ".join(assume_eval.policy_sources) or "policy",
                        conditions=list(dict.fromkeys(assume_eval.conditions + trust_conds)),
                    ))

            # 2. iam:PassRole + compute service edge
            for compute_action, svc_principal in PASSROLE_SERVICES:
                if not trust_policy_allows_service(target_role.trust_policy, svc_principal):
                    continue
                pass_eval = evaluate_action(
                    principal, "iam:PassRole", target_role.arn, passed_to_service=svc_principal
                )
                comp_eval = evaluate_action(principal, compute_action, "*")
                if pass_eval.allowed and comp_eval.allowed:
                    adj[principal.name].append(AttackHop(
                        source=principal.name,
                        action=f"iam:PassRole+{compute_action}",
                        target=target_role.name,
                        policy_name=", ".join(dict.fromkeys(pass_eval.policy_sources + comp_eval.policy_sources)),
                        conditions=list(dict.fromkeys(pass_eval.conditions + comp_eval.conditions)),
                    ))
                    break

    return adj


def find_attack_chains(
    snapshot: IAMSnapshot,
    adj: dict[str, list[AttackHop]],
    max_depth: int = 6,
) -> list[list[AttackHop]]:
    """Find cycle-safe escalation chains terminating at privileged roles."""
    by_name = {p.name: p for p in snapshot.principals}
    admin_names = {p.name for p in snapshot.principals if is_effective_admin(p)}
    chains: list[list[AttackHop]] = []

    for principal in snapshot.principals:
        if principal.principal_type == "group" or principal.name in admin_names:
            continue

        queue: deque[tuple[str, list[AttackHop], set[str]]] = deque([(principal.name, [], {principal.name})])
        while queue:
            current, path, visited = queue.popleft()
            if len(path) >= max_depth:
                continue
            for hop in adj.get(current, []):
                if hop.target in visited:
                    continue
                new_path = path + [hop]
                if hop.target in admin_names:
                    chains.append(new_path)
                elif hop.target in by_name:
                    queue.append((hop.target, new_path, visited | {hop.target}))

    return chains


def calculate_blast_radius(
    snapshot: IAMSnapshot,
    adj: dict[str, list[AttackHop]],
    findings_by_principal: dict[str, int],
    max_depth: int = 6,
) -> list[BlastRadiusSummary]:
    """Compute a 0–100 Blast Radius score per principal based on reachability and vectors."""
    admin_names = {p.name for p in snapshot.principals if is_effective_admin(p)}
    summaries: list[BlastRadiusSummary] = []

    for p in snapshot.principals:
        if p.principal_type == "group":
            continue

        # BFS reachable roles
        reachable: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(p.name, 0)])
        while queue:
            cur, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for hop in adj.get(cur, []):
                if hop.target not in reachable and hop.target != p.name:
                    reachable.add(hop.target)
                    queue.append((hop.target, depth + 1))

        vectors = findings_by_principal.get(p.name, 0)
        reaches_admin = (p.name in admin_names) or bool(reachable & admin_names) or vectors > 0
        has_wildcard = any(
            stmt.effect == "Allow" and "*" in stmt.resources
            for pol in p.policies
            for stmt in pol.document.statements
        )

        score = 0
        if p.name in admin_names:
            score += 65
        elif reachable & admin_names:
            score += 55
        elif vectors > 0:
            score += 50
        score += min(30, vectors * 15)
        score += min(20, len(reachable) * 8)
        if has_wildcard and (vectors > 0 or p.name in admin_names):
            score += 10
        score = min(100, score)

        tier: Severity = (
            "CRITICAL" if score >= 75 else
            "HIGH" if score >= 50 else
            "MEDIUM" if score >= 25 else
            "LOW"
        )

        summaries.append(BlastRadiusSummary(
            principal_name=p.name,
            principal_arn=p.arn,
            principal_type=p.principal_type,
            score=score,
            tier=tier,
            reaches_admin=reaches_admin,
            reachable_roles=sorted(reachable),
            escalation_vectors=vectors,
            wildcard_resources=has_wildcard,
        ))

    summaries.sort(key=lambda s: (-s.score, s.principal_name))
    return summaries
