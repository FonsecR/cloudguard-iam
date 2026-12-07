"""AWS IAM policy evaluation engine with Explicit Deny, Boundary, Resource, and Condition awareness."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from cloudguard_iam.models import AttachedPolicy, IAMPrincipal, PolicyDocument, Statement


@lru_cache(maxsize=4096)
def _glob_to_regex(pattern: str, case_insensitive: bool) -> re.Pattern[str]:
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile(f"^{escaped}$", flags)


def aws_match(pattern: str, value: str, case_insensitive: bool = True) -> bool:
    if pattern == "*":
        return True
    return bool(_glob_to_regex(pattern, case_insensitive).match(value))


def statement_matches_action(stmt: Statement, action: str) -> bool:
    if stmt.actions:
        return any(aws_match(pat, action, case_insensitive=True) for pat in stmt.actions)
    if stmt.not_actions:
        return not any(aws_match(pat, action, case_insensitive=True) for pat in stmt.not_actions)
    return False


def statement_matches_resource(stmt: Statement, target_arn: str) -> bool:
    if target_arn == "*":
        # When evaluating general capability, any statement with Resource or NotResource can grant it
        return bool(stmt.resources or stmt.not_resources)
    if stmt.resources:
        return any(aws_match(pat, target_arn, case_insensitive=False) for pat in stmt.resources)
    if stmt.not_resources:
        return not any(aws_match(pat, target_arn, case_insensitive=False) for pat in stmt.not_resources)
    return False


def summarize_conditions(condition: dict[str, dict[str, Any]]) -> list[str]:
    summaries: list[str] = []
    for operator, kv in condition.items():
        if not isinstance(kv, dict):
            continue
        for key, val in kv.items():
            summaries.append(f"{operator}:{key}={val}")
    return summaries


def condition_blocks_service(condition: dict[str, dict[str, Any]], service: str) -> bool:
    """Return True if iam:PassedToService explicitly restricts passing to a different service."""
    if not condition:
        return False
    for operator, kv in condition.items():
        if not isinstance(kv, dict):
            continue
        for key, val in kv.items():
            if key.lower() == "iam:passedtoservice" and operator.lower() in ("stringequals", "stringlike"):
                allowed = [val] if isinstance(val, str) else [str(v) for v in val]
                if not any(aws_match(pat, service, case_insensitive=True) for pat in allowed):
                    return True
    return False


@dataclass
class ActionEvaluation:
    allowed: bool
    policy_sources: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    conditions: list[str] = field(default_factory=list)
    unconditional_allow: bool = False
    denied_by: str | None = None
    blocked_by_boundary: bool = False


def _eval_policies_for_action(
    policies: list[AttachedPolicy],
    action: str,
    target_arn: str = "*",
    passed_to_service: str | None = None,
) -> ActionEvaluation:
    allow_sources: list[str] = []
    allow_resources: list[str] = []
    allow_conditions: list[str] = []
    unconditional_allow = False

    for policy in policies:
        for stmt in policy.document.statements:
            if not statement_matches_action(stmt, action):
                continue
            if not statement_matches_resource(stmt, target_arn):
                continue

            # Explicit Deny without conditions overrides any Allow
            if stmt.effect == "Deny" and not stmt.condition:
                # For general target_arn="*", only wildcard resource Deny blocks globally
                if target_arn != "*" or "*" in stmt.resources or bool(stmt.not_resources):
                    return ActionEvaluation(allowed=False, denied_by=policy.name)

            if stmt.effect == "Allow":
                if passed_to_service and condition_blocks_service(stmt.condition, passed_to_service):
                    continue
                if policy.name not in allow_sources:
                    allow_sources.append(policy.name)
                for r in stmt.resources or ["*"]:
                    if r not in allow_resources:
                        allow_resources.append(r)
                if stmt.condition:
                    for c in summarize_conditions(stmt.condition):
                        if c not in allow_conditions:
                            allow_conditions.append(c)
                else:
                    unconditional_allow = True

    return ActionEvaluation(
        allowed=bool(allow_sources),
        policy_sources=allow_sources,
        resources=allow_resources,
        conditions=allow_conditions,
        unconditional_allow=unconditional_allow,
    )


def evaluate_action(
    principal: IAMPrincipal,
    action: str,
    target_arn: str = "*",
    passed_to_service: str | None = None,
) -> ActionEvaluation:
    """Evaluate effective permission applying AWS precedence: Deny > Boundary > Allow."""
    base = _eval_policies_for_action(
        principal.policies, action, target_arn=target_arn, passed_to_service=passed_to_service
    )
    if not base.allowed:
        return base

    if principal.boundary is not None:
        boundary_eval = _eval_policies_for_action(
            [principal.boundary], action, target_arn=target_arn, passed_to_service=passed_to_service
        )
        if not boundary_eval.allowed:
            return ActionEvaluation(allowed=False, blocked_by_boundary=True)
        if not boundary_eval.unconditional_allow:
            base.unconditional_allow = False
            base.conditions.extend(
                c for c in boundary_eval.conditions if c not in base.conditions
            )

    return base


def is_effective_admin(principal: IAMPrincipal) -> bool:
    """True if principal effectively has full wildcard (*:*) or full IAM control (iam:*)."""
    full_star = evaluate_action(principal, "*", "*")
    if full_star.allowed and full_star.unconditional_allow and "*" in full_star.resources:
        return True
    # Check both iam:* and s3:* to avoid flagging single-service wildcards as full admin
    iam_star = evaluate_action(principal, "iam:AttachRolePolicy", "*")
    ec2_star = evaluate_action(principal, "ec2:RunInstances", "*")
    sts_star = evaluate_action(principal, "sts:AssumeRole", "*")
    return (
        iam_star.allowed and iam_star.unconditional_allow and "*" in iam_star.resources
        and ec2_star.allowed and sts_star.allowed
    )


def trust_policy_allows_principal(trust: PolicyDocument | None, caller: IAMPrincipal, account_id: str) -> tuple[bool, list[str]]:
    """Verify if a role's trust policy permits `caller` to execute sts:AssumeRole."""
    if not trust:
        return False, []
    root_arn = f"arn:aws:iam::{account_id}:root"
    matched_conditions: list[str] = []
    allowed = False

    for stmt in trust.statements:
        if not statement_matches_action(stmt, "sts:AssumeRole"):
            continue
        aws_principals = stmt.principal.get("AWS", [])
        principal_match = any(
            p in ("*", caller.arn, root_arn, account_id) or aws_match(p, caller.arn, case_insensitive=False)
            for p in aws_principals
        )
        if not principal_match:
            continue
        if stmt.effect == "Deny" and not stmt.condition:
            return False, []
        if stmt.effect == "Allow":
            allowed = True
            matched_conditions.extend(summarize_conditions(stmt.condition))
    return allowed, matched_conditions


def trust_policy_allows_service(trust: PolicyDocument | None, service: str) -> bool:
    """Verify if a role's trust policy allows a given AWS service (e.g. lambda.amazonaws.com)."""
    if not trust:
        return False
    for stmt in trust.statements:
        if stmt.effect != "Allow":
            continue
        if not statement_matches_action(stmt, "sts:AssumeRole"):
            continue
        services = stmt.principal.get("Service", [])
        if any(aws_match(s, service, case_insensitive=True) for s in services):
            return True
    return False
