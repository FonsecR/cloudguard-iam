"""Offline parsers for AWS IAM JSON exports (get-account-authorization-details), CloudGuard snapshots, and Terraform plan JSON."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from cloudguard_iam.models import AttachedPolicy, IAMPrincipal, IAMSnapshot, PolicyDocument

logger = logging.getLogger("cloudguard_iam.connectors.offline_parser")

MAX_INPUT_BYTES = 50 * 1024 * 1024  # 50 MB safety cap against memory exhaustion


class OfflineParseError(ValueError):
    """Raised when an offline IAM/Terraform file is invalid or unsafe to read."""


def _safe_load_json(path: Path) -> dict[str, Any]:
    resolved = path.resolve()
    if not resolved.exists() or not resolved.is_file():
        raise OfflineParseError(f"Arquivo não encontrado ou inválido: {path}")
    size = resolved.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise OfflineParseError(f"Arquivo excede o limite de segurança ({MAX_INPUT_BYTES // (1024 * 1024)} MB).")
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise OfflineParseError(f"JSON malformado em {path.name}: {exc}") from None
    if not isinstance(data, dict):
        raise OfflineParseError(f"A raiz de {path.name} deve ser um objeto JSON.")
    return data


def _extract_account_from_arn(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) >= 5 and parts[4] else "000000000000"


def _parse_aws_gaad(data: dict[str, Any], source_name: str) -> IAMSnapshot:
    """Parse output of `aws iam get-account-authorization-details`."""
    policy_docs: dict[str, PolicyDocument] = {}
    for pol in data.get("Policies", []):
        arn = pol.get("Arn", "")
        default_ver = pol.get("DefaultVersionId")
        for ver in pol.get("PolicyVersionList", []):
            if ver.get("VersionId") == default_ver or ver.get("IsDefaultVersion"):
                policy_docs[arn] = PolicyDocument.from_raw(ver.get("Document"))
                break

    group_policies: dict[str, list[AttachedPolicy]] = {}
    for g in data.get("GroupDetailList", []):
        gname = g["GroupName"]
        plist: list[AttachedPolicy] = []
        for ap in g.get("AttachedManagedPolicies", []):
            plist.append(AttachedPolicy(
                name=f"{gname}/{ap['PolicyName']}",
                arn=ap["PolicyArn"],
                source="group",
                document=policy_docs.get(ap["PolicyArn"], PolicyDocument()),
            ))
        for ip in g.get("GroupPolicyList", []):
            plist.append(AttachedPolicy(
                name=f"{gname}/{ip['PolicyName']}",
                source="group",
                document=PolicyDocument.from_raw(ip.get("PolicyDocument")),
            ))
        group_policies[gname] = plist

    principals: list[IAMPrincipal] = []
    account_id = "000000000000"

    for u in data.get("UserDetailList", []):
        arn = u["Arn"]
        account_id = _extract_account_from_arn(arn) or account_id
        plist = []
        for ap in u.get("AttachedManagedPolicies", []):
            plist.append(AttachedPolicy(
                name=ap["PolicyName"],
                arn=ap["PolicyArn"],
                source="managed",
                document=policy_docs.get(ap["PolicyArn"], PolicyDocument()),
            ))
        for ip in u.get("UserPolicyList", []):
            plist.append(AttachedPolicy(
                name=ip["PolicyName"],
                source="inline",
                document=PolicyDocument.from_raw(ip.get("PolicyDocument")),
            ))
        groups = list(u.get("GroupList", []))
        for gname in groups:
            plist.extend(group_policies.get(gname, []))

        boundary = None
        pb = u.get("PermissionsBoundary")
        if pb and pb.get("PermissionsBoundaryArn"):
            b_arn = pb["PermissionsBoundaryArn"]
            boundary = AttachedPolicy(
                name=b_arn.split("/")[-1],
                arn=b_arn,
                source="boundary",
                document=policy_docs.get(b_arn, PolicyDocument()),
            )

        principals.append(IAMPrincipal(
            name=u["UserName"],
            arn=arn,
            principal_type="user",
            policies=plist,
            boundary=boundary,
            groups=groups,
        ))

    for r in data.get("RoleDetailList", []):
        arn = r["Arn"]
        account_id = _extract_account_from_arn(arn) or account_id
        plist = []
        for ap in r.get("AttachedManagedPolicies", []):
            plist.append(AttachedPolicy(
                name=ap["PolicyName"],
                arn=ap["PolicyArn"],
                source="managed",
                document=policy_docs.get(ap["PolicyArn"], PolicyDocument()),
            ))
        for ip in r.get("RolePolicyList", []):
            plist.append(AttachedPolicy(
                name=ip["PolicyName"],
                source="inline",
                document=PolicyDocument.from_raw(ip.get("PolicyDocument")),
            ))

        boundary = None
        pb = r.get("PermissionsBoundary")
        if pb and pb.get("PermissionsBoundaryArn"):
            b_arn = pb["PermissionsBoundaryArn"]
            boundary = AttachedPolicy(
                name=b_arn.split("/")[-1],
                arn=b_arn,
                source="boundary",
                document=policy_docs.get(b_arn, PolicyDocument()),
            )

        principals.append(IAMPrincipal(
            name=r["RoleName"],
            arn=arn,
            principal_type="role",
            policies=plist,
            boundary=boundary,
            trust_policy=PolicyDocument.from_raw(r.get("AssumeRolePolicyDocument")),
        ))

    return IAMSnapshot(account_id=account_id, source=f"offline-gaad ({source_name})", principals=principals)


def _collect_tf_resources(module: dict[str, Any]) -> list[dict[str, Any]]:
    resources = list(module.get("resources", []))
    for child in module.get("child_modules", []):
        resources.extend(_collect_tf_resources(child))
    return resources


def _parse_terraform_plan(data: dict[str, Any], source_name: str) -> IAMSnapshot:
    """Parse `terraform show -json <plan>` for IAM users, roles, inline/managed policies, and attachments."""
    root_mod = (data.get("planned_values") or {}).get("root_module") or {}
    resources = _collect_tf_resources(root_mod)
    account_id = "000000000000"

    users: dict[str, IAMPrincipal] = {}
    roles: dict[str, IAMPrincipal] = {}
    managed_policies: dict[str, tuple[str, PolicyDocument]] = {}

    # Pass 1: create principals and managed policy catalog
    for res in resources:
        rtype = res.get("type", "")
        vals = res.get("values") or {}
        if rtype == "aws_iam_user":
            name = vals.get("name") or res.get("name", "unknown-user")
            arn = vals.get("arn") or f"arn:aws:iam::{account_id}:user/{name}"
            users[name] = IAMPrincipal(name=name, arn=arn, principal_type="user")
        elif rtype == "aws_iam_role":
            name = vals.get("name") or res.get("name", "unknown-role")
            arn = vals.get("arn") or f"arn:aws:iam::{account_id}:role/{name}"
            trust = PolicyDocument.from_raw(vals.get("assume_role_policy"))
            roles[name] = IAMPrincipal(name=name, arn=arn, principal_type="role", trust_policy=trust)
        elif rtype == "aws_iam_policy":
            pname = vals.get("name") or res.get("name", "policy")
            parn = vals.get("arn") or f"arn:aws:iam::{account_id}:policy/{pname}"
            doc = PolicyDocument.from_raw(vals.get("policy"))
            managed_policies[parn] = (pname, doc)
            managed_policies[pname] = (pname, doc)

    # Pass 2: attach inline and managed policies
    for res in resources:
        rtype = res.get("type", "")
        vals = res.get("values") or {}
        if rtype == "aws_iam_user_policy":
            uname = vals.get("user")
            if uname and uname in users:
                users[uname].policies.append(AttachedPolicy(
                    name=vals.get("name") or res.get("name", "inline"),
                    source="inline",
                    document=PolicyDocument.from_raw(vals.get("policy")),
                ))
        elif rtype == "aws_iam_role_policy":
            rname = vals.get("role")
            if rname and rname in roles:
                roles[rname].policies.append(AttachedPolicy(
                    name=vals.get("name") or res.get("name", "inline"),
                    source="inline",
                    document=PolicyDocument.from_raw(vals.get("policy")),
                ))
        elif rtype == "aws_iam_user_policy_attachment":
            uname = vals.get("user")
            parn = vals.get("policy_arn") or ""
            if uname and uname in users:
                pname, doc = managed_policies.get(parn, (parn.split("/")[-1] or "policy", PolicyDocument()))
                if parn.endswith(":policy/AdministratorAccess") and not doc.statements:
                    doc = PolicyDocument.from_raw({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
                users[uname].policies.append(AttachedPolicy(name=pname, arn=parn, source="managed", document=doc))
        elif rtype == "aws_iam_role_policy_attachment":
            rname = vals.get("role")
            parn = vals.get("policy_arn") or ""
            if rname and rname in roles:
                pname, doc = managed_policies.get(parn, (parn.split("/")[-1] or "policy", PolicyDocument()))
                if parn.endswith(":policy/AdministratorAccess") and not doc.statements:
                    doc = PolicyDocument.from_raw({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
                roles[rname].policies.append(AttachedPolicy(name=pname, arn=parn, source="managed", document=doc))

    return IAMSnapshot(
        account_id=account_id,
        source=f"offline-terraform ({source_name})",
        principals=list(users.values()) + list(roles.values()),
    )


def load_offline_snapshot(path: str | Path) -> IAMSnapshot:
    """Auto-detect and parse AWS GAAD JSON, Terraform Plan JSON, or native CloudGuard snapshot."""
    p = Path(path)
    data = _safe_load_json(p)

    if "planned_values" in data and "format_version" in data:
        return _parse_terraform_plan(data, p.name)
    if any(k in data for k in ("UserDetailList", "RoleDetailList", "Policies")):
        return _parse_aws_gaad(data, p.name)
    if "principals" in data:
        snap = IAMSnapshot.model_validate(data)
        snap.source = f"offline-snapshot ({p.name})"
        return snap

    raise OfflineParseError(
        f"Formato não reconhecido em {p.name}. Suportado: AWS get-account-authorization-details JSON, "
        "Terraform plan JSON (terraform show -json) ou snapshot CloudGuard."
    )
