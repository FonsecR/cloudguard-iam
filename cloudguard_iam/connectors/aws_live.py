"""Live AWS / LocalStack IAM collector with pagination, concurrency, adaptive retries, and AccessDenied tolerance."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlparse

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from cloudguard_iam.models import AttachedPolicy, IAMPrincipal, IAMSnapshot, PolicyDocument

logger = logging.getLogger("cloudguard_iam.connectors.aws_live")


def validate_endpoint_url(endpoint_url: str | None) -> str | None:
    if not endpoint_url:
        return None
    parsed = urlparse(endpoint_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Endpoint URL inválido: {endpoint_url!r}. Use http:// ou https://.")
    return endpoint_url.strip()


class AWSLiveConnector:
    def __init__(
        self,
        profile: str | None = None,
        region: str = "us-east-1",
        endpoint_url: str | None = None,
        max_workers: int = 8,
        timeout: int = 15,
    ) -> None:
        self.endpoint_url = validate_endpoint_url(endpoint_url)
        self.max_workers = max(1, min(max_workers, 32))
        cfg = Config(
            region_name=region,
            connect_timeout=timeout,
            read_timeout=timeout,
            retries={"mode": "adaptive", "max_attempts": 10},
        )
        session = boto3.Session(profile_name=profile, region_name=region) if profile else boto3.Session(region_name=region)
        self.iam = session.client("iam", endpoint_url=self.endpoint_url, config=cfg)
        self.sts = session.client("sts", endpoint_url=self.endpoint_url, config=cfg)
        self._policy_cache: dict[str, PolicyDocument] = {}
        self.warnings: list[str] = []
        self.partial_visibility = False

    def _warn(self, msg: str, ctx: dict[str, Any] | None = None) -> None:
        self.partial_visibility = True
        self.warnings.append(msg)
        logger.warning(msg, extra={"structured": ctx or {}})

    def _get_account_id(self) -> str:
        try:
            return str(self.sts.get_caller_identity().get("Account", "000000000000"))
        except (ClientError, BotoCoreError) as exc:
            self._warn(f"Não foi possível obter Account ID via STS: {exc}")
            return "000000000000"

    def _fetch_managed_policy_doc(self, policy_arn: str) -> PolicyDocument:
        if policy_arn in self._policy_cache:
            return self._policy_cache[policy_arn]
        try:
            meta = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]
            ver_id = meta["DefaultVersionId"]
            ver = self.iam.get_policy_version(PolicyArn=policy_arn, VersionId=ver_id)["PolicyVersion"]
            doc = PolicyDocument.from_raw(ver.get("Document"))
            self._policy_cache[policy_arn] = doc
            return doc
        except (ClientError, BotoCoreError) as exc:
            self._warn(f"Sem acesso à política gerenciada {policy_arn}: {exc}", {"policy_arn": policy_arn})
            return PolicyDocument()

    def _collect_group_policies(self, group_name: str) -> list[AttachedPolicy]:
        policies: list[AttachedPolicy] = []
        try:
            for page in self.iam.get_paginator("list_attached_group_policies").paginate(GroupName=group_name):
                for p in page.get("AttachedPolicies", []):
                    policies.append(AttachedPolicy(
                        name=f"{group_name}/{p['PolicyName']}",
                        arn=p["PolicyArn"],
                        source="group",
                        document=self._fetch_managed_policy_doc(p["PolicyArn"]),
                    ))
            for page in self.iam.get_paginator("list_group_policies").paginate(GroupName=group_name):
                for pname in page.get("PolicyNames", []):
                    raw = self.iam.get_group_policy(GroupName=group_name, PolicyName=pname).get("PolicyDocument")
                    policies.append(AttachedPolicy(
                        name=f"{group_name}/{pname}",
                        source="group",
                        document=PolicyDocument.from_raw(raw),
                    ))
        except (ClientError, BotoCoreError) as exc:
            self._warn(f"Falha ao coletar políticas do grupo {group_name}: {exc}", {"group": group_name})
        return policies

    def _collect_user(self, raw_user: dict[str, Any], group_policies: dict[str, list[AttachedPolicy]]) -> IAMPrincipal:
        uname = raw_user["UserName"]
        policies: list[AttachedPolicy] = []
        groups: list[str] = []
        boundary: AttachedPolicy | None = None

        pb = raw_user.get("PermissionsBoundary")
        if pb and pb.get("PermissionsBoundaryArn"):
            b_arn = pb["PermissionsBoundaryArn"]
            boundary = AttachedPolicy(
                name=b_arn.split("/")[-1],
                arn=b_arn,
                source="boundary",
                document=self._fetch_managed_policy_doc(b_arn),
            )

        try:
            for page in self.iam.get_paginator("list_attached_user_policies").paginate(UserName=uname):
                for p in page.get("AttachedPolicies", []):
                    policies.append(AttachedPolicy(
                        name=p["PolicyName"],
                        arn=p["PolicyArn"],
                        source="managed",
                        document=self._fetch_managed_policy_doc(p["PolicyArn"]),
                    ))
            for page in self.iam.get_paginator("list_user_policies").paginate(UserName=uname):
                for pname in page.get("PolicyNames", []):
                    raw = self.iam.get_user_policy(UserName=uname, PolicyName=pname).get("PolicyDocument")
                    policies.append(AttachedPolicy(name=pname, source="inline", document=PolicyDocument.from_raw(raw)))
            for page in self.iam.get_paginator("list_groups_for_user").paginate(UserName=uname):
                for g in page.get("Groups", []):
                    gname = g["GroupName"]
                    groups.append(gname)
                    policies.extend(group_policies.get(gname, []))
        except (ClientError, BotoCoreError) as exc:
            self._warn(f"Permissão parcial ao inspecionar usuário {uname}: {exc}", {"user": uname})

        return IAMPrincipal(
            name=uname,
            arn=raw_user["Arn"],
            principal_type="user",
            policies=policies,
            boundary=boundary,
            groups=groups,
        )

    def _collect_role(self, raw_role: dict[str, Any]) -> IAMPrincipal:
        rname = raw_role["RoleName"]
        policies: list[AttachedPolicy] = []
        boundary: AttachedPolicy | None = None

        pb = raw_role.get("PermissionsBoundary")
        if pb and pb.get("PermissionsBoundaryArn"):
            b_arn = pb["PermissionsBoundaryArn"]
            boundary = AttachedPolicy(
                name=b_arn.split("/")[-1],
                arn=b_arn,
                source="boundary",
                document=self._fetch_managed_policy_doc(b_arn),
            )

        try:
            for page in self.iam.get_paginator("list_attached_role_policies").paginate(RoleName=rname):
                for p in page.get("AttachedPolicies", []):
                    policies.append(AttachedPolicy(
                        name=p["PolicyName"],
                        arn=p["PolicyArn"],
                        source="managed",
                        document=self._fetch_managed_policy_doc(p["PolicyArn"]),
                    ))
            for page in self.iam.get_paginator("list_role_policies").paginate(RoleName=rname):
                for pname in page.get("PolicyNames", []):
                    raw = self.iam.get_role_policy(RoleName=rname, PolicyName=pname).get("PolicyDocument")
                    policies.append(AttachedPolicy(name=pname, source="inline", document=PolicyDocument.from_raw(raw)))
        except (ClientError, BotoCoreError) as exc:
            self._warn(f"Permissão parcial ao inspecionar role {rname}: {exc}", {"role": rname})

        trust = PolicyDocument.from_raw(raw_role.get("AssumeRolePolicyDocument"))
        return IAMPrincipal(
            name=rname,
            arn=raw_role["Arn"],
            principal_type="role",
            policies=policies,
            boundary=boundary,
            trust_policy=trust,
        )

    def collect(self) -> IAMSnapshot:
        account_id = self._get_account_id()
        raw_groups: list[dict[str, Any]] = []
        raw_users: list[dict[str, Any]] = []
        raw_roles: list[dict[str, Any]] = []

        for page in self.iam.get_paginator("list_groups").paginate():
            raw_groups.extend(page.get("Groups", []))
        for page in self.iam.get_paginator("list_users").paginate():
            raw_users.extend(page.get("Users", []))
        for page in self.iam.get_paginator("list_roles").paginate():
            raw_roles.extend(page.get("Roles", []))

        group_policies: dict[str, list[AttachedPolicy]] = {}
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            g_futs = {g["GroupName"]: pool.submit(self._collect_group_policies, g["GroupName"]) for g in raw_groups}
            for gname, fut in g_futs.items():
                group_policies[gname] = fut.result()

            u_futs = [pool.submit(self._collect_user, u, group_policies) for u in raw_users]
            r_futs = [pool.submit(self._collect_role, r) for r in raw_roles]
            principals = [f.result() for f in u_futs] + [f.result() for f in r_futs]

        source = f"aws-live ({self.endpoint_url})" if self.endpoint_url else "aws-live"
        return IAMSnapshot(
            account_id=account_id,
            source=source,
            partial_visibility=self.partial_visibility,
            warnings=self.warnings,
            principals=principals,
        )
