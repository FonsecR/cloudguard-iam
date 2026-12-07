"""Provisiona no LocalStack 2 identidades seguras (controle) + 4 cenários reais de escalonamento AWS IAM."""

from __future__ import annotations

import json
import os
import sys

import boto3
from botocore.exceptions import ClientError

ENDPOINT = os.environ.get("LOCALSTACK_ENDPOINT", "http://localhost:4566")
REGION = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
ACCOUNT_ID = "000000000000"


def _client(service: str):
    return boto3.client(
        service,
        endpoint_url=ENDPOINT,
        region_name=REGION,
        aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", "test"),
        aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", "test"),
    )


def _ensure_policy(iam, name: str, doc: dict) -> str:
    arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/{name}"
    try:
        iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(doc))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
    return arn


def _ensure_role(iam, name: str, trust: dict) -> str:
    try:
        res = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))
        return res["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        return f"arn:aws:iam::{ACCOUNT_ID}:role/{name}"


def _ensure_user(iam, name: str, boundary_arn: str | None = None) -> str:
    kwargs = {"UserName": name}
    if boundary_arn:
        kwargs["PermissionsBoundary"] = boundary_arn
    try:
        res = iam.create_user(**kwargs)
        return res["User"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        if boundary_arn:
            iam.put_user_permissions_boundary(UserName=name, PermissionsBoundary=boundary_arn)
        return f"arn:aws:iam::{ACCOUNT_ID}:user/{name}"


def main() -> int:
    iam = _client("iam")
    print(f"[+] Provisionando laboratório CloudGuard-IAM em {ENDPOINT} ...")

    admin_arn = _ensure_policy(iam, "LabAdministratorAccess", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    })
    readonly_arn = _ensure_policy(iam, "LabReadOnlyAudit", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "s3:GetObject", "s3:ListAllMyBuckets"], "Resource": "*"}],
    })
    dev_boundary_arn = _ensure_policy(iam, "DevStrictBoundary", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "logs:DescribeLogGroups"], "Resource": "*"}],
    })

    # === CONTROLE DE FALSOS POSITIVOS (SEGUROS) ===
    # 1. readonly-auditor: apenas leitura
    _ensure_user(iam, "readonly-auditor")
    iam.attach_user_policy(UserName="readonly-auditor", PolicyArn=readonly_arn)

    # 2. bounded-dev: tem AttachUserPolicy, mas bloqueado pelo PermissionsBoundary
    _ensure_user(iam, "bounded-dev", boundary_arn=dev_boundary_arn)
    iam.put_user_policy(UserName="bounded-dev", PolicyName="OverbroadDev", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"}],
    }))

    # === CENÁRIO 1: PassRole + Lambda -> prod-deploy-role (Admin) ===
    prod_deploy_arn = _ensure_role(iam, "prod-deploy-role", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    })
    iam.attach_role_policy(RoleName="prod-deploy-role", PolicyArn=admin_arn)

    _ensure_user(iam, "dev-lambda-user")
    iam.put_user_policy(UserName="dev-lambda-user", PolicyName="ServerlessDeploy", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": prod_deploy_arn},
            {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"},
        ],
    }))

    # === CENÁRIO 2: CreatePolicyVersion (self-escalation) ===
    _ensure_user(iam, "ci-policy-bot")
    iam.put_user_policy(UserName="ci-policy-bot", PolicyName="PolicyMaintainer", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], "Resource": "*"}],
    }))

    # === CENÁRIO 3: Cadeia AssumeRole 2-hop (support-ops -> staging-ops-role -> prod-admin-role) ===
    support_arn = _ensure_user(iam, "support-ops")
    staging_role_arn = _ensure_role(iam, "staging-ops-role", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": support_arn}, "Action": "sts:AssumeRole"}],
    })
    prod_admin_arn = _ensure_role(iam, "prod-admin-role", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": staging_role_arn}, "Action": "sts:AssumeRole"}],
    })
    iam.attach_role_policy(RoleName="prod-admin-role", PolicyArn=admin_arn)

    iam.put_user_policy(UserName="support-ops", PolicyName="AssumeStaging", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": staging_role_arn}],
    }))
    iam.put_role_policy(RoleName="staging-ops-role", PolicyName="AssumeProdAdmin", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": prod_admin_arn}],
    }))

    # === CENÁRIO 4: Helpdesk com AttachUserPolicy + UpdateLoginProfile ===
    _ensure_user(iam, "iam-helpdesk")
    iam.put_user_policy(UserName="iam-helpdesk", PolicyName="HelpdeskIAM", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:AttachUserPolicy", "iam:UpdateLoginProfile"], "Resource": "*"}],
    }))

    print("[+] Lab pronto! Execute:")
    print(f"    AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test cloudguard-iam scan live --endpoint-url {ENDPOINT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
