import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from cloudguard_iam.cli import app
from cloudguard_iam.connectors import OfflineParseError, load_offline_snapshot, validate_endpoint_url
from cloudguard_iam.engine import analyze_snapshot
from cloudguard_iam.engine.evaluator import evaluate_action
from cloudguard_iam.models import AttachedPolicy, IAMPrincipal, IAMSnapshot, PolicyDocument
from cloudguard_iam.reporters import to_json, to_pentest_reporter_yaml, to_sarif

EXAMPLES = Path(__file__).parent.parent / "examples"
GAAD_EXAMPLE = EXAMPLES / "aws-iam-snapshot.json"
TF_EXAMPLE = EXAMPLES / "terraform-plan.json"
runner = CliRunner()


def test_explicit_deny_overrides_allow():
    p = IAMPrincipal(
        name="denied-user",
        arn="arn:aws:iam::123456789012:user/denied-user",
        principal_type="user",
        policies=[
            AttachedPolicy(
                name="AllowAndDeny",
                document=PolicyDocument.from_raw({
                    "Statement": [
                        {"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"},
                        {"Effect": "Deny", "Action": "iam:AttachUserPolicy", "Resource": "*"},
                    ]
                }),
            )
        ],
    )
    ev = evaluate_action(p, "iam:AttachUserPolicy", "*")
    assert not ev.allowed
    assert ev.denied_by == "AllowAndDeny"


def test_passed_to_service_condition_prevents_false_positive():
    p = IAMPrincipal(
        name="ecs-only-dev",
        arn="arn:aws:iam::123456789012:user/ecs-only-dev",
        principal_type="user",
        policies=[
            AttachedPolicy(
                name="PassToECS",
                document=PolicyDocument.from_raw({
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "iam:PassRole",
                            "Resource": "*",
                            "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}},
                        },
                        {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"},
                    ]
                }),
            )
        ],
    )
    snap = IAMSnapshot(principals=[p])
    report = analyze_snapshot(snap)
    assert not any(f.rule_id == "CG-IAM-014" for f in report.findings)


def test_assume_role_cycle_is_safe():
    role_a = IAMPrincipal(
        name="role-a",
        arn="arn:aws:iam::123456789012:role/role-a",
        principal_type="role",
        trust_policy=PolicyDocument.from_raw({
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/role-b"}, "Action": "sts:AssumeRole"}]
        }),
        policies=[AttachedPolicy(name="p", document=PolicyDocument.from_raw({
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::123456789012:role/role-b"}]
        }))],
    )
    role_b = IAMPrincipal(
        name="role-b",
        arn="arn:aws:iam::123456789012:role/role-b",
        principal_type="role",
        trust_policy=PolicyDocument.from_raw({
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/role-a"}, "Action": "sts:AssumeRole"}]
        }),
        policies=[AttachedPolicy(name="p", document=PolicyDocument.from_raw({
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::123456789012:role/role-a"}]
        }))],
    )
    report = analyze_snapshot(IAMSnapshot(account_id="123456789012", principals=[role_a, role_b]), max_depth=6)
    assert report.findings == []


def test_gaad_snapshot_detects_all_4_scenarios_and_zero_false_positives():
    snap = load_offline_snapshot(GAAD_EXAMPLE)
    report = analyze_snapshot(snap)

    by_principal = {}
    for f in report.findings:
        by_principal.setdefault(f.principal_name, set()).add(f.rule_id)

    # Zero false positives on safe controls
    assert "readonly-auditor" not in by_principal
    assert "bounded-dev" not in by_principal

    # All 4 real scenarios caught
    assert "CG-IAM-014" in by_principal["dev-lambda-user"]
    assert "CG-IAM-001" in by_principal["ci-policy-bot"]
    assert "CG-IAM-019" in by_principal["support-ops"]
    assert "CG-IAM-003" in by_principal["iam-helpdesk"]
    assert "CG-IAM-013" in by_principal["iam-helpdesk"]

    # Verify 2-hop chain details
    chain_finding = next(f for f in report.findings if f.rule_id == "CG-IAM-019")
    assert "staging-ops-role" in chain_finding.attack_path
    assert "prod-admin-role" in chain_finding.attack_path


def test_terraform_plan_parser_detects_cloudformation_passrole():
    snap = load_offline_snapshot(TF_EXAMPLE)
    report = analyze_snapshot(snap)
    assert any(f.principal_name == "tf-ci-deployer" and f.rule_id == "CG-IAM-017" for f in report.findings)


def test_security_by_design_input_validation(tmp_path):
    with pytest.raises(ValueError):
        validate_endpoint_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_endpoint_url("ftp://localhost:4566")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(OfflineParseError):
        load_offline_snapshot(bad_json)


def test_reporters_and_cli_end_to_end(tmp_path):
    json_file = tmp_path / "out.json"
    sarif_file = tmp_path / "out.sarif"
    yaml_file = tmp_path / "out.yaml"

    res = runner.invoke(app, [
        "scan", "offline", str(GAAD_EXAMPLE),
        "--format", "json",
        "--json-out", str(json_file),
        "--sarif-out", str(sarif_file),
        "--export-yaml", str(yaml_file),
        "--fail-on", "CRITICAL",
    ])
    assert res.exit_code == 2

    # Valid JSON in stdout and file
    parsed_json = json.loads(json_file.read_text(encoding="utf-8"))
    assert parsed_json["account_id"] == "123456789012"
    assert len(parsed_json["findings"]) >= 5

    # Valid SARIF 2.1.0
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "CloudGuard-IAM"
    assert len(sarif["runs"][0]["results"]) == len(parsed_json["findings"])

    # Valid pentest-reporter YAML
    ydata = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
    assert len(ydata["findings"]) == len(parsed_json["findings"])
