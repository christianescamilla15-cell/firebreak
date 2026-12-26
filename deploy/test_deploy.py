"""What goes up, checked before it goes up."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import app as deploy
import pytest

HOME, WATCHED, MANAGEMENT = "1" * 12, "2" * 12, "3" * 12
CONTEXT: dict[str, Any] = {
    "home": HOME, "watched": WATCHED, "management": MANAGEMENT, "policy": "p-abcdefgh", "regions": "us-east-1,eu-west-1",
    "image": "ghcr.io/x/firebreak@sha256:" + "0" * 64, "settings": {"FIREBREAK_PROTECTED": "break-glass", "FIREBREAK_TRAIL": "org-trail"},
}  # fmt: skip


@pytest.fixture(scope="module")
def stacks(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    out = tmp_path_factory.mktemp("cdk")
    deploy.build(CONTEXT, str(out)).synth()  # cdk-nag stops here if there is anything nobody accepted
    return {p.name.split(".")[0]: json.loads(p.read_text())["Resources"] for p in out.glob("*.template.json")}


def of(stack: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [r["Properties"] for r in stack.values() if r["Type"] == kind]


def allowed(stack: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for p in of(stack, "AWS::IAM::Policy") for s in p["PolicyDocument"]["Statement"]]


def test_the_reviewer_does_look(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(deploy, "accept", lambda *_: None)
    with pytest.raises(RuntimeError, match="Validation"):
        deploy.build(CONTEXT, str(tmp_path)).synth()
    (said,) = json.loads((tmp_path / "validation-report.json").read_text())["pluginReports"]
    assert {v["ruleName"].split("[")[0] for v in said["violations"]} == {"AwsSolutions-IAM5", "AwsSolutions-S1", "AwsSolutions-ECS2"}


def test_what_is_left_in_the_watched_account_opens_only_to_the_worker(stacks: dict[str, Any]) -> None:
    there = stacks["firebreak-watched-us-east-1"]
    (hands,) = [r for r in of(there, "AWS::IAM::Role") if r.get("RoleName") == "firebreak"]
    (trust,) = hands["AssumeRolePolicyDocument"]["Statement"]
    assert trust["Condition"] == {"ArnEquals": {"aws:PrincipalArn": f"arn:aws:iam::{HOME}:role/firebreak-worker"}}
    said = {s.get("Sid"): s for s in allowed(there)}
    assert not [a for a in said["Cut"]["Action"] if "*" in a]
    assert said["NotItself"]["Effect"] == "Deny"
    assert len([r for r in of(stacks["firebreak-watched-eu-west-1"], "AWS::IAM::Role") if "RoleName" in r]) == 0


def test_every_record_is_sent_reads_too(stacks: dict[str, Any]) -> None:
    for region in ("us-east-1", "eu-west-1"):
        (rule,) = of(stacks[f"firebreak-watched-{region}"], "AWS::Events::Rule")
        assert rule["State"] == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
        assert rule["Targets"][0]["Arn"] == f"arn:aws:events:us-east-1:{HOME}:event-bus/firebreak"


def test_from_above_it_writes_one_policy_and_no_other(stacks: dict[str, Any]) -> None:
    (statement,) = allowed(stacks["firebreak-above"])
    assert set(statement["Action"]) == {"organizations:DescribePolicy", "organizations:UpdatePolicy"}
    assert statement["Resource"] != "*"
    (policy,) = of(stacks["firebreak-above"], "AWS::Organizations::Policy")
    assert [s["Sid"] for s in policy["Content"]["Statement"]] == ["OwnRole", "OwnEyes"]
    assert policy["TargetIds"] == [WATCHED]


def test_one_copy_at_a_time_and_nobody_can_come_in(stacks: dict[str, Any]) -> None:
    home = stacks["firebreak-home"]
    (service,) = of(home, "AWS::ECS::Service")
    assert (service["DesiredCount"], service["DeploymentConfiguration"]["MaximumPercent"]) == (1, 100)
    assert not [g for g in of(home, "AWS::EC2::SecurityGroup") if g.get("SecurityGroupIngress")]
    (task,) = of(home, "AWS::ECS::TaskDefinition")
    (box,) = task["ContainerDefinitions"]
    assert (box["ReadonlyRootFilesystem"], box["User"]) == (True, "10001")


def test_the_settings_it_gets_are_settings_it_knows(stacks: dict[str, Any]) -> None:
    from firebreak.watch import Settings

    (task,) = of(stacks["firebreak-home"], "AWS::ECS::TaskDefinition")
    given = {x["Name"]: x["Value"] if isinstance(x["Value"], str) else "x" for x in task["ContainerDefinitions"][0]["Environment"]}
    assert Settings.load(given).acts == "no"


KEY = f"arn:aws:secretsmanager:us-east-1:{HOME}:secret:model-AbCdEf"


def with_model(model: str, out: Path, **more: str) -> dict[str, Any]:
    deploy.build({**CONTEXT, "settings": {"FIREBREAK_MODEL": model}, **more}, str(out)).synth()
    home: dict[str, Any] = json.loads((out / "firebreak-home.template.json").read_text())["Resources"]
    return home


def test_in_bedrock_there_is_no_key_and_only_that_model_can_be_asked(stacks: dict[str, Any], tmp_path: Path) -> None:
    home = with_model("us.anthropic.claude-opus-5-6", tmp_path)
    assert "Secrets" not in of(home, "AWS::ECS::TaskDefinition")[0]["ContainerDefinitions"][0]
    said = {s["Sid"]: s for s in allowed(home) if "bedrock:InvokeModel" in s["Action"]}
    routes = [f"arn:aws:bedrock:us-east-1:{HOME}:inference-profile/us.anthropic.{m}" for m in ("claude-opus-5-6", "claude-opus-4-8")]
    assert said["AskAModel"]["Resource"] == routes
    routed = said["WhereverItIsRouted"]
    assert routed["Condition"] == {"StringEquals": {"bedrock:InferenceProfileArn": routes}}  # never straight to a model
    assert all(r.split("/")[1] in ("anthropic.claude-opus-5-6", "anthropic.claude-opus-4-8") for r in routed["Resource"])
    assert "bedrock" not in json.dumps(allowed(stacks["firebreak-home"]))  # and without a model, nothing


@pytest.mark.parametrize(("model", "key"), [
    ("claude-opus-5-6", ""), ("global.anthropic.claude-opus-5-6", KEY), ("", KEY), ("anthropic.claude-opus-5-6", ""),
])  # fmt: skip
def test_a_model_and_a_key_that_do_not_go_together(model: str, key: str, tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="Bedrock"):
        with_model(model, tmp_path, model_key=key)


def test_the_key_for_the_model_is_a_secret_or_there_is_none(stacks: dict[str, Any], tmp_path: Path) -> None:
    key, paid = KEY, with_model("claude-opus-5-6", tmp_path, model_key=KEY)
    (box,) = of(paid, "AWS::ECS::TaskDefinition")[0]["ContainerDefinitions"]
    assert box["Secrets"] == [{"Name": "ANTHROPIC_API_KEY", "ValueFrom": key}]
    assert "Secrets" not in of(stacks["firebreak-home"], "AWS::ECS::TaskDefinition")[0]["ContainerDefinitions"][0]


def test_the_ledger_cannot_be_taken_away(stacks: dict[str, Any]) -> None:
    home = stacks["firebreak-home"]
    (bucket,) = of(home, "AWS::S3::Bucket")
    assert bucket["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]["Days"] == 365
    assert not [s for s in allowed(home) if "s3:DeleteObject" in s["Action"] or "s3:*" in s["Action"]]


def test_somebody_finds_out_if_firebreak_goes_quiet(stacks: dict[str, Any]) -> None:
    alarms = of(stacks["firebreak-home"], "AWS::CloudWatch::Alarm")
    assert len(alarms) == 5
    assert all(a["AlarmActions"] for a in alarms)
    assert [a["TreatMissingData"] for a in alarms if a.get("MetricName") == "records"] == ["breaching"]


@pytest.mark.parametrize(("name", "value"), [("home", "12"), ("image", "firebreak:latest"), ("watched", HOME), ("policy", "x")])
def test_with_something_wrong_there_is_no_deploy(name: str, value: str) -> None:
    with pytest.raises(SystemExit):
        deploy.build({**CONTEXT, name: value})
