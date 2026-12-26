"""Every rule has to notice something, and keep quiet about the honest version of the same thing."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

import pytest
from conftest import ACCOUNT, DATA, assume, new_key, new_user, record, stratus

from firebreak.desk import RULES
from firebreak.engine import CUT, OPEN, Engine
from firebreak.events import House, parse
from firebreak.sigma import POINTS, BadRule, Book, load, read

BOOK = load(RULES)
HOUSE = House(frozenset({"444455556666"}), frozenset({"AKIABAIT"}), "firebreak", {"req-ours"}, {"AKIACUT"})
VISIBLE = {r.name for r in BOOK.rules.values() if not r.hidden} | set(BOOK.patterns)
Records = Iterable[dict[str, Any]]


def signs(records: Records) -> set[str]:
    engine = Engine(BOOK, HOUSE)
    return {d.rule for r in records for d in engine.take(r)[0]}


# --- With what really happened --------------------------------------------------------------------------------------------

REAL = {
    "aws.credential-access.ec2-get-password-data": "passwords_swept",
    "aws.credential-access.secretsmanager-batch-retrieve-secrets": "secrets_in_bulk",
    "aws.credential-access.secretsmanager-retrieve-secrets": "secrets_swept",
    "aws.defense-evasion.cloudtrail-delete": "trail_silenced",
    "aws.defense-evasion.cloudtrail-event-selectors": "trail_silenced",
    "aws.defense-evasion.cloudtrail-stop": "trail_silenced",
    "aws.defense-evasion.dns-delete-logs": "alarm_removed",
    "aws.defense-evasion.organizations-leave": "leaving_home",
    "aws.discovery.ec2-download-user-data": "startups_swept",
    "aws.execution.ec2-launch-unusual-instances": "expensive_machines",
    "aws.execution.ec2-user-data": "startup_changed",
    "aws.execution.ssm-send-command": "remote_command",
    "aws.execution.ssm-start-session": "machine_after_machine",
    "aws.exfiltration.ec2-security-group-open-port-22-ingress": "open_to_world",
    "aws.exfiltration.ec2-share-ami": "shared_outside",
    "aws.exfiltration.ec2-share-ebs-snapshot": "shared_outside",
    "aws.exfiltration.rds-share-snapshot": "shared_outside",
    "aws.initial-access.console-login-without-mfa": "login_without_mfa",
    "aws.lateral-movement.ec2-serial-console-send-ssh-public-key": "serial_console",
    "aws.persistence.iam-backdoor-role": "door_opened",
    "aws.persistence.iam-backdoor-user": "key_for_another",
    "aws.persistence.iam-create-admin-user": "all_powers",
    "aws.persistence.iam-create-backdoor-role": "door_opened",
    "aws.persistence.iam-create-user-login-profile": "password_for_another",
    "aws.persistence.lambda-backdoor-function": "function_open",
    "aws.persistence.lambda-overwrite-code": "function_changed",
    "aws.persistence.rolesanywhere-create-trust-anchor": "outside_authority",
    "aws.persistence.sts-federation-token": "federation_token",
}


@pytest.mark.parametrize(("technique", "sign"), REAL.items())
def test_real_records(technique: str, sign: str) -> None:
    assert sign in signs(stratus(technique))


def test_every_published_technique_leaves_a_sign() -> None:
    names = [f.stem for f in (DATA / "stratus").glob("*.json")]
    assert len(names) == 36
    assert [n for n in names if not signs(stratus(n)) & VISIBLE] == []


# --- What no published record shows ---------------------------------------------------------------------------------------


def week(**more: Any) -> list[dict[str, Any]]:
    return [record("ListBuckets", day * 1440, service="s3", ip="203.0.113.20", **more) for day in range(9)]


def many(count: int, make: Callable[[int], dict[str, Any]]) -> list[dict[str, Any]]:
    return [make(n) for n in range(count)]


def lock(n: int, **more: Any) -> dict[str, Any]:
    return record("CopyObject", n / 10, service="s3", request={"key": str(n), **more})


MADE = {
    "decoy_key": ([record("ListBuckets", key="AKIABAIT")], [record("ListBuckets")]),
    "impostor": (
        [record("PutRolePolicy", role="firebreak", key="ASIAX")],
        [record("PutRolePolicy", role="firebreak", key="ASIAX", requestID="req-ours")],
    ),
    "cut_undone": (
        [record("DeleteUserPolicy", request={"userName": "a", "policyName": "FirebreakCut"})],
        [record("DeleteUserPolicy", request={"userName": "a", "policyName": "work"})],
    ),
    "service_key": (
        [record("CreateServiceSpecificCredential", request={"userName": "rag-test"})],
        [record("ListServiceSpecificCredentials", request={"userName": "rag-test"})],
    ),
    "attack_tool": ([record("ListUsers", agent="TruffleHog")], [record("ListUsers", agent="Boto3/1.42.0")]),
    "root_used": (
        [record("ListUsers", userIdentity={"type": "Root", "accountId": ACCOUNT})],
        [record("ListUsers", userIdentity={"type": "Root", "accountId": ACCOUNT, "invokedBy": "support.amazonaws.com"})],
    ),
    "lock_removed": ([record("DeleteBucketPublicAccessBlock", service="s3")], [record("PutBucketPublicAccessBlock", service="s3")]),
    "records_expire": (
        [record("PutBucketLifecycleConfiguration", service="s3", request={"bucketName": "company-trail"})],
        [record("PutBucketLifecycleConfiguration", service="s3", request={"bucketName": "thumbnails"})],
    ),
    "no_way_back": ([record("ScheduleKeyDeletion", service="kms")], [record("CreateKey", service="kms")]),
    "trying_doors": (
        many(6, lambda n: record(f"Create{n}", n / 10, error="AccessDenied")),
        many(20, lambda n: record("CreateUser", n / 10, error="AccessDenied")),  # a program insisting on the same thing
    ),
    "models_tried": (
        many(4, lambda n: record("InvokeModel", n, service="bedrock", request={"modelId": f"m{n}"})),
        many(40, lambda n: record("InvokeModel", n / 9, service="bedrock", request={"modelId": "m"})),
    ),
    "locked_for_ransom": (
        many(10, lambda n: lock(n, **{"x-amz-server-side-encryption-customer-algorithm": "AES256"})),
        many(50, lambda n: lock(n)),
    ),
    "role_after_role": (
        many(5, lambda n: assume("deploy", f"ASIA{n}", f"s{n}", minute=n, role="support", key=f"ASIAK{n}")),
        many(9, lambda n: assume("deploy", f"ASIA{n}", f"s{n}", minute=n)),  # one after another, but from a key
    ),
    "machine_in_two_places": (
        [record("ListBuckets", n, role="web", session="i-0123456789abcdef0", key="ASIAM", ip=ip) for n, ip in enumerate(("52.1.1.1", "185.1.1.1"))],
        [record("ListBuckets", n, role="web", session="i-0123456789abcdef0", key="ASIAM", ip=ip) for n, ip in enumerate(("52.1.1.1", "10.1.1.1"))],
    ),
    "new_network": (
        [*week(), record("ListBuckets", 13000, service="s3")],
        [*week(), record("ListBuckets", 13000, service="s3", ip="203.0.113.99")],
    ),
    "new_region": (
        [*week(), record("ListBuckets", 13000, service="s3", awsRegion="sa-east-1")],
        [record("ListBuckets", 0), record("ListBuckets", 60, awsRegion="sa-east-1")],  # an hour isn't enough to have habits
    ),
    "new_service": ([*week(), record("ListKeys", 13000, service="kms")], week()),
    "looking_around": (
        many(15, lambda n: record(f"Describe{n}", n / 10, service="ec2")),
        many(90, lambda n: record("DescribeInstances", n / 10, service="ec2")),
    ),
    "user_created": ([new_user("x")], [new_user("x", error="EntityAlreadyExists")]),
    "backdoor_admin": (
        [
            new_user("x"),
            record("AttachUserPolicy", 1, request={"userName": "x", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
            new_key("x", "AKIAX", minute=2),
        ],
        [new_user("x"), new_key("x", "AKIAX", minute=2)],
    ),
    "models_unlocked": ([record("PutUseCaseForModelAccess", service="bedrock")], [record("ListFoundationModels", service="bedrock")]),
}  # fmt: skip


@pytest.mark.parametrize("name", MADE)
def test_notices_and_keeps_quiet(name: str) -> None:
    bad, good = MADE[name]
    assert name in signs(bad)
    assert name not in signs(good)


def test_no_rule_is_untested() -> None:
    assert VISIBLE - set(MADE) - set(REAL.values()) == set()


HONEST = [
    record("UpdateDetector", service="guardduty", request={"enable": True}),
    record("GetSecretValue", service="secretsmanager", request={"secretId": "app/db"}),
    record("RunInstances", service="ec2", request={"instanceType": "t3.micro"}),
    record("AuthorizeSecurityGroupIngress", service="ec2", request={"fromPort": 443, "toPort": 443, "cidrIp": "0.0.0.0/0"}),
    record("AuthorizeSecurityGroupIngress", service="ec2", request={"fromPort": 22, "toPort": 22, "cidrIp": "10.0.0.0/8"}),
    record("CreateAccessKey", request=None, answer={"accessKey": {"accessKeyId": "AKIAMINE", "userName": "rag-test"}}),
    record("AttachUserPolicy", request={"userName": "x", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
    record("ModifySnapshotAttribute", service="ec2", request={"createVolumePermission": {"add": {"items": [{"userId": "444455556666"}]}}}),
    record("ModifySnapshotAttribute", service="ec2", request={"createVolumePermission": {"remove": {"items": [{"userId": "999988887777"}]}}}),
]


@pytest.mark.parametrize("one", HONEST, ids=lambda r: r["eventName"])
def test_honest_work_is_quiet(one: dict[str, Any]) -> None:
    assert signs([one]) & VISIBLE == set()


# --- How much each thing weighs -------------------------------------------------------------------------------------------


def test_only_the_bait_and_the_mask_are_enough_alone() -> None:
    alone = {r.name for r in [*BOOK.rules.values(), *BOOK.patterns.values()] if r.points >= CUT}
    assert alone == {"decoy_key", "impostor"}
    assert POINTS["high"] == OPEN


def test_each_rule_says_why_and_which_technique() -> None:
    for rule in [*BOOK.rules.values(), *BOOK.patterns.values()]:
        assert len(rule.why) > 10, rule.name
        assert rule.name in ("reads_secret",) or any(t.startswith("attack.") for t in rule.tags), rule.name


# --- A rule half understood isn't a rule ----------------------------------------------------------------------------------

GOOD = "title: x\nname: x\nlevel: low\ntags: [attack.impact]\ndescription: long enough text\ndetection:\n  a: {eventName: X}\n  condition: a\n"


@pytest.mark.parametrize(
    ("change", "into"),
    [
        ("condition: a", "condition: a and"), ("condition: a", "condition: b"), ("condition: a", "condition: (a"), ("condition: a", "condition: a b"),
        ("eventName: X", "eventName|sounds_like: X"), ("eventName: X", "eventName|contains|startswith: X"), ("level: low", "level: whatever"),
        ("name: x\n", ""), ("  condition: a\n", ""), ("detection:\n  a: {eventName: X}\n  condition: a\n", ""),
    ],
)  # fmt: skip
def test_what_it_does_not_understand_does_not_load(change: str, into: str) -> None:
    book = Book()
    read(GOOD, "good", book)
    assert set(book.rules) == {"x"}
    assert change in GOOD
    with pytest.raises(BadRule):
        read(GOOD.replace(change, into, 1), "bad", Book())


def test_the_same_name_twice_does_not_load() -> None:
    book = Book()
    read(GOOD, "one", book)
    with pytest.raises(BadRule):
        read(GOOD, "two", book)


def test_no_rules_is_an_error(tmp_path: Any) -> None:
    with pytest.raises(BadRule):
        load(tmp_path)


def test_asking_only_the_rules_that_could_hold_misses_none() -> None:
    names = sorted({call for rule in BOOK.rules.values() for call in rule.calls or ()})
    assert len(names) > 20
    records = [parse(r).raw for file in sorted((DATA / "stratus").glob("*.json")) for r in stratus(file.stem)]
    records += [parse(record(name)).raw for name in (*names, *(n.upper() for n in names), "SomethingElse")]
    for raw in records:
        assert BOOK.match(raw) == [rule for rule in BOOK.rules.values() if rule.test(raw)]
