"""The laboratory has to be right before what it says means anything. Each gap of the emulator it fills, on its own."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import stratus

from firebreak.events import parse
from lab import people
from lab.__main__ import table
from lab.account import ACCOUNT, MEASURED, UNMEASURED, Account, Denied, Person
from lab.race import Boto

DENY = {"Effect": "Deny", "Action": "*", "Resource": "*"}


@pytest.fixture
def account() -> Iterator[Account]:
    with Account.open(slow=MEASURED) as opened:
        yield opened


@pytest.fixture
def who(account: Account) -> dict[str, Person]:
    return people.everyone(account)


def policy(*statements: dict[str, Any]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def works(person: Person, what: str, **params: Any) -> bool:
    return person.try_(what, **params) is not None


def test_everybody_can_do_their_work_and_not_the_work_of_others(who: dict[str, Person]) -> None:
    assert works(who["maria"], "iam.list_users")
    assert works(who["priya"], "s3.list_buckets")
    assert not works(who["priya"], "iam.list_users")
    assert not works(who["jonas"], "iam.create_user", UserName="x")


def test_a_key_that_was_switched_off_dies_in_each_service_at_its_own_time(account: Account, who: dict[str, Person]) -> None:
    jonas = who["jonas"]
    who["maria"]("iam.update_access_key", UserName="jonas", AccessKeyId=jonas.keys.id, Status="Inactive")
    asks = {"iam": "iam.list_users", "sts": "sts.get_caller_identity", "s3": "s3.list_buckets", "secretsmanager": "secretsmanager.list_secrets"}
    start = account.clock
    for service, what in asks.items():
        last = MEASURED.get(service, UNMEASURED)
        account.clock = start + timedelta(seconds=last - 1)
        assert works(jonas, what), service
        account.clock = start + timedelta(seconds=last)
        assert not works(jonas, what), service
    who["maria"]("iam.update_access_key", UserName="jonas", AccessKeyId=jonas.keys.id, Status="Active")
    assert works(jonas, "s3.list_buckets")


def test_switching_a_key_off_does_not_end_the_session_it_opened(account: Account, who: dict[str, Person]) -> None:
    """The fact the whole project comes from."""
    session = who["jonas"].assume("support", "x")
    who["maria"]("iam.update_access_key", UserName="jonas", AccessKeyId=who["jonas"].keys.id, Status="Inactive")
    account.clock += timedelta(hours=1)
    assert not who["jonas"].alive()
    assert session.alive()


def test_the_two_conditions_that_end_a_session(account: Account, who: dict[str, Person]) -> None:
    old, other = who["maria"].assume("support", "old"), who["maria"].assume("support", "other")
    named = {"Condition": {"StringEquals": {"aws:userid": [old.keys.principal]}}}
    put = {"RoleName": "support", "PolicyName": "cut"}
    who["maria"]("iam.put_role_policy", **put, PolicyDocument=policy({**DENY, **named}))
    account.clock += timedelta(minutes=11)
    assert (old.alive(), other.alive()) == (False, True)
    before = {"Condition": {"DateLessThan": {"aws:TokenIssueTime": f"{account.clock:%Y-%m-%dT%H:%M:%SZ}"}}}
    who["maria"]("iam.put_role_policy", **put, PolicyDocument=policy({**DENY, **before}))
    account.clock += timedelta(minutes=11)
    assert not other.alive()
    assert who["maria"].assume("support", "new").alive()


def test_a_list_that_grows_does_not_start_over(account: Account, who: dict[str, Person]) -> None:
    first, second = who["maria"].assume("support", "a"), who["maria"].assume("support", "b")
    for listed in ([first], [first, second]):
        ids = [p.keys.principal for p in listed]
        text = policy({**DENY, "Condition": {"StringEquals": {"aws:userid": ids}}})
        who["maria"]("iam.put_role_policy", RoleName="support", PolicyName="cut", PolicyDocument=text)
        account.clock += timedelta(seconds=300)
    assert not works(first, "ec2.describe_instances")
    assert not works(second, "ec2.describe_instances")
    assert works(second, "s3.list_buckets")  # there it takes longer


def test_a_condition_the_lab_does_not_know_is_an_error_and_not_a_guess(who: dict[str, Person]) -> None:
    odd = policy({**DENY, "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}})
    who["maria"]("iam.put_user_policy", UserName="jonas", PolicyName="odd", PolicyDocument=odd)
    with pytest.raises(NotImplementedError, match="IpAddress"):
        who["jonas"]("s3.list_buckets")


def test_with_the_trail_off_nobody_sees_anything(account: Account, who: dict[str, Person]) -> None:
    seen: list[str] = []
    account.listeners.append(lambda record: seen.append(record["eventName"]))
    who["maria"]("iam.list_users")
    who["maria"]("cloudtrail.stop_logging", Name="main")
    who["maria"]("iam.create_user", UserName="ghost")
    who["maria"]("cloudtrail.start_logging", Name="main")
    who["maria"]("iam.list_roles")
    assert seen == ["ListUsers", "StopLogging", "StartLogging", "ListRoles"]


def test_a_disk_shared_the_way_most_tools_do_it_is_really_shared(account: Account, who: dict[str, Person]) -> None:
    """The emulator said yes and did nothing, and for a while Firebreak got the credit."""
    disk = {"SnapshotId": account.snapshot, "Attribute": "createVolumePermission"}
    for way, left in (("Add", [{"UserId": "999988887777"}, {"Group": "all"}]), ("Remove", [])):
        who["maria"]("ec2.modify_snapshot_attribute", **disk, CreateVolumePermission={way: [{"UserId": "999988887777"}, {"Group": "all"}]})
        told = who["maria"]("ec2.describe_snapshot_attribute", **disk)["CreateVolumePermissions"]
        assert sorted(told, key=str) == sorted(left, key=str)


def test_a_role_that_trusts_somebody_else_does_not_shut_out_the_rest(account: Account, who: dict[str, Person]) -> None:
    ours, stranger = f"arn:aws:iam::{ACCOUNT}:root", "arn:aws:iam::999988887777:root"
    allow = [{"Effect": "Allow", "Principal": {"AWS": x}, "Action": "sts:AssumeRole"} for x in (stranger, ours)]
    who["maria"]("iam.update_assume_role_policy", RoleName="support", PolicyDocument=policy(*allow))
    assert who["jonas"].assume("support", "x").alive()
    who["maria"]("iam.update_assume_role_policy", RoleName="support", PolicyDocument=policy(allow[0]))
    with pytest.raises(Denied):
        who["jonas"].assume("support", "x")
    assert account.visit("support", "999988887777", "x", "1.2.3.4") is not None
    assert account.visit("deploy", "999988887777", "x", "1.2.3.4") is None


def test_every_token_has_a_name_of_its_own(who: dict[str, Person]) -> None:
    given = {who["jonas"]("sts.get_session_token")["Credentials"]["AccessKeyId"] for _ in range(5)}
    assert len(given) == 5


SHAPES = [  # a real record, the same call here
    ("aws.persistence.iam-create-admin-user", "CreateAccessKey", "iam.create_access_key", {"UserName": "backup"}),
    ("aws.persistence.iam-backdoor-role", "UpdateAssumeRolePolicy", "iam.update_assume_role_policy", {"RoleName": "web", "PolicyDocument": "{}"}),
    ("aws.exfiltration.ec2-share-ebs-snapshot", "ModifySnapshotAttribute", "ec2.modify_snapshot_attribute",
     {"SnapshotId": "", "Attribute": "createVolumePermission", "CreateVolumePermission": {"Add": [{"UserId": "999988887777"}]}}),
]  # fmt: skip


@pytest.mark.parametrize(("name", "event", "what", "params"), SHAPES)
def test_the_records_look_like_the_real_ones(
    name: str, event: str, what: str, params: dict[str, Any], account: Account, who: dict[str, Person]
) -> None:
    real = next(r for r in stratus(name) if r["eventName"] == event)
    seen: list[dict[str, Any]] = []
    account.listeners.append(seen.append)
    params = {k: v or account.snapshot for k, v in params.items()}
    if event == "UpdateAssumeRolePolicy":
        params["PolicyDocument"] = policy({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"})
    who["maria"](what, **params)

    def shape(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: shape(v) for k, v in node.items()}
        return [shape(v) for v in node[:1]] if isinstance(node, list) else type(node).__name__

    ours, theirs = shape(seen[0]["requestParameters"]), shape(real["requestParameters"])
    theirs.pop("attributeType", None)
    ours.pop("attribute", None)
    assert ours == theirs
    assert parse(seen[0]).name == event
    assert set(real["userIdentity"]) - {"sessionContext"} <= set(seen[0]["userIdentity"])


def test_one_account_at_a_time(account: Account) -> None:
    with pytest.raises(RuntimeError, match="one account at a time"), Account.open():
        pass


def test_the_same_seed_is_the_same_story() -> None:
    def tell() -> list[str]:
        with Account.open(story="twice") as opened:
            seen: list[str] = []
            opened.listeners.append(lambda r: seen.append(json.dumps({k: v for k, v in r.items() if k != "responseElements"}, default=str)))
            for person in people.everyone(opened).values():
                person.try_("s3.list_buckets")
                person.try_("iam.list_users")
            return seen

    assert tell() == tell()


def test_firebreak_knows_its_own_requests(account: Account) -> None:
    mine: set[str] = set()
    seen: list[dict[str, Any]] = []
    account.listeners.append(seen.append)
    aws = Boto("iam", Person(account, account.firebreak(), "10.0.0.1"), mine)
    aws.list_users()
    with pytest.raises(aws.exceptions.NoSuchEntityException):
        aws.get_role(RoleName="nobody")
    assert {r["requestID"] for r in seen} == mine


@pytest.mark.parametrize("language", ["en", "es"])
def test_the_table_in_the_readme_is_the_one_that_came_out(language: str) -> None:
    file = Path(__file__).parents[1] / ("README.md" if language == "en" else "README.es.md")
    assert table(language) in file.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["README.md", "README.es.md"])
def test_the_numbers_of_the_exam_are_the_ones_that_came_out(name: str) -> None:
    root = Path(__file__).parents[1]
    exam = json.loads((root / "lab" / "exam.json").read_text(encoding="utf-8"))
    text = " ".join((root / name).read_text(encoding="utf-8").split())
    asks, cuts = exam["a person would look"], exam["it would cut"]
    roots = exam["of those, the root user"]
    said = (f"asked a person {asks} times and cut {cuts}.", f"una persona {asks} veces y habría cortado {cuts}.")
    assert f"{exam['read'] + exam['repeated']:,}" in text
    assert exam["unreadable"] == 0
    assert any(line in text for line in said)
    assert any(line in text for line in (f"The other {roots} are the root user", f"Los otros {roots} son el usuario raíz"))
