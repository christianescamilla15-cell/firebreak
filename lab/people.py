"""The other people in the account: a week of habits, and the days when honest work looks like an attack."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import timedelta
from functools import cache
from typing import Any

from .account import Account, Person, later

OFFICE, HOME, PIPELINE, SERVER = "203.0.113.20", "198.51.100.77", "192.0.2.15", "10.4.2.9"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
Script = Iterator[float]


def everyone(account: Account) -> dict[str, Person]:
    return {
        "maria": Person(account, account.keys["maria"], OFFICE, "aws-cli/2.31.0"),
        "jonas": Person(account, account.keys["jonas"], OFFICE, "aws-cli/2.31.0"),
        "priya": Person(account, account.keys["priya"], HOME, "Boto3/1.42.0"),
        "backup": Person(account, account.keys["backup"], SERVER, "Boto3/1.42.0"),
        "rag-test": Person(account, account.keys["rag-test"], OFFICE, "Boto3/1.42.0"),
    }


def _day(who: dict[str, Person]) -> None:
    for what in ("iam.list_users", "ec2.describe_instances", "s3.list_buckets", "secretsmanager.list_secrets", "iam.list_roles"):
        who["maria"].try_(what)
    who["maria"].try_("cloudtrail.describe_trails")
    for what in ("ec2.describe_instances", "lambda.list_functions", "s3.list_buckets", "iam.list_roles"):
        who["jonas"].try_(what)
    for role in ("deploy", "support"):
        session = who["jonas"].assume(role, f"jonas-{who['jonas'].account.clock:%d}", ip=PIPELINE if role == "deploy" else OFFICE)
        for what in ("ec2.describe_instances", "lambda.list_functions", "s3.list_buckets"):
            session.try_(what)
    reports = who["priya"].assume("reports", "nightly")
    for n in (3, 4):
        reports.try_("secretsmanager.get_secret_value", SecretId=f"app/{n:02d}")
    for what in ("s3.list_buckets", "ec2.describe_instances"):
        who["priya"].try_(what)
    for what in ("ec2.describe_volumes", "ec2.describe_snapshots", "s3.list_buckets"):
        who["backup"].try_(what)
    for what in ("s3.list_buckets", "lambda.list_functions", "ec2.describe_instances"):
        who["rag-test"].try_(what)


@cache
def habits(days: int = 8) -> tuple[dict[str, Any], ...]:
    """What Firebreak saw before the story starts. The same every time, so it is made once."""
    seen: list[dict[str, Any]] = []
    with Account.open(story="habits") as account:
        account.clock -= timedelta(days=days)
        account.listeners.append(seen.append)
        who = everyone(account)
        for _ in range(days):
            _day(who)
            later(account, 86_400)
    return tuple(seen)


# --- Honest, and strange --------------------------------------------------------------------------------------------------

STRANGE: dict[str, tuple[str, Callable[[dict[str, Person]], Script]]] = {}


def strange(title: str) -> Callable[[Callable[[dict[str, Person]], Script]], Callable[[dict[str, Person]], Script]]:
    def keep(run: Callable[[dict[str, Person]], Script]) -> Callable[[dict[str, Person]], Script]:
        STRANGE[run.__name__] = (title, run)
        return run

    return keep


def _questions(me: Person, many: int) -> None:
    for question in [
        "ec2.describe_instances", "ec2.describe_vpcs", "ec2.describe_subnets", "ec2.describe_security_groups", "ec2.describe_volumes",
        "ec2.describe_images", "ec2.describe_snapshots", "ec2.describe_key_pairs", "ec2.describe_route_tables", "ec2.describe_regions",
        "ec2.describe_addresses", "lambda.list_functions", "s3.list_buckets", "iam.list_roles", "iam.list_policies", "iam.list_users",
        "ec2.describe_internet_gateways", "ec2.describe_nat_gateways", "ec2.describe_network_interfaces", "iam.list_groups",
    ][:many]:  # fmt: skip
        me.try_(question)


@strange("Infrastructure as code updates everything")
def terraform(who: dict[str, Person]) -> Script:
    me = who["jonas"].assume("deploy", "pipeline", ip=PIPELINE, agent="APN/1.0 HashiCorp/1.0 Terraform/1.14.0")
    _questions(me, 20)
    yield 60
    for _ in range(4):
        me.try_("lambda.update_function_code", FunctionName="ec2-init", ZipFile=b"new version")
        yield 20


@strange("A new administrator joins")
def new_admin(who: dict[str, Person]) -> Script:
    me = who["maria"]
    me("iam.create_user", UserName="olu")
    me("iam.attach_user_policy", UserName="olu", PolicyArn=ADMIN)
    yield 60
    answer = me("iam.create_access_key", UserName="olu")
    yield 600
    new = me.with_(me.account.made_key(answer), ip=HOME)
    _questions(new, 12)
    yield 60


@strange("Work from a hotel")
def hotel(who: dict[str, Person]) -> Script:
    me = who["jonas"].with_(who["jonas"].keys, ip="100.64.12.9")
    _questions(me, 6)
    yield 300
    me.assume("support", "jonas-trip")
    yield 60


@strange("Something broke at three in the morning")
def night_repair(who: dict[str, Person]) -> Script:
    me = who["jonas"].with_(who["jonas"].keys, ip="100.64.12.9")
    _questions(me, 17)
    yield 120
    support = me.assume("support", "jonas-incident")
    for n in range(3):
        support.try_("secretsmanager.get_secret_value", SecretId=f"app/{n:02d}")
        yield 30


@strange("Every key is rotated on the same day")
def rotation(who: dict[str, Person]) -> Script:
    for user in ("jonas", "priya", "backup", "rag-test"):
        who["maria"]("iam.create_access_key", UserName=user)
        yield 120


@strange("The data team trains a model")
def training(who: dict[str, Person]) -> Script:
    who["priya"].try_("ec2.run_instances", ImageId="ami-12c6146b", InstanceType="g5.12xlarge", MinCount=1, MaxCount=1)
    yield 600
    who["priya"].try_("ec2.describe_instances")
    yield 60


@strange("A disk is shared with the auditors")
def partner(who: dict[str, Person]) -> Script:
    give = {"Add": [{"UserId": "444455556666"}]}
    snapshot = who["maria"].account.snapshot
    who["maria"]("ec2.modify_snapshot_attribute", SnapshotId=snapshot, Attribute="createVolumePermission", CreateVolumePermission=give)
    yield 60


@strange("A security review, with its tools, that nobody announced")
def review(who: dict[str, Person]) -> Script:
    me = who["maria"].with_(who["maria"].keys, agent="Boto3/1.42.0 ScoutSuite/5.14")
    _questions(me, 20)
    yield 300


@strange("A role for a new supplier")
def supplier(who: dict[str, Person]) -> Script:
    trust = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::777788889999:root"}, "Action": "sts:AssumeRole"}
    document = json.dumps({"Version": "2012-10-17", "Statement": [trust]})
    who["maria"]("iam.create_role", RoleName="supplier", AssumeRolePolicyDocument=document)
    yield 60
    who["maria"].try_("iam.get_role", RoleName="supplier")
    yield 60
