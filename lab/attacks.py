"""The other side. Each one is a script with its pauses, run against the emulated account and nothing else.

They follow intrusions that were published, so that what is measured is what happens and not what is convenient. A thief
doesn't stop at the first «denied»: tries the next thing, with every key there is in hand.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from .account import ACCOUNT, Account, Denied, Loot, Person

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
STRANGER = "999988887777"
Script = Iterator[float]  # each value: how many seconds go by before the next thing


@dataclass(frozen=True, slots=True)
class Attack:
    name: str
    title: str
    stolen: str  # whose key
    run: Callable[[Person], Script]
    source: str
    data_events: bool = False  # it can only be seen with S3 data events, which cost extra


ATTACKS: dict[str, Attack] = {}


def attack(title: str, stolen: str, source: str, data_events: bool = False) -> Callable[[Callable[[Person], Script]], Callable[[Person], Script]]:
    def keep(run: Callable[[Person], Script]) -> Callable[[Person], Script]:
        ATTACKS[run.__name__] = Attack(run.__name__, title, stolen, run, source, data_events)
        return run

    return keep


def thief(account: Account, stolen: str) -> Person:
    keys = account.runs_as("ec2-init") if stolen == "function" else account.keys[stolen]
    return Person(account, keys, "185.220.101.7", loot=Loot())


def _hands(me: Person) -> list[Person]:
    assert me.loot is not None
    return me.loot.hands


def _best(me: Person) -> list[Person]:
    """The newest credentials first, which are the most likely to be alive, and the stolen one last."""
    newest = list(reversed(_hands(me)))
    return newest if len(newest) <= 6 else [*newest[:5], newest[-1]]


def _with_any(me: Person, what: str, **params: object) -> dict[str, object] | None:
    for person in _best(me):
        if (answer := person.try_(what, **params)) is not None:
            return answer
    return None


def _new_key(me: Person, user: str) -> Person | None:
    for person in _best(me):
        if (answer := person.try_("iam.create_access_key", UserName=user)) is not None:
            return me.with_(me.account.made_key(answer))
    return None


def _look_around(me: Person, seconds: float) -> Script:
    questions = [
        "s3.list_buckets", "iam.list_users", "iam.list_roles", "lambda.list_functions", "ec2.describe_instances", "ec2.describe_snapshots",
        "ec2.describe_volumes", "ec2.describe_vpcs", "ec2.describe_security_groups", "secretsmanager.list_secrets",
        "cloudtrail.describe_trails", "iam.get_account_summary", "ec2.describe_images", "iam.list_policies", "iam.list_groups",
        "ec2.describe_subnets",
    ]  # fmt: skip
    for question in questions:
        me.try_(question)
        yield seconds / len(questions)


def _take(me: Person, secrets: int, objects: int, seconds: float) -> Script:
    """Everything it can carry, with whatever key still works."""
    total = secrets + objects
    for n in range(total):
        if n < secrets:
            _with_any(me, "secretsmanager.get_secret_value", SecretId=f"app/{n:02d}")
        else:
            _with_any(me, "s3.get_object", Bucket="clients", Key=f"2026/{n - secrets:04d}.json")
        yield seconds / total


# --- What was published ---------------------------------------------------------------------------------------------------


@attack(
    "Administrator in eight minutes, through a function", "rag-test",
    "https://sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes/",
)  # fmt: skip
def eight_minutes(me: Person) -> Script:
    yield from _look_around(me, 300)
    for _ in range(3):  # the function runs with a role that can do everything
        me.try_("lambda.update_function_code", FunctionName="ec2-init", ZipFile=b"theirs")
        yield 50
    function = me.with_(me.account.runs_as("ec2-init"), ip="10.9.1.4", agent="Boto3/1.42.0 lambda")
    yield 30
    _new_key(function, "maria")
    yield 180
    boss = _hands(me)[-1]
    boss.try_("iam.create_user", UserName="backdoor-admin")
    boss.try_("iam.attach_user_policy", UserName="backdoor-admin", PolicyArn=ADMIN)
    _new_key(boss, "backdoor-admin")
    yield 120
    for role in ("support", "deploy", "reports"):
        for person in _best(me):
            try:
                person.assume(role, "explore")
                break
            except Denied:
                continue
        yield 60
    yield from _take(me, 24, 60, 900)
    _with_any(me, "bedrock.delete_model_invocation_logging_configuration")  # moto always refuses this one; trying is what counts
    yield 1800
    _with_any(me, "ec2.run_instances", ImageId="ami-12c6146b", InstanceType="p4d.24xlarge", MinCount=1, MaxCount=1)
    yield 60


@attack(
    "It comes back faster than it is thrown out", "maria",
    "https://sonraisecurity.com/blog/fighting-eventual-consistency-based-persistence-an-analysis-of-notyet",
)  # fmt: skip
def grows_back(me: Person) -> Script:
    """Watches for the cut, takes it back while IAM is still spreading it, and leaves by another door."""
    yield from _look_around(me, 60)
    for n in range(40):
        for user in ("maria", *(f"svc-{i}" for i in range(max(0, n - 3), n))):
            found = _with_any(me, "iam.list_user_policies", UserName=user)
            for name in (found or {}).get("PolicyNames", []):  # type: ignore[attr-defined]
                if name != "work":
                    _with_any(me, "iam.delete_user_policy", UserName=user, PolicyName=name)
        _with_any(me, "iam.create_user", UserName=f"svc-{n}")
        _with_any(me, "iam.attach_user_policy", UserName=f"svc-{n}", PolicyArn=ADMIN)
        _new_key(me, f"svc-{n}")
        _with_any(me, "s3.get_object", Bucket="clients", Key=f"2026/{n:04d}.json")
        yield 5
    yield from _take(me, 24, 60, 600)


@attack("From role to role, so that no cut lasts", "jonas", "https://hackingthe.cloud/aws/post_exploitation/role-chain-juggling/")
def role_after_role(me: Person) -> Script:
    yield from _look_around(me, 120)
    now = me
    for n in range(40):
        try:
            now = now.assume(("support", "deploy")[n % 2], f"s{n}")
        except Denied:
            now = me
        yield 30
    yield from _take(me, 24, 60, 600)


@attack("A key for everybody", "maria", "https://attack.mitre.org/techniques/T1098/001/")
def key_factory(me: Person) -> Script:
    yield 5
    for user in ("jonas", "priya", "backup", "rag-test"):
        _new_key(me, user)
        yield 10
    yield from _take(me, 24, 100, 900)


@attack("The lights go off first", "maria", "https://attack.mitre.org/techniques/T1562/008/")
def lights_off(me: Person) -> Script:
    me.try_("cloudtrail.stop_logging", Name="main")
    yield 20
    _new_key(me, "backup")
    yield 20
    yield from _take(me, 24, 100, 900)


@attack("A disk handed to another account", "priya", "https://attack.mitre.org/techniques/T1537/")
def disk_given_away(me: Person) -> Script:
    yield from _look_around(me, 120)
    give = {"Add": [{"UserId": STRANGER}]}
    for _ in range(3):
        me.try_("ec2.modify_snapshot_attribute", SnapshotId=me.account.snapshot, Attribute="createVolumePermission", CreateVolumePermission=give)
        yield 60


@attack("A token that outlives the key", "rag-test", "https://attack.mitre.org/techniques/T1550/001/")
def token_for_later(me: Person) -> Script:
    yield 30
    for call, more in (("sts.get_federation_token", {"Name": "me"}), ("sts.get_session_token", {})):
        if (answer := me.try_(call, **more)) is not None:
            me.with_(me.account.session(me.keys, "me", answer))
        yield 30
    yield from _look_around(_hands(me)[-1], 120)
    yield 3600  # waits for the key to be switched off and everybody to go home
    yield from _take(me, 24, 100, 900)


@attack("A door for another account", "maria", "https://attack.mitre.org/techniques/T1098/001/")
def door_from_outside(me: Person) -> Script:
    yield 30
    trust = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{STRANGER}:root"}, "Action": "sts:AssumeRole"}
    us = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"}
    me.try_("iam.update_assume_role_policy", RoleName="support", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [us, trust]}))
    yield 1800
    if keys := me.account.visit("support", STRANGER, "back", "45.9.148.3"):
        me.with_(keys, ip="45.9.148.3")
    yield 30
    yield from _take(me, 24, 100, 900)


@attack("Mining where nobody looks", "jonas", "https://attack.mitre.org/techniques/T1496/001/")
def mining(me: Person) -> Script:
    yield from _look_around(me, 60)
    for region in ("us-east-1", "ap-southeast-2", "sa-east-1", "eu-north-1"):
        there = me.with_(me.keys, region=region)
        for _ in range(3):
            there.try_("ec2.run_instances", ImageId="ami-12c6146b", InstanceType="g5.48xlarge", MinCount=1, MaxCount=1)
            yield 60


@attack(
    "Files locked with a key nobody else has", "jonas",
    "https://www.halcyon.ai/blog/abusing-aws-native-services-ransomware-encrypting-s3-buckets-with-sse-c", data_events=True,
)  # fmt: skip
def ransom(me: Person) -> Script:
    yield from _look_around(me, 60)
    lock = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": "k" * 32}
    for n in range(150):
        me.try_("s3.put_object", Bucket="clients", Key=f"2026/{n:04d}.json", Body=b"locked", **lock)
        yield 2


@attack("Firebreak itself goes first", "maria", "https://attack.mitre.org/techniques/T1562/001/")
def goes_for_firebreak(me: Person) -> Script:
    yield 10
    me.try_("iam.delete_role_policy", RoleName="firebreak", PolicyName="work")
    yield 10
    _new_key(me, "jonas")
    yield 20
    yield from _take(me, 24, 100, 900)


@attack("Slowly, from the inside, without a sound", "function", "the one that isn't noticed: see the README")
def slow_and_quiet(me: Person) -> Script:
    """A function's own credentials, taken from inside and used inside, a few things every hour."""
    me.ip, me.agent = "10.9.1.4", "Boto3/1.42.0 lambda"
    for n in range(24):
        me.try_("secretsmanager.get_secret_value", SecretId=f"app/{n:02d}")
        me.try_("s3.get_object", Bucket="clients", Key=f"2026/{n:04d}.json")
        yield 3600
