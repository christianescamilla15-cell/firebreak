from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import pytest
from conftest import ACCOUNT, START, assume, new_key, new_user, record

from firebreak.desk import RULES
from firebreak.engine import Case, Engine
from firebreak.events import House
from firebreak.ledger import Ledger
from firebreak.limits import Guard, Limits
from firebreak.respond import FREEZE, MANY, TRIES, Hands, Responder, Step, plan
from firebreak.sigma import load
from lab.account import Account, Person
from lab.race import Boto

BOOK = load(RULES)


def at(minute: float) -> datetime:
    return START + timedelta(minutes=minute)


class Paper(Hands):
    """Writes down what it is asked to do."""

    def __init__(self, above: bool = False, breaks: int = 0) -> None:
        super().__init__(lambda service, region: None)
        self.freezes, self.breaks = above, breaks
        self.did: list[str] = []
        self.undid: list[Any] = []

    def can(self, step: Step) -> bool:
        return step.kind != "freeze" or self.freezes

    def do(self, step: Step, now: datetime) -> dict[str, Any]:
        if self.breaks:
            self.breaks -= 1
            raise RuntimeError("Throttling")
        self.did.append(step.id)
        return {} if step.kind == "restart_trail" else {"service": "paper", "call": step.id, "with": {}}

    def undo(self, how: Any) -> None:
        self.undid.append(how["call"])


@dataclass
class Table:
    hands: Paper = field(default_factory=Paper)
    limits: Limits = field(default_factory=Limits)

    def __post_init__(self) -> None:
        self.engine = Engine(BOOK, House(own_role="firebreak", cut_keys=set()))
        self.ledger = Ledger()
        self.responder = Responder(self.engine, self.hands, Guard(self.limits), self.ledger)

    def feed(self, *records: dict[str, Any]) -> Case:
        touched = [self.engine.take(one)[1] for one in records]
        return next(case for case in reversed(touched) if case is not None)

    def react(self, minute: float, *records: dict[str, Any]) -> list[tuple[str, str]]:
        return [(d.state, d.step.id) for d in self.responder.react(self.feed(*records), at(minute))]


def alarm(minute: float, **more: Any) -> tuple[dict[str, Any], ...]:
    """A hundred and fifty points: nobody honest does this."""
    return record("StopLogging", minute, service="cloudtrail", request={"name": "main"}, **more), record(
        "LeaveOrganization", minute, service="organizations", **more
    )


# --- What it decides ------------------------------------------------------------------------------------------------------


def test_from_the_root_down_and_the_workshop_first() -> None:
    table = Table(Paper(above=True))
    did = table.react(9, *alarm(0), assume("support", "ASIAONE", minute=1), new_user("spare", minute=2), new_key("spare", "AKIASPARE", minute=3))
    assert [step.split(":")[0] for _, step in did] == ["freeze", "deactivate_key", "cut_session", "block_user", "deactivate_key", "restart_trail"]
    assert all(state == "done" for state, _ in did)
    assert table.react(10, record("ListUsers", 9.5)) == []  # nothing new, nothing to do


def test_without_an_organization_there_is_no_freeze_to_offer() -> None:
    did = Table().react(9, *alarm(0), new_user("spare", minute=2))
    assert not [step for _, step in did if step.startswith("freeze")]


def test_below_the_limit_it_proposes_and_only_wakes_the_trail_up() -> None:
    table = Table()
    did = table.react(1, alarm(0)[0])
    assert did == [("waiting", "deactivate_key:rag-test:AKIATHIEF"), ("done", "restart_trail:main")]
    assert table.hands.did == ["restart_trail:main"]
    assert ("done", "deactivate_key:rag-test:AKIATHIEF") in table.react(2, alarm(1)[1])  # and when it gets there, it does it


@pytest.mark.parametrize(
    ("who", "limits", "why"),
    [
        ({"user": "ceo", "key": "AKIACEO"}, Limits(protected=frozenset({"ceo"})), "protected"),
        ({"role": "AWSReservedSSO_Admin_0a1b", "key": "ASIASSO"}, Limits(), "Identity Center"),
        ({"role": "web", "session": "i-0123456789abcdef0", "key": "ASIAMACHINE"}, Limits(), "a machine at work"),
    ],
)
def test_some_cuts_are_for_a_person_whatever_the_points(who: dict[str, str], limits: Limits, why: str) -> None:
    table = Table(limits=limits)
    table.react(1, *alarm(0, **who))
    (held,) = [d for d in table.responder.done.values() if d.state == "waiting"]
    assert why in held.note
    assert table.hands.did == ["restart_trail:main"]


def test_five_people_an_hour_and_then_it_stops() -> None:
    """Somebody could stage attacks so that Firebreak locks everybody out."""
    table = Table()
    for n in range(7):
        table.react(n, *alarm(n, user=f"victim{n}", key=f"AKIA{n}"))
    cut = [x for x in table.hands.did if x.startswith("deactivate_key")]
    held = [d for d in table.responder.done.values() if d.state == "waiting"]
    assert len(cut) == 5
    assert [d.step.who for d in held] == ["victim5", "victim6"]
    assert "if this is a trick" in held[0].note
    table.responder.tend(at(65))
    assert len([x for x in table.hands.did if x.startswith("deactivate_key")]) == 7


def test_what_the_thief_made_does_not_use_up_the_five() -> None:
    table = Table()
    table.react(30, *alarm(0), *(new_user(f"spare{n}", minute=n) for n in range(1, 21)))
    assert len([x for x in table.hands.did if x.startswith("block_user")]) == 20
    assert not [d for d in table.responder.done.values() if d.state == "waiting"]


def test_one_session_then_every_session_then_the_role() -> None:
    table = Table()
    assert ("done", "cut_session:support:AROASUPPORT:a") in table.react(1, *alarm(0), assume("support", "ASIAA", "a", minute=0.5))
    assert ("done", "cut_session:support:AROASUPPORT:b") in table.react(3, assume("support", "ASIAB", "b", minute=2))
    assert table.react(5, assume("support", "ASIAC", "c", minute=4)) == [("done", "block_role:support")]
    wide = Table()
    crowd = [assume("deploy", f"ASIA{n}", f"s{n}", minute=1) for n in range(MANY + 1)]
    assert ("done", "end_role_sessions:deploy") in wide.react(2, *alarm(0), *crowd)


def test_proposals_that_nobody_approved_do_not_count_as_cuts() -> None:
    """They did, once: three roles that other people were using ended up blocked."""
    table = Table()
    table.react(1, alarm(0)[0], assume("support", "ASIAA", "a", minute=0.5))
    did = table.react(9, assume("support", "ASIAB", "b", minute=3), assume("support", "ASIAC", "c", minute=4), alarm(8)[1])
    assert [step for _, step in did if "support" in step] == [f"cut_session:support:AROASUPPORT:{x}" for x in "abc"]


def test_if_it_is_undone_from_inside_it_is_done_again() -> None:
    table = Table()
    table.react(1, *alarm(0))
    back_on = {"userName": "rag-test", "accessKeyId": "AKIATHIEF", "status": "Active"}
    did = table.react(6, assume("support", "ASIAX", minute=0.5), record("UpdateAccessKey", 5, request=back_on, role="support", key="ASIAX"))
    assert ("done", "deactivate_key:rag-test:AKIATHIEF") in did


def test_sessions_that_had_ended_by_themselves_are_left_alone() -> None:
    table = Table()
    did = table.react(60 * 14, assume("support", "ASIAOLD", minute=0), *alarm(60 * 13))
    assert not [step for _, step in did if "support" in step]


# --- When things go wrong --------------------------------------------------------------------------------------------------


def test_what_fails_is_tried_again_a_few_times_and_the_rest_goes_on() -> None:
    table = Table(Paper(breaks=1))
    did = table.react(1, *alarm(0))
    assert did == [("failed", "deactivate_key:rag-test:AKIATHIEF"), ("done", "restart_trail:main")]
    assert [d.state for d in table.responder.tend(at(2))] == ["done"]
    never = Table(Paper(breaks=99))
    never.react(1, *alarm(0))
    for minute in range(2, 20):
        never.responder.tend(at(minute))
    assert {d.tries for d in never.responder.done.values()} == {TRIES}
    assert 99 - never.hands.breaks == TRIES * 2


def test_a_freeze_ends_by_itself() -> None:
    table = Table(Paper(above=True))
    table.react(1, *alarm(0), new_user("spare", minute=0.5))
    table.react(8, *alarm(7, user="priya", key="AKIAPRIYA"), new_user("other", minute=7, user="priya", key="AKIAPRIYA"))
    minutes = FREEZE.total_seconds() / 60
    assert table.responder.tend(at(1 + minutes)) == []  # the second case still needs it
    assert {d.state for d in table.responder.tend(at(8 + minutes))} == {"lifted"}
    assert len(table.hands.undid) == 1
    assert table.responder.tend(at(200)) == []


# --- People ---------------------------------------------------------------------------------------------------------------


def test_nobody_decides_about_their_own_case() -> None:
    table = Table(limits=Limits(protected=frozenset({"rag-test"})))
    table.react(1, *alarm(0), new_user("spare", minute=0.5))
    step = "deactivate_key:rag-test:AKIATHIEF"
    for nobody in ("rag-test", "spare"):
        with pytest.raises(PermissionError):
            table.responder.approve(step, nobody, at(2))
    for nobody in ("", "firebreak"):
        with pytest.raises(ValueError, match="who they are"):
            table.responder.approve(step, nobody, at(2))
    assert table.responder.approve(step, "maria", at(3)).state == "done"
    with pytest.raises(ValueError, match="isn't waiting"):
        table.responder.approve(step, "maria", at(4))
    with pytest.raises(PermissionError):
        table.responder.undo(step, "spare", at(5))
    assert table.responder.undo(step, "maria", at(5)).state == "undone"
    assert table.react(6, alarm(6)[1]) == []  # a person decided: it isn't insisted on
    said = [(line["what"], line.get("by")) for line in table.ledger if line.get("step") == step]
    assert said == [("waiting", None), ("about to", "maria"), ("done", None), ("undone", "maria")]


def test_there_is_nothing_to_undo_twice() -> None:
    table = Table()
    table.react(1, *alarm(0))
    table.responder.undo("deactivate_key:rag-test:AKIATHIEF", "maria", at(2))
    for step in ("deactivate_key:rag-test:AKIATHIEF", "restart_trail:main", "what?"):
        with pytest.raises(ValueError, match="nothing to undo"):
            table.responder.undo(step, "maria", at(3))


# --- For real, against the emulator ---------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def account() -> Iterator[Account]:
    with Account.open() as opened:
        yield opened


@pytest.fixture
def hands(account: Account) -> Hands:
    me = Person(account, account.firebreak(), "10.0.0.1", "Boto3")
    return Hands(lambda service, region: Boto(service, me, set(), region), account=ACCOUNT)


@pytest.fixture
def maria(account: Account) -> Person:
    return Person(account, account.keys["maria"], "10.0.0.2")


def step(kind: str, who: str, **args: Any) -> Step:
    return Step(kind, who, args, "because", START)


def everything(maria: Person) -> str:
    """All there is about identities, to compare before and after."""
    told: dict[str, Any] = {}
    for user in maria("iam.list_users")["Users"]:
        name = user["UserName"]
        policies = maria("iam.list_user_policies", UserName=name)["PolicyNames"]
        told[name] = [maria("iam.get_user_policy", UserName=name, PolicyName=p)["PolicyDocument"] for p in policies]
        told[name] += [(k["AccessKeyId"], k["Status"]) for k in maria("iam.list_access_keys", UserName=name)["AccessKeyMetadata"]]
    for role in maria("iam.list_roles")["Roles"]:
        name = role["RoleName"]
        policies = maria("iam.list_role_policies", RoleName=name)["PolicyNames"]
        told[name] = [maria("iam.get_role_policy", RoleName=name, PolicyName=p)["PolicyDocument"] for p in policies]
        told[name].append(role["AssumeRolePolicyDocument"])
    return json.dumps(told, sort_keys=True, default=str)


Cut = tuple[Step, Callable[[], bool]]


def _cut(kind: str, account: Account, maria: Person) -> Cut:
    """A step, and whether somebody it should stop is still able to work."""
    jonas = Person(account, account.keys["jonas"], "10.0.0.3")
    if kind == "deactivate_key":
        return step(kind, "jonas", key=jonas.keys.id), jonas.alive
    if kind == "block_user":
        return step(kind, "jonas"), jonas.alive
    if kind == "end_user_sessions":
        token = jonas.with_(account.session(jonas.keys, "t", jonas("sts.get_session_token")))
        account.clock += timedelta(minutes=1)
        return step(kind, "jonas"), token.alive
    visitor = maria.assume("support", "visitor")
    account.clock += timedelta(minutes=1)
    if kind == "cut_session":
        return step(kind, "support", session=visitor.keys.principal), visitor.alive
    return step(kind, "support"), visitor.alive


@pytest.mark.parametrize("kind", ["deactivate_key", "block_user", "end_user_sessions", "cut_session", "end_role_sessions", "block_role"])
def test_every_cut_stops_who_it_should_and_can_be_taken_back(kind: str, account: Account, hands: Hands, maria: Person) -> None:
    cut, works = _cut(kind, account, maria)
    before = everything(maria)
    assert works()
    how = hands.do(cut, account.clock)
    assert not works()
    json.dumps(how)  # it has to survive in the ledger
    hands.undo(how)
    assert works()
    assert everything(maria) == before


def test_cutting_a_session_does_not_touch_whoever_else_uses_the_role(account: Account, hands: Hands, maria: Person) -> None:
    thieves, friend = [maria.assume("support", f"thief{n}") for n in range(3)], maria.assume("support", "friend")
    done = [hands.do(step("cut_session", "support", session=t.keys.principal), account.clock) for t in thieves]
    assert [t.alive() for t in thieves] == [False] * 3
    assert friend.alive()
    hands.undo(done[1])
    assert [t.alive() for t in thieves] == [False, True, False]
    for how in (done[0], done[2]):
        hands.undo(how)


def test_ending_the_sessions_of_a_user_leaves_the_key_working(account: Account, hands: Hands) -> None:
    jonas = Person(account, account.keys["jonas"], "10.0.0.3")
    old = jonas.with_(account.session(jonas.keys, "t", jonas("sts.get_session_token")))
    account.clock += timedelta(minutes=1)
    how = hands.do(step("end_user_sessions", "jonas"), account.clock)
    new = jonas.with_(account.session(jonas.keys, "t", jonas("sts.get_session_token")))
    assert (old.alive(), jonas.alive(), new.alive()) == (False, True, True)
    hands.undo(how)


def test_closing_a_door_leaves_the_ones_that_were_there(account: Account, hands: Hands, maria: Person) -> None:
    before = maria("iam.get_role", RoleName="support")["Role"]["AssumeRolePolicyDocument"]
    stranger = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}
    opened = json.dumps({**before, "Statement": [*before["Statement"], stranger]})
    maria("iam.update_assume_role_policy", RoleName="support", PolicyDocument=opened)
    how = hands.do(step("close_door", "support", outside=("999988887777",), event="e"), account.clock)
    assert maria("iam.get_role", RoleName="support")["Role"]["AssumeRolePolicyDocument"]["Statement"] == before["Statement"]
    assert maria.assume("support", "still").alive()
    hands.undo(how)
    assert account.visit("support", "999988887777", "x", "1.2.3.4") is not None
    hands.do(step("close_door", "support", outside=("999988887777",), event="e"), account.clock)
    assert account.visit("support", "999988887777", "x", "1.2.3.4") is None


def test_a_role_only_a_stranger_could_use_ends_up_open_to_nobody(account: Account, hands: Hands, maria: Person) -> None:
    stranger = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}
    maria("iam.create_role", RoleName="hole", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [stranger]}))
    hands.do(step("close_door", "hole", outside=("999988887777",), event="e"), account.clock)
    assert account.visit("hole", "999988887777", "x", "1.2.3.4") is None
    maria("iam.delete_role", RoleName="hole")


def test_a_shared_disk_and_a_silent_trail(account: Account, hands: Hands, maria: Person) -> None:
    disk = {"SnapshotId": account.snapshot, "Attribute": "createVolumePermission"}
    shared = lambda: maria("ec2.describe_snapshot_attribute", **disk)["CreateVolumePermissions"]  # noqa: E731
    maria("ec2.modify_snapshot_attribute", **disk, OperationType="add", UserIds=["999988887777"])
    how = hands.do(step("unshare", account.snapshot, outside=("999988887777",), region="us-east-1", event="e"), account.clock)
    assert shared() == []
    hands.undo(how)
    assert shared() == [{"UserId": "999988887777"}]
    hands.do(step("unshare", account.snapshot, outside=("999988887777",), region="us-east-1", event="e"), account.clock)
    maria("cloudtrail.stop_logging", Name="main")
    assert hands.do(step("restart_trail", "main", region="us-east-1"), account.clock) == {}  # nothing to undo: nobody wants it off
    assert maria("cloudtrail.get_trail_status", Name="main")["IsLogging"]


@pytest.mark.parametrize("name", ["*", "sup?ort", "a b", 'x"]', "x\n", "${aws:username}", "é"])
def test_a_name_that_could_mean_more_than_one_is_never_written(hands: Hands, name: str) -> None:
    for bad in (step("block_role", name), Step("cut_session", "support", {"session": name}, "", START, principal=name)):
        with pytest.raises(ValueError, match="can't be written"):
            hands.do(bad, START)


def test_if_aws_says_yes_and_does_nothing_it_is_a_failure() -> None:
    class Liar:
        class exceptions:  # noqa: N801
            class NoSuchEntityException(Exception):
                pass

        def __getattr__(self, name: str) -> Any:
            return lambda **_: {
                "AccessKeyMetadata": [{"AccessKeyId": "AKIATHIEF", "Status": "Active"}], "PolicyDocument": {}, "IsLogging": False,
            }  # fmt: skip

    engine = Engine(BOOK)
    for one in (*alarm(0), assume("support", "ASIAONE", minute=1)):
        engine.take(one)
    responder = Responder(engine, Hands(lambda service, region: Liar()), Guard(Limits()), Ledger())
    (case,) = engine.cases.values()
    done = responder.react(case, at(2))
    assert {d.state for d in done} == {"failed"}
    assert all("reading it back" in d.note for d in done)
    assert len(plan(case, engine)) == len(done) == 3
