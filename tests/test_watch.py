"""The process that stays up, with queues, bucket and topic in the emulator, and killed at the worst moments."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from firebreak.aws import S3Ledger, once, trail
from firebreak.events import House
from firebreak.ledger import check
from firebreak.respond import Hands
from firebreak.watch import Settings, Watch
from lab.account import ACCOUNT, Account, Person, _as_nobody
from lab.race import Boto

WHO = "AIDAIT2UOQQY3AUEKVGXU"  # what the emulator says for everybody


class Ours:
    """Our own account, where the thief has nothing."""

    def __init__(self, account: Account) -> None:
        self.account = account
        self.sent: list[tuple[str, str]] = []

    def __call__(self, service: str) -> Any:
        client = self.account._root(service)
        if service == "sns":
            return SimpleNamespace(publish=lambda **said: self.sent.append((said["Subject"], said["Message"])))

        class Quiet:
            def __getattr__(self, name: str) -> Any:
                def call(*args: Any, **params: Any) -> Any:
                    with _as_nobody():
                        made = getattr(client, name)(*args, **params)
                        if name != "get_paginator":
                            return made
                        return SimpleNamespace(paginate=lambda **p: self._pages(made, p))

                return call

            @staticmethod
            def _pages(made: Any, params: dict[str, Any]) -> list[Any]:
                with _as_nobody():
                    return list(made.paginate(**params))

        return Quiet()


class Office:
    def __init__(self, account: Account) -> None:
        self.account, self.ours = account, Ours(account)
        sqs, s3 = self.ours("sqs"), self.ours("s3")
        urls = [sqs.create_queue(QueueName=name)["QueueUrl"] for name in ("events", "approvals")]
        for bucket in ("ledger", "old-trail"):
            s3.create_bucket(Bucket=bucket)
        self.settings = Settings(account=ACCOUNT, events=urls[0], approvals=urls[1], topic="arn:aws:sns:us-east-1:1:t", ledger="ledger", acts="yes")
        account.listeners.append(self.arrives)

    def arrives(self, record: dict[str, Any]) -> None:
        body = json.dumps({"detail-type": "AWS API Call via CloudTrail", "detail": record}, default=str)
        self.ours("sqs").send_message(QueueUrl=self.settings.events, MessageBody=body)

    def watch(self, hands: type[Hands] = Hands, **changes: Any) -> Watch:
        requests: set[str] = set()
        me = Person(self.account, self.account.firebreak(), "10.0.0.1", "Boto3")
        aws = hands(lambda service, region: Boto(service, me, requests, region), account=ACCOUNT)
        settings = Settings(**{**{f: getattr(self.settings, f) for f in Settings.__slots__}, **changes})
        return Watch(settings, self.ours, aws, House(own_role="firebreak", own_requests=requests, cut_keys=set()), clock=lambda: self.account.clock)

    def drain(self, watch: Watch) -> None:
        while int(
            self.ours("sqs").get_queue_attributes(QueueUrl=self.settings.events, AttributeNames=["All"])["Attributes"]["ApproximateNumberOfMessages"]
        ):
            watch.turn(wait=0)

    def says(self, text: str) -> None:
        self.ours("sqs").send_message(QueueUrl=self.settings.approvals, MessageBody=text)

    def ledger(self) -> list[dict[str, Any]]:
        return S3Ledger(self.ours("s3"), "ledger").lines


@pytest.fixture
def office() -> Iterator[Office]:
    with Account.open() as account:
        yield Office(account)


ALL = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


def steal(office: Office) -> list[Person]:
    """Maria's key, a role, silence, and a user of its own with every power. Each move, a sign."""
    thief = Person(office.account, office.account.keys["maria"], "185.220.101.7")
    support = thief.assume("support", "x")
    moves = [
        lambda: support("iam.create_user", UserName="spare"),
        lambda: support("cloudtrail.stop_logging", Name="main"),
        lambda: support("cloudtrail.start_logging", Name="main"),
        lambda: support("iam.create_access_key", UserName="jonas"),
        lambda: support("iam.put_user_policy", UserName="spare", PolicyName="all", PolicyDocument=ALL),
    ]
    for move in moves:
        move()
        office.account.clock += timedelta(seconds=5)
    return [thief, support]


def test_from_the_queue_to_the_cut_and_the_news(office: Office) -> None:
    watch = office.watch()
    watch.start()
    thief, support = steal(office)
    office.drain(watch)
    assert (thief.alive(), support.alive()) == (False, False)
    assert [s for s, _ in office.ours.sent if s.startswith("CUT")]
    assert check(office.ledger()) == 0
    assert {x["what"] for x in office.ledger()} >= {"case", "about to", "done"}


def test_until_told_otherwise_it_only_asks(office: Office) -> None:
    watch = office.watch(acts="no")
    watch.start()
    thief, _ = steal(office)
    office.drain(watch)
    assert thief.alive()
    assert "about to" not in {x["what"] for x in office.ledger()}
    step = next(d.step.id for d in watch.desk.responder.done.values() if d.step.kind == "deactivate_key" and d.step.who == "maria")
    assert step in office.ours.sent[-1][1]  # and says which words to answer with
    office.says(f"approve {step}")
    watch.turn(wait=0)
    assert [x["by"] for x in office.ledger() if x["what"] == "about to"] == [WHO]
    assert office.ours.sent[-1][0] == "approve: 1 steps"
    office.says(f"undo {step}")
    watch.turn(wait=0)
    assert thief.alive()


@pytest.mark.parametrize("word", ["attack", "honest"])
def test_a_person_answers_for_the_whole_case(office: Office, word: str) -> None:
    watch = office.watch(acts="no")
    watch.start()
    thief, support = steal(office)
    office.drain(watch)
    case = next(iter(watch.desk.engine.cases.values()))
    told = office.ours.sent[-1][1]
    assert f"'{word} {case.id}'" in told  # it can be copied as it is
    office.says(f"{word} {case.id}")
    watch.turn(wait=0)
    assert office.ours.sent[-1][0].startswith(f"{word}: ")
    alive = word == "honest"
    assert (thief.alive(), support.alive()) == (alive, alive)
    states = {d.state for d in watch.desk.responder.done.values()}
    assert states == ({"declined"} if alive else {"done"})


@pytest.mark.parametrize(
    "text",
    ["", "approve", "attack", "attack C-nobody", "honest what?", "approve what?", "delete everything", '{"approve": 1}', "undo restart_trail:main"],
)
def test_a_message_that_makes_no_sense_is_refused_and_written_down(office: Office, text: str) -> None:
    watch = office.watch()
    office.says(text or " ")
    watch.turn(wait=0)
    assert office.ledger()[-1]["what"] == "refused"
    assert office.ours.sent[-1][0].startswith("Refused")


class Dies(Hands):
    """The process ends right after telling AWS, and before writing down that it did."""

    left = 0

    def do(self, step: Any, now: Any) -> dict[str, Any]:
        done = super().do(step, now)
        if step.kind != "restart_trail":
            Dies.left -= 1
            if Dies.left == 0:
                raise KeyboardInterrupt
        return done


@pytest.mark.parametrize("survives", [1, 2, 3])
def test_killed_in_the_middle_of_a_cut_the_next_one_finishes(office: Office, survives: int) -> None:
    written: list[Any] = []
    office.account.listeners.append(written.append)
    watch = office.watch(Dies)
    watch.start()
    thief, support = steal(office)
    Dies.left = survives
    with pytest.raises(KeyboardInterrupt):
        office.drain(watch)
    assert office.ledger()[-1]["what"] == "about to"
    # its memory is gone: the records it had read come back from the trail in S3, and the rest is still in the queue
    keep(office, json.loads(json.dumps(written[: watch.desk.engine.read], default=str)))
    other = office.watch(trail="old-trail", learn_days=1)
    other.start()
    office.account.clock += timedelta(minutes=2)
    office.drain(other)
    other.turn(wait=0)
    assert (thief.alive(), support.alive()) == (False, False)
    assert check(office.ledger()) == 0
    assert not [d for d in other.desk.responder.done.values() if d.state == "failed"]
    done = [x["step"] for x in office.ledger() if x["what"] == "done"]
    assert len(done) - len(set(done)) <= 1  # nothing is done again, except perhaps what it didn't get to write down


def keep(office: Office, records: list[Any]) -> None:
    folder = f"AWSLogs/{ACCOUNT}/CloudTrail/us-east-1/{office.account.clock:%Y/%m/%d}"
    body = gzip.compress(json.dumps({"Records": records}).encode())
    office.ours("s3").put_object(Bucket="old-trail", Key=f"{folder}/a.json.gz", Body=body)


def test_its_own_cuts_are_still_its_own_after_starting_again(office: Office) -> None:
    """Otherwise it would take its own cut for somebody using its role."""
    watch = office.watch()
    watch.start()
    steal(office)
    office.drain(watch)
    mine = {n for x in office.ledger() for n in x.get("requests", ())}
    assert mine
    other = office.watch()
    other.start()
    assert mine <= set(other.desk.engine.house.own_requests)
    assert not [s for s, _ in office.ours.sent if "impostor" in s]


def test_an_attack_from_last_week_is_not_cut_today(office: Office) -> None:
    seen: list[Any] = []
    office.account.listeners.append(seen.append)
    thief, _ = steal(office)
    office.ours("sqs").purge_queue(QueueUrl=office.settings.events)
    keep(office, json.loads(json.dumps(seen, default=str)))
    office.account.clock += timedelta(days=3)
    watch = office.watch(trail="old-trail", learn_days=5)
    watch.start()
    assert thief.alive()
    assert watch.desk.engine.read == len(seen)


def test_two_at_once_and_one_of_them_stops(office: Office) -> None:
    one, two = office.watch(), office.watch()
    one.desk.ledger.write(office.account.clock, "first")
    with pytest.raises(Exception, match=r"PreconditionFailed|condition"):
        two.desk.ledger.write(office.account.clock, "also first")
    assert [x["what"] for x in office.ledger()] == ["first"]


def test_only_the_last_part_of_a_long_ledger_is_read(office: Office, monkeypatch: pytest.MonkeyPatch) -> None:
    watch = office.watch()
    for n in range(9):
        watch.desk.ledger.write(office.account.clock, f"line {n}")
    monkeypatch.setattr("firebreak.aws.RECENT", 4)
    assert [x["n"] for x in office.ledger()] == [6, 7, 8, 9]
    assert S3Ledger(office.ours("s3"), "ledger").write(office.account.clock, "more")["n"] == 10


def test_if_nobody_can_be_told_it_cuts_anyway(office: Office, capsys: pytest.CaptureFixture[str]) -> None:
    watch = office.watch()
    office.ours.sent = None  # type: ignore[assignment]  # publishing breaks
    thief, _ = steal(office)
    office.drain(watch)
    assert not thief.alive()
    assert "could not tell" in capsys.readouterr().out


def test_the_model_speaks_later_and_apart(office: Office) -> None:
    class Slow:
        def ask(self, facts: Any) -> Any:
            return {
                "verdict": "attack",
                "summary": "identity-1",
                "evidence": [facts["signs"][0]["event"]],
                "against": "a drill",
                "approve": [],
                "ask": [],
            }

    watch = office.watch()
    watch.reader = Slow()
    steal(office)
    office.drain(watch)
    watch.aside.shutdown(wait=True)
    assert [s for s, _ in office.ours.sent if s.startswith("A model's reading")]


def test_every_minute_it_says_how_late_the_records_come(office: Office, capsys: pytest.CaptureFixture[str]) -> None:
    watch = office.watch()
    Person(office.account, office.account.keys["maria"], "10.0.0.2")("iam.list_users")
    office.account.clock += timedelta(seconds=61)
    watch.turn(wait=0)
    said = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    (minute,) = [x for x in said if x["what"] == "minute"]
    assert (minute["records"], minute["late_median"]) == (1, 61.0)
    assert {"Name": "late_most"} in minute["_aws"]["CloudWatchMetrics"][0]["Metrics"]


# --- Settings and clients -------------------------------------------------------------------------------------------------

NEEDED = {"FIREBREAK_ACCOUNT": ACCOUNT, "FIREBREAK_EVENTS": "e", "FIREBREAK_APPROVALS": "a", "FIREBREAK_TOPIC": "t", "FIREBREAK_LEDGER": "l"}


def test_settings() -> None:
    read = Settings.load({**NEEDED, "PATH": "x", "FIREBREAK_PROTECTED": "ceo, break-glass", "FIREBREAK_PER_HOUR": "3"})
    assert (read.protected, read.per_hour, read.acts) == (("ceo", "break-glass"), 3, "no")


@pytest.mark.parametrize(
    ("wrong", "says"),
    [({"FIREBREAK_PROTECTD": "ceo"}, "FIREBREAK_PROTECTD"), ({"FIREBREAK_ACCOUNT": "12"}, "twelve"), ({"FIREBREAK_TOPIC": ""}, "TOPIC")],
)
def test_settings_with_a_mistake_do_not_start(wrong: dict[str, str], says: str) -> None:
    with pytest.raises(SystemExit, match=says):
        Settings.load({**NEEDED, **wrong})


def test_every_request_leaves_its_number_even_when_it_fails() -> None:
    import boto3
    from moto import mock_aws

    with mock_aws():
        requests: set[str] = set()
        iam = once(boto3.Session("AKIAX", "x"), requests)("iam", "")
        assert iam.meta.config.retries["total_max_attempts"] == 1
        iam.list_users()
        with pytest.raises(iam.exceptions.NoSuchEntityException):
            iam.get_user(UserName="nobody")
        assert len(requests) == 2


def test_the_writtenis_read_in_order_and_only_the_days_asked(office: Office) -> None:
    s3, now = office.ours("s3"), office.account.clock
    for back, minute in ((0, 5), (0, 1), (1, 3), (9, 0)):
        day = now - timedelta(days=back)
        body = gzip.compress(json.dumps({"Records": [{"eventTime": f"{day:%Y-%m-%d}T00:{minute:02d}"}]}).encode())
        s3.put_object(Bucket="old-trail", Key=f"o/AWSLogs/{ACCOUNT}/CloudTrail/us-east-1/{day:%Y/%m/%d}/{minute}.json.gz", Body=body)
    read = [r["eventTime"][-2:] for r in trail(s3, "old-trail", ACCOUNT, ("us-east-1", "eu-west-1"), now, 2, "o/")]
    assert read == ["03", "01", "05"]
