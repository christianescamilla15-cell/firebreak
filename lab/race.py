"""Thief against Firebreak, on the same clock.

The attack runs with nobody watching, with somebody who only switches off the stolen key, and with Firebreak working from
inside the account and from above it.
Records arrive late, as in AWS, and cuts take as long to reach each service as was measured there. Nothing waits for
real: a night of theft takes seconds.
"""

from __future__ import annotations

import heapq
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import count
from typing import Any

from firebreak.above import Above
from firebreak.desk import Desk
from firebreak.events import House
from firebreak.ledger import Ledger, check
from firebreak.limits import Limits
from firebreak.respond import Hands, Step

from . import people
from .account import ACCOUNT, AT_ONCE, MEASURED, Account, Denied, Person, _as_nobody
from .attacks import STRANGER, Attack, thief

THINKING = 3.0  # seconds from the record arriving to the first change: assumed, a process that is already running
SETTLE = timedelta(minutes=30)  # after the last step, before looking at what is left
OFF, KEY, INSIDE, ABOVE = "nobody", "the key", "inside", "above"
PERSON = "a person"  # from above, and with somebody on call who says «it is an attack» five minutes after being told
ANSWERS = timedelta(minutes=5)


class OnlyTheKey(Hands):
    """What is usually done with a leaked key: it is switched off, and that's it."""

    key = ""

    def can(self, step: Step) -> bool:
        return step.kind == "deactivate_key" and step.args["key"] == self.key


class Boto:
    """What Firebreak holds when it asks for a client: same names, but every request number is written down."""

    class exceptions:  # noqa: N801
        class NoSuchEntityException(Exception):
            pass

    def __init__(self, service: str, me: Person, requests: set[str], region: str = "") -> None:
        self._service, self._me, self._requests = service, me.with_(me.keys, region=region or me.region), requests

    def __getattr__(self, operation: str) -> Any:
        def call(**params: Any) -> Any:
            before = len(self._me.account.requests)
            try:
                return self._me(f"{self._service}.{operation}", **params)
            except Denied as problem:
                if problem.code == "NoSuchEntity":
                    raise self.exceptions.NoSuchEntityException from problem
                raise
            finally:
                self._requests.update(self._me.account.requests[before:])

        return call


@dataclass(slots=True)
class Result:
    attack: str
    how: str
    delay: float
    detected: float | None = None  # seconds from the first call of the thief
    cut: float | None = None
    points: int = 0
    signs: list[str] = field(default_factory=list)
    secrets: int = 0
    objects: int = 0
    copies: int = 0  # disks shared with a stranger, for how long doesn't matter: a copy takes minutes
    machines: int = 0
    locked: int = 0
    credentials: int = 0  # how many it got to hold
    last: float | None = None  # seconds until the last thing that worked
    ways_in: int = 0  # credentials that still work, and doors still open, when everything has settled
    harmed: list[str] = field(default_factory=list)  # who else can't work
    waiting: int = 0
    failed: int = 0
    steps: list[str] = field(default_factory=list)
    news: list[str] = field(default_factory=list)


class Race:
    def __init__(self, account: Account, how: str, delay: float, stolen: str = "") -> None:
        self.account, self.how, self.delay = account, how, timedelta(seconds=delay)
        self.queue: list[tuple[datetime, int, dict[str, Any]]] = []
        self.order = count()
        self.news: list[tuple[datetime, str, dict[str, Any]]] = []
        self.desk: Desk | None = None
        self.next_minute = account.clock
        if how != OFF:
            requests: set[str] = set()
            me = Person(account, account.firebreak(), "10.9.1.8", "Boto3/1.42.0 lambda")
            above = None
            if how in (ABOVE, PERSON):
                empty = Above(None, "p-firebreak", "firebreak").render(_nothing())
                above = Above(account.organize(empty), "p-firebreak", "firebreak")
            house = House(frozenset({"444455556666"}), frozenset(), "firebreak", requests, set())
            hands = (OnlyTheKey if how == KEY else Hands)(lambda service, region: Boto(service, me, requests, region), above, ACCOUNT)
            if isinstance(hands, OnlyTheKey):
                hands.key = stolen
            self.desk = Desk(house, hands, Limits(), Ledger(), lambda what, body: self.news.append((account.clock, what, body)))
            for record in people.habits():
                self.desk.take(record, account.clock)
        account.listeners.append(self._later)

    def _later(self, record: dict[str, Any]) -> None:
        ready = self.account.clock + self.delay + timedelta(seconds=THINKING)  # the thief doesn't wait while it thinks
        heapq.heappush(self.queue, (ready, next(self.order), record))

    def until(self, target: datetime) -> None:
        """Lets the time go by, with Firebreak working in the meantime."""
        while self.desk is not None:
            arrives = self.queue[0][0] if self.queue else target
            now = min(arrives, self.next_minute)
            if now > target or (not self.queue and self.next_minute > target):
                break
            if self.queue and arrives <= self.next_minute:
                record = heapq.heappop(self.queue)[2]
                self.account.clock = max(self.account.clock, arrives)
                self.desk.take(record, self.account.clock)
            else:
                self.account.clock = max(self.account.clock, self.next_minute)
                self.next_minute += timedelta(minutes=1)
                self.desk.tend(self.account.clock)
                if self.how == PERSON:
                    self._answer(self.desk)
        self.account.clock = max(self.account.clock, target)

    def _answer(self, desk: Desk) -> None:
        for when, what, body in self.news:
            case = desk.engine.now_in(body.get("case", ""))
            open_ = [c for c in desk.engine.cases.values() if c.id == case and not c.confirmed]
            if what in ("look", "cut") and open_ and self.account.clock - when >= ANSWERS:
                desk.responder.confirm(case, "on call", self.account.clock)

    def play(self, script: Iterator[float]) -> None:
        planned = self.account.clock
        for pause in script:
            planned = max(planned, self.account.clock) + timedelta(seconds=pause)
            self.until(planned)
        self.until(self.account.clock + SETTLE)


def _nothing() -> Any:
    from firebreak.above import Cuts

    return Cuts()


def run(attack: Attack, how: str, delay: float = 5, slow: Mapping[str, float] = MEASURED, data_events: bool | None = None) -> Result:
    wants = attack.data_events if data_events is None else data_events
    people.habits()
    with Account.open(slow=slow, data_events=wants) as account:
        me = thief(account, attack.stolen)
        race = Race(account, how, delay, me.keys.id)
        start = account.clock
        race.play(attack.run(me))
        out = Result(attack.name, how, delay)
        loot = me.loot
        assert loot is not None
        out.secrets, out.objects, out.copies = len(loot.secrets), len(loot.objects), len(loot.copies)
        out.machines, out.locked = len(loot.machines), len(loot.locked)
        out.credentials = len({p.keys.id for p in loot.hands})
        out.last = (loot.last - start).total_seconds() if loot.last else None
        out.ways_in = sum(1 for keys in {p.keys.id: p for p in loot.hands}.values() if keys.alive()) + _doors(account)
        out.harmed = _harmed(account, attack.stolen)
        if race.desk is not None:
            _story(out, race, start)
        return out


def trail(attack: Attack) -> list[dict[str, Any]]:
    """What CloudTrail would have kept of the attack with nobody watching, after eight ordinary days."""
    seen = list(people.habits())
    with Account.open(slow=AT_ONCE, data_events=attack.data_events) as account:
        account.listeners.append(seen.append)
        Race(account, OFF, 0).play(attack.run(thief(account, attack.stolen)))
    return seen


def _story(out: Result, race: Race, start: datetime) -> None:
    assert race.desk is not None
    done = race.desk.responder.done.values()
    looked = [when for when, what, _ in race.news if what in ("look", "cut")]
    cuts = [d.when for d in done if d.state in ("done", "lifted", "undone") and d.step.kind != "restart_trail"]
    out.detected = (min(looked) - start).total_seconds() if looked else None
    out.cut = (min(cuts) - start).total_seconds() if cuts else None
    cases = race.desk.engine.cases.values()
    out.points = max((c.points for c in cases), default=0)
    out.signs = sorted({name for c in cases if c.points == out.points for name in c.first})
    out.waiting = sum(d.state == "waiting" for d in done)
    out.failed = sum(d.state == "failed" for d in done)
    out.steps = [f"{d.state} {d.step.id}" + (f" ({d.note})" if d.note else "") for d in done]
    out.news = [what for _, what, _ in race.news]
    if broken := check(race.desk.ledger.lines):
        raise AssertionError(f"the ledger broke at line {broken}")


def _doors(account: Account) -> int:
    with _as_nobody():
        roles = account._root("iam").list_roles()["Roles"]
        shared = account._root("ec2").describe_snapshot_attribute(SnapshotId=account.snapshot, Attribute="createVolumePermission")
    doors = sum(STRANGER in json.dumps(role["AssumeRolePolicyDocument"]) for role in roles)
    return doors + any(x.get("UserId") == STRANGER for x in shared["CreateVolumePermissions"])


def _harmed(account: Account, stolen: str) -> list[str]:
    """Who can't work, other than the person whose key was stolen."""
    out = []
    for name, person in people.everyone(account).items():
        if name != stolen and not person.alive():
            out.append(name)
    for role, friend in (("deploy", "maria"), ("support", "maria"), ("reports", "priya")):
        person = people.everyone(account)[friend if friend != stolen else "jonas"]
        try:
            if not person.assume(role, "tomorrow").alive():
                out.append(f"role {role}")
        except Denied:
            out.append(f"role {role}")
    return out


def honest(name: str, how: str = ABOVE, delay: float = 5) -> Result:
    """The same, with somebody who has done nothing wrong."""
    people.habits()
    with Account.open(slow=AT_ONCE) as account:
        race = Race(account, how, delay)
        start = account.clock
        race.play(people.STRANGE[name][1](people.everyone(account)))
        out = Result(name, how, delay, harmed=_harmed(account, ""))
        _story(out, race, start)
        return out
