"""Everything joined: a record comes in, and what has to happen happens."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .engine import CUT, MEMORY, OPEN, Case, Engine
from .events import House, Unreadable
from .ledger import Ledger
from .limits import Guard, Limits
from .respond import Hands, Responder
from .sigma import load

RULES = Path(__file__).parent / "rules"
QUIET = timedelta(hours=1)
Tell = Callable[[str, dict[str, Any]], None]  # what kind of news, and the news


class Desk:
    def __init__(self, house: House, hands: Hands, limits: Limits, ledger: Ledger, tell: Tell, rules: Path = RULES) -> None:
        if house.own_role:
            limits = replace(limits, protected=limits.protected | {house.own_role})
        self.engine = Engine(load(rules), house)
        self.responder = Responder(self.engine, hands, Guard(limits), ledger)
        self.ledger, self.tell = ledger, tell
        self.told: dict[str, int] = {}
        self.blind: datetime | None = None
        self.tidied: datetime | None = None

    def take(self, record: Any, now: datetime) -> Case | None:
        try:
            found, case = self.engine.take(record)
        except Unreadable as error:
            self.ledger.write(now, "unreadable", error=str(error))
            if self.blind is None or now - self.blind >= QUIET:
                self.blind = now
                self.tell("blind", {"why": str(error), "so far": self.engine.unreadable})
            return None
        if case is None or case.points < OPEN:
            return case
        self._look(case, any(d.points for d in found), now)
        return case

    def _look(self, case: Case, signs: bool, now: datetime) -> None:
        news = signs and case.points > self.told.get(case.id, 0)
        if news:
            self.told[case.id] = case.points
            self.ledger.write(now, "case", case=case.id, points=case.points, signs=sorted(case.first))
        done = self.responder.react(case, now)  # below the limit it only proposes
        if news:
            ready = [d.step.id for d in self.responder.done.values() if d.case == case.id and d.state == "waiting"]
            body = {"case": case.id, "points": case.points, "signs": sorted(case.first), "waiting for a yes": ready}
            self.tell("cut" if case.points >= CUT else "look", body)
        if case.points >= CUT:
            self._say(done)

    def learn(self, records: Iterable[Any], now: datetime) -> int:
        """What happened before it was looking: enough to know what is usual, and who came from whom."""
        for record in records:
            try:
                self.engine.take(record)
            except Unreadable:
                continue
            when = max((c.last for c in self.engine.cases.values()), default=None) if self.engine.read % 5000 == 0 else None
            if when is not None:
                self.engine.forget(when)
        return self.engine.read

    def resume(self, lines: Iterable[Mapping[str, Any]], now: datetime) -> None:
        """Remembers what was done, and catches up with what went on meanwhile. An attack from last week isn't cut today."""
        lines = list(lines)
        self.told = {line["case"]: line["points"] for line in lines if line["what"] == "case"}
        self.responder.recall(lines)
        for case in list(self.engine.cases.values()):
            if case.points >= OPEN and now - case.signed() < MEMORY:
                self._look(case, True, now)

    def tend(self, now: datetime) -> None:
        """Every minute, with or without news."""
        self._say(self.responder.tend(now))
        if self.tidied is None or now - self.tidied >= QUIET:
            self.tidied = now
            self.engine.forget(now)

    def _say(self, done: list[Any]) -> None:
        for one in done:
            if one.state in ("waiting", "failed"):
                self.tell(one.state, {"case": one.case, "step": one.step.id, "why": one.note})
