"""From records to detections, and from detections to cases.

A single odd call is rarely an attack: an administrator's Tuesday is full of them. What counts is several different odd
things by the same hands. Each rule adds its points once, and the sum decides.
"""

from __future__ import annotations

from bisect import insort
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .events import HOUSE, Event, House, Unreadable, parse
from .lineage import GIFT, SESSION, Lineage
from .sigma import Book, Pattern, values

OPEN, CUT = 50, 100  # a person should look / it can't wait for a person
MEMORY = timedelta(hours=24)  # how long a detection keeps counting
GRACE = timedelta(hours=1)  # what was handed out this long before the first sign belongs to the case too
MAX_GROUPS, MAX_IDS = 50_000, 200_000
REPAIRS = {"door_opened", "trail_silenced", "shared_outside", "cut_undone"}  # what can be put back the way it was


@dataclass(frozen=True, slots=True)
class Detection:
    rule: str
    title: str
    points: int
    tags: tuple[str, ...]
    event: Event


@dataclass(slots=True)
class Case:
    """Signs from the same hands. It forgets what is a day old, unless it is already certain.

    Without that, somebody who makes keys for a living would drag one endless case behind them, and the day theirs was
    stolen every key they ever made would be cut.
    """

    id: str
    root: str
    start: datetime
    last: datetime
    nodes: set[str] = field(default_factory=set)
    first: dict[str, Detection] = field(default_factory=dict)  # the first of each rule that still counts: the story
    hours: dict[str, dict[int, datetime]] = field(default_factory=dict)  # rule → hour → the first in that hour
    repairs: dict[str, Event] = field(default_factory=dict)
    trail: deque[Event] = field(default_factory=lambda: deque(maxlen=400))  # what those credentials did, for whoever reads it
    detections: int = 0
    points: int = 0
    confirmed: str = ""  # the person who said that it is an attack

    @property
    def certain(self) -> bool:
        return self.points >= CUT or bool(self.confirmed)

    def add(self, detection: Detection) -> None:
        when, rule = detection.event.time, detection.rule
        old = self.first.get(rule)
        if old is None or when < old.event.time:
            self.first[rule] = detection
        seen = self.hours.setdefault(rule, {})
        hour = int(when.timestamp()) // 3600
        seen[hour] = min(when, seen.get(hour, when))
        self.nodes.add(detection.event.node)
        if rule in REPAIRS and not detection.event.failed and len(self.repairs) < 1000:
            self.repairs[detection.event.id] = detection.event
        self.detections += 1
        self.age(when)

    def age(self, now: datetime) -> None:
        self.last = max(self.last, now)
        if not self.certain:
            oldest = int((self.last - MEMORY).timestamp()) // 3600
            for rule in list(self.hours):
                self.hours[rule] = {hour: when for hour, when in self.hours[rule].items() if hour >= oldest}
                if not self.hours[rule]:
                    del self.hours[rule], self.first[rule]
        self.points = sum(d.points for d in self.first.values())
        self.start = min((when for seen in self.hours.values() for when in seen.values()), default=self.last)

    def signed(self) -> datetime:
        """When the last sign was, to within the hour."""
        return max((when for seen in self.hours.values() for when in seen.values()), default=self.start)


class Windows:
    """What each pattern remembers of each caller. It forgets the quietest first, so that noise can't fill the memory."""

    def __init__(self) -> None:
        self.groups: OrderedDict[tuple[str, tuple[Any, ...]], dict[Any, Any]] = OrderedDict()
        self.forgotten = 0

    def of(self, pattern: Pattern, event: Event) -> dict[Any, Any] | None:
        group = tuple(str(found[0]) if (found := values(event.raw, path)) else "" for path in pattern.group)
        if not any(group):
            return None
        key = (pattern.name, group)
        state = self.groups.setdefault(key, {})
        self.groups.move_to_end(key)
        if len(self.groups) > MAX_GROUPS:
            self.groups.popitem(last=False)
            self.forgotten += 1
        return state


def _fires(pattern: Pattern, state: dict[Any, Any], event: Event, matched: list[str]) -> bool:
    now = event.time
    if pattern.type == "new_value":
        found = values(event.raw, pattern.field)
        begun = state.setdefault("begun", now)
        known = state.setdefault("known", {})
        fresh = [v for v in map(str, found) if v and v not in known]
        for value in fresh[:50]:
            if len(known) < 1000:
                known[value] = now
        return bool(fresh) and now - begun >= pattern.span
    if pattern.type == "event_count":
        times = state.setdefault("times", [])
        insort(times, now)
        del times[: -pattern.least]
        return len(times) == pattern.least and times[-1] - times[0] <= pattern.span
    if pattern.type == "value_count":
        for value in map(str, values(event.raw, pattern.field)):
            state[value] = max(now, state.get(value, now))
        newest = max(state.values(), default=now)
        for value in [v for v, t in state.items() if newest - t > pattern.span]:
            del state[value]
        return len(state) >= pattern.least
    for name in matched:
        state[name] = max(now, state.get(name, now))
    times = [state[name] for name in pattern.rules if name in state]
    if len(times) < len(pattern.rules) or max(times) - min(times) > pattern.span:
        return False
    return pattern.type == "temporal" or times == sorted(times)


class Engine:
    def __init__(self, book: Book, house: House = HOUSE) -> None:
        self.book = book
        self.house = house
        self.lineage = Lineage()
        self.windows = Windows()
        self.cases: dict[str, Case] = {}  # by root
        self.joined: dict[str, str] = {}  # a case → the one that absorbed it
        self.seen: OrderedDict[str, None] = OrderedDict()
        self.read = self.repeated = self.unreadable = 0
        self.feeds: dict[str, list[Pattern]] = {}
        for pattern in book.patterns.values():
            for rule in pattern.rules:
                self.feeds.setdefault(rule, []).append(pattern)

    def take(self, record: Any) -> tuple[list[Detection], Case | None]:
        """One record in; what it set off, and the case it belongs to if there is one."""
        try:
            event = parse(record, self.house)
        except Unreadable:
            self.unreadable += 1
            raise
        if event.id in self.seen:  # CloudTrail promises at least once, not once
            self.repeated += 1
            return [], None
        self.seen[event.id] = None
        if len(self.seen) > MAX_IDS:
            self.seen.popitem(last=False)
        self.read += 1
        before = self.lineage.links
        self.lineage.learn(event)
        if self.lineage.links != before:
            self._settle()
        found = self._detect(event)
        case = self._case(event, found)
        return found, case

    def _detect(self, event: Event) -> list[Detection]:
        matched = self.book.match(event.raw)
        found = [Detection(r.name, r.title, r.points, r.tags, event) for r in matched if not r.hidden]
        names = [r.name for r in matched]
        asked: dict[str, Pattern] = {p.name: p for name in names for p in self.feeds.get(name, ())}
        for pattern in asked.values():
            state = self.windows.of(pattern, event)
            if state is not None and _fires(pattern, state, event, names):
                found.append(Detection(pattern.name, pattern.title, pattern.points, pattern.tags, event))
        return found

    # --- Cases ------------------------------------------------------------------------------------------------------------

    def _case(self, event: Event, found: list[Detection]) -> Case | None:
        root = self.root(event.node)
        case = self.cases.get(root)
        if case is not None:
            case.age(event.time)
            if not case.points:  # a day without signs: whatever comes now is another story
                del self.cases[root]
                case = None
        if case is not None:
            case.trail.append(event)
            case.nodes.add(event.node)
        if not any(d.points for d in found):
            return case
        if case is None:
            case = Case(id=f"{event.time:%Y%m%d}-{event.id[:8]}", root=root, start=event.time, last=event.time)
            case.trail.append(event)
            self.cases[root] = case
        for detection in found:
            if detection.points:
                case.add(detection)
        self._settle()
        return self.cases[self.root(event.node)]

    def root(self, node: str) -> str:
        """Who a credential answers for: the first one of its line that isn't in the same hands as the one before.

        From the oldest down, once each. Asking every link about its own root doubled the work with each new user, and
        forty in a row were enough to leave Firebreak thinking while the thief worked.
        """
        line = [node]
        while link := self.lineage.parent.get(line[-1]):
            line.append(link.parent)
        top = line.pop()
        for child in reversed(line):
            link = self.lineage.parent[child]
            case = self.cases.get(top)
            if link.kind == GIFT and (case is None or link.time < case.start - GRACE):
                top = child
        return top

    def tree(self, case: Case) -> list[str]:
        """Every credential of the case, from the first to the last one handed out."""
        order = {case.root: None}
        pending = deque(order)
        while pending:
            for link in sorted(self.lineage.children.get(pending.popleft(), ()), key=lambda x: x.time):
                if link.child not in order and (link.kind == SESSION or link.time >= case.start - GRACE):
                    order[link.child] = None
                    pending.append(link.child)
        return list(order)

    def _settle(self) -> None:
        """Records don't come in order: what a key did may be noticed before anybody knows where the key came from.
        When that is known, it is the same story, and it hangs from the first of its line."""
        moved = True
        while moved:
            moved = False
            for root in list(self.cases):
                top = self.root(root)
                if top == root:
                    continue
                moved, other = True, self.cases.pop(root)
                if case := self.cases.get(top):
                    self._join(case, other)
                else:
                    other.root = top
                    self.cases[top] = other

    def _join(self, case: Case, other: Case) -> None:
        for detection in other.first.values():
            case.add(detection)
        for rule, seen in other.hours.items():
            mine = case.hours.setdefault(rule, {})
            mine |= {hour: min(when, mine.get(hour, when)) for hour, when in seen.items()}
        case.age(other.last)
        case.detections += other.detections - len(other.first)
        case.nodes |= other.nodes
        case.repairs |= other.repairs
        case.confirmed = case.confirmed or other.confirmed
        case.trail = deque(sorted([*case.trail, *other.trail], key=lambda e: e.time), maxlen=case.trail.maxlen)
        self.joined[other.id] = case.id

    def now_in(self, case: str) -> str:
        while case in self.joined:
            case = self.joined[case]
        return case

    def forget(self, now: datetime) -> None:
        """What nobody has used for two days, and isn't part of a case. The longest session AWS gives lasts 36 hours."""
        old = now - 2 * MEMORY
        self.cases = {root: c for root, c in self.cases.items() if c.last >= old or c.points >= OPEN}
        kept = {node for case in self.cases.values() for node in self.tree(case)}
        self.lineage.forget(old, kept)


__all__ = ["CUT", "GIFT", "OPEN", "Case", "Detection", "Engine"]
