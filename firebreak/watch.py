"""firebreak watch: the process that stays up. One for each account, one copy at a time.

It runs in an account of its own and reaches into the one it watches, so a thief in there never finds it.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .above import Above
from .aws import Queue, S3Ledger, once, trail
from .desk import Desk
from .engine import CUT, OPEN
from .events import House, records
from .investigate import Claude, Reader, Unusable, dossier, opinion, read, report
from .limits import Limits
from .respond import Hands

MINUTE = timedelta(minutes=1)


@dataclass(frozen=True, slots=True, kw_only=True)
class Settings:
    """All of it from the environment. A name it doesn't know is an error: a limit with a typo isn't a limit."""

    account: str  # the one it watches
    events: str  # queue where its records arrive
    approvals: str  # queue where people say yes or no
    topic: str  # who gets told
    ledger: str  # bucket
    watched_role: str = ""  # ARN of the role it takes in the watched account
    role: str = "firebreak"
    region: str = "us-east-1"
    policy: str = ""  # the one above the account; without it, it works from inside
    management_role: str = ""  # ARN of the one that may write that policy, and nothing else
    spared: tuple[str, ...] = ()
    protected: tuple[str, ...] = ()
    partners: tuple[str, ...] = ()
    decoys: tuple[str, ...] = ()
    trail: str = ""  # bucket with the trail, to learn from before starting
    trail_prefix: str = ""
    regions: tuple[str, ...] = ("us-east-1",)
    learn_days: int = 8
    per_hour: int = 5
    acts: str = "no"  # «yes», and it cuts by itself; until then it asks about everything
    model: str = ""  # empty: no model reads anything

    @classmethod
    def load(cls, environment: Mapping[str, str]) -> Settings:
        given = {k.removeprefix("FIREBREAK_").lower(): v for k, v in environment.items() if k.startswith("FIREBREAK_")}
        kinds = {f.name: f.type for f in fields(cls)}
        if unknown := sorted(set(given) - set(kinds)):
            raise SystemExit(f"don't know what these are: {', '.join('FIREBREAK_' + x.upper() for x in unknown)}")
        if missing := sorted(
            f.name for f in fields(cls) if f.name in ("account", "events", "approvals", "topic", "ledger") and not given.get(f.name)
        ):
            raise SystemExit(f"these are needed: {', '.join('FIREBREAK_' + x.upper() for x in missing)}")
        if not re.fullmatch(r"\d{12}", given["account"]):
            raise SystemExit("FIREBREAK_ACCOUNT has twelve digits")
        read_: dict[str, Any] = {}
        for name, value in given.items():
            many = str(kinds[name]).startswith("tuple")
            read_[name] = tuple(x for x in re.split(r"[\s,]+", value) if x) if many else int(value) if kinds[name] == "int" else value
        return cls(**read_)


class Watch:
    def __init__(
        self, settings: Settings, aws: Callable[[str], Any], hands: Hands, house: House, reader: Reader | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC), alive: Path | None = None,
    ) -> None:  # fmt: skip
        self.settings, self.aws, self.clock, self.alive, self.reader = settings, aws, clock, alive, reader
        limits = Limits(frozenset(settings.protected), settings.per_hour, acts=settings.acts == "yes")
        self.desk = Desk(house, hands, limits, S3Ledger(aws("s3"), settings.ledger), self.tell)
        self.events, self.approvals = Queue(aws("sqs"), settings.events), Queue(aws("sqs"), settings.approvals)
        self.minute = clock()
        self.late: list[float] = []
        self.aside = ThreadPoolExecutor(1)  # the model takes its time, and the next record doesn't wait for it

    def start(self) -> None:
        """Learns what is usual, remembers what was done, and only then looks at who has to be cut."""
        s, now = self.settings, self.clock()
        before = list(self.desk.ledger)
        if s.trail:
            begun = time.perf_counter()
            many = self.desk.learn(trail(self.aws("s3"), s.trail, s.account, s.regions, now, s.learn_days, s.trail_prefix), now)
            say(what="learned", records=many, seconds=round(time.perf_counter() - begun))
        self.desk.resume(before, now)

    def turn(self, wait: int = 10) -> None:
        self.events.turn(wait, self._record)
        self.approvals.turn(0, self._person)
        now = self.clock()
        if now - self.minute >= MINUTE:
            self.minute = now
            self.desk.tend(now)
            self._measure()
        if self.alive is not None:
            self.alive.touch()

    def _record(self, body: Any, _: str) -> None:
        now = self.clock()
        for record in records(body):
            self.desk.take(record, now)
            if isinstance(record, Mapping) and isinstance(record.get("eventTime"), str):
                self.late.append((now - datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))).total_seconds())

    def _person(self, body: Any, who: str) -> None:
        """«attack CASE», «honest CASE», «approve STEP» or «undo STEP». Who says it is AWS's word (SenderId), not the message's."""
        word, _, what = str(body).strip().partition(" ")
        r = self.desk.responder
        try:
            if word in ("attack", "honest"):
                done = (r.confirm if word == "attack" else r.dismiss)(what.strip(), who, self.clock())
            elif word in ("approve", "undo"):
                done = [(r.approve if word == "approve" else r.undo)(what.strip(), who, self.clock())]
            else:
                raise ValueError("it has to be «attack CASE», «honest CASE», «approve STEP» or «undo STEP»")
        except Exception as error:  # a mistake in a message must not stop the watch
            self.desk.ledger.write(self.clock(), "refused", by=who, said=str(body)[:300], why=str(error)[:300])
            self._publish(f"Refused: {word[:20]}", f"{who} asked: {str(body)[:300]}\n\n{error}")
        else:
            lines = [f"- {d.state}: `{d.step.id}`" + (f" ({d.note})" if d.note else "") for d in done]
            self._publish(f"{word}: {len(done)} steps", "\n".join([f"{who} said: {word} {what.strip()}", "", *lines]))

    # --- Telling --------------------------------------------------------------------------------------------------------------

    def tell(self, what: str, body: dict[str, Any]) -> None:
        say(what=what, **{k: v for k, v in body.items() if k != "what"})
        case = next((c for c in self.desk.engine.cases.values() if c.id == body.get("case")), None)
        if case is None:
            self._publish(f"Firebreak: {what}", json.dumps(body, indent=1, ensure_ascii=False))
            return
        done = list(self.desk.responder.done.values())
        text = report(case, self.desk.engine, done)
        if any(d.state == "waiting" and d.case == case.id for d in done):
            say_it = f"aws sqs send-message --queue-url {self.settings.approvals} --message-body"
            text += f"\n## To answer\n\nIt is an attack, cut it: {say_it} 'attack {case.id}'\nIt is honest work: {say_it} 'honest {case.id}'\n"
            text += "One step at a time: 'approve STEP', and 'undo STEP' for what was done.\n"
        title = {"cut": "CUT", "look": "Somebody should look"}.get(what, what)
        self._publish(f"{title}: case {case.id}, {case.points} points", text)
        if self.reader is not None and what in ("cut", "look"):
            facts, alias = dossier(case, self.desk.engine, done)  # now, while it is still
            self.aside.submit(self._opinion, self.reader, case.id, facts, alias)

    def _opinion(self, reader: Reader, case: str, facts: dict[str, Any], alias: Any) -> None:
        try:
            said = read(reader.ask(facts), facts, alias)
        except Exception as error:  # the report was already sent: this one was extra
            say(what="no reading", case=case, why=type(error).__name__ if not isinstance(error, Unusable) else str(error))
        else:
            self._publish(f"A model's reading of case {case}: {said.verdict}", "\n".join(opinion(said, len(facts["calls"]))))

    def _publish(self, subject: str, text: str) -> None:
        clean = re.sub(r"[^\x20-\x7e]", " ", subject)[:100]
        try:
            self.aws("sns").publish(TopicArn=self.settings.topic, Subject=clean, Message=text[:250_000])
        except Exception as error:  # cutting goes on even if nobody can be told; the alarm on this line tells them
            say(what="could not tell", why=type(error).__name__, subject=clean)

    def _measure(self) -> None:
        """How late the records come. It decides what a thief has time for, so it is worth a graph and an alarm."""
        late, self.late = sorted(self.late), []
        body: dict[str, Any] = {"what": "minute", "records": len(late), "cases": sum(c.points >= OPEN for c in self.desk.engine.cases.values())}
        body["hot"] = sum(c.points >= CUT for c in self.desk.engine.cases.values())
        names = ["records", "cases", "hot"]
        if late:
            body |= {"late_median": round(late[len(late) // 2], 1), "late_most": round(late[-1], 1)}
            names += ["late_median", "late_most"]
        metrics = {"Namespace": "Firebreak", "Dimensions": [["account"]], "Metrics": [{"Name": n} for n in names]}
        stamp = int(self.clock().timestamp() * 1000)
        say(**body, account=self.settings.account, _aws={"Timestamp": stamp, "CloudWatchMetrics": [metrics]})


def say(**body: Any) -> None:
    print(json.dumps(body, ensure_ascii=False, default=str), flush=True)


def _become(roles: Mapping[str, str], folder: Path) -> None:
    """boto3 renews by itself the credentials of a role, as long as it is told about it in a file."""
    text = "".join(
        f"[profile {name}]\nrole_arn = {arn}\ncredential_source = EcsContainer\nrole_session_name = firebreak\n" for name, arn in roles.items()
    )
    (folder / "aws.ini").write_text(text, encoding="utf-8")
    os.environ["AWS_CONFIG_FILE"] = str(folder / "aws.ini")


def main() -> int:
    import signal

    import boto3

    settings = Settings.load(os.environ)
    folder = Path(tempfile.gettempdir())
    roles = {"watched": settings.watched_role, "management": settings.management_role}
    _become({name: arn for name, arn in roles.items() if arn}, folder)
    requests: set[str] = set()

    def session(name: str) -> Any:
        return boto3.Session(profile_name=name if roles.get(name) else None)

    ours, theirs = once(boto3.Session(), set(), settings.region), once(session("watched"), requests, settings.region)
    above = None
    if settings.policy:
        above = Above(once(session("management"), set())("organizations", ""), settings.policy, settings.role, settings.spared)
    house = House(frozenset(settings.partners), frozenset(settings.decoys), settings.role, requests, set())
    reader = Claude(model=settings.model, region=settings.region) if settings.model else None
    hands = Hands(theirs, above, settings.account)
    watch = Watch(settings, lambda service: ours(service, ""), hands, house, reader, alive=folder / "alive")
    stop: list[int] = []
    signal.signal(signal.SIGTERM, lambda number, _: stop.append(number))
    say(what="starting", account=settings.account, acts=settings.acts, above=bool(above), model=settings.model or None)
    watch.start()
    say(what="watching")
    while not stop:
        watch.turn()
    say(what="stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
