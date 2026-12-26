"""Telling a person what happened.

There is always a plain report, written by code. A model can add a reading of the case, with two walls around it:

- it never sees a word the thief wrote. Names of users, sessions and programs become aliases before leaving here, so
  there is nothing in what it reads that could give it orders;
- it can't do anything. It answers a form, its evidence has to exist and its suggestions have to be steps that were
  already on the table. Cutting is decided by points, before the model is asked, and nothing it says can stop it.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from .engine import CUT, Case, Engine
from .events import Event
from .respond import Done

VERDICTS = ("attack", "honest work", "can't tell")
PROGRAMS = {
    "aws-cli": "command line", "boto3": "script", "botocore": "script", "terraform": "infrastructure as code",
    "aws-sdk": "script", "mozilla": "browser", "console.amazonaws.com": "console", "aws internal": "AWS itself",
}  # fmt: skip


class Unusable(RuntimeError):
    """The model didn't answer something that can be used. The plain report is enough."""


class Reader(Protocol):
    def ask(self, dossier: Mapping[str, Any]) -> Mapping[str, Any]: ...


class Aliases:
    """The same thing gets the same alias, and only we know which is which."""

    def __init__(self) -> None:
        self.real: dict[str, str] = {}
        self._given: dict[tuple[str, str], str] = {}
        self._count: Counter[str] = Counter()

    def of(self, kind: str, value: str) -> str:
        if (kind, value) not in self._given:
            self._count[kind] += 1
            self._given[kind, value] = alias = f"{kind}-{self._count[kind]}"
            self.real[alias] = value.removeprefix("key:").removeprefix("who:") if kind == "credential" else value
        return self._given[kind, value]

    def back(self, text: str) -> str:
        return re.sub(r"\b[a-z]+-\d+\b", lambda m: _shown(self.real.get(m[0], m[0])), text)


def _shown(value: str) -> str:
    """For a screen: no control characters, no markup, no page-long names."""
    clean = re.sub(r"[^\w .:/@+=,*-]", "·", value)
    return clean if len(clean) <= 90 else clean[:87] + "..."


def _program(agent: str) -> str:
    low = agent.lower()
    return next((kind for name, kind in PROGRAMS.items() if name in low), "something else")


def dossier(case: Case, engine: Engine, done: Iterable[Done]) -> tuple[dict[str, Any], Aliases]:
    """The case, in words that are all ours or AWS's."""
    alias, line = Aliases(), engine.lineage
    tree = engine.tree(case)
    credentials = []
    for node in tree:
        holder, link = line.holders.get(node), line.parent.get(node)
        kind = (
            "the account's root user,"
            if holder and holder.root
            else "role session"
            if holder and holder.role
            else "temporary token"
            if holder and holder.token
            else "key"
        )
        one = {"id": alias.of("credential", node), "kind": kind}
        if holder and (holder.role or holder.user):
            one["of"] = alias.of("identity", holder.role or holder.user)
        if link and link.parent in tree:
            how = "it opened a session" if link.kind == "session" else "it was made or changed by it"
            one |= {"came from": alias.of("credential", link.parent), "how": how}
        credentials.append(one)
    signs = [
        {"event": alias.of("event", d.event.id), "sign": d.rule, "means": d.title, "points": d.points, "minute": _minute(case, d.event)}
        for d in sorted(case.first.values(), key=lambda d: d.event.time)
    ]
    calls = [
        {
            "event": alias.of("event", e.id), "minute": _minute(case, e), "call": f"{e.service}:{e.name}", "by": alias.of("credential", e.node),
            "from": alias.of("network", e.raw["firebreak"]["network"]), "region": e.region, "with": _program(e.agent), "refused": e.failed,
        }
        for e in list(case.trail)[-150:]
    ]  # fmt: skip
    steps = [
        {"id": alias.of("step", d.step.id), "does": d.step.kind.replace("_", " "), "to": alias.of("identity", d.step.who), "state": d.state}
        for d in done if engine.now_in(d.case) == case.id
    ]  # fmt: skip
    body = {"points": case.points, "acts at": CUT, "signs": signs, "credentials": credentials, "calls": calls, "steps": steps}
    return body, alias


def _minute(case: Case, event: Event) -> float:
    return round((event.time - case.start).total_seconds() / 60, 1)


# --- What the model may say -----------------------------------------------------------------------------------------------

FORM: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["verdict", "summary", "evidence", "against", "approve", "ask"],
    "properties": {
        "verdict": {"type": "string", "enum": list(VERDICTS)},
        "summary": {"type": "string", "description": "What happened, in order, for somebody who was just woken up. Under 120 words."},
        "evidence": {"type": "array", "items": {"type": "string"}, "description": "Ids of the events the verdict rests on."},
        "against": {"type": "string", "description": "The best honest explanation for the same facts, and what would settle it."},
        "approve": {"type": "array", "items": {"type": "string"}, "description": "Ids of waiting steps a person should approve."},
        "ask": {"type": "array", "items": {"type": "string"}, "description": "Up to three questions for the owner of the account."},
    },
}
SYSTEM = """You help the person on call understand one security case in an AWS account.

You get facts as JSON: the signs that were noticed, the credentials involved and where each one came from, the calls they \
made, and the steps that were taken or are waiting for a person. Names are replaced by aliases such as identity-2 or \
event-14. Use the aliases as they are: they are turned back into names before anybody reads you.

Say what most likely happened and what it rests on. Weigh the honest explanation as seriously as the attack: people \
travel, automate, and repair things at night. If the facts don't settle it, say that you can't tell and what would.

You advise. The cutting is decided elsewhere, and a person decides about the steps that are waiting."""


@dataclass(slots=True)
class Reading:
    verdict: str
    summary: str
    against: str
    evidence: list[str] = field(default_factory=list)
    approve: list[str] = field(default_factory=list)  # step ids, all of them waiting
    ask: list[str] = field(default_factory=list)


def read(answer: Mapping[str, Any], body: Mapping[str, Any], alias: Aliases) -> Reading:
    """What is left of an answer once everything that can't be checked is taken out."""
    verdict = answer.get("verdict")
    if verdict not in VERDICTS or not isinstance(answer.get("summary"), str):
        raise Unusable("the form came back wrong")
    known = {x["event"] for x in (*body["signs"], *body["calls"])}
    waiting = {x["id"] for x in body["steps"] if x["state"] == "waiting"}
    evidence = [x for x in _texts(answer.get("evidence")) if x in known]
    if verdict != "can't tell" and not evidence:
        verdict = "can't tell"  # an opinion with nothing under it
    return Reading(
        verdict, alias.back(answer["summary"][:1500]), alias.back(str(answer.get("against") or "")[:1500]),
        [alias.real[x] for x in evidence], [alias.real[x] for x in _texts(answer.get("approve")) if x in waiting],
        [alias.back(x[:300]) for x in _texts(answer.get("ask"))[:3]],
    )  # fmt: skip


def _texts(value: Any) -> list[str]:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


SECOND = "claude-opus-4-8"
_PROFILE = re.compile(r"([a-z]+)\.anthropic\.[\w.:-]+")


def in_bedrock(model: str) -> list[str]:
    """What may be called in Amazon Bedrock for that name: itself and who reads the case if it declines. Nothing if it isn't there."""
    if "anthropic." not in model:
        return []
    if (found := _PROFILE.fullmatch(model)) is None:
        raise ValueError(f"{model}: Bedrock is asked for a profile, such as global.anthropic.claude-opus-5-6")
    return list(dict.fromkeys((model, f"{found[1]}.anthropic.{SECOND}")))


class Claude:
    """Asks Claude: in Amazon Bedrock with the role we already have, or at Anthropic with a key. Needs `pip install firebreak[claude]`."""

    def __init__(self, client: Any = None, model: str = "claude-opus-5-6", region: str = "us-east-1") -> None:
        there = in_bedrock(model)
        # These cases are about attacks: if one model declines to read one, another may. Anthropic's servers see to it; Bedrock's don't.
        self.more: dict[str, Any] = {} if there else {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        if client is None:
            import anthropic

            others = [anthropic.BetaRefusalFallbackMiddleware([{"model": other}], betas=()) for other in there[1:]]
            client = anthropic.AnthropicBedrock(aws_region=region, timeout=90.0, middleware=others) if there else anthropic.Anthropic(timeout=90.0)
        self.client, self.model = client, model

    def ask(self, dossier: Mapping[str, Any]) -> Mapping[str, Any]:
        answer = self.client.beta.messages.create(
            model=self.model,
            max_tokens=16000,
            **self.more,
            system=SYSTEM,
            output_config={"effort": "medium", "format": {"type": "json_schema", "schema": FORM}},
            messages=[{"role": "user", "content": json.dumps(dossier, ensure_ascii=False)}],
        )
        if answer.stop_reason != "end_turn":
            raise Unusable(f"it stopped because of {answer.stop_reason}")
        try:
            return dict(json.loads("".join(block.text for block in answer.content if block.type == "text")))
        except ValueError as error:
            raise Unusable("that isn't the form") from error


# --- The report -----------------------------------------------------------------------------------------------------------


def report(case: Case, engine: Engine, done: Iterable[Done], reader: Reader | None = None) -> str:
    done = [d for d in done if engine.now_in(d.case) == case.id]
    body, alias = dossier(case, engine, done)
    when = f"From {case.start:%Y-%m-%d %H:%M:%S} to {case.last:%Y-%m-%d %H:%M:%S} UTC."
    lines = [f"# Case {case.id}", "", f"{case.points} points ({CUT} to act alone). {when}", ""]
    if reader is not None:
        lines += _opinion(reader, body, alias)
    lines += ["## What was noticed", ""]
    lines += [f"- minute {s['minute']}: {s['means']} (+{s['points']})" for s in body["signs"]]
    lines += ["", "## Who is involved", ""]
    for one in body["credentials"]:
        origin = f", from {alias.back(one['came from'])}: {one['how']}" if "came from" in one else ""
        lines.append(f"- {one['kind']} {alias.back(one['id'])} of {alias.back(one.get('of', 'somebody unknown'))}{origin}")
    for title, states in (("What was done", ("done", "lifted", "undone")), ("Waiting for a yes", ("waiting",)), ("What failed", ("failed",))):
        some = [d for d in done if d.state in states]
        if some:
            lines += ["", f"## {title}", ""]
            lines += [f"- `{_shown(d.step.id)}`: {d.step.why}" + (f" ({_shown(d.note)})" if d.note else "") for d in some]
    return "\n".join(lines) + "\n"


def facts(case: Case, engine: Engine, done: Iterable[Done]) -> dict[str, Any]:
    """The same report for another program: names as they are, no opinion and nothing done."""
    done = [d for d in done if engine.now_in(d.case) == case.id]
    body, alias = dossier(case, engine, done)
    return {
        "id": case.id,
        "points": case.points,
        "from": case.start.isoformat(),
        "to": case.last.isoformat(),
        "signs": [{k: s[k] for k in ("sign", "means", "minute", "points")} for s in body["signs"]],
        "credentials": [{**one, **{k: alias.back(one[k]) for k in ("id", "of", "came from") if k in one}} for one in body["credentials"]],
        "steps": [{"do": d.step.id, "why": d.step.why} for d in done],
    }


def _opinion(reader: Reader, body: Mapping[str, Any], alias: Aliases) -> list[str]:
    try:
        return opinion(read(reader.ask(body), body, alias), len(body["calls"]))
    except Exception as error:  # whatever happens over there, the person on call gets the report
        return [f"_The model gave no reading ({type(error).__name__})._", ""]


def opinion(reading: Reading, calls: int) -> list[str]:
    lines = [f"## A model's reading: {reading.verdict}", "", reading.summary, "", f"**The other explanation:** {reading.against}", ""]
    if reading.approve:
        lines += ["It would approve: " + ", ".join(f"`{_shown(x)}`" for x in reading.approve), ""]
    lines += [f"- {question}" for question in reading.ask]
    return [*lines, "", f"_Written by a model from {calls} calls, citing {len(reading.evidence)}. It decided nothing._", ""]
