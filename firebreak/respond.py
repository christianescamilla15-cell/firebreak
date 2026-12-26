"""Cutting: which steps, in what order, how each is checked and how it is undone."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote

from .above import Above, NoRoom
from .engine import GRACE, Case, Engine
from .events import POLICY, Event, derive
from .ledger import Ledger
from .limits import Guard
from .lineage import GIFT, Lineage

MANY = 40  # sessions of one role: beyond this the list wouldn't fit in a policy, and that would be a way to escape
ESCAPES = 2  # sessions opened when they no longer could: from here on, the whole role
FREEZE = timedelta(minutes=15)  # the slowest cut measured in AWS took almost 11 to reach every service
REACH = timedelta(minutes=6)  # and to reach STS, a little over 5
FROM_ABOVE = {"freeze", "hold_chain", "block_root"}
ROLE_LASTS, TOKEN_LASTS = timedelta(hours=12), timedelta(hours=36)  # the longest AWS gives each kind of session
HARMLESS = {"restart_trail"}  # nobody loses anything with it, and without it there would be nothing more to go by
TRIES = 3
STATES = {"done", "waiting", "failed", "undone", "declined", "lifted"}
NAME = re.compile(r"[\w+=,.@:/-]{1,512}", re.ASCII)  # what goes into a policy: never a * or a ?, wherever the record came from

NEEDS = {  # everything it asks AWS for in the account it watches: its role has this and no more
    "iam": [
        "DeleteRolePolicy", "DeleteUserPolicy", "GetRole", "GetRolePolicy", "GetUserPolicy", "ListAccessKeys",
        "ListServiceSpecificCredentials", "PutRolePolicy", "PutUserPolicy", "UpdateAccessKey", "UpdateAssumeRolePolicy",
        "UpdateServiceSpecificCredential",
    ],
    "ec2": ["DescribeImageAttribute", "DescribeSnapshotAttribute", "ModifyImageAttribute", "ModifySnapshotAttribute"],
    "cloudtrail": ["GetTrailStatus", "StartLogging"],
}  # fmt: skip

Aws = Callable[[str, str], Any]  # "ec2", "eu-west-1" → a client. Without a region, the usual one


@dataclass(frozen=True, slots=True)
class Step:
    kind: str
    who: str  # the user or role it touches, or the resource
    args: Mapping[str, Any]
    why: str
    cause: datetime  # when what calls for it happened: if it happens again after the cut, so does the cut
    principal: str = ""
    made_here: bool = False  # it didn't exist before the attack, or nobody loses access with it

    @property
    def id(self) -> str:
        return ":".join((self.kind, self.who, *(str(self.args[k]) for k in ("key", "session", "event") if k in self.args)))

    def write(self) -> dict[str, Any]:
        """For the ledger: with this, a Firebreak that has just started knows what the one before was doing."""
        return {
            **{f: getattr(self, f) for f in ("kind", "who", "why", "principal", "made_here")},
            "args": dict(self.args),
            "cause": self.cause.isoformat(),
        }

    @classmethod
    def read(cls, said: Mapping[str, Any]) -> Step:
        return cls(**{**said, "cause": datetime.fromisoformat(said["cause"])})


@dataclass(slots=True)
class Done:
    step: Step
    state: str  # done / waiting / failed / undone or declined (by a person) / lifted (the freeze, by itself)
    when: datetime
    case: str
    note: str = ""
    undo: dict[str, Any] = field(default_factory=dict)
    tries: int = 0


# --- The plan -------------------------------------------------------------------------------------------------------------


def plan(case: Case, engine: Engine, done: Mapping[str, Done] | None = None, above: bool = True) -> list[Step]:
    """First the workshop where identities are made, then from the root down: cutting a branch first would leave
    whoever makes the branches at work."""
    line, steps = engine.lineage, []
    tree = engine.tree(case)
    recent = case.start - GRACE
    opened = {node: line.parent[node].time if node in line.parent else case.start for node in tree}
    made = [line.parent[n].time for n in tree if n in line.parent and line.parent[n].kind == GIFT]
    made += [when for role, (who, when) in line.doors.items() if who in tree and when >= recent]
    undone = [e for e in case.repairs.values() if e.raw["firebreak"]["undoes"]]
    if made or undone:
        last = max(made + [e.time for e in undone])
        steps.append(Step("freeze", case.id, {}, "it is making new ways in", last, made_here=True))

    sessions: dict[str, dict[str, datetime]] = {}
    placed: list[tuple[int, Step]] = []
    first_seen: dict[str, int] = {}
    for place, node in enumerate(tree):
        holder, when = line.holders.get(node), opened[node]
        if holder is None or (holder.key.startswith("ASIA") and when + (ROLE_LASTS if holder.role else TOKEN_LASTS) < case.start):
            continue  # it had already ended by itself
        if holder.root:
            placed.append((place, Step("block_root", "root", {}, "the account's own user is in the attacker's hands", when)))
        elif holder.user:
            born = line.users_made.get(holder.user)
            made_here = born is not None and born >= recent
            if holder.key.startswith(("AKIA", "ACCA")):
                kind = "deactivate_key" if holder.key.startswith("AKIA") else "deactivate_credential"
                why = "it is in the attacker's hands"
                placed.append((place, Step(kind, holder.user, {"key": holder.key}, why, when, made_here=made_here)))
            if made_here:
                placed.append((place, Step("block_user", holder.user, {}, "it was created during the attack", when, made_here=True)))
            elif holder.token:
                why = "switching off the key doesn't end what it opened"
                placed.append((place, Step("end_user_sessions", holder.user, {}, why, when)))
        elif holder.role and holder.principal:
            known = sessions.setdefault(holder.role, {})
            known[holder.principal] = max(when, known.get(holder.principal, when))
            first_seen.setdefault(holder.role, place)
    for role, principals in sessions.items():
        placed += [(first_seen[role], step) for step in _role(role, principals, case, line, done or {}, above)]
    steps += [step for _, step in sorted(placed, key=lambda x: x[0])]
    steps += [step for event in case.repairs.values() if (step := _repair(event))]

    again: dict[str, datetime] = {}
    for event in undone:
        request = event.raw.get("requestParameters") or {}
        for name in (request.get("userName"), request.get("roleName")):
            if isinstance(name, str):
                again[name] = max(event.time, again.get(name, event.time))
    unique: dict[str, Step] = {}
    for step in steps:
        old = unique.get(step.id, step)
        unique[step.id] = replace(step, cause=max(step.cause, old.cause, again.get(step.who, step.cause)))
    return list(unique.values())


def _role(
    role: str, principals: dict[str, datetime], case: Case, line: Lineage, done: Mapping[str, Done], above: bool
) -> list[Step]:  # fmt: skip
    """The smallest cut that works: one session; one session and no opening others; every session; the whole role.

    A session that is cut can still open another one until the cut reaches STS, and whoever does it all the time is
    always one ahead. So after the first escape, sessions of that role can't open sessions: who works there won't notice.
    """
    last, born = max(principals.values()), line.roles_made.get(role)
    if born is not None and born >= case.start - GRACE:
        return [Step("block_role", role, {}, "it was created during the attack", last, made_here=True)]
    mine = [d for d in done.values() if d.case == case.id and d.step.who == role]
    cuts = [d.when for d in mine if d.step.kind in ("cut_session", "end_role_sessions") and d.state in ("done", "lifted")]
    escaped = [when for when in principals.values() if cuts and when > min(cuts)]
    held = [d for d in mine if d.step.kind == "hold_chain"]
    steps = []
    if above and escaped and not any(d.state == "failed" for d in held):
        why = "from a session that was cut, another one was opened"
        steps.append(Step("hold_chain", role, {}, why, min(escaped), made_here=True))
        escaped = [when for when in escaped if any(d.state in ("done", "lifted") and when > d.when + REACH for d in held)]
    if len(escaped) >= ESCAPES:
        return [Step("block_role", role, {}, "each time a session is cut, another one is opened", last)]
    if len(principals) > MANY:
        why = f"{len(principals)} sessions don't fit in a policy one by one"
        return [*steps, Step("end_role_sessions", role, {}, why, last)]
    for principal, when in principals.items():
        begun = line.started.get(principal.split(":", 1)[-1])  # a machine or a task of the thief's own: nobody else loses it
        made_here = begun is not None and begun >= case.start - GRACE
        steps.append(Step("cut_session", role, {"session": principal}, "opened with the stolen access", when, principal, made_here))
    return steps


def _repair(event: Event) -> Step | None:
    request = event.raw.get("requestParameters") or {}
    outside = tuple(event.raw["firebreak"]["outside"])
    if event.name == "StopLogging" and request.get("name"):
        return Step("restart_trail", str(request["name"]), {"region": event.region}, "it was switched off", event.time, made_here=True)
    if event.name in ("CreateRole", "UpdateAssumeRolePolicy") and request.get("roleName"):
        args = {"outside": outside, "event": event.id}
        return Step("close_door", str(request["roleName"]), args, "it trusts a stranger", event.time, made_here=True)
    share = {"ModifySnapshotAttribute": "snapshotId", "ModifyImageAttribute": "imageId"}.get(event.name)
    if share and request.get(share):
        args = {"outside": outside, "region": event.region, "event": event.id}
        return Step("unshare", str(request[share]), args, "it was shared outside", event.time, made_here=True)
    return None


# --- Doing it ---------------------------------------------------------------------------------------------------------------


def _deny(**condition: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"Effect": "Deny", "Action": "*", "Resource": "*"}
    return {**body, "Condition": condition} if condition else body


def _document(statements: list[dict[str, Any]]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements}, separators=(",", ":"))


def _load(document: Any) -> dict[str, Any]:
    return json.loads(unquote(document)) if isinstance(document, str) else dict(document)


class Hands:
    """The only place that changes anything. From above the account if there is an organization, from inside if not."""

    def __init__(self, aws: Aws, above: Above | None = None, account: str = "") -> None:
        self.aws, self.above, self.account = aws, above, account

    def can(self, step: Step) -> bool:
        return step.kind not in FROM_ABOVE or self.above is not None

    def do(self, step: Step, now: datetime) -> dict[str, Any]:
        """Does it, reads it back, and returns what it takes to undo it."""
        for text in (step.who, step.principal):
            if text and not NAME.fullmatch(text):
                raise ValueError("that name can't be written in a policy")
        if self.above is not None:
            arn = f"arn:aws:iam::{self.account}:role/{step.who}"
            known: dict[str, dict[str, Any]] = {
                "freeze": {"frozen": True},
                "hold_chain": {"chain": arn},
                "block_root": {"whole": f"arn:aws:iam::{self.account}:root"},
                "cut_session": {"session": step.args.get("session", "")},
                "block_user": {"whole": f"arn:aws:iam::{self.account}:user/{step.who}"},
                "block_role": {"whole": arn},
            }
            if how := known.get(step.kind):
                try:
                    self.above.add(**how)
                    return {"service": "above", "call": "remove", "with": how}
                except NoRoom:
                    if step.kind in FROM_ABOVE:
                        raise
        undo: dict[str, Any] = getattr(self, f"_{step.kind}")(step, now)
        return undo

    def _deactivate_key(self, step: Step, now: datetime) -> dict[str, Any]:
        iam, key = self.aws("iam", ""), step.args["key"]
        iam.update_access_key(UserName=step.who, AccessKeyId=key, Status="Inactive")
        self._check(any(k["AccessKeyId"] == key and k["Status"] == "Inactive" for k in self._keys(iam, step.who)))
        return {"service": "iam", "call": "update_access_key", "with": {"UserName": step.who, "AccessKeyId": key, "Status": "Active"}}

    def _deactivate_credential(self, step: Step, now: datetime) -> dict[str, Any]:
        """The key to a single service. It isn't among the access keys, and that is why somebody would leave one."""
        iam, which = self.aws("iam", ""), {"UserName": step.who, "ServiceSpecificCredentialId": step.args["key"]}
        iam.update_service_specific_credential(**which, Status="Inactive")
        there = iam.list_service_specific_credentials(UserName=step.who)["ServiceSpecificCredentials"]
        self._check(any(x["ServiceSpecificCredentialId"] == step.args["key"] and x["Status"] == "Inactive" for x in there))
        return {"service": "iam", "call": "update_service_specific_credential", "with": {**which, "Status": "Active"}}

    @staticmethod
    def _keys(iam: Any, user: str) -> list[dict[str, Any]]:
        return list(iam.list_access_keys(UserName=user)["AccessKeyMetadata"])

    def _block_user(self, step: Step, now: datetime) -> dict[str, Any]:
        return self._write("user", step.who, [_deny()])

    def _block_role(self, step: Step, now: datetime) -> dict[str, Any]:
        return self._write("role", step.who, [_deny()])

    def _end_user_sessions(self, step: Step, now: datetime) -> dict[str, Any]:
        return self._write("user", step.who, [_deny(DateLessThan={"aws:TokenIssueTime": f"{now:%Y-%m-%dT%H:%M:%SZ}"})])

    def _end_role_sessions(self, step: Step, now: datetime) -> dict[str, Any]:
        return self._write("role", step.who, [_deny(DateLessThan={"aws:TokenIssueTime": f"{now:%Y-%m-%dT%H:%M:%SZ}"})])

    def _cut_session(self, step: Step, now: datetime) -> dict[str, Any]:
        """Only that session: the other people using the same role don't notice."""
        listed: list[str] = []
        for statement in self._read("role", step.who).get("Statement", []):
            names = statement.get("Condition", {}).get("StringEquals", {}).get("aws:userid", [])
            listed += names if isinstance(names, list) else [names]
        together = sorted({*listed, step.args["session"]})
        self._write("role", step.who, [_deny(StringEquals={"aws:userid": together})])
        return {"service": "iam", "call": "session_back", "with": {"role": step.who, "session": step.args["session"]}}

    def _read(self, what: str, name: str) -> dict[str, Any]:
        iam = self.aws("iam", "")
        try:
            answer = getattr(iam, f"get_{what}_policy")(**{f"{what.title()}Name": name, "PolicyName": POLICY})
        except iam.exceptions.NoSuchEntityException:
            return {}
        return _load(answer["PolicyDocument"])

    def _write(self, what: str, name: str, statements: list[dict[str, Any]]) -> dict[str, Any]:
        iam, named = self.aws("iam", ""), {f"{what.title()}Name": name, "PolicyName": POLICY}
        getattr(iam, f"put_{what}_policy")(**named, PolicyDocument=_document(statements))
        self._check(self._read(what, name).get("Statement") == statements)
        return {"service": "iam", "call": f"delete_{what}_policy", "with": named}

    def _restart_trail(self, step: Step, now: datetime) -> dict[str, Any]:
        trail = self.aws("cloudtrail", step.args["region"])
        trail.start_logging(Name=step.who)
        self._check(trail.get_trail_status(Name=step.who)["IsLogging"])
        return {}

    def _close_door(self, step: Step, now: datetime) -> dict[str, Any]:
        """Takes out only what let the stranger in; what the role trusted before stays."""
        iam = self.aws("iam", "")
        before = _load(iam.get_role(RoleName=step.who)["Role"]["AssumeRolePolicyDocument"])
        account = str(iam.get_role(RoleName=step.who)["Role"]["Arn"]).split(":")[4]
        statements = before.get("Statement", [])
        statements = statements if isinstance(statements, list) else [statements]
        strangers = set(step.args["outside"])
        kept = [
            s for s in statements
            if not strangers & set(derive({"requestParameters": {"policyDocument": {"Statement": [s]}}}, account)["outside"])
        ]  # fmt: skip
        nobody = {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}
        iam.update_assume_role_policy(RoleName=step.who, PolicyDocument=_document(kept or [nobody]))
        after = _load(iam.get_role(RoleName=step.who)["Role"]["AssumeRolePolicyDocument"])
        self._check(after.get("Statement") == (kept or [nobody]))
        again = {"RoleName": step.who, "PolicyDocument": json.dumps(before)}
        return {"service": "iam", "call": "update_assume_role_policy", "with": again}

    def _unshare(self, step: Step, now: datetime) -> dict[str, Any]:
        ec2, image = self.aws("ec2", step.args["region"]), step.who.startswith("ami-")
        who = [{"Group": "all"} if x == "anyone" else {"UserId": x} for x in step.args["outside"]]
        named = {"ImageId": step.who} if image else {"SnapshotId": step.who, "Attribute": "createVolumePermission"}
        call, field_ = ("modify_image_attribute", "LaunchPermission") if image else ("modify_snapshot_attribute", "CreateVolumePermission")
        getattr(ec2, call)(**named, **{field_: {"Remove": who}})
        told = getattr(ec2, call.replace("modify", "describe"))(**{"Attribute": "launchPermission", **named})
        self._check(not any(x in told[f"{field_}s"] for x in who))
        return {"service": "ec2", "region": step.args["region"], "call": call, "with": {**named, field_: {"Add": who}}}

    def undo(self, how: Mapping[str, Any]) -> None:
        if how["service"] == "above":
            if self.above is None:
                raise RuntimeError("that was done from the organization, and there is no way there now")
            self.above.remove(**how["with"])
            return
        if how["call"] == "session_back":
            role, session = how["with"]["role"], how["with"]["session"]
            listed: list[str] = []
            for statement in self._read("role", role).get("Statement", []):
                listed += statement.get("Condition", {}).get("StringEquals", {}).get("aws:userid", [])
            left = [x for x in listed if x != session]
            if left:
                self._write("role", role, [_deny(StringEquals={"aws:userid": left})])
            else:
                self.aws("iam", "").delete_role_policy(RoleName=role, PolicyName=POLICY)
            return
        getattr(self.aws(how["service"], how.get("region", "")), how["call"])(**how["with"])

    @staticmethod
    def _check(true: bool) -> None:
        if not true:
            raise RuntimeError("AWS said yes, but reading it back says otherwise")


class Responder:
    def __init__(self, engine: Engine, hands: Hands, guard: Guard, ledger: Ledger) -> None:
        self.engine, self.hands, self.guard, self.ledger = engine, hands, guard, ledger
        self.done: dict[str, Done] = {}

    def react(self, case: Case, now: datetime) -> list[Done]:
        """Does what it may, leaves the rest waiting for a person. Calling it again only does what is new."""
        out = []
        for done in self.done.values():
            done.case = self.engine.now_in(done.case)
        steps = plan(case, self.engine, self.done, self.hands.above is not None)
        for gone in {k for k, d in self.done.items() if d.state == "waiting" and d.case == case.id} - {step.id for step in steps}:
            del self.done[gone]  # a wider cut took its place, or it ended by itself
        for step in steps:
            old = self.done.get(step.id)
            if old is not None:
                old.case = case.id
            if not self.hands.can(step) or not self._due(step, old):
                continue
            objection = self.guard.objection(case, step.who, step.principal, step.made_here, now)
            if objection and (step.kind not in HARMLESS or not self.guard.limits.acts):
                if old is None:
                    self.done[step.id] = Done(step, "waiting", now, case.id, objection)
                    self.ledger.write(now, "waiting", case=case.id, step=step.id, does=step.write(), note=objection)
                    out.append(self.done[step.id])
                continue
            out.append(self._run(step, case.id, now, "firebreak", old))
        return out

    @staticmethod
    def _due(step: Step, old: Done | None) -> bool:
        if old is None or old.state == "waiting":
            return True
        if old.state in ("undone", "declined"):  # a person decided: it isn't insisted on
            return False
        if old.state == "failed":
            return old.tries < TRIES or step.cause > old.when
        return step.cause > old.when

    def tend(self, now: datetime) -> list[Done]:
        """Every minute, with or without news: what failed is tried again, and a freeze nobody needs any more ends."""
        out = []
        for case in list(self.engine.cases.values()):
            if any(d.case == case.id and d.state in ("failed", "waiting") for d in self.done.values()):
                out += self.react(case, now)
        frozen = [d for d in self.done.values() if d.step.kind == "freeze" and d.state == "done"]
        over = [d for d in frozen if now - d.when >= FREEZE]
        if over and len(over) == len(frozen):  # there is one freeze, however many cases asked for it
            self.hands.undo(over[0].undo)  # from above: in the records of this account it doesn't even show
            out += over
        for done in self.done.values():
            if done.step.kind == "hold_chain" and done.state == "done" and now - done.when >= FREEZE:
                self.hands.undo(done.undo)
                out.append(done)
        for done in out:
            if done.state == "done" and done.step.kind in FROM_ABOVE and now - done.when >= FREEZE:
                done.state = "lifted"
                self.ledger.write(now, "lifted", case=done.case, step=done.step.id)
        return out

    def _run(self, step: Step, case: str, now: datetime, by: str, old: Done | None) -> Done:
        tries = old.tries + 1 if old and old.state == "failed" else 1
        self.ledger.write(now, "about to", case=case, step=step.id, does=step.write(), by=by)
        asked = set(self.engine.house.own_requests)
        try:
            undo = self.hands.do(step, now)
        except Exception as error:  # whatever it was, the next step still has to be tried
            result = Done(step, "failed", now, case, f"{type(error).__name__}: {error}"[:300], tries=tries)
        else:
            result = Done(step, "done", now, case, undo=undo, tries=tries)
            self._did(result)
        self.done[step.id] = result
        ours = sorted(self.engine.house.own_requests - asked)
        self.ledger.write(now, result.state, case=case, step=step.id, note=result.note, undo=result.undo, requests=ours)
        return result

    def _did(self, done: Done) -> None:
        self.guard.count(done.step.who, done.step.made_here, done.when)
        if done.step.kind in ("deactivate_key", "deactivate_credential") and isinstance(self.engine.house.cut_keys, set):
            self.engine.house.cut_keys.add(done.step.args["key"])

    def recall(self, lines: Iterable[Mapping[str, Any]]) -> None:
        """Picks up where the one before left off. What it was about to do and didn't say it did is tried again: every
        step can be done twice."""
        steps: dict[str, Step] = {}
        for line in lines:
            if isinstance(self.engine.house.own_requests, set):
                self.engine.house.own_requests.update(line.get("requests", ()))
            if line["what"] == "confirmed" and (case := self.engine.cases.get(line["root"])):
                case.confirmed = line["by"]
            if "does" in line:
                steps[line["step"]] = Step.read(line["does"])
            state = "failed" if line["what"] == "about to" else line["what"]
            step = steps.get(line.get("step", ""))
            if step is None or state not in STATES:
                continue
            old = self.done.get(step.id)
            undo = line.get("undo") or (old.undo if old else {})
            when = datetime.fromisoformat(line["time"])
            self.done[step.id] = Done(step, state, when, line["case"], line.get("note", ""), undo, tries=1)
            if state == "done":
                self._did(self.done[step.id])

    # --- People ---------------------------------------------------------------------------------------------------------------

    def confirm(self, case_id: str, person: str, now: datetime) -> list[Done]:
        """«It is an attack.» From here on it doesn't ask about this case, except for what is always for a person.

        Saying yes step by step loses the race: while one is read, the thief opens two more.
        """
        case = self._open(case_id, person)
        case.confirmed = person
        self.ledger.write(now, "confirmed", case=case.id, root=case.root, by=person)
        return self.react(case, now)

    def dismiss(self, case_id: str, person: str, now: datetime) -> list[Done]:
        """«It is honest work.» What was waiting is dropped. What was done stays done until it is undone, one by one."""
        case = self._open(case_id, person)
        case.confirmed = ""
        dropped = [d for d in self.done.values() if d.state == "waiting" and d.case == case.id]
        for done in dropped:
            done.state, done.when = "declined", now
            self.ledger.write(now, "declined", case=case.id, step=done.step.id, by=person)
        return dropped

    def _open(self, case_id: str, person: str) -> Case:
        found = [c for c in self.engine.cases.values() if c.id == self.engine.now_in(case_id)]
        if not found:
            raise ValueError("there is no such case open")
        self._stranger(found[0].id, person)
        return found[0]

    def approve(self, step_id: str, person: str, now: datetime) -> Done:
        waiting = self.done.get(step_id)
        if waiting is None or waiting.state not in ("waiting", "failed"):
            raise ValueError("that isn't waiting for anybody")
        self._stranger(waiting.case, person)
        return self._run(waiting.step, waiting.case, now, person, None)

    def undo(self, step_id: str, person: str, now: datetime) -> Done:
        old = self.done.get(step_id)
        if old is None or old.state != "done" or not old.undo:
            raise ValueError("there is nothing to undo")
        self._stranger(old.case, person)
        asked = set(self.engine.house.own_requests)
        self.hands.undo(old.undo)
        old.state, old.when = "undone", now
        ours = sorted(self.engine.house.own_requests - asked)
        self.ledger.write(now, "undone", case=old.case, step=step_id, by=person, requests=ours)
        return old

    def _stranger(self, case_id: str, person: str) -> None:
        """Nobody decides about their own case."""
        if not person or person == "firebreak":
            raise ValueError("a person has to say who they are")
        for case in self.engine.cases.values():
            if case.id == case_id:
                known = [h for n in self.engine.tree(case) if (h := self.engine.lineage.holders.get(n))]
                if person in {h.user for h in known} | {h.principal for h in known}:
                    raise PermissionError(f"{person} is part of this case")
