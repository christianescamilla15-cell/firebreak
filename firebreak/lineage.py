"""Who holds what because of whom.

Deactivating a stolen key does not end the sessions it already opened, nor touch the keys it made for somebody else: each
of those keeps working by itself. So every credential remembers the one it came from, and a case covers the whole tree.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .events import Event, role_of

SESSION, GIFT = "session", "gift"  # the same hands with another key / something made for whoever will hold it


@dataclass(frozen=True, slots=True)
class Link:
    child: str
    parent: str
    kind: str
    time: datetime


@dataclass(slots=True)
class Holder:
    """What is known about a credential, which is what it takes to cut it."""

    node: str
    user: str = ""
    role: str = ""
    principal: str = ""
    key: str = ""
    token: bool = False  # temporary, issued to a user: only a policy on the user stops it
    root: bool = False  # the account's own user: only a policy above the account stops it
    seen: datetime | None = None


def _put_to_work(call: str, request: dict[str, Any], answer: dict[str, Any]) -> list[str]:
    """What this call set running, or got into. Whatever that does from now on, it does for whoever called."""

    def each(where: Any, *path: str) -> list[Any]:
        for name in path:
            where = where.get(name) if isinstance(where, dict) else None
        return where if isinstance(where, list) else [where]

    found: list[Any] = []
    if call in ("CreateFunction", "UpdateFunctionCode", "UpdateFunctionConfiguration"):
        found = [str(request.get("functionName", "")).split(":function:")[-1].split(":")[0]]
    elif call == "RunInstances":
        found = [x.get("instanceId") for x in each(answer, "instancesSet", "items") if isinstance(x, dict)]
    elif call in ("RunTask", "StartTask"):
        found = [str(x.get("taskArn", "")).rsplit("/", 1)[-1] for x in each(answer, "tasks") if isinstance(x, dict)]
    elif call == "ModifyInstanceAttribute" and "userData" in request:
        found = [request.get("instanceId")]
    elif call == "SendCommand":
        found = each(request, "instanceIds") + each(answer, "command", "instanceIds")
    elif call in ("StartSession", "SendSSHPublicKey", "SendSerialConsoleSSHPublicKey"):
        found = [request.get("target") or request.get("instanceId")]
    return [x for x in found if isinstance(x, str) and x]


class Lineage:
    def __init__(self) -> None:
        self.links = 0  # how many were ever made: whoever keeps cases looks again when this moves
        self.parent: dict[str, Link] = {}
        self.children: dict[str, list[Link]] = {}
        self.holders: dict[str, Holder] = {}
        self.users_made: dict[str, datetime] = {}
        self.roles_made: dict[str, datetime] = {}
        self.doors: dict[str, tuple[str, datetime]] = {}  # role → who made it, or opened it to somebody outside, and when
        self.code: dict[str, tuple[str, datetime]] = {}  # function, machine or task → who last chose what it runs, and when
        self.started: dict[str, datetime] = {}  # machines and tasks, from the moment somebody was seen starting them

    def learn(self, event: Event) -> None:
        self._see(event)
        if event.failed:
            return
        answer = event.raw.get("responseElements")
        request = event.raw.get("requestParameters")
        answer = answer if isinstance(answer, dict) else {}
        request = request if isinstance(request, dict) else {}
        if event.service == "sts":
            self._session(event, answer)
        elif event.service == "iam":
            self._gift(event, request, answer)
        else:
            for name in _put_to_work(event.name, request, answer):
                self.code[name] = (event.node, event.time)
                if event.name in ("RunInstances", "RunTask", "StartTask"):
                    self.started[name] = event.time

    def _see(self, event: Event) -> None:
        holder = self.holders.setdefault(event.node, Holder(event.node))
        who = event.raw.get("userIdentity") or {}
        holder.key, holder.principal, holder.seen = event.key, event.principal or holder.principal, event.time
        if event.kind == "IAMUser":
            holder.user = str(who.get("userName") or event.who.rsplit("/", 1)[-1])
            holder.token = event.key.startswith("ASIA")
            if holder.token and event.node not in self.parent:  # the console: it hangs from whoever knows the password
                self._link(event.node, f"who:{event.who}", SESSION, event.time)
        elif event.kind == "AssumedRole":
            holder.role = role_of(event.who)
            link = self.parent.get(event.node)
            if link is None or link.kind == GIFT:
                self._from_nowhere(event, holder, link)
        elif event.kind == "Root":
            holder.root = True
        elif event.kind == "FederatedUser":
            holder.token = True
            if (link := self.parent.get(event.node)) and link.parent in self.holders:
                holder.user, holder.root = self.holders[link.parent].user, self.holders[link.parent].root

    def _from_nowhere(self, event: Event, holder: Holder, known: Link | None) -> None:
        """A session nobody was seen opening. If somebody chose what runs in there, or made that role, it is theirs."""
        name = event.who.rsplit("/", 1)[-1]  # a session carries the name of its function, machine or task
        for source in (self.code.get(name), self.doors.get(holder.role) if holder.role in self.roles_made else None):
            if source is not None and source[1] <= event.time:
                if known is None or source[1] > known.time:  # a machine keeps its session for hours, and somebody else may get in
                    self._link(event.node, source[0], GIFT, source[1])
                return

    def _session(self, event: Event, answer: dict[str, Any]) -> None:
        credentials = answer.get("credentials")
        key = credentials.get("accessKeyId") if isinstance(credentials, dict) else None
        if not isinstance(key, str):
            return
        if event.kind == "AWSAccount":  # somebody from another account came in: it hangs from whoever opened the door
            self._visitor(key, answer, event)
            return
        if event.kind not in ("IAMUser", "AssumedRole", "FederatedUser", "Root"):
            return
        node = f"key:{key}"
        holder = self.holders.setdefault(node, Holder(node, key=key))
        assumed = answer.get("assumedRoleUser")
        if isinstance(assumed, dict):
            holder.role, holder.principal = role_of(str(assumed.get("arn"))), str(assumed.get("assumedRoleId", ""))
        else:
            holder.token, holder.user, holder.root = True, self.holders[event.node].user, self.holders[event.node].root
        self._link(node, event.node, SESSION, event.time)

    def _visitor(self, key: str, answer: dict[str, Any], event: Event) -> None:
        assumed = answer.get("assumedRoleUser")
        role = role_of(str(assumed.get("arn"))) if isinstance(assumed, dict) else ""
        door = self.doors.get(role)
        if door is not None and isinstance(assumed, dict):
            self.holders[f"key:{key}"] = Holder(f"key:{key}", role=role, principal=str(assumed.get("assumedRoleId", "")), key=key)
            self._link(f"key:{key}", door[0], GIFT, door[1])

    def _gift(self, event: Event, request: dict[str, Any], answer: dict[str, Any]) -> None:
        name = str(request.get("userName") or "")
        if event.name == "CreateAccessKey":
            made = answer.get("accessKey")
            if isinstance(made, dict) and isinstance(made.get("accessKeyId"), str):
                node = f"key:{made['accessKeyId']}"
                user = str(made.get("userName") or name)
                self.holders[node] = Holder(node, user=user, key=made["accessKeyId"])
                self._link(node, event.node, GIFT, event.time)
        elif event.name in ("CreateServiceSpecificCredential", "ResetServiceSpecificCredential"):
            made = answer.get("serviceSpecificCredential")
            if isinstance(made, dict) and isinstance(made.get("serviceSpecificCredentialId"), str):
                node = f"key:{made['serviceSpecificCredentialId']}"
                self.holders[node] = Holder(node, user=str(made.get("userName") or name), key=made["serviceSpecificCredentialId"])
                self._link(node, event.node, GIFT, event.time)
        elif event.name in ("CreateUser", "CreateLoginProfile", "UpdateLoginProfile") and name:
            node = f"who:arn:aws:iam::{event.account}:user/{name}"
            holder = self.holders.setdefault(node, Holder(node, user=name, token=True))
            holder.user = name
            if event.name == "CreateUser":
                self.users_made[name] = event.time
            self._link(node, event.node, GIFT, event.time)
        elif event.name == "CreateRole" and request.get("roleName"):
            self.roles_made[str(request["roleName"])] = event.time
            self.doors[str(request["roleName"])] = (event.node, event.time)
        elif event.name == "UpdateAssumeRolePolicy" and event.raw["firebreak"]["shares"]:
            self.doors[str(request.get("roleName"))] = (event.node, event.time)

    def _link(self, child: str, parent: str, kind: str, time: datetime) -> None:
        if child == parent or parent in self._below(child):
            return  # a record can't make somebody their own ancestor
        old = self.parent.get(child)
        if old is not None:
            self.children[old.parent].remove(old)
        link = Link(child, parent, kind, time)
        self.parent[child] = link
        self.links += 1
        self.children.setdefault(parent, []).append(link)

    def forget(self, before: datetime, keep: set[str]) -> None:
        """Sessions, which end by themselves, and what was set running. Keys and users stay, however quiet they are."""
        self.code = {name: by for name, by in self.code.items() if by[1] >= before or by[0] in keep}
        self.started = {name: when for name, when in self.started.items() if when >= before or name in self.code}
        for node in [n for n in self.holders if n.startswith("key:ASIA") and n not in keep]:
            seen = self.holders[node].seen or (self.parent[node].time if node in self.parent else None)
            if (seen is None or seen < before) and not self.children.get(node):
                del self.holders[node]
                self.children.pop(node, None)
                if link := self.parent.pop(node, None):
                    self.children[link.parent].remove(link)

    def _below(self, node: str) -> set[str]:
        found, pending = set(), [node]
        while pending:
            for link in self.children.get(pending.pop(), ()):
                if link.child not in found:
                    found.add(link.child)
                    pending.append(link.child)
        return found
