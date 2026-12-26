"""One CloudTrail record, read once and carefully.

Everything in a record that came from the caller (user agent, session name, names of things) was written by whoever made
the call. If the caller is the attacker, so is the text. Nothing here trusts it: it is data to compare, never to obey.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote


class Unreadable(ValueError):
    """The record can't be used. It is counted and reported: a blind spot nobody knows about is worse than an alarm."""


@dataclass(frozen=True, slots=True)
class Event:
    id: str
    time: datetime
    service: str
    name: str
    account: str
    region: str
    ip: str
    agent: str
    who: str  # the ARN of the caller, or the AWS service that called
    kind: str  # userIdentity.type
    principal: str  # AIDA… or AROA…:session, which is what a policy can match on
    key: str  # access key id, empty for the console's first login and for services
    error: str
    raw: Mapping[str, Any]  # the record plus what `derive` adds under "firebreak"

    @property
    def node(self) -> str:
        """The credential in the caller's hands. That, and not the name on it, is what was stolen and what gets cut."""
        return f"key:{self.key}" if self.key else f"who:{self.who}"

    @property
    def failed(self) -> bool:
        return bool(self.error)


POLICY = "FirebreakCut"  # the name of every policy it writes


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


@dataclass(frozen=True, slots=True)
class House:
    """What only the owner of the account knows."""

    partners: frozenset[str] = frozenset()  # other accounts that are supposed to have access
    decoys: frozenset[str] = frozenset()  # keys left lying around on purpose: nobody has a reason to use them
    own_role: str = ""  # the role Firebreak acts with
    own_requests: frozenset[str] | set[str] = frozenset()  # what it knows it asked for: the rest was somebody else
    cut_keys: frozenset[str] | set[str] = frozenset()  # the ones it switched off


HOUSE = House()


def parse(record: Any, house: House = HOUSE) -> Event:
    if not isinstance(record, Mapping):
        raise Unreadable("a record has to be an object")
    try:
        when = datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))
        source, name, event_id = record["eventSource"], record["eventName"], record["eventID"]
    except (KeyError, AttributeError, TypeError, ValueError) as error:
        raise Unreadable(f"no usable time, source, name or id: {type(error).__name__}") from error
    if not all(isinstance(x, str) and x for x in (source, name, event_id)):
        raise Unreadable("source, name and id have to be text")
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    who = record.get("userIdentity")
    who = who if isinstance(who, Mapping) else {}
    account = _text(record.get("recipientAccountId")) or _text(who.get("accountId"))
    name = re.sub(r"20\d{6}(v\d+)?$", "", name)  # lambda's UpdateFunctionCode20150331v2 is UpdateFunctionCode
    return Event(
        id=event_id,
        time=when,
        service=source.split(".")[0],
        name=name,
        account=account,
        region=_text(record.get("awsRegion")),
        ip=_text(record.get("sourceIPAddress")),
        agent=_text(record.get("userAgent")),
        who=_text(who.get("arn")) or _text(who.get("invokedBy")) or _text(who.get("type")) or "unknown",
        kind=_text(who.get("type")),
        principal=_text(who.get("principalId")),
        key=_text(who.get("accessKeyId")),
        error=_text(record.get("errorCode")),
        raw={**record, "eventName": name, "firebreak": derive(record, account, house)},
    )


def records(document: Any) -> Iterable[Any]:
    """CloudTrail files come as {"Records": [...]}, exports as a plain list, EventBridge as {"detail": {...}}."""
    if isinstance(document, Mapping):
        if isinstance(document.get("Records"), list):
            return list(document["Records"])
        if isinstance(document.get("detail"), Mapping):
            return [document["detail"]]
        return [document]
    if isinstance(document, list):
        return document
    raise Unreadable("neither a CloudTrail file nor a list of records")


# --- What a record means, beyond what it says ---------------------------------------------------------------------------

_ACCOUNT = re.compile(r"(?<!\d)(\d{12})(?!\d)")
_GIVES_ACCESS = {"userid", "group", "principal", "principals", "valuestoadd", "attributevalues"}
_POLICIES = {"policydocument", "assumerolepolicydocument", "policy", "bucketpolicy", "resourcepolicy", "keypolicy"}
_REMOVES = {"remove", "valuestoremove"}


def derive(record: Mapping[str, Any], account: str, house: House = HOUSE) -> dict[str, Any]:
    who, request = record.get("userIdentity"), record.get("requestParameters")
    who = who if isinstance(who, Mapping) else {}
    request = request if isinstance(request, Mapping) else {}
    outside = sorted(set(_outside(request, account)) - house.partners)
    target = _text(request.get("userName"))
    ours = bool(house.own_role) and role_of(_text(who.get("arn"))) == house.own_role
    known = _text(record.get("requestID")) in house.own_requests
    switched_on = record.get("eventName") in ("UpdateAccessKey", "UpdateServiceSpecificCredential") and request.get("status") == "Active"
    which = request.get("accessKeyId") or request.get("serviceSpecificCredentialId")
    return {
        "network": network(_text(record.get("sourceIPAddress"))),
        "outside": outside,
        "shares": bool(outside),
        "owner": owner(who),
        "for_another": bool(target) and target != _text(who.get("userName")),
        "secrets": _secrets(request),
        "decoy": _text(who.get("accessKeyId")) in house.decoys,
        "impostor": ours and not known,
        "undoes": not (ours and known) and (request.get("policyName") == POLICY or (switched_on and which in house.cut_keys)),
        "everything": any(_all_powerful(v) for k, v in request.items() if str(k).lower() in _POLICIES),
    }


def role_of(arn: str) -> str:
    """arn:aws:sts::1:assumed-role/NAME/session"""
    parts = arn.split("/")
    return parts[1] if len(parts) >= 3 and ":assumed-role" in parts[0] else ""


def _secrets(request: Mapping[str, Any]) -> list[str]:
    found: list[Any] = [request.get("secretId"), request.get("name")]
    for many in ("names", "secretIdList"):
        found += request[many] if isinstance(request.get(many), list) else []
    return [x for x in found if isinstance(x, str) and x]


def _statements(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, str):
        try:
            value = json.loads(unquote(value) if value.startswith("%7B") else value)
        except ValueError:
            return []
    if not isinstance(value, Mapping):
        return []
    found = value.get("Statement", [])
    return [s for s in (found if isinstance(found, list) else [found]) if isinstance(s, Mapping) and s.get("Effect") == "Allow"]


def _all_powerful(policy: Any) -> bool:
    """«Do anything to anything», however it is written."""
    for statement in _statements(policy):
        actions, resources = statement.get("Action"), statement.get("Resource")
        actions = actions if isinstance(actions, list) else [actions]
        resources = resources if isinstance(resources, list) else [resources]
        if "*" in resources and any(a in ("*", "*:*", "iam:*") for a in actions):
            return True
    return False


def owner(who: Mapping[str, Any]) -> str:
    """Sessions come and go with a new name each time. What has habits is the role behind them, or the user."""
    context = who.get("sessionContext")
    issuer = context.get("sessionIssuer") if isinstance(context, Mapping) else None
    return (_text(issuer.get("arn")) if isinstance(issuer, Mapping) else "") or _text(who.get("arn"))


def network(ip: str) -> str:
    """People change address all day inside the same network. A key that shows up in a new one is worth a look."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip  # "AWS Internal", or a service's own name
    return str(ipaddress.ip_network(f"{ip}/{16 if address.version == 4 else 32}", strict=False))


def _outside(node: Any, account: str, key: str = "") -> Iterable[str]:
    """Who, outside this account, this call opens a door to."""
    if isinstance(node, Mapping):
        for name, value in node.items():
            low = str(name).lower()
            if low in _REMOVES:
                continue
            if low in _POLICIES:
                yield from _policy(value, account)
            else:
                yield from _outside(value, account, low)
    elif isinstance(node, list):
        for value in node:
            yield from _outside(value, account, key)
    elif isinstance(node, str) and key in _GIVES_ACCESS:
        yield from _strangers(node, account)


def _strangers(text: str, account: str) -> Iterable[str]:
    if text in ("*", "all"):
        yield "anyone"
    yield from (found for found in _ACCOUNT.findall(text) if found != account)


def _policy(value: Any, account: str) -> Iterable[str]:
    for statement in _statements(value):
        principal = statement.get("Principal")
        principal = principal.get("AWS", []) if isinstance(principal, Mapping) else principal
        for one in principal if isinstance(principal, list) else [principal]:
            if isinstance(one, str):
                yield from _strangers(one, account)
