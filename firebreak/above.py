"""The policy above the account, where an attacker inside it has no hands.

Whoever holds an administrator's key can delete a block faster than IAM applies it: a change takes from seconds to
minutes to reach every service. A service control policy lives in the organization, so nobody in the account can take it
back. It isn't faster than the others, only out of reach. It needs AWS Organizations, and doesn't cover the management
account.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

ROOM = 10_240  # characters AWS lets one of these policies have, since May 2026: twice as many as before
WAYS_TO_A_NEW_KEY = [
    "iam:Add*", "iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Set*", "iam:Update*",
    "iam:Reset*", "iam:Upload*", "lambda:CreateFunction*", "lambda:UpdateFunction*", "rolesanywhere:Create*", "rolesanywhere:Update*",
    "sts:GetFederationToken",
]  # fmt: skip
EYES = [
    "cloudtrail:DeleteTrail", "cloudtrail:PutEventSelectors", "cloudtrail:StopLogging", "cloudtrail:UpdateTrail",
    "events:DeleteRule", "events:DisableRule", "events:PutRule", "events:RemoveTargets",
]  # fmt: skip


class NoRoom(RuntimeError):
    pass


@dataclass(slots=True)
class Cuts:
    sessions: list[str] = field(default_factory=list)  # aws:userid, one session each
    whole: list[str] = field(default_factory=list)  # the ARN of a user or role, with everything it opens
    chains: list[str] = field(default_factory=list)  # roles whose sessions can't open other sessions, and can do the rest
    frozen: bool = False  # nobody makes or changes identities


class Above:
    def __init__(self, organizations: Any, policy: str, own_role: str, spared: tuple[str, ...] = ()) -> None:
        self.client, self.policy, self.own_role = organizations, policy, own_role
        self.spared = list(spared)  # who can still work on identities during a freeze: the way in for an emergency

    def render(self, cuts: Cuts) -> str:
        us = f"arn:aws:iam::*:role/{self.own_role}"
        guard: dict[str, Any] = {"Effect": "Deny", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [us, *self.spared]}}}
        said: list[dict[str, Any]] = [
            {"Sid": "OwnRole", **guard, "Action": WAYS_TO_A_NEW_KEY[:9], "Resource": us},
            {"Sid": "OwnEyes", **guard, "Action": EYES, "Resource": "*"},
        ]
        if cuts.frozen:
            said.append({"Sid": "Freeze", **guard, "Action": WAYS_TO_A_NEW_KEY, "Resource": "*"})
        everything = {"Effect": "Deny", "Action": "*", "Resource": "*"}
        if cuts.chains:
            who = {"ArnEquals": {"aws:PrincipalArn": cuts.chains}}
            said.append({"Sid": "Chains", **everything, "Action": "sts:AssumeRole", "Condition": who})
        if cuts.whole:
            said.append({"Sid": "Whole", **everything, "Condition": {"ArnEquals": {"aws:PrincipalArn": cuts.whole}}})
        if cuts.sessions:
            said.append({"Sid": "Sessions", **everything, "Condition": {"StringEquals": {"aws:userid": cuts.sessions}}})
        return json.dumps({"Version": "2012-10-17", "Statement": said}, separators=(",", ":"))

    def read(self) -> Cuts:
        """AWS is the memory: whatever Firebreak thinks it did, this is what is in force."""
        content = json.loads(self.client.describe_policy(PolicyId=self.policy)["Policy"]["Content"])
        said = {s.get("Sid"): s for s in content["Statement"]}

        def listed(sid: str, operator: str, key: str) -> list[str]:
            found = said[sid]["Condition"][operator][key] if sid in said else []
            return found if isinstance(found, list) else [found]

        whole, chains = (listed(sid, "ArnEquals", "aws:PrincipalArn") for sid in ("Whole", "Chains"))
        return Cuts(listed("Sessions", "StringEquals", "aws:userid"), whole, chains, "Freeze" in said)

    def write(self, cuts: Cuts) -> None:
        text = self.render(cuts)
        if len(text) > ROOM:
            raise NoRoom(f"{len(text)} characters, and AWS takes {ROOM}")
        self.client.update_policy(PolicyId=self.policy, Content=text)
        if self.read() != cuts:
            raise RuntimeError("AWS said yes, but reading it back says otherwise")

    def add(self, *, session: str = "", whole: str = "", chain: str = "", frozen: bool = False) -> None:
        def plus(old: list[str], new: str) -> list[str]:
            return sorted({*old, new} - {""})

        now = self.read()
        self.write(Cuts(plus(now.sessions, session), plus(now.whole, whole), plus(now.chains, chain), now.frozen or frozen))

    def remove(self, *, session: str = "", whole: str = "", chain: str = "", frozen: bool = False) -> None:
        def less(old: list[str], gone: str) -> list[str]:
            return [x for x in old if x != gone]

        now = self.read()
        self.write(Cuts(less(now.sessions, session), less(now.whole, whole), less(now.chains, chain), now.frozen and not frozen))
