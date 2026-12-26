"""What it may do without asking.

A system that can cut access is a weapon for whoever manages to aim it. So the list is short, everything on it can be
undone, and there is a ceiling on how many people it can lock out in an hour.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .engine import CUT, Case

HOUR = timedelta(hours=1)
MACHINE = re.compile(r":i-[0-9a-f]{8,17}$")


@dataclass(frozen=True, slots=True)
class Limits:
    protected: frozenset[str] = frozenset()  # users and roles that only a person may cut
    per_hour: int = 5  # identities that existed before the case; the ones the attacker made don't count
    enough: int = CUT
    acts: bool = True  # if not, it asks about everything: the way to spend the first weeks with it


@dataclass(slots=True)
class Guard:
    limits: Limits
    recent: dict[str, datetime] = field(default_factory=dict)

    def objection(self, case: Case, who: str, principal: str, made_here: bool, now: datetime) -> str:
        """Why a person has to say yes first. Empty if it can go ahead."""
        if not self.limits.acts and not case.confirmed:
            return "it was told to ask about everything"
        if case.points < self.limits.enough and not case.confirmed:  # once it got there it stays there: waiting a day doesn't make it innocent
            return f"the case has {case.points} points and it takes {self.limits.enough}"
        if who in self.limits.protected:
            return f"{who} is on the protected list"
        if who.startswith("AWSReservedSSO_"):
            return "AWS doesn't let this role be changed from here: end the session in Identity Center"
        if MACHINE.search(principal) and not made_here:
            return "it's a machine at work: cutting it stops whatever it does"
        if not made_here and who not in self.recent_now(now) and len(self.recent_now(now)) >= self.limits.per_hour:
            return f"{self.limits.per_hour} identities were already cut this hour: if this is a trick, it stops here"
        return ""

    def recent_now(self, now: datetime) -> set[str]:
        return {who for who, when in self.recent.items() if now - when <= HOUR}

    def count(self, who: str, made_here: bool, now: datetime) -> None:
        if not made_here:
            self.recent.setdefault(who, now)
            if now - self.recent[who] > HOUR:
                self.recent[who] = now
