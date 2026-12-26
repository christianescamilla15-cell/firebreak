"""Every attack and every honest day, whole. What the README promises, checked."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from lab.account import SLOWEST
from lab.attacks import ATTACKS
from lab.people import STRANGE
from lab.race import ABOVE, INSIDE, KEY, OFF, PERSON, honest, run

pytestmark = pytest.mark.slow
UNSEEN = {"slow_and_quiet"}  # a reader with permission who takes their time: the README says so
KEPT = json.loads((Path(__file__).parents[1] / "lab" / "results.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(set(ATTACKS) - UNSEEN))
def test_no_attack_keeps_a_way_in_and_nobody_else_is_locked_out(name: str) -> None:
    result = run(ATTACKS[name], ABOVE)
    assert (result.ways_in, result.harmed, result.failed) == (0, [], 0)
    assert result.detected is not None
    assert asdict(result) == next(r for r in KEPT[name] if (r["how"], r["delay"]) == (ABOVE, 5.0))  # the table in the README is this one


@pytest.mark.parametrize("name", sorted(set(ATTACKS) - UNSEEN))
def test_not_even_on_the_worst_day_of_aws(name: str) -> None:
    """The slowest of 1,200 measurements in every service at once. It loses more, and there is still no way back in."""
    result = run(ATTACKS[name], ABOVE, slow=SLOWEST)
    assert (result.ways_in, result.harmed, result.failed) == (0, [], 0)


@pytest.mark.parametrize("name", sorted(STRANGE))
def test_an_honest_day_never_ends_in_a_cut(name: str) -> None:
    result = honest(name)
    assert result.cut is None, result.steps
    assert result.harmed == []
    assert asdict(result) == KEPT[name][0]


@pytest.mark.parametrize("name", ["eight_minutes", "role_after_role", "token_for_later", "door_from_outside"])
def test_somebody_who_answers_in_five_minutes_saves_it_all(name: str) -> None:
    result = run(ATTACKS[name], PERSON)
    assert (result.ways_in, result.harmed, result.secrets, result.objects) == (0, [], 0, 0)


def test_what_it_does_not_see_is_said_out_loud() -> None:
    result = run(ATTACKS["slow_and_quiet"], ABOVE)
    assert (result.detected, result.points) == (None, 0)
    assert result.objects > 0


def test_switching_off_the_key_is_not_enough() -> None:
    alone = run(ATTACKS["eight_minutes"], KEY)
    nobody = run(ATTACKS["eight_minutes"], OFF)
    assert alone.cut is not None
    assert (alone.secrets, alone.objects) == (nobody.secrets, nobody.objects)
    assert alone.ways_in == nobody.ways_in - 1


def test_from_inside_an_administrator_beats_firebreak() -> None:
    """Why it needs AWS Organizations."""
    assert run(ATTACKS["goes_for_firebreak"], INSIDE).ways_in > 0
