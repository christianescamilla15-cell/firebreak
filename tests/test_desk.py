from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from conftest import START, assume, new_user, record

from firebreak.desk import QUIET, Desk
from firebreak.events import House
from firebreak.ledger import Ledger, check
from firebreak.limits import Limits
from tests.test_respond import Paper, alarm


def at(minute: float) -> datetime:
    return START + timedelta(minutes=minute)


@pytest.fixture
def news() -> list[tuple[str, dict[str, Any]]]:
    return []


@pytest.fixture
def desk(news: list[tuple[str, dict[str, Any]]]) -> Desk:
    return Desk(House(own_role="firebreak", cut_keys=set()), Paper(), Limits(), Ledger(), lambda what, body: news.append((what, body)))


def test_from_a_record_to_a_cut(desk: Desk, news: list[tuple[str, dict[str, Any]]]) -> None:
    first, second = alarm(0)
    assert desk.take(record("ListUsers", 0), at(0)) is None
    desk.take(first, at(1))
    assert [what for what, _ in news] == ["look"]
    assert news[0][1]["waiting for a yes"] == ["deactivate_key:rag-test:AKIATHIEF"]
    desk.take(second, at(1))
    assert [what for what, _ in news] == ["look", "cut"]
    assert news[1][1]["waiting for a yes"] == []
    desk.take(record("ListUsers", 2), at(2))
    assert len(news) == 2  # the same story isn't told twice
    assert [line["what"] for line in desk.ledger] == ["case", "waiting", "about to", "done", "case", "about to", "done"]
    assert check(desk.ledger.lines) == 0


def test_its_own_role_is_protected_even_if_nobody_wrote_it_down(desk: Desk, news: list[tuple[str, dict[str, Any]]]) -> None:
    for one in alarm(0, role="firebreak", key="ASIAFAKE"):
        desk.take(one, at(1))
    assert "waiting" in [what for what, _ in news]
    assert not [x for x in desk.responder.hands.did if "firebreak" in x]  # type: ignore[attr-defined]


def test_what_cannot_be_read_is_told_once_an_hour(desk: Desk, news: list[tuple[str, dict[str, Any]]]) -> None:
    for minute in range(90):
        assert desk.take({"eventName": 3}, at(minute)) is None
    assert [what for what, _ in news] == ["blind", "blind"]
    assert news[1][1]["so far"] == 61
    assert len([x for x in desk.ledger if x["what"] == "unreadable"]) == 90


def test_failures_are_told_and_tried_again(news: list[tuple[str, dict[str, Any]]]) -> None:
    desk = Desk(House(), Paper(breaks=1), Limits(), Ledger(), lambda what, body: news.append((what, body)))
    for one in alarm(0):
        desk.take(one, at(1))
    assert [what for what, _ in news] == ["look", "cut"]  # below the limit the only thing that ran was the trail
    desk.tend(at(2))
    assert {d.state for d in desk.responder.done.values()} == {"done"}


def test_it_tidies_up_once_an_hour(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    times: list[datetime] = []
    monkeypatch.setattr(desk.engine, "forget", times.append)
    for minute in range(0, 180):
        desk.tend(at(minute))
    assert times == [at(0), at(60), at(120)]
    assert timedelta(minutes=60) == QUIET


def test_the_same_record_twice_changes_nothing(desk: Desk, news: list[tuple[str, dict[str, Any]]]) -> None:
    records = [*alarm(0), assume("support", "ASIAONE", minute=1), new_user("spare", minute=2)]
    for one in records:
        desk.take(one, at(3))
    before = (len(news), len(desk.ledger.lines))
    for one in records:
        desk.take(one, at(4))
    assert (len(news), len(desk.ledger.lines)) == before
