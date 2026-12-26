from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

import pytest
from conftest import ACCOUNT, START, assume, new_key, new_user, record
from hypothesis import given
from hypothesis import strategies as st

from firebreak import engine as module
from firebreak.desk import RULES
from firebreak.engine import CUT, Engine, Windows
from firebreak.events import House, Unreadable, parse
from firebreak.sigma import load

BOOK = load(RULES)


def fed(*records: dict[str, Any]) -> Engine:
    engine = Engine(BOOK)
    for one in records:
        engine.take(one)
    return engine


def sign(minute: float, **more: Any) -> dict[str, Any]:
    """Fifty points on its own."""
    return record("StopLogging", minute, service="cloudtrail", request={"name": "main"}, **more)


# --- Whose hands ----------------------------------------------------------------------------------------------------------


def test_a_case_covers_everything_the_key_opened_and_made() -> None:
    engine = fed(
        assume("support", "ASIAONE", minute=1),
        assume("deploy", "ASIATWO", minute=2, role="support", key="ASIAONE"),
        new_key("maria", "AKIANEW", minute=3, role="deploy", key="ASIATWO"),
        sign(4, user="maria", key="AKIANEW"),
    )
    (case,) = engine.cases.values()  # the sign came from the last key, and the case goes up to the first
    assert engine.tree(case) == ["key:AKIATHIEF", "key:ASIAONE", "key:ASIATWO", "key:AKIANEW"]
    assert set(case.first) == {"key_for_another", "trail_silenced"}


def test_a_key_noticed_before_the_one_that_made_it_ends_in_the_same_case() -> None:
    engine = fed(new_key("rag-test", "AKIASECOND", minute=0), sign(10, key="AKIASECOND"))
    (young,) = engine.cases.values()
    assert engine.tree(young) == ["key:AKIASECOND"]  # nothing says yet that the first one is in the wrong hands
    engine.take(sign(20))
    (case,) = engine.cases.values()
    assert engine.tree(case) == ["key:AKIATHIEF", "key:AKIASECOND"]
    assert (engine.now_in(young.id), case.detections, len(case.trail)) == (case.id, 2, 2)


def test_somebody_who_makes_keys_for_a_living_does_not_drag_them_all_along() -> None:
    engine = fed(*(new_key("jonas", f"AKIA{day}", minute=day * 1000) for day in range(30)), sign(30_000))
    (case,) = engine.cases.values()
    assert engine.tree(case) == ["key:AKIATHIEF", "key:AKIA29"]  # the one from the last day, and none of the other twenty-nine


def test_what_was_given_just_before_the_first_sign_belongs_to_the_case() -> None:
    engine = fed(new_key("jonas", "AKIAJONAS", minute=0), sign(30))
    (case,) = engine.cases.values()
    assert "key:AKIAJONAS" in engine.tree(case)


def test_a_function_whose_code_was_changed_answers_for_whoever_changed_it() -> None:
    name = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:init:3"
    change = record("UpdateFunctionCode20150331v2", 1, service="lambda", request={"functionName": name})
    works = record("ListUsers", 2, role="init-role", session="init", key="ASIAFUNCTION")
    other = record("ListUsers", 2, role="init-role", session="another", key="ASIAOTHER")
    engine = fed(sign(0), change, works, other)
    (case,) = engine.cases.values()
    assert engine.tree(case) == ["key:AKIATHIEF", "key:ASIAFUNCTION"]


def test_a_stranger_answers_for_whoever_opened_the_door() -> None:
    trust = f'{{"Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{"9" * 12}"}},"Action":"sts:AssumeRole"}}]}}'
    door = record("UpdateAssumeRolePolicy", 1, request={"roleName": "support", "policyDocument": trust})
    visit = assume("support", "ASIASTRANGER", minute=9) | {"userIdentity": {"type": "AWSAccount", "accountId": "9" * 12, "principalId": "AIDAX"}}
    engine = fed(door, visit)
    (case,) = engine.cases.values()
    assert engine.tree(case) == ["key:AKIATHIEF", "key:ASIASTRANGER"]


MOVES = st.lists(st.tuples(st.integers(0, 6), st.integers(0, 6), st.sampled_from(["session", "gift", "sign"]), st.integers(0, 90)), max_size=25)


@given(MOVES)
def test_no_credential_is_ever_in_two_cases(moves: list[tuple[int, int, str, int]]) -> None:
    engine, minute = Engine(BOOK), 0
    for one, two, what, wait in moves:
        minute += wait
        by = {"key": f"AKIA{one}", "user": f"u{one}"}
        if what == "sign":
            engine.take(sign(minute, **by))
        elif what == "session":
            engine.take(assume("r", f"AKIA{two}", minute=minute, **by))
        else:
            engine.take(new_key(f"u{one}", f"AKIA{two}", minute=minute, **by))
        trees = [node for case in engine.cases.values() for node in engine.tree(case)]
        assert len(trees) == len(set(trees))
        assert all(engine.root(case.root) == case.root for case in engine.cases.values())


FAMILY = st.lists(st.tuples(st.integers(0, 9), st.booleans(), st.booleans(), st.integers(0, 40)), min_size=1, max_size=10)


@given(FAMILY, st.randoms(use_true_random=False))
def test_the_order_in_which_records_arrive_does_not_change_the_story(family: list[tuple[int, bool, bool, int]], chance: Any) -> None:
    """EventBridge promises no order. What a session did may be known before who opened it."""
    records, minute = [], 0
    for n, (parent, session, signs, wait) in enumerate(family, 1):
        minute += wait
        by = {"key": f"AKIA{parent % n}", "user": f"u{parent % n}"}
        records.append(assume("r", f"AKIA{n}", minute=minute, **by) if session else new_key(f"u{parent % n}", f"AKIA{n}", minute=minute, **by))
        if signs:
            records.append(sign(minute + 1, key=f"AKIA{n}", user=f"u{n}"))

    def story(order: list[dict[str, Any]]) -> list[tuple[int, list[str]]]:
        engine = fed(*order)
        return sorted((c.points, sorted(engine.tree(c))) for c in engine.cases.values())

    mixed = list(records)
    chance.shuffle(mixed)
    assert story(mixed) == story(records)


def test_forty_users_in_a_row_do_not_stop_the_clock() -> None:
    """Each new user used to double the work. A thief could leave the watchman thinking."""
    engine = Engine(BOOK)
    engine.take(sign(0))
    before = "AKIATHIEF"
    begun = time.perf_counter()
    for n in range(1500):
        engine.take(new_key(f"u{n}", f"AKIA{n}", minute=n / 60, user=f"u{n - 1}", key=before))
        before = f"AKIA{n}"
    assert engine.root(f"key:{before}") == "key:AKIATHIEF"
    assert time.perf_counter() - begun < 20


@given(st.lists(st.tuples(st.integers(0, 6), st.integers(0, 6), st.booleans()), max_size=30))
def test_no_records_can_make_somebody_their_own_ancestor(links: list[tuple[int, int, bool]]) -> None:
    engine = Engine(BOOK)
    for minute, (parent, child, session) in enumerate(links):
        made, by = f"K{child}", f"K{parent}"
        engine.take(assume("r", made, minute=minute, key=by) if session else new_key("u", made, minute=minute, key=by))
        engine.take(sign(minute, key=f"K{parent}"))
    for node in engine.lineage.holders:
        engine.root(node)  # it ends
    for case in engine.cases.values():
        tree = engine.tree(case)
        assert len(tree) == len(set(tree))


# --- Counting -------------------------------------------------------------------------------------------------------------


def test_the_same_record_twice_counts_once() -> None:
    engine, one = Engine(BOOK), sign(0)
    engine.take(one)
    assert engine.take(one) == ([], None)
    assert (engine.read, engine.repeated) == (1, 1)


def test_the_same_sign_a_hundred_times_adds_its_points_once() -> None:
    engine = fed(*(sign(n) for n in range(100)))
    (case,) = engine.cases.values()
    assert (case.points, case.detections) == (50, 100)


def test_signs_grow_old_but_a_case_that_got_there_stays_there() -> None:
    young = fed(sign(0), new_user("x", minute=1), sign(60 * 30))
    there = fed(sign(0), record("LeaveOrganization", 1, service="organizations"), sign(60 * 30))
    assert [c.points for c in young.cases.values()] == [50]
    assert [c.points for c in there.cases.values()] == [CUT]


def test_records_out_of_order_give_the_same_points() -> None:
    records = [new_user("x", minute=1), new_key("x", "AKIAX", minute=2), sign(3)]
    assert {next(iter(fed(*order).cases.values())).points for order in (records, records[::-1])} == {85}


@pytest.mark.parametrize("broken", [None, [], "x", {}, {"eventTime": 5}, record("X") | {"eventTime": "yesterday"}, record("X") | {"eventID": ""}])
def test_what_cannot_be_read_is_counted(broken: Any) -> None:
    engine = Engine(BOOK)
    with pytest.raises(Unreadable):
        engine.take(broken)
    assert engine.unreadable == 1


KNOWN = ["type", "arn", "accessKeyId", "credentials", "accessKey", "userName", "policyDocument", "AssumedRole"]
WORDS = st.text(max_size=12) | st.sampled_from(KNOWN)
ANYTHING = st.recursive(
    st.none() | st.booleans() | st.integers() | WORDS, lambda x: st.lists(x, max_size=3) | st.dictionaries(WORDS, x, max_size=3), max_leaves=12
)
CALLS = ["CreateAccessKey", "AssumeRole", "UpdateAssumeRolePolicy", "CreateRole", "StopLogging", "PutUserPolicy", "UpdateFunctionCode"]


@given(ANYTHING, ANYTHING, ANYTHING, st.sampled_from(CALLS))
def test_nothing_in_a_record_can_break_it(who: Any, request: Any, answer: Any, name: str) -> None:
    for service in ("iam", "sts", "lambda"):
        Engine(BOOK, House(own_role="firebreak")).take(record(name, service=service, request=request, answer=answer) | {"userIdentity": who})


def test_memory_has_a_ceiling_and_forgets_the_quietest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "MAX_GROUPS", 3)
    windows, pattern = Windows(), BOOK.patterns["trying_doors"]
    for user in ("a", "b", "c", "a", "d"):
        windows.of(pattern, parse(record("X", user=user)))
    assert [group[1][0].rsplit("/", 1)[-1] for group in windows.groups] == ["c", "a", "d"]
    assert windows.forgotten == 1


def test_it_forgets_sessions_that_ended_but_not_keys_nor_cases() -> None:
    jonas = {"user": "jonas", "key": "AKIAJ"}
    engine = fed(
        assume("support", "ASIAOLD"), record("ListUsers", 1, role="support", key="ASIAOLD"),
        assume("x", "ASIACASE", **jonas), sign(2, **jonas), record("LeaveOrganization", 3, service="organizations", **jonas),
    )  # fmt: skip
    engine.forget(START + timedelta(days=9))
    assert "key:ASIAOLD" not in engine.lineage.holders
    assert {"key:AKIATHIEF", "key:AKIAJ", "key:ASIACASE"} <= set(engine.lineage.holders)
    assert engine.lineage.children.get("key:AKIATHIEF") == []
