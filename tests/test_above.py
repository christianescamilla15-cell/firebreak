from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import timedelta
from itertools import count
from typing import Any

import pytest
from conftest import ACCOUNT, START

from firebreak.above import ROOM, Above, Cuts, NoRoom
from firebreak.respond import Hands, Step
from lab.account import Account, Denied, Person
from lab.race import Boto


class Drawer:
    """The two calls to AWS Organizations, and nothing else."""

    def __init__(self, forgets: bool = False) -> None:
        self.content, self.forgets = Above(None, "p", "firebreak").render(Cuts()), forgets

    def describe_policy(self, PolicyId: str) -> dict[str, Any]:  # noqa: N803
        return {"Policy": {"Content": self.content}}

    def update_policy(self, PolicyId: str, Content: str) -> None:  # noqa: N803
        if not self.forgets:
            self.content = Content


def fill(above: Above) -> None:
    for n in count():
        try:
            above.add(session=f"AROAABCDEFGHIJKLMNOPQ:session-{n:04d}")
        except NoRoom:
            return


def test_what_is_written_is_what_is_read() -> None:
    above = Above(Drawer(), "p", "firebreak", spared=(f"arn:aws:iam::{ACCOUNT}:role/emergency",))
    above.add(session="AROA1:b")
    above.add(session="AROA1:a", frozen=True)
    above.add(whole="arn:aws:iam::1:user/x")
    above.add(session="AROA1:a")  # twice is once
    above.add(chain="arn:aws:iam::1:role/y")
    assert above.read() == Cuts(["AROA1:a", "AROA1:b"], ["arn:aws:iam::1:user/x"], ["arn:aws:iam::1:role/y"], frozen=True)
    above.remove(session="AROA1:b", frozen=True)
    assert above.read() == Cuts(["AROA1:a"], ["arn:aws:iam::1:user/x"], ["arn:aws:iam::1:role/y"], frozen=False)
    above.remove(session="AROA1:a", whole="arn:aws:iam::1:user/x", chain="arn:aws:iam::1:role/y")
    assert above.read() == Cuts()


def test_a_single_value_comes_back_as_text() -> None:
    """AWS may give back a list of one as the thing itself."""
    drawer = Drawer()
    above = Above(drawer, "p", "firebreak")
    above.add(session="AROA1:a")
    drawer.content = drawer.content.replace('["AROA1:a"]', '"AROA1:a"')
    assert above.read().sessions == ["AROA1:a"]


def test_if_it_does_not_fit_it_says_so_and_changes_nothing() -> None:
    drawer = Drawer()
    above = Above(drawer, "p", "firebreak")
    fill(above)
    assert ROOM * 0.95 < len(drawer.content) <= ROOM
    assert len(above.read().sessions) > 180


def test_if_aws_did_not_keep_it_it_is_a_failure() -> None:
    with pytest.raises(RuntimeError, match="reading it back"):
        Above(Drawer(forgets=True), "p", "firebreak").add(frozen=True)


# --- In force -------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def account() -> Iterator[Account]:
    with Account.open() as opened:
        yield opened


@pytest.fixture
def above(account: Account) -> Above:
    empty = Above(None, "p-firebreak", "firebreak").render(Cuts())
    return Above(account.organize(empty), "p-firebreak", "firebreak", (f"arn:aws:iam::{ACCOUNT}:role/deploy",))


def works(person: Person, what: str, **params: Any) -> bool:
    """If it doesn't, it has to be because of what is above."""
    try:
        person(what, **params)
    except Denied as error:
        if "service control policy" not in str(error):
            raise
        return False
    return True


def test_not_even_an_administrator_can_touch_firebreak(account: Account, above: Above) -> None:
    admin = Person(account, account.keys["maria"], "1.2.3.4")
    deny = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}]})
    assert not works(admin, "iam.put_role_policy", RoleName="firebreak", PolicyName="x", PolicyDocument=deny)
    assert not works(admin, "iam.delete_role", RoleName="firebreak")
    assert not works(admin, "cloudtrail.stop_logging", Name="main")
    assert works(admin, "iam.put_role_policy", RoleName="web", PolicyName="x", PolicyDocument=deny)  # and everything else goes on
    assert works(admin, "iam.delete_role_policy", RoleName="web", PolicyName="x")


def test_during_a_freeze_nobody_makes_identities_but_who_was_spared(account: Account, above: Above) -> None:
    admin = Person(account, account.keys["maria"], "1.2.3.4")
    above.add(frozen=True)
    assert not works(admin, "iam.create_user", UserName="spare")
    assert not works(admin, "iam.create_access_key", UserName="maria")
    assert works(admin, "s3.list_buckets")
    ours = Person(account, account.firebreak(), "10.0.0.1")
    assert works(ours, "iam.create_user", UserName="made-by-us")
    above.remove(frozen=True)
    assert works(admin, "iam.delete_user", UserName="made-by-us")


def test_from_above_a_cut_leaves_nothing_inside_that_could_be_deleted(account: Account, above: Above) -> None:
    me = Person(account, account.firebreak(), "10.0.0.1")
    hands = Hands(lambda service, region: Boto(service, me, set(), region), above, ACCOUNT)
    maria = Person(account, account.keys["maria"], "1.2.3.4")
    thief, friend = maria.assume("support", "thief"), maria.assume("support", "friend")
    how = hands.do(Step("cut_session", "support", {"session": thief.keys.principal}, "", START), account.clock)
    assert (thief.alive(), friend.alive()) == (False, True)
    assert maria("iam.list_role_policies", RoleName="support")["PolicyNames"] == ["work"]
    hands.undo(how)
    assert thief.alive()
    for kind, who, person in (("block_user", "jonas", Person(account, account.keys["jonas"], "1.2.3.4")), ("block_role", "support", friend)):
        how = hands.do(Step(kind, who, {}, "", START), account.clock)
        assert not person.alive()
        hands.undo(how)
        assert person.alive()


def test_the_root_user_can_only_be_cut_from_above(account: Account, above: Above) -> None:
    hands = Hands(lambda service, region: None, above, ACCOUNT)
    root = Step("block_root", "root", {}, "", START)
    how = hands.do(root, account.clock)
    assert above.read().whole == [f"arn:aws:iam::{ACCOUNT}:root"]
    hands.undo(how)
    assert above.read().whole == []
    assert not Hands(lambda service, region: None, None, ACCOUNT).can(root)


def test_a_role_that_cannot_open_sessions_goes_on_working(account: Account, above: Above) -> None:
    me = Person(account, account.firebreak(), "10.0.0.1")
    hands = Hands(lambda service, region: Boto(service, me, set(), region), above, ACCOUNT)
    friend = Person(account, account.keys["maria"], "1.2.3.4").assume("support", "friend")
    support = f"arn:aws:iam::{ACCOUNT}:role/support"
    assert works(friend, "sts.assume_role", RoleArn=support, RoleSessionName="another")
    how = hands.do(Step("hold_chain", "support", {}, "", START), account.clock)
    assert not works(friend, "sts.assume_role", RoleArn=support, RoleSessionName="another")
    assert friend.alive()
    assert works(friend, "s3.list_buckets")
    hands.undo(how)
    assert works(friend, "sts.assume_role", RoleArn=support, RoleSessionName="another")


def test_without_room_above_it_is_cut_from_inside(account: Account, above: Above) -> None:
    me = Person(account, account.firebreak(), "10.0.0.1")
    hands = Hands(lambda service, region: Boto(service, me, set(), region), above, ACCOUNT)
    fill(above)
    maria = Person(account, account.keys["maria"], "1.2.3.4")
    thief = maria.assume("support", "a-rather-long-name-for-a-thief-that-does-not-fit")
    account.clock += timedelta(minutes=1)
    how = hands.do(Step("cut_session", "support", {"session": thief.keys.principal}, "", START), account.clock)
    assert how["service"] == "iam"
    assert not thief.alive()
    for only_from_above in (Step("freeze", "x", {}, "", START), Step("hold_chain", "support", {}, "", START)):
        with pytest.raises(NoRoom):
            hands.do(only_from_above, account.clock)
    hands.undo(how)
