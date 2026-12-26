from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import START
from hypothesis import given
from hypothesis import strategies as st

from firebreak.ledger import FileLedger, Ledger, check


def full(path: Path | None = None) -> Ledger:
    ledger = FileLedger(path) if path else Ledger()
    for n in range(5):
        ledger.write(START, "done", step=f"s{n}", undo={"with": {"n": n}})
    return ledger


@given(st.integers(0, 4), st.sampled_from(["n", "time", "what", "step", "undo", "before", "seal"]), st.text(min_size=1))
def test_any_change_shows(line: int, field: str, value: str) -> None:
    lines = [dict(x) for x in full()]
    if lines[line][field] != value:
        lines[line][field] = value
        assert check(lines) == line + 1


@pytest.mark.parametrize("change", [lambda x: x[1:], lambda x: [*x[:2], *x[3:]], lambda x: [x[1], x[0], *x[2:]], lambda x: [*x, x[-1]]])
def test_nothing_can_be_taken_out_moved_or_repeated(change: object) -> None:
    lines = list(full())
    assert check(lines) == 0
    assert check(change(lines)) != 0  # type: ignore[operator]


def test_it_goes_on_where_it_was(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    full(path)
    assert FileLedger(path).write(START, "done")["n"] == 6
    assert check(json.loads(x) for x in path.read_text().splitlines()) == 0


def test_it_does_not_add_to_a_ledger_somebody_touched(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    full(path)
    path.write_text(path.read_text().replace("s2", "s9"))
    with pytest.raises(ValueError, match="line 3"):
        FileLedger(path)


def test_the_end_of_a_ledger_can_be_checked_on_its_own() -> None:
    lines = list(full())
    assert check(lines[2:]) == 1
    assert check(lines[2:], whole=False) == 0
    lines[3] = lines[3] | {"step": "x"}
    assert check(lines[2:], whole=False) == 4


def test_a_line_that_could_not_be_kept_did_not_happen() -> None:
    class Full(Ledger):
        def _keep(self, line: object) -> None:
            raise OSError("no space left")

    ledger = Full()
    with pytest.raises(OSError, match="no space"):
        ledger.write(START, "done")
    assert ledger.lines == []
