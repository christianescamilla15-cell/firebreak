from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from conftest import START, new_user, record, stratus

from firebreak import cli
from firebreak.cli import coverage, main
from firebreak.desk import RULES
from firebreak.ledger import FileLedger
from firebreak.sigma import load
from tests.test_respond import alarm


def test_reading_a_folder_of_old_records(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = tmp_path / "2026" / "03"
    folder.mkdir(parents=True)
    first, second = alarm(0)
    (folder / "b.json.gz").write_bytes(gzip.compress(json.dumps({"Records": [second, new_user("spare", minute=2), first]}).encode()))
    (folder / "a.json").write_text(json.dumps({"Records": [record("ListUsers"), {"eventName": 1}, first]}))
    assert main(["read", str(tmp_path)]) == 1
    said = capsys.readouterr().out
    assert said.startswith("4 records read, 1 repeated, 1 unreadable. 1 cases.")
    assert "nothing was done: these are old records" in said
    assert "`block_user:spare`" in said


def test_the_same_reading_for_another_program(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.json").write_text(json.dumps({"Records": [*alarm(0), new_user("spare", minute=2), {"eventName": 1}]}))
    assert main(["read", "--json", str(tmp_path)]) == 1
    said = json.loads(capsys.readouterr().out)
    assert (said["read"], said["unreadable"], said["acts_at"], len(said["cases"])) == (3, 1, 100, 1)
    case = said["cases"][0]
    assert sum(s["points"] for s in case["signs"]) == case["points"]
    assert {"do": "block_user:spare", "why": "it was created during the attack"} in case["steps"]
    assert "credential-" not in str(case), "the aliases are for the model"


def test_nothing_to_tell(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.json").write_text(json.dumps({"Records": [record("ListUsers")]}))
    assert main(["read", str(tmp_path / "a.json")]) == 0
    assert "0 cases" in capsys.readouterr().out


def test_a_small_file_that_unpacks_into_a_huge_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "BIG", 1000)
    (tmp_path / "bomb.json.gz").write_bytes(gzip.compress(b" " * 5000))
    with pytest.raises(SystemExit, match="unpacks into more"):
        main(["read", str(tmp_path)])


def test_the_table_of_rules_is_the_one_that_was_published(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    said = capsys.readouterr().out
    assert said == coverage(load(RULES))
    assert said in (Path(__file__).parents[1] / "docs" / "RULES.md").read_text(encoding="utf-8")


def test_checking_a_ledger(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "ledger.jsonl"
    book = FileLedger(path)
    for n in range(3):
        book.write(START, "done", step=f"s{n}")
    assert main(["check", str(path)]) == 0
    assert "3 lines, untouched" in capsys.readouterr().out
    path.write_text(path.read_text().replace("s1", "s9"))
    assert main(["check", str(path)]) == 1
    assert "altered at line 2" in capsys.readouterr().out


def test_anything_else_shows_how_to_use_it(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert "firebreak read" in capsys.readouterr().out


def test_real_records_through_the_front_door(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "real.json").write_text(json.dumps(stratus("aws.defense-evasion.cloudtrail-stop")))
    assert main(["read", str(tmp_path)]) == 1
    assert "restart_trail" in capsys.readouterr().out
