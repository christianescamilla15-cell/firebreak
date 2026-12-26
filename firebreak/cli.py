"""firebreak read trail/*.json.gz     what it would have noticed in records you already have (--json for another program)
firebreak rules                     every rule, and the techniques it covers
firebreak check ledger.jsonl        whether anybody touched the ledger
firebreak watch                     stays up and looks after an account (docs/DEPLOY.md)"""

from __future__ import annotations

import gzip
import json
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from .desk import RULES
from .engine import CUT, OPEN, Engine
from .events import Unreadable, records
from .investigate import facts, report
from .ledger import check
from .respond import Done, plan
from .sigma import Book, Pattern, Rule, load

BIG = 256 * 1024 * 1024  # a small file can unpack into one that fills the memory


def documents(paths: Iterable[Path]) -> Iterator[Any]:
    for path in paths:
        for file in sorted(path.rglob("*.json*")) if path.is_dir() else [path]:
            with (gzip.open if file.suffix == ".gz" else open)(file, "rb") as stream:
                body = stream.read(BIG + 1)
            if len(body) > BIG:
                raise SystemExit(f"{file}: unpacks into more than {BIG >> 20} MB")
            yield from records(json.loads(body))


def _read(paths: list[Path], as_json: bool = False) -> int:
    engine = Engine(load(RULES))
    everything = sorted(documents(paths), key=lambda r: str(r.get("eventTime")) if isinstance(r, dict) else "")
    for record in everything:
        try:
            engine.take(record)
        except Unreadable:
            continue
    cases = sorted((c for c in engine.cases.values() if c.points >= OPEN), key=lambda c: -c.points)
    if as_json:
        told = [facts(c, engine, [Done(step, "waiting", c.last, c.id) for step in plan(c, engine)]) for c in cases]
        print(
            json.dumps({"read": engine.read, "repeated": engine.repeated, "unreadable": engine.unreadable, "acts_at": CUT, "cases": told}, indent=2)
        )
        return 1 if cases else 0
    print(f"{engine.read} records read, {engine.repeated} repeated, {engine.unreadable} unreadable. {len(cases)} cases.\n")
    for case in cases:
        state = f"it takes {CUT} to act alone" if case.points < CUT else "nothing was done: these are old records"
        steps = [Done(step, "waiting", case.last, case.id, state) for step in plan(case, engine)]
        print(report(case, engine, steps))
    return 1 if cases else 0


def coverage(book: Book) -> str:
    lines = ["| Rule | What it notices | Points | ATT&CK |", "|---|---|---:|---|"]
    everything: list[Rule | Pattern] = [*book.rules.values(), *book.patterns.values()]
    for rule in sorted(everything, key=lambda r: (-r.points, r.name)):
        if not getattr(rule, "hidden", False):
            techniques = [t.removeprefix("attack.").upper() for t in rule.tags if t.startswith("attack.t")]
            links = ", ".join(f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)" for t in techniques)
            lines.append(f"| `{rule.name}` | {rule.title} | {rule.points} | {links} |")
    return "\n".join(lines) + "\n"


def main(args: list[str] | None = None) -> int:
    match sys.argv[1:] if args is None else args:
        case ["read", "--json", *paths] if paths:
            return _read([Path(p) for p in paths], as_json=True)
        case ["read", *paths] if paths:
            return _read([Path(p) for p in paths])
        case ["rules"]:
            print(coverage(load(RULES)), end="")
            return 0
        case ["watch"]:
            from .watch import main as watch

            return watch()
        case ["check", path]:
            lines = [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x]
            broken = check(lines)
            print(f"altered at line {broken}" if broken else f"{len(lines)} lines, untouched. The last seal is {lines[-1]['seal'] if lines else '-'}")
            return 1 if broken else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
