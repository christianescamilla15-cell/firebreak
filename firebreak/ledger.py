"""What was done, why, and who said so. Each line carries the fingerprint of the one before."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

START = "0" * 64
Line = dict[str, Any]


def _seal(line: Mapping[str, Any]) -> str:
    body = {k: v for k, v in line.items() if k != "seal"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class Ledger:
    """In memory. The ones that last say where a line is kept."""

    def __init__(self, lines: Iterable[Line] = (), whole: bool = True) -> None:
        self.lines = list(lines)
        if broken := check(self.lines, whole):
            raise ValueError(f"the ledger was altered at line {broken}: it won't be added to")

    def write(self, when: datetime, what: str, **body: Any) -> Line:
        last: Line = self.lines[-1] if self.lines else {"n": 0, "seal": START}
        said = {"n": last["n"] + 1, "time": when.isoformat(), "what": what, **body, "before": last["seal"]}
        line: Line = json.loads(json.dumps(said, default=str))
        line["seal"] = _seal(line)
        self._keep(line)  # before remembering it: what couldn't be written down didn't happen
        self.lines.append(line)
        return line

    def _keep(self, line: Line) -> None:
        pass

    def __iter__(self) -> Iterator[Line]:
        return iter(self.lines)


class FileLedger(Ledger):
    def __init__(self, path: Path) -> None:
        self.path = path
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        super().__init__(json.loads(x) for x in text.splitlines() if x)

    def _keep(self, line: Line) -> None:
        with self.path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(line, ensure_ascii=False) + "\n")


def check(lines: Iterable[Line], whole: bool = True) -> int:
    """The number of the first line that doesn't hold, or 0. It can't tell if the last ones are missing: keep the last
    seal somewhere else for that. With only the end of a ledger, it takes the first line's word for what came before."""
    n, before = 0, START
    for line in lines:
        if not whole:
            n, before, whole = int(line["n"]) - 1, line["before"], True
        n += 1
        if line.get("n") != n or line.get("before") != before or line.get("seal") != _seal(line):
            return n
        before = line["seal"]
    return 0
