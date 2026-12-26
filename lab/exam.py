"""python -m lab.exam flaws_cloudtrail_logs.tar [how many files]

Records nobody here wrote and no rule was written from: three and a half years of flaws.cloud, an account left open on
purpose for people to practise, published by Scott Piper (https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/).
Nobody labelled them, so this doesn't measure how many attacks are missed. It measures whether anything in the real
world breaks the reader, how fast it goes, how much it remembers, and who would have been cut.
"""

from __future__ import annotations

import gzip
import json
import resource
import sys
import tarfile
import time
from collections import Counter
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

from firebreak.desk import RULES
from firebreak.engine import CUT, OPEN, Case, Engine
from firebreak.events import Unreadable
from firebreak.sigma import load

FILE, TOTAL = 1 << 30, 100  # what one file may unpack into, and how many files


def documents(path: Path, many: int) -> Iterator[list[Any]]:
    """Straight from the archive: nothing in it is ever written to disk."""
    with tarfile.open(path) as tar:
        names = sorted(m.name for m in tar.getmembers() if m.isfile() and m.name.endswith(".json.gz"))[: min(many, TOTAL)]
        for name in names:
            packed = tar.extractfile(name)
            assert packed is not None
            with gzip.open(packed) as file:
                body = file.read(FILE + 1)
            if len(body) > FILE:
                raise SystemExit(f"{name} unpacks into more than {FILE >> 20} MB")
            yield sorted(json.loads(body)["Records"], key=lambda r: str(r.get("eventTime")))


def _line(case: Case) -> str:
    who = Counter(d.event.who for d in case.first.values()).most_common(1)[0][0]
    return f"{case.start:%Y-%m-%d} {who.split(':', 5)[-1]} {case.points}: {', '.join(sorted(case.first))}"


def main(path: Path, many: int = TOTAL) -> dict[str, Any]:
    engine, spent = Engine(load(RULES)), 0.0
    told: dict[str, Case] = {}
    signs: Counter[str] = Counter()
    tidied = None
    for batch in documents(path, many):
        begun = time.perf_counter()
        for record in batch:
            try:
                found, case = engine.take(record)
            except Unreadable:
                continue
            signs.update({d.rule for d in found})
            if case is not None and case.points >= OPEN:
                told[case.id] = case
            if tidied is None or (case is not None and case.last - tidied > timedelta(hours=1)):
                tidied = case.last if case is not None else None
                if tidied is not None:
                    engine.forget(tidied)
        spent += time.perf_counter() - begun
        print(f"{engine.read:>9,} read, {len(told)} cases, {engine.read / spent:,.0f} a second", file=sys.stderr, flush=True)
    cuts = [_line(case) for case in told.values() if case.points >= CUT]
    return {
        "read": engine.read, "repeated": engine.repeated, "unreadable": engine.unreadable, "a second": round(engine.read / spent),
        "megabytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss >> 10, "a person would look": len(told),
        "it would cut": len(cuts), "of those, the root user": sum(c.split()[1] == "root" for c in cuts),
        "cuts": cuts, "signs": dict(signs.most_common()),
    }  # fmt: skip


if __name__ == "__main__":
    print(json.dumps(main(Path(sys.argv[1]), *map(int, sys.argv[2:3])), indent=1))
