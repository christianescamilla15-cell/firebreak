"""python -m lab [attack ...]    every race, and the honest days, to lab/results.json"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

from .attacks import ATTACKS
from .people import STRANGE
from .race import ABOVE, INSIDE, KEY, OFF, honest, run

OUT = Path(__file__).parent / "results.json"
LATE = (60, 300)  # EventBridge usually takes seconds; reading the files in S3, minutes


def main(names: list[str]) -> None:
    kept = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    for name in names or [*ATTACKS, *STRANGE]:
        if name in ATTACKS:
            ways = [(OFF, 5.0), (KEY, 5.0), (INSIDE, 5.0), (ABOVE, 5.0), *((ABOVE, float(x)) for x in LATE)]
            results = [run(ATTACKS[name], how, delay) for how, delay in ways]
        else:
            results = [honest(name)]
        kept[name] = [asdict(r) for r in results]
        OUT.write_text(json.dumps(dict(sorted(kept.items())), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        for r in results:
            shown = {k: v for k, v in asdict(r).items() if k not in ("attack", "signs", "steps", "news")}
            print(name, *(f"{k}={v}" for k, v in shown.items()), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
