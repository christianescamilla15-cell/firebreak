"""python -m firebreak.alive    for the container: did it go round in the last three minutes?"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path


def alive(file: Path, seconds: float = 180) -> bool:
    return file.exists() and time.time() - file.stat().st_mtime < seconds


if __name__ == "__main__":
    sys.exit(not alive(Path(tempfile.gettempdir()) / "alive"))
