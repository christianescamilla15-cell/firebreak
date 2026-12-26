"""python -m lab [attack ...]    every race, and the honest days, to lab/results.json
python -m lab table [es]       what they say, for the README
python -m lab trail ATTACK     its records, as CloudTrail would have left them: something to give `firebreak read`"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .attacks import ATTACKS
from .people import STRANGE
from .race import ABOVE, INSIDE, KEY, OFF, PERSON, honest, run, trail

OUT = Path(__file__).parent / "results.json"
LATE = (60, 300)  # EventBridge usually takes seconds; reading the files in S3, minutes


WORDS = {
    "en": {
        "top": "| The attack | Nobody | Only the key | Firebreak | Noticed | Cut | What it got | With a person on call |",
        "secrets": "secrets", "objects": "files", "locked": "files locked", "copies": "disk shared", "machines": "machines",
        "of": "of", "same": "the same", "never": "never", "day": "| The honest day | Points | |",
        "cut": "cut", "asks": "asks a person", "nothing": "nothing",
    },
    "es": {
        "top": "| El ataque | Nadie | Sólo la clave | Firebreak | Lo nota | Corta | Qué se llevó | Con alguien de guardia |",
        "secrets": "secretos", "objects": "archivos", "locked": "archivos bloqueados", "copies": "disco compartido", "machines": "máquinas",
        "of": "de", "same": "lo mismo", "never": "nunca", "day": "| El día honesto | Puntos | |",
        "cut": "corta", "asks": "pregunta a una persona", "nothing": "nada",
        "eight_minutes": "Administrador en ocho minutos, por medio de una función",
        "grows_back": "Vuelve a entrar más rápido de lo que lo sacan",
        "role_after_role": "De rol en rol, para que ningún corte dure",
        "key_factory": "Una clave para cada quien",
        "lights_off": "Primero apaga la luz",
        "disk_given_away": "Un disco entregado a otra cuenta",
        "token_for_later": "Un pase que dura más que la clave",
        "door_from_outside": "Una puerta para otra cuenta",
        "mining": "Minería donde nadie mira",
        "ransom": "Archivos cerrados con una clave que nadie más tiene",
        "goes_for_firebreak": "Primero contra Firebreak",
        "slow_and_quiet": "Despacio, desde adentro y sin ruido",
        "terraform": "La infraestructura como código actualiza todo",
        "new_admin": "Entra a trabajar otro administrador",
        "hotel": "Alguien trabaja desde un hotel",
        "night_repair": "Algo se rompió a las tres de la mañana",
        "rotation": "Se cambian todas las claves el mismo día",
        "training": "El equipo de datos entrena un modelo",
        "partner": "Se comparte un disco con los auditores",
        "review": "Una revisión de seguridad, con sus herramientas, que nadie avisó",
        "supplier": "Un rol para un proveedor nuevo",
    },
}  # fmt: skip


def table(language: str = "en") -> str:
    kept, words = json.loads(OUT.read_text(encoding="utf-8")), WORDS[language]
    lines = [words["top"], "|---|---:|---:|---:|---:|---:|---|---|"]
    for name, attack in ATTACKS.items():
        rows = {r["how"]: r for r in kept[name] if r["delay"] == 5.0}
        us = rows[ABOVE]
        noticed, cut = _clock(us["detected"], words), _clock(us["cut"], words)
        got, helped = _got(us, rows[OFF], words), _got(rows[PERSON], rows[OFF], words)
        ways = " | ".join(str(rows[how]["ways_in"]) for how in (OFF, KEY))
        title, last = words.get(name, attack.title), words["same"] if helped == got else helped
        lines.append(f"| {title} | {ways} | **{us['ways_in']}** | {noticed} | {cut} | {got} | {last} |")
    lines += ["", words["day"], "|---|---:|---|"]
    for name, (title, _) in STRANGE.items():
        r = kept[name][0]
        what = words["cut" if r["cut"] else "asks" if r["detected"] is not None else "nothing"]
        lines.append(f"| {words.get(name, title)} | {r['points']} | {what} |")
    return "\n".join(lines) + "\n"


def _got(row: dict[str, Any], nobody: dict[str, Any], words: dict[str, str]) -> str:
    things = ("secrets", "objects", "locked", "copies", "machines")
    return ", ".join(f"{row[k]} {words['of']} {nobody[k]} {words[k]}" for k in things if nobody[k])


def _clock(seconds: float | None, words: dict[str, str]) -> str:
    return words["never"] if seconds is None else f"{int(seconds // 60)}:{int(seconds % 60):02d}"


def main(names: list[str]) -> None:
    if names[:1] == ["table"]:
        print(table(*names[1:]), end="")
        return
    if names[:1] == ["trail"]:
        json.dump({"Records": trail(ATTACKS[names[1]])}, sys.stdout, default=str)
        return
    kept = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    for name in names or [*ATTACKS, *STRANGE]:
        if name in ATTACKS:
            ways = [(OFF, 5.0), (KEY, 5.0), (INSIDE, 5.0), (ABOVE, 5.0), (PERSON, 5.0), *((ABOVE, float(x)) for x in LATE)]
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
