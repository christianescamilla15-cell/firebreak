"""Rules in Sigma, the format detection teams already share (https://sigmahq.io).

Only the part of the standard these rules use. Anything else makes the rule fail to load, by name: a rule that is quietly
half understood would look like protection and not be any.
"""

from __future__ import annotations

import ipaddress
import operator
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

Test = Callable[[Mapping[str, Any]], bool]
POINTS = {"informational": 0, "low": 10, "medium": 25, "high": 50, "critical": 100}


class BadRule(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Rule:
    """Looks at one event."""

    name: str
    title: str
    level: str
    tags: tuple[str, ...]
    test: Test
    why: str
    hidden: bool = False  # only feeds a pattern: it says nothing by itself
    calls: frozenset[str] | None = None  # the names of the calls it is about, in lower case, when that is plain to see

    @property
    def points(self) -> int:
        return POINTS[self.level]


@dataclass(frozen=True, slots=True)
class Pattern:
    """Looks at several events of the same caller (Sigma's correlations, plus `new_value`)."""

    name: str
    title: str
    level: str
    tags: tuple[str, ...]
    why: str
    type: str
    rules: tuple[str, ...]
    group: tuple[str, ...]
    span: timedelta
    least: int = 1
    field: str = ""

    @property
    def points(self) -> int:
        return POINTS[self.level]


@dataclass(slots=True)
class Book:
    rules: dict[str, Rule] = field(default_factory=dict)
    patterns: dict[str, Pattern] = field(default_factory=dict)
    _about: dict[str, list[Rule]] = field(default_factory=dict)

    def match(self, raw: Mapping[str, Any]) -> list[Rule]:
        """The rules that hold for a record, in the order they were written."""
        if not self._about:
            named = {call for rule in self.rules.values() for call in rule.calls or ()}
            for call in (*named, ""):
                self._about[call] = [r for r in self.rules.values() if r.calls is None or call in r.calls]
        return [r for r in self._about.get(str(raw.get("eventName")).lower(), self._about[""]) if r.test(raw)]


# --- Values ---------------------------------------------------------------------------------------------------------------


def values(raw: Any, path: str) -> list[Any]:
    nodes = [raw]
    for part in path.split("."):
        found: list[Any] = []
        for node in nodes:
            if isinstance(node, Mapping) and part in node:
                value = node[part]
                found.extend(value if isinstance(value, list) else [value])
        nodes = found
    return nodes


def _wild(text: str) -> re.Pattern[str]:
    pieces = re.split(r"(\\\*|\\\?|\*|\?)", text)
    out = "".join({"*": ".*", "?": ".", r"\*": r"\*", r"\?": r"\?"}.get(p, re.escape(p)) for p in pieces)
    return re.compile(out, re.IGNORECASE | re.DOTALL)


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _matcher(modifier: str, wanted: Any, where: str) -> Callable[[Any], bool]:
    if modifier in ("gt", "gte", "lt", "lte"):
        limit = float(wanted)
        compare: Callable[[float, float], bool] = getattr(operator, {"gte": "ge", "lte": "le"}.get(modifier, modifier))

        def number(value: Any) -> bool:
            try:
                return compare(float(value), limit)
            except (TypeError, ValueError):
                return False

        return number
    if modifier == "cidr":
        net = ipaddress.ip_network(wanted)

        def inside(value: Any) -> bool:
            try:
                return ipaddress.ip_address(value) in net
            except ValueError:
                return False

        return inside
    if modifier == "re":
        expression = re.compile(wanted)
        return lambda value: expression.search(_as_text(value)) is not None
    if wanted is None:
        return lambda value: value is None
    text = _as_text(wanted)
    shape = {"": "{}", "contains": "*{}*", "startswith": "{}*", "endswith": "*{}"}.get(modifier)
    if shape is None:
        raise BadRule(f"{where}: this reader doesn't know the modifier «{modifier}»")
    expression = _wild(shape.replace("{}", text))
    return lambda value: value is not None and expression.fullmatch(_as_text(value)) is not None


def _field(spec: str, wanted: Any, where: str) -> Test:
    path, *modifiers = spec.split("|")
    every = "all" in modifiers
    modifiers = [m for m in modifiers if m != "all"]
    if len(modifiers) > 1:
        raise BadRule(f"{where}: one modifier per field, not {modifiers}")
    modifier = modifiers[0] if modifiers else ""
    if modifier == "exists":
        return lambda raw: bool(values(raw, path)) is bool(wanted)
    tests = [_matcher(modifier, w, where) for w in (wanted if isinstance(wanted, list) else [wanted])]
    if wanted is None:
        return lambda raw: all(v is None for v in values(raw, path))
    combine = all if every else any
    return lambda raw: (lambda found: combine(any(t(v) for v in found) for t in tests))(values(raw, path))


def _selection(body: Any, where: str) -> Test:
    if isinstance(body, list):
        options = [_selection(one, where) for one in body]
        return lambda raw: any(t(raw) for t in options)
    if not isinstance(body, Mapping) or not body:
        raise BadRule(f"{where}: a selection is a map of fields, or a list of them")
    tests = [_field(str(k), v, where) for k, v in body.items()]
    return lambda raw: all(t(raw) for t in tests)


# --- Conditions: «selection and not 1 of filter_*» -----------------------------------------------------------------------


def _condition(text: str, parts: Mapping[str, Test], where: str) -> Test:
    words: list[str] = re.findall(r"\(|\)|[^\s()]+", text)
    at = 0

    def peek() -> str:
        return words[at].lower() if at < len(words) else ""

    def take() -> str:
        nonlocal at
        if at >= len(words):
            raise BadRule(f"{where}: the condition ends too soon")
        at += 1
        return words[at - 1]

    def either() -> Test:
        options = [both()]
        while peek() == "or":
            take()
            options.append(both())
        return options[0] if len(options) == 1 else lambda raw: any(t(raw) for t in options)

    def both() -> Test:
        needs = [one()]
        while peek() == "and":
            take()
            needs.append(one())
        return needs[0] if len(needs) == 1 else lambda raw: all(t(raw) for t in needs)

    def one() -> Test:
        word = take()
        if word.lower() == "not":
            inner = one()
            return lambda raw: not inner(raw)
        if word == "(":
            inner = either()
            if take() != ")":
                raise BadRule(f"{where}: a parenthesis is never closed")
            return inner
        if word.lower() in ("1", "all") and peek() == "of":
            take()
            name = take()
            chosen = [t for n, t in parts.items() if name == "them" or _wild(name).fullmatch(n)]
            if not chosen:
                raise BadRule(f"{where}: nothing is called «{name}»")
            combine = any if word == "1" else all
            return lambda raw: combine(t(raw) for t in chosen)
        if word not in parts:
            raise BadRule(f"{where}: nothing is called «{word}»")
        return parts[word]

    test = either()
    if at != len(words):
        raise BadRule(f"{where}: don't know what to do with «{words[at]}»")
    return test


# --- Loading --------------------------------------------------------------------------------------------------------------

_SPAN = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
_TYPES = {"event_count", "value_count", "temporal", "temporal_ordered", "new_value"}


def _span(text: Any, where: str) -> timedelta:
    found = re.fullmatch(r"(\d+)([smhd])", str(text))
    if not found:
        raise BadRule(f"{where}: «{text}» is not a length of time")
    return timedelta(**{_SPAN[found[2]]: int(found[1])})


def _pattern(doc: Mapping[str, Any], common: dict[str, Any], where: str) -> Pattern:
    body = doc["correlation"]
    kind = body.get("type")
    if kind not in _TYPES:
        raise BadRule(f"{where}: unknown correlation «{kind}»")
    rules = tuple(body.get("rules") or ())
    condition = body.get("condition") or {}
    unknown = set(condition) - {"gte", "field"}
    if unknown:
        raise BadRule(f"{where}: this reader only knows «gte» and «field» in a condition, not {sorted(unknown)}")
    if kind in ("value_count", "new_value") and not condition.get("field"):
        raise BadRule(f"{where}: {kind} needs a field")
    if not rules or not body.get("group-by"):
        raise BadRule(f"{where}: a correlation needs rules and group-by")
    return Pattern(
        **common, type=kind, rules=rules, group=tuple(body["group-by"]), span=_span(body.get("timespan"), where),
        least=int(condition.get("gte", len(rules) if kind.startswith("temporal") else 1)), field=condition.get("field", ""),
    )  # fmt: skip


def _calls(condition: str, detection: Mapping[str, Any]) -> frozenset[str] | None:
    """The only calls a rule could ever be about, or None if that isn't plain to see. It saves asking every rule about
    every record."""
    needs = re.split(r"\s+and\s+", condition.strip(), flags=re.IGNORECASE)
    for body in (detection.get(name) for name in needs):  # with an «or» or a parenthesis, no piece is a name
        said = body.get("eventName") if isinstance(body, Mapping) else None
        names = said if isinstance(said, list) else [said]
        if said and not any(set("*?") & set(str(n)) for n in names):
            return frozenset(str(n).lower() for n in names)
    return None


def read(text: str, where: str, book: Book) -> None:
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, Mapping):
            raise BadRule(f"{where}: not a rule")
        name = doc.get("name")
        level = doc.get("level", "informational")
        if not name or not doc.get("title") or level not in POINTS:
            raise BadRule(f"{where}: a rule needs a name, a title and a level Sigma knows")
        if name in book.rules or name in book.patterns:
            raise BadRule(f"{where}: two rules are called «{name}»")
        common = {
            "name": name, "title": doc["title"], "level": level, "tags": tuple(doc.get("tags") or ()),
            "why": " ".join(str(doc.get("description", "")).split()),
        }  # fmt: skip
        if "correlation" in doc:
            book.patterns[name] = _pattern(doc, common, f"{where} ({name})")
            continue
        detection = dict(doc.get("detection") or {})
        condition = detection.pop("condition", None)
        if not isinstance(condition, str) or not detection:
            raise BadRule(f"{where} ({name}): a rule needs a detection with a condition")
        parts = {n: _selection(b, f"{where} ({name})") for n, b in detection.items()}
        test = _condition(condition, parts, f"{where} ({name})")
        book.rules[name] = Rule(**common, test=test, hidden=bool(doc.get("hidden")), calls=_calls(condition, detection))


def load(folder: Path) -> Book:
    book = Book()
    files = sorted(folder.glob("*.yml"))
    if not files:
        raise BadRule(f"{folder}: there are no rules here, so nothing would ever be noticed")
    for file in files:
        read(file.read_text(encoding="utf-8"), file.name, book)
    for pattern in book.patterns.values():
        missing = [r for r in pattern.rules if r not in book.rules]
        if missing:
            raise BadRule(f"{pattern.name}: refers to rules that don't exist: {missing}")
    return book
