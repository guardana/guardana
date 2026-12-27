"""A value of a type its field never holds is refused, never read as an empty one.

Taken for an empty one it would turn a coverage gap into none, or a skipped rule into one that
ran. The published schemas say which types each field may hold. What a plugin or a caller of the
Python API supplies is recorded as stated: there such a value is kept as text or reads as unknown.
"""

import copy
import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import fields
from functools import cache
from pathlib import Path
from typing import Any

import _documents
import pytest
from guardana.core.manifest.identity import DeploymentRef
from guardana.core.report.load import ReportLoadError, report_from_dict
from guardana.core.report.run import REPORT_SCHEMA_VERSION
from guardana.core.report.serialize import run_to_dict

_SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"
_HISTORICAL = Path(__file__).parent / "historical"
_CHANNELS = ("findings", "unverified", "waived")
_VALUES: tuple[object, ...] = (7, 7.5, "x", [], {}, None, True)
_CONTAINERS = frozenset({"object", "array"})

_NOT_READ = (("$schema",), ("summary", "rules_skipped"))
"""The name of the contract, and the second list of skipped rules that schema 1 held."""

_UNKNOWN_WHEN_MISSTATED = {
    ("run", "source", "provider"),
    ("run", "source", "run_url"),
    *(("run", "deployment", field.name) for field in fields(DeploymentRef)),
    ("run", "execution", "concurrency"),
    *(("run", "rules", 0, key) for key in ("version", "origin", "declared_requests")),
    *(
        ("run", "usage", key)
        for key in (
            "requests",
            "input_tokens",
            "output_tokens",
            "requests_missing_token_counts",
            "estimated_cost",
        )
    ),
    *(
        ("assessments", 0, key)
        for key in ("passed", "value", "unit", "threshold", "confidence", "dataset")
    ),
}
"""The numbers, flags and labels a plugin or a caller supplies; none of them decides a gate."""

_KEPT_AS_TEXT = {
    ("run", "coverage", "shortfall", 0, "detail"),
    ("run", "result_summary", "rules_skipped", 0, "detail"),
    ("run", "result_summary", "rules_skipped", 0, "missing", 0),
    ("assessments", 0, "rule_id"),
    ("assessments", 0, "rationale"),
    *((channel, 0, "taxonomy", 0, "title") for channel in _CHANNELS),
    *((channel, 0, "evidence", "detail") for channel in _CHANNELS),
    *(
        (channel, 0, "verdict", key)
        for channel in _CHANNELS
        for key in ("rationale", "evaluator_id")
    ),
}
"""What a person reads; none of it is compared or counted."""

_TEXTS_BY_NAME = {
    ("run", "guardana", "distribution_versions"),
    ("run", "coverage", "protocols"),
    ("observations", 0, "attributes"),
}
"""The objects whose keys a plugin or the environment names and whose values are texts."""

_Place = tuple[str | int, ...]
_Node = dict[str, Any]


@cache
def _schema(version: int) -> _Node:
    path = _SCHEMAS / f"run-v{version}.schema.json"
    schema: _Node = json.loads(path.read_text(encoding="utf-8"))
    return schema


def _document() -> dict[str, Any]:
    return run_to_dict(_documents.scan_result(), _documents.run_manifest())


def _kinds(value: object) -> frozenset[str]:
    """The names JSON Schema has for the type of `value`."""
    if value is None:
        return frozenset({"null"})
    if isinstance(value, bool):
        return frozenset({"boolean"})
    names = {int: ("integer", "number"), float: ("number",), str: ("string",), list: ("array",)}
    return frozenset(names.get(type(value), ("object",)))


def _options(schema: _Node, node: _Node) -> Iterator[_Node]:
    """Every definition a value under `node` may follow."""
    if "$ref" in node:
        yield from _options(schema, schema["$defs"][node["$ref"].rsplit("/", 1)[1]])
        return
    yield node
    for option in (*node.get("anyOf", ()), *node.get("oneOf", ())):
        yield from _options(schema, option)


def _allowed(schema: _Node, node: _Node) -> frozenset[str]:
    """The JSON types a value under `node` may have."""
    kinds: set[str] = set()
    for option in _options(schema, node):
        stated = option.get("type", [])
        kinds.update([stated] if isinstance(stated, str) else stated)
        for value in (*option.get("enum", ()), *([option["const"]] if "const" in option else ())):
            kinds |= _kinds(value)
    return frozenset(kinds)


def _below(schema: _Node, node: _Node, key: str | int) -> _Node:
    """The definition of what lies under `key`."""
    for option in _options(schema, node):
        if isinstance(key, int) and "items" in option:
            items: _Node = option["items"]
            return items
        found = option.get("properties", {}).get(key, option.get("additionalProperties"))
        if isinstance(found, dict):
            return found
    raise LookupError(f"the schema says nothing of {key!r}")


def _places(
    schema: _Node, node: _Node, value: object, at: _Place = ()
) -> Iterator[tuple[_Place, frozenset[str]]]:
    """Every place of a document, one entry per list, and the types its schema allows there."""
    if at:
        yield at, _allowed(schema, node)
    children: dict[Any, object] = {}
    if isinstance(value, dict):
        children = value
    elif isinstance(value, list):
        children = dict(enumerate(value[:1]))
    for key, child in children.items():
        yield from _places(schema, _below(schema, node, key), child, (*at, key))


def _with(document: dict[str, Any], place: _Place, value: object) -> dict[str, Any]:
    changed = copy.deepcopy(document)
    holder: Any = changed
    for key in place[:-1]:
        holder = holder[key]
    holder[place[-1]] = value
    return changed


def _held(document: dict[str, Any], place: _Place) -> object:
    held: Any = document
    for key in place:
        held = held[key]
    return held


def _expected(place: _Place) -> str:
    if place in _UNKNOWN_WHEN_MISSTATED:
        return "unknown"
    return "text" if place in _KEPT_AS_TEXT or place[:-1] in _TEXTS_BY_NAME else "refused"


def _outcome(document: dict[str, Any], place: _Place, value: object) -> str:
    """What reading `document` with `value` at `place` makes of that value."""
    try:
        read = report_from_dict(_with(document, place, value), Path("run.json"))
    except ReportLoadError:
        return "refused"
    taken = _held(run_to_dict(read.result, read.manifest), place)
    if taken is None:
        return "unknown"
    return "text" if taken in (str(value), str(value or "")) else f"read as {taken!r}"


def test_a_value_of_a_type_its_field_never_holds_is_not_read_as_an_empty_one() -> None:
    schema, document = _schema(REPORT_SCHEMA_VERSION), _document()
    changes = [
        (place, value)
        for place, allowed in _places(schema, schema, document)
        for value in _VALUES
        if _kinds(value).isdisjoint(allowed) and place not in _NOT_READ
    ]

    outcomes = [(place, value, _outcome(document, place, value)) for place, value in changes]

    assert len(changes) > 1000, "the run holds too little for this to say anything"
    assert [seen for seen in outcomes if seen[2] != _expected(seen[0])] == []


_OLDER: dict[int, Callable[[dict[str, Any]], dict[str, Any]]] = {
    version: getattr(_documents, f"saved_run_at_v{version}")
    for version in range(7, REPORT_SCHEMA_VERSION)
}


def _lists_and_objects(document: dict[str, Any]) -> list[_Place]:
    """Every place of `document` that its schema lets hold nothing but a list or an object.

    No schema was published for the first saved runs, so there it is every one the document
    holds, but for a verdict, which a finding may lack.
    """
    version = document["schema_version"]
    if version == 1:
        held = _held_containers(document)
        return [place for place in held if place not in _NOT_READ and place[-1] != "verdict"]
    schema = _schema(version)
    return [
        place
        for place, allowed in _places(schema, schema, document)
        if allowed and allowed <= _CONTAINERS
    ]


def _held_containers(value: object, at: _Place = ()) -> Iterator[_Place]:
    """Every place of a document that holds a list or an object, one entry per list."""
    if at and isinstance(value, (dict, list)):
        yield at
    children = value.items() if isinstance(value, dict) else ()
    entries = enumerate(value[:1]) if isinstance(value, list) else ()
    for key, child in (*children, *entries):
        yield from _held_containers(child, (*at, key))


def _read_without(document: dict[str, Any], places: Iterable[_Place]) -> list[_Place]:
    """The places of `document` that may hold a number or null and still be read."""
    return [
        place for place in places for value in (7, None) if _is_read(_with(document, place, value))
    ]


def _is_read(document: dict[str, Any]) -> bool:
    try:
        report_from_dict(document, Path("run.json"))
    except ReportLoadError:
        return False
    return True


@pytest.mark.parametrize("version", _OLDER)
def test_an_older_run_without_the_list_or_object_its_schema_names_is_refused(version: int) -> None:
    document = _OLDER[version](_document())
    places = _lists_and_objects(document)

    assert len(places) > 20, "the run holds too little for this to say anything"
    assert _read_without(document, places) == []


@pytest.mark.parametrize(
    "path",
    sorted(_HISTORICAL.glob("*run/*.json")),
    ids=lambda path: f"{path.parent.name}-{path.stem}",
)
def test_a_run_a_release_wrote_is_refused_without_a_list_or_object_it_needs(path: Path) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))

    assert _is_read(document)
    assert _read_without(document, _lists_and_objects(document)) == []


def test_a_first_schema_run_that_skipped_something_other_than_a_rule_id_is_refused() -> None:
    document = json.loads((_HISTORICAL / "run/0.6.0.json").read_text(encoding="utf-8"))
    document["run"]["rules_skipped"] = [7]

    with pytest.raises(ReportLoadError, match="rules_skipped must be a list of strings"):
        report_from_dict(document, Path("run.json"))
