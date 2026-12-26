"""The digest a SARIF or JUnit report carries of its own content.

`guardana scan DIR --output FILE` replaces the report an earlier scan left at `FILE`, and has to
tell it from one that a person or another tool wrote to since. A digest that still matches says
nothing was added. It is no signature: anyone can compute one.
"""

import hashlib
import json
from collections.abc import Mapping

_NAME = "guardanaContentDigest/v1"


def with_digest(log: Mapping[str, object]) -> dict[str, object]:
    """Return a SARIF log with the digest of what it holds in its property bag."""
    return {**log, "properties": {_NAME: _digest(_canonical(log))}}


def with_digest_comment(document: str) -> str:
    """Return an XML document with the digest of its text in a comment on a last line."""
    return f"{document}\n{_comment(document)}"


def is_unchanged_report(data: bytes) -> bool:
    """Whether `data` is a SARIF or JUnit report that holds what it did when it was written.

    White space around the values of a SARIF log and the line ends of a JUnit document may
    differ: Windows writes others, and a formatter loses nothing by changing them.
    """
    return _is_unchanged_log(data) or _is_unchanged_document(data)


def _is_unchanged_log(data: bytes) -> bool:
    try:
        log = json.loads(data, object_pairs_hook=_named_once)
        stated = log.pop("properties", None) if isinstance(log, dict) else None
        return stated is not None and stated == {_NAME: _digest(_canonical(log))}
    except (ValueError, RecursionError):
        return False


def _is_unchanged_document(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    document, _, last = text.replace("\r", "").rstrip("\n").rpartition("\n")
    return last == _comment(document)


def _named_once(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build an object, refusing one that gives a key twice: a parser shows only the last."""
    held = dict(pairs)
    if len(held) != len(pairs):
        raise ValueError("an object gives a key twice")
    return held


def _canonical(log: Mapping[str, object]) -> str:
    return json.dumps(log, sort_keys=True, separators=(",", ":"))


def _comment(document: str) -> str:
    text = document.replace("\r", "")
    return f"<!-- {_NAME} {_digest(text)} -->"


def _digest(text: str) -> str:
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"
