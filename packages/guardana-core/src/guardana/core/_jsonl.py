"""Reading one line of a JSONL document as the JSON object it must be."""

import json
import reprlib


class LineError(ValueError):
    """Why a line of a JSONL document is not one JSON object a reader can trust."""


class _RepeatedKeyError(ValueError):
    """A JSON object named one key twice."""


def parse_object(line: str) -> dict[str, object]:
    """Parse `line` into a JSON object; raise `LineError` for anything else.

    A repeated key is refused, since `json` would silently keep the last of its values.
    """
    try:
        parsed: object = json.loads(line, object_pairs_hook=_unique_keys)
    except _RepeatedKeyError as exc:
        raise LineError(f"the key {exc} appears twice on the line") from exc
    except RecursionError as exc:
        raise LineError("the line is nested too deeply to read") from exc
    except ValueError as exc:
        raise LineError(f"the line is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LineError("the line is not a JSON object")
    return parsed


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    parsed: dict[str, object] = {}
    for key, value in pairs:
        if key in parsed:
            raise _RepeatedKeyError(reprlib.repr(key))
        parsed[key] = value
    return parsed
