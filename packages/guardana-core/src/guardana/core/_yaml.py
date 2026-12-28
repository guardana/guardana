"""Safely construct YAML, saying where a malformed value is without quoting its line."""

import re
import reprlib

import yaml

_UNCHECKED = (ArithmeticError, AttributeError, LookupError, TypeError, ValueError)
"""What PyYAML lets out of a document that holds a value it cannot convert."""

_QUOTED_NAME = re.compile(
    r"(found undefined alias|found duplicate anchor|found undefined tag handle"
    r"|could not determine a constructor for the tag) (?:'[^']*'|\"[^\"]*\")"
)
"""PyYAML's messages that quote a name, which an unquoted password starting so is read as."""

_YAML_TAGS = "tag:yaml.org,2002:"
"""The prefix of every tag YAML itself defines."""


class ScalarSafeLoader(yaml.SafeLoader):
    """Report every value that cannot be constructed through PyYAML's marked error type."""

    def construct_object(self, node: yaml.Node, deep: bool = False) -> object:
        """Construct a node, preserving source context when a conversion fails."""
        # A value under a tag nobody here defines, such as `!vault`, is one its author marked.
        shown = isinstance(node, yaml.ScalarNode) and node.tag.startswith(_YAML_TAGS)
        found = f": {reprlib.repr(node.value)}" if shown else ""
        try:
            value: object = super().construct_object(node, deep)
            if isinstance(value, int):
                # A binary, octal or hexadecimal integer can be longer than Python prints, and
                # every message that names it would fail.
                str(value)
        except yaml.constructor.ConstructorError as exc:
            exc.problem = f"{exc.problem}{found}"
            raise
        except _UNCHECKED as exc:
            problem = f"{exc}{found}"
            raise yaml.constructor.ConstructorError(None, None, problem, node.start_mark) from exc
        return value

    def construct_scalar(self, node: yaml.Node) -> str:
        """Return a scalar's text, refusing a mapping, which PyYAML reads by its `=` key."""
        if not isinstance(node, yaml.ScalarNode):
            problem = "expected a single value, but found a mapping or a sequence"
            raise yaml.constructor.ConstructorError(None, None, problem, node.start_mark)
        text: str = super().construct_scalar(node)
        return text


def load_yaml(text: str, loader_class: type[ScalarSafeLoader] = ScalarSafeLoader) -> object:
    """Read one safe YAML document, raising a YAML error for every document that is not one.

    The error says the line and column and never quotes the source line, nor the name of an
    alias, an anchor or a tag, which may be a credential no redactor has seen.
    """
    loader = loader_class(text)
    try:
        node = _composed(loader)
        return None if node is None else loader.construct_document(node)
    except yaml.MarkedYAMLError as exc:
        _drop_excerpt(exc)
        raise
    except RecursionError as exc:
        # PyYAML composes and constructs recursively, so nesting depth is bounded by the
        # interpreter's stack rather than by the reader; callers already refuse YAMLError.
        raise yaml.YAMLError("the document nests deeper than a YAML reader can follow") from exc
    except _UNCHECKED as exc:
        raise yaml.YAMLError(f"the document holds a value that cannot be read: {exc}") from exc
    finally:
        loader.dispose()


def _drop_excerpt(error: yaml.MarkedYAMLError) -> None:
    """Leave `error` its lines and columns, without the text PyYAML quotes beside them."""
    error.context, error.problem = (
        None if text is None else _QUOTED_NAME.sub(r"\1", text)
        for text in (error.context, error.problem)
    )
    for mark in (error.context_mark, error.problem_mark):
        if mark is not None:
            mark.buffer = None


def _composed(loader: ScalarSafeLoader) -> yaml.Node | None:
    """Return the document's root node, reporting a value PyYAML converts unchecked as it scans.

    That is an escape naming no character and a `%YAML` version too long to be a number.
    """
    try:
        return loader.get_single_node()
    except _UNCHECKED as exc:
        problem = f"found a value out of range: {exc}"
        raise yaml.MarkedYAMLError(problem=problem, problem_mark=loader.get_mark()) from exc
