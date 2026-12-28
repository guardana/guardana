"""Every line a command prints on stderr, made safe for a terminal in one place.

A message quotes file names, keys and exceptions the operator did not write. Printed raw,
an escape sequence in one can repaint the terminal and a line break can forge a line.
"""

from collections.abc import Iterable

import typer
from guardana.report._text import printable


def one_line(text: str) -> str:
    """Return `text` on one line, its indent kept, with every control character escaped."""
    first, *rest = text.splitlines() or [""]
    if rest:
        first = " ".join([first.rstrip(), *(line.strip() for line in rest)])
    return printable(first)


def say(message: str) -> None:
    """Print `message` on stderr as one line, whatever the text it quotes holds."""
    typer.echo(one_line(message), err=True)


def say_lines(messages: Iterable[str]) -> None:
    """Print each of `messages` on stderr as a line of its own."""
    for message in messages:
        say(message)
