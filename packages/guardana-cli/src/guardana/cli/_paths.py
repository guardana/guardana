"""What is at a path an operator names, answered the same way on every Python version.

`Path.exists`, `is_dir` and `is_file` raise on some versions and answer False on others for
a path inside a folder that may be listed but not entered, so a command asks here instead.
"""

import os
from pathlib import Path

import typer
from guardana.cli._stderr import say
from guardana.cli.exit_codes import ExitCode


def uninspected(path: Path, error: OSError) -> str:
    """Say that `path` cannot be inspected and why, as the start of a sentence."""
    return f"{path} cannot be inspected ({error.strerror or error})"


def inspect_or_exit(
    path: Path, consequence: str, *, follow_links: bool = True
) -> os.stat_result | None:
    """Return the status of what is at `path`, or None when nothing is there.

    Exits `3` saying `so <consequence>` when that cannot be told: whether anything is there
    is then unknown, which is not the same as nothing being there.
    """
    try:
        return path.stat(follow_symlinks=follow_links)
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return None
    except OSError as exc:
        say(f"error: {uninspected(path, exc)}, so {consequence}")
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc


def refuse_an_uninspectable_destination(destination: Path | None, what: str) -> None:
    """Exit `3` when nothing can tell what is at the path a command will write `what` to.

    Called before the command does the work whose result it would write there.
    """
    if destination is not None:
        inspect_or_exit(destination, f"{what} cannot be written there")


def is_directory(path: Path) -> bool:
    """Whether `path` is a directory; False for a path that cannot be inspected."""
    return os.path.isdir(path)  # noqa: PTH112 — never raises


def is_file(path: Path) -> bool:
    """Whether `path` is a regular file; False for a path that cannot be inspected."""
    return os.path.isfile(path)  # noqa: PTH113 — never raises


def is_link(path: Path) -> bool:
    """Whether `path` is a symbolic link; False for a path that cannot be inspected."""
    return os.path.islink(path)  # noqa: PTH114 — never raises
