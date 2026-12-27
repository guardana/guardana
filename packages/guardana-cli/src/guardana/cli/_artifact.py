"""The directory a recipe run leaves for a reviewer, which never shows a stale or partial green.

The directory is claimed with a placeholder before anything runs and replaced whole when
the run ends, so an interrupted run leaves "did not finish" behind and never last week's
`junit.xml`. A directory Guardana did not write is refused, never deleted.
"""

import contextlib
import json
import os
import reprlib
import shutil
import stat
import tempfile
import unicodedata
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path

from guardana.cli._paths import inspect_or_exit, is_directory, is_file, is_link, uninspected
from guardana.cli._stderr import say
from guardana.core.formats._stream import read_regular
from guardana.report.junit import unfinished_document

MARKER = "guardana-artifact.json"
"""Names the files a run wrote; its presence is what lets a later run replace the directory."""

ARTIFACT_SCHEMA_VERSION = 1

_KEYS = {"schema_version", "status", "files"}
_STATUSES = ("incomplete", "refused", "complete")
_MAX_INDEX_BYTES = 1024 * 1024


class ArtifactRefusedError(Exception):
    """The output directory exists and Guardana did not write it."""


class ArtifactIndexError(Exception):
    """A directory's index is not one this version writes, so nothing it lists is touched."""


def read_index(directory: Path) -> list[str] | None:
    """Return the file names the index in `directory` lists, or None when it has no index.

    Raises `ArtifactIndexError` for an index this version does not write: a link, of another
    version or status, listing anything but names of files in the directory, over 1 MiB, or no
    JSON. Raises `OSError` when what is there cannot be read as a regular file.
    """
    marker = directory / MARKER
    if is_link(marker):
        raise ArtifactIndexError(f"{marker} is a link, which no run writes")
    try:
        data = read_regular(marker, _MAX_INDEX_BYTES)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if len(data) > _MAX_INDEX_BYTES:
        raise ArtifactIndexError(f"{marker} is over {_MAX_INDEX_BYTES} bytes")
    try:
        index = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ArtifactIndexError(f"{marker} is not JSON") from exc
    version = index.get("schema_version") if isinstance(index, dict) else None
    if type(version) is not int or version != ARTIFACT_SCHEMA_VERSION:
        raise ArtifactIndexError(
            f"{marker} declares schema_version {reprlib.repr(version)}; this build reads "
            f"{ARTIFACT_SCHEMA_VERSION}"
        )
    files = index.get("files")
    if index.keys() != _KEYS or index["status"] not in _STATUSES or not _plain_names(files):
        raise ArtifactIndexError(
            f"{marker} is not an index a run writes: it needs `status`, one of "
            f"{', '.join(_STATUSES)}, and `files`, the names of files beside it, and nothing else"
        )
    return list(files)


def _plain_names(files: object) -> bool:
    """Whether `files` lists names of files directly in one directory, each of them once."""
    return (
        isinstance(files, list)
        and all(isinstance(name, str) and _a_plain_name(name) for name in files)
        and len(set(files)) == len(files)
    )


def _a_plain_name(name: str) -> bool:
    try:
        os.fsencode(name)
    except UnicodeEncodeError:
        return False
    return name not in {"", ".."} and "\0" not in name and Path(name).name == name


def is_one_name(directory: Path, name: str, other: str) -> bool:
    """Whether `name` and `other` are one name in `directory`, in the same Unicode form or not.

    Some disks open a file by every Unicode form of its name and others keep the forms
    apart, so the disk is asked. Another case is another name, on any disk.
    """
    if name == other:
        return True
    if unicodedata.normalize("NFC", name) != unicodedata.normalize("NFC", other):
        return False
    try:
        return os.path.samestat((directory / name).lstat(), (directory / other).lstat())
    except OSError:
        return False


def stored_names(
    directory: Path, listed: Iterable[str], entries: Collection[str]
) -> dict[str, str]:
    """Map each name in `listed` that is among the `entries` of `directory` to its spelling there.

    A disk may store a name in another Unicode form than a run wrote it in.
    """
    by_form = {unicodedata.normalize("NFC", entry): entry for entry in entries}
    stored: dict[str, str] = {}
    for name in listed:
        entry = name if name in entries else by_form.get(unicodedata.normalize("NFC", name))
        if entry is not None and is_one_name(directory, name, entry):
            stored[name] = entry
    return stored


def claim(directory: Path, recipe: str) -> None:
    """Put a placeholder in `directory` saying the run has not finished.

    Raises `ArtifactRefusedError` for a directory with files and no marker, a path that is not
    a plain directory, or one that cannot be written, and exits `3` for one that cannot be
    inspected.
    """
    found = inspect_or_exit(directory, "the run did not start", follow_links=False)
    if found is not None and not stat.S_ISDIR(found.st_mode):
        raise ArtifactRefusedError(f"{directory} is not a plain directory the run can replace")
    if found is not None:
        _refuse_foreign_files(directory)
    detail = f"recipe {recipe} started a run that has not finished; nothing here is a result"
    files = {
        "report.txt": f"{detail}\n",
        "junit.xml": unfinished_document("guardana.recipe", "the run did not finish", detail),
    }
    try:
        publish(directory, files, status="incomplete")
    except OSError as exc:
        earlier = f"; {directory} still holds an earlier run's files, not this run's"
        raise ArtifactRefusedError(
            f"could not write {directory}: {with_notes(exc)}, so the run did not start"
            f"{earlier if is_file(directory / MARKER) else ''}"
        ) from exc


def publish(directory: Path, files: Mapping[str, str], status: str) -> None:
    """Replace `directory` with exactly `files` and the marker, in one rename where possible.

    Raises `OSError` when it cannot, with what was in `directory` still there, and when the
    disk takes two of the names for one. Files a finished run wrote whole are then kept beside
    it, and a note on the error names where.
    """
    parent = directory.parent
    parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{directory.name}.", dir=parent))
    whole = False
    try:
        for name, text in files.items():
            # Bytes, so no platform translates line endings away from what a digest covers.
            (staging / name).touch(exist_ok=False)
            (staging / name).write_bytes(text.encode("utf-8", "backslashreplace"))
        marker = {
            "schema_version": ARTIFACT_SCHEMA_VERSION,
            "status": status,
            "files": sorted(files),
        }
        (staging / MARKER).touch(exist_ok=False)
        (staging / MARKER).write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
        whole = True
        retired = _swap_in(staging, directory)
    except OSError as exc:
        if whole and status == "complete":
            exc.add_note(f"the finished run is in {staging}")
        else:
            shutil.rmtree(staging, ignore_errors=True)
        raise
    if retired is not None:
        _drop(retired, directory)


def with_notes(error: OSError) -> str:
    """Return what `error` says, with the notes `publish` put on it."""
    return "; ".join([str(error), *getattr(error, "__notes__", ())])


def _swap_in(staging: Path, directory: Path) -> Path | None:
    """Rename `staging` to `directory` and return where what was there is now, if anything was."""
    if not os.path.lexists(directory):
        staging.rename(directory)
        return None
    retired = Path(tempfile.mkdtemp(prefix=f".{directory.name}.old.", dir=directory.parent))
    retired.rmdir()
    directory.rename(retired)
    try:
        staging.rename(directory)
    except OSError as exc:
        if not os.path.lexists(directory):
            with contextlib.suppress(OSError):
                retired.rename(directory)
        if os.path.lexists(retired):
            exc.add_note(f"what was in {directory} is in {retired}")
        raise
    return retired


def _drop(retired: Path, directory: Path) -> None:
    """Delete the files a run wrote in what was `directory`, or keep all of it and say where.

    A run takes minutes, and whatever somebody puts into the directory meanwhile is theirs, so
    files are deleted by the names the index lists and never as a tree.
    """
    try:
        written, foreign = _by_writer(retired)
    except (ArtifactIndexError, OSError) as exc:
        _warn_kept(retired, directory, str(exc))
        return
    if foreign:
        named = ", ".join(foreign[:5])
        _warn_kept(retired, directory, f"it holds files Guardana did not write ({named})")
        return
    try:
        for name in written:
            (retired / name).unlink()
        retired.rmdir()
    except OSError as exc:
        say(
            f"warning: {directory} was replaced and {retired}, which held what was in it, could "
            f"not be removed: {exc}"
        )


def _warn_kept(retired: Path, directory: Path, reason: str) -> None:
    """Say that what was in `directory` is in `retired`, and the `reason` it was not deleted."""
    say(f"warning: {directory} was replaced and what was in it is kept as {retired}: {reason}")


def _refuse_foreign_files(directory: Path) -> None:
    """Raise `ArtifactRefusedError` unless a run wrote everything in `directory`."""
    try:
        _, foreign = _by_writer(directory)
    except ArtifactIndexError as exc:
        raise ArtifactRefusedError(
            f"{exc}, so what a run wrote in {directory} is unknown; move the directory or name "
            f"another output.directory in the recipe"
        ) from exc
    except OSError as exc:
        unread = Path(exc.filename or directory / MARKER)
        raise ArtifactRefusedError(f"{uninspected(unread, exc)}, so the run did not start") from exc
    if foreign:
        raise ArtifactRefusedError(
            f"{directory} holds files Guardana did not write ({', '.join(foreign[:5])}); "
            f"move them or name another output.directory in the recipe"
        )


def _by_writer(directory: Path) -> tuple[list[str], list[str]]:
    """Name the files in `directory` a run wrote, then every other entry, which no run deletes.

    The others are what the directory's index does not list, and any subdirectory: a run
    writes files. Raises as `read_index` does when the directory or its index cannot be read,
    and for a link, since what it leads to is some other directory's.
    """
    if is_link(directory):
        raise ArtifactIndexError(f"{directory} is a link, which no run writes")
    folders = {
        entry.name: is_directory(entry) and not is_link(entry) for entry in directory.iterdir()
    }
    listed = read_index(directory) if folders else None
    indexed = (
        set()
        if listed is None
        else set(stored_names(directory, [MARKER, *listed], folders.keys()).values())
    )
    written = sorted(name for name, folder in folders.items() if name in indexed and not folder)
    return written, sorted(folders.keys() - set(written))
