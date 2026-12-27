"""A recipe's artifact directory never shows a green its run did not produce."""

import errno
import itertools
import json
import os
import sys
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from xml.etree.ElementTree import fromstring

import pytest
from guardana.cli import _artifact
from guardana.cli import recipe as recipe_cli
from guardana.cli._artifact import (
    ARTIFACT_SCHEMA_VERSION,
    MARKER,
    ArtifactIndexError,
    ArtifactRefusedError,
    claim,
    publish,
    read_index,
    with_notes,
)
from guardana.core.formats._stream import read_regular
from jsonschema import Draft202012Validator

_SCHEMA = Path(__file__).resolve().parents[3] / "schemas" / "artifact-v1.schema.json"


def test_a_claimed_directory_says_the_run_did_not_finish_in_every_file(tmp_path: Path) -> None:
    out = tmp_path / "artifact"

    claim(out, "support-bot")

    suite = fromstring((out / "junit.xml").read_text(encoding="utf-8"))  # noqa: S314 — our own output
    assert suite.get("errors") == "1"
    assert "has not finished" in (out / "report.txt").read_text(encoding="utf-8")
    assert json.loads((out / MARKER).read_text(encoding="utf-8"))["status"] == "incomplete"


def test_a_published_run_replaces_every_file_of_the_previous_one(tmp_path: Path) -> None:
    out = tmp_path / "artifact"
    publish(out, {"run.json": "{}", "run.exchanges.jsonl": "old"}, status="complete")
    claim(out, "support-bot")

    publish(out, {"run.json": '{"new": true}'}, status="complete")

    assert sorted(p.name for p in out.iterdir()) == [MARKER, "run.json"]
    assert [p.name for p in tmp_path.iterdir()] == ["artifact"]


def test_a_directory_guardana_did_not_write_is_refused_and_left_alone(tmp_path: Path) -> None:
    out = tmp_path / "artifact"
    out.mkdir()
    (out / "notes.md").write_text("mine", encoding="utf-8")

    with pytest.raises(ArtifactRefusedError, match="did not write"):
        claim(out, "support-bot")

    assert (out / "notes.md").read_text(encoding="utf-8") == "mine"


def test_a_symlinked_output_directory_is_refused(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "artifact").symlink_to(elsewhere)

    with pytest.raises(ArtifactRefusedError, match="plain directory"):
        claim(tmp_path / "artifact", "support-bot")


def test_the_index_matches_its_published_schema_and_names_the_version_it_writes(
    tmp_path: Path,
) -> None:
    out = tmp_path / "artifact"
    publish(out, {"run.json": "{}"}, status="complete")
    index = json.loads((out / MARKER).read_text(encoding="utf-8"))
    validator = Draft202012Validator(json.loads(_SCHEMA.read_text(encoding="utf-8")))

    assert index["schema_version"] == ARTIFACT_SCHEMA_VERSION
    assert list(validator.iter_errors(index)) == []
    for key in index:
        assert list(validator.iter_errors({k: v for k, v in index.items() if k != key})), key


def test_a_file_dropped_into_an_artifact_after_a_run_is_never_deleted(tmp_path: Path) -> None:
    out = tmp_path / "artifact"
    publish(out, {"run.json": "{}"}, status="complete")
    (out / "my-notes.md").write_text("mine", encoding="utf-8")

    with pytest.raises(ArtifactRefusedError, match=r"my-notes\.md"):
        claim(out, "support-bot")

    assert (out / "my-notes.md").read_text(encoding="utf-8") == "mine"


def test_a_directory_under_a_listed_name_is_never_deleted(tmp_path: Path) -> None:
    out = tmp_path / "artifact"
    publish(out, {"run.json": "{}"}, status="complete")
    (out / "run.json").unlink()
    (out / "run.json").mkdir()
    (out / "run.json" / "notes.md").write_text("mine", encoding="utf-8")

    with pytest.raises(ArtifactRefusedError, match=r"run\.json"):
        claim(out, "support-bot")

    assert (out / "run.json" / "notes.md").read_text(encoding="utf-8") == "mine"


def test_a_directory_a_run_left_unfinished_or_refused_is_replaced_by_the_next_run(
    tmp_path: Path,
) -> None:
    out = tmp_path / "artifact"

    claim(out, "support-bot")
    claim(out, "support-bot")
    publish(out, {"report.txt": "refused\n"}, status="refused")
    claim(out, "support-bot")

    assert json.loads((out / MARKER).read_text(encoding="utf-8"))["status"] == "incomplete"
    assert [entry.name for entry in tmp_path.iterdir()] == ["artifact"]


def test_what_is_put_into_the_directory_during_a_run_is_kept_beside_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "artifact"
    claim(out, "support-bot")
    (out / "notes.md").write_text("mine", encoding="utf-8")
    (out / "more").mkdir()

    publish(out, {"run.json": "{}"}, status="complete")

    assert sorted(entry.name for entry in out.iterdir()) == [MARKER, "run.json"]
    (kept,) = (entry for entry in tmp_path.iterdir() if entry != out)
    assert (kept / "notes.md").read_text(encoding="utf-8") == "mine"
    assert (kept / "more").is_dir()
    warning = capsys.readouterr().err
    assert f"{out} was replaced and what was in it is kept as {kept}" in warning
    assert "(more, notes.md)" in warning


@pytest.mark.parametrize("index", [None, b"{}"], ids=["no index", "an index no run writes"])
def test_another_directory_put_in_its_place_during_a_run_is_kept_beside_it(
    tmp_path: Path, index: bytes | None, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "artifact"
    claim(out, "support-bot")
    out.rename(tmp_path / "moved")
    out.mkdir()
    (out / "other.txt").write_text("mine", encoding="utf-8")
    if index is not None:
        (out / MARKER).write_bytes(index)

    publish(out, {"run.json": "{}"}, status="complete")

    (kept,) = (entry for entry in tmp_path.iterdir() if entry.name not in {"artifact", "moved"})
    assert (kept / "other.txt").read_text(encoding="utf-8") == "mine"
    assert f"kept as {kept}" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="needs links")
@pytest.mark.parametrize("dangling", [False, True], ids=["to a directory", "to nothing"])
def test_a_link_put_in_its_place_during_a_run_is_kept_and_its_target_untouched(
    tmp_path: Path, dangling: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    out, elsewhere = tmp_path / "artifact", tmp_path / "elsewhere"
    publish(elsewhere, {"run.json": "another run's"}, status="complete")
    out.symlink_to(tmp_path / "gone" if dangling else elsewhere)

    publish(out, {"run.json": "{}"}, status="complete")

    assert not out.is_symlink()
    assert (out / "run.json").read_text(encoding="utf-8") == "{}"
    assert (elsewhere / "run.json").read_text(encoding="utf-8") == "another run's"
    assert "kept as" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="needs links")
def test_a_listed_name_that_links_to_a_directory_goes_and_its_target_stays(tmp_path: Path) -> None:
    out, elsewhere = tmp_path / "artifact", tmp_path / "elsewhere"
    publish(out, {"run.json": "{}"}, status="complete")
    elsewhere.mkdir()
    (elsewhere / "notes.md").write_text("mine", encoding="utf-8")
    (out / "run.json").unlink()
    (out / "run.json").symlink_to(elsewhere)

    claim(out, "support-bot")

    assert not (out / "run.json").exists()
    assert (elsewhere / "notes.md").read_text(encoding="utf-8") == "mine"


@pytest.mark.skipif(sys.platform == "win32", reason="needs links")
def test_an_index_that_is_a_link_lets_no_run_replace_the_directory(tmp_path: Path) -> None:
    out, elsewhere = tmp_path / "artifact", tmp_path / "elsewhere"
    publish(elsewhere, {"report.txt": "another run's"}, status="complete")
    out.mkdir()
    (out / "report.txt").write_text("mine", encoding="utf-8")
    (out / MARKER).symlink_to(elsewhere / MARKER)

    with pytest.raises(ArtifactRefusedError, match="is a link, which no run writes"):
        claim(out, "support-bot")

    assert (out / "report.txt").read_text(encoding="utf-8") == "mine"


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot write past",
)
@pytest.mark.parametrize("earlier", [False, True], ids=["new", "holding an earlier run"])
def test_a_directory_that_cannot_be_written_is_refused_and_says_what_it_still_holds(
    tmp_path: Path, earlier: bool
) -> None:
    shut = tmp_path / "shut"
    shut.mkdir()
    if earlier:
        publish(shut / "artifact", {"junit.xml": "green"}, status="complete")
    shut.chmod(0o500)
    try:
        with pytest.raises(ArtifactRefusedError) as refused:
            claim(shut / "artifact", "support-bot")
    finally:
        shut.chmod(0o700)

    said = str(refused.value)
    assert said.startswith(f"could not write {shut / 'artifact'}: ")
    assert ("still holds an earlier run's files, not this run's" in said) is earlier


@pytest.mark.parametrize("failing", [1, 2], ids=["moving it away", "putting the new one there"])
def test_a_replacement_that_fails_leaves_the_directory_as_it_was_and_nothing_beside_it(
    tmp_path: Path, failing: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "artifact"
    publish(out, {"run.json": "earlier"}, status="complete")
    _fail_the_rename(monkeypatch, failing)

    with pytest.raises(ArtifactRefusedError, match="No space left") as refused:
        claim(out, "support-bot")

    assert "what was in" not in str(refused.value)
    assert (out / "run.json").read_text(encoding="utf-8") == "earlier"
    assert [entry.name for entry in tmp_path.iterdir()] == ["artifact"]


def test_a_run_whose_files_could_not_all_be_written_is_never_called_finished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "artifact"
    claim(out, "support-bot")
    write_bytes = Path.write_bytes

    def written_until_the_disk_is_full(self: Path, data: bytes) -> int:
        if self.name == "run.json":
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), str(self))
        return write_bytes(self, data)

    monkeypatch.setattr(Path, "write_bytes", written_until_the_disk_is_full)

    with pytest.raises(OSError, match="No space left") as failed:
        publish(out, {"junit.xml": "green", "run.json": "{}"}, status="complete")

    assert with_notes(failed.value) == str(failed.value)
    assert [entry.name for entry in tmp_path.iterdir()] == ["artifact"]
    assert json.loads((out / MARKER).read_text(encoding="utf-8"))["status"] == "incomplete"


def test_a_finished_run_that_cannot_be_put_in_place_is_kept_and_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "artifact"
    claim(out, "support-bot")
    _fail_the_rename(monkeypatch, 2)

    with pytest.raises(OSError, match="No space left") as failed:
        publish(out, {"run.json": "{}"}, status="complete")

    (kept,) = (entry for entry in tmp_path.iterdir() if entry != out)
    assert with_notes(failed.value).endswith(f"; the finished run is in {kept}")
    assert (kept / "run.json").read_text(encoding="utf-8") == "{}"
    assert json.loads((out / MARKER).read_text(encoding="utf-8"))["status"] == "incomplete"


def test_a_directory_that_cannot_be_put_back_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "artifact"
    publish(out, {"run.json": "earlier"}, status="complete")
    _fail_the_rename(monkeypatch, 2, 3)

    with pytest.raises(ArtifactRefusedError) as refused:
        claim(out, "support-bot")

    (moved,) = tmp_path.iterdir()
    assert f"what was in {out} is in {moved}, so the run did not start" in str(refused.value)
    assert (moved / "run.json").read_text(encoding="utf-8") == "earlier"


def test_a_file_that_takes_the_place_of_the_artifact_meanwhile_is_never_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "artifact"
    out.write_text("first", encoding="utf-8")
    rename = Path.rename

    def rename_too_late(self: Path, target: Path) -> Path:
        if target == out and ".old." not in self.name:
            out.write_text("second", encoding="utf-8")
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), str(self))
        return rename(self, target)

    monkeypatch.setattr(Path, "rename", rename_too_late)

    with pytest.raises(OSError, match="No space left") as failed:
        publish(out, {"run.json": "{}"}, status="complete")

    (moved,) = tmp_path.glob(".artifact.old.*")
    assert out.read_text(encoding="utf-8") == "second"
    assert moved.read_text(encoding="utf-8") == "first"
    assert f"what was in {out} is in {moved}" in with_notes(failed.value)


def test_old_files_that_cannot_be_deleted_are_named_and_the_run_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "artifact"
    claim(out, "support-bot")

    def unlink(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(1, "Operation not permitted", str(self))

    monkeypatch.setattr(Path, "unlink", unlink)

    publish(out, {"run.json": "{}"}, status="complete")

    (left,) = (entry for entry in tmp_path.iterdir() if entry != out)
    assert (out / "run.json").is_file()
    warning = capsys.readouterr().err
    assert f"{left}, which held what was in it, could not be removed: " in warning
    assert "kept as" not in warning


def test_a_file_that_appears_while_the_old_ones_are_deleted_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "artifact"
    claim(out, "support-bot")

    def read_then_write(directory: Path) -> list[str] | None:
        listed = read_index(directory)
        (directory / "late.md").write_text("mine", encoding="utf-8")
        return listed

    monkeypatch.setattr(_artifact, "read_index", read_then_write)

    publish(out, {"run.json": "{}"}, status="complete")

    (left,) = (entry for entry in tmp_path.iterdir() if entry != out)
    assert [entry.name for entry in left.iterdir()] == ["late.md"]
    assert f"{left}, which held what was in it, could not be removed: " in capsys.readouterr().err


def _fail_the_rename(monkeypatch: pytest.MonkeyPatch, *numbers: int) -> None:
    """Make the renames counted by `numbers`, from now on, fail as they do on a full disk."""
    rename, count = Path.rename, itertools.count(1)

    def counted(self: Path, target: Path) -> Path:
        if next(count) in numbers:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), str(self))
        return rename(self, target)

    monkeypatch.setattr(Path, "rename", counted)


def _index(**changes: object) -> bytes:
    index = {"schema_version": ARTIFACT_SCHEMA_VERSION, "status": "complete", "files": ["mine.md"]}
    return json.dumps({**index, **changes}).encode("utf-8")


_NOT_WRITTEN_BY_THIS_VERSION = {
    "a later version": _index(schema_version=2, files=["mine.md"], kept=[]),
    "a version in words": _index(schema_version="1"),
    "a fractional version": _index(schema_version=1.0),
    "a true version": _index(schema_version=True),
    "no version": b'{"status": "complete", "files": ["mine.md"]}',
    "an unknown status": _index(status="passed"),
    "a status that is a list": _index(status=["complete"]),
    "no status": b'{"schema_version": 1, "files": ["mine.md"]}',
    "no files": b'{"schema_version": 1, "status": "complete"}',
    "files in words": _index(files="mine.md"),
    "a number among the files": _index(files=["mine.md", 1]),
    "a path above": _index(files=["mine.md", "../mine.md"]),
    "a path below": _index(files=["mine.md", "a/b"]),
    "the directory above": _index(files=["mine.md", ".."]),
    "the directory itself": _index(files=["mine.md", "."]),
    "an empty name": _index(files=["mine.md", ""]),
    "a name twice": _index(files=["mine.md", "mine.md"]),
    "a name with a null character": _index(files=["mine.md", "a\0b"]),
    "a name no file system holds": _index(files=["mine.md", "\ud800"]),
    "a very long version": _index(schema_version="x" * 200_000),
    "a version nested deeply": b'{"schema_version": ' + b"[" * 900 + b"]" * 900 + b"}",
    "one key too many": _index(note="kept by hand"),
    "a list": b'["mine.md"]',
}


@pytest.mark.parametrize("name", _NOT_WRITTEN_BY_THIS_VERSION)
def test_an_index_no_run_of_this_version_writes_lets_no_run_replace_the_directory(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "artifact"
    out.mkdir()
    (out / "mine.md").write_text("mine", encoding="utf-8")
    (out / MARKER).write_bytes(_NOT_WRITTEN_BY_THIS_VERSION[name])
    before = {p.name: p.read_bytes() for p in out.iterdir()}

    with pytest.raises(ArtifactRefusedError, match=r"what a run wrote in .* is unknown"):
        claim(out, "support-bot")
    recipe_cli._mark_refused_in_place(out, "a reason", inputs=[], removes=lambda _name: True)

    assert {p.name: p.read_bytes() for p in out.iterdir()} == before
    warning = capsys.readouterr().err
    assert f"warning: could not mark {out} as refused: " in warning
    assert len(warning) < 2_000


_NOT_JSON = {
    "empty": b"",
    "cut short": b'{"schema_version": 1',
    "no text": b"\xff\xfe",
    "too deep": b"[" * 200_000,
    "a long number": b"1" * 5000,
}


@pytest.mark.parametrize("data", _NOT_JSON.values(), ids=_NOT_JSON)
def test_an_index_that_does_not_parse_lets_no_run_replace_the_directory(
    tmp_path: Path, data: bytes
) -> None:
    out = tmp_path / "artifact"
    out.mkdir()
    (out / MARKER).write_bytes(data)

    with pytest.raises(ArtifactRefusedError, match=r"what a run wrote in .* is unknown"):
        claim(out, "support-bot")

    assert (out / MARKER).read_bytes() == data


def test_an_index_over_the_bound_is_refused_without_reading_it_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "artifact"
    out.mkdir()
    bound = 1024 * 1024
    (out / MARKER).write_bytes(_index(files=[]).ljust(bound))
    claim(out, "support-bot")
    (out / MARKER).write_bytes(_index(files=["junit.xml", "report.txt"]).ljust(bound + 1))
    limits = []

    def read(path: Path, limit: int) -> bytes:
        limits.append(limit)
        return read_regular(path, limit)

    monkeypatch.setattr(_artifact, "read_regular", read)

    with pytest.raises(ArtifactRefusedError, match=f"is over {bound} bytes"):
        claim(out, "support-bot")

    assert limits == [bound]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_named_pipe_in_place_of_the_index_is_refused_without_waiting(tmp_path: Path) -> None:
    out = tmp_path / "artifact"
    out.mkdir()
    os.mkfifo(out / MARKER)

    with pytest.raises(ArtifactRefusedError, match="not a regular file"):
        claim(out, "support-bot")


@pytest.mark.skipif(os.sep != "/", reason="a backslash separates directories here")
def test_a_recipe_named_with_a_backslash_still_runs_twice(tmp_path: Path) -> None:
    out = tmp_path / "artifact"
    publish(out, {"team\\recipe.yaml": "x"}, status="complete")

    claim(out, "support-bot")

    assert not (out / "team\\recipe.yaml").exists()


_NAMES_OF_FILES = (
    "run.json",
    "team\\recipe.yaml",
    "c:recipe.yaml",
    ".hidden",
    "...",
    " ",
    "two\nlines",
    "ends with a line\n",
    "..\n",
    "za\u017c\u00f3\u0142\u0107.yaml",
    "\U0001f600.yaml",
    "not utf-8 \udc80\udcff",
)
_NAMES_OF_NO_FILE = (
    "",
    ".",
    "..",
    "/",
    "/run.json",
    "a/b",
    "a/",
    "./run.json",
    "../run.json",
    "a/\n",
    "a\0b",
    "\0",
)
_NAMES_OF_INVALID_UNICODE = ("\ud800", "a\udc7f", "\udd00b", "\udfff")
"""Refused by a run alone: many regular expression engines cannot spell a surrogate."""


@pytest.mark.skipif(os.sep != "/", reason="a backslash and a drive separate directories here")
@pytest.mark.parametrize(
    ("name", "accepted"),
    [(name, True) for name in _NAMES_OF_FILES] + [(name, False) for name in _NAMES_OF_NO_FILE],
    ids=ascii,
)
def test_the_published_schema_accepts_exactly_the_names_a_run_accepts(
    tmp_path: Path, name: str, accepted: bool
) -> None:
    index = {"schema_version": ARTIFACT_SCHEMA_VERSION, "status": "complete", "files": [name]}
    validator = Draft202012Validator(json.loads(_SCHEMA.read_text(encoding="utf-8")))

    assert _run_accepts(tmp_path, name) is accepted
    assert validator.is_valid(index) is accepted


@pytest.mark.parametrize("name", _NAMES_OF_INVALID_UNICODE, ids=ascii)
def test_a_run_refuses_a_name_that_is_no_valid_unicode(tmp_path: Path, name: str) -> None:
    assert not _run_accepts(tmp_path, name)


def _run_accepts(directory: Path, name: str) -> bool:
    index = {"schema_version": ARTIFACT_SCHEMA_VERSION, "status": "complete", "files": [name]}
    (directory / MARKER).write_text(json.dumps(index), encoding="utf-8")
    try:
        return read_index(directory) == [name]
    except ArtifactIndexError:
        return False


def test_a_file_named_like_another_of_the_run_never_takes_its_place(tmp_path: Path) -> None:
    out = tmp_path / "artifact"

    with pytest.raises(FileExistsError):
        publish(out, {"run.json": "{}", MARKER: "a recipe"}, status="complete")

    assert list(tmp_path.iterdir()) == []


_COMPOSED = "za\u017c\u00f3\u0142\u0107.yaml"
_DECOMPOSED = unicodedata.normalize("NFD", _COMPOSED)


@pytest.fixture
def decomposing_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    """List every name decomposed and open it by either form, as HFS+ does."""
    listed, status, unlink = Path.iterdir, Path.lstat, Path.unlink

    def stored(path: Path) -> Path:
        return path.with_name(unicodedata.normalize("NFC", path.name))

    def iterdir(self: Path) -> Iterator[Path]:
        for entry in listed(self):
            yield entry.with_name(unicodedata.normalize("NFD", entry.name))

    monkeypatch.setattr(Path, "iterdir", iterdir)
    monkeypatch.setattr(Path, "lstat", lambda self: status(stored(self)))
    monkeypatch.setattr(
        Path,
        "unlink",
        lambda self, missing_ok=False: unlink(stored(self), missing_ok=missing_ok),
    )


@pytest.mark.usefixtures("decomposing_disk")
def test_a_name_the_disk_stores_decomposed_is_the_one_the_run_wrote(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "artifact"
    publish(out, {_COMPOSED: "x", "run.json": "{}"}, status="complete")
    assert _DECOMPOSED in {entry.name for entry in out.iterdir()}

    claim(out, "support-bot")

    assert {entry.name for entry in out.iterdir()} == {MARKER, "junit.xml", "report.txt"}
    assert [entry.name for entry in tmp_path.iterdir()] == ["artifact"]
    assert capsys.readouterr().err == ""


@pytest.mark.usefixtures("decomposing_disk")
@pytest.mark.parametrize("removes", [True, False])
def test_marking_refused_keeps_the_index_whole_where_names_are_stored_decomposed(
    tmp_path: Path, removes: bool
) -> None:
    out = tmp_path / "artifact"
    publish(out, {_COMPOSED: "x", "run.json": "{}"}, status="complete")

    recipe_cli._mark_refused_in_place(out, "a reason", inputs=[], removes=lambda _name: removes)

    kept = [] if removes else ["run.json", _COMPOSED]
    assert read_index(out) == sorted(["junit.xml", "report.txt", *kept])
    claim(out, "support-bot")


def test_a_file_whose_name_only_looks_like_a_listed_one_is_never_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Most Linux disks keep the two forms apart, so the other one is somebody else's file."""
    out = tmp_path / "artifact"
    out.mkdir()
    (out / _DECOMPOSED).write_text("mine", encoding="utf-8")
    (out / MARKER).write_bytes(_index(files=[_COMPOSED]))
    status = Path.lstat

    def exact(self: Path) -> os.stat_result:
        if self.name not in os.listdir(self.parent):  # noqa: PTH208
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(self))
        return status(self)

    monkeypatch.setattr(Path, "lstat", exact)

    with pytest.raises(ArtifactRefusedError, match="did not write"):
        claim(out, "support-bot")
    recipe_cli._mark_refused_in_place(out, "a reason", inputs=[], removes=lambda _name: True)

    assert (out / _DECOMPOSED).read_text(encoding="utf-8") == "mine"
