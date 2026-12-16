"""A target's `.guardanaignore` is read only where the walk reads a file, and never past a bound."""

import os
import sys
from pathlib import Path

import pytest
from guardana.core.formats._stream import read_regular
from guardana.core.profile import default_profile
from guardana.core.registry import Registry
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.core.target import artifact as artifact_module
from guardana.core.target.scope import ExcludePattern, ExcludeSource

_SENTINEL = "outside-the-root-line-7f3a"

needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs os.mkfifo")
needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n")
    return root


def _unread(target: ArtifactTarget) -> dict[str, str]:
    target.file_scope()
    return {unread.path.name: unread.reason for unread in target.unread_sources()}


def test_an_ignore_file_linked_outside_the_root_adds_no_pattern_and_is_recorded(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text(f"{_SENTINEL}\n*.py\n")
    root = _repo(tmp_path)
    (root / ".guardanaignore").symlink_to(outside)

    target = ArtifactTarget(root)
    result = Runner(Registry(), default_profile()).run(target)

    assert result.scope is not None
    assert result.scope.excludes == ()
    assert _SENTINEL not in repr(result)
    assert "outside the scanned path" in _unread(target)[".guardanaignore"]
    assert any(
        error.stage == "read" and ".guardanaignore" in error.reason for error in result.errors
    )


def test_an_ignore_file_linked_inside_the_root_is_applied(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "patterns.txt").write_text("*.log\n")
    (root / ".guardanaignore").symlink_to(root / "patterns.txt")

    target = ArtifactTarget(root)

    assert target.file_scope().excludes == (
        ExcludePattern("*.log", ExcludeSource.IGNORE_FILE, str(root / ".guardanaignore")),
    )
    assert ".guardanaignore" not in _unread(target)


def test_a_broken_ignore_file_link_adds_no_pattern_and_is_recorded(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".guardanaignore").symlink_to(tmp_path / "gone.txt")

    target = ArtifactTarget(root)

    assert target.file_scope().excludes == ()
    assert "does not exist" in _unread(target)[".guardanaignore"]


@needs_fifo
def test_a_fifo_named_as_the_ignore_file_is_refused_without_waiting_for_a_writer(
    tmp_path: Path,
) -> None:
    root = _repo(tmp_path)
    os.mkfifo(root / ".guardanaignore")

    target = ArtifactTarget(root)

    assert target.file_scope().excludes == ()
    assert "not a regular file" in _unread(target)[".guardanaignore"]


def test_a_directory_named_as_the_ignore_file_adds_no_pattern_and_is_recorded(
    tmp_path: Path,
) -> None:
    root = _repo(tmp_path)
    (root / ".guardanaignore").mkdir()

    target = ArtifactTarget(root)

    assert target.file_scope().excludes == ()
    assert "cannot be read" in _unread(target)[".guardanaignore"]


def test_an_ignore_file_over_the_bound_is_refused_after_reading_one_byte_past_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(artifact_module, "IGNORE_FILE_MAX_BYTES", 64)
    read_lengths: list[int] = []

    def counting(path: Path, limit: int) -> bytes:
        data = read_regular(path, limit)
        read_lengths.append(len(data))
        return data

    monkeypatch.setattr(artifact_module, "read_regular", counting)
    root = _repo(tmp_path)
    (root / ".guardanaignore").write_text("*.log\n" * 100_000)

    target = ArtifactTarget(root)

    assert read_lengths == [65]
    assert target.file_scope().excludes == ()
    assert "larger than 64 bytes" in _unread(target)[".guardanaignore"]


def test_an_ignore_file_at_the_bound_is_applied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(artifact_module, "IGNORE_FILE_MAX_BYTES", 12)
    root = _repo(tmp_path)
    (root / ".guardanaignore").write_bytes(b"*.log\n*.tmp\n")

    target = ArtifactTarget(root)

    ignore = str(root / ".guardanaignore")
    assert target.file_scope().excludes == (
        ExcludePattern("*.log", ExcludeSource.IGNORE_FILE, ignore),
        ExcludePattern("*.tmp", ExcludeSource.IGNORE_FILE, ignore),
    )
    assert ".guardanaignore" not in _unread(target)


def test_an_ignore_file_that_is_not_utf8_adds_no_pattern_and_is_recorded(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".guardanaignore").write_bytes(b"*.log\n\xff\xfe\n")

    target = ArtifactTarget(root)

    assert target.file_scope().excludes == ()
    assert "not UTF-8" in _unread(target)[".guardanaignore"]


@needs_unix_modes
def test_an_ignore_file_that_cannot_be_opened_adds_no_pattern_and_is_recorded(
    tmp_path: Path,
) -> None:
    root = _repo(tmp_path)
    ignore = root / ".guardanaignore"
    ignore.write_text("*.log\n")
    ignore.chmod(0)
    try:
        target = ArtifactTarget(root)

        assert target.file_scope().excludes == ()
        assert "cannot be read" in _unread(target)[".guardanaignore"]
    finally:
        ignore.chmod(0o600)


def test_no_ignore_file_is_an_empty_policy_and_nothing_unread(tmp_path: Path) -> None:
    root = _repo(tmp_path)

    target = ArtifactTarget(root)

    assert target.file_scope().excludes == ()
    assert _unread(target) == {}
