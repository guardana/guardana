"""A link that opens and cannot itself be read is never read through.

Nothing then says where its target is, so it could lie outside the scanned tree. The link
is recorded as unread on every Python version, whatever `os.path.realpath` answers for it.
"""

import errno
import os
import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import pytest
from guardana.core.calibration.store import RecordedCalibration, write_calibrations
from guardana.core.dataset import DatasetError, resolve_dataset_path
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.manifest.build import read_profile_calibrations
from guardana.core.profile import Policy, default_profile
from guardana.core.registry import Registry
from guardana.core.report.location import relativize
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget

_UNTOLD = "a symlink whose target cannot be inspected is not read"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs unprivileged links")


@pytest.fixture(
    params=[
        pytest.param(
            "mode",
            marks=pytest.mark.skipif(
                os.chmod not in os.supports_follow_symlinks,
                reason="a link has no mode of its own here",
            ),
        ),
        "failing readlink",
    ]
)
def unreadable(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Callable[[Path], None]:
    """Return a function that makes a link unreadable, its target still opening through it."""
    read = os.readlink
    closed: set[str] = set()

    def readlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> str:
        if Path(path).name in closed:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return read(path, dir_fd=dir_fd)

    def by_mode(link: Path) -> None:
        os.chmod(link, 0, follow_symlinks=False)  # noqa: PTH101 — `Path.chmod` follows links
        with pytest.raises(PermissionError):
            link.readlink()

    def by_failure(link: Path) -> None:
        closed.add(link.name)
        monkeypatch.setattr(os, "readlink", readlink)

    return by_mode if request.param == "mode" else by_failure


def _unread(target: ArtifactTarget) -> dict[str, str]:
    target.file_scope()
    return {unread.path.name: unread.reason for unread in target.unread_sources()}


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    return root


def _planted_pickle(at: Path) -> Path:
    at.write_bytes(b"cbuiltins\nprint\n(S'hi'\ntR.")
    return at


def test_an_ignore_file_link_that_cannot_be_read_adds_no_pattern_and_is_recorded(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("*.py\n", encoding="utf-8")
    root = _tree(tmp_path)
    link = root / ".guardanaignore"
    link.symlink_to(outside)
    unreadable(link)

    target = ArtifactTarget(root)
    result = Runner(Registry(), default_profile()).run(target)

    assert result.scope is not None
    assert result.scope.excludes == ()
    assert str(root / "app.py") in result.scope.files
    assert _UNTOLD in _unread(target)[".guardanaignore"]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def test_a_model_link_that_cannot_be_read_is_recorded_and_not_listed(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    outside = _planted_pickle(tmp_path / "outside.pkl")
    root = _tree(tmp_path)
    link = root / "model.pkl"
    link.symlink_to(outside)
    unreadable(link)

    target = ArtifactTarget(root)

    assert list(target.iter_files((".pkl",))) == []
    assert _UNTOLD in _unread(target)["model.pkl"]


def test_a_link_to_a_link_that_cannot_be_read_is_not_read_either(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    outside = _planted_pickle(tmp_path / "outside.pkl")
    root = _tree(tmp_path)
    inner = root / "inner"
    inner.symlink_to(outside)
    (root / "model.pkl").symlink_to(inner)
    unreadable(inner)

    target = ArtifactTarget(root)

    assert list(target.iter_files((".pkl",))) == []
    assert _UNTOLD in _unread(target)["model.pkl"]


@pytest.mark.parametrize("name", ["weights.bin", "weights", "weights.pkl"])
def test_an_ignored_link_that_cannot_be_read_is_recorded_without_opening_its_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unreadable: Callable[[Path], None],
    name: str,
) -> None:
    outside = _planted_pickle(tmp_path / "outside.pkl")
    root = _tree(tmp_path)
    (root / ".guardanaignore").write_text("*\n", encoding="utf-8")
    link = root / name
    link.symlink_to(outside)
    unreadable(link)
    opened: list[str] = []
    plain_open = Path.open

    def recording_open(path: Path, mode: str = "r") -> IO[Any]:
        opened.append(path.name)
        return plain_open(path, mode)

    monkeypatch.setattr(Path, "open", recording_open)
    target = ArtifactTarget(root)

    assert _UNTOLD in _unread(target)[name]
    assert name not in opened


def test_an_ignored_link_that_names_no_model_stays_ignored_when_it_cannot_be_read(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    root = _tree(tmp_path)
    (tmp_path / "notes").write_text("hi\n", encoding="utf-8")
    (root / ".guardanaignore").write_text("*.md\n", encoding="utf-8")
    link = root / "notes.md"
    link.symlink_to(tmp_path / "notes")
    unreadable(link)

    assert _unread(ArtifactTarget(root)) == {}


def test_a_link_that_can_be_read_to_a_file_inside_the_tree_is_still_listed(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    _planted_pickle(root / "weights.pkl")
    (root / "model.pkl").symlink_to("weights.pkl")

    target = ArtifactTarget(root)

    assert [path.name for path in target.iter_files((".pkl",))] == ["model.pkl", "weights.pkl"]
    assert _unread(target) == {}


def test_a_scanned_root_that_is_a_link_nobody_can_read_is_still_walked(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    root = _tree(tmp_path)
    link = tmp_path / "linked"
    link.symlink_to(root)
    unreadable(link)

    target = ArtifactTarget(link)

    assert [path.name for path in target.iter_files()] == ["app.py"]
    assert _unread(target) == {}


@pytest.mark.parametrize("named", ["d.jsonl", "link.jsonl"], ids=["the link", "a link to it"])
def test_a_dataset_link_that_cannot_be_read_is_refused(
    tmp_path: Path, unreadable: Callable[[Path], None], named: str
) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (tmp_path / "outside.jsonl").write_text("{}\n", encoding="utf-8")
    (rules / "d.jsonl").symlink_to(tmp_path / "outside.jsonl")
    (rules / "link.jsonl").symlink_to("d.jsonl")
    unreadable(rules / "d.jsonl")

    with pytest.raises(DatasetError, match=f"dataset '{named}' cannot be inspected: "):
        resolve_dataset_path(named, rules / "suite.yaml")


def test_a_link_that_cannot_be_read_is_named_relative_to_the_root(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    root = _tree(tmp_path)
    link = root / "model.pkl"
    link.symlink_to(tmp_path / "outside.pkl")
    unreadable(link)

    assert relativize(str(link), root) == "model.pkl"
    assert relativize(f"{link / 'below'}:3", root) == "model.pkl/below:3"


def test_a_calibration_file_behind_a_link_that_cannot_be_read_is_still_read(
    tmp_path: Path, unreadable: Callable[[Path], None]
) -> None:
    stored = tmp_path / "stored.json"
    write_calibrations(
        stored,
        {
            "keyword": RecordedCalibration(
                evaluator="keyword",
                dataset_digest="sha256:abc",
                measured_at=datetime(2026, 1, 1, tzinfo=UTC),
                brier=0.1,
                ece=0.1,
                samples=20,
            )
        },
    )
    link = tmp_path / "cal.json"
    link.symlink_to(stored)
    unreadable(link)

    read = read_profile_calibrations(replace(default_profile(), calibration_paths=(str(link),)))

    assert read.problems == ()
    assert list(read.measured) == ["keyword"]
