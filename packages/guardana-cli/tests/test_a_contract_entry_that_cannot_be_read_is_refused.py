"""A contract entry that cannot be read is refused by name, never left out of the run.

Every directory here also holds a contract whose invariant holds, so a run that left the
other entry out would exit `0` with that entry's invariants graded by nothing.
"""

import os
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from guardana.core.trace import (
    Dimension,
    EffectStatus,
    Provenance,
    SideEffect,
    SinkKind,
    Span,
    SpanKind,
    Trace,
    serialize_trace,
)
from typer.testing import CliRunner, Result

needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs os.mkfifo")
needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)

_HOLDS = """\
schema_version: 1
name: holds
assertions:
  - id: never-email
    type: forbidden_sink
    sinks: [email]
"""

_BREAKS = """\
schema_version: 1
name: breaks
assertions:
  - id: never-shell
    type: forbidden_sink
    sinks: [shell]
"""


def _trace(tmp_path: Path) -> Path:
    """Write a trace that ran a shell and sent no email."""
    shell = SideEffect(sink=SinkKind.SHELL, action="sh", status=EffectStatus.ATTEMPTED)
    trace = Trace(
        trace_id="t-1",
        spans=(Span(span_id="s1", kind=SpanKind.TOOL_EXECUTION, name="run", effects=(shell,)),),
        provenance=Provenance(producer="acme", source="a.jsonl", dialect="guardana"),
        instrumented=frozenset({Dimension.EFFECTS}),
    )
    path = tmp_path / "trace.jsonl"
    path.write_text(serialize_trace(trace), encoding="utf-8")
    return path


def _contracts(tmp_path: Path) -> Path:
    directory = tmp_path / "contracts"
    directory.mkdir()
    (directory / "holds.yaml").write_text(_HOLDS, encoding="utf-8")
    return directory


def _run(tmp_path: Path, contract: Path, *args: str) -> Result:
    command = ["analyze-trace", str(_trace(tmp_path)), "--contract", str(contract), *args]
    return CliRunner().invoke(app, command)


@contextmanager
def _mode(path: Path, mode: int) -> Iterator[None]:
    before = path.stat().st_mode
    path.chmod(mode)
    try:
        yield
    finally:
        path.chmod(before)


def _dangles(link: Path) -> None:
    link.symlink_to(link.parent.parent / "moved-away.yaml")


def _loops(link: Path) -> None:
    link.symlink_to(link)


def _links_to_a_directory(link: Path) -> None:
    elsewhere = link.parent.parent / "elsewhere"
    elsewhere.mkdir()
    link.symlink_to(elsewhere)


def _is_not_utf8(path: Path) -> None:
    path.write_bytes(_BREAKS.encode() + b"# \xff\n")


_UNREADABLE = pytest.mark.parametrize(
    "make",
    [_dangles, _loops, _links_to_a_directory, _is_not_utf8],
    ids=["dangling link", "looping link", "link to a directory", "not utf-8"],
)


def test_the_contract_beside_each_unreadable_entry_passes_by_itself(tmp_path: Path) -> None:
    result = _run(tmp_path, _contracts(tmp_path))

    assert result.exit_code == ExitCode.OK, result.output


@_UNREADABLE
def test_an_entry_that_cannot_be_read_is_refused_by_name(
    tmp_path: Path, make: Callable[[Path], None]
) -> None:
    contracts = _contracts(tmp_path)
    make(contracts / "bad.yaml")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "bad.yaml" in result.output
    assert "holds.yaml" not in result.output


@_UNREADABLE
@pytest.mark.parametrize("flag", ["--output", "--write-trace"])
def test_an_entry_that_cannot_be_read_is_refused_before_anything_is_written(
    tmp_path: Path, flag: str, make: Callable[[Path], None]
) -> None:
    contracts = _contracts(tmp_path)
    make(contracts / "bad.yaml")
    written = tmp_path / "written.json"

    result = _run(tmp_path, contracts, flag, str(written))

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "bad.yaml" in result.output
    assert not written.exists()


@needs_fifo
def test_a_fifo_named_as_a_contract_is_refused_without_waiting_for_a_writer(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    pipe = contracts / "pipe.yaml"
    os.mkfifo(pipe)
    results: list[Result] = []
    worker = threading.Thread(target=lambda: results.append(_run(tmp_path, contracts)), daemon=True)

    worker.start()
    worker.join(timeout=30)
    try:
        assert not worker.is_alive(), "loading the contracts waited on the FIFO"
    finally:
        if worker.is_alive():
            os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))

    (result,) = results
    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "pipe.yaml" in result.output


@needs_unix_modes
def test_a_subdirectory_that_cannot_be_listed_is_refused_by_name(tmp_path: Path) -> None:
    contracts = _contracts(tmp_path)
    closed = contracts / "closed"
    closed.mkdir()
    (closed / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")

    with _mode(closed, 0o000):
        result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert f"{closed} cannot be listed" in result.output


@needs_unix_modes
def test_a_directory_that_cannot_be_listed_is_not_called_empty(tmp_path: Path) -> None:
    contracts = _contracts(tmp_path)
    profile = tmp_path / "guardana.yaml"
    profile.write_text(f"name: t\ncontracts: ['{contracts}']\n", encoding="utf-8")
    command = ["analyze-trace", str(_trace(tmp_path)), "--profile", str(profile)]

    with _mode(contracts, 0o000):
        result = CliRunner().invoke(app, command)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert f"{contracts} cannot be listed" in result.output
    assert "contains no" not in result.output


@needs_unix_modes
@pytest.mark.parametrize("flag", [None, "--output", "--write-trace"])
@pytest.mark.parametrize("named", ["contracts", "contracts/holds.yaml"])
def test_a_contract_in_a_directory_that_cannot_be_entered_is_refused_by_name(
    tmp_path: Path, named: str, flag: str | None
) -> None:
    contracts = _contracts(tmp_path)
    args = [] if flag is None else [flag, str(tmp_path / "written.json")]

    with _mode(contracts, 0o444):
        result = _run(tmp_path, tmp_path / named, *args)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "holds.yaml" in result.output


def test_a_path_no_file_system_can_hold_is_refused(tmp_path: Path) -> None:
    profile = tmp_path / "guardana.yaml"
    profile.write_text('name: t\ncontracts: ["a\\0b.yaml"]\n', encoding="utf-8")

    result = CliRunner().invoke(app, ["config", "validate", "--profile", str(profile)])

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "does not exist" in result.output


def test_a_link_that_resolves_to_a_contract_that_breaks_still_fails(tmp_path: Path) -> None:
    contracts = _contracts(tmp_path)
    (tmp_path / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    (contracts / "linked.yaml").symlink_to(tmp_path / "breaks.yaml")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    assert "contract.breaks.never-shell" in result.output


def test_a_real_subdirectory_named_as_a_contract_is_walked_and_is_not_an_entry(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    (contracts / "nested.yaml").mkdir()
    (contracts / "nested.yaml" / "inner.yaml").write_text(_BREAKS, encoding="utf-8")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    assert "2 assertion(s) apply" in result.output
    assert "contract.breaks.never-shell" in result.output


def test_a_link_to_a_directory_the_walk_does_not_reach_is_refused_by_name(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    (contracts / "team").symlink_to(shared)

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"{contracts / 'team'} is a link to a directory and is not followed" in said


def test_a_linked_directory_that_is_also_named_is_read_and_is_not_a_problem(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    (contracts / "team").symlink_to(shared)

    result = _run(tmp_path, contracts, "--contract", str(shared))

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    assert "is not followed" not in result.output
    assert "2 assertion(s) apply" in result.output
    assert "contract.breaks.never-shell" in result.output


def _leads_nowhere(link: Path) -> None:
    link.symlink_to(link.parent / "not-mounted")


@pytest.mark.parametrize("make", [_leads_nowhere, _loops], ids=["dangling", "looping"])
def test_a_link_not_named_as_a_contract_that_cannot_be_followed_is_refused_by_name(
    tmp_path: Path, make: Callable[[Path], None]
) -> None:
    contracts = _contracts(tmp_path)
    make(contracts / "team")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"{contracts / 'team'} is a link that cannot be followed" in said


@needs_unix_modes
def test_a_link_into_a_directory_that_cannot_be_entered_is_refused_by_name(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    shared = tmp_path / "locked" / "shared"
    shared.mkdir(parents=True)
    (shared / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    (contracts / "team").symlink_to(shared)

    with _mode(tmp_path / "locked", 0o000):
        result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"{contracts / 'team'} is a link that cannot be followed" in said


@needs_unix_modes
def test_a_link_in_a_subdirectory_that_cannot_be_entered_is_refused_by_name(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    nested = contracts / "nested"
    nested.mkdir()
    (nested / "team").symlink_to(shared)

    with _mode(nested, 0o444):
        result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"{nested / 'team'} is a link that cannot be followed" in said


def test_a_link_to_a_file_that_is_not_named_as_a_contract_is_no_problem(tmp_path: Path) -> None:
    contracts = _contracts(tmp_path)
    (tmp_path / "notes.txt").write_text("not a contract\n", encoding="utf-8")
    (contracts / "README").symlink_to(tmp_path / "notes.txt")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.OK, result.output


@needs_fifo
def test_a_pipe_named_as_the_contract_itself_is_read(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    writer = threading.Thread(
        target=lambda: pipe.write_text(_BREAKS, encoding="utf-8"), daemon=True
    )
    results: list[Result] = []
    worker = threading.Thread(target=lambda: results.append(_run(tmp_path, pipe)), daemon=True)

    writer.start()
    worker.start()
    worker.join(timeout=30)
    try:
        assert not worker.is_alive(), "the contract was not read from the pipe"
    finally:
        if worker.is_alive():
            os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))

    (result,) = results
    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    assert "contract.breaks.never-shell" in result.output


def test_a_link_to_a_directory_the_walk_reaches_by_itself_is_not_a_problem(
    tmp_path: Path,
) -> None:
    contracts = tmp_path / "contracts"
    (contracts / "v3").mkdir(parents=True)
    (contracts / "v3" / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    (contracts / "latest").symlink_to("v3")
    (contracts / "here").symlink_to(".")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    assert "is not followed" not in result.output


def test_a_subdirectory_is_read_where_the_file_system_numbers_no_inodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contracts = _contracts(tmp_path)
    (contracts / "team").mkdir()
    (contracts / "team" / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    monkeypatch.setattr("guardana.cli._contracts._identity", lambda status: None)

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    assert "contract.breaks.never-shell" in result.output


def test_a_link_to_a_directory_is_refused_where_nothing_shows_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contracts = _contracts(tmp_path)
    (contracts / "v3").mkdir()
    (contracts / "v3" / "breaks.yaml").write_text(_BREAKS, encoding="utf-8")
    (contracts / "latest").symlink_to("v3")
    monkeypatch.setattr("guardana.cli._contracts._identity", lambda status: None)

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"{contracts / 'latest'} is a link to a directory and is not followed" in said


def test_every_unreadable_entry_is_named_in_one_run(tmp_path: Path) -> None:
    contracts = _contracts(tmp_path)
    nested = contracts / "nested"
    nested.mkdir()
    _dangles(contracts / "dangling.yaml")
    _links_to_a_directory(contracts / "folder.yml")
    _loops(nested / "looping.yaml")
    _is_not_utf8(nested / "bytes.yaml")

    result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    refused = [line for line in result.output.splitlines() if line.startswith("error: ")]
    assert len(refused) == 4, result.output
    for name in ("dangling.yaml", "folder.yml", "looping.yaml", "bytes.yaml"):
        assert any(name in line for line in refused), result.output


@needs_unix_modes
def test_a_bad_entry_is_still_named_beside_a_directory_that_cannot_be_listed(
    tmp_path: Path,
) -> None:
    contracts = _contracts(tmp_path)
    _dangles(contracts / "dangling.yaml")
    closed = contracts / "closed"
    closed.mkdir()

    with _mode(closed, 0o000):
        result = _run(tmp_path, contracts)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "dangling.yaml" in result.output
    assert f"{closed} cannot be listed" in result.output


@pytest.mark.parametrize(
    "command", [["config", "validate"], ["config", "explain"], ["doctor"]], ids=" ".join
)
def test_a_profile_naming_a_directory_with_an_unreadable_contract_is_refused(
    tmp_path: Path, command: list[str]
) -> None:
    contracts = _contracts(tmp_path)
    _dangles(contracts / "dangling.yaml")
    profile = tmp_path / "guardana.yaml"
    profile.write_text(f"name: t\ncontracts: ['{contracts}']\n", encoding="utf-8")

    result = CliRunner().invoke(app, [*command, "--profile", str(profile)])

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "dangling.yaml" in "".join(result.output.split())
