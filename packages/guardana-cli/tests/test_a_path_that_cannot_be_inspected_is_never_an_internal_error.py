"""An input the filesystem will not resolve or inspect ends in a documented exit code.

A link that leads back to itself and a path inside a folder that may only be listed
are answered differently by different Python versions, so each is asked about once,
inside a `try`, and the answer is the same everywhere.
"""

import os
import sys
from pathlib import Path

import pytest
from guardana.cli._sidecar import is_directory, same_file
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()

needs_links = pytest.mark.skipif(sys.platform == "win32", reason="needs unprivileged links")
needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)


def _project_with_a_looping_ignore_file(tmp_path: Path) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "readme.md").write_text("hi\n", encoding="utf-8")
    (project / ".guardanaignore").symlink_to(".guardanaignore")
    return project


def _folder_that_may_only_be_listed(tmp_path: Path, *names: str) -> Path:
    closed = tmp_path / "closed"
    closed.mkdir()
    for name in names:
        (closed / name).write_text("hi\n", encoding="utf-8")
    closed.chmod(0o444)
    return closed


@needs_links
def test_a_looping_ignore_file_is_indeterminate_with_an_output_as_without(tmp_path: Path) -> None:
    project = _project_with_a_looping_ignore_file(tmp_path)
    output = tmp_path / "run.json"

    without = runner.invoke(app, ["scan", str(project)])
    saved = runner.invoke(app, ["scan", str(project), "--format", "json", "--output", str(output)])

    assert without.exit_code == ExitCode.INDETERMINATE, without.output
    assert saved.exit_code == ExitCode.INDETERMINATE, saved.output
    assert output.is_file()


@needs_links
def test_a_looping_ignore_file_is_indeterminate_beside_a_written_baseline(tmp_path: Path) -> None:
    project = _project_with_a_looping_ignore_file(tmp_path)
    baseline = tmp_path / "guardana-baseline.yaml"

    result = runner.invoke(app, ["scan", str(project), "--write-baseline", str(baseline)])

    assert result.exit_code == ExitCode.INDETERMINATE, result.output
    assert not baseline.exists()


@needs_links
def test_an_output_that_is_the_looping_ignore_file_itself_is_refused(tmp_path: Path) -> None:
    project = _project_with_a_looping_ignore_file(tmp_path)
    looping = project / ".guardanaignore"

    result = runner.invoke(
        app, ["scan", str(project), "--format", "json", "--output", str(looping)]
    )

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "which this command reads" in " ".join(result.output.split())
    assert looping.is_symlink()


@needs_links
def test_a_link_that_loops_is_the_same_file_only_as_its_own_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    looping = tmp_path / "loop"
    looping.symlink_to("loop")
    (tmp_path / "other").write_text("x", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert same_file(looping, looping)
    assert same_file(Path("loop"), looping)
    assert not same_file(looping, tmp_path / "other")
    assert not same_file(tmp_path / "missing", looping)


@needs_unix_modes
@pytest.mark.parametrize(
    "extra",
    [[], ["--format", "json", "--output", "run.json"], ["--write-baseline", "baseline.yaml"]],
    ids=["alone", "with --output", "with --write-baseline"],
)
def test_a_scan_path_in_a_folder_that_may_only_be_listed_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    closed = _folder_that_may_only_be_listed(tmp_path, "w")
    monkeypatch.chdir(tmp_path)

    try:
        result = runner.invoke(app, ["scan", str(closed / "w"), *extra])
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"error: {closed / 'w'} cannot be inspected" in said
    assert "so nothing was scanned" in said
    assert sorted(path.name for path in tmp_path.iterdir()) == ["closed"]


def test_a_scan_path_that_is_not_there_is_still_said_not_to_exist(tmp_path: Path) -> None:
    missing = tmp_path / "typo"

    result = runner.invoke(app, ["scan", str(missing)])

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    assert f"error: {missing} does not exist, so there is nothing to scan" in said


def test_a_scan_path_below_a_file_is_said_not_to_exist(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path / "file" / "below")])

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "does not exist, so there is nothing to scan" in " ".join(result.output.split())


@needs_unix_modes
@pytest.mark.parametrize("flag", ["--baseline", "--profile"])
def test_an_input_in_a_folder_that_may_only_be_listed_is_refused_with_an_output_as_without(
    tmp_path: Path, flag: str
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "readme.md").write_text("hi\n", encoding="utf-8")
    closed = _folder_that_may_only_be_listed(tmp_path, "given.yaml")
    output = tmp_path / "run.json"
    arguments = ["scan", str(project), flag, str(closed / "given.yaml")]

    try:
        without = runner.invoke(app, arguments)
        saved = runner.invoke(app, [*arguments, "--format", "json", "--output", str(output)])
    finally:
        closed.chmod(0o755)

    assert without.exit_code == ExitCode.INVALID_USAGE, without.output
    assert saved.exit_code == ExitCode.INVALID_USAGE, saved.output
    assert "given.yaml" in saved.output
    assert not output.exists()


@needs_unix_modes
def test_a_profile_in_a_folder_that_may_only_be_listed_is_refused_beside_a_written_baseline(
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "readme.md").write_text("hi\n", encoding="utf-8")
    closed = _folder_that_may_only_be_listed(tmp_path, "given.yaml")
    baseline = tmp_path / "guardana-baseline.yaml"

    try:
        result = runner.invoke(
            app,
            [
                "scan",
                str(project),
                "--profile",
                str(closed / "given.yaml"),
                "--write-baseline",
                str(baseline),
            ],
        )
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "given.yaml" in result.output
    assert not baseline.exists()


_MCP = "https://93.184.215.14/mcp"


_SAVED = ["--format", "json", "--output", "{out}"]


@needs_unix_modes
@pytest.mark.parametrize(
    "command",
    [
        ["grade", "{closed}/given", *_SAVED],
        ["grade", "{open}", "--profile", "{closed}/given", *_SAVED],
        ["analyze-trace", "{open}", "--profile", "{closed}/given", *_SAVED],
        ["baseline", "create", "{project}", "--profile", "{closed}/given", "--output", "{out}"],
        ["probe", "--mcp", _MCP, "--profile", "{closed}/given", *_SAVED],
        ["probe", "--mcp", _MCP, "--profile", "{closed}/given", "--write-mcp-pin", "{out}"],
    ],
    ids=[
        "grade a recording",
        "grade with a profile",
        "analyze-trace with a profile",
        "baseline create with a profile",
        "probe with a profile",
        "probe writing a pin",
    ],
)
def test_every_command_refuses_an_input_in_a_folder_that_may_only_be_listed(
    tmp_path: Path, command: list[str]
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "readme.md").write_text("hi\n", encoding="utf-8")
    given = tmp_path / "open.jsonl"
    given.write_text("{}\n", encoding="utf-8")
    closed = _folder_that_may_only_be_listed(tmp_path, "given")
    out = tmp_path / "written"
    places = {"closed": str(closed), "open": str(given), "project": str(project), "out": str(out)}

    try:
        result = runner.invoke(app, [argument.format(**places) for argument in command])
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert f"{closed / 'given'}" in "".join(result.output.split())
    assert not out.exists()


@needs_links
def test_a_looping_ignore_file_is_indeterminate_when_a_baseline_is_created(tmp_path: Path) -> None:
    project = _project_with_a_looping_ignore_file(tmp_path)
    baseline = tmp_path / "guardana-baseline.yaml"

    result = runner.invoke(app, ["baseline", "create", str(project), "--output", str(baseline)])

    assert result.exit_code == ExitCode.INDETERMINATE, result.output


@needs_unix_modes
def test_a_path_that_cannot_be_inspected_is_not_called_a_directory(tmp_path: Path) -> None:
    closed = _folder_that_may_only_be_listed(tmp_path, "w")

    try:
        inside = is_directory(closed / "w")
        itself = is_directory(closed)
    finally:
        closed.chmod(0o755)

    assert not inside
    assert itself
