"""An input the filesystem will not resolve or inspect ends in a documented exit code.

A link that leads back to itself and a path inside a folder that may only be listed
are answered differently by different Python versions, so each is asked about once,
inside a `try`, and the answer is the same everywhere.
"""

import errno
import json
import os
import re
import sys
from pathlib import Path

import guardana.cli._endpoint as endpoint_module
import pytest
from guardana.cli._paths import is_directory
from guardana.cli._sidecar import same_file
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from guardana.core.report import load_report
from guardana.core.testing import RefusingTransport
from typer.testing import CliRunner

runner = CliRunner()

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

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


_CHAT = ["--url", "http://127.0.0.1:9", "--model", "m"]
_PAGE = "http://127.0.0.1:9/mcp"

_NAMED_PATHS: list[tuple[str, list[str], str]] = [
    ("scan t --rules", ["closed/r"], "closed/r"),
    ("scan t --format json --output", ["closed/r.json"], "closed/r.json"),
    ("scan t --write-baseline", ["closed/b.yaml"], "closed/b.yaml"),
    ("scan t --profile rules.yaml", [], "closed/r"),
    ("scan t --profile calibrations.yaml", [], "closed/r"),
    ("scan t --rules loop", [], "loop"),
    ("analyze-trace", ["closed/w"], "closed/w"),
    ("analyze-trace trace.jsonl --rules", ["closed/r"], "closed/r"),
    ("analyze-trace trace.jsonl --output", ["closed/r.json"], "closed/r.json"),
    ("analyze-trace trace.jsonl --write-trace", ["closed/t.jsonl"], "closed/t.jsonl"),
    ("trace inspect", ["closed/w"], "closed/w"),
    ("trace inspect trace.jsonl --rules", ["closed/r"], "closed/r"),
    ("baseline create", ["closed/w"], "closed/w"),
    ("baseline create t --output", ["closed/b.yaml"], "closed/b.yaml"),
    ("baseline create t --output new.yaml --profile rules.yaml", [], "closed/r"),
    ("baseline update closed/w --file baseline.yaml", [], "closed/w"),
    ("plan scan", ["closed/w"], "closed/w"),
    ("plan scan t --rules", ["closed/r"], "closed/r"),
    ("plan probe --rules closed/r", _CHAT, "closed/r"),
    ("plan grade recording.jsonl --rules", ["closed/r"], "closed/r"),
    ("grade recording.jsonl --rules", ["closed/r"], "closed/r"),
    ("grade recording.jsonl --format json --output", ["closed/r.json"], "closed/r.json"),
    ("probe --rules closed/r", _CHAT, "closed/r"),
    ("probe --format json --output closed/r.json", _CHAT, "closed/r.json"),
    ("probe --mcp-pin closed/r --mcp", [_PAGE], "closed/r"),
    ("probe --write-mcp-pin closed/pin --mcp", [_PAGE], "closed/pin"),
    ("monitor --max-cycles 1 --rules closed/r", _CHAT, "closed/r"),
    ("rules --rules", ["closed/r"], "closed/r"),
    ("rule test --rules", ["closed/r"], "closed/r"),
    ("rule test --write-corpus", ["closed/c.jsonl"], "closed/c.jsonl"),
    ("calibrate --evaluator keyword --record", ["closed/c.json"], "closed/c.json"),
    ("import-observations", ["closed/w"], "closed/w"),
    ("import-observations claims.json --output", ["closed/r.json"], "closed/r.json"),
    ("config validate --profile rules.yaml", [], "closed/r"),
    ("config validate --profile calibrations.yaml", [], "closed/r"),
    ("run migrate run.json --output", ["closed/r.json"], "closed/r.json"),
    ("pack lock", ["closed/lock.yaml"], "closed/lock.yaml"),
    ("init", ["closed/guardana.yaml"], "closed/guardana.yaml"),
    ("init --starter", ["closed/s"], "closed/s"),
    ("new-rule acme.a.b --dir", ["closed"], "closed/b.yaml"),
    ("new-pack acme-rules --dir", ["closed/p"], "closed/p"),
    (
        "case add closed/s.yaml --from recording.jsonl --expect {} --version 2 --accepted-file",
        ["w"],
        "closed/s.yaml",
    ),
    ("recipe run", ["recipe.yaml"], "closed/out"),
]


def _project_with_a_folder_that_may_only_be_listed(root: Path) -> Path:
    """Build every input the command lines name in `root`, and return the closed folder."""
    (root / "t").mkdir()
    (root / "t" / "readme.md").write_text("hi\n", encoding="utf-8")
    (root / "loop").symlink_to("loop")
    (root / "baseline.yaml").write_text("version: 3\nwaivers: []\n", encoding="utf-8")
    policy = "name: x\nrules:\n  include: ['guardana.*']\n"
    (root / "rules.yaml").write_text(f"{policy}  paths: [closed/r]\n", encoding="utf-8")
    (root / "calibrations.yaml").write_text(f"{policy}calibrations: [closed/r]\n", encoding="utf-8")
    (root / "policy.yaml").write_text(policy, encoding="utf-8")
    (root / "recipe.yaml").write_text(
        "schema_version: 1\nname: r\nprofile: policy.yaml\nsubject:\n  kind: application\n"
        "  recording: recording.jsonl\noutput:\n  directory: closed/out\n",
        encoding="utf-8",
    )
    header = {
        "guardana_trace": 3,
        "trace_id": "t-1",
        "producer": {"name": "acme", "version": "1"},
        "instrumented": ["messages"],
    }
    span = {"span_id": "s1", "kind": "model_call", "name": "ab"}
    (root / "trace.jsonl").write_text(
        f"{json.dumps(header)}\n{json.dumps(span)}\n", encoding="utf-8"
    )
    recording = {
        "guardana_recording": 3,
        "name": "bot",
        "version": "1",
        "verbatim": True,
        "rule": "acme.quality.answers",
    }
    exchange = {"input": "How do I reset it?", "reply": "Open Settings."}
    (root / "recording.jsonl").write_text(
        f"{json.dumps(recording)}\n{json.dumps(exchange)}\n", encoding="utf-8"
    )
    claims = {"guardana_observations": 1, "producer": {"name": "x"}, "observations": []}
    (root / "claims.json").write_text(json.dumps(claims), encoding="utf-8")
    saved = runner.invoke(
        app, ["scan", str(root / "t"), "--format", "json", "--output", str(root / "run.json")]
    )
    if saved.exit_code != ExitCode.OK:
        raise AssertionError(saved.output)
    return _folder_that_may_only_be_listed(root, "w", "r", "s.yaml")


@pytest.fixture
def endpoint(monkeypatch: pytest.MonkeyPatch) -> RefusingTransport:
    """Answer every chat request from memory."""
    transport = RefusingTransport()
    monkeypatch.setattr(endpoint_module, "transport_factory", lambda: transport)
    return transport


def _files_below(root: Path) -> dict[str, bytes | None]:
    return {
        str(path.relative_to(root)): path.read_bytes() if path.is_file() else None
        for path in sorted(root.rglob("*"))
    }


@needs_unix_modes
@pytest.mark.parametrize(
    ("command", "named"),
    [([*command.split(), *rest], named) for command, rest, named in _NAMED_PATHS],
    ids=[" ".join([command, *rest]) for command, rest, _ in _NAMED_PATHS],
)
def test_a_named_path_that_cannot_be_inspected_ends_the_command_before_it_does_anything(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    endpoint: RefusingTransport,
    command: list[str],
    named: str,
) -> None:
    closed = _project_with_a_folder_that_may_only_be_listed(tmp_path)
    monkeypatch.chdir(tmp_path)
    closed.chmod(0o755)
    before = _files_below(tmp_path)
    closed.chmod(0o444)

    try:
        result = runner.invoke(app, command)
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    said = " ".join(result.output.split())
    reason = os.strerror(errno.ELOOP if named == "loop" else errno.EACCES)
    assert f"{named} cannot be inspected ({reason}), so " in said
    assert result.stdout == ""
    assert endpoint.seen == []
    assert _files_below(tmp_path) == before


_CLOSED_LINK = "a link to closed/w"
_KEPT = "a saved run that kept its exchanges"

_MET_ON_THE_WAY: list[tuple[str, dict[str, str], str, ExitCode, str]] = [
    (
        "a recipe reads from its own artifact",
        {"recipe.yaml": "policy.yaml=closed/out/policy.yaml"},
        "recipe run recipe.yaml",
        ExitCode.INVALID_USAGE,
        "warning: could not mark closed/out as refused: ",
    ),
    (
        "an earlier artifact lists a link",
        {
            "recipe.yaml": "policy.yaml=out/policy.yaml;closed/out=out",
            "out/guardana-artifact.json": (
                'text:{"schema_version": 1, "status": "complete", "files": ["old.txt"]}'
            ),
            "out/old.txt": _CLOSED_LINK,
        },
        "recipe run recipe.yaml",
        ExitCode.INVALID_USAGE,
        "removed the earlier run's old.txt",
    ),
    (
        "a recipe cannot be read",
        {},
        "recipe run closed/r.yaml",
        ExitCode.INVALID_USAGE,
        "error: cannot read recipe closed/r.yaml: ",
    ),
    (
        "an artifact directory may only be listed",
        {"recipe.yaml": "closed/out=closed"},
        "recipe run recipe.yaml",
        ExitCode.INVALID_USAGE,
        "error: closed/guardana-artifact.json cannot be inspected (Permission denied), so the "
        "run did not start",
    ),
    (
        "an artifact directory is a link",
        {"recipe.yaml": "closed/out=linked", "linked": "a link to empty"},
        "recipe run recipe.yaml",
        ExitCode.INVALID_USAGE,
        "error: linked is not a plain directory the run can replace",
    ),
    (
        "a probe keeps its exchanges",
        {"new.exchanges.jsonl": _CLOSED_LINK},
        f"probe {' '.join(_CHAT)} --keep-exchanges --format json --output new.json",
        ExitCode.OK,
        "exchange(s) in new.exchanges.jsonl",
    ),
    (
        "a run is migrated",
        {"kept.json": _KEPT, "new.exchanges.jsonl": _CLOSED_LINK},
        "run migrate kept.json --output new.json",
        ExitCode.INVALID_USAGE,
        "error: new.exchanges.jsonl holds other exchanges than the ones kept.json records",
    ),
    (
        "a recording is graded",
        {"recording.exchanges.jsonl": "recording.jsonl", "recording.json": _CLOSED_LINK},
        "grade recording.exchanges.jsonl",
        ExitCode.INDETERMINATE,
        "",
    ),
    (
        "a rule path is missing beside the profile",
        {"sub/p.yaml": "rules.yaml"},
        "scan t --profile sub/p.yaml",
        ExitCode.INDETERMINATE,
        "could not load rule — sub/closed/r: ",
    ),
]


def _arrange(root: Path, name: str, what: str) -> None:
    """Put `what` at `name`: a link, a kept run, text, a file with edits, or a copy of one."""
    path = root / name
    path.parent.mkdir(exist_ok=True)
    if what.startswith("a link to "):
        target = root / what.removeprefix("a link to ")
        if target.name == "empty":
            target.mkdir()
        path.symlink_to(target)
    elif what == _KEPT:
        saved = ["--keep-exchanges", "--format", "json", "--output", str(path)]
        kept = runner.invoke(app, ["probe", *_CHAT, *saved])
        if kept.exit_code != ExitCode.OK:
            raise AssertionError(kept.output)
    elif what.startswith("text:"):
        path.write_text(what.removeprefix("text:"), encoding="utf-8")
    elif "=" in what:
        text = path.read_text(encoding="utf-8")
        for edit in what.split(";"):
            old, new = edit.split("=")
            text = text.replace(old, new)
        path.write_text(text, encoding="utf-8")
    else:
        path.write_bytes((root / what).read_bytes())


@needs_unix_modes
@pytest.mark.usefixtures("endpoint")
@pytest.mark.parametrize(
    ("arranged", "command", "outcome"),
    [(arranged, command, outcome) for _, arranged, command, *outcome in _MET_ON_THE_WAY],
    ids=[case[0] for case in _MET_ON_THE_WAY],
)
def test_a_path_met_on_the_way_that_cannot_be_inspected_ends_in_a_documented_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    arranged: dict[str, str],
    command: str,
    outcome: tuple[ExitCode, str],
) -> None:
    code, sentence = outcome
    closed = _project_with_a_folder_that_may_only_be_listed(tmp_path)
    monkeypatch.chdir(tmp_path)
    for name, what in arranged.items():
        _arrange(tmp_path, name, what)

    try:
        result = runner.invoke(app, command.split())
    finally:
        closed.chmod(0o755)

    assert result.exit_code == code, result.output
    assert sentence in " ".join(result.output.split())
    assert (closed / "w").read_text(encoding="utf-8") == "hi\n"


@pytest.mark.parametrize(
    ("command", "code", "sentence"),
    [
        ("scan t --rules gone", ExitCode.INDETERMINATE, "could not load rule — gone"),
        (
            "scan t --format json --output gone/r.json",
            ExitCode.INVALID_USAGE,
            "could not write the report to gone/r.json",
        ),
        (
            "scan t --write-baseline gone/b.yaml",
            ExitCode.INVALID_USAGE,
            "could not write the baseline to gone/b.yaml",
        ),
        (
            "analyze-trace gone",
            ExitCode.INVALID_USAGE,
            "gone does not exist, so there is no trace to analyse",
        ),
        (
            "baseline create gone",
            ExitCode.INVALID_USAGE,
            "gone does not exist, so there is nothing to scan",
        ),
        (
            "import-observations gone",
            ExitCode.INVALID_USAGE,
            "gone does not exist, so there is nothing to import",
        ),
        (
            "case add gone.yaml --from r --expect {} --version 2 --accepted-file a",
            ExitCode.INVALID_USAGE,
            "gone.yaml is not a YAML suite file",
        ),
    ],
)
def test_a_named_path_that_is_not_there_keeps_its_message_and_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    code: ExitCode,
    sentence: str,
) -> None:
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "readme.md").write_text("hi\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, command.split())

    assert result.exit_code == code, result.output
    said = " ".join(_ANSI.sub("", result.output).replace("│", " ").split())
    assert sentence in said
    assert "cannot be inspected" not in said


@needs_unix_modes
@pytest.mark.parametrize(
    "setting", ["rules.paths", "output.directory"], ids=["rules.paths", "a recipe's output"]
)
def test_a_directory_that_cannot_be_listed_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setting: str
) -> None:
    _project_with_a_folder_that_may_only_be_listed(tmp_path).chmod(0o755)
    shut = tmp_path / "shut"
    shut.mkdir()
    for name in ("rules.yaml", "recipe.yaml"):
        document = tmp_path / name
        text = document.read_text(encoding="utf-8")
        document.write_text(
            text.replace("closed/r", "shut").replace("closed/out", "shut"), encoding="utf-8"
        )
    monkeypatch.chdir(tmp_path)
    command = {
        "rules.paths": ["scan", "t", "--profile", "rules.yaml"],
        "output.directory": ["recipe", "run", "recipe.yaml"],
    }[setting]
    shut.chmod(0)

    try:
        result = runner.invoke(app, command)
    finally:
        shut.chmod(0o755)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "error: shut cannot be inspected" in " ".join(result.output.split())


@needs_unix_modes
def test_a_recipe_whose_profile_names_rules_nobody_can_inspect_marks_its_artifact_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed = _project_with_a_folder_that_may_only_be_listed(tmp_path)
    recipe = tmp_path / "recipe.yaml"
    text = recipe.read_text(encoding="utf-8")
    recipe.write_text(
        text.replace("policy.yaml", "rules.yaml").replace("closed/out", "out"), encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)

    try:
        result = runner.invoke(app, ["recipe", "run", "recipe.yaml"])
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "error: closed/r cannot be inspected" in " ".join(result.output.split())
    report = (tmp_path / "out" / "report.txt").read_text(encoding="utf-8")
    assert report.startswith("the run did not start")


@needs_unix_modes
def test_a_rule_directory_whose_entries_cannot_be_inspected_names_each_as_unloaded(
    tmp_path: Path,
) -> None:
    project = tmp_path / "t"
    project.mkdir()
    closed = _folder_that_may_only_be_listed(tmp_path, "a.yaml", "b.yml")

    try:
        result = runner.invoke(app, ["scan", str(project), "--rules", str(closed)])
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.INDETERMINATE, result.output
    said = "".join(result.output.split())
    assert f"couldnotloadrule—{closed / 'a.yaml'}" in said
    assert f"couldnotloadrule—{closed / 'b.yml'}" in said


@needs_unix_modes
def test_exchanges_beside_the_output_that_cannot_be_inspected_do_not_lose_the_report(
    tmp_path: Path,
) -> None:
    project = tmp_path / "t"
    project.mkdir()
    (project / "readme.md").write_text("hi\n", encoding="utf-8")
    closed = _folder_that_may_only_be_listed(tmp_path, "w")
    sidecar = tmp_path / "run.exchanges.jsonl"
    sidecar.symlink_to(closed / "w")
    output = tmp_path / "run.json"

    try:
        result = runner.invoke(
            app, ["scan", str(project), "--format", "json", "--output", str(output)]
        )
    finally:
        closed.chmod(0o755)

    assert result.exit_code == ExitCode.OK, result.output
    assert load_report(output).result.findings == ()
    assert sidecar.is_symlink()
    assert "warning: kept" in result.output


@needs_unix_modes
def test_kept_exchanges_that_cannot_be_inspected_are_refused_before_anything_is_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = Path.stat

    def unreadable_sidecar(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path.name == "run.exchanges.jsonl":
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return asked(path, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", unreadable_sidecar)
    output = tmp_path / "run.json"

    result = runner.invoke(
        app,
        ["probe", *_CHAT, "--keep-exchanges", "--format", "json", "--output", str(output)],
    )

    assert result.exit_code == ExitCode.INVALID_USAGE, result.output
    assert "so this run's exchanges cannot be kept there" in " ".join(result.output.split())
    assert not output.exists()


def _unreadable(link: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Make reading `link` itself fail, while opening it still reaches its target."""
    read = os.readlink

    def readlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> str:
        if Path(path).name == link.name:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return read(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "readlink", readlink)


@needs_links
@pytest.mark.parametrize(
    "extra", [[], ["--format", "json", "--output", "{out}"]], ids=["alone", "with --output"]
)
def test_an_ignore_file_link_that_cannot_be_read_is_indeterminate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    project = tmp_path / "t"
    project.mkdir()
    outside = tmp_path / "patterns"
    outside.write_text("*\n", encoding="utf-8")
    ignore = project / ".guardanaignore"
    ignore.symlink_to(outside)
    _unreadable(ignore, monkeypatch)
    out = tmp_path / "run.json"

    result = runner.invoke(app, ["scan", str(project), *(part.format(out=out) for part in extra)])

    assert result.exit_code == ExitCode.INDETERMINATE, result.output
    said = result.output if not extra else out.read_text(encoding="utf-8")
    assert "target cannot be inspected is not read" in " ".join(said.split())


@needs_links
def test_a_link_that_cannot_be_read_is_the_same_file_only_as_its_own_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "gone")
    _unreadable(link, monkeypatch)

    assert same_file(link, link)
    assert not same_file(link, tmp_path / "gone")
    assert not same_file(tmp_path / "missing", link)


@needs_links
@pytest.mark.parametrize("fault", ["looping", "unreadable"])
def test_an_ignored_model_link_that_cannot_be_followed_is_saved_relative_to_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    project = tmp_path / "t"
    project.mkdir()
    (project / "readme.md").write_text("hi\n", encoding="utf-8")
    (project / ".guardanaignore").write_text("*.pkl\n", encoding="utf-8")
    model = project / "m.pkl"
    model.symlink_to("m.pkl" if fault == "looping" else tmp_path / "outside.pkl")
    if fault == "unreadable":
        (tmp_path / "outside.pkl").write_bytes(b"cbuiltins\nprint\n(S'hi'\ntR.")
        _unreadable(model, monkeypatch)
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "run.json"

    result = runner.invoke(app, ["scan", str(project), "--format", "json", "--output", str(out)])

    assert result.exit_code == ExitCode.INDETERMINATE, result.output
    scope = json.loads(out.read_text(encoding="utf-8"))["scope"]
    assert [kept["path"] for kept in scope["kept_models"]] == ["t/m.pkl"]


_NULL_PATHS: list[tuple[str, str, str, ExitCode, str]] = [
    (
        "rules.paths",
        "rules.yaml",
        "scan t --profile rules.yaml --format json --output new.json",
        ExitCode.INDETERMINATE,
        "could not load rule — a\\x00b: ",
    ),
    (
        "a suite's dataset",
        "suite.yaml",
        "scan t --rules suite.yaml --format json --output new.json",
        ExitCode.INDETERMINATE,
        "dataset 'a\\x00b' cannot be inspected: ",
    ),
    (
        "output.directory",
        "recipe.yaml",
        "recipe run recipe.yaml",
        ExitCode.INVALID_USAGE,
        "error: recipe.yaml: output.directory 'a\\x00b' holds a null character",
    ),
    (
        "subject.recording",
        "recording.yaml",
        "recipe run recording.yaml",
        ExitCode.INVALID_USAGE,
        "error: recording.yaml: subject: `recording` 'a\\x00b' holds a null character",
    ),
    (
        "rules.paths of a recipe's profile",
        "nested.yaml",
        "recipe run nested.yaml",
        ExitCode.INVALID_USAGE,
        "could not load rule — a\\x00b: ",
    ),
]


@pytest.mark.parametrize(
    ("document", "command", "outcome"),
    [(document, command, outcome) for _, document, command, *outcome in _NULL_PATHS],
    ids=[case[0] for case in _NULL_PATHS],
)
def test_a_path_holding_a_null_character_ends_in_a_documented_exit_code_that_names_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    document: str,
    command: str,
    outcome: tuple[ExitCode, str],
) -> None:
    code, sentence = outcome
    recipe = (
        "schema_version: 1\nname: r\nprofile: policy.yaml\nsubject:\n  kind: application\n"
        "  recording: recording.jsonl\noutput:\n  directory: out\n"
    )
    policy = "name: x\nrules:\n  include: ['guardana.*']\n"
    null = '"a\\0b"'
    written = {
        "policy.yaml": policy,
        "rules.yaml": f"{policy}  paths: [{null}]\n",
        "suite.yaml": "id: acme.s\ntitle: s\nseverity: high\ntarget_kind: endpoint\n"
        f"evaluator: keyword\nrequires: [chat]\ndataset: {null}\nsuite: {{min_pass_rate: 1}}\n",
        "recipe.yaml": recipe.replace("directory: out", f"directory: {null}"),
        "recording.yaml": recipe.replace("recording.jsonl", null),
        "nested.yaml": recipe.replace("policy.yaml", "rules.yaml"),
    }
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "readme.md").write_text("hi\n", encoding="utf-8")
    for name in {document, "policy.yaml", "rules.yaml"}:
        (tmp_path / name).write_text(written[name], encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, command.split())

    assert result.exit_code == code, result.output
    assert sentence in " ".join(result.output.split())
