"""What a file holds reaches stderr as inert text on the line that names the file.

An escape sequence in a key can retitle or repaint the terminal, and a line break in one can
forge a second message; a document that does not parse is named by its line and column alone.
"""

import json
import re
from pathlib import Path

import pytest
from guardana.cli._stderr import one_line
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

_HOSTILE = '"\\e]0;retitled\\a\\nerror: forged": 1\n'
_BROKEN = 'name: x\napi_key: "sk-live-EXAMPLE" oops: [\n'
_PROBE = ["probe", "--url", "http://127.0.0.1:9", "--model", "m"]

_READERS = [
    pytest.param(["config", "validate", "--profile", "{file}"], id="profile"),
    pytest.param(["doctor", "--profile", "{file}"], id="doctor profile"),
    pytest.param(["scan", "{at}/project", "--baseline", "{file}"], id="baseline"),
    pytest.param(["pack", "validate", "{file}"], id="pack manifest"),
    pytest.param(["recipe", "lock", "{file}"], id="recipe"),
    pytest.param(["fixtures", "render", "{file}", "--out", "{at}/seeds"], id="fixtures"),
    pytest.param([*_PROBE, "--fixtures", "{file}"], id="probe --fixtures"),
    pytest.param([*_PROBE, "--adapter", "{file}"], id="probe --adapter"),
]


def _run(tmp_path: Path, command: list[str], text: str) -> tuple[int, str]:
    (tmp_path / "project").mkdir()
    file = tmp_path / "file.yaml"
    file.write_text(text, encoding="utf-8")
    result = runner.invoke(app, [part.format(at=tmp_path, file=file) for part in command])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code, result.stderr


@pytest.mark.parametrize("command", _READERS)
def test_a_key_with_an_escape_sequence_and_a_line_break_is_printed_escaped(
    tmp_path: Path, command: list[str]
) -> None:
    code, stderr = _run(tmp_path, command, _HOSTILE)

    assert code == ExitCode.INVALID_USAGE, stderr
    assert "retitled" in stderr
    assert "\x1b]" not in stderr
    assert "\x07" not in stderr
    assert not any(line.startswith("error: forged") for line in stderr.splitlines())


@pytest.mark.parametrize("command", _READERS)
def test_a_document_that_does_not_parse_is_named_by_line_and_column_without_its_text(
    tmp_path: Path, command: list[str]
) -> None:
    code, stderr = _run(tmp_path, command, _BROKEN)

    assert code == ExitCode.INVALID_USAGE, stderr
    flat = " ".join(_ANSI.sub("", stderr).replace("│", " ").split())
    assert "line 2, column 28" in flat
    assert "sk-live" not in stderr


@pytest.mark.parametrize("command", ["scan", "config validate", "doctor", "analyze-trace"])
def test_a_rule_and_a_contract_that_do_not_parse_never_show_their_text(
    tmp_path: Path, command: str
) -> None:
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "readme.md").write_text("hi\n", encoding="utf-8")
    (tmp_path / "trace.jsonl").write_text("{}\n", encoding="utf-8")
    for name in ("rule.yaml", "contract.yaml"):
        (tmp_path / name).write_text(_BROKEN, encoding="utf-8")
    profile = tmp_path / "guardana.yaml"
    profile.write_text(
        "name: t\nrules: {paths: [rule.yaml]}\ncontracts: [contract.yaml]\n", encoding="utf-8"
    )
    subject = {
        "scan": [str(tmp_path / "project"), "--format", "json"],
        "analyze-trace": [str(tmp_path / "trace.jsonl")],
    }

    result = runner.invoke(
        app, [*command.split(), *subject.get(command, []), "--profile", str(profile)]
    )

    assert "sk-live" not in result.output
    named = [line for line in result.output.splitlines() if "line 2, column 28" in line]
    assert any("rule.yaml" in line for line in named), result.output
    if command == "scan":
        assert "line 2, column 28" in json.loads(result.stdout)["errors"][0]["reason"]


def test_a_line_of_plain_text_is_printed_as_it_is() -> None:
    assert one_line("  • naïve — 名前  ✓") == "  • naïve — 名前  ✓"


def test_several_lines_become_one_and_controls_are_escaped() -> None:
    assert one_line("while parsing\n  in x, line 1\x1b[2J\n") == (
        "while parsing in x, line 1\\x1b[2J"
    )


def test_an_indented_message_keeps_its_indent_and_ends_without_an_escaped_break() -> None:
    assert one_line("  • would not run: a\n    b\n") == "  • would not run: a b"
    assert one_line("done\n") == "done"
    assert one_line("") == ""
