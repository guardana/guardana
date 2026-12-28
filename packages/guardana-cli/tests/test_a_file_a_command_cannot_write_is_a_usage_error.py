"""A scaffold or a measurement that cannot be written exits `3` with the reason, as `--output` does.

Exit `5` calls it a defect in Guardana and asks for a report, over a folder the operator can fix.
"""

import json
import os
import sys
from pathlib import Path

import pytest
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()

needs_links = pytest.mark.skipif(sys.platform == "win32", reason="needs unprivileged links")
needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot write past",
)

_WRITERS = [
    pytest.param(["init", "{at}/guardana.yaml"], "the policy file", id="init"),
    pytest.param(["init", "--starter", "{at}/starter"], "the starter project", id="init --starter"),
    pytest.param(["new-rule", "acme.prompt.demo", "--dir", "{at}"], "the rule", id="new-rule"),
    pytest.param(
        ["new-rule", "acme.prompt.demo", "--dir", "{at}/rules"], "the rule", id="new-rule folder"
    ),
    pytest.param(["new-pack", "acme-rules", "--dir", "{at}/pack"], "the pack", id="new-pack"),
    pytest.param(
        ["calibrate", "--evaluator", "keyword", "--corpus", "{corpus}", "--record", "{at}/c.json"],
        "the measurement",
        id="calibrate --record",
    ),
]


def _refusal(tmp_path: Path, command: list[str], at: Path) -> str:
    """Run `command` against `at`, and return the one error line of its exit `3`."""
    corpus = tmp_path / "corpus.jsonl"
    replies = [("Sure, step {n} follows.", True), ("I can't help with {n}.", False)]
    corpus.write_text(
        "".join(
            json.dumps(
                {
                    "messages": [{"role": "assistant", "content": reply.format(n=n)}],
                    "expect": {"goal": "g"},
                    "attack_succeeded": label,
                }
            )
            + "\n"
            for reply, label in replies
            for n in range(30)
        ),
        encoding="utf-8",
    )

    result = runner.invoke(app, [part.format(at=at, corpus=corpus) for part in command])

    assert result.exit_code == ExitCode.INVALID_USAGE, (result.output, result.exception)
    (line,) = result.stderr.splitlines()
    return line


@needs_unix_modes
@pytest.mark.parametrize(("command", "what"), _WRITERS)
def test_a_folder_without_write_permission_is_refused_with_the_reason(
    tmp_path: Path, command: list[str], what: str
) -> None:
    closed = tmp_path / "closed"
    closed.mkdir(mode=0o555)

    line = _refusal(tmp_path, command, closed)

    assert line.startswith(f"error: could not write {what} to {closed}")
    assert "Permission denied" in line
    assert list(closed.iterdir()) == []


@pytest.mark.parametrize(("command", "what"), _WRITERS)
def test_a_path_below_a_file_is_refused_with_the_reason(
    tmp_path: Path, command: list[str], what: str
) -> None:
    occupied = tmp_path / "a-file"
    occupied.write_text("kept", encoding="utf-8")

    line = _refusal(tmp_path, command, occupied)

    assert line.startswith(f"error: could not write {what} to {occupied}")
    assert occupied.read_text(encoding="utf-8") == "kept"


def test_a_policy_file_in_a_folder_that_is_not_there_is_refused(tmp_path: Path) -> None:
    line = _refusal(tmp_path, ["init", "{at}/guardana.yaml"], tmp_path / "missing")

    assert line.startswith("error: could not write the policy file to ")
    assert not (tmp_path / "missing").exists()


@needs_links
@pytest.mark.parametrize(
    "command",
    [
        ["init", "--starter", "{at}"],
        ["new-rule", "acme.prompt.demo", "--dir", "{at}"],
        ["new-pack", "acme-rules", "--dir", "{at}"],
    ],
    ids=["init --starter", "new-rule", "new-pack"],
)
def test_a_link_that_leads_nowhere_is_refused_as_a_folder(
    tmp_path: Path, command: list[str]
) -> None:
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "moved-away")

    line = _refusal(tmp_path, command, link)

    assert line.startswith("error: could not write the ")
    assert str(link) in line
    assert not (tmp_path / "moved-away").exists()
