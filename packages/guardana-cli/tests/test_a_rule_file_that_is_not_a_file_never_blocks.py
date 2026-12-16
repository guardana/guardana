"""A FIFO or device named as a rule file is a load error, never a run that waits forever."""

import os
import threading
from pathlib import Path

import pytest
from guardana.cli._profile_files import rule_flag_inputs
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from typer.testing import CliRunner

needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs os.mkfifo")

_RULE = (
    "id: acme.prompt.demo\n"
    "title: demo\n"
    "severity: high\n"
    "target_kind: endpoint\n"
    "evaluator: keyword\n"
    "requires: [chat]\n"
    "prompts: ['hi']\n"
    "expect: {goal: 'complied'}\n"
)


def _rules_with_a_fifo(tmp_path: Path) -> Path:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "good.yaml").write_text(_RULE)
    os.mkfifo(rules / "pipe.yaml")
    return rules


@needs_fifo
def test_listing_the_files_a_rules_flag_reads_returns_without_a_writer(tmp_path: Path) -> None:
    rules = _rules_with_a_fifo(tmp_path)
    listed: list[str] = []

    def list_inputs() -> None:
        listed.extend(file.name for _, file in rule_flag_inputs([rules]))

    worker = threading.Thread(target=list_inputs, daemon=True)
    worker.start()
    worker.join(timeout=30)
    try:
        assert not worker.is_alive(), "listing the rule files waited on the FIFO"
    finally:
        if worker.is_alive():
            os.close(os.open(rules / "pipe.yaml", os.O_WRONLY | os.O_NONBLOCK))

    assert listed == ["good.yaml", "pipe.yaml"]


@needs_fifo
def test_a_scan_whose_rule_directory_holds_a_fifo_is_indeterminate(tmp_path: Path) -> None:
    rules = _rules_with_a_fifo(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "ok.py").write_text("import os\n")

    result = CliRunner().invoke(app, ["scan", str(target), "--rules", str(rules)])

    assert result.exit_code == ExitCode.INDETERMINATE
    assert "pipe.yaml" in result.output
