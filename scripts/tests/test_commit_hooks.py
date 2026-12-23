"""The hooks a contributor is told to install are the ones the configuration defines."""

import itertools
from pathlib import Path

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[2]
_CONFIG = _REPO / ".pre-commit-config.yaml"


@pytest.mark.parametrize("page", [_CONFIG, _REPO / "CONTRIBUTING.md"], ids=lambda page: page.name)
def test_the_documented_command_installs_every_stage_a_hook_runs_in(page: Path) -> None:
    """A stage left out is a hook that never runs, with nothing on screen to say so."""
    repositories = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))["repos"]
    stages = {
        stage
        for repository in repositories
        for hook in repository["hooks"]
        for stage in hook.get("stages", ["pre-commit"])
    }
    (command,) = (
        line.split()
        for line in page.read_text(encoding="utf-8").splitlines()
        if "pre-commit install" in line
    )
    installed = {word for flag, word in itertools.pairwise(command) if flag == "--hook-type"}

    assert installed == stages
