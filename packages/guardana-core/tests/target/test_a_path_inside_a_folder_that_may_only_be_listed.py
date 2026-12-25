"""A path the engine is given is answered one way when its folder may only be listed.

`Path.exists`, `is_dir` and `is_file` raise for such a path on some Python versions and
answer False on others, so what the engine raises or records must not depend on them.
"""

import os
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from guardana.core.dataset import DatasetError, read_dataset, resolve_dataset_path
from guardana.core.manifest.build import read_profile_calibrations
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import default_profile
from guardana.core.registry import Registry, yaml_rule_files
from guardana.core.report import CoverageShortfall, ScanResult, ShortfallKind
from guardana.core.report.location import relativize, relativize_findings
from guardana.core.target import ArtifactTarget
from guardana.core.verify import Verifier, exchanges_recorded_by, recorded_by_partner
from guardana.testing import assert_secure

needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)
needs_links = pytest.mark.skipif(sys.platform == "win32", reason="needs unprivileged links")


@pytest.fixture
def closed(tmp_path: Path) -> Iterator[Path]:
    """Yield a folder of files that may be listed and not entered."""
    folder = tmp_path / "closed"
    folder.mkdir()
    for name in ("r.yaml", "cal.json", "run.json", "run.exchanges.jsonl"):
        (folder / name).write_text("{}\n", encoding="utf-8")
    folder.chmod(0o444)
    yield folder
    folder.chmod(0o755)


@needs_unix_modes
def test_a_rule_path_that_cannot_be_inspected_is_recorded_as_a_load_error(closed: Path) -> None:
    given = closed / "r.yaml"

    with pytest.raises(PermissionError):
        yaml_rule_files(given)
    outcome = Registry().load_yaml_rule_dirs([given])

    assert outcome.loaded == ()
    assert [(error.source, error.stage) for error in outcome.errors] == [(str(given), "load")]


@needs_unix_modes
def test_a_rule_directory_that_cannot_be_listed_is_recorded_as_a_load_error(
    tmp_path: Path,
) -> None:
    shut = tmp_path / "shut"
    shut.mkdir()
    shut.chmod(0)
    try:
        outcome = Registry().load_yaml_rule_dirs([shut])
    finally:
        shut.chmod(0o755)

    assert [error.source for error in outcome.errors] == [str(shut)]


@needs_unix_modes
def test_rule_files_that_cannot_be_inspected_are_each_listed_to_fail_by_name(closed: Path) -> None:
    assert yaml_rule_files(closed) == [closed / "r.yaml"]
    outcome = Registry().load_yaml_rule_dirs([closed])
    assert [error.source for error in outcome.errors] == [str(closed / "r.yaml")]


def test_a_rule_path_that_is_not_there_is_listed_as_itself(tmp_path: Path) -> None:
    assert yaml_rule_files(tmp_path / "gone") == [tmp_path / "gone"]


@needs_links
def test_a_rule_file_that_is_a_looping_link_is_recorded_as_a_load_error(tmp_path: Path) -> None:
    (tmp_path / "loop.yaml").symlink_to("loop.yaml")

    outcome = Registry().load_yaml_rule_dirs([tmp_path])

    assert [error.source for error in outcome.errors] == [str(tmp_path / "loop.yaml")]


@needs_unix_modes
def test_a_calibration_that_cannot_be_inspected_is_not_said_to_be_missing(closed: Path) -> None:
    given = closed / "cal.json"
    profile = replace(
        default_profile(), calibration_paths=(str(given), str(closed.parent / "gone.json"))
    )

    problems = read_profile_calibrations(profile).problems

    assert len(problems) == 2
    assert problems[0].startswith(f"{given} cannot be inspected (")
    assert problems[1].startswith(f"{closed.parent / 'gone.json'} does not exist")


@needs_unix_modes
def test_a_scan_of_a_path_that_cannot_be_inspected_raises_why(closed: Path) -> None:
    verifier = Verifier(trust=PluginTrust(mode=PluginMode.BUILTINS))

    with pytest.raises(PermissionError):
        verifier.scan(closed / "r.yaml")
    with pytest.raises(FileNotFoundError, match="there is nothing to scan"):
        verifier.scan(closed.parent / "gone")


@needs_unix_modes
def test_a_target_that_cannot_be_inspected_is_recorded_unread(closed: Path) -> None:
    target = ArtifactTarget(closed / "r.yaml")

    assert target.file_scope().files == ()
    assert closed / "r.yaml" in [unread.path for unread in target.unread_sources()]


@needs_unix_modes
def test_a_saved_run_that_cannot_be_inspected_records_no_exchanges(closed: Path) -> None:
    beside = closed.parent / "run.json"
    beside.write_text("{}\n", encoding="utf-8")
    (closed.parent / "run.exchanges.jsonl").symlink_to(closed / "run.exchanges.jsonl")

    assert exchanges_recorded_by(closed / "run.json") is None
    assert recorded_by_partner(closed / "run.json") is None
    assert exchanges_recorded_by(beside) is None


@needs_links
def test_a_dataset_that_is_a_looping_link_is_refused_as_a_dataset(tmp_path: Path) -> None:
    (tmp_path / "loop.jsonl").symlink_to("loop.jsonl")
    rule = tmp_path / "suite.yaml"
    rule.write_text(
        "id: acme.s\ntitle: s\nseverity: high\ntarget_kind: endpoint\nevaluator: keyword\n"
        "requires: [chat]\ndataset: loop.jsonl\nsuite: {min_pass_rate: 1}\n",
        encoding="utf-8",
    )

    outcome = Registry().load_yaml_rule_dirs([rule])

    assert [error.source for error in outcome.errors] == [str(rule)]
    assert "loop.jsonl" in outcome.errors[0].reason


@needs_links
def test_a_dataset_link_leading_outside_the_rules_is_still_refused(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (tmp_path / "outside.jsonl").write_text("{}\n", encoding="utf-8")
    (rules / "d.jsonl").symlink_to(tmp_path / "outside.jsonl")

    with pytest.raises(DatasetError, match="is a symbolic link to"):
        resolve_dataset_path("d.jsonl", rules / "suite.yaml")


@needs_links
def test_a_dangling_dataset_link_leading_outside_the_rules_is_refused(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "d.jsonl").symlink_to(tmp_path / "gone.jsonl")

    with pytest.raises(DatasetError, match="is a symbolic link to"):
        resolve_dataset_path("d.jsonl", rules / "suite.yaml")


def test_a_dataset_that_is_not_there_is_resolved_so_reading_it_says_so(tmp_path: Path) -> None:
    resolved = resolve_dataset_path("gone.jsonl", tmp_path / "suite.yaml")

    assert resolved == tmp_path.resolve() / "gone.jsonl"
    with pytest.raises(DatasetError, match=r"gone\.jsonl"):
        read_dataset(resolved)


def test_a_path_holding_a_null_character_is_refused_by_name(tmp_path: Path) -> None:
    with pytest.raises(DatasetError, match=r"dataset 'a\\x00b' cannot be inspected"):
        resolve_dataset_path("a\0b", tmp_path / "suite.yaml")
    outcome = Registry().load_yaml_rule_dirs([tmp_path / "a\0b"])

    assert [error.source for error in outcome.errors] == [str(tmp_path / "a\0b")]


@needs_links
def test_a_looping_link_is_named_relative_to_the_root(tmp_path: Path) -> None:
    loop = tmp_path / "loop"
    loop.symlink_to("loop")
    gap = CoverageShortfall(
        ShortfallKind.UNEXAMINED_COMPONENT, name=str(loop / "x.pkl"), detail=f"read {loop}/x.pkl"
    )

    moved = relativize_findings(ScanResult((), (), (), coverage_shortfall=(gap,)), loop)

    assert relativize(str(loop), tmp_path) == "loop"
    assert [(gap.name, gap.detail) for gap in moved.coverage_shortfall] == [("x.pkl", "read x.pkl")]


@needs_unix_modes
def test_an_assertion_over_a_path_that_cannot_be_inspected_says_so(closed: Path) -> None:
    given = closed / "r.yaml"

    with pytest.raises(ValueError, match="so nothing was verified") as refused:
        assert_secure(given)

    assert str(refused.value).startswith(f"{given} cannot be inspected (")
