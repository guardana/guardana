"""A target that holds nothing but the report its run replaces is empty, never a pass.

The rules read the earlier report like any other file, so only `replaces` tells a directory
that holds something to verify from one that holds the last answer about nothing.
"""

import os
from collections.abc import Callable, Iterable
from pathlib import Path

import pytest
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.registry import Registry
from guardana.core.report import Finding
from guardana.core.report.shortfall import CoverageShortfall, ShortfallKind
from guardana.core.rule import Rule, RuleContext, RuleMeta
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget, Capability, Target, TargetKind
from guardana.core.verify import Verification, Verifier, exchanges_path


class _Quiet(Rule):
    """A file rule that finds nothing, so only what the target holds decides the run."""

    meta = RuleMeta(
        "acme.test.quiet",
        "quiet",
        Severity.HIGH,
        TargetKind.ARTIFACT,
        required_capabilities=frozenset({Capability.READ_FILES}),
    )

    def run(self, target: Target, ctx: RuleContext) -> Iterable[Finding]:
        """Find nothing."""
        return ()


def _verifier() -> Verifier:
    registry = Registry()
    registry.register_rule(_Quiet())
    return Verifier(trust=PluginTrust(mode=PluginMode.BUILTINS), registry=registry)


def _by_scan(path: Path, replaces: Path | None) -> Verification:
    return _verifier().scan(path, replaces=replaces)


def _by_run(path: Path, replaces: Path | None) -> Verification:
    return _verifier().run(ArtifactTarget(path), replaces=replaces)


_Verify = Callable[[Path, Path | None], Verification]
_either_entry = pytest.mark.parametrize("verify", [_by_scan, _by_run], ids=["scan", "run"])


def _only_the_report(ref: Path) -> tuple[CoverageShortfall, ...]:
    return (
        CoverageShortfall(
            kind=ShortfallKind.EMPTY_TARGET,
            name=str(ref),
            detail=(
                f"{ref} holds no file to scan but the report this run replaces — check the "
                f"path, or the excludes that removed every other file"
            ),
        ),
    )


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """An otherwise empty directory holding the run an earlier scan of it saved."""
    folder = tmp_path / "tree"
    folder.mkdir()
    _by_scan(folder, None).save(folder / "run.json")
    return folder


@_either_entry
def test_a_target_holding_only_the_report_it_replaces_is_indeterminate(
    tree: Path, verify: _Verify
) -> None:
    verification = verify(tree, tree / "run.json")

    assert verification.result.rules_run == ("acme.test.quiet",)
    assert verification.result.coverage_shortfall == _only_the_report(tree)
    assert verification.exit_code == 2


@_either_entry
@pytest.mark.parametrize("beside", ["exchanges", "ignore file", "nested ignore file"])
def test_what_belongs_to_the_report_or_to_the_scan_is_nothing_to_verify_either(
    tree: Path, verify: _Verify, beside: str
) -> None:
    report = tree / "run.json"
    if beside == "exchanges":
        exchanges_path(report).write_text('{"messages": []}\n', encoding="utf-8")
    else:
        folder = tree if beside == "ignore file" else tree / "nested"
        folder.mkdir(exist_ok=True)
        (folder / ".guardanaignore").write_text("*.log\n", encoding="utf-8")

    assert verify(tree, report).result.coverage_shortfall == _only_the_report(tree)


@_either_entry
@pytest.mark.parametrize("other", ["notes.txt", "nested/run.json", "other.exchanges.jsonl"])
def test_any_other_file_beside_the_report_is_something_to_verify(
    tree: Path, verify: _Verify, other: str
) -> None:
    (tree / other).parent.mkdir(exist_ok=True)
    (tree / other).write_text("{}\n", encoding="utf-8")

    verification = verify(tree, tree / "run.json")

    assert verification.result.coverage_shortfall == ()
    assert verification.exit_code == 0


@_either_entry
def test_a_run_that_replaces_nothing_counts_the_report_as_a_file(
    tree: Path, verify: _Verify
) -> None:
    verification = verify(tree, None)

    assert verification.result.coverage_shortfall == ()
    assert verification.exit_code == 0


@_either_entry
def test_a_run_replacing_a_file_outside_the_target_counts_the_report_as_a_file(
    tree: Path, verify: _Verify
) -> None:
    outside = tree.with_name("run.json")
    outside.write_bytes((tree / "run.json").read_bytes())

    assert verify(tree, outside).result.coverage_shortfall == ()
    assert verify(tree, tree / "not-written-yet.json").result.coverage_shortfall == ()


@_either_entry
def test_an_empty_target_is_reported_once_and_in_its_own_words(
    tmp_path: Path, verify: _Verify
) -> None:
    gaps = verify(tmp_path, tmp_path / "run.json").result.coverage_shortfall

    assert gaps == verify(tmp_path, None).result.coverage_shortfall
    assert [gap.kind for gap in gaps] == [ShortfallKind.EMPTY_TARGET]


@_either_entry
def test_a_relative_and_an_absolute_spelling_name_the_same_report(
    tree: Path, monkeypatch: pytest.MonkeyPatch, verify: _Verify
) -> None:
    monkeypatch.chdir(tree.parent)
    relative = Path("tree")

    by_target = verify(relative, tree / "run.json")
    by_report = verify(tree, Path("tree", "run.json"))
    around = verify(tree, Path("tree", os.pardir, "tree", "run.json"))

    assert by_target.result.coverage_shortfall == _only_the_report(relative)
    assert by_report.result.coverage_shortfall == _only_the_report(tree)
    assert around.result.coverage_shortfall == _only_the_report(tree)


@_either_entry
@pytest.mark.parametrize("linked", ["the output", "another listed file", "the target"])
def test_a_symbolic_link_to_the_report_names_the_same_report(
    tree: Path, verify: _Verify, linked: str
) -> None:
    target, report = tree, tree / "run.json"
    if linked == "the output":
        report = tree.with_name("latest.json")
        report.symlink_to(tree / "run.json")
    elif linked == "another listed file":
        (tree / "latest.json").symlink_to(report)
    else:
        target = tree.with_name("alias")
        target.symlink_to(tree, target_is_directory=True)

    assert verify(target, report).result.coverage_shortfall == _only_the_report(target)


def _gaps(tree: Path, relative_to: Path | None, replaces: Path | None) -> list[CoverageShortfall]:
    verification = _verifier().scan(tree, relative_to=relative_to, replaces=replaces)
    return list(verification.result.coverage_shortfall)


def test_the_target_is_named_as_every_other_shortfall_of_the_run_names_it(tree: Path) -> None:
    report = tree / "run.json"
    kept = report.read_bytes()
    report.unlink()
    (empty,) = _gaps(tree, tree.parent, None)
    report.write_bytes(kept)

    (gap,) = _gaps(tree, tree.parent, report)

    assert (gap.kind, gap.name) == (empty.kind, empty.name)


def test_a_secret_in_the_name_of_the_target_is_redacted(tmp_path: Path) -> None:
    secret = "sk-" + "a1B2" * 10
    folder = tmp_path / secret
    folder.mkdir()
    (empty,) = _gaps(folder, None, None)
    (folder / "run.json").write_text("{}\n", encoding="utf-8")

    (gap,) = _gaps(folder, None, folder / "run.json")

    assert secret not in gap.name + gap.detail
    assert gap.name == empty.name
