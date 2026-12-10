"""`baseline update` keeps a waiver whose rule reported its file as unverified.

The command decides a finding is fixed by not seeing it. A rule that reports a file as
unverified did not read all of it, so a waiver there keeps its reason and approver and is
listed as unknown, while a waiver for a file the rule read in full, or one that is gone, is
still removed.
"""

from pathlib import Path

import pytest
import yaml
from guardana.cli.baseline import _not_examined
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from guardana.core.evaluator.base import Verdict
from guardana.core.report import Evidence, Finding, ScanResult
from guardana.core.report.baseline import Waiver
from guardana.core.severity import Severity
from guardana.core.target.scope import FileScope
from guardana.core.testing import fake_aws_key
from guardana.rules.supply_chain._reading import MAX_SCAN_BYTES
from typer.testing import CliRunner

runner = CliRunner()

_SECRETS = "guardana.supply_chain.hardcoded_secret"
_ACCEPTED = {"reason": "a test fixture, not a credential", "approved_by": "security@example.com"}


def _tree(tmp_path: Path, *names: str) -> Path:
    tree = tmp_path / "app"
    tree.mkdir()
    for name in names:
        (tree / name).write_text(f"AWS_KEY={fake_aws_key()}\n", encoding="utf-8")
    return tree


def _created(tmp_path: Path, tree: Path) -> Path:
    baseline = tmp_path / "guardana-baseline.yaml"
    result = runner.invoke(app, ["baseline", "create", str(tree), "--output", str(baseline)])
    if result.exit_code != ExitCode.OK:
        raise RuntimeError(f"precondition: the baseline should be created: {result.output}")
    document = yaml.safe_load(baseline.read_text("utf-8"))
    for waiver in document["waivers"]:
        waiver.update(_ACCEPTED)
    baseline.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return baseline


def _waivers(baseline: Path) -> dict[str, dict[str, str]]:
    """Map the name of each waived file to its waiver as written."""
    document = yaml.safe_load(baseline.read_text("utf-8"))
    return {Path(w["location"].rsplit(":", 1)[0]).name: w for w in document["waivers"]}


def _update(tree: Path, baseline: Path) -> str:
    result = runner.invoke(app, ["baseline", "update", str(tree), "--file", str(baseline)])
    if result.exit_code != ExitCode.OK:
        raise RuntimeError(f"precondition: the update should complete: {result.output}")
    return " ".join(result.output.split())


def _move_past_the_read_bound(path: Path) -> None:
    path.write_text(" " * MAX_SCAN_BYTES + "\n" + path.read_text("utf-8"), encoding="utf-8")


def test_a_waiver_on_a_file_its_rule_left_unverified_is_kept_beside_one_that_is_fixed(
    tmp_path: Path,
) -> None:
    tree = _tree(tmp_path, "unread.env", "fixed.env")
    baseline = _created(tmp_path, tree)
    before = _waivers(baseline)
    _move_past_the_read_bound(tree / "unread.env")
    (tree / "fixed.env").write_text("AWS_KEY=read-from-the-vault\n", encoding="utf-8")

    said = _update(tree, baseline)

    after = _waivers(baseline)
    assert after == {"unread.env": before["unread.env"]}, said
    assert {field: after["unread.env"][field] for field in _ACCEPTED} == _ACCEPTED
    assert f"kept: {before['unread.env']['fingerprint']} ({_SECRETS}) — {_SECRETS} reported" in said
    assert "unread.env as unverified, so whether it is fixed is unknown" in said, said
    assert f"removed: {before['fixed.env']['fingerprint']} ({_SECRETS}) is fixed" in said, said


def test_a_waiver_for_a_deleted_file_is_removed_beside_one_left_unverified(
    tmp_path: Path,
) -> None:
    tree = _tree(tmp_path, "unread.env", "gone.env")
    baseline = _created(tmp_path, tree)
    before = _waivers(baseline)
    _move_past_the_read_bound(tree / "unread.env")
    (tree / "gone.env").unlink()

    said = _update(tree, baseline)

    assert list(_waivers(baseline)) == ["unread.env"], said
    assert f"removed: {before['gone.env']['fingerprint']} ({_SECRETS})" in said, said
    assert "gone.env is no longer in the scanned tree" in said, said


def test_a_waiver_naming_no_location_is_kept_while_its_rule_left_a_file_unverified(
    tmp_path: Path,
) -> None:
    tree = _tree(tmp_path, "unread.env", "fixed.env")
    baseline = _created(tmp_path, tree)
    document = yaml.safe_load(baseline.read_text("utf-8"))
    for waiver in document["waivers"]:
        if waiver["location"].endswith("fixed.env:1"):
            waiver["location"] = ""
    baseline.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    _move_past_the_read_bound(tree / "unread.env")
    (tree / "fixed.env").write_text("AWS_KEY=read-from-the-vault\n", encoding="utf-8")

    said = _update(tree, baseline)

    kept = yaml.safe_load(baseline.read_text("utf-8"))["waivers"]
    assert [{field: waiver[field] for field in _ACCEPTED} for waiver in kept] == [_ACCEPTED] * 2
    assert said.count("as unverified, so whether it is fixed is unknown") == 2, said
    assert "removed:" not in said, said


def _unverified(ref: str, rule: str) -> Finding:
    return Finding(
        rule_id=rule,
        severity=Severity.LOW,
        title="Member not read",
        taxonomy=(),
        target_ref=ref,
        evidence=Evidence(summary="not read", detail=ref),
        verdict=Verdict("inconclusive", 0.0, "not read", rule),
    )


@pytest.mark.parametrize(
    ("unread_by", "unread", "location", "unknown"),
    [
        ("acme.archive", "models/bundle.zip", "models/bundle.zip:inner.pkl", True),
        ("acme.archive", "models/bundle.zip", "models/bundle.zip:12", True),
        ("acme.archive", "models/bundle.zip:other.pkl", "models/bundle.zip:inner.pkl", False),
        ("acme.archive", "models/bundle.zip", "models/bundle.zip.bak:inner.pkl", False),
        ("acme.other", "models/bundle.zip", "models/bundle.zip:inner.pkl", False),
    ],
)
def test_a_waiver_is_unknown_only_inside_a_file_its_own_rule_left_unverified(
    unread_by: str, unread: str, location: str, *, unknown: bool
) -> None:
    result = ScanResult(
        findings=(),
        rules_run=("acme.archive", "acme.other"),
        rules_skipped=(),
        unverified=(_unverified(unread, unread_by),),
        scope=FileScope(files=("models/bundle.zip", "models/bundle.zip.bak")),
    )
    waiver = Waiver(fingerprint="0123456789abcdef", rule="acme.archive", location=location)

    why = _not_examined(waiver, result, None)

    assert (why == f"acme.archive reported {unread} as unverified") is unknown, why
    assert why is None or unknown, why
