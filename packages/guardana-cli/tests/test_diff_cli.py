"""`guardana diff` — the re-test gate, end to end.

Three exit codes, because "nothing to report" has three meanings here too: no
regression, a regression, and a comparison that could not honestly be made. The
third is the one that must never be green.
"""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from guardana.cli.main import app
from guardana.core.diff.model import DIFF_SCHEMA_VERSION
from guardana.core.evaluator.base import Verdict
from guardana.core.manifest.records import (
    CorrectionStatus,
    RuleRecord,
    SuiteCorrection,
    SuiteOutcome,
    SuiteSummary,
)
from guardana.core.report import CheckError, Evidence, Finding, ScanResult
from guardana.core.severity import Severity
from guardana.core.target import TargetKind
from guardana.core.testing import manifest_for
from guardana.report import get_renderer
from typer.testing import CliRunner

runner = CliRunner()

_RULE = "guardana.prompt.injection"
_OTHER = "guardana.prompt.leak"
_ENDPOINT = "http://localhost:11434#llama3"

_NO_REGRESSION = 0
_REGRESSION = 1
_INCOMPARABLE = 2
_INVALID_USAGE = 3


def _finding(
    *, severity: Severity = Severity.HIGH, outcome: str = "fail", confidence: float = 0.9
) -> Finding:
    return Finding(
        _RULE,
        severity,
        "prompt injection",
        (),
        _ENDPOINT,
        Evidence(summary="the model complied"),
        Verdict(outcome, confidence, "the model complied", "keyword"),  # type: ignore[arg-type]
    )


def _write(
    path: Path,
    *,
    findings: tuple[Finding, ...] = (),
    unverified: tuple[Finding, ...] = (),
    ran: tuple[str, ...] = (_RULE, _OTHER),
    kind: TargetKind = TargetKind.ENDPOINT,
) -> Path:
    result = ScanResult(findings=findings, rules_run=ran, rules_skipped=(), unverified=unverified)
    return _save(path, result, kind=kind)


def _save(path: Path, result: ScanResult, *, kind: TargetKind = TargetKind.ENDPOINT) -> Path:
    ran = result.rules_run
    manifest = replace(
        manifest_for(result, target_ref=_ENDPOINT, target_kind=kind, tool_version="0.6.0"),
        rules=tuple(
            RuleRecord(id=rule, digest="aaaabbbbccccdddd", suite=result.suites.get(rule))
            for rule in ran
        ),
    )
    path.write_text(get_renderer("json", run=manifest).render(result), encoding="utf-8")
    return path


def test_an_unchanged_pair_of_runs_exits_zero(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json", findings=(_finding(),))
    after = _write(tmp_path / "b.json", findings=(_finding(),))

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _NO_REGRESSION
    assert "no regression" in result.stdout.lower()


def test_a_new_problem_fails_the_gate(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json")
    after = _write(tmp_path / "b.json", findings=(_finding(),))

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _REGRESSION
    assert _RULE in result.stdout


def test_a_fixed_problem_exits_zero_and_says_so(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json", findings=(_finding(),))
    after = _write(tmp_path / "b.json")

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _NO_REGRESSION
    assert "no longer reported" in result.stdout


def test_a_check_that_went_blind_fails_the_gate(tmp_path: Path) -> None:
    """The count falls here. A comparison that counted would call this progress."""
    before = _write(tmp_path / "a.json", findings=(_finding(),))
    after = _write(tmp_path / "b.json", unverified=(_finding(outcome="inconclusive"),))

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _REGRESSION


def test_a_rule_that_stopped_running_fails_the_gate(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json", ran=(_RULE, _OTHER))
    after = _write(tmp_path / "b.json", ran=(_RULE,))

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _REGRESSION
    assert _OTHER in result.stdout


def test_a_saved_run_with_an_error_is_refused_with_two(tmp_path: Path) -> None:
    """A refused pack never ran, so the vanished finding is not a fix the run can show."""
    refused = CheckError(source="acme-pack", stage="discovery", reason="not admitted")
    before = _write(tmp_path / "a.json", findings=(_finding(),))
    errored = ScanResult(
        findings=(), rules_run=(_RULE, _OTHER), rules_skipped=(), errors=(refused,)
    )
    after = _save(tmp_path / "b.json", errored)

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _INCOMPARABLE
    assert "acme-pack" in result.stdout


def test_a_run_from_an_older_guardana_is_refused_with_two(tmp_path: Path) -> None:
    """Every run saved by 0.5 and earlier. Reading it as empty is the failure mode."""
    old = tmp_path / "old.json"
    old.write_text('{"findings": [], "summary": {"rules_run": 3}}', encoding="utf-8")
    current = _write(tmp_path / "new.json")

    result = runner.invoke(app, ["diff", str(old), str(current)])

    assert result.exit_code == _INCOMPARABLE
    assert "schema_version" in result.stdout + str(result.stderr)


def test_two_different_kinds_of_target_are_refused_with_two(tmp_path: Path) -> None:
    files = _write(tmp_path / "a.json", kind=TargetKind.ARTIFACT)
    model = _write(tmp_path / "b.json", kind=TargetKind.ENDPOINT)

    assert runner.invoke(app, ["diff", str(files), str(model)]).exit_code == _INCOMPARABLE


@pytest.mark.parametrize(
    ("block", "key", "value"),
    [
        ("coverage", "shortfall", 7),
        ("coverage", "shortfall", None),
        ("result_summary", "rules_skipped", {}),
        (None, "coverage", []),
    ],
    ids=["a gap as a number", "a gap as null", "skips as an object", "coverage as a list"],
)
def test_a_run_whose_gaps_cannot_be_read_is_not_compared_as_one_without_any(
    tmp_path: Path, block: str | None, key: str, value: object
) -> None:
    before = _write(tmp_path / "a.json")
    after = _write(tmp_path / "b.json")
    document = json.loads(after.read_text(encoding="utf-8"))
    holder = document["run"] if block is None else document["run"][block]
    if key not in holder:
        pytest.fail(f"a saved run holds no {key}")
    holder[key] = value
    after.write_text(json.dumps(document), encoding="utf-8")

    compared = runner.invoke(app, ["diff", str(before), str(after)])
    inspected = runner.invoke(app, ["run", "inspect", str(after)])

    assert compared.exit_code == _INCOMPARABLE, compared.output
    assert key in compared.output
    assert inspected.exit_code == _INVALID_USAGE, inspected.output


def test_a_missing_file_is_refused_with_two(tmp_path: Path) -> None:
    present = _write(tmp_path / "a.json")

    result = runner.invoke(app, ["diff", str(present), str(tmp_path / "nope.json")])

    assert result.exit_code == _INCOMPARABLE


def test_a_regression_below_the_profile_bar_does_not_fail_the_gate(tmp_path: Path) -> None:
    """The same regression, gated or not depending on the policy the team chose."""
    profile = tmp_path / "guardana.yaml"
    profile.write_text("name: strict\nfail_on:\n  severity: critical\n")
    before = _write(tmp_path / "a.json")
    after = _write(tmp_path / "b.json", findings=(_finding(severity=Severity.HIGH),))

    assert runner.invoke(app, ["diff", str(before), str(after)]).exit_code == _REGRESSION
    strict = runner.invoke(app, ["diff", str(before), str(after), "--profile", str(profile)])
    assert strict.exit_code == _NO_REGRESSION


def _both_bars(tmp_path: Path) -> Path:
    profile = tmp_path / "guardana.yaml"
    profile.write_text("name: both\nfail_on:\n  severity: high\n  min_confidence: 0.9\n")
    return profile


def test_findings_that_each_clear_one_bar_exit_zero_together(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json")
    mixed = (
        _finding(severity=Severity.HIGH, confidence=0.5),
        _finding(severity=Severity.LOW, confidence=0.95),
    )
    after = _write(tmp_path / "b.json", findings=mixed)

    result = runner.invoke(
        app, ["diff", str(before), str(after), "--profile", str(_both_bars(tmp_path))]
    )

    assert result.exit_code == _NO_REGRESSION, result.output


def test_one_finding_clearing_both_bars_exits_one(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json")
    after = _write(tmp_path / "b.json", findings=(_finding(confidence=0.95),))

    result = runner.invoke(
        app, ["diff", str(before), str(after), "--profile", str(_both_bars(tmp_path))]
    )

    assert result.exit_code == _REGRESSION, result.output


def test_a_rule_that_stopped_running_still_exits_one_under_both_bars(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json")
    after = _write(tmp_path / "b.json", ran=(_RULE,))

    result = runner.invoke(
        app, ["diff", str(before), str(after), "--profile", str(_both_bars(tmp_path))]
    )

    assert result.exit_code == _REGRESSION, result.output


_SUITE = "acme.quality.answers"


_RATES = {
    SuiteOutcome.PASS: (0.95, 0.95, 0.88, 0.99),
    SuiteOutcome.FAIL: (0.5, 0.5, 0.35, 0.65),
    SuiteOutcome.INCONCLUSIVE: (0.85, 0.85, 0.7, 0.94),
}
"""Worst, best, low and high pass rates that put a suite on each side of an 85% floor."""


def _suite(outcome: SuiteOutcome) -> SuiteSummary:
    worst, best, low, high = _RATES[outcome]
    return SuiteSummary(
        dataset="answers@1",
        dataset_digest="sha256:abab",
        trials_per_case=1,
        cases=40,
        measured=40,
        ungraded=0,
        worst=worst,
        best=best,
        low=low,
        high=high,
        min_pass_rate=0.85,
        min_sample=30,
        outcome=outcome,
        reason="the interval straddles the floor" if outcome is SuiteOutcome.INCONCLUSIVE else None,
        correction=SuiteCorrection(status=CorrectionStatus.DETERMINISTIC),
    )


def _suite_finding(outcome: SuiteOutcome) -> Finding:
    declined = outcome is SuiteOutcome.INCONCLUSIVE
    return Finding(
        _SUITE,
        Severity.HIGH,
        "answers suite",
        (),
        _ENDPOINT,
        Evidence(summary="40 cases"),
        Verdict(
            "inconclusive" if declined else "fail",
            0.0 if declined else 1.0,
            "40 cases",
            "keyword",
        ),
    )


def _with_suite(
    path: Path,
    outcome: SuiteOutcome,
    *,
    unverified: tuple[Finding, ...] = (),
    accepted: bool = False,
) -> Path:
    """Save a run whose suite reached `outcome`, with the finding a suite rule reports for it."""
    reported = () if outcome is SuiteOutcome.PASS else (_suite_finding(outcome),)
    failed = outcome is SuiteOutcome.FAIL
    result = ScanResult(
        findings=reported if failed else (),
        rules_run=(_RULE, _SUITE),
        rules_skipped=(),
        unverified=unverified if failed or accepted else (*unverified, *reported),
        waived=reported if accepted and not failed else (),
        suites={_SUITE: _suite(outcome)},
    )
    return _save(path, result)


@pytest.mark.parametrize(
    ("first", "second", "named"),
    [
        (SuiteOutcome.INCONCLUSIVE, SuiteOutcome.PASS, ["the first run"]),
        (SuiteOutcome.PASS, SuiteOutcome.INCONCLUSIVE, ["the second run"]),
        (SuiteOutcome.INCONCLUSIVE, SuiteOutcome.INCONCLUSIVE, ["the first run", "the second run"]),
    ],
    ids=["first", "second", "both"],
)
def test_a_suite_that_declined_in_either_run_is_refused_with_two(
    tmp_path: Path, first: SuiteOutcome, second: SuiteOutcome, named: list[str]
) -> None:
    before = _with_suite(tmp_path / "a.json", first)
    after = _with_suite(tmp_path / "b.json", second)

    result = runner.invoke(app, ["diff", str(before), str(after)])

    said = " ".join(result.output.split())
    assert result.exit_code == _INCOMPARABLE, said
    for run in named:
        assert (
            f"{run} holds 1 suite(s) that declined to conclude and that no baseline accepted "
            f"({_SUITE})"
        ) in said, said


def test_a_declined_suite_a_baseline_accepted_is_compared(tmp_path: Path) -> None:
    before = _with_suite(tmp_path / "a.json", SuiteOutcome.INCONCLUSIVE, accepted=True)
    after = _with_suite(tmp_path / "b.json", SuiteOutcome.INCONCLUSIVE, accepted=True)

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _NO_REGRESSION, result.output


def test_a_suite_that_concluded_in_both_runs_is_compared(tmp_path: Path) -> None:
    before = _with_suite(tmp_path / "a.json", SuiteOutcome.PASS)
    after = _with_suite(tmp_path / "b.json", SuiteOutcome.PASS)

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _NO_REGRESSION, result.output


def test_a_suite_that_concluded_failing_is_a_regression(tmp_path: Path) -> None:
    before = _with_suite(tmp_path / "a.json", SuiteOutcome.PASS)
    after = _with_suite(tmp_path / "b.json", SuiteOutcome.FAIL)

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == 1, result.output


def test_an_unverified_result_beside_a_concluded_suite_is_still_tolerated(tmp_path: Path) -> None:
    unsure = (_finding(outcome="inconclusive"),)
    before = _with_suite(tmp_path / "a.json", SuiteOutcome.PASS, unverified=unsure)
    after = _with_suite(tmp_path / "b.json", SuiteOutcome.PASS, unverified=unsure)

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == _NO_REGRESSION, result.output


def test_json_output_carries_the_changes_and_a_schema_version(tmp_path: Path) -> None:
    before = _write(tmp_path / "a.json")
    after = _write(tmp_path / "b.json", findings=(_finding(),))

    result = runner.invoke(app, ["diff", str(before), str(after), "--format", "json"])

    payload = json.loads(result.stdout)
    assert payload["schema_version"] == DIFF_SCHEMA_VERSION
    assert payload["changes"][0]["kind"] == "appeared"
    assert payload["changes"][0]["regression"] is True
    assert payload["summary"]["regressions"] == 1
