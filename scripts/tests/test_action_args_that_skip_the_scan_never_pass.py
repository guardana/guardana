"""The Action never passes a job whose `args` turned the scan into something that is not one.

The scan and gate steps run with bash as a runner runs them, with `uvx` replaced by a stub
that runs this checkout's `guardana`; the SARIF upload is off, as `upload-sarif: false` sets it.
"""

from pathlib import Path

import pytest

from tests.test_action_steps_never_pass_unscanned import _TLS_OFF, _job


@pytest.fixture(autouse=True)
def _a_workspace_with_a_finding(tmp_path: Path) -> None:
    (tmp_path / "workspace").mkdir()
    (tmp_path / "workspace" / "app.py").write_text(_TLS_OFF, encoding="utf-8")


@pytest.mark.parametrize(
    ("path", "scan_exit"), [("no-such-directory", "3"), ("app.py", "1")], ids=["missing", "finding"]
)
def test_control_without_args_the_scan_exit_fails_the_job(
    tmp_path: Path, path: str, scan_exit: str
) -> None:
    job = _job(tmp_path, path=path, sarif="guardana.sarif", fail_on_findings="true")

    assert (job.scan_exit, job.job_exit, job.scanned) == (scan_exit, 1, True)


@pytest.mark.parametrize(
    ("path", "args"),
    [("no-such-directory", "--help"), ("app.py", "--write-baseline guardana-baseline.yaml")],
    ids=["help-over-a-missing-path", "baseline-over-a-finding"],
)
def test_a_mode_that_gives_no_verdict_never_passes_the_job(
    tmp_path: Path, path: str, args: str
) -> None:
    job = _job(tmp_path, path=path, sarif="guardana.sarif", fail_on_findings="true", args=args)

    assert job.scanned
    assert job.job_exit != 0, job
