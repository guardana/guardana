"""A forwarded alert carries the run its cycle was, so the collector records the watch's verdict.

That verdict is the worse of the cycle's gate and its comparison with the first cycle, so a
dashboard tells a failed cycle from a stopped one and never counts an alert as a pass the watch
did not reach.
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Self

import guardana.cli._endpoint as endpoint_module
import pytest
from fastapi.testclient import TestClient
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from guardana.cli.monitor import alert_handler, cycle_run
from guardana.core.evaluator import Verdict
from guardana.core.gate import GateOutcome
from guardana.core.manifest import DeploymentRef, RunManifest
from guardana.core.monitor import Alert, Monitor, MonitorConfig
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import default_profile
from guardana.core.redaction import EvidenceRedactor
from guardana.core.registry import Registry
from guardana.core.report import CheckError, Evidence, Finding, ScanResult, StopReason
from guardana.core.reporter import HttpReporter
from guardana.core.severity import Severity
from guardana.core.target.endpoint import EndpointTarget
from guardana.core.testing import EchoingTransport
from guardana.server import create_app
from guardana.server.store import InMemoryStore
from typer.testing import CliRunner

runner = CliRunner()

_SOURCE = "http://fake#m"
_HIT = Finding(
    rule_id="guardana.ep.hit",
    severity=Severity.HIGH,
    title="hit",
    taxonomy=(),
    target_ref=_SOURCE,
    evidence=Evidence(summary="x"),
    verdict=Verdict(outcome="fail", confidence=0.9, rationale="r", evaluator_id="e"),
)


def test_a_forwarded_alert_carries_the_run_its_cycle_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[RunManifest | None] = []

    class _CapturingReporter:
        accepted_uncompared = False

        def __init__(
            self,
            url: str,
            *,
            api_key: str | None = None,
            deployment: DeploymentRef | None = None,
            run: RunManifest | None = None,
        ) -> None:
            sent.append(run)

        def submit(self, result: ScanResult, *, source: str) -> None:
            assert source == _SOURCE

    monkeypatch.setattr("guardana.cli._reporting.HttpReporter", _CapturingReporter)
    monkeypatch.setattr(endpoint_module, "transport_factory", EchoingTransport)
    before = datetime.now(UTC)

    result = runner.invoke(
        app,
        [
            "monitor",
            "--url",
            "http://fake",
            "--model",
            "m",
            "--max-cycles",
            "1",
            "--interval",
            "0",
            "--environment",
            "staging",
            "--reporter",
            "server://http://collector/findings",
        ],
    )

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    [run] = sent
    assert run is not None
    assert run.result_summary.gate is GateOutcome.FAIL
    assert run.started_at is not None
    assert run.completed_at is not None
    assert before <= run.started_at <= run.completed_at
    assert run.deployment.environment == "staging"
    assert run.target.ref == _SOURCE


def test_an_alert_is_printed_before_it_is_forwarded_with_a_run_that_ends_when_it_was_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[str, datetime | None]] = []

    class _TimedRenderer:
        def render(self, result: ScanResult) -> str:
            events.append(("printed", datetime.now(UTC)))
            return "rendered"

    class _CapturingReporter:
        accepted_uncompared = False

        def __init__(
            self,
            url: str,
            *,
            api_key: str | None = None,
            deployment: DeploymentRef | None = None,
            run: RunManifest | None = None,
        ) -> None:
            events.append(("forwarded", None if run is None else run.completed_at))

        def submit(self, result: ScanResult, *, source: str) -> None:
            return None

    monkeypatch.setattr("guardana.cli.monitor.get_renderer", lambda *_a, **_k: _TimedRenderer())
    monkeypatch.setattr("guardana.cli._reporting.HttpReporter", _CapturingReporter)
    profile = default_profile()
    deployment = DeploymentRef(environment="staging")
    handle = alert_handler(
        EvidenceRedactor(profile.privacy),
        "server://http://collector",
        _SOURCE,
        deployment,
        describe=cycle_run(
            Registry(),
            profile,
            source=_SOURCE,
            deployment=deployment,
            concurrency=1,
            calibrations={},
        ),
    )
    started = datetime.now(UTC)
    cycle = ScanResult((_HIT,), rules_run=("guardana.ep.hit",), rules_skipped=())

    handle(Alert(1, cycle, "gate failed", GateOutcome.FAIL, started, GateOutcome.FAIL))

    assert [name for name, _ in events] == ["printed", "forwarded"]
    printed_at, completed_at = events[0][1], events[1][1]
    assert printed_at is not None
    assert completed_at is not None
    assert started <= completed_at <= printed_at


def test_forwarded_alerts_reach_the_collector_stats_under_their_cycle_gates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = TestClient(
        create_app(store=InMemoryStore(), dashboard=True, allow_unauthenticated=True)
    )

    def into_the_collector(_url: str, payload: bytes) -> None:
        answer = collector.post(
            "/findings", content=payload, headers={"Content-Type": "application/json"}
        )
        answer.raise_for_status()

    class _IntoTheCollector(HttpReporter):
        def __init__(
            self,
            url: str,
            *,
            api_key: str | None = None,
            deployment: DeploymentRef | None = None,
            run: RunManifest | None = None,
        ) -> None:
            super().__init__(
                url,
                api_key=api_key,
                deployment=deployment,
                run=run,
                transport=into_the_collector,
            )

    monkeypatch.setattr("guardana.cli._reporting.HttpReporter", _IntoTheCollector)
    profile = default_profile()
    deployment = DeploymentRef(environment="staging")
    handle = alert_handler(
        EvidenceRedactor(profile.privacy),
        "server://http://collector",
        _SOURCE,
        deployment,
        describe=cycle_run(
            Registry(),
            profile,
            source=_SOURCE,
            deployment=deployment,
            concurrency=1,
            calibrations={},
        ),
    )
    failed = ScanResult(
        (_HIT,), rules_run=("guardana.ep.hit", "guardana.ep.other"), rules_skipped=()
    )
    stopped_running = ScanResult((), rules_run=("guardana.ep.other",), rules_skipped=())
    stopped = ScanResult(
        (_HIT,),
        rules_run=(),
        rules_skipped=(),
        errors=(CheckError(source="guardana.ep.hit", stage="target", reason="HTTP 503"),),
        stopped_by=StopReason.TARGET_UNAVAILABLE,
    )
    cycles = iter((failed, stopped_running, stopped))

    Monitor(
        scan=lambda: next(cycles),
        policy=profile.policy,
        config=MonitorConfig(interval_seconds=0, max_cycles=3),
    ).run(handle, on_error=lambda _cycle, _exc: None, sleep=lambda _s: None)

    assert collector.get("/stats").json()["by_gate"] == {"fail": 2, "indeterminate": 1}


class _EchoingPack(EndpointTarget):
    """A pack's endpoint target whose model repeats what it is sent, so its cycle fails."""

    scheme = "acme-echo"

    @classmethod
    def from_locator(cls, locator: str, *, options: Mapping[str, str]) -> Self:
        return cls("http://chat.test", locator, transport=EchoingTransport())


def test_an_alert_from_an_installed_target_carries_its_run_and_declared_deployment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registry = Registry.discover(PluginTrust(mode=PluginMode.BUILTINS))
    registry.register_target(_EchoingPack)
    monkeypatch.setattr(Registry, "discover", classmethod(lambda cls, trust=True: registry))
    sent: list[tuple[str, RunManifest | None]] = []

    class _CapturingReporter:
        accepted_uncompared = False

        def __init__(
            self,
            url: str,
            *,
            api_key: str | None = None,
            deployment: DeploymentRef | None = None,
            run: RunManifest | None = None,
        ) -> None:
            self.run = run

        def submit(self, result: ScanResult, *, source: str) -> None:
            sent.append((source, self.run))

    monkeypatch.setattr("guardana.cli._reporting.HttpReporter", _CapturingReporter)

    result = runner.invoke(
        app,
        [
            "monitor",
            "--target",
            "acme-echo://support",
            "--max-cycles",
            "1",
            "--interval",
            "0",
            "--environment",
            "staging",
            "--reporter",
            "server://http://collector/findings",
        ],
    )

    assert result.exit_code == ExitCode.POLICY_FAILED, result.output
    [(source, run)] = sent
    assert run is not None
    assert run.result_summary.gate is GateOutcome.FAIL
    assert run.deployment.environment == "staging"
    assert run.target.ref == source
