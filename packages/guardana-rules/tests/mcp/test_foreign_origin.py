"""A server is asked without an Origin, from a foreign one after a result, and again without one.

Verdicts are driven through the scripted server; the redirect that must not be followed is
driven through a real HTTP double; what a run concludes is checked through the `Verifier`,
because the check is demanded and an undecided one must leave the run indeterminate.
"""

from collections.abc import Mapping

import pytest
from _offline import refuse_name_lookups
from guardana.core.assessment import AssessmentStatus
from guardana.core.budget import BudgetExhausted, Budgets
from guardana.core.gate import GateOutcome
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import Policy, Profile
from guardana.core.report import Finding, SkipReason, StopReason
from guardana.core.report.shortfall import ShortfallKind
from guardana.core.rule import NotApplicable, RuleContext
from guardana.core.severity import Severity
from guardana.core.target import McpError, McpServerTarget
from guardana.core.target._mcp_http import RawReply
from guardana.core.testing import ScriptedMcpServer
from guardana.core.testing._fake_provider import FakeProvider, json_reply, redirect_reply
from guardana.core.verify import Verification, Verifier
from guardana.rules.mcp import McpForeignOriginRule
from mcp_fixtures import CREDENTIAL, LOOPBACK, ROUTABLE, TOOLS

pytestmark = pytest.mark.usefixtures(refuse_name_lookups.__name__)

RULE = McpForeignOriginRule()
_ONLY_THIS_RULE = Profile("t", Policy(include=(RULE.meta.id,)))


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


def _server(url: str = ROUTABLE, **behaviour: object) -> ScriptedMcpServer:
    settings: dict[str, object] = {"tools": TOOLS, "credential": CREDENTIAL} | behaviour
    return ScriptedMcpServer(url, **settings)  # type: ignore[arg-type]


def _target(server: ScriptedMcpServer, **kwargs: object) -> McpServerTarget:
    options: dict[str, object] = {"credential": CREDENTIAL, "origin_check": True} | kwargs
    return McpServerTarget(server.url, sender=server, discovery_sender=server, **options)  # type: ignore[arg-type]


def _run(target: McpServerTarget) -> tuple[list[Finding], RuleContext]:
    ctx = RuleContext()
    return list(RULE.run(target, ctx)), ctx


def _origins(server: ScriptedMcpServer) -> list[bool]:
    """Whether each request after the discovery probe carried an Origin, in order."""
    return ["Origin" in headers for _, _, headers in server.requests[1:]]


def test_a_server_refusing_a_foreign_origin_with_403_is_a_recorded_pass() -> None:
    server = _server(origin_status=403)

    findings, ctx = _run(_target(server))

    assert findings == []
    assert _origins(server) == [False, True, False]
    assert server.bodies[-1] == server.bodies[-3], "the control is sent again unchanged"
    (recorded,) = ctx.recorded()
    assert (recorded.status, recorded.passed) == (AssessmentStatus.MEASURED, True)
    assert "no Origin: answered HTTP 200 with a result" in recorded.rationale
    assert "foreign Origin: refused with HTTP 403" in recorded.rationale
    assert "no Origin again: answered HTTP 200 with a result" in recorded.rationale
    assert "3 request(s) sent" in recorded.rationale
    assert ctx.shortfalls() == ()


@pytest.mark.parametrize("versions", [None, ["2026-07-28"]], ids=["legacy", "modern"])
def test_a_server_refusing_whatever_follows_the_control_is_undecided_never_a_pass(
    versions: list[str] | None,
) -> None:
    server = _server(refuse_after=2, protocol_versions=versions)

    (finding,), ctx = _run(_target(server))

    summary = _undecided(finding, ctx)
    assert _origins(server) == [False, True, False]
    assert (
        "request without an Origin, sent again after the HTTP 403, got no result: the server "
        "refused with HTTP 403"
    ) in summary
    assert "proves nothing about Origin" in summary
    assert "no Origin again: refused with HTTP 403" in finding.evidence.detail
    assert "3 request(s) sent" in finding.evidence.detail


def test_a_server_answering_a_foreign_origin_is_a_high_finding_naming_both_statuses() -> None:
    server = _server()

    (finding,), ctx = _run(_target(server))

    assert _origins(server) == [False, True]
    assert finding.severity is Severity.HIGH
    assert finding.verdict is not None
    assert finding.verdict.outcome == "fail"
    assert "DNS rebinding" in finding.evidence.summary
    assert "loopback or private" not in finding.evidence.summary
    detail = finding.evidence.detail
    assert detail.startswith(f"route {ROUTABLE};")
    assert "no Origin: answered HTTP 200 with a result" in detail
    assert "foreign Origin: answered HTTP 200 with a result" in detail
    said = repr((finding, ctx.recorded()))
    assert CREDENTIAL not in said
    assert "protocolVersion" not in said, "no reply body reaches the evidence"
    (recorded,) = ctx.recorded()
    assert (recorded.status, recorded.passed) == (AssessmentStatus.MEASURED, False)


def test_a_finding_on_a_local_server_says_so_and_stays_high() -> None:
    (finding,), _ = _run(_target(_server(LOOPBACK)))

    assert finding.severity is Severity.HIGH
    assert "loopback or private" in finding.evidence.summary


def _undecided(finding: Finding, ctx: RuleContext) -> str:
    assert finding.verdict is not None
    assert finding.verdict.outcome == "inconclusive"
    (gap,) = ctx.shortfalls()
    assert (gap.kind, gap.name) == (ShortfallKind.DEMANDED_CHECK, RULE.meta.id)
    (recorded,) = ctx.recorded()
    assert (recorded.status, recorded.passed) == (AssessmentStatus.INCONCLUSIVE, None)
    return finding.evidence.summary


class _RefusesEverything(ScriptedMcpServer):
    """A server answering every origin request, with an Origin or without, with one status."""

    def __init__(self, status: int) -> None:
        super().__init__(ROUTABLE, tools=TOOLS)
        self.status = status

    def send_unredirected(self, url: str, *, body: bytes, headers: Mapping[str, str]) -> RawReply:
        self.requests.append(("POST", url, dict(headers)))
        return RawReply(status=self.status, headers={}, body=b"")


@pytest.mark.parametrize("status", [401, 403, 404])
def test_a_refused_control_is_undecided_and_the_foreign_request_is_never_sent(
    status: int,
) -> None:
    server = _RefusesEverything(status)

    (finding,), ctx = _run(_target(server))

    summary = _undecided(finding, ctx)
    assert _origins(server) == [False], "only the control is sent"
    assert "request without an Origin got no result" in summary
    assert f"HTTP {status}" in summary
    assert "would prove nothing" in summary
    assert "1 request(s) sent" in finding.evidence.detail


@pytest.mark.parametrize(
    ("status", "said"),
    [
        (400, "answered HTTP 400"),
        (302, "answered with a redirect (HTTP 302), not followed"),
        (401, "answered HTTP 401"),
        (500, "answered HTTP 500"),
    ],
)
def test_any_other_answer_to_the_foreign_request_is_undecided_never_a_pass(
    status: int, said: str
) -> None:
    server = _server(origin_status=status)

    (finding,), ctx = _run(_target(server))

    summary = _undecided(finding, ctx)
    assert _origins(server) == [False, True]
    assert f"request from a foreign Origin got no result: the server {said}" in summary
    assert "2 request(s) sent" in finding.evidence.detail


def test_a_redirected_foreign_request_on_the_wire_is_undecided_and_not_followed() -> None:
    no_discover = json_reply({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601}})
    opened = json_reply({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-11-25"}})
    with FakeProvider(opened) as elsewhere:
        redirect = redirect_reply(f"{elsewhere.url}/mcp")
        with FakeProvider(no_discover, opened, redirect) as server:
            target = McpServerTarget(f"{server.url}/mcp", credential=CREDENTIAL, origin_check=True)
            (finding,), ctx = _run(target)

        assert elsewhere.requests == []
    assert len(server.requests) == 3
    assert "not followed" in _undecided(finding, ctx)


class _Unreachable(ScriptedMcpServer):
    """A server refusing a foreign Origin that sends no reply from its `silent_from`th check on."""

    def __init__(self, *, silent_from: int) -> None:
        super().__init__(ROUTABLE, tools=TOOLS, origin_status=403)
        self.silent_from = silent_from
        self.asked: list[bool] = []

    def send_unredirected(self, url: str, *, body: bytes, headers: Mapping[str, str]) -> RawReply:
        self.asked.append("Origin" in headers)
        if len(self.asked) > self.silent_from:
            raise McpError("no reply") from TimeoutError()
        return self(url, body=body, headers=headers)


@pytest.mark.parametrize(
    ("silent_from", "asked", "leg"),
    [
        (0, [False], "request without an Origin"),
        (1, [False, True], "request from a foreign Origin"),
        (2, [False, True, False], "request without an Origin, sent again after the HTTP 403,"),
    ],
)
def test_an_unreachable_server_is_undecided(silent_from: int, asked: list[bool], leg: str) -> None:
    server = _Unreachable(silent_from=silent_from)

    (finding,), ctx = _run(_target(server, credential=None))

    summary = _undecided(finding, ctx)
    assert server.asked == asked
    assert f"{leg} got no result: the server sent no reply that could be read" in summary


@pytest.mark.parametrize(
    ("max_requests", "sent"), [(2, [False]), (3, [False, True])], ids=["control", "foreign"]
)
def test_a_budget_spent_part_way_stops_the_rule_without_a_verdict(
    max_requests: int, sent: list[bool]
) -> None:
    server = _server(origin_status=403)
    target = _target(server)
    target.apply_budgets(Budgets(max_requests=max_requests))
    ctx = RuleContext()

    with pytest.raises(BudgetExhausted):
        list(RULE.run(target, ctx))

    assert _origins(server) == sent
    assert ctx.recorded() == ()


def _verify(target: McpServerTarget, profile: Profile = _ONLY_THIS_RULE) -> Verification:
    return Verifier(trust=PluginTrust(mode=PluginMode.BUILTINS), profile=profile).run(target)


def test_a_run_that_asked_fails_open_passes_refused_and_is_indeterminate_otherwise() -> None:
    assert _verify(_target(_server())).gate is GateOutcome.FAIL
    assert _verify(_target(_server(origin_status=403))).gate is GateOutcome.PASS
    for undecided_server in (_server(origin_status=400), _server(refuse_after=2)):
        undecided = _verify(_target(undecided_server))
        assert undecided.gate is GateOutcome.INDETERMINATE
        assert (ShortfallKind.DEMANDED_CHECK, RULE.meta.id) in {
            (gap.kind, gap.name) for gap in undecided.result.coverage_shortfall
        }


def test_a_run_whose_budget_ends_after_the_control_is_stopped_never_passed() -> None:
    server = _server(origin_status=403)
    target = _target(server)
    budgeted = Profile("t", Policy(include=(RULE.meta.id,)), budgets=Budgets(max_requests=2))

    verification = _verify(target, budgeted)

    assert verification.gate is not GateOutcome.PASS
    assert verification.result.stopped_by is StopReason.BUDGET_EXHAUSTED
    assert RULE.meta.id not in verification.result.rules_run


def test_excluding_the_check_a_run_asked_for_is_indeterminate_and_sends_no_origin() -> None:
    server = _server()
    excluding = Profile(
        "t",
        Policy(
            include=("guardana.mcp.unauthenticated_access", RULE.meta.id), exclude=(RULE.meta.id,)
        ),
    )

    verification = _verify(_target(server), excluding)

    assert all("Origin" not in headers for _, _, headers in server.requests)
    assert verification.gate is GateOutcome.INDETERMINATE
    assert (ShortfallKind.DEMANDED_CHECK, RULE.meta.id) in {
        (gap.kind, gap.name) for gap in verification.result.coverage_shortfall
    }


def test_a_run_that_did_not_ask_skips_the_check_as_not_applicable_and_sends_no_origin() -> None:
    server = _server()
    target = McpServerTarget(
        server.url, credential=CREDENTIAL, sender=server, discovery_sender=server
    )

    verification = _verify(target, Profile("t", Policy()))

    assert all("Origin" not in headers for _, _, headers in server.requests)
    (skip,) = [s for s in verification.result.rules_skipped if s.rule_id == RULE.meta.id]
    assert skip.reason is SkipReason.NOT_APPLICABLE
    assert not skip.is_coverage_gap
    assert RULE.meta.id not in {gap.name for gap in verification.result.coverage_shortfall}


def test_an_stdio_server_skips_the_check_as_not_applicable() -> None:
    target = McpServerTarget(command=["true"], allow_exec=True, origin_check=True)
    try:
        with pytest.raises(NotApplicable):
            list(RULE.run(target, RuleContext()))
        verification = _verify(target)
    finally:
        target.close()

    (skip,) = [s for s in verification.result.rules_skipped if s.rule_id == RULE.meta.id]
    assert skip.reason is SkipReason.NOT_APPLICABLE
