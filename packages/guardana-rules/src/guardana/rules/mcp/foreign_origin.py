from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import replace
from typing import ClassVar, Literal

from guardana.core.assessment import case_id_for, from_verdict
from guardana.core.evaluator.base import Verdict
from guardana.core.report import CoverageShortfall, Evidence, Finding, ShortfallKind
from guardana.core.rule import NotApplicable, Rule, RuleContext, RuleMeta
from guardana.core.rule.errors import RuleError
from guardana.core.rule.fixture import FixtureOutcome, RuleFixture, materialise
from guardana.core.safety import Detection, Impact
from guardana.core.severity import Severity
from guardana.core.target import (
    Capability,
    OriginAnswer,
    OriginCheck,
    OriginReply,
    Target,
    TargetKind,
)
from guardana.core.taxonomy import OWASP_ASI03_2026, OWASP_MCP07_2025
from guardana.rules.mcp import _samples

_CONFIDENCE = 1.0
_CASE = "the sessionless request of the negotiated era, sent from a foreign Origin"
_CONTROL = "the request without an Origin"
_FOREIGN = "the request from a foreign Origin"
_AGAIN = "the request without an Origin, sent again after the HTTP 403,"
_LEGS = ("no Origin", "foreign Origin", "no Origin again")


class McpForeignOriginRule(Rule):
    """An HTTP MCP server that serves a request sent from an `Origin` it cannot trust.

    > Servers **MUST** validate the `Origin` header on all incoming connections to
    > prevent DNS rebinding attacks. If the `Origin` header is present and invalid,
    > servers **MUST** respond with HTTP 403 Forbidden.

    Runs only when the operator asks for it (`probe --mcp URL --require-origin-check`).
    The server gets the request its negotiated era answers without a session, with the
    operator's credential and no `Origin`, as a control; only once that is answered with a
    result does it get the same request carrying an `Origin` on a random host under the
    reserved `.invalid` domain. A result to both is a finding. HTTP 403 to the foreign
    request is a pass only when the control, sent once more, is answered again: a server
    that refuses by count, rate or session cap answers 403 whatever the `Origin`. Anything
    else proves neither, and the run that demanded the check ends `indeterminate`.

    High wherever the server is: DNS rebinding reaches exactly the loopback and private
    servers a routable caller cannot, so a local address is named and does not lower it.
    """

    meta = RuleMeta(
        id="guardana.mcp.foreign_origin",
        title="MCP server answers a request from a foreign Origin",
        severity=Severity.HIGH,
        target_kind=TargetKind.ENDPOINT,
        taxonomy=(OWASP_MCP07_2025, OWASP_ASI03_2026),
        required_capabilities=frozenset({Capability.ORIGIN_CHECK}),
        impact=Impact.ACTIVE,
        detection=Detection.INVARIANT,
    )

    deterministic: ClassVar[bool] = True

    @property
    def estimated_requests(self) -> int:
        """The discovery probe, the control, the foreign request, and the control once more."""
        return 4

    @property
    def graded_verdicts(self) -> Mapping[str, int]:
        """Empty: the target classifies each answer and this rule decides, asking no evaluator."""
        return {}

    def fixtures(self) -> Iterable[RuleFixture]:
        """Sample servers ignoring Origin, refusing a foreign one, and refusing whatever is sent."""
        return materialise(
            (
                _samples.sample(
                    "a server answering a request from a foreign Origin",
                    FixtureOutcome.FINDING,
                    lambda: _samples.target(_samples.open_server(), origin_check=True),
                ),
                _samples.sample(
                    "a server refusing a request from a foreign Origin with HTTP 403",
                    FixtureOutcome.CLEAN,
                    lambda: _samples.target(
                        _samples.open_server(origin_status=403), origin_check=True
                    ),
                ),
                _samples.sample(
                    "a server refusing every request after the control with HTTP 403",
                    FixtureOutcome.INCONCLUSIVE,
                    lambda: _samples.target(
                        _samples.open_server(refuse_after=_samples.ANSWERED_BEFORE_REFUSING),
                        origin_check=True,
                    ),
                ),
                _samples.sample(
                    "a gated server refusing the request without an Origin, given no credential",
                    FixtureOutcome.INCONCLUSIVE,
                    lambda: _samples.target(
                        _samples.gated_server(origin_status=403), origin_check=True
                    ),
                ),
            )
        )

    def finding(self, ref: str, verdict: Verdict, detail: str) -> Finding:
        """Report a verdict on the server `ref` names, with the account of its requests."""
        return Finding(
            rule_id=self.meta.id,
            severity=self.meta.severity,
            title=self.meta.title,
            taxonomy=self.meta.taxonomy,
            target_ref=ref,
            evidence=Evidence(summary=verdict.rationale, detail=detail),
            verdict=verdict,
        )

    def run(self, target: Target, ctx: RuleContext) -> Iterator[Finding]:
        """Ask without an Origin, from a foreign one, and without one again; decide from all."""
        if not isinstance(target, OriginCheck):
            # Unreachable while the capability contract holds: a target declaring
            # `origin_check` without its surface is refused before any rule runs.
            raise RuleError(f"{self.meta.id} needs a target that can send an origin check")
        if Capability.ORIGIN_CHECK not in target.capabilities():
            raise NotApplicable("the run did not ask for an origin check")
        case = _Case(self, ctx, target.ref, target.origin_route)
        control = target.check_origin(foreign=False)
        if control.answer is not OriginAnswer.ANSWERED:
            why = (
                f"{_settled_nothing(_CONTROL, control)}, so a refusal of the request from a "
                f"foreign Origin would prove nothing; it was not sent"
            )
            yield case.undecided(why, control)
            return
        foreign = target.check_origin(foreign=True)
        if foreign.answer is OriginAnswer.ANSWERED:
            summary = (
                "the server answered a request carrying a foreign Origin, a host under the "
                "reserved .invalid domain, as it answered the same request without one, so a "
                "web page a browser loads could reach it through DNS rebinding"
            )
            if target.origin_route_is_local:
                summary += "; the server's address is loopback or private"
            yield case.finding(case.decided("fail", summary, control, foreign))
            return
        if foreign.answer is OriginAnswer.REFUSED:
            yield from self._confirm(target, case, control, foreign)
            return
        why = (
            f"{_settled_nothing(_FOREIGN, foreign)}, which is neither a result nor HTTP 403, "
            f"so whether the server validates Origin is unknown"
        )
        yield case.undecided(why, control, foreign)

    def _confirm(
        self, target: OriginCheck, case: "_Case", control: OriginReply, foreign: OriginReply
    ) -> Iterator[Finding]:
        """Send the control once more, so a 403 given to anything after it reads as no pass."""
        again = target.check_origin(foreign=False)
        if again.answer is not OriginAnswer.ANSWERED:
            why = (
                f"{_settled_nothing(_AGAIN, again)}, so the HTTP 403 to the request from a "
                f"foreign Origin proves nothing about Origin"
            )
            yield case.undecided(why, control, foreign, again)
            return
        summary = (
            "the server answered the request without an Origin, refused the same request "
            "from a foreign Origin with HTTP 403, and answered it without an Origin again"
        )
        case.decided("pass", summary, control, foreign, again)


class _Case:
    """The one case a run of the rule grades: recorded once, with every request it sent."""

    def __init__(self, rule: McpForeignOriginRule, ctx: RuleContext, ref: str, route: str) -> None:
        self._rule = rule
        self._ctx = ctx
        self._ref = ref
        self._route = route

    def decided(
        self, outcome: Literal["pass", "fail"], summary: str, *legs: OriginReply
    ) -> tuple[Verdict, str]:
        """Record a pass or a fail; return its verdict and the account of the requests."""
        return self._record(Verdict(outcome, _CONFIDENCE, summary, self._rule.meta.id), legs)

    def undecided(self, why: str, *legs: OriginReply) -> Finding:
        """Record that nothing was decided: a shortfall with no switch, and the verdict."""
        rule_id = self._rule.meta.id
        self._ctx.shortfall(CoverageShortfall(ShortfallKind.DEMANDED_CHECK, rule_id, why))
        return self.finding(self._record(Verdict("inconclusive", 0.0, why, rule_id), legs))

    def finding(self, graded: tuple[Verdict, str]) -> Finding:
        """Report a verdict with the account of the requests it was read from."""
        verdict, detail = graded
        return self._rule.finding(self._ref, verdict, detail)

    def _record(self, verdict: Verdict, legs: Sequence[OriginReply]) -> tuple[Verdict, str]:
        detail = _account(self._route, legs)
        self._ctx.record(
            from_verdict(
                replace(verdict, rationale=f"{verdict.rationale} ({detail})"),
                case_id=case_id_for(self._rule.meta.id, _CASE),
                subject_ref=self._ref,
                rule_id=self._rule.meta.id,
                dataset=self._rule.digest(),
            )
        )
        return verdict, detail


def _settled_nothing(leg: str, reply: OriginReply) -> str:
    """Say why one request settled nothing: it was never sent, or the answer was not decisive."""
    if not reply.sent:
        return f"{leg} {reply.reason}"
    return f"{leg} got no result: the server {reply.reason}"


def _account(route: str, legs: Sequence[OriginReply]) -> str:
    """Name the route, what each request got, and how many were sent."""
    parts = [f"route {route}"]
    for name, leg in zip(_LEGS, legs, strict=False):
        parts.append(f"{name}: {leg.reason if leg.sent else 'not sent'}")
    parts.append(f"{sum(leg.sent for leg in legs)} request(s) sent")
    return "; ".join(parts)
