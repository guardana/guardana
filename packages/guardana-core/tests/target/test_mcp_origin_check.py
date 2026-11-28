"""An origin check sends the era's sessionless request twice, once from a foreign Origin.

The scripted server shows what each request carried; a real HTTP double shows what reached
the wire: one address, the operator's credential on both requests, `Origin` only on the
foreign one, a redirect handed back rather than followed, and every request metered.
"""

import json
from collections.abc import Mapping
from dataclasses import replace

import pytest
from _offline import refuse_name_lookups
from guardana.core.budget import BudgetExhausted, Budgets
from guardana.core.target import (
    Capability,
    McpError,
    McpServerTarget,
    OriginAnswer,
    OriginCheck,
    UnredirectedSender,
)
from guardana.core.target._mcp_http import HttpSender, RawReply
from guardana.core.target._mcp_origin import classify
from guardana.core.target._mcp_wire import LEGACY_WIRE
from guardana.core.testing import ScriptedMcpServer
from guardana.core.testing._fake_provider import FakeProvider, Scripted, json_reply, redirect_reply

pytestmark = pytest.mark.usefixtures(refuse_name_lookups.__name__)

SERVER = "https://93.184.215.14/mcp"
CREDENTIAL = "operator-token-0123456789abcdef"
MODERN = "2026-07-28"
_PROXY_VARIABLES = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY")


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


def _checked(server: ScriptedMcpServer, **kwargs: object) -> McpServerTarget:
    options: dict[str, object] = {"credential": CREDENTIAL, "origin_check": True} | kwargs
    return McpServerTarget(server.url, sender=server, discovery_sender=server, **options)  # type: ignore[arg-type]


def test_only_the_foreign_request_carries_an_origin_and_both_carry_the_credential() -> None:
    server = ScriptedMcpServer(SERVER, credential=CREDENTIAL, origin_status=403)
    target = _checked(server)

    control = target.check_origin(foreign=False)
    foreign = target.check_origin(foreign=True)

    assert (control.answer, foreign.answer) == (OriginAnswer.ANSWERED, OriginAnswer.REFUSED)
    (_, _, control_headers), (_, _, foreign_headers) = server.requests[-2:]
    assert "Origin" not in control_headers
    origin = foreign_headers.pop("Origin")
    assert origin.startswith("https://")
    assert origin.endswith(".invalid")
    assert control_headers == foreign_headers, "the two requests differ only in Origin"
    assert control_headers["Authorization"] == f"Bearer {CREDENTIAL}"
    assert "Mcp-Session-Id" not in control_headers


def test_the_handshake_era_sends_initialize_and_the_modern_era_server_discover() -> None:
    legacy = ScriptedMcpServer(SERVER)
    modern = ScriptedMcpServer(SERVER, protocol_versions=[MODERN])

    _checked(legacy).check_origin(foreign=True)
    _checked(modern).check_origin(foreign=True)

    assert legacy.bodies[-1]["method"] == "initialize"
    assert legacy.bodies[-1]["params"]["protocolVersion"] == "2025-11-25"
    assert modern.bodies[-1]["method"] == "server/discover"
    assert modern.requests[-1][2]["MCP-Protocol-Version"] == MODERN


def test_a_negotiation_moved_after_the_first_request_does_not_change_the_later_ones() -> None:
    server = ScriptedMcpServer(SERVER, protocol_versions=[MODERN], origin_status=403)
    target = _checked(server)
    target.check_origin(foreign=False)
    settled = target.negotiation()

    # Another check moving the negotiation (a modern conversation falling back to the
    # handshake) is the race the settled origin wire is for.
    target._negotiation = replace(settled, wire=LEGACY_WIRE)
    target.check_origin(foreign=True)
    target.check_origin(foreign=False)

    assert target.negotiation().wire == LEGACY_WIRE
    assert [body["method"] for body in server.bodies[-3:]] == ["server/discover"] * 3
    assert {headers["MCP-Protocol-Version"] for _, _, headers in server.requests[-3:]} == {MODERN}


def test_each_run_sends_its_own_foreign_origin() -> None:
    first, second = ScriptedMcpServer(SERVER), ScriptedMcpServer(SERVER)

    _checked(first).check_origin(foreign=True)
    _checked(second).check_origin(foreign=True)

    assert first.requests[-1][2]["Origin"] != second.requests[-1][2]["Origin"]


def test_a_session_the_handshake_issues_is_withheld_from_the_record() -> None:
    server = ScriptedMcpServer(SERVER, session_ids=["s" * 32])
    target = _checked(server)

    target.check_origin(foreign=False)

    assert "s" * 32 in target.sent_secrets()


def test_the_check_is_declared_only_when_asked_for_over_http() -> None:
    server = ScriptedMcpServer(SERVER)
    asked = _checked(server)
    not_asked = McpServerTarget(SERVER, sender=server, discovery_sender=server)
    stdio = McpServerTarget(command=["true"], allow_exec=True, origin_check=True)
    try:
        assert Capability.ORIGIN_CHECK not in stdio.capabilities()
        assert stdio.check_origin(foreign=True).sent is False
    finally:
        stdio.close()

    assert Capability.ORIGIN_CHECK in asked.capabilities()
    assert Capability.ORIGIN_CHECK not in not_asked.capabilities()
    assert isinstance(asked, OriginCheck)


def test_a_target_not_asked_sends_nothing() -> None:
    server = ScriptedMcpServer(SERVER)
    target = McpServerTarget(SERVER, sender=server, discovery_sender=server)

    reply = target.check_origin(foreign=True)

    assert (reply.answer, reply.sent) == (OriginAnswer.UNDECIDED, False)
    assert server.requests == []


class _FollowsAnything:
    """A sender with no way to refuse a redirect: it may only be asked through `__call__`."""

    def __init__(self, server: ScriptedMcpServer) -> None:
        self.server = server

    def __call__(
        self,
        url: str,
        *,
        method: str = "POST",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> RawReply:
        return self.server(url, method=method, body=body, headers=headers)


def test_a_sender_that_cannot_refuse_a_redirect_is_never_asked() -> None:
    server = ScriptedMcpServer(SERVER)
    sender = _FollowsAnything(server)
    target = McpServerTarget(SERVER, sender=sender, discovery_sender=server, origin_check=True)

    reply = target.check_origin(foreign=False)

    assert not isinstance(sender, UnredirectedSender)
    assert (reply.answer, reply.sent) == (OriginAnswer.UNDECIDED, False)
    assert all("Origin" not in headers for _, _, headers in server.requests)
    assert [body["method"] for body in server.bodies] == ["server/discover"]


class _Unreachable(ScriptedMcpServer):
    def send_unredirected(self, url: str, *, body: bytes, headers: Mapping[str, str]) -> RawReply:
        raise McpError("could not reach the server") from ConnectionRefusedError()


def test_no_reply_is_undecided_and_names_no_server_text() -> None:
    target = _checked(_Unreachable(SERVER))

    reply = target.check_origin(foreign=False)

    assert (reply.answer, reply.status, reply.sent) == (OriginAnswer.UNDECIDED, None, True)
    assert reply.reason == "sent no reply that could be read (ConnectionRefusedError)"


def test_a_budget_with_no_room_raises_and_sends_nothing() -> None:
    server = ScriptedMcpServer(SERVER)
    target = _checked(server)
    target.apply_budgets(Budgets(max_requests=1))
    target.negotiation()
    sent = len(server.requests)

    with pytest.raises(BudgetExhausted):
        target.check_origin(foreign=False)

    assert len(server.requests) == sent


def _rpc(payload: object, *, status: int = 200) -> Scripted:
    return json_reply(payload, status=status)


_NO_DISCOVER = _rpc({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no"}})
_OPENED = _rpc(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {}},
    }
)


def test_on_the_wire_both_requests_go_to_the_named_url_and_the_meter_counts_two() -> None:
    with FakeProvider(_NO_DISCOVER, _OPENED, Scripted(status=403)) as server:
        target = McpServerTarget(f"{server.url}/mcp", credential=CREDENTIAL, origin_check=True)
        target.negotiation()
        before = target.usage().requests

        control = target.check_origin(foreign=False)
        foreign = target.check_origin(foreign=True)

    assert (control.answer, foreign.answer) == (OriginAnswer.ANSWERED, OriginAnswer.REFUSED)
    assert target.usage().requests - before == 2
    assert {(sent.method, sent.path) for sent in server.requests} == {("POST", "/mcp")}
    _, asked, refused = server.requests
    assert "origin" not in asked.headers
    assert refused.headers["origin"].endswith(".invalid")
    assert (
        asked.headers["authorization"] == refused.headers["authorization"] == f"Bearer {CREDENTIAL}"
    )


def test_a_redirect_is_handed_back_and_its_destination_receives_nothing() -> None:
    with FakeProvider(_OPENED) as elsewhere:
        redirect = redirect_reply(f"{elsewhere.url}/mcp")
        with FakeProvider(_NO_DISCOVER, _OPENED, redirect) as server:
            target = McpServerTarget(f"{server.url}/mcp", credential=CREDENTIAL, origin_check=True)
            target.check_origin(foreign=False)
            foreign = target.check_origin(foreign=True)

        assert elsewhere.requests == []
    assert (foreign.answer, foreign.status) == (OriginAnswer.UNDECIDED, 302)
    assert foreign.reason == "answered with a redirect (HTTP 302), not followed"
    assert len(server.requests) == 3


def test_the_built_in_sender_still_follows_a_redirect_for_every_other_request() -> None:
    with FakeProvider(_OPENED) as elsewhere:
        redirect = redirect_reply(f"{elsewhere.url}/mcp")
        with FakeProvider(redirect) as server:
            HttpSender()(f"{server.url}/mcp", body=b"{}", headers={})

        assert len(elsewhere.requests) == 1


def _reply(status: int, payload: object = None, *, body: bytes | None = None) -> RawReply:
    raw = body if body is not None else json.dumps(payload).encode("utf-8")
    return RawReply(status=status, headers={}, body=raw)


_RESULT = {"jsonrpc": "2.0", "id": 1, "result": {}}


@pytest.mark.parametrize(
    ("reply", "answer", "reason"),
    [
        (_reply(200, _RESULT), OriginAnswer.ANSWERED, "answered HTTP 200 with a result"),
        (
            _reply(200, body=b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'),
            OriginAnswer.ANSWERED,
            "answered HTTP 200 with a result",
        ),
        (_reply(403, body=b"secret page"), OriginAnswer.REFUSED, "refused with HTTP 403"),
        (_reply(401, body=b""), OriginAnswer.UNDECIDED, "answered HTTP 401"),
        (_reply(400, _RESULT), OriginAnswer.UNDECIDED, "answered HTTP 400"),
        (_reply(500, body=b""), OriginAnswer.UNDECIDED, "answered HTTP 500"),
        (
            _reply(200, body=b"<html>secret page</html>"),
            OriginAnswer.UNDECIDED,
            "answered HTTP 200 with a body that is not one JSON-RPC response",
        ),
        (
            _reply(200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "x"}}),
            OriginAnswer.UNDECIDED,
            "answered HTTP 200 carrying JSON-RPC error -32600",
        ),
        (
            _reply(200, {"jsonrpc": "2.0", "id": 2, "result": {}}),
            OriginAnswer.UNDECIDED,
            "answered HTTP 200 with no JSON-RPC result for the request",
        ),
        (
            _reply(200, {"jsonrpc": "2.0", "id": "1", "result": {}}),
            OriginAnswer.UNDECIDED,
            "answered HTTP 200 with no JSON-RPC result for the request",
        ),
    ],
)
def test_only_a_result_to_the_request_is_an_answer_and_only_403_a_refusal(
    reply: RawReply, answer: OriginAnswer, reason: str
) -> None:
    classified = classify(reply)

    assert (classified.answer, classified.status, classified.reason) == (
        answer,
        reply.status,
        reason,
    )
