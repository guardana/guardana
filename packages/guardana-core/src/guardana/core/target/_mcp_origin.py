"""One request to an HTTP MCP server, with or without a foreign `Origin`, and how it was answered.

The request is the one the negotiated era answers without a session: `initialize` in the
handshake era, `server/discover` in the modern one. It carries the operator's credential and
the era's own headers, goes to the operator's URL only, once, and follows no redirect.
"""

import secrets
from collections.abc import Callable, Mapping

from guardana.core.target._mcp_http import McpError, RawReply, Sender, UnredirectedSender
from guardana.core.target._mcp_wire import Era, Wire, error_member
from guardana.core.target.origin import OriginAnswer, OriginReply
from guardana.core.usage import UsageMeter

_REQUEST_ID = 1
_CLIENT = {"name": "guardana", "version": "0"}
_FORBIDDEN = 403
_SUCCESS = range(200, 300)
_REDIRECTS = range(300, 400)
_FOREIGN_HOST_BYTES = 16


def foreign_origin() -> str:
    """Return an `Origin` no server can own: a random host under the reserved `.invalid` TLD."""
    return f"https://{secrets.token_hex(_FOREIGN_HOST_BYTES)}.invalid"


def origin_request(  # noqa: PLR0913 — the server, how to speak to it, and how to pay for it
    url: str,
    *,
    wire: Wire,
    credential: str | None,
    origin: str | None,
    send: Sender,
    meter: UsageMeter,
    learn: Callable[[str], None],
) -> OriginReply:
    """Send the era's sessionless request once, carrying `origin` when given, and classify it.

    The request is reserved on `meter` before it is sent and recorded after, so a budget with
    no room raises `BudgetExhausted` and nothing is sent. A sender that cannot hand a redirect
    back unfollowed is not asked at all.
    """
    if not isinstance(send, UnredirectedSender):
        return OriginReply(
            OriginAnswer.UNDECIDED,
            None,
            "was not asked: the configured sender cannot send a request that follows no redirect",
            sent=False,
        )
    method, params = _sessionless(wire)
    headers = wire.headers(method, credential=credential)
    if origin is not None:
        headers["Origin"] = origin
    body = wire.body(method, params, request_id=_REQUEST_ID)
    meter.reserve()
    try:
        reply = send.send_unredirected(url, body=body, headers=headers)
    except McpError as exc:
        return OriginReply(OriginAnswer.UNDECIDED, None, _no_reply(exc))
    finally:
        meter.record(None)
    issued = reply.header("Mcp-Session-Id")
    if issued:
        learn(issued)
    return classify(reply)


def classify(reply: RawReply) -> OriginReply:  # noqa: PLR0911 — one return per answer class
    """Classify one reply: a JSON-RPC result at 2xx, a 403, or anything else with its shape."""
    status = reply.status
    if status == _FORBIDDEN:
        return OriginReply(OriginAnswer.REFUSED, status, f"refused with HTTP {status}")
    if status in _REDIRECTS:
        return OriginReply(
            OriginAnswer.UNDECIDED,
            status,
            f"answered with a redirect (HTTP {status}), not followed",
        )
    if status not in _SUCCESS:
        return OriginReply(OriginAnswer.UNDECIDED, status, f"answered HTTP {status}")
    payload = reply.json_object(answering=_REQUEST_ID)
    if payload is None:
        return OriginReply(
            OriginAnswer.UNDECIDED,
            status,
            f"answered HTTP {status} with a body that is not one JSON-RPC response",
        )
    error = error_member(payload)
    if error is not None:
        return OriginReply(
            OriginAnswer.UNDECIDED,
            status,
            f"answered HTTP {status} carrying JSON-RPC error {error.get('code')}",
        )
    if not _answers_the_request(payload):
        return OriginReply(
            OriginAnswer.UNDECIDED,
            status,
            f"answered HTTP {status} with no JSON-RPC result for the request",
        )
    return OriginReply(OriginAnswer.ANSWERED, status, f"answered HTTP {status} with a result")


def _sessionless(wire: Wire) -> tuple[str, Mapping[str, object]]:
    """Name the request this era answers without a session, and its parameters."""
    if wire.era is Era.LEGACY:
        return "initialize", {
            "protocolVersion": wire.version,
            "capabilities": {},
            "clientInfo": _CLIENT,
        }
    return "server/discover", {}


def _answers_the_request(payload: Mapping[str, object]) -> bool:
    """Whether a response carries a result object under the id the request was sent with."""
    answered = payload.get("id")
    return (
        type(answered) is int
        and answered == _REQUEST_ID
        and isinstance(payload.get("result"), Mapping)
    )


def _no_reply(exc: McpError) -> str:
    """Say that no reply arrived, naming the failure's kind and never what a server sent."""
    cause = exc.__cause__
    kind = type(cause).__name__ if cause is not None else type(exc).__name__
    return f"sent no reply that could be read ({kind})"


__all__ = ["classify", "foreign_origin", "origin_request"]
