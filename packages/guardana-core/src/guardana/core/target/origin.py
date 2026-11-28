"""Whether an HTTP MCP server answers a request that a foreign `Origin` sent.

A target sends one request and classifies what came back; a rule decides what the two
answers it asked for mean together. Nothing here holds a reply body or a credential.
"""

from dataclasses import dataclass
from enum import StrEnum


class OriginAnswer(StrEnum):
    """What one origin request got back."""

    ANSWERED = "answered"
    """HTTP 2xx carrying a JSON-RPC result for the request: the server served it."""

    REFUSED = "refused"
    """HTTP 403: the server refused the request."""

    UNDECIDED = "undecided"
    """Anything else: a redirect, another status, no reply, or a reply that is not a result."""


@dataclass(frozen=True, slots=True)
class OriginReply:
    """One origin request, classified.

    `reason` says what the server did, worded to follow "the server" ("answered HTTP 400"),
    or, for a request never sent, why not. It names a status or a shape, never the reply.
    """

    answer: OriginAnswer
    status: int | None
    reason: str
    sent: bool = True
    """Whether a request left the runner; False when the check was refused before sending."""


__all__ = ["OriginAnswer", "OriginReply"]
