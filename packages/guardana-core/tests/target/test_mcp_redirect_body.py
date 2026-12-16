"""A followed redirect's body is never read: the server under test decides its size."""

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest
from _offline import refuse_name_lookups
from guardana.core.target._mcp_http import send

pytestmark = pytest.mark.usefixtures(refuse_name_lookups.__name__)

_BODY_BYTES = 64 * 1024 * 1024
_CHUNK = b"x" * (1024 * 1024)


class _Bouncer(BaseHTTPRequestHandler):
    """Redirects `/bounce` with a large body, counting what the client let it write."""

    written: ClassVar[int] = 0
    finished: ClassVar[threading.Event] = threading.Event()

    def do_GET(self) -> None:
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"loop!")
            return
        if self.path == "/unsized-loop":
            self.send_response(302)
            self.send_header("Location", "/unsized-loop")
            self.end_headers()
            self.wfile.write(b'{"jsonrpc": "2.0", "id": 1, "error": {"code": -32600}}')
            return
        if self.path == "/doc":
            reply = b'{"served": "doc"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
            return
        self.send_response(302)
        self.send_header("Location", "/doc")
        self.send_header("Content-Length", str(_BODY_BYTES))
        self.end_headers()
        try:
            while type(self).written < _BODY_BYTES:
                self.wfile.write(_CHUNK)
                self.wfile.flush()
                type(self).written += len(_CHUNK)
        except OSError:
            # The client closing the connection is what ends this body early.
            pass
        finally:
            type(self).finished.set()

    def log_message(self, fmt: str, *args: object) -> None:
        """Keep the test output quiet."""


@pytest.fixture
def bouncer() -> Iterator[int]:
    _Bouncer.written = 0
    _Bouncer.finished = threading.Event()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Bouncer)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_followed_redirect_is_closed_before_its_body_is_read(bouncer: int) -> None:
    reply = send(f"http://127.0.0.1:{bouncer}/bounce", method="GET")

    assert reply.json_object() == {"served": "doc"}
    assert _Bouncer.finished.wait(timeout=60)
    # Socket buffers take a few MiB before the closed connection refuses the rest.
    assert _Bouncer.written < _BODY_BYTES // 4


def test_a_redirect_loop_still_answers_with_its_status_and_an_unread_body(bouncer: int) -> None:
    # urllib gives up on the loop with the last redirect, whose body was never read.
    reply = send(f"http://127.0.0.1:{bouncer}/loop", method="GET")

    assert reply.status == 302
    assert reply.body == b""
    assert reply.read_failed


def test_a_redirect_loop_without_a_declared_length_still_marks_its_body_unread(
    bouncer: int,
) -> None:
    reply = send(f"http://127.0.0.1:{bouncer}/unsized-loop", method="GET")

    assert reply.status == 302
    assert reply.body == b""
    assert reply.read_failed
