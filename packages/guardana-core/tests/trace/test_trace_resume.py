"""Continuing a trace another process started, which is what a shell-hook agent is.

`open_trace` assumes one long-lived process holds the file. A large family of agents
does not work that way: each hook fires a separate command with a JSON payload on
stdin, so the header, the spans and the footer are written by different processes that
never see each other. Truncating the file on every event — which opening for writing
does — would leave one span per session and a header claiming the rest.

`resume_trace` is the same contract from the other side: create the file on the first
event, continue it on every later one, and refuse the ways that goes wrong: a producer
that changed its promise mid-session, a file that has already signed off, and one past
what a reader reads.
"""

import io
import json
import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path

import pytest
from guardana.core.formats._stream import open_regular_raw
from guardana.core.trace import (
    Dialect,
    Dimension,
    SideEffect,
    SinkKind,
    SinkMap,
    Span,
    SpanKind,
    ToolExecution,
    TraceTruncation,
    load,
    open_trace,
    read_trace,
    resume_trace,
    writer,
)
from guardana.core.trace.limits import MAX_RECORD_BYTES
from guardana.core.trace.writer import TraceWriteError, TraceWriter

_INSTRUMENTED = (Dimension.TOOLS, Dimension.EFFECTS)
_SINKS = SinkMap({"terminal": SinkKind.SHELL}, default=SinkKind.OTHER)


def _resume(
    path: Path,
    instrumented: tuple[Dimension, ...] = _INSTRUMENTED,
    sinks: SinkMap | None = _SINKS,
    trace_id: str = "sess-1",
) -> TraceWriter:
    return resume_trace(
        path,
        trace_id=trace_id,
        producer="acme-hook",
        instrumented=instrumented,
        sinks=sinks,
    )


def _span(span_id: str) -> Span:
    return Span(
        span_id=span_id,
        kind=SpanKind.TOOL_EXECUTION,
        name="terminal",
        tool=ToolExecution(name="terminal", mutates=True),
    )


def _records(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def test_the_first_event_of_a_session_creates_the_file(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"

    with _resume(path) as trace:
        trace.span(_span("s1"))

    assert _records(path)[0]["trace_id"] == "sess-1"


def test_a_later_event_continues_the_file_instead_of_truncating_it(tmp_path: Path) -> None:
    """The defect this exists against: one span per session, and a header over nothing."""
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as first:
        first.span(_span("s1"))
    with _resume(path) as second:
        second.span(_span("s2"))

    assert [span.span_id for span in read_trace(path, Dialect.GUARDANA).trace.spans] == ["s1", "s2"]


def test_only_one_header_is_ever_written(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    for step in range(3):
        with _resume(path) as trace:
            trace.span(_span(f"s{step}"))

    assert sum("guardana_trace" in record for record in _records(path)) == 1


def test_the_footer_counts_every_span_any_process_wrote(tmp_path: Path) -> None:
    """A count from this invocation alone would read as records lost on the way here."""
    path = tmp_path / "sess-1.jsonl"
    for step in range(3):
        with _resume(path) as trace:
            trace.span(_span(f"s{step}"))
    _resume(path).finish()

    assert _records(path)[-1] == {"guardana_trace_end": 3, "spans": 3}
    assert read_trace(path, Dialect.GUARDANA).trace.truncated is None


def test_leaving_the_block_of_a_resumed_writer_does_not_sign_the_session_off(
    tmp_path: Path,
) -> None:
    """The block is one event here, not the session — the next hook has not run yet.

    A writer that signed off whenever it let go of the file would make the first tool
    call of every out-of-process session look like the end of one.
    """
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))

    assert not any("guardana_trace_end" in record for record in _records(path))
    assert read_trace(path, Dialect.GUARDANA).trace.truncated is TraceTruncation.UNTERMINATED


def test_a_session_that_never_reached_its_last_hook_is_unterminated(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    writer = _resume(path)
    writer.span(_span("s1"))
    writer._handle.close()

    assert read_trace(path, Dialect.GUARDANA).trace.truncated is TraceTruncation.UNTERMINATED


def test_a_producer_that_changed_its_promise_mid_session_is_refused(tmp_path: Path) -> None:
    """Half a session graded under one declaration and half under another is not one run."""
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))

    with pytest.raises(TraceWriteError, match="instrumented"):
        _resume(path, instrumented=(Dimension.TOOLS,))


def test_a_second_session_writing_into_the_first_ones_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))

    with pytest.raises(TraceWriteError, match="trace_id"):
        _resume(path, trace_id="sess-2")


def test_a_file_that_already_signed_off_is_refused(tmp_path: Path) -> None:
    """It claims to be complete, and appending would make that claim false."""
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))
    _resume(path).finish()

    with pytest.raises(TraceWriteError, match="complete"):
        _resume(path)


def test_a_line_torn_off_by_a_crash_does_not_corrupt_the_next_one(tmp_path: Path) -> None:
    """The whole point of this shape is surviving a process that died. It died mid-write.

    The torn record is already lost, and refusing to continue would cost every span
    after it as well. So the file is closed off with a newline and the fragment stays
    exactly what it is: a record the reader reports as unreadable rather than one this
    writer hid by writing over it.
    """
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"span_id": "torn", "kind": "tool_ex')

    with _resume(path) as trace:
        trace.span(_span("s2"))

    read = read_trace(path, Dialect.GUARDANA)
    assert [span.span_id for span in read.trace.spans] == ["s1", "s2"]
    assert len(read.unreadable) == 1


def test_a_file_that_is_not_a_native_trace_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    path.write_text('{"resourceSpans": []}\n', encoding="utf-8")

    with pytest.raises(TraceWriteError, match="header"):
        _resume(path)


def test_an_empty_file_is_treated_as_a_session_nobody_has_started(tmp_path: Path) -> None:
    """A hook that fired, created the file and died before writing leaves exactly this."""
    path = tmp_path / "sess-1.jsonl"
    path.touch()

    with _resume(path) as trace:
        trace.span(_span("s1"))

    assert _records(path)[0]["trace_id"] == "sess-1"


def test_a_resumed_writer_refuses_an_undeclared_block_like_any_other(tmp_path: Path) -> None:
    """The declaration it enforces is the file's own, read back rather than re-supplied."""
    path = tmp_path / "sess-1.jsonl"
    started = open_trace(
        path, trace_id="sess-1", producer="acme-hook", instrumented=(Dimension.TOOLS,)
    )
    started.span(_span("s1"))
    started.close()

    with (
        _resume(path, instrumented=(Dimension.TOOLS,), sinks=None) as trace,
        pytest.raises(TraceWriteError, match="effects"),
    ):
        trace.span(
            Span(
                span_id="s2",
                kind=SpanKind.TOOL_EXECUTION,
                name="t",
                effects=(SideEffect(sink=SinkKind.SHELL, action="rm"),),
            )
        )


class _MeteredFile(io.FileIO):
    """A file that adds every byte read from it to a shared total."""

    total: list[int]

    def readinto(self, buffer: bytearray, /) -> int | None:  # type: ignore[override]
        count = super().readinto(buffer)
        self.total[0] += count or 0
        return count


@pytest.fixture
def bytes_read(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The bytes read from traces so far, in a list of one."""
    total = [0]

    def metered(path: Path) -> io.FileIO:
        with open_regular_raw(path) as raw:
            handle = _MeteredFile(os.dup(raw.fileno()), "rb")
        handle.total = total
        return handle

    monkeypatch.setattr(writer, "open_regular_raw", metered)
    monkeypatch.setattr(load, "open_regular_raw", metered)
    return total


def _padded(span_id: str) -> Span:
    return Span(span_id=span_id, kind=SpanKind.MODEL_CALL, name="x" * 1_000)


def test_an_event_late_in_a_session_reads_no_more_than_an_early_one(
    tmp_path: Path, bytes_read: list[int]
) -> None:
    path = tmp_path / "sess-1.jsonl"
    costs = []
    for step in range(200):
        before = bytes_read[0]
        with _resume(path) as trace:
            trace.span(_padded(f"s{step}"))
        costs.append(bytes_read[0] - before)

    assert path.stat().st_size > 200_000
    assert costs[-1] > 0
    assert max(costs) == max(costs[:50])


def test_signing_a_session_off_reads_the_file_once(tmp_path: Path, bytes_read: list[int]) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        for step in range(200):
            trace.span(_padded(f"s{step}"))
    size = path.stat().st_size
    bytes_read[0] = 0

    _resume(path).finish()

    assert size <= bytes_read[0] < 1.5 * size
    assert read_trace(path).trace.truncated is None


def test_a_file_over_the_byte_ceiling_is_refused_for_spans_and_for_the_footer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The span that crosses the ceiling is kept, so the file can never read as complete."""
    for module in (writer, load):
        monkeypatch.setattr(module, "MAX_TRACE_BYTES", 3_000)
    path = tmp_path / "sess-1.jsonl"
    for step in range(3):
        with _resume(path) as trace:
            trace.span(_padded(f"s{step}"))
    written = path.read_bytes()
    assert len(written) > 3_000

    with pytest.raises(TraceWriteError, match="over the 3000"):
        _resume(path)

    assert path.read_bytes() == written
    assert read_trace(path).trace.truncated is TraceTruncation.READ_LIMIT


def test_a_writer_that_crosses_the_byte_ceiling_itself_is_stopped_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for module in (writer, load):
        monkeypatch.setattr(module, "MAX_TRACE_BYTES", 3_000)
    path = tmp_path / "sess-1.jsonl"
    trace = _resume(path)
    for step in range(3):
        trace.span(_padded(f"s{step}"))

    with pytest.raises(TraceWriteError, match="over the 3000"):
        trace.span(_padded("s3"))
    with pytest.raises(TraceWriteError, match="past what a reader reads"):
        trace.finish()

    assert read_trace(path).trace.truncated is TraceTruncation.READ_LIMIT


@pytest.mark.parametrize(("spans", "whole"), [(3, True), (4, False)])
def test_a_session_is_signed_off_only_within_the_span_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spans: int, whole: bool
) -> None:
    for module in (writer, load):
        monkeypatch.setattr(module, "MAX_SPANS", 3)
    path = tmp_path / "sess-1.jsonl"
    for step in range(spans):
        with _resume(path) as trace:
            trace.span(_span(f"s{step}"))

    if whole:
        _resume(path).finish()
        assert read_trace(path).trace.truncated is None
    else:
        with pytest.raises(TraceWriteError, match="3 spans"):
            _resume(path).finish()
        assert read_trace(path).trace.truncated is TraceTruncation.READ_LIMIT


@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
def test_a_unicode_line_separator_inside_a_value_does_not_split_a_record(
    tmp_path: Path, separator: str
) -> None:
    """Another producer may write these unescaped, and JSON allows them inside a string."""
    path = tmp_path / "sess-1.jsonl"
    text = f"before{separator}after"
    header = {
        "guardana_trace": 3,
        "trace_id": "sess-1",
        "producer": {"name": text},
        "instrumented": ["effects", "tools"],
        "terminated": True,
    }
    span = {"span_id": "raw", "kind": "tool_execution", "name": text}
    path.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in (header, span)),
        encoding="utf-8",
        newline="",
    )

    with _resume(path) as trace:
        trace.span(Span(span_id="ours", kind=SpanKind.MODEL_CALL, name=text))
    _resume(path).finish()

    read = read_trace(path).trace
    assert read.provenance.producer == text
    assert [(s.span_id, s.name) for s in read.spans] == [("raw", text), ("ours", text)]
    assert (read.truncated, read.unreadable) == (None, 0)


def test_two_writers_of_one_session_keep_each_others_spans(tmp_path: Path) -> None:
    """Hooks for parallel tool calls overlap, and the first of them created the file."""
    path = tmp_path / "sess-1.jsonl"
    first = _resume(path)
    first.span(_span("s1"))
    with _resume(path) as second:
        second.span(_span("s2"))
    first.span(_span("s3"))
    first.finish()

    read = read_trace(path).trace
    assert [span.span_id for span in read.spans] == ["s1", "s2", "s3"]
    assert read.truncated is None


def test_a_trace_another_process_starts_first_is_continued_not_emptied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sess-1.jsonl"
    opened = writer._opened

    def started_meanwhile(target: Path, mode: str) -> io.TextIOBase:
        monkeypatch.setattr(writer, "_opened", opened)
        with _resume(path) as other:
            other.span(_span("other"))
        return opened(target, mode)  # type: ignore[return-value]

    monkeypatch.setattr(writer, "_opened", started_meanwhile)
    with _resume(path) as trace:
        trace.span(_span("ours"))
    _resume(path).finish()

    read = read_trace(path).trace
    assert [span.span_id for span in read.spans] == ["other", "ours"]
    assert read.truncated is None


def test_a_header_that_lands_while_the_file_is_being_looked_at_is_continued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sess-1.jsonl"
    path.touch()
    read_first = load.first_record

    def lands_meanwhile(target: Path, handle: io.BufferedReader) -> str | None:
        monkeypatch.setattr(writer, "first_record", read_first)
        with _resume(path) as other:
            other.span(_span("other"))
        return read_first(target, handle)

    monkeypatch.setattr(writer, "first_record", lands_meanwhile)
    with _resume(path) as trace:
        trace.span(_span("ours"))
    _resume(path).finish()

    read = read_trace(path).trace
    assert [span.span_id for span in read.spans] == ["other", "ours"]
    assert read.truncated is None


def _shorten(path: Path, spans: int) -> None:
    kept = b"".join(path.read_bytes().splitlines(keepends=True)[: spans + 1])
    os.truncate(path, len(kept))


@pytest.mark.parametrize(
    "last_act",
    [lambda trace: trace.span(_span("late")), TraceWriter.finish],
    ids=["span", "finish"],
)
@pytest.mark.parametrize("regrown", [0, 1, 9])
def test_a_file_shortened_under_an_open_writer_is_never_signed_off(
    tmp_path: Path, regrown: int, last_act: Callable[[TraceWriter], None]
) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        for step in range(5):
            trace.span(_span(f"s{step}"))
        _shorten(path, 1)
        with _resume(path) as other:
            for step in range(regrown):
                other.span(_span(f"other-{step}"))

        with pytest.raises(TraceWriteError, match="shortened"):
            last_act(trace)

    assert read_trace(path).trace.truncated is TraceTruncation.UNTERMINATED


def test_a_file_emptied_and_started_again_under_an_open_writer_is_never_signed_off(
    tmp_path: Path,
) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        for step in range(5):
            trace.span(_span(f"s{step}"))
        os.truncate(path, 0)
        with _resume(path) as other:
            other.span(_span("restarted"))

        with pytest.raises(TraceWriteError, match="emptied"):
            trace.finish()

    assert read_trace(path).trace.truncated is TraceTruncation.UNTERMINATED


def test_a_writer_of_a_relative_path_follows_no_change_of_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    trace = _resume(Path("sess-1.jsonl"))
    trace.span(_span("s1"))
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    trace.span(_span("s2"))
    trace.finish()

    read = read_trace(tmp_path / "sess-1.jsonl").trace
    assert [span.span_id for span in read.spans] == ["s1", "s2"]
    assert read.truncated is None


def test_a_span_after_another_writer_signed_off_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as first:
        first.span(_span("s1"))
        _resume(path).finish()

        with pytest.raises(TraceWriteError, match="complete"):
            first.span(_span("s2"))

    assert [span.span_id for span in read_trace(path).trace.spans] == ["s1"]


def test_a_line_torn_by_another_writer_between_two_spans_is_closed_off(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))
        with path.open("a", encoding="utf-8") as other:
            other.write('{"span_id": "torn", "kind": "tool_ex')
        trace.span(_span("s2"))
    _resume(path).finish()

    read = read_trace(path).trace
    assert [span.span_id for span in read.spans] == ["s1", "s2"]
    assert (read.truncated, read.unreadable) == (None, 1)


@pytest.mark.parametrize("change", ["emptied", "replaced", "removed"])
def test_a_file_that_lost_its_spans_under_an_open_writer_is_refused(
    tmp_path: Path, change: str
) -> None:
    if sys.platform == "win32" and change != "emptied":
        pytest.skip("an open file cannot be replaced or removed on Windows")
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))
        if change == "emptied":
            path.write_text("", encoding="utf-8")
        elif change == "removed":
            path.unlink()
        else:
            fresh = tmp_path / "fresh.jsonl"
            fresh.write_bytes(path.read_bytes())
            fresh.replace(path)

        with pytest.raises(TraceWriteError, match="removed, replaced, emptied or shortened"):
            trace.span(_span("s2"))


@pytest.mark.parametrize(
    "after",
    [b"\n" * 20_000, b" " * 20_000, "\u2028\n".encode() * 9_000, b"\r\n\r\n", b""],
    ids=["blank lines", "spaces", "unicode blanks", "crlf", "nothing"],
)
def test_a_footer_is_found_behind_whatever_blank_space_follows_it(
    tmp_path: Path, after: bytes
) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))
    _resume(path).finish()
    path.write_bytes(path.read_bytes().rstrip(b"\n") + b"\n"[: len(after)] + after)

    with pytest.raises(TraceWriteError, match="complete"):
        _resume(path)


@pytest.mark.parametrize("length", [7_000, 9_000, 300_000, MAX_RECORD_BYTES + 10])
def test_a_long_last_record_is_continued_after(tmp_path: Path, length: int) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(Span(span_id="long", kind=SpanKind.MODEL_CALL, name="x" * length))
    with _resume(path) as trace:
        trace.span(_span("s2"))
    _resume(path).finish()

    read = read_trace(path).trace
    over = length > MAX_RECORD_BYTES
    assert [span.span_id for span in read.spans] == (["s2"] if over else ["long", "s2"])
    assert (read.truncated, read.unreadable) == (None, int(over))


@pytest.mark.parametrize("name", ["\u00e9" * 9_000, "a" + "\u20ac" * 9_000])
def test_a_last_record_is_read_whole_when_a_read_starts_inside_a_character(
    tmp_path: Path, name: str
) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path):
        pass
    record = {"span_id": "raw", "kind": "model_call", "name": name}
    with path.open("a", encoding="utf-8") as other:
        other.write(json.dumps(record, ensure_ascii=False) + "\n")

    _resume(path).finish()

    assert read_trace(path).trace.spans[0].name == name


def test_a_session_that_is_not_utf8_is_never_signed_off(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    with _resume(path) as trace:
        trace.span(_span("s1"))
    with path.open("ab") as other:
        other.write(b'{"span_id": "\xff"}\n')
    with pytest.raises(TraceWriteError, match="utf-8"):
        _resume(path)
    with path.open("ab") as other:
        other.write(b'{"span_id": "s2"}\n' * 1_000)

    with pytest.raises(TraceWriteError, match="UTF-8"):
        _resume(path).finish()

    assert "guardana_trace_end" not in path.read_text(encoding="utf-8", errors="replace")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_a_fifo_is_refused_instead_of_waiting_for_a_writer(tmp_path: Path) -> None:
    path = tmp_path / "sess-1.jsonl"
    os.mkfifo(path)
    refusals: list[str] = []

    def resume() -> None:
        with pytest.raises(TraceWriteError) as caught:
            _resume(path)
        refusals.append(str(caught.value))

    attempt = threading.Thread(target=resume, daemon=True)
    attempt.start()
    attempt.join(timeout=30)

    assert len(refusals) == 1
    assert "not a regular file" in refusals[0]
