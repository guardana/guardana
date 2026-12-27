"""Compressed pickles, decompressed as joblib picks a decompressor: by the leading bytes.

`joblib.load` decompresses a file whatever it is named when its first bytes are a zlib,
gzip, bz2, lzma, xz or lz4 header, or its own legacy `ZF` header. The stdlib decodes all but
lz4. Every stream in the input is decoded back to back, as joblib's readers continue past the
end of one, up to a bound on the output and on the input read.
"""

import bz2
import io
import lzma
import os
import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import Enum, auto
from typing import IO, Protocol

_LEGACY_MAGIC = b"ZF"
_LEGACY_LENGTH_DIGITS = len(f"{2**64:#x}")
_LEGACY_HEADER = len(_LEGACY_MAGIC) + _LEGACY_LENGTH_DIGITS
_STRONG_BZ2 = re.compile(rb"BZh[1-9]")
_LZMA_MAX_DICTIONARY = 64 * 1024 * 1024
"""The largest dictionary decoded, as large as the strongest xz preset writes."""
_LZMA_MEMORY_LIMIT = 2 * _LZMA_MAX_DICTIONARY
_BLOCK_BYTES = 8 * 1024
"""Input fed to a decoder and output taken from it per call, as Python's readers do, so all they
return before damage is kept."""
MAX_STREAMS = 1024
"""Compressed streams decoded back to back in one file, and one more for each `_BLOCK_BYTES` they
decompress to, as parallel compressors write one for each block."""
_PADDED_CODECS = frozenset({"gzip", "lzma", "xz"})
"""The codecs some reader decompresses on past zero bytes behind a stream."""
_PADDING_MAX_BYTES = 64 * 1024 * 1024
"""Zero bytes behind a stream read to tell what follows them."""
_CODEC_ERRORS = (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError)
_LZMA_DAMAGE = frozenset({"Corrupt input data", "Input format not supported by decoder"})
"""What Python's `lzma` says of bytes no reader decompresses; else it names a limit of its own."""
_GZIP_MEMBER = b"\x1f\x8b\x08"
_LZIP_MAGIC = b"LZIP"
_LZMA_MAGIC = b"\x5d\x00"
_LZMA_HEADER_BYTES = 13
_LZMA_MAX_PROPERTIES = (4 * 5 + 4) * 9 + 8
_ZLIB_MAGIC = b"\x78"
_ZLIB_HEADER_MULTIPLE = 31
"""What the first two bytes of a zlib stream, as one number, are a multiple of."""
UNSIGNED_CODECS = {"lzma": (".xz", ".lzma"), "zlib": (".z",)}
"""The codecs `unsigned_codec` tells, by the suffixes that name a file after one."""


class InflateError(Exception):
    """A compressed stream could not be decoded to the point asked for: damage or a bound."""


class _Stream(Protocol):
    """One compressed stream being decoded, whatever its codec."""

    @property
    def eof(self) -> bool:
        """Whether the stream has ended."""

    @property
    def unused_data(self) -> bytes:
        """Input past the end of the stream."""

    @property
    def needs_input(self) -> bool:
        """Whether more output needs more input."""

    def feed(self, data: bytes, room: int) -> bytes:
        """Decode `data` after what was fed before, returning at most `room` bytes."""


class _ZlibStream:
    """A zlib or gzip stream, by its window bits."""

    def __init__(self, wbits: int) -> None:
        self._decoder = zlib.decompressobj(wbits)
        self._tail = b""

    @property
    def eof(self) -> bool:
        return self._decoder.eof

    @property
    def unused_data(self) -> bytes:
        return self._decoder.unused_data

    @property
    def needs_input(self) -> bool:
        return not self._tail

    def feed(self, data: bytes, room: int) -> bytes:
        out = self._decoder.decompress(self._tail + data, room)
        self._tail = self._decoder.unconsumed_tail
        return out


class _BufferedStream:
    """A bz2, lzma or xz stream, whose decoder keeps its own unread input."""

    def __init__(self, decoder: bz2.BZ2Decompressor | lzma.LZMADecompressor) -> None:
        self._decoder = decoder

    @property
    def eof(self) -> bool:
        return self._decoder.eof

    @property
    def unused_data(self) -> bytes:
        return self._decoder.unused_data

    @property
    def needs_input(self) -> bool:
        return self._decoder.needs_input

    def feed(self, data: bytes, room: int) -> bytes:
        return self._decoder.decompress(data, room)


def _lzma() -> _Stream:
    return _BufferedStream(lzma.LZMADecompressor(memlimit=_LZMA_MEMORY_LIMIT))


def _always(_head: bytes) -> bool:
    return True


def _never(_head: bytes) -> bool:
    return False


@dataclass(frozen=True, slots=True)
class _Codec:
    name: str
    magic: bytes
    start: Callable[[], _Stream] | None
    """None for a codec the stdlib cannot decode."""
    strong: Callable[[bytes], bool]
    """Whether a head this codec rejects is still a compressed file rather than other bytes."""

    refused: Callable[[bytes], bool]
    """Whether a head declares more than this scanner decodes, so it is not decoded at all."""


def _large_dictionary(head: bytes) -> bool:
    return int.from_bytes(head[1:5], "little") > _LZMA_MAX_DICTIONARY


_CODECS = (
    _Codec("zlib", _ZLIB_MAGIC, lambda: _ZlibStream(zlib.MAX_WBITS), _never, _never),
    _Codec("gzip", b"\x1f\x8b", lambda: _ZlibStream(16 + zlib.MAX_WBITS), _always, _never),
    _Codec(
        "bz2",
        b"BZ",
        lambda: _BufferedStream(bz2.BZ2Decompressor()),
        lambda head: _STRONG_BZ2.match(head) is not None,
        _never,
    ),
    _Codec("lzma", _LZMA_MAGIC, _lzma, _never, _large_dictionary),
    _Codec("xz", b"\xfd7zXZ", _lzma, _always, _never),
    _Codec("lz4", b"\x04\x22\x4d\x18", None, _always, _never),
)
_LEGACY = _Codec("joblib-zlib", _LEGACY_MAGIC, lambda: _ZlibStream(zlib.MAX_WBITS), _never, _never)
_JOINED_CODECS = frozenset({"zlib", _LEGACY.name})
"""The codecs whose streams joblib joins and other readers do not."""


@dataclass(frozen=True, slots=True)
class Inflated:
    """What decompressing one compressed file gave."""

    codec: str
    data: bytes | None
    """The decompressed bytes, or None when this scanner cannot decompress the file."""

    cut: bool = False
    """Whether bytes past `data` were left undecoded at a bound, so what follows is unknown."""

    shortfall: str | None = None
    """Why bytes past `data` were not decoded, a bound or damage; None when all were."""

    filled: bool = False
    """Whether `data` stopped at the output bound, the one shortfall a size bound names."""

    disputed: bool = False
    """Whether another reader may decompress the file to other bytes, past any bound on them."""

    agreed: int | None = None
    """How much of it comes before the first stream some readers leave out; None without one."""

    @property
    def readings(self) -> tuple[bytes, ...]:
        """What readers may get: all of `data`, and the part they agree on when it is shorter."""
        data = self.data or b""
        parted = self.agreed is not None and self.agreed < len(data)
        return (data, data[: self.agreed]) if parted else (data,)


def compressed(head: bytes) -> bool:
    """Whether joblib would decompress a file that starts with `head`."""
    return head.startswith(_LEGACY_MAGIC) or _codec_of(head) is not None


def may_decompress(head: bytes) -> bool:
    """Whether any decoder takes a file that starts with `head`, which joblib would decompress.

    joblib knows a zlib stream by its first byte, an `x`; every decoder also checks the second.
    """
    refused = head.startswith(_ZLIB_MAGIC) and int.from_bytes(head[:2]) % _ZLIB_HEADER_MULTIPLE
    return compressed(head) and not refused


def _codec_of(head: bytes) -> _Codec | None:
    """Name the codec whose signature `head` starts with, unless its decoder refuses the header."""
    codec = next((c for c in _CODECS if head.startswith(c.magic)), None)
    return None if codec is not None and codec.name == "lzma" and _picky(head) else codec


def _picky(head: bytes) -> bool:
    """Whether a decoder that tells the format by itself refuses the lzma header `head` starts with.

    It takes few of the sizes a header can declare, and one told the format takes them all.
    """
    if _large_dictionary(head):
        return False
    try:
        _lzma().feed(head[:_LZMA_HEADER_BYTES], 1)
    except lzma.LZMAError:
        return True
    return False


def unsigned_codec(head: bytes) -> str | None:
    """Name the codec `head` may start as without a signature joblib knows; None for none.

    Python's `lzma` and the `xz` command open lzip data and any lzma header too, and `zlib` a
    stream of any window size. Other data can start the same, so a name has to say so as well.
    """
    if compressed(head):
        return None
    if _starts_lzma(head):
        return "lzma"
    return "zlib" if _starts_zlib(head) else None


def named_after(name: str, codec: str) -> bool:
    """Whether the folded `name` is one of a file compressed with `codec`, from `unsigned_codec`."""
    return name.endswith(UNSIGNED_CODECS[codec])


def _starts_lzma(head: bytes) -> bool:
    """Whether `head` starts as lzip or lzma data, whatever sizes an lzma header declares.

    What it holds follows the header with a zero byte.
    """
    if head.startswith(_LZIP_MAGIC):
        return True
    return head[_LZMA_HEADER_BYTES:].startswith(b"\0") and head[0] <= _LZMA_MAX_PROPERTIES


def _starts_zlib(head: bytes) -> bool:
    method, windows, check = 0x0F, 0x80, 31
    return (
        len(head) > 1
        and head[0] & method == zlib.DEFLATED
        and head[0] < windows
        and int.from_bytes(head[:2], "big") % check == 0
    )


def _body_start(head: bytes) -> tuple[_Codec, int] | None:
    if head.startswith(_LEGACY_MAGIC):
        try:
            int(head[len(_LEGACY_MAGIC) : _LEGACY_HEADER], 16)
        except ValueError:
            return None
        return _LEGACY, _LEGACY_HEADER + (head[_LEGACY_HEADER : _LEGACY_HEADER + 1] == b" ")
    codec = _codec_of(head)
    return None if codec is None else (codec, 0)


def _blocks(source: IO[bytes], start: int, input_limit: int, cut: list[bool]) -> Iterator[bytes]:
    """Read `source` from `start` up to `input_limit` bytes; `cut[0]` says more was left."""
    source.seek(start)
    left = input_limit - start
    while left > 0:
        block = source.read(min(_BLOCK_BYTES, left))
        if not block:
            return
        left -= len(block)
        yield block
    cut[0] = bool(source.read(1))


class _Ending(Enum):
    """Why decoding the streams of a file went no further."""

    WHOLE = auto()
    """Nothing follows, or only zero bytes that readers pass over."""

    BEHIND = auto()
    """The bytes that follow start no stream."""

    PARTED = auto()
    """Another reader may decompress what follows, which this scanner does not."""

    CUT = auto()
    """The input ends inside a stream."""

    CROWDED = auto()
    """More streams follow than are decoded."""

    DAMAGED = auto()
    """A stream is damaged."""

    REFUSED = auto()
    """The codec rejected the file before anything came out of it."""


class _Streams:
    """The streams of one file, decoded back to back as far as any reader goes on.

    Readers part on what follows a stream. Python's `gzip` and the `xz` command skip zero bytes
    before a further one, where the `gzip` command stops and Python's `lzma` takes them for
    streams of its own. joblib joins zlib streams, of which `zlib.decompress` returns the first,
    and some versions of `bz2.decompress` and `lzma.decompress` leave out a damaged stream.
    """

    def __init__(
        self, codec: _Codec, start: Callable[[], _Stream], more: Callable[[], bytes]
    ) -> None:
        self._codec = codec
        self._start = start
        self._more = more
        self._made = self._begun = 0
        """How much was decoded, and how much of it before the current stream."""
        self._head = b""
        """The first bytes of the current stream, for one after the first."""
        self.count = 1
        self.ending = _Ending.WHOLE
        """Why `pieces` gave no more, once it did."""
        self.agreed: int | None = None
        """How much was decoded before the first stream that some readers leave out."""

    @property
    def unread(self) -> str | None:
        """Why a reader may get other bytes from the file than were decoded; None when none does."""
        if self.agreed is not None:
            return "contains a later stream that readers treat differently"
        if self.ending is _Ending.CROWDED:
            return f"made of more than {MAX_STREAMS} compressed streams"
        return None

    @property
    def whole(self) -> bool:
        """Whether all of the file was decoded, to the bytes any reader gets from it."""
        return self.unread is None and self.ending in (_Ending.WHOLE, _Ending.BEHIND)

    def pieces(self) -> Iterator[bytes]:
        """Decode the streams, a bounded piece at a time.

        A decoder may hold output of its last input back, so it is asked again when none is left.
        """
        stream, first, ended = self._start(), True, False
        while True:
            data = b""
            if stream.eof:
                data = self._following(stream.unused_data)
                if not data:
                    return
                stream = self._start()
            elif stream.needs_input:
                data = self._more()
                ended = not data
            try:
                piece = stream.feed(data, _BLOCK_BYTES)
            except _CODEC_ERRORS as error:
                self._stopped(error, first=first)
                return
            first = False
            if piece:
                self._made += len(piece)
                if self.count > 1 and self._codec.name in _JOINED_CODECS:
                    self._part()
                yield piece
            elif ended:
                self.ending = _Ending.CUT
                return

    def _following(self, unused: bytes) -> bytes:
        """Return the first bytes of what follows a stream, first `unused`; none to stop there."""
        self._begun = self._made
        data = unused or self._more()
        if data and self.count >= MAX_STREAMS + self._made // _BLOCK_BYTES:
            self.ending = _Ending.CROWDED
            return b""
        if data.startswith(b"\0") and self._codec.name in _PADDED_CODECS:
            data = self._behind_zeros(data)
        self.count += 1
        self._head = data = self._told_apart(data)
        return data

    def _told_apart(self, data: bytes) -> bytes:
        """Return `data` with enough behind it to tell a stream by its first bytes."""
        return data + self._more() if 0 < len(data) < len(_LZIP_MAGIC) else data

    def _behind_zeros(self, data: bytes) -> bytes:
        """Return what follows the zero bytes that `data` starts with; none when nothing does."""
        skipped = 0
        while data and not data.strip(b"\0"):
            skipped += len(data)
            if skipped > _PADDING_MAX_BYTES:
                self._part()
                return b""
            data = self._more()
        data = self._told_apart(data.lstrip(b"\0"))
        if data and (self._codec.name != "gzip" or data.startswith(_GZIP_MEMBER)):
            self._part()
        return data

    def _part(self) -> None:
        """Note that some reader leaves out the current stream, or what follows the last one."""
        if self.agreed is None:
            self.agreed = self._begun

    def _stopped(self, error: Exception, *, first: bool) -> None:
        """Note why the current stream raised `error`, on the `first` call for the file or not."""
        gave = self._made > self._begun
        left_out = self.count > 1 and gave and self._codec.name != "gzip"
        if left_out or (not first and self._read_elsewhere(error, gave=gave)):
            self.ending = _Ending.PARTED
            self._part()
        elif self.count > 1 and not gave:
            self.ending = _Ending.BEHIND
        else:
            self.ending = _Ending.REFUSED if first else _Ending.DAMAGED

    def _read_elsewhere(self, error: Exception, *, gave: bool) -> bool:
        """Whether another reader may decompress the stream that raised `error`.

        Only this scanner bounds the memory of an lzma decoder, older ones know no lzip, and
        Python's `gzip` reads a header whatever its checksum and reserved flags are.
        """
        if isinstance(error, lzma.LZMAError):
            return str(error) not in _LZMA_DAMAGE or self._head.startswith(_LZIP_MAGIC)
        return self._codec.name == "gzip" and not gave and self._head.startswith(_GZIP_MEMBER)


def inflate(source: IO[bytes], head: bytes, *, limit: int, input_limit: int) -> Inflated | None:
    """Decompress `source`, whose first bytes are `head`, as joblib would.

    None when joblib would not decompress it, or when a header that is weak evidence of
    compression is rejected with the first block fed to its codec: such bytes are read as
    they are. The output stops at `limit` bytes, the input at `input_limit` and the streams
    at `MAX_STREAMS`, each a `cut`; damage after some output keeps that output.
    """
    found = _body_start(head)
    if found is None:
        return None
    codec, body = found
    if codec.start is None or codec.refused(head):
        return Inflated(codec.name, None)
    input_cut = [False]
    blocks = _blocks(source, body, input_limit, input_cut)
    streams = _Streams(codec, codec.start, lambda: next(blocks, b""))
    out = bytearray()
    for piece in streams.pieces():
        out += piece
        if len(out) > limit:
            break
    if streams.ending is _Ending.REFUSED and not codec.strong(head):
        return None
    data, filled = bytes(out[:limit]), len(out) > limit
    damaged = streams.ending in (_Ending.REFUSED, _Ending.DAMAGED, _Ending.BEHIND)
    if damaged and not data:
        return Inflated(codec.name, None)
    shortfall = streams.unread
    if filled:
        shortfall = f"larger than {limit} bytes once decompressed"
    elif shortfall is None and input_cut[0]:
        shortfall = f"longer than {input_limit} bytes compressed"
    elif shortfall is None and damaged:
        shortfall = f"damaged after {len(data)} decompressed bytes"
    disputed = streams.unread is not None
    return Inflated(
        codec.name,
        data,
        cut=shortfall is not None and (disputed or not damaged),
        shortfall=shortfall,
        filled=filled,
        disputed=disputed,
        agreed=streams.agreed,
    )


_TAR_CODECS = frozenset({"gzip", "bz2", "xz"})
"""The codecs `tar` decompresses an archive with by its first bytes (`-z`, `-j`, `-J`)."""


def decompress(
    source: IO[bytes], head: bytes, *, limit: int, seen: Callable[[int, bytes], None]
) -> bool:
    """Decompress `source`, whose first bytes are `head`, to its end, keeping none of it.

    `seen` is given each piece after the offset it starts at. Returns whether all of it came
    out as any reader decompresses it: not when it is damaged, compressed with no codec decoded
    here or longer than `limit`.
    """
    found = _body_start(head)
    if found is None or (start := found[0].start) is None:
        return False
    source.seek(found[1])
    streams = _Streams(found[0], start, lambda: source.read(_BLOCK_BYTES))
    size = 0
    for piece in streams.pieces():
        seen(size, piece)
        size += len(piece)
        if size > limit:
            return False
    return streams.whole


class InflatingReader(io.RawIOBase):
    """A gzip, bz2 or xz file read forward as its decompressed bytes, as `tar` reads it.

    Reading past `limit` decompressed bytes, a first stream that is damaged or cut and a seek
    backwards raise `InflateError`; what a later stream leaves unread ends the file, which is
    then not `whole`. Only the bytes asked for are held in memory, so a seek forward decodes and
    drops what it passes. `seen` is given each piece as it is decompressed, after the offset it
    starts at.
    """

    def __init__(
        self,
        source: IO[bytes],
        codec: str,
        *,
        limit: int,
        seen: Callable[[int, bytes], None] | None = None,
    ) -> None:
        super().__init__()
        found = next(c for c in _CODECS if c.name == codec)
        if found.start is None:
            raise InflateError(f"{codec} cannot be decompressed")
        self.codec = codec
        self.limit = limit
        self._seen = seen
        self._position = 0
        self._pending = bytearray()
        source.seek(0)
        self._streams = _Streams(found, found.start, lambda: source.read(_BLOCK_BYTES))
        self._pieces = self._streams.pieces()

    def readable(self) -> bool:
        """Whether the stream can be read: always."""
        return True

    def read(self, size: int = -1, /) -> bytes:
        """Return up to `size` decompressed bytes, all that is left when `size` is negative."""
        while size < 0 or len(self._pending) < size:
            piece = next(self._pieces, None)
            if piece is None:
                self._refuse_a_first_stream()
                break
            if self._seen is not None:
                self._seen(self.decoded, piece)
            self._pending += piece
            if self._position + len(self._pending) > self.limit:
                raise InflateError(f"larger than {self.limit} bytes once decompressed")
        taken = len(self._pending) if size < 0 else min(size, len(self._pending))
        out = bytes(self._pending[:taken])
        del self._pending[:taken]
        self._position += taken
        return out

    def _refuse_a_first_stream(self) -> None:
        """Raise when the file ends in its first stream, which leaves nothing whole to read."""
        if self._streams.count > 1:
            return
        if self._streams.ending is _Ending.CUT:
            raise InflateError("cut off before its compressed stream ends")
        if self._streams.ending not in (_Ending.WHOLE, _Ending.BEHIND):
            raise InflateError("damaged")

    def readinto(self, buffer: object, /) -> int:
        """Read into `buffer`, as a buffered reader wrapping this stream asks."""
        if not isinstance(buffer, memoryview | bytearray):
            raise TypeError(f"decompressed bytes are read into a byte buffer, not {type(buffer)}")
        with memoryview(buffer) as view, view.cast("B") as target:
            data = self.read(len(target))
            target[: len(data)] = data
        return len(data)

    def seek(self, offset: int, whence: int = os.SEEK_SET, /) -> int:
        """Move forward to `offset`, decoding what lies between; never backwards."""
        target = offset + (self._position if whence == os.SEEK_CUR else 0)
        if whence not in (os.SEEK_SET, os.SEEK_CUR) or target < self._position:
            raise InflateError("a compressed stream is read forward only")
        while self._position < target and self.read(min(target - self._position, _BLOCK_BYTES)):
            pass
        return self._position

    def tell(self) -> int:
        """Return how many decompressed bytes were read or passed."""
        return self._position

    @property
    def whole(self) -> bool:
        """Whether, once read to its end, the file gave all that any reader makes of it."""
        return self._streams.whole

    @property
    def decoded(self) -> int:
        """Return how many bytes were decompressed, whether read yet or not."""
        return self._position + len(self._pending)


def tar_codec(head: bytes) -> str | None:
    """Name the codec `tar` would decompress a file starting with `head` with, or None."""
    codec = next((c for c in _CODECS if c.name in _TAR_CODECS and head.startswith(c.magic)), None)
    return codec.name if codec is not None and codec.strong(head) else None
