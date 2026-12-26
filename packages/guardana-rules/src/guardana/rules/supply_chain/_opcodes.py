"""Pickle opcodes read from a stream at least as leniently as CPython's unpicklers read them.

`pickletools.genops` reads the text arguments of protocol 0 more strictly than the unpickler
that loads the file: CPython reads INT and LONG in any base `int(s, 0)` accepts, stops a
number at its first NUL byte, and takes a GLOBAL name as UTF-8 without undoing escapes, so a
static reading built on `genops` stops where a load goes on. The opcode table and every
other argument reader are `pickletools`' own.
"""

import codecs
import io
import pickletools
import re
import warnings
from collections.abc import Callable, Iterator
from typing import IO, BinaryIO

_NUL = b"\x00"
_QUOTES = (b"'", b'"')
_LONG_SUFFIX = b"L"
_DECIMAL = re.compile(rb"-?(?:0|[1-9][0-9]*)")
_OPCODES: dict[bytes, pickletools.OpcodeInfo] = {
    op.code.encode("latin-1"): op for op in pickletools.opcodes
}

SKIPPED = "_"
"""What `skim_argument` returns for an argument it passed over."""
_KEPT_MAX_BYTES = 4096
"""The longest argument `skim_argument` keeps."""
_MODULE_MAX_BYTES = 3 * 32 * 1024
"""The longest path a system opens, 32 Ki characters on Windows, in UTF-8."""
_SEARCH_MAX_BYTES = 64 * 1024 * 1024
"""How far `skim_argument` looks for the newline that ends an argument."""
_SEARCH_BLOCK_BYTES = 64 * 1024
_NAME_PAIR = "stringnl_noescape_pair"
_LENGTH_PREFIXES = {
    pickletools.TAKEN_FROM_ARGUMENT1: (1, False),
    pickletools.TAKEN_FROM_ARGUMENT4: (4, True),
    pickletools.TAKEN_FROM_ARGUMENT4U: (4, False),
    pickletools.TAKEN_FROM_ARGUMENT8U: (8, False),
}
"""The width of each length prefix, and whether it is signed."""
_NUMBER = re.compile(rb"[\w+.\-\s]*")
_NUMBERS = frozenset({"decimalnl_short", "decimalnl_long", "floatnl"})
_MEMO_LINES = frozenset({"PUT", "GET"})


class SpelledInt(int):
    """An INT or LONG written so that unpicklers may read different numbers from it.

    C reads `010` as octal where Python refuses it, and stops at a NUL Python reads past, so
    only a plain decimal is a value every unpickler agrees on.
    """


def _agreed(text: bytes, value: int) -> int:
    return value if _DECIMAL.fullmatch(text) else SpelledInt(value)


def _line(stream: IO[bytes], *, final: bool = False) -> bytes:
    """Read a text argument; with `final`, also the last line of the stream, unterminated.

    The pure-Python unpickler joblib uses drops the last byte of such a line as if it were
    the newline, and imports the GLOBAL or INST names it gets.
    """
    data = stream.readline()
    if not data.endswith(b"\n") and not final:
        raise ValueError("no newline found when trying to read a text argument")
    return data[:-1]


def _spellings(text: bytes) -> Iterator[bytes]:
    """Yield the argument as written, then the part before its first NUL, where C stops."""
    yield text
    head = text.partition(_NUL)[0]
    if head != text:
        yield head


def _as_int(text: bytes) -> int:
    """Read `text` as an unpickler would: in base 10 (PUT, GET) or any base (INT, LONG)."""
    for spelling in _spellings(text):
        for base in (10, 0):
            try:
                return int(spelling, base)
            except ValueError:
                continue
    raise ValueError(f"no unpickler reads an integer from {text[:32]!r}")


def _read_decimalnl_short(stream: IO[bytes]) -> int:
    text = _line(stream)
    if text == b"00":
        return False
    if text == b"01":
        return True
    if text.startswith(_NUL):
        # strtol reads no digits before a NUL as 0; where the C library does not flag
        # that as an error, the unpickler accepts it.
        return SpelledInt(0)
    return _agreed(text, _as_int(text))


def _read_decimalnl_long(stream: IO[bytes]) -> int:
    text = _line(stream)
    candidates = (text[: -len(_LONG_SUFFIX)], text) if text.endswith(_LONG_SUFFIX) else (text,)
    for candidate in candidates:
        try:
            return _agreed(candidate, _as_int(candidate))
        except ValueError:
            continue
    raise ValueError(f"no unpickler reads an integer from {text[:32]!r}")


def _read_floatnl(stream: IO[bytes]) -> float:
    text = _line(stream)
    for spelling in _spellings(text):
        try:
            return float(spelling)
        except ValueError:
            continue
    raise ValueError(f"no unpickler reads a float from {text[:32]!r}")


def _read_stringnl(stream: IO[bytes]) -> str:
    text = _line(stream)
    quote = text[:1]
    if quote not in _QUOTES or not text.endswith(quote):
        raise ValueError("STRING argument is not quoted")
    # Latin-1 decodes every byte; the unpickler's own decoding differs only for bytes no
    # allowlisted name contains.
    with warnings.catch_warnings():
        # The unpickler decodes an unknown escape such as `\q` as the two characters,
        # warning about it; under an error filter the warning would stop the read.
        warnings.simplefilter("ignore", DeprecationWarning)
        return codecs.escape_decode(text[1:-1])[0].decode("latin-1")


def _read_name(stream: IO[bytes]) -> str:
    return _line(stream, final=True).decode("utf-8", "backslashreplace")


def _read_name_pair(stream: IO[bytes]) -> str:
    module = _read_name(stream)
    return f"{module} {_read_name(stream)}"


_READERS: dict[str, Callable[[IO[bytes]], object]] = {
    "decimalnl_short": _read_decimalnl_short,
    "decimalnl_long": _read_decimalnl_long,
    "floatnl": _read_floatnl,
    "stringnl": _read_stringnl,
    "stringnl_noescape": _read_name,
    "stringnl_noescape_pair": _read_name_pair,
}


def read_opcodes(stream: IO[bytes]) -> Iterator[tuple[pickletools.OpcodeInfo, object]]:
    """Yield each opcode and its argument up to and including STOP, as `genops` does.

    Raises `ValueError` where the stream stops being one any unpickler reads further.
    """
    while True:
        op = read_opcode(stream)
        yield op, None if op.arg is None else _read_argument(stream, op.arg)
        if op.name == "STOP":
            return


def read_opcode(stream: IO[bytes]) -> pickletools.OpcodeInfo:
    """Read one opcode, without its argument; raise `ValueError` for a byte that is none."""
    code = stream.read(1)
    op = _OPCODES.get(code)
    if op is None:
        raise ValueError(f"opcode {code!r} unknown" if code else "pickle ended before STOP")
    return op


def _read_argument(stream: IO[bytes], arg: pickletools.ArgumentDescriptor) -> object:
    return _READERS.get(arg.name, arg.reader)(stream)


class SkimLimitError(Exception):
    """An argument goes on past the bytes `skim_argument` may search."""


def skim_argument(stream: BinaryIO, op: pickletools.OpcodeInfo, size: int) -> object:
    """Read the argument of `op` from a stream of `size` bytes, or pass over a long one.

    A long one is `SKIPPED`, so a file of any size is followed in bounded memory. Raises
    `ValueError` where no unpickler reads on, as for a name that no module has,
    and `SkimLimitError` where the end of the argument was not found within the bound.
    """
    if op.arg is None:
        return None
    start = stream.tell()
    if op.arg.name == _NAME_PAIR:
        return _skim_names(stream)
    if (op.arg.n in _LENGTH_PREFIXES and _pass_counted(stream, op.arg.n, size)) or (
        op.arg.n == pickletools.UP_TO_NEWLINE and _pass_line(stream, op)
    ):
        return SKIPPED
    stream.seek(start)
    return _read_argument(stream, op.arg)


def _pass_counted(stream: BinaryIO, kind: int, size: int) -> bool:
    """Pass over an argument that states its length, when it is a long one."""
    width, signed = _LENGTH_PREFIXES[kind]
    length = int.from_bytes(stream.read(width), "little", signed=signed)
    if length <= _KEPT_MAX_BYTES:
        return False
    if length > size - stream.tell():
        raise ValueError("an argument runs past the end of the file")
    stream.seek(length, io.SEEK_CUR)
    return True


def _skim_names(stream: BinaryIO) -> str:
    """Return a module and the name imported from it, or the start of a long name.

    Raises `ValueError` where an unpickler finds no such module, or bytes that are not UTF-8.
    """
    module, cut = _line_start(stream, _MODULE_MAX_BYTES)
    if cut or not names_a_module(module):
        raise ValueError(f"no module has the name {module[:32]!r}")
    return f"{module} {_line_start(stream, _KEPT_MAX_BYTES)[0]}"


def _line_start(stream: BinaryIO, limit: int) -> tuple[str, bool]:
    """Read a line of UTF-8, or the start of one longer than `limit`, and whether it was cut."""
    line = stream.readline(limit + 1)
    cut = len(line) > limit
    # The start of a long line may end inside a character.
    return codecs.getincrementaldecoder("utf-8")().decode(line[:-1], final=not cut), cut


def names_a_module(text: str) -> bool:
    """Whether a module may have this name, which ends a load otherwise: no path holds a NUL.

    An import of `package.` and such an ending still runs the package. That is not counted,
    since the names in the header of an honest file read as one.
    """
    return bool(text) and "\0" not in text


def _pass_line(stream: BinaryIO, op: pickletools.OpcodeInfo) -> bool:
    """Pass over a text argument that ends at a newline, when it is a long one.

    How it starts can show that no unpickler reads it: a number is refused at its first other
    character, though C reads none past a NUL, and a STRING opens with a quote.
    """
    line = stream.readline(_KEPT_MAX_BYTES + 1)
    if op.name in _MEMO_LINES and line.startswith(_NUL):
        # Unlike an INT, which `_read_decimalnl_short` takes for a 0 there.
        raise ValueError(f"no unpickler reads the index of a {op.name} from a NUL")
    if op.arg is None or len(line) <= _KEPT_MAX_BYTES:
        return False
    if op.arg.name in _NUMBERS:
        number, nul, _ = line.partition(_NUL)
        if nul:
            _read_argument(io.BytesIO(number + nul + b"\n"), op.arg)
        elif _NUMBER.fullmatch(number) is None:
            raise ValueError(f"no unpickler reads a number from {line[:32]!r}")
    elif op.arg.name == "stringnl" and not line.startswith(_QUOTES):
        raise ValueError("STRING argument is not quoted")
    if not line.endswith(b"\n"):
        _pass_newline(stream)
    return True


def _pass_newline(stream: BinaryIO) -> None:
    """Move past the next newline; raise `ValueError` when the file holds no other."""
    for _ in range(_SEARCH_MAX_BYTES // _SEARCH_BLOCK_BYTES):
        block = stream.read(_SEARCH_BLOCK_BYTES)
        at = block.find(b"\n")
        if at >= 0:
            stream.seek(at + 1 - len(block), io.SEEK_CUR)
            return
        if not block:
            raise ValueError("no newline found when trying to read a text argument")
    raise SkimLimitError
