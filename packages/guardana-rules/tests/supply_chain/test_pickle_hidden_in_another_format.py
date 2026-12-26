"""What an unpickler reaches in a file whose first bytes belong to another format.

A safetensors file starts with a length whose low byte is often a pickle opcode, so only an
import that an unpickler gets to tells a pickle hidden there from an honest file. Nothing is
imported or called: the real unpicklers these tests compare with stop at the first name.
"""

import io
import json
import pickle
import random
import struct
from pathlib import Path
from typing import Any, BinaryIO

import pytest
from guardana.rules.supply_chain import _opcodes, pickle_opcode
from guardana.rules.supply_chain._opcodes import names_a_module
from guardana.rules.supply_chain.pickle_opcode import unpickles_into_an_import

_LONG = _opcodes._KEPT_MAX_BYTES + 1
_TOO_LONG = _opcodes._MODULE_MAX_BYTES
_IMPORT = b"cos\ngetcwd\n"
_STRINGS = b"\x8c\x02os\x8c\x06getcwd"
_MAGIC = pickle.dumps(pickle_opcode._LEGACY_MAGIC, protocol=2)


def _walk(data: bytes, *, text: bool = False) -> bool:
    return unpickles_into_an_import(io.BufferedReader(io.BytesIO(data)), len(data), text=text)


def _counted(opcode: bytes, data: bytes) -> bytes:
    return opcode + struct.pack("<I", len(data)) + data


def _frame(size: int) -> bytes:
    return b"\x95" + struct.pack("<Q", size)


def _stacked(module: str, name: str = "x") -> bytes:
    return b"".join(_counted(b"X", part.encode()) for part in (module, name)) + b"\x93"


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(_IMPORT, id="GLOBAL"),
        pytest.param(b"(ios\ngetcwd\n", id="INST"),
        pytest.param(b"ios\ngetcwd\n", id="INST without a MARK, which Python imports first"),
        pytest.param(_STRINGS + b"\x93", id="STACK_GLOBAL"),
        pytest.param(_counted(b"X", b"a" * _LONG) + _IMPORT, id="behind a long string"),
        pytest.param(b"V" + b"a" * _LONG + b"\n" + _IMPORT, id="behind a long line"),
        pytest.param(b"S'" + b"a" * _LONG + b"'\n" + _IMPORT, id="behind a long quoted line"),
        pytest.param(b"F1." + b"0" * _LONG + b"\n" + _IMPORT, id="behind a long number"),
        pytest.param(b"I1\0" + b"{" * _LONG + b"\n" + _IMPORT, id="behind a number cut by a NUL"),
        pytest.param(b"cos\n" + b"path.os." * _LONG + b"getcwd\n", id="a long name"),
        pytest.param(b"cos\n" + b"a" * (_LONG - 1) + b".b\n", id="a name cut after a dot"),
        pytest.param(b"cos\n" + b"a" * (_LONG - 2) + b"\xc3\xa9\n", id="a name cut in a character"),
        pytest.param(b"c" + b"a" * (_TOO_LONG - 1) + b"\nb\n", id="a module as long as a path"),
        pytest.param(b"V" + b"a" * (_LONG - 1) + b"\n" + _IMPORT, id="behind a line just past it"),
        pytest.param(b'cos\n{"' + b"a" * _LONG + b"\n", id="a long name that is no identifier"),
        pytest.param(b'c{"a"\nb\n', id="a module that is no identifier"),
        pytest.param(b"cunittest.mock\ncall.a b\n" + _IMPORT, id="a harmless name first"),
        pytest.param(b"c.os\ngetcwd\n", id="a module after a dot"),
        pytest.param(b"c os\ngetcwd\n", id="a module after a space"),
        pytest.param(
            _STRINGS[:4] + _counted(b"X", b"a" * _LONG) + b"\x93", id="a long name on the stack"
        ),
        pytest.param(b"Np1\0" + b"a" * _LONG + b"\n" + _IMPORT, id="behind a long memo slot"),
        pytest.param(
            _STRINGS[:4]
            + (b"p0\0" + b"a" * _LONG + b"\n")
            + (_counted(b"X", b"") + b"\x94h\0" + _counted(b"X", b"getcwd") + b"\x93"),
            id="a name from a slot with a long number",
        ),
        pytest.param(b"Ng1" + b"0" * _LONG + b"\n0" + _IMPORT, id="behind a long memo lookup"),
        pytest.param(b"N." + _IMPORT, id="in the next pickle"),
        pytest.param(_MAGIC + b"Pkey\n." + _IMPORT, id="after ids a legacy load takes"),
        pytest.param(b"(N.Pkey\n." + _IMPORT, id="after an id in a later pickle"),
        pytest.param(b"\x82\x01)R", id="a call of what an extension code names"),
        pytest.param(b"h\x00" + _STRINGS[:4] + b"\x93", id="a name that cannot be followed"),
        pytest.param(_frame(2) + _counted(b"X", b"os"), id="a read across the end of a frame"),
        pytest.param(
            _frame(2) + b"X\x01" + b"\x01\0\0\0a", id="a read across it with too few bytes after it"
        ),
        pytest.param(
            _frame(_LONG + 9) + b"I" + b"x" * (_LONG + 8) + b"1\n" + _IMPORT,
            id="a line that no number starts, read on past the end of its frame",
        ),
        pytest.param(_frame(9) + b"N." + bytes(7), id="a STOP inside a frame"),
        pytest.param(_frame(10) + _frame(0) + b"N", id="a frame inside another"),
        pytest.param(_frame(9) + _frame(1) + b"N" + _IMPORT, id="a frame where another ends"),
        pytest.param(b"]0" * pickle_opcode._FOLLOWED_MAX_OPCODES, id="more opcodes than followed"),
        pytest.param(b"N." * pickle_opcode._FOLLOWED_MAX_OPCODES, id="more pickles than followed"),
    ],
)
def test_an_import_an_unpickler_reaches_or_may_reach_counts(data: bytes) -> None:
    assert _walk(data) is True


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="nothing"),
        pytest.param(b"N.", id="a pickle without an import"),
        pytest.param(b"\xff" + _IMPORT, id="a byte that is no opcode"),
        pytest.param(b"0" + _IMPORT, id="a pop of an empty stack"),
        pytest.param(b"p0\n" + _IMPORT, id="a memo slot with nothing to fill it"),
        pytest.param(b"X" + struct.pack("<I", 2**30) + _IMPORT, id="a string past the end"),
        pytest.param(b"\x8e" + struct.pack("<Q", 2**63 - 1) + _IMPORT, id="bytes no file holds"),
        pytest.param(b"T" + struct.pack("<i", -1) + _IMPORT, id="a string of negative length"),
        pytest.param(b"V" + b"a" * _LONG, id="a long line without an end"),
        pytest.param(b"S" + b"a" * _LONG + b"\n" + _IMPORT, id="a long line without a quote"),
        pytest.param(b"L1{" + b"a" * _LONG + b"\n" + _IMPORT, id="a long line that is no number"),
        pytest.param(b"L\0" + b"a" * _LONG + b"\n" + _IMPORT, id="a NUL before any digit"),
        pytest.param(b"Np\0\n" + _IMPORT, id="a memo slot that opens with a NUL"),
        pytest.param(b"Np\0" + b"a" * _LONG + b"\n" + _IMPORT, id="a long one that does"),
        pytest.param(b"Np0\ng\0" + b"a" * _LONG + b"\n" + _IMPORT, id="a memo lookup that does"),
        pytest.param(
            b"c" + b"a" * _TOO_LONG + b"\ngetcwd\n" + _IMPORT, id="a module too long to exist"
        ),
        pytest.param(b"c\ngetcwd\n" + _IMPORT, id="a module without a name"),
        pytest.param(b"cos\0\ngetcwd\n" + _IMPORT, id="a module with a NUL"),
        pytest.param(b"cos.\0\ngetcwd\n" + _IMPORT, id="a package before a NUL"),
        pytest.param(b"cos." + b"\xc3\xa9" * _TOO_LONG, id="a package before a name too long"),
        pytest.param(b"c\xff\ngetcwd\n" + _IMPORT, id="a module that is not UTF-8"),
        pytest.param(b"cos\n\xff\n" + _IMPORT, id="a name that is not UTF-8"),
        pytest.param(b"cos\n\xc3?", id="a last name that ends inside a character"),
        pytest.param(_stacked("") + _IMPORT, id="a module without a name on the stack"),
        pytest.param(_stacked("os\0") + _IMPORT, id="a module with a NUL on the stack"),
        pytest.param(b"\x93" + _IMPORT, id="STACK_GLOBAL with nothing on the stack"),
        pytest.param(b"Pkey\n" + _IMPORT, id="a persistent id no loader looks up"),
        pytest.param(b"\x82\x01.", id="an extension code nothing calls"),
        pytest.param(b"\x82\x00" + _IMPORT, id="an extension code no registry holds"),
        pytest.param(b"\x80\x04" + _frame(2) + b"N.", id="a framed pickle without an import"),
        pytest.param(_frame(9) + _frame(1) + b"N.", id="a frame where another ends"),
        pytest.param(_frame(3) + b"Ix\n", id="no number in a frame that ends the file"),
        pytest.param(_frame(2**40) + b"Ix\n" + _IMPORT, id="no number in a frame no file holds"),
        pytest.param(
            _frame(1) + _counted(b"X", b"a") + b".", id="an argument that starts where a frame ends"
        ),
        pytest.param(
            _frame(2**40) + _frame(1) + b"N" + _IMPORT, id="a frame inside one no file holds"
        ),
    ],
)
def test_bytes_that_no_unpickler_reads_as_far_as_an_import_do_not_count(data: bytes) -> None:
    assert _walk(data) is False


@pytest.mark.parametrize(
    ("data", "imports"),
    [
        pytest.param(b"N." + _IMPORT, True, id="GLOBAL of a callable"),
        pytest.param(b"(ios\ngetcwd\n", True, id="INST of a callable"),
        pytest.param(b"ctorch.nn\nModule.to\n", True, id="names with dots"),
        pytest.param(_STRINGS + b"\x93", True, id="STACK_GLOBAL, which no text spells"),
        pytest.param(b"created by lab\nversion 2\n", False, id="two lines of words"),
        pytest.param(b"(c) 2026 Lab\nAll rights reserved\n", False, id="a copyright line"),
        pytest.param(b"(in 2026\nin the lab\n", False, id="words behind an INST"),
    ],
)
def test_lines_of_text_count_only_when_they_name_a_callable(data: bytes, imports: bool) -> None:
    """A format that may start with free text; any other counts every import."""
    assert _walk(data, text=True) is imports
    assert _walk(data)


def test_a_line_that_goes_on_past_the_bytes_searched_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = b"V" + b"a" * 3 * _opcodes._SEARCH_BLOCK_BYTES + b"\n."
    assert _walk(data) is False

    monkeypatch.setattr(_opcodes, "_SEARCH_MAX_BYTES", 2 * _opcodes._SEARCH_BLOCK_BYTES)

    assert _walk(data) is True
    # Refused whatever its line holds, so the end of the line is not looked for.
    assert _walk(b"p1\0" + data) is False
    assert _walk(b"P" + data) is False


class _Counted(io.FileIO):
    """A file that counts the bytes read from it."""

    read_bytes = 0

    def readinto(self, buffer: Any) -> int:  # noqa: ANN401
        count = super().readinto(buffer)
        self.read_bytes += count
        return count


def _with_a_hole(path: Path, start: bytes, hole: int) -> _Counted:
    """Write `start`, a hole of `hole` bytes that takes no room on disk, then an import."""
    with path.open("wb") as out:
        out.write(start)
        out.seek(hole, io.SEEK_CUR)
        out.write(_IMPORT)
    return _Counted(path)


def test_a_long_argument_is_passed_over_instead_of_read(tmp_path: Path) -> None:
    size = 2**31
    raw = _with_a_hole(tmp_path / "stream", b"X" + struct.pack("<I", size), size)

    with io.BufferedReader(raw) as handle:
        assert unpickles_into_an_import(handle, raw.seek(0, io.SEEK_END)) is True

    assert raw.read_bytes < 2**20


def test_a_negative_length_is_not_read_as_a_large_one(tmp_path: Path) -> None:
    raw = _with_a_hole(tmp_path / "stream", b"T" + struct.pack("<i", -1), 2**32 - 1)

    with io.BufferedReader(raw) as handle:
        assert unpickles_into_an_import(handle, raw.seek(0, io.SEEK_END)) is False


def test_an_honest_safetensors_file_never_counts_whatever_its_header_length() -> None:
    entry = {"dtype": "BF16", "shape": [64, 64], "data_offsets": [0, 8192]}
    names = [
        f"model.layers.{i}.{part}"
        for i in range(24)
        for part in ("self_attn.q_proj.weight", "SelfAttention.V.bias", "mlp.X.weight")
    ]
    header = json.dumps(
        {"__metadata__": {"format": "pt"}, **dict.fromkeys(names, entry)}, separators=(",", ":")
    ).encode()
    tensors = random.Random(0).randbytes(8192)  # noqa: S311 — seeded weights, not a secret

    counted = [
        length
        for length in range(len(header), len(header) + 2048)
        if _walk(struct.pack("<Q", length) + header.ljust(length) + tensors)
    ]

    assert counted == []


class _NamedError(Exception):
    """An unpickler asked for a name of a module that may exist."""


def _find_class(module: str, name: str) -> object:
    if names_a_module(module):
        raise _NamedError
    raise ImportError(module)


class _C(pickle.Unpickler):
    def find_class(self, module: str, name: str) -> object:
        return _find_class(module, name)


class _Python(pickle._Unpickler):
    def find_class(self, module: str, name: str) -> object:
        return _find_class(module, name)


def _with_ids(unpickler: Any) -> Any:  # noqa: ANN401
    unpickler.persistent_load = lambda _: None
    return unpickler


def _reaches_a_name(unpickler: type[_C | _Python], handle: BinaryIO) -> bool:
    """Whether one of the pickles a legacy `torch.load` would read from `handle` names one."""
    try:
        unpickler(handle).load()
        while True:
            _with_ids(unpickler(handle)).load()
    except _NamedError:
        return True
    except Exception:
        return False


def _random_program(rnd: random.Random) -> bytes:
    odd = [b"", b"a b", b"\xc3\x93", b"9", b"os\0", b"os.\0", b".a"]
    module = rnd.choice([b"os", b"os.path", *odd])
    text = rnd.choice([module, b"a" * _LONG])
    slot = bytes([rnd.randrange(3)])
    pieces = [
        lambda: _counted(b"X", text),
        lambda: b"\x8c" + bytes([len(text[:9])]) + text[:9],
        lambda: b"U" + bytes([len(text[:9])]) + text[:9],
        lambda: b"V" + text + b"\n",
        lambda: b"S'" + text + b"'\n",
        lambda: b"c" + module + b"\ngetcwd\n",
        lambda: b"(ios\n" + text + b"\n",
        lambda: b"I" + rnd.choice([b"1", b"010", b"1\0{", b"z"]) + b"\n",
        lambda: b"q" + slot,
        lambda: b"h" + slot,
        lambda: b"p" + rnd.choice([b"0", b"1", b"x", b"1\0" + b"a" * _LONG]) + b"\n",
        lambda: b"P" + text + b"\n",
        lambda: b"\x80" + bytes([rnd.randrange(7)]),
        lambda: _frame(rnd.choice([rnd.randrange(24), 2**40])),
        lambda: rnd.choice([b"N.", _MAGIC, b"\x8b" + _MAGIC[3:4] + b"\0\0\0" + _MAGIC[4:]]),
        lambda: rnd.choice(
            [b"\x93", b"\x93", b"(", b"0", b"1", b"2", b"N", b"]", b"}", b")", b"t"]
        ),
        lambda: rnd.choice([b"\x94", b"e", b"a", b"\x85", b"\x86", b".", b"J" + rnd.randbytes(4)]),
    ]
    return b"".join(rnd.choice(pieces)() for _ in range(rnd.randrange(1, 9)))


def test_wherever_an_unpickler_asks_for_a_name_the_walk_says_so() -> None:
    rnd = random.Random(0)  # noqa: S311 — seeded programs, not a secret
    asked = 0
    for _ in range(4000):
        data = _random_program(rnd)
        # The C unpickler reads ahead from a file it can peek into.
        handles = (io.BytesIO(data), io.BufferedReader(io.BytesIO(data)))
        if any(_reaches_a_name(_C, handle) for handle in handles) or _reaches_a_name(
            _Python, io.BytesIO(data)
        ):
            asked += 1
            assert _walk(data), data[:80]

    assert asked > 400
