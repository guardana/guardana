"""A compressed file is read as every reader decompresses it, or reported as not scanned.

Python's `gzip`, `lzma` and `zlib`, joblib and the `gzip` and `xz` commands do not agree on what
lies behind a stream, nor on which first bytes are one. A file any of them decompresses to a
harmful model never reads as clean, and data that only looks like one stays quiet.
Every file is built in code; nothing is unpickled.
"""

import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

import pytest
from guardana.core.formats.zip_end import FURTHEST_END_RECORD
from guardana.core.gate import exit_code_for, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _compressed, pickle_opcode
from guardana.rules.supply_chain._compressed import InflateError, InflatingReader, inflate

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00."
_TEXT = b"a,b\n1,2\n" * 40
_BLOCK = 8 * 1024
"""Input a decoder is fed at a time."""
_BOUND = 100_000
_FAR = FURTHEST_END_RECORD + _BLOCK
"""More bytes than the end of a file that is searched for a zip."""
_COMPRESSORS: dict[str, Callable[[bytes], bytes]] = {
    "gzip": gzip.compress,
    "xz": lzma.compress,
    "lzma": lambda data: lzma.compress(data, lzma.FORMAT_ALONE),
}
_DISPUTED = "contains a later stream that readers treat differently"


class _Decoder(Protocol):
    """The part of a one-stream decompressor of the standard library that is used here."""

    @property
    def unused_data(self) -> bytes:
        """The input found after the stream's end."""
        raise NotImplementedError

    def decompress(self, data: bytes, /) -> bytes:
        """Decode `data`."""
        raise NotImplementedError


def _zip(members: dict[str, bytes], front: bytes = b"") -> bytes:
    """`front`, then a zip of `members`."""
    buffer = io.BytesIO(front)
    with zipfile.ZipFile(buffer, "a" if front else "w") as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def _tar(members: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in members.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        for name, target in (links or {}).items():
            entry = tarfile.TarInfo(name)
            entry.type, entry.linkname = tarfile.SYMTYPE, target
            archive.addfile(entry)
    return buffer.getvalue()


def _zip_with_link(name: str, data: bytes, link: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, data)
        entry = zipfile.ZipInfo(link)
        entry.create_system, entry.external_attr = 3, 0o120777 << 16
        archive.writestr(entry, name)
    return buffer.getvalue()


def _on_disk(name: str, data: bytes) -> tuple[str, bytes]:
    return name, data


_PLACES: dict[str, Callable[[str, bytes], tuple[str, bytes]]] = {
    "on disk": _on_disk,
    "in a zip": lambda name, data: ("bundle.zip", _zip({name: data})),
    "in a tar": lambda name, data: ("bundle.tar", _tar({name: data})),
    "in a compressed tar": lambda name, data: ("bundle.tar.gz", gzip.compress(_tar({name: data}))),
}
_LINKED: dict[str, Callable[[str, bytes, str], tuple[str, bytes]]] = {
    "in a zip": lambda name, data, link: ("bundle.zip", _zip_with_link(name, data, link)),
    "in a tar": lambda name, data, link: ("bundle.tar", _tar({name: data}, {link: name})),
    "in a compressed tar": lambda name, data, link: (
        "bundle.tar.gz",
        gzip.compress(_tar({name: data}, {link: name})),
    ),
}


def _run(folder: Path, name: str, content: bytes) -> ScanResult:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(content)
    registry = Registry()
    registry.register_rule(pickle_opcode.PickleOpcodeRule())
    return Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(folder)
    )


def _exit(result: ScanResult) -> int:
    return exit_code_for(gate_outcome(result, Policy()))


def _unscanned(result: ScanResult) -> list[str]:
    return [finding.evidence.summary for finding in result.unverified]


def _imports(result: ScanResult) -> list[str]:
    return [finding.evidence.detail or "" for finding in result.findings]


def _gzip(data: bytes, flags: int = 0, extra: bytes = b"") -> bytes:
    """A gzip stream with the header `flags` and what they say follows, `extra`."""
    raw = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    body = raw.compress(data) + raw.flush()
    header = b"\x1f\x8b\x08" + bytes([flags]) + bytes(4) + b"\x02\x03" + extra
    return header + body + struct.pack("<II", zlib.crc32(data), len(data))


def _xz(data: bytes, dictionary: int | None = None) -> bytes:
    """An xz stream of one block whose header declares the `dictionary` of that code."""
    filters = [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
    stream = bytearray(lzma.compress(data, lzma.FORMAT_XZ, lzma.CHECK_CRC32, filters=filters))
    if dictionary is not None:
        end = 12 + (stream[12] + 1) * 4
        stream[stream.index(b"\x21\x01", 12) + 2] = dictionary
        stream[end - 4 : end] = struct.pack("<I", zlib.crc32(bytes(stream[12 : end - 4])))
    return bytes(stream)


def _lzma(data: bytes, lc: int = 3, pb: int = 2) -> bytes:
    """An lzma stream, whose first byte says how it models its literals and positions."""
    model = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": lc, "lp": 0, "pb": pb}
    return lzma.compress(data, lzma.FORMAT_ALONE, filters=[model])


def _lzma_header(properties: int, dictionary: int, size: int) -> bytes:
    return struct.pack("<BIQ", properties, dictionary, size)


_ENDS_BY_A_MARK = (1 << 64) - 1
"""The size an lzma header gives when the stream says where it ends."""


def _lzma_of(data: bytes, dictionary: int, size: int = _ENDS_BY_A_MARK) -> bytes:
    """An lzma stream whose header has the signature and declares the sizes given."""
    stream = _lzma(data)
    header = _lzma_header(stream[0], dictionary, size)
    return header + stream[len(header) :]


def _lzip(data: bytes) -> bytes:
    model = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0, "pb": 2}
    body = lzma.LZMACompressor(lzma.FORMAT_RAW, filters=[model])
    raw = body.compress(data) + body.flush()
    size = 6 + len(raw) + 20
    return b"LZIP\x01\x14" + raw + struct.pack("<IQQ", zlib.crc32(data), len(data), size)


def _varied(size: int) -> bytes:
    """`size` bytes that do not compress."""
    state, out = 1, bytearray()
    while len(out) < size:
        state = state * 6364136223846793005 + 1442695040888963407 & 0xFFFFFFFFFFFFFFFF
        out += struct.pack("<L", state >> 32)
    return bytes(out[:size])


@pytest.mark.parametrize("codec", list(_COMPRESSORS))
@pytest.mark.parametrize(
    "name",
    [
        "model.npz.gz",
        "model.pt.gz",
        "model.bin.gz",
        "model.package.gz",
        "model.dat",
        "model.gz",
        "model",
    ],
)
@pytest.mark.parametrize("place", list(_PLACES))
@pytest.mark.parametrize("ended", [True, False], ids=["a zip before them", "a zip around them"])
def test_what_readers_get_from_streams_with_zero_bytes_between_is_read_and_reported(
    tmp_path: Path, place: str, name: str, codec: str, *, ended: bool
) -> None:
    """Python's `gzip` and the `xz` command read on past the zero bytes, others stop there."""
    compress = _COMPRESSORS[codec]
    held = _zip({"model.pkl": _SYSTEM}, _TEXT)
    first, rest = (held, bytes(_FAR)) if ended else (_TEXT, held[len(_TEXT) :])

    result = _run(tmp_path, *_PLACES[place](name, compress(first) + bytes(512) + compress(rest)))

    assert (_exit(result), len(result.findings)) == (1, 1)
    assert [_DISPUTED in reason for reason in _unscanned(result)].count(True) == 1


@pytest.mark.parametrize("compress", [gzip.compress, zlib.compress], ids=["gzip", "zlib"])
def test_a_cut_stream_gives_all_its_decoder_makes_of_it(compress: Callable[[bytes], bytes]) -> None:
    """A decoder given little room for output still holds some when its input has run out."""
    data = compress(b"a,b,c\n" * 60_000)

    for end in range(200, len(data)):
        cut = data[:end]
        inflated = inflate(io.BytesIO(cut), cut[:32], limit=1 << 20, input_limit=len(cut))

        assert inflated is not None
        assert inflated.data == zlib.decompressobj(32 + zlib.MAX_WBITS).decompress(cut)


@pytest.mark.parametrize("codec", list(_COMPRESSORS))
def test_what_comes_before_the_first_stream_that_readers_part_on_is_read(
    tmp_path: Path, codec: str
) -> None:
    streams = [_zip({"model.pkl": _SYSTEM}), bytes(_FAR), _TEXT]

    result = _run(tmp_path, "model.bin.gz", bytes(512).join(map(_COMPRESSORS[codec], streams)))

    assert (_exit(result), len(result.findings)) == (1, 1)
    assert [_DISPUTED in reason for reason in _unscanned(result)].count(True) == 1


@pytest.mark.parametrize("codec", [*_COMPRESSORS, "zlib"])
@pytest.mark.parametrize("name", ["model.bin", "model.dat", "model.gz", "model", "model.pkl"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_what_comes_out_before_damage_in_the_first_block_read_is_not_lost(
    tmp_path: Path, place: str, name: str, codec: str
) -> None:
    """Python's readers take 8 KiB of output at a time, so they give the pickle, then fail."""
    compress = {**_COMPRESSORS, "zlib": zlib.compress}[codec]
    data = compress(_SYSTEM + _TEXT * 100)[:-20] + b"\xff" * 4000

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert (_exit(result), len(result.findings)) == (1, 1)


@pytest.mark.parametrize("codec", list(_COMPRESSORS))
@pytest.mark.parametrize("name", ["model.pkl.gz", "model.bin.gz", "model.zip.gz", "bundle.gz"])
def test_zero_bytes_with_nothing_behind_them_are_padding(
    tmp_path: Path, name: str, codec: str
) -> None:
    held = {"model.zip.gz": _zip({"a.txt": _TEXT}), "bundle.gz": _tar({"a.txt": _TEXT})}

    result = _run(tmp_path, name, _COMPRESSORS[codec](held.get(name, _CLEAN)) + bytes(512))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("codec", list(_COMPRESSORS))
@pytest.mark.parametrize("zeros", [1, 18, 512])
@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tgz", "bundle.pth.tar", "bundle"])
@pytest.mark.parametrize("ended", [True, False], ids=["a zip behind it", "the rest of it"])
def test_a_tar_that_goes_on_in_a_stream_behind_zero_bytes_is_read_and_reported(
    tmp_path: Path, name: str, codec: str, zeros: int, *, ended: bool
) -> None:
    compress = _COMPRESSORS[codec]
    tar = _tar({"notes.txt": _TEXT})
    whole = _zip({"model.pkl": _SYSTEM}, tar) if ended else _tar({"model.pkl": _SYSTEM})
    first = tar if ended else tar[: 512 + 512]
    rest = whole[len(tar) :] if ended else whole

    result = _run(tmp_path, name, compress(first) + bytes(zeros) + compress(rest))

    assert _exit(result) == 1
    assert any(_DISPUTED in reason for reason in _unscanned(result))


@pytest.mark.parametrize(
    "behind",
    [
        pytest.param(bytes(4096), id="zero bytes"),
        pytest.param(bytes(4096) + b"signature", id="zero bytes and others"),
        pytest.param(b"signature" + gzip.compress(_SYSTEM), id="a stream behind other bytes"),
    ],
)
@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.gz", "rows.bin.gz", "rows.gz"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_bytes_behind_a_stream_that_no_reader_decompresses_stay_quiet(
    tmp_path: Path, place: str, name: str, behind: bytes
) -> None:
    held = _tar({"notes.txt": _TEXT}) if name.startswith("bundle") else _TEXT

    result = _run(tmp_path, *_PLACES[place](name, gzip.compress(held) + behind))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


def _damaged(stream: bytes, at: int) -> bytes:
    return stream[:at] + bytes([stream[at] ^ 0xFF]) + stream[at + 1 :]


@pytest.mark.parametrize(
    ("name", "compress", "at"),
    [
        pytest.param("rows.bin.gz", gzip.compress, 2 * _BLOCK, id="gzip inside"),
        pytest.param("rows.gz", gzip.compress, 2 * _BLOCK, id="gzip inside, by content"),
        pytest.param("rows.bin.xz", _xz, 14, id="xz at its start"),
        pytest.param("rows.xz", _xz, 14, id="xz at its start, by content"),
        pytest.param("rows.bin.bz2", bz2.compress, 6, id="bz2 at its start"),
    ],
)
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_damaged_stream_that_takes_nothing_from_a_reader_stays_quiet(
    tmp_path: Path, place: str, name: str, compress: Callable[[bytes], bytes], *, at: int
) -> None:
    """Every reader of it fails, or returns what comes before it, which is all there is here."""
    data = compress(_TEXT) + _damaged(compress(_varied(4 * _BLOCK)), at)

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


_DROPPED: dict[str, tuple[Callable[[bytes], bytes], Callable[[], _Decoder]]] = {
    "xz": (_xz, lzma.LZMADecompressor),
    "lzma": (_lzma, lzma.LZMADecompressor),
    "bz2": (lambda data: bz2.compress(data, 1), bz2.BZ2Decompressor),
    "zlib": (zlib.compress, zlib.decompressobj),
}
"""Codecs of which some reader returns the streams before a damaged one."""


def _before_damage(data: bytes, decoder: Callable[[], _Decoder]) -> bytes:
    """What a reader that leaves out a damaged later stream returns; Python versions differ here."""
    read = b""
    while data:
        stream = decoder()
        try:
            read += stream.decompress(data)
        except (lzma.LZMAError, OSError, zlib.error):
            break
        data = stream.unused_data
    return read


@pytest.mark.parametrize("harmful", [False, True])
@pytest.mark.parametrize("codec", list(_DROPPED))
@pytest.mark.parametrize("name", ["model.bin", "model.npz", "model.pt", "model.package"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_what_comes_before_a_damaged_stream_that_some_readers_leave_out_is_read(
    tmp_path: Path, place: str, name: str, codec: str, *, harmful: bool
) -> None:
    compress, decoder = _DROPPED[codec]
    held = _zip({"model.pkl": _SYSTEM if harmful else _CLEAN}, _TEXT)
    later = compress(_varied(30 * _BLOCK))
    data = compress(held) + _damaged(later, len(later) - _BLOCK)
    assert _before_damage(data, decoder) == held

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert _exit(result) == (1 if harmful else 2)
    assert any(_DISPUTED in reason for reason in _unscanned(result))


@pytest.mark.parametrize("behind", [bytes(512) + bz2.compress(_SYSTEM), gzip.compress(_SYSTEM)])
def test_what_no_reader_of_a_bz2_file_decompresses_stays_quiet(
    tmp_path: Path, behind: bytes
) -> None:
    result = _run(tmp_path, "rows.bin.bz2", bz2.compress(_TEXT) + behind)

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize(("zeros", "disputed"), [(5_000, False), (20_000, True)])
def test_more_zero_bytes_than_are_read_may_hide_a_stream(
    monkeypatch: pytest.MonkeyPatch, *, zeros: int, disputed: bool
) -> None:
    monkeypatch.setattr(_compressed, "_PADDING_MAX_BYTES", 10_000)
    data = gzip.compress(_TEXT) + bytes(zeros)

    inflated = inflate(io.BytesIO(data), data[:32], limit=_BOUND, input_limit=_BOUND)

    assert inflated is not None
    assert (inflated.disputed, inflated.cut, inflated.data) == (disputed, disputed, _TEXT)


@pytest.mark.parametrize("codec", list(_COMPRESSORS))
@pytest.mark.parametrize("zeros", [1, 100, 8 * 1024 - 1, 8 * 1024, 8 * 1024 + 1, 40_000])
@pytest.mark.parametrize("split", range(7))
def test_a_stream_is_told_wherever_it_starts_in_a_block_read(
    codec: str, zeros: int, split: int
) -> None:
    compress = _COMPRESSORS[codec]
    first = compress(b"")
    zeros += -(len(first) + zeros + split) % (8 * 1024)
    data = first + bytes(zeros) + compress(_TEXT)

    inflated = inflate(io.BytesIO(data), data[:32], limit=_BOUND, input_limit=len(data))

    reader = InflatingReader(io.BytesIO(data), codec, limit=_BOUND)
    assert inflated is not None
    assert (inflated.readings, inflated.shortfall) == ((_TEXT, b""), _DISPUTED)
    assert (reader.read(), reader.whole) == (_TEXT, False)


_NAMES = ["model.pkl", "model.npz", "model.bin", "model", "model.pt", "model.package"]
_REFUSED: dict[str, Callable[[bytes], bytes]] = {
    "a wrong header checksum": lambda data: _gzip(data, 0x02, b"\0\0"),
    "a reserved flag": lambda data: _gzip(data, 0x20),
    "a long name": lambda data: _gzip(data, 0x88, b"n" * 3 * _BLOCK + b"\0"),
}


@pytest.mark.parametrize("refused", list(_REFUSED))
@pytest.mark.parametrize("first", [_TEXT, _CLEAN], ids=["text", "a pickle"])
@pytest.mark.parametrize("name", [*(f"{name}.gz" for name in _NAMES), "model.dat", *_NAMES])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_gzip_stream_only_other_readers_take_is_not_clean(
    tmp_path: Path, place: str, name: str, first: bytes, refused: str
) -> None:
    """Python's `gzip` ignores the header checksum and the flags that zlib refuses."""
    data = gzip.compress(first) + _REFUSED[refused](_zip({"model.pkl": _SYSTEM}))
    assert gzip.decompress(data).startswith(first)

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert (_exit(result), result.findings) == (2, ())
    assert any(_DISPUTED in reason for reason in _unscanned(result))


@pytest.mark.parametrize("first", [_TEXT, _CLEAN], ids=["text", "a pickle"])
@pytest.mark.parametrize("name", [*(f"{name}.xz" for name in _NAMES), "model.lzma", *_NAMES])
@pytest.mark.parametrize("place", list(_PLACES))
def test_an_xz_stream_past_the_memory_given_a_decoder_is_not_clean(
    tmp_path: Path, place: str, name: str, first: bytes
) -> None:
    data = _xz(first) + _xz(_zip({"model.pkl": _SYSTEM}), dictionary=36)

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert (_exit(result), result.findings) == (2, ())
    assert any(_DISPUTED in reason for reason in _unscanned(result))


@pytest.mark.parametrize("behind", [_lzma, _xz, _lzip], ids=["lzma", "xz", "lzip"])
@pytest.mark.parametrize("name", ["model.bin.xz", "model.xz", "model.npz.xz", "model"])
def test_a_stream_behind_zero_bytes_lzma_reads_as_streams_is_read_and_reported(
    tmp_path: Path, name: str, behind: Callable[[bytes], bytes]
) -> None:
    """Python's `lzma` takes each 18 zero bytes for an empty stream; an older one knows no lzip."""
    held = _zip({"model.pkl": _SYSTEM})
    data = lzma.compress(_TEXT) + bytes(18 * 600) + behind(held)
    known = lzma.decompress(data) == _TEXT + held

    result = _run(tmp_path, name, data)

    assert _exit(result) == (1 if known else 2)
    assert any(_DISPUTED in reason for reason in _unscanned(result))


def test_a_stream_the_zero_bytes_before_it_belong_to_is_not_clean(tmp_path: Path) -> None:
    """Past 18 zero bytes Python's `lzma` reads the next one as the first of a header."""
    model = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 0, "lp": 0, "pb": 0}
    held = _zip({"model.pkl": _SYSTEM}, _TEXT)
    alone = lzma.compress(held, lzma.FORMAT_ALONE, filters=[model])
    data = lzma.compress(_TEXT) + bytes(18) + alone
    assert alone.startswith(b"\0")
    assert lzma.decompress(data) == _TEXT + held

    result = _run(tmp_path, "model.bin.xz", data)

    assert (_exit(result), result.findings) == (2, ())
    assert _DISPUTED in _unscanned(result)[0]


def test_an_lzip_stream_an_older_library_does_not_know_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = lzma.compress(_TEXT) + _lzip(_zip({"model.pkl": _SYSTEM}))
    decoder = lzma.LZMADecompressor
    monkeypatch.setattr(
        lzma, "LZMADecompressor", lambda memlimit: decoder(lzma.FORMAT_XZ, memlimit)
    )

    result = _run(tmp_path, "model.bin.xz", data)

    assert (_exit(result), result.findings) == (2, ())
    assert _DISPUTED in _unscanned(result)[0]


@pytest.mark.parametrize("junk", [b"", b"signature"], ids=["nothing", "other bytes"])
@pytest.mark.parametrize("filler", [_FAR, 3 * _BOUND], ids=["within the bound", "past it"])
@pytest.mark.parametrize("first", [_TEXT, _CLEAN], ids=["text", "a pickle"])
@pytest.mark.parametrize("name", [*(f"{name}.z" for name in _NAMES), "model.dat", *_NAMES])
@pytest.mark.parametrize("place", list(_PLACES))
def test_what_comes_before_a_zlib_stream_other_readers_leave_out_is_read(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    place: str,
    name: str,
    first: bytes,
    filler: int,
    junk: bytes,
) -> None:
    """joblib joins the streams, `zlib.decompress` returns the first, which holds the zip."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    held = _zip({"model.pkl": _SYSTEM}, first)
    data = zlib.compress(held) + zlib.compress(bytes(filler)) + junk
    assert zlib.decompress(data) == held

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert _exit(result) == 1
    assert result.unverified


@pytest.mark.parametrize("name", ["rows.bin.z", "rows.z", "rows", "model.pkl.z"])
@pytest.mark.parametrize("behind", [b"", b"signature", zlib.compress(b"")])
def test_what_adds_nothing_to_a_zlib_stream_stays_quiet(
    tmp_path: Path, name: str, behind: bytes
) -> None:
    held = _CLEAN if name.startswith("model") else _TEXT

    result = _run(tmp_path, name, zlib.compress(held) + behind)

    reported = name.startswith("model") and behind == b"signature"
    assert (_exit(result), result.findings) == (2 if reported else 0, ())


@pytest.mark.parametrize("name", ["model.bin.gz", "model.npz.gz", "model.gz", "model.dat", "model"])
@pytest.mark.parametrize("place", ["on disk", "in a zip"])
def test_more_streams_than_are_decompressed_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str
) -> None:
    monkeypatch.setattr(_compressed, "MAX_STREAMS", 20)
    held = _zip({"model.pkl": _SYSTEM}, _TEXT)
    parts = [held[: len(_TEXT)], *[b""] * 18, held[len(_TEXT) :]]
    streams = list(map(gzip.compress, parts))

    most = _run(tmp_path / "most", *_PLACES[place](name, b"".join(streams)))
    result = _run(tmp_path / "more", *_PLACES[place](name, b"".join([streams[1], *streams])))

    assert _exit(most) == 1
    assert not any("streams" in reason for reason in _unscanned(most))
    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert "made of more than 20 compressed streams" in reason


@pytest.mark.parametrize(
    ("compress", "suffix"), [(gzip.compress, ".gz"), (bz2.compress, ".bz2"), (_xz, ".xz")]
)
@pytest.mark.parametrize("harmful", [False, True])
def test_a_file_compressed_block_by_block_is_read_to_its_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compress: Callable[[bytes], bytes],
    suffix: str,
    *,
    harmful: bool,
) -> None:
    """Parallel compressors write a stream for each block, however long the file is."""
    monkeypatch.setattr(_compressed, "MAX_STREAMS", 4)
    model = {"model.pkl": _SYSTEM} if harmful else {}
    front = _varied(40 * _BLOCK)
    for name, held in (
        ("model.bin", _zip(model, front) if harmful else front),
        ("bundle.tar", _tar({"rows.csv": front, **model})),
    ):
        data = b"".join(compress(held[at : at + _BLOCK]) for at in range(0, len(held), _BLOCK))

        result = _run(tmp_path / name, f"{name}{suffix}", data)

        assert (name, _exit(result), result.unverified) == (name, int(harmful), ())


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tgz", "bundle", "bundle.bin.gz"])
def test_a_tar_whose_later_stream_is_damaged_is_not_clean(tmp_path: Path, name: str) -> None:
    tar = _tar({"notes.txt": _TEXT, "rows.csv": _varied(4 * _BLOCK), "model.pkl": _SYSTEM})
    data = gzip.compress(tar[:1024]) + _damaged(gzip.compress(tar[1024:]), 2 * _BLOCK)
    reader = InflatingReader(io.BytesIO(data), "gzip", limit=_BOUND)

    result = _run(tmp_path, name, data)

    assert (_exit(result), result.findings) == (2, ())
    assert (reader.read().startswith(tar[:1024]), reader.whole) == (True, False)


_BEHIND: dict[str, bytes] = {
    "a stream behind a zero byte": b"\0" + gzip.compress(_TEXT),
    "a stream that ends damaged": _damaged(gzip.compress(_TEXT), -6),
    "a stream that is cut off": gzip.compress(_varied(2 * _BLOCK))[:-9],
    "a stream only other readers take": _gzip(_TEXT, 0x20),
    "more streams than are read": gzip.compress(b"") * 30,
    "other bytes": b"signature",
}


@pytest.mark.parametrize("behind", list(_BEHIND))
@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.pth.tar", "bundle.gz", "bundle.bin.gz"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_what_follows_a_whole_tar_takes_nothing_from_what_it_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str, behind: str
) -> None:
    monkeypatch.setattr(_compressed, "MAX_STREAMS", 20)
    data = gzip.compress(_tar({"rows.csv": _TEXT, "model.pkl": _SYSTEM})) + _BEHIND[behind]

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert any("model.pkl" in detail for detail in _imports(result))


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.pth.tar", "bundle.gz", "bundle"])
@pytest.mark.parametrize(
    ("behind", "expected"),
    [
        (behind, 0 if behind in {"other bytes", "a stream that is cut off"} else 2)
        for behind in _BEHIND
    ],
)
def test_what_follows_a_clean_tar_is_reported_where_readers_part_on_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, *, behind: str, expected: int
) -> None:
    monkeypatch.setattr(_compressed, "MAX_STREAMS", 20)
    data = gzip.compress(_tar({"rows.csv": _TEXT, "model.pkl": _CLEAN})) + _BEHIND[behind]

    result = _run(tmp_path, name, data)

    assert (_exit(result), result.findings) == (expected, ())


@pytest.mark.parametrize(
    ("name", "data"),
    [
        *(
            pytest.param(name, gzip.compress(_SYSTEM) + bytes(3) + gzip.compress(b""), id=name)
            for name in ("model.tar.gz", "model.pkl.gz", "model.gz")
        ),
        *(
            pytest.param(name, lzma.compress(b"") + bytes(18) + lzma.compress(_SYSTEM), id=name)
            for name in ("model.xz", "model.pkl.xz", "model.bin.xz", "model.tar.xz")
        ),
    ],
)
def test_a_pickle_zero_bytes_stand_beside_is_read(tmp_path: Path, name: str, data: bytes) -> None:
    result = _run(tmp_path, name, data)

    assert (_exit(result), len(result.findings)) == (1, 1)
    assert result.unverified


@pytest.mark.parametrize(
    "refused",
    [
        pytest.param(_REFUSED["a wrong header checksum"], id="a wrong header checksum"),
        pytest.param(_REFUSED["a long name"], id="a long name"),
    ],
)
@pytest.mark.parametrize("split", range(7))
def test_a_refused_stream_is_told_wherever_it_starts_in_a_block_read(
    refused: Callable[[bytes], bytes], split: int
) -> None:
    room = _BLOCK - split - len(_gzip(b"", 0x08, b"\0"))
    first = _gzip(b"", 0x08, b"n" * room + b"\0")
    assert len(first) == _BLOCK - split
    data = first + refused(_TEXT)

    inflated = inflate(io.BytesIO(data), data[:32], limit=_BOUND, input_limit=len(data))

    reader = InflatingReader(io.BytesIO(data), "gzip", limit=_BOUND)
    assert inflated is not None
    assert (inflated.disputed, inflated.readings) == (True, (b"",))
    assert (reader.read(), reader.whole) == (b"", False)


@pytest.mark.parametrize("name", ["rows.bin.gz", "rows.gz", "rows", "model.pkl.gz"])
@pytest.mark.parametrize(
    ("codec", "data"),
    [
        pytest.param("gzip", _REFUSED["a reserved flag"](_TEXT), id="gzip with a reserved flag"),
        pytest.param("xz", _xz(_TEXT, dictionary=36), id="xz past the memory given a decoder"),
    ],
)
def test_a_first_stream_that_cannot_be_decompressed_is_said_to_be_so(
    tmp_path: Path, name: str, codec: str, data: bytes
) -> None:
    result = _run(tmp_path, name, data)

    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert f"{codec}-compressed file this scanner cannot decompress" in reason
    with pytest.raises(InflateError, match="damaged"):
        InflatingReader(io.BytesIO(data), codec, limit=_BOUND).read()


@pytest.mark.parametrize("codec", ["gzip", "xz"])
def test_a_first_stream_that_is_cut_cannot_be_read_forward(codec: str) -> None:
    data = _COMPRESSORS[codec](_TEXT)[:-1]

    with pytest.raises(InflateError, match="cut off"):
        InflatingReader(io.BytesIO(data), codec, limit=_BOUND).read()


def _vli(number: int) -> bytes:
    """The variable length integer an xz index holds."""
    out = bytearray()
    while number > 0x7F:
        out.append(number & 0x7F | 0x80)
        number >>= 7
    return bytes([*out, number])


def _xz_blocks(*blocks: bytes) -> bytes:
    """One xz stream made of the single block of each stream in `blocks`."""
    bodies, records = [], b""
    for stream in blocks:
        index = len(stream) - 12 - 4 * (struct.unpack("<I", stream[-8:-4])[0] + 1)
        bodies.append(stream[12:index])
        records += stream[index + 2 : -16].rstrip(b"\0")
    index_field = b"\0" + _vli(len(blocks)) + records
    index_field += bytes(-len(index_field) % 4)
    index_field += struct.pack("<I", zlib.crc32(index_field))
    footer = struct.pack("<I", len(index_field) // 4 - 1) + blocks[0][6:8]
    ending = struct.pack("<I", zlib.crc32(footer)) + footer + b"YZ"
    return blocks[0][:12] + b"".join(bodies) + index_field + ending


@pytest.mark.parametrize("name", ["model.bin.xz", "model.npz.xz", "model.xz", "model"])
def test_a_later_block_past_the_memory_given_a_decoder_is_not_clean(
    tmp_path: Path, name: str
) -> None:
    front = _varied(2 * _BLOCK)
    harmful = _zip({"model.pkl": _SYSTEM}, front)[len(front) :]
    whole = _xz_blocks(_xz(front), _xz(harmful))
    assert lzma.decompress(whole) == front + harmful

    read = _run(tmp_path / "read", name, whole)
    left = _run(tmp_path / "left", name, _xz_blocks(_xz(front), _xz(harmful, dictionary=36)))

    assert (_exit(read), _exit(left)) == (1, 2)
    assert any(_DISPUTED in reason for reason in _unscanned(left))


_UNSIGNED: dict[str, tuple[Callable[[bytes], bytes], tuple[str, ...]]] = {
    "lzma that models no literal": (lambda data: _lzma(data, lc=0, pb=0), (".xz", ".lzma")),
    "lzma that models more": (lambda data: _lzma(data, lc=4, pb=4), (".xz", ".lzma")),
    "lzma of an odd dictionary": (lambda data: _lzma_of(data, 5 << 20), (".xz", ".lzma")),
    "lzma of a false size": (lambda data: _lzma_of(data, 1 << 20, 1 << 40), (".xz", ".lzma")),
    "lzip": (_lzip, (".xz", ".lzma")),
    "zlib with a small window": (lambda data: zlib.compress(data, 9, 12), (".z",)),
}


@pytest.mark.parametrize("codec", list(_UNSIGNED))
@pytest.mark.parametrize(
    "held",
    [
        _SYSTEM,
        _zip({"model.pkl": _SYSTEM}, _TEXT),
        _zip({"model.pkl": _SYSTEM}, _varied(10 * _BLOCK)),
    ],
    ids=["a pickle", "a zip", "a long file"],
)
@pytest.mark.parametrize("stem", _NAMES)
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_file_named_after_a_codec_no_signature_tells_is_not_clean(
    tmp_path: Path, place: str, stem: str, held: bytes, codec: str
) -> None:
    """joblib tells such a file by nothing; `lzma.open`, `zlib` and the `xz` command read it."""
    compress, suffixes = _UNSIGNED[codec]
    for suffix in suffixes:
        for name, data in (
            (f"{stem}{suffix}", compress(held)),
            (f"{stem}{suffix}.gz", gzip.compress(compress(held))),
        ):
            result = _run(tmp_path / name, *_PLACES[place](name, data))

            reasons = _unscanned(result)
            assert (name, _exit(result), result.findings) == (name, 2, ())
            assert any("-compressed" in reason for reason in reasons)
            assert len(reasons) == 1 or stem == "model.pkl"


@pytest.mark.parametrize(
    ("head", "codec"),
    [
        pytest.param(_lzma_header(224, 1 << 23, _ENDS_BY_A_MARK) + b"\0", "lzma", id="lzma"),
        pytest.param(_lzma_header(0, 5 << 20, 1 << 40) + b"\0", "lzma", id="lzma of any sizes"),
        pytest.param(_lzma_header(93, 5 << 20, 9) + b"\0", "lzma", id="lzma only by its name"),
        pytest.param(_lzma_header(93, 1 << 20, 1 << 38) + b"\0", "lzma", id="lzma of a false size"),
        pytest.param(_lzma_header(93, 1 << 20, 9) + b"\0", None, id="lzma told by its signature"),
        pytest.param(_lzma_header(93, 1 << 20, 9) + b"\0\xff" * 9, None, id="that lzma, damaged"),
        pytest.param(_lzma_header(225, 1 << 23, _ENDS_BY_A_MARK) + b"\0", None, id="no lzma model"),
        pytest.param(_lzma_header(0, 1 << 23, 9) + b"\1", None, id="no lzma data"),
        pytest.param(_lzma_header(0, 1 << 23, 9), None, id="an lzma header alone"),
        pytest.param(b"LZIP\x01\x14", "lzma", id="lzip"),
        pytest.param(b"\x08\x1d", "zlib", id="zlib with the smallest window"),
        pytest.param(b"\x68\x81", "zlib", id="zlib with half the largest"),
        pytest.param(b"\x08\x1e", None, id="no zlib check"),
        pytest.param(b"\x09\x15", None, id="no zlib method"),
        pytest.param(b"\x88\x1c", None, id="no zlib window"),
        pytest.param(b"\x08", None, id="one byte"),
        pytest.param(b"", None, id="nothing"),
        *(
            pytest.param(pack(b"a"), None, id=f"{name}, told by its signature")
            for name, pack in (("gzip", gzip.compress), ("xz", _xz), ("zlib", zlib.compress))
        ),
    ],
)
def test_a_codec_without_a_signature_is_told_by_its_whole_header(
    head: bytes, codec: str | None
) -> None:
    assert _compressed.unsigned_codec(head) == codec


@pytest.mark.parametrize("name", ["model.z", "model.bin.z", "model.pkl.z", "rows.z", "rows.z.gz"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_pickle_that_starts_as_the_codec_of_its_name_is_read(
    tmp_path: Path, place: str, name: str
) -> None:
    """`(S`, a mark and a string, is the header of a zlib stream too."""
    pickled = b"(S'id'\nios\nsystem\n."
    data = gzip.compress(pickled) if name.endswith(".gz") else pickled

    result = _run(tmp_path, *_PLACES[place](name, data))

    assert (_exit(result), len(result.findings), len(result.unverified)) == (1, 1, 1)


@pytest.mark.parametrize("name", ["model.pkl.z", "model.pickle.z", "model.joblib.z"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_file_named_as_a_pickle_is_read_as_one_though_it_starts_as_a_codec(
    tmp_path: Path, place: str, name: str
) -> None:
    """A module so named shows nothing of a pickle to a reading that goes by the bytes."""
    result = _run(tmp_path, *_PLACES[place](name, b"(S'id'\nimy-mod\nrun\n."))

    assert (_exit(result), len(result.findings)) == (1, 1)


@pytest.mark.parametrize(
    "target",
    ["model", "model.gz", "notes.txt", "model.bin", "model.pt", "model.pt.gz", "model.zip"],
)
@pytest.mark.parametrize("place", list(_LINKED))
def test_a_link_named_after_the_codec_of_the_file_it_opens_is_not_clean(
    tmp_path: Path, place: str, target: str
) -> None:
    lone = _lzma(_SYSTEM, lc=0, pb=0)
    for link, data in (("latest.xz", lone), ("latest.xz.gz", gzip.compress(lone))):
        result = _run(tmp_path / link, *_LINKED[place](target, data, link))

        assert (link, _exit(result), result.findings) == (link, 2, ())


@pytest.mark.parametrize(
    ("target", "link"), [("model.bin.gz", "latest.bin.xz"), ("model.p.z", "latest.p.lzma")]
)
@pytest.mark.parametrize("place", list(_LINKED))
def test_a_link_that_differs_from_the_file_it_opens_by_the_codec_alone_is_not_clean(
    tmp_path: Path, place: str, target: str, link: str
) -> None:
    result = _run(tmp_path, *_LINKED[place](target, _lzma(_SYSTEM, lc=0, pb=0), link))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


@pytest.mark.parametrize("names", [("latest.gz", "latest.xz"), ("latest.lzma", "latest.bz2")])
def test_a_member_named_after_its_codec_by_one_of_two_names_is_not_clean(
    tmp_path: Path, names: tuple[str, str]
) -> None:
    """Zip readers part on whether the name in the extra field is the one a member has."""
    listed, extra = names
    path = struct.pack("<BL", 1, zlib.crc32(listed.encode())) + extra.encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        entry = zipfile.ZipInfo(listed)
        entry.extra = struct.pack("<2H", 0x7075, len(path)) + path
        archive.writestr(entry, _lzma(_SYSTEM, lc=0, pb=0))

    result = _run(tmp_path, "bundle.zip", buffer.getvalue())

    assert (_exit(result), result.findings) == (2, ())
    assert any("lzma-compressed" in reason for reason in _unscanned(result))


_SCANS = struct.pack("<i", 348) + bytes(344) + _varied(3 * _BLOCK)
"""A medical image, whose header reads as that of an lzma stream."""
_LIKE_A_CODEC = {"an image": _SCANS, "zero bytes": bytes(3 * _BLOCK), "numbers": _varied(_BLOCK)}
_PACK: dict[str, Callable[[bytes], bytes]] = {
    "gz": gzip.compress,
    "xz": lzma.compress,
    "lzma": _lzma,
    "z": zlib.compress,
}


@pytest.mark.parametrize("held", list(_LIKE_A_CODEC))
@pytest.mark.parametrize("suffix", ["", ".gz", ".xz", ".lzma", ".z", ".xz.gz"])
@pytest.mark.parametrize("stem", ["scan.nii", "scan.bin", "scan"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_data_that_reads_as_a_codec_by_chance_stays_quiet(
    tmp_path: Path, place: str, stem: str, suffix: str, held: str
) -> None:
    data = _LIKE_A_CODEC[held]
    for codec in filter(None, suffix.split(".")):
        data = _PACK[codec](data)

    result = _run(tmp_path, *_PLACES[place](f"{stem}{suffix}", data))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize(
    ("target", "link"),
    [
        ("scan.nii.gz", "latest.gz"),
        ("scan.nii.xz", "latest.xz"),
        ("scan.xz", "latest.lzma"),
        ("scan.nii", "latest.nii"),
        ("scan", "latest"),
    ],
)
@pytest.mark.parametrize("place", list(_LINKED))
def test_a_link_to_data_that_reads_as_a_codec_by_chance_stays_quiet(
    tmp_path: Path, place: str, target: str, link: str
) -> None:
    pack = _PACK.get(target.rpartition(".")[2], bytes)

    for data in (_SCANS, bytes(_BLOCK)):
        result = _run(tmp_path, *_LINKED[place](target, pack(data), link))

        assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("place", ["in a zip", "in a tar"])
def test_a_link_named_as_a_model_to_data_that_reads_as_a_codec_stays_quiet(
    tmp_path: Path, place: str
) -> None:
    result = _run(tmp_path, *_LINKED[place]("scan.nii", _SCANS, "latest.bin"))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize("name", ["model", "model.gz", "model.dat", "model.bin"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_zip_behind_data_that_reads_as_a_codec_is_read(
    tmp_path: Path, place: str, name: str, pack: Callable[[bytes], bytes]
) -> None:
    buffer = io.BytesIO(bytes(300))
    with zipfile.ZipFile(buffer, "a") as archive:
        archive.writestr("model.pkl", _SYSTEM)

    result = _run(tmp_path, *_PLACES[place](name, pack(buffer.getvalue())))

    assert _exit(result) == 1


@pytest.mark.parametrize("name", ["{}.nii.gz", "{}.gz", "{}.dat", "scans/{}"])
def test_data_that_reads_as_a_codec_costs_an_archive_its_first_block_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", 10_000)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 0)
    members = {name.format(at): gzip.compress(_SCANS) for at in range(3)}

    result = _run(tmp_path, "scans.zip", _zip(members))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("name", ["model.pkl.gz", "model.pt.gz", "model.bin.gz", "model.gz"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_zero_bytes_behind_a_whole_model_change_nothing(
    tmp_path: Path, place: str, name: str
) -> None:
    clean = _run(tmp_path / "clean", *_PLACES[place](name, gzip.compress(_CLEAN) + bytes(512)))
    harmful = _run(tmp_path / "bad", *_PLACES[place](name, gzip.compress(_SYSTEM) + bytes(512)))

    assert (_exit(clean), clean.unverified) == (0, ())
    assert (_exit(harmful), harmful.unverified) == (1, ())
    assert any("os.system" in detail for detail in _imports(harmful))
