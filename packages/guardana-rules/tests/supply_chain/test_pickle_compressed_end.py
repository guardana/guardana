"""A compressed file is searched for a zip to its end, or reported as not scanned.

What it holds past a bound or at the end of the tar it decompresses to counts, since
`torch.package`, `torch.jit.load` and `zipfile` find a zip by its end record.
Every file is built in code; nothing is unpickled.
"""

import gzip
import io
import random
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import IO

import pytest
from guardana.core.formats.zip_end import FURTHEST_END_RECORD
from guardana.core.gate import exit_code_for, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain._compressed import decompress
from guardana.rules.supply_chain._zip import LastBytes

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00."
_TEXT = b"a,b\n1,2\n" * 40
_FAR = bytes(3 * FURTHEST_END_RECORD)
"""More bytes than the end of a file that is searched for a zip."""
_BOUND = 100_000


def _array(kind: str, count: int, data: bytes) -> bytes:
    header = f"{{'descr': '{kind}', 'fortran_order': False, 'shape': ({count},), }}"
    padded = header.encode().ljust(117) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(padded)) + padded + data


def _numbers(count: int) -> bytes:
    """An NPY array of `count` numbers, which no loader unpickles."""
    return _array("|u1", count, bytes(count))


def _zip(members: dict[str, bytes], front: bytes = b"") -> bytes:
    """`front`, then a zip of `members`."""
    buffer = io.BytesIO(front)
    with zipfile.ZipFile(buffer, "a" if front else "w") as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def _tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in members.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def _on_disk(name: str, data: bytes) -> tuple[str, bytes]:
    return name, data


_PLACES: dict[str, Callable[[str, bytes], tuple[str, bytes]]] = {
    "on disk": _on_disk,
    "in a zip": lambda name, data: ("bundle.zip", _zip({name: data})),
    "in a tar": lambda name, data: ("bundle.tar", _tar({name: data, "notes.txt": _FAR})),
    "in a compressed tar": lambda name, data: (
        "bundle.tar.gz",
        gzip.compress(_tar({name: data, "notes.txt": _FAR})),
    ),
}
_ARCHIVED = [place for place in _PLACES if place != "on disk"]
_NESTED: dict[str, Callable[[str, bytes], tuple[str, bytes]]] = {
    **_PLACES,
    "in two archives": lambda name, data: (
        "bundle.zip",
        _zip({"inner.zip": _zip({name: data})}),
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


def _imports(result: ScanResult) -> list[str]:
    return [finding.evidence.detail or "" for finding in result.findings]


def _unscanned(result: ScanResult) -> list[str]:
    return [finding.evidence.summary for finding in result.unverified]


@pytest.mark.parametrize(
    "front",
    [
        pytest.param(_numbers(2 * _BOUND), id="numbers"),
        pytest.param(_TEXT * 800, id="text"),
    ],
)
@pytest.mark.parametrize(
    "name",
    [
        "model.npy.gz",
        "model.pt.gz",
        "model.zip.gz",
        "model.bin.gz",
        "model.sav.gz",
        "model.p.gz",
        "model.model.gz",
        "model.package.gz",
        "model.package",
    ],
)
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_zip_past_the_bound_of_what_a_file_decompresses_to_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str, front: bytes
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    data = gzip.compress(_zip({"model.pkl": _SYSTEM}, front))

    result = _run(tmp_path, *_PLACES[place](name, data))

    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert f"larger than {_BOUND} bytes once decompressed" in reason


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("model.npy.gz", _numbers(3 * _BOUND)),
        ("model.pt.gz", _numbers(3 * _BOUND)),
        ("model.bin.gz", _numbers(3 * _BOUND)),
        ("model.bin.gz", _numbers(3 * _BOUND) + b"PK\x05\x06".ljust(22, b"\xff")),
        ("model.bin.gz", _numbers(3 * _BOUND) + b"PK\x05\x06".ljust(21, b"\x00")),
        ("model.bin.gz", _TEXT * 800),
        ("model.package", _TEXT * 800),
    ],
)
@pytest.mark.parametrize("place", list(_PLACES))
def test_data_past_the_bound_that_ends_in_no_zip_stays_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, *, name: str, content: bytes
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)

    result = _run(tmp_path, *_PLACES[place](name, gzip.compress(content)))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("harmful", [False, True])
@pytest.mark.parametrize("name", ["model.z", "model.bin.z", "model.npy.z"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_long_file_an_old_joblib_compressed_is_read_to_its_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str, *, harmful: bool
) -> None:
    """Its zlib stream lies behind a header that states the size of what it holds."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    held = _numbers(3 * _BOUND)
    held = _zip({"model.pkl": _SYSTEM}, held) if harmful else held
    data = b"ZF" + hex(len(held)).encode().ljust(19) + zlib.compress(held)

    result = _run(tmp_path, *_PLACES[place](name, data))

    reported = harmful and name != "model.z"
    assert (_exit(result), result.findings) == (2 if reported else 0, ())


_STEPS = random.Random(0).randbytes(3 * _BOUND // 8)  # noqa: S311 — seeded data, not a secret


@pytest.mark.parametrize("name", ["model.npy.gz", "model.bin.gz", "model.sav.gz"])
@pytest.mark.parametrize("cut", [True, False], ids=["cut off", "altered"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_data_damaged_past_the_bound_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str, *, cut: bool
) -> None:
    """What the file ends in is not known, though its start is that of no model."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    held = b"".join(bytes([step]) * 8 for step in _STEPS)
    whole = gzip.compress(_array("|u1", len(held), held))
    at = len(whole) * 2 // 3
    assert len(whole) < _BOUND
    damaged = whole[:at] + (b"" if cut else bytes([whole[at] ^ 0xFF]) + whole[at + 1 :])

    clean = _run(tmp_path / "clean", *_PLACES[place](name, whole))
    result = _run(tmp_path / "damaged", *_PLACES[place](name, damaged))

    assert (_exit(clean), clean.unverified) == (0, ())
    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


@pytest.mark.parametrize("name", ["bundle.zip.gz", "bundle.tar.xz.gz", "bundle.tar.lzma"])
@pytest.mark.parametrize("place", list(_NESTED))
def test_long_text_named_as_a_compressed_archive_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)

    result = _run(tmp_path, *_NESTED[place](name, gzip.compress(_TEXT * 800)))

    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert f"larger than {_BOUND} bytes once decompressed" in reason


@pytest.mark.parametrize("place", list(_PLACES))
def test_an_array_of_objects_past_the_bound_is_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    objects = b"\x80\x02X" + struct.pack("<I", 2 * _BOUND) + bytes(2 * _BOUND) + b"."
    data = gzip.compress(_zip({"model.pkl": _SYSTEM}, _array("|O", 1, objects)))

    result = _run(tmp_path, *_PLACES[place]("model.npy.gz", data))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


@pytest.mark.parametrize(("ratio", "expected"), [(0, 2), (1000, 0)])
@pytest.mark.parametrize("name", ["model.npy.gz", "model.bin.gz"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_file_is_decompressed_to_its_end_within_a_bound_that_grows_with_it(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    place: str,
    name: str,
    ratio: int,
    expected: int,
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", 2 * _BOUND)
    stated = "_COMPRESSED_TAR_MAX_RATIO"
    monkeypatch.setattr(pickle_opcode, stated, ratio)
    if place == "in a compressed tar" and not ratio:
        monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MIN_BYTES", 1 << 30)

    result = _run(tmp_path, *_PLACES[place](name, gzip.compress(_numbers(3 * _BOUND))))

    assert (_exit(result), result.findings, len(result.unverified)) == (
        expected,
        (),
        expected // 2,
    )


def test_what_a_member_is_decompressed_to_its_end_for_is_paid_for_by_the_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", 8 * _BOUND)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 0)
    held = gzip.compress(bytes(3 * _BOUND))

    alone = _run(tmp_path / "two", "bundle.zip", _zip({"a.bin.gz": held, "b.bin.gz": held}))
    result = _run(
        tmp_path / "three",
        "bundle.zip",
        _zip({"a.bin.gz": held, "b.bin.gz": held, "c.bin.gz": held}),
    )

    assert (_exit(alone), _exit(result)) == (0, 2)
    assert ["c.bin.gz" in reason for reason in _unscanned(result)] == [True]


@pytest.mark.parametrize(("bound", "expected"), [(6 * _BOUND, 0), (6 * _BOUND - 1, 2)])
def test_an_archive_pays_once_for_each_byte_its_members_decompress_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bound: int, expected: int
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", bound)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 0)
    held = gzip.compress(bytes(3 * _BOUND))

    result = _run(tmp_path, "bundle.zip", _zip({"a.bin.gz": held, "b.bin.gz": held}))

    assert (_exit(result), len(result.unverified)) == (expected, expected // 2)


_LONG = gzip.compress(_numbers(3 * _BOUND))
_TWICE = gzip.compress(_LONG)


@pytest.mark.parametrize(
    ("members", "bounds"),
    [
        pytest.param({"inner.zip": _zip({"a.npy.gz": _LONG})}, 3, id="one in a nested zip"),
        pytest.param(
            {"inner.zip": _zip({"a.npy.gz": _LONG, "b.npy.gz": _LONG})}, 6, id="two in one"
        ),
        pytest.param({"a.npy.gz.gz": _TWICE}, 4, id="one compressed twice"),
        pytest.param({"a.npy.gz.gz": _TWICE, "b.npy.gz.gz": _TWICE}, 8, id="two compressed twice"),
    ],
)
def test_nested_files_are_decompressed_to_their_end_within_the_allowance_they_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, members: dict[str, bytes], bounds: int
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 0)
    verdicts = []
    for allowed in (bounds - 1, bounds):
        monkeypatch.setattr(pickle_opcode, "_NESTED_MIN_BYTES", allowed * _BOUND + _BOUND // 3)
        verdicts.append(_exit(_run(tmp_path / str(allowed), "bundle.zip", _zip(members))))

    assert verdicts == [2, 0]


@pytest.fixture
def passes(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The bound of each pass that decompressed a file to its end."""
    made: list[int] = []

    def counted(
        source: IO[bytes], head: bytes, *, limit: int, seen: Callable[[int, bytes], None]
    ) -> bool:
        made.append(limit)
        return decompress(source, head, limit=limit, seen=seen)

    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr("guardana.rules.supply_chain.pickle_opcode.decompress", counted)
    return made


@pytest.mark.parametrize(
    ("name", "expected"), [("model.npy.gz", 1), ("model.bin.gz", 1), ("model.gz", 0), ("model", 0)]
)
@pytest.mark.parametrize("place", list(_PLACES))
def test_an_array_costs_a_second_pass_only_under_a_name_read_to_its_end(
    tmp_path: Path, passes: list[int], place: str, *, name: str, expected: int
) -> None:
    result = _run(tmp_path, *_PLACES[place](name, _LONG))

    assert (_exit(result), result.unverified, len(passes)) == (0, (), expected)


def test_the_records_of_a_checkpoint_cost_no_second_pass(tmp_path: Path, passes: list[int]) -> None:
    """The loader of an archive named as a model reads them from inside it."""
    result = _run(tmp_path, "model.pt", _zip({"model/data.pkl": _CLEAN, "model/w.npy.gz": _LONG}))

    assert (_exit(result), result.unverified, passes) == (0, (), [])


@pytest.mark.parametrize("name", ["rows.bin.gz", "rows.sav.gz", "rows.gz"])
def test_text_whose_stream_is_cut_off_stays_quiet(
    tmp_path: Path, passes: list[int], name: str
) -> None:
    result = _run(tmp_path, name, gzip.compress(_TEXT * 200)[:-20])

    assert (_exit(result), result.findings, result.unverified, passes) == (0, (), (), [])


@pytest.mark.parametrize("name", ["model.pt.gz", "model.npz.gz", "model.bin.gz", "model.package"])
@pytest.mark.parametrize("place", _ARCHIVED)
def test_a_member_longer_than_the_bound_compressed_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 10_000)
    held = _zip({"model.pkl": _SYSTEM}, _TEXT)
    data = gzip.compress(held[:100]) + gzip.compress(b"") * 600 + gzip.compress(held[100:])

    loose = _run(tmp_path / "loose", name, data)
    result = _run(tmp_path / "packed", *_PLACES[place](name, data))

    assert (_exit(loose), _exit(result), result.findings) == (1, 2, ())
    assert [f"longer than 10000 bytes compressed ({name})" in r for r in _unscanned(result)] == [
        True
    ]


def test_a_member_that_ends_a_compressed_stream_at_the_bound_and_goes_on_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first stream fills the bound on both sides, so only the member's length tells."""
    first = gzip.compress(_numbers(3 * _BOUND))
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", len(first) - 1)
    data = first + gzip.compress(_zip({"model.pkl": _SYSTEM}))

    result = _run(tmp_path, "bundle.zip", _zip({"model.bin.gz": data}))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


@pytest.mark.parametrize(
    "name", ["model.package.gz", "model.bin.gz", "model.bin", "model.npz.gz", "model.gz"]
)
@pytest.mark.parametrize("place", ["bundle.zip", "bundle.tar", "bundle.tar.gz"])
def test_a_member_the_bound_of_its_archive_cuts_short_is_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 0)
    members = {
        f"filler{name.removeprefix('model')}": gzip.compress(_CLEAN + bytes(_BOUND - 5_006)),
        name: gzip.compress(_CLEAN + _zip({"model.pkl": _SYSTEM}, _TEXT * 20)),
    }
    packed = _zip(members) if place == "bundle.zip" else _tar({**members, "notes.txt": _FAR})

    result = _run(tmp_path, place, gzip.compress(packed) if place.endswith(".gz") else packed)

    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert f"larger than 5000 bytes once decompressed ({name})" in reason


_LOCAL = struct.Struct("<4s5H3L2H")
_CENTRAL = struct.Struct("<4s6H3L5H2L")
_END = struct.Struct("<4s4H2LH")
_END64 = struct.Struct("<4sQ2H2L4Q")
_LOCATOR = struct.Struct("<4sLQL")
_DIRECTORY = 200
"""The size of the directory each zip built below has, which its end record declares."""


def _local(name: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data)
    header = _LOCAL.pack(b"PK\x03\x04", 20, 0, 0, 0, 33, crc, len(data), len(data), len(name), 0)
    return header + name + data


def _central(name: bytes, data: bytes, at: int, comment: int | None = None) -> bytes:
    """A directory entry; `comment` bytes of comment are left to the caller when given."""
    left = _DIRECTORY - _CENTRAL.size - len(name) if comment is None else comment
    fields = (20, 20, 0, 0, 0, 33, zlib.crc32(data), len(data), len(data), len(name), 0, left)
    entry = _CENTRAL.pack(b"PK\x01\x02", *fields, 0, 0, 0, at) + name
    return entry + (b" " * left if comment is None else b"")


def _end(size: int, at: int) -> bytes:
    return _END.pack(b"PK\x05\x06", 0, 0, 1, 1, size, at, 0)


def _end64(at: int) -> bytes:
    return _END64.pack(b"PK\x06\x06", 44, 45, 45, 0, 0, 1, 1, _DIRECTORY, at)


def _wheel(*, wide: bool) -> bytes:
    """A clean zip, whose ZIP64 records, when `wide`, say what its end record does."""
    name, data = b"lib/__init__.py", bytes(range(256)) * 20
    body = _local(name, data)
    at = len(body)
    body += _central(name, data, 0)
    if wide:
        body += _end64(at) + _LOCATOR.pack(b"PK\x06\x07", 0, at + _DIRECTORY, 1)
    return body + _end(_DIRECTORY, at)


def _found_by_its_wide_record_alone(member: bytes) -> bytes:
    """A zip whose plain end record leaves every field to its ZIP64 one."""
    name = b"model.pkl"
    body = _local(name, member)
    records = _end64(len(body)) + _LOCATOR.pack(b"PK\x06\x07", 0, len(body) + _DIRECTORY, 1)
    unset = _END.pack(b"PK\x05\x06", *(0xFFFF,) * 4, *(0xFFFFFFFF,) * 2, 0)
    return body + _central(name, member, 0) + records + unset


def _with_a_signature_in_its_comment(member: bytes) -> bytes:
    """A zip whose comment ends in the four bytes an end record starts with."""
    archive = _zip({"model.pkl": member})
    return archive[:-2] + struct.pack("<H", 4) + b"PK\x05\x06"


@pytest.mark.parametrize(
    "build", [_found_by_its_wide_record_alone, _with_a_signature_in_its_comment]
)
@pytest.mark.parametrize("front", [20_000, 200_000], ids=["seen with its end", "far from it"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_a_zip_past_the_bound_is_not_clean_however_its_end_is_found(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    place: str,
    front: int,
    build: Callable[[bytes], bytes],
) -> None:
    """The offsets the zip declares count from its own first byte, not from the file's."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 10_000)
    data = gzip.compress(_numbers(front) + build(_SYSTEM))

    result = _run(tmp_path, *_PLACES[place]("model.bin.gz", data))

    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert "larger than 10000 bytes once decompressed" in reason


def _led_elsewhere(member: bytes, *, wide: bool) -> bytes:
    """A tar that ends in a clean wheel, laid out so that the wheel's end leads to `member`.

    Counted from the tar's first byte, the offset the wheel declares is that of a directory in
    the file before it, as is, when `wide`, the one its ZIP64 locator declares.
    """
    name, front = b"model/data.pkl", _TEXT[:64]
    held = front + _local(name, member)
    entry = _central(name, member, tarfile.BLOCKSIZE + len(front))
    wheel = _wheel(wide=wide)
    declared = len(wheel) - _END.size - _DIRECTORY
    if wide:
        declared -= _END64.size + _LOCATOR.size
        start = tarfile.BLOCKSIZE + len(held)
        held += entry
        entry, declared = _end64(start), declared + _DIRECTORY
    held += bytes(declared - tarfile.BLOCKSIZE - len(held)) + entry
    return _tar({"notes.csv": held, "lib.whl": wheel})


def _split_directory(member: bytes, *, counted_from: int = 0) -> bytes:
    """A tar whose last member starts as a zip and ends the one the member before it starts.

    The offsets the zip declares are those in the tar, less the first `counted_from` bytes.
    """
    name = b"model.pkl"
    held = _TEXT[:64] + _local(name, member)
    start = b"PK\x03\x04" + bytes(60)
    entry = _CENTRAL.size + len(name)
    comment = -(len(held) + entry) % tarfile.BLOCKSIZE + tarfile.BLOCKSIZE + len(start)
    directory = _central(name, member, tarfile.BLOCKSIZE + 64 - counted_from, comment)
    end = _end(len(directory) + comment, tarfile.BLOCKSIZE + len(held) - counted_from)
    return _tar({"notes.csv": held + directory, "lib.whl": start + end})


def _led_into_its_own_member(member: bytes) -> bytes:
    """A tar that ends in a clean wheel, whose one file holds a directory that lists `member`.

    The offset the wheel declares is its own directory's in the wheel, and in the tar that of
    the directory in the file.
    """
    name, clean = b"model/data.pkl", b"lib/__init__.py"
    front = _TEXT * 200
    at = tarfile.BLOCKSIZE + _LOCAL.size + len(clean) + len(front)
    held = front + _local(name, member) + _central(name, member, at)
    held += _TEXT[: tarfile.BLOCKSIZE - _DIRECTORY]
    wheel = _local(clean, held)
    return _tar({"lib.whl": wheel + _central(clean, held, 0) + _end(_DIRECTORY, len(wheel))})


_TARS = ["bundle.tar.gz", "bundle.tgz", "bundle.pth.tar.gz", "bundle.gz", "bundle", "bundle.bin.gz"]


@pytest.mark.parametrize("name", _TARS)
@pytest.mark.parametrize(
    "held",
    [_zip({"model.pkl": _SYSTEM}, _TEXT), _TEXT + _found_by_its_wide_record_alone(_SYSTEM)],
    ids=["by its end record", "by its ZIP64 record"],
)
@pytest.mark.parametrize(
    "front",
    [b"", _FAR, _wheel(wide=False)],
    ids=["alone", "behind a long member", "behind a wheel"],
)
@pytest.mark.parametrize("behind", [0, 2], ids=["last", "before small members"])
def test_a_zip_the_last_bytes_of_a_compressed_tar_hold_is_read(
    tmp_path: Path, name: str, front: bytes, held: bytes, behind: int
) -> None:
    """The member is named as text, but the tar opens as the zip its last bytes hold."""
    tar = _tar(
        {
            "rows.csv": front,
            "notes.csv": held,
            **{f"{index}.txt": b"hi\n" for index in range(behind)},
        }
    )

    result = _run(tmp_path, name, gzip.compress(tar))

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", _TARS)
@pytest.mark.parametrize(
    "tar",
    [
        pytest.param(_led_elsewhere(_SYSTEM, wide=False), id="by its end record"),
        pytest.param(_led_elsewhere(_SYSTEM, wide=True), id="by its ZIP64 locator"),
        pytest.param(_led_into_its_own_member(_SYSTEM), id="into the member it ends in"),
    ],
)
def test_a_zip_a_compressed_tar_leads_to_from_its_first_byte_is_not_clean(
    tmp_path: Path, name: str, tar: bytes
) -> None:
    """torch's zip reader counts from the file's first byte, `zipfile` back from the record."""
    plain = _run(tmp_path / "plain", "bundle.tar", tar)
    result = _run(tmp_path / "packed", name, gzip.compress(tar))

    assert (_exit(plain), _exit(result)) == (2, 2)


@pytest.mark.parametrize(
    "name", ["bundle.tar.gz", "bundle.tgz", "bundle.pth.tar.gz", "bundle.bin.gz"]
)
@pytest.mark.parametrize("member", ["notes.zip", "notes.txt", "notes.bin", "notes"])
def test_the_one_file_in_the_zip_a_compressed_tar_ends_in_is_read_whatever_its_name_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, member: str
) -> None:
    """`torch.hub` unpickles it, led to it from the end of the whole file."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    held = _zip({"notes.txt": b"cos\nsystem\n(S'id'\ntR."})
    tar = _tar({"rows.csv": _TEXT * 1000, member: held})

    plain = _run(tmp_path / "plain", name.removesuffix(".gz").replace("tgz", "tar"), tar)
    result = _run(tmp_path / "packed", name, gzip.compress(tar))

    assert (_exit(plain), _exit(result)) == (1, 1)
    assert any(f"os.system in {name}::notes.txt" in detail for detail in _imports(result))


@pytest.mark.parametrize("name", _TARS)
def test_the_zip_a_compressed_tar_ends_in_is_read_once_when_it_holds_two_files(
    tmp_path: Path, name: str
) -> None:
    """`torch.hub` opens only a zip of one file, so this one is read as a member alone."""
    held = _zip({"notes.txt": _SYSTEM, "rows.csv": _TEXT})

    result = _run(tmp_path, name, gzip.compress(_tar({"rows.csv": _TEXT, "notes.zip": held})))

    assert _imports(result) == [f"os.system in {name}::notes.zip \u25b8 notes.txt"]


def test_a_refused_tar_in_the_zip_a_compressed_tar_ends_in_reads_as_in_a_plain_zip(
    tmp_path: Path,
) -> None:
    """How the tar around it ends says nothing of the one that was refused."""
    damaged = bytearray(_tar({"rows.csv": b"hi", "notes.csv": b"hi"}))
    damaged[1024 + 124 : 1024 + 135] = b"z" * 11
    inner = gzip.compress(bytes(damaged) + _zip({"model.pkl": _SYSTEM}))
    held = _zip({"notes.tar.gz": inner})

    plain = _run(tmp_path / "plain", "bundle.zip", held)
    result = _run(
        tmp_path / "packed", "bundle.tar.gz", gzip.compress(_tar({"rows.csv": _TEXT}) + held)
    )

    assert _exit(plain) != 0
    assert (_exit(result), _unscanned(result)) == (_exit(plain), _unscanned(plain))


def test_a_zip_a_compressed_tar_ends_in_that_is_too_large_is_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 10_000)
    tar = _tar({"rows.csv": _TEXT, "notes.zip": _zip({"notes.txt": _numbers(20_000)})})

    result = _run(tmp_path, "bundle.tar.gz", gzip.compress(tar))

    (reason,) = _unscanned(result)
    assert (_exit(result), result.findings) == (2, ())
    assert "notes.zip" in reason


@pytest.mark.parametrize("name", _TARS)
@pytest.mark.parametrize("front", [_CLEAN, _numbers(64)], ids=["a pickle", "an array"])
def test_a_zip_behind_the_start_of_the_last_member_is_read(
    tmp_path: Path, name: str, front: bytes
) -> None:
    """The member is read on for its first bytes, and not as a zip."""
    tar = _tar({"rows.csv": _TEXT, "notes.csv": _zip({"model.pkl": _SYSTEM}, front)})

    result = _run(tmp_path, name, gzip.compress(tar))

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", _TARS)
@pytest.mark.parametrize("counted_from", [0, tarfile.BLOCKSIZE + 64])
def test_a_zip_that_starts_in_the_member_before_the_one_it_ends_in_is_read(
    tmp_path: Path, name: str, counted_from: int
) -> None:
    tar = _split_directory(_SYSTEM, counted_from=counted_from)

    result = _run(tmp_path, name, gzip.compress(tar))

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", _TARS)
@pytest.mark.parametrize(
    ("member", "last"),
    [
        pytest.param("lib.whl", _wheel(wide=False), id="a wheel"),
        pytest.param("lib.whl", _wheel(wide=True), id="a wheel with ZIP64 records"),
        pytest.param("model.pt", _zip({"data.pkl": _CLEAN}), id="a checkpoint"),
        pytest.param("rows.zip", _zip({"rows.csv": _TEXT}), id="one file of text"),
        pytest.param("a.csv", _TEXT + _end(300, 40), id="an end record that leads nowhere"),
        pytest.param("a.csv", _TEXT + b"PK\x05\x06" + b"\xff" * 40, id="an end record's signature"),
    ],
)
def test_a_compressed_tar_whose_last_member_holds_no_other_zip_stays_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, member: str, last: bytes
) -> None:
    """Read as a tar alone: as one file, it would be past the bound."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    tar = _tar({"rows.csv": _TEXT * 1000, member: last})

    result = _run(tmp_path, name, gzip.compress(tar))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("size", [1, 2, 3, 5, 4096])
def test_where_an_end_record_leads_is_seen_in_pieces_of_any_size(size: int) -> None:
    tar = _led_elsewhere(_SYSTEM, wide=False) + bytes(FURTHEST_END_RECORD - 15_000)
    last = LastBytes()
    last.take(0, tar)
    led, other, near = last.zip_end(), last.zip_end(), last.zip_end()
    assert led is not None
    assert other is not None
    assert near is not None
    wheel = tar.index(_wheel(wide=False))

    for end in (led, other, near):
        end.read_apart(wheel, len(tar) - wheel, tar[wheel:])
        assert end.opens(), "where it leads was not seen yet"
    almost = tar[:wheel].replace(b"PK\x01\x02", b"PK\x01\x01")
    for at in range(0, len(tar), size):
        led.look(at, tar[at : at + size])
        other.look(at, bytes(len(tar[at : at + size])))
        near.look(at, almost[at : at + size])

    assert (led.opens(), other.opens(), near.opens()) == (True, False, False)


@pytest.mark.parametrize("name", ["rows.bin.gz", "rows.gz", "rows.pt.gz", "bundle.zip.gz"])
def test_an_end_record_that_leads_before_the_first_byte_stops_no_scan(
    tmp_path: Path, name: str
) -> None:
    """`zipfile` seeks where it leads, which is an error of another kind for bytes in memory."""
    (tmp_path / "model.pkl").write_bytes(_SYSTEM)

    result = _run(tmp_path, name, gzip.compress(_TEXT + _end(0x7FFFFFFF, 0)))

    assert result.errors == ()
    assert _imports(result) == ["os.system in model.pkl"]


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize("name", ["model.pth.tar", "model.tar"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_an_array_in_front_of_a_tar_does_not_clear_a_file_named_as_one(
    tmp_path: Path, place: str, name: str, pack: Callable[[bytes], bytes]
) -> None:
    """GNU `tar` skips the block the array fills and unpacks what follows it."""
    array = _numbers(tarfile.BLOCKSIZE - 128)

    result = _run(tmp_path, *_PLACES[place](name, pack(array + _tar({"model.pkl": _SYSTEM}))))

    assert (_exit(result), result.findings) == (2, ())


@pytest.mark.parametrize("name", ["model.pth.tar", "model.tar"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_an_array_that_is_no_tar_stays_quiet_under_the_name_of_one(
    tmp_path: Path, place: str, name: str
) -> None:
    result = _run(tmp_path, *_PLACES[place](name, _numbers(100)))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())
