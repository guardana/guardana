"""A zip that an archive member holds behind other bytes is read as in the file it is extracted to.

`torch.package`, `torch.jit.load` and `zipfile` find a zip by its end record, whatever comes
before it. A member named as a file searched for one is searched too, to its last byte and once
decompressed. Every archive is built in code; nothing is unpickled.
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

import pytest
from guardana.core.formats.zip_end import FURTHEST_END_RECORD
from guardana.core.gate import exit_code_for, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain._zip import member_end

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00."
_TEXT = b"a,b\n1,2\n" * 40
_LONG_TEXT = _TEXT * 300
"""Longer than the first block a member is judged by."""
_FAR_FROM_THE_END = bytes(200 * 1024)
"""Placed after a tar's member, so its end lies past where the tar's own end is searched."""
_BOUND = 100_000
_NUMBERS = (
    b"\x93NUMPY\x01\x00"
    + struct.pack("<H", 118)
    + b"{'descr': '<f8', 'fortran_order': False, 'shape': (2,), }".ljust(117)
    + b"\n"
    + struct.pack("<2d", 1.5, 2.5)
)
"""An NPY array of numbers, which no loader unpickles."""


def _written(front: bytes, members: dict[str, bytes], method: int) -> bytes:
    """`front`, then a zip of `members`, the same bytes whenever it is built."""
    buffer = io.BytesIO(front)
    with zipfile.ZipFile(buffer, "a" if front else "w") as archive:
        for name, data in members.items():
            entry = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            entry.compress_type = method
            archive.writestr(entry, data)
    return buffer.getvalue()


def _zip(members: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> bytes:
    return _written(b"", members, method)


def _tar(members: dict[str, bytes], mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        for name, data in {**members, "notes.txt": _FAR_FROM_THE_END}.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def _behind(front: bytes, member: bytes = _SYSTEM, method: int = zipfile.ZIP_STORED) -> bytes:
    """`front`, then a zip holding `member` as `inner.pkl`."""
    return _written(front, {"inner.pkl": member}, method)


_ARCHIVES: dict[str, Callable[[dict[str, bytes]], bytes]] = {
    "bundle.zip": _zip,
    "deflated.zip": lambda members: _zip(members, zipfile.ZIP_DEFLATED),
    "bundle.tar": _tar,
    "bundle.tar.gz": lambda members: _tar(members, "w:gz"),
}
_NAMES = [
    "weights.pt",
    "weights.pth",
    "model.pkl",
    "model.joblib",
    "model.bin",
    "model.sav",
    "model.npy",
    "model.npz",
    "model.zip",
    "model.dat",
    "model.gz",
    "model",
]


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
        pytest.param(b"\n", id="a line end"),
        pytest.param(_TEXT, id="text"),
        pytest.param(_CLEAN, id="a pickle"),
        pytest.param(b"\x93NUMPY\x01\x00", id="an array that is cut"),
    ],
)
@pytest.mark.parametrize("name", _NAMES)
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_behind_other_bytes_in_a_member_is_read(
    tmp_path: Path, archive: str, name: str, front: bytes
) -> None:
    content = _behind(front)

    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(loose), _exit(result)) == (1, 1)
    assert _imports(result) == [f"os.system in {archive}::{name} ▸ inner.pkl"]


@pytest.mark.parametrize(
    "pack",
    [
        pytest.param(lambda front: gzip.compress(_behind(front)), id="in what it decompresses to"),
        pytest.param(lambda front: _behind(gzip.compress(front)), id="behind the stream"),
    ],
)
@pytest.mark.parametrize("name", ["weights.pt", "weights.pt.gz", "model.bin", "model.gz"])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_behind_other_bytes_in_a_compressed_member_is_read(
    tmp_path: Path, archive: str, name: str, pack: Callable[[bytes], bytes]
) -> None:
    content = pack(_TEXT)

    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(loose), _exit(result)) == (1, 1)
    assert _imports(result) == [f"os.system in {archive}::{name} ▸ inner.pkl"]


@pytest.mark.parametrize(
    "front",
    [
        pytest.param(_TEXT, id="text"),
        pytest.param(gzip.compress(_TEXT), id="gzip"),
        pytest.param(gzip.compress(b"7z\xbc\xaf\x27\x1c" + bytes(60)), id="a compressed 7z"),
    ],
)
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_behind_other_bytes_counts_whatever_a_codec_in_the_name_is_put_on(
    tmp_path: Path, archive: str, front: bytes
) -> None:
    """A loader opens `rows.csv.gz` by its bytes; only what they decompress to is a table."""
    content = _behind(front)

    loose = _run(tmp_path / "loose", "rows.csv.gz", content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({"rows.csv.gz": content}))

    assert (_exit(loose), _exit(result)) == (1, 1)


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress, lzma.compress, zlib.compress])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_member_whose_compressed_bytes_are_a_pickle_is_read_to_their_end(
    tmp_path: Path, archive: str, pack: Callable[[bytes], bytes]
) -> None:
    """The pickle says the name is wrong, so the name does not end the reading either."""
    content = pack(_behind(_CLEAN))

    loose = _run(tmp_path / "loose", "rows.csv.gz", content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({"rows.csv.gz": content}))

    assert (_exit(loose), _exit(result)) == (1, 1)


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize(
    "name",
    [
        "weights.npz.gz",
        "weights.pt.xz",
        "weights.pt2.bz2",
        "w.th.gz.xz",
        "model.bin",
        "model.sav",
        "model.package",
        "model.p.gz",
        "word2vec.model.bz2",
        "model.bin..gz",
    ],
)
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_member_named_as_a_model_is_read_past_its_first_block_compressed_or_not(
    tmp_path: Path, archive: str, name: str, pack: Callable[[bytes], bytes]
) -> None:
    content = pack(_behind(_LONG_TEXT))

    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(loose), _exit(result)) == (1, 1)


@pytest.mark.parametrize("name", ["model.keras", "model.h5"])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_behind_other_bytes_in_a_member_the_keras_rule_reads_is_not_clean(
    tmp_path: Path, archive: str, name: str
) -> None:
    loose = _run(tmp_path / "loose", name, _behind(_TEXT))
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: _behind(_TEXT)}))

    assert 0 not in (_exit(loose), _exit(result))


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("rows.csv", _behind(_TEXT)),
        ("notes.txt", _behind(_TEXT)),
        ("notes.txt", _behind(_CLEAN)),
        ("rows.csv.gz", gzip.compress(_behind(_TEXT))),
        ("rows.csv.gz", gzip.compress(_behind(_NUMBERS))),
        ("model.bin", _behind(_TEXT, _CLEAN)),
        ("model.bin.gz", gzip.compress(_behind(_TEXT, _CLEAN))),
    ],
)
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_member_whose_loose_file_is_clean_stays_quiet(
    tmp_path: Path, archive: str, name: str, content: bytes
) -> None:
    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(loose), _exit(result), result.unverified) == (0, 0, ())


@pytest.mark.parametrize("name", ["model.pt", "model.pth", "arrays.npz"])
def test_the_records_of_a_model_archive_are_not_searched(tmp_path: Path, name: str) -> None:
    """The loader that opens the archive reads its records, which are no files of their own."""
    records = {
        "archive/data.pkl": _behind(_CLEAN),
        "archive/data/0": _behind(_TEXT),
        "archive/version": b"3\n",
    }

    result = _run(tmp_path, name, _zip(records))

    assert (_exit(result), result.unverified) == (0, ())


def test_a_storage_of_a_checkpoint_is_not_searched_whatever_the_checkpoint_is_named(
    tmp_path: Path,
) -> None:
    records = {"archive/data.pkl": _CLEAN, "archive/data/0": _behind(_TEXT)}

    result = _run(tmp_path, "model.bin", _zip(records))

    assert (_exit(result), result.unverified) == (0, ())


@pytest.mark.parametrize("more", [1, 10, 50_000, 2 * FURTHEST_END_RECORD])
@pytest.mark.parametrize("name", ["weights.pt", "model.bin", "model.npy"])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_at_the_end_of_a_member_past_the_bound_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str, name: str, more: int
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    content = _behind(b"\n" * (_BOUND + more - len(_behind(b""))))
    assert len(content) == _BOUND + more

    result = _run(tmp_path, archive, _ARCHIVES[archive]({name: content}))

    container = "zip" if archive.endswith(".zip") else "tar"
    assert _unscanned(result) == [
        f"{container} member is a nested archive larger than {_BOUND} bytes ({name}); not scanned"
    ]


@pytest.mark.parametrize("name", ["weights.pt", "model.bin", "model.npy"])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_member_past_the_bound_that_ends_in_no_zip_stays_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    content = b"\n" * (3 * _BOUND)

    result = _run(tmp_path, archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(result), result.unverified) == (0, ())


@pytest.mark.parametrize("name", ["model.bin", "model.dat"])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_a_member_goes_on_behind_is_not_one_at_its_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str, name: str
) -> None:
    """Loaders look for the end record of the whole member, not of the part that was read."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    content = _behind(b"\n" * (_BOUND + 1 - len(_behind(b"")))) + bytes(FURTHEST_END_RECORD)

    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(loose), _exit(result), result.unverified) == (0, 0, ())


@pytest.mark.parametrize(
    ("name", "records"),
    [
        ("model.pt", {"a/data.pkl": _CLEAN, "a/data/0": bytes(3 * _BOUND)}),
        ("model.bin", {"a/data.pkl": _CLEAN, "a/data/0": bytes(3 * _BOUND)}),
        ("bundle.zip", {"inner.zip": _zip({"a.txt": bytes(3 * _BOUND)})}),
    ],
)
@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_the_end_of_a_member_not_searched_is_not_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    records: dict[str, bytes],
    method: int,
) -> None:
    """A checkpoint's storages are most of its bytes, so reading them to their end is a cost."""
    read: list[str] = []

    def end(_handle: object, info: zipfile.ZipInfo) -> tuple[None, bytes]:
        read.append(info.filename)
        return None, b""

    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "member_end", end)

    _run(tmp_path, name, _zip(records, method))
    _run(tmp_path, "bundle.zip", _zip({"weights.pt": bytes(3 * _BOUND)}, method))

    assert read == ["weights.pt"]


@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_member_that_decompresses_past_the_bound_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str
) -> None:
    """The start of it does not say what its end is, which a file so named is reported for too."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    content = gzip.compress(_behind(b"\n" * (2 * _BOUND)))

    result = _run(tmp_path, archive, _ARCHIVES[archive]({"weights.pt.gz": content}))

    container = "zip" if archive.endswith(".zip") else "tar"
    assert _unscanned(result) == [
        f"{container} member is gzip-compressed and larger than {_BOUND} bytes once decompressed "
        "(weights.pt.gz); not scanned past that point"
    ]


@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_pickle_that_decompresses_past_the_bound_is_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    text = b"\x80\x02X" + struct.pack("<L", 2 * _BOUND) + bytes(2 * _BOUND) + b"."

    result = _run(tmp_path, archive, _ARCHIVES[archive]({"weights.pt.gz": gzip.compress(text)}))

    (reason,) = _unscanned(result)
    assert "weights.pt.gz" in reason


@pytest.mark.parametrize(("name", "reported"), [("model.bin", False), ("weights.npz.gz", True)])
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_data_that_decompresses_past_the_bound_counts_only_under_a_models_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str, *, name: str, reported: bool
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    content = gzip.compress(b"\n" * (2 * _BOUND))

    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert [bool(_unscanned(loose)), bool(_unscanned(result))] == [reported, reported]


@pytest.mark.parametrize(
    "name", ["numbers.npy.gz", "numbers.npy", "numbers.pt.gz", "numbers.npz.xz"]
)
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_numbers_that_decompress_past_the_bound_stay_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    header = str({"descr": "<f4", "fortran_order": False, "shape": (_BOUND,)}).ljust(117) + "\n"
    array = b"\x93NUMPY\x01\x00" + struct.pack("<H", 118) + header.encode() + bytes(4 * _BOUND)
    content = gzip.compress(array)

    loose = _run(tmp_path / "loose", name, content)
    result = _run(tmp_path / "packed", archive, _ARCHIVES[archive]({name: content}))

    assert (_exit(loose), _exit(result)) == (0, 0)


@pytest.mark.parametrize(("ratio", "read"), [(0, 3), (1000, 5)])
def test_what_compressed_members_may_decompress_to_grows_with_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, ratio: int, read: int
) -> None:
    allowed = 3 * _BOUND
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", allowed)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", ratio)
    members = {f"data{index}.bin": gzip.compress(b"\n" * _BOUND) for index in range(5)}

    result = _run(tmp_path, "bundle.zip", _zip(members))

    assert _unscanned(result) == [
        f"zip members decompress to more than {allowed} bytes, the bound for one archive; "
        f"data{read}.bin and the members after it not scanned"
    ] * (read < len(members))


@pytest.mark.parametrize("front", [_TEXT, _LONG_TEXT], ids=["short", "long"])
@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize(
    "name", ["weights.pt", "a.zip.gz", "a.tar.xz.gz", "a.tgz.gz", "a.tar.lzma", "a.zip"]
)
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_zip_behind_other_bytes_two_archives_down_is_not_scanned(
    tmp_path: Path, archive: str, name: str, pack: Callable[[bytes], bytes], front: bytes
) -> None:
    inner = _zip({name: pack(_behind(front))})

    result = _run(tmp_path, archive, _ARCHIVES[archive]({"inner.zip": inner}))

    container = "zip" if archive.endswith(".zip") else "tar"
    assert _unscanned(result) == [
        f"{container} member inner.zip ▸ zip member is a nested archive ({name}); not scanned"
    ]


@pytest.mark.parametrize("name", ["weights.pt.gz", "a.zip.gz", "a.tar.lzma"])
def test_a_member_two_archives_down_that_decompresses_past_the_bound_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    inner = _zip({name: gzip.compress(_behind(b"\n" * (2 * _BOUND)))})

    result = _run(tmp_path, "bundle.zip", _zip({"inner.zip": inner}))

    assert _unscanned(result) == [
        "zip member inner.zip ▸ zip member is gzip-compressed and larger than "
        f"{_BOUND} bytes once decompressed ({name}); not scanned past that point"
    ]


@pytest.mark.parametrize("archive", ["bundle.zip", "bundle.tar", "bundle.tar.gz"])
def test_the_opcodes_of_zips_behind_other_bytes_are_paid_for_by_the_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 1000)
    packed = _behind(b"\n", b"\x80\x02" + b"N0" * 300_000 + b"N.", zipfile.ZIP_DEFLATED)
    names = [f"weights{index}.pt" for index in range(3)]

    result = _run(tmp_path, archive, _ARCHIVES[archive](dict.fromkeys(names, packed)))

    reasons = _unscanned(result)
    assert "pickle opcodes, the bound for an archive of this size" in reasons[-1]
    assert len([name for name in names if any(name in reason for reason in reasons)]) < len(names)


def test_an_archive_ends_in_the_zip_behind_other_bytes_that_spends_its_opcodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 1000)
    packed = _behind(b"\n", b"\x80\x02" + b"N0" * 300_000 + b"N.", zipfile.ZIP_DEFLATED)

    result = _run(tmp_path, "bundle.zip", _zip({"weights.pt": packed, "model.pt": _SYSTEM}))

    assert _imports(result) == []
    assert "; weights.pt and the members after it not scanned" in _unscanned(result)[-1]


def test_reading_a_member_to_its_end_spends_what_the_file_may_decompress_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    allowed = 3 * _BOUND
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    monkeypatch.setattr(pickle_opcode, "_NESTED_MIN_BYTES", allowed)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 0)
    members = {f"weights{index}.pt": b"\n" * (3 * _BOUND) for index in range(3)}
    inner = _zip(members, zipfile.ZIP_DEFLATED)

    result = _run(tmp_path, "bundle.zip", _zip({"inner.zip": inner}))

    assert _unscanned(result) == [
        "zip member inner.zip ▸ archives nested in this file decompress to more than "
        f"{allowed} bytes, the bound for one file; weights1.pt and the members after it not "
        "scanned"
    ]


def _understated(data: bytes, declared: int) -> bytes:
    """A zip of `weights.pt`, deflated from `data`, whose headers declare `declared` bytes."""
    packed = bytearray(_zip({"weights.pt": data}, zipfile.ZIP_DEFLATED))
    checksum = zlib.crc32(data[:declared])
    directory = packed.rindex(b"PK\x01\x02")
    for at, crc, size in ((0, 14, 22), (directory, 16, 24)):
        struct.pack_into("<L", packed, at + crc, checksum)
        struct.pack_into("<L", packed, at + size, declared)
    return bytes(packed)


def test_a_member_past_the_bound_whose_stream_goes_on_past_its_size_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`zipfile` stops at the declared size, and tools that write the whole stream out do not."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    content = _understated(_behind(b"\n" * (2 * _BOUND)), _BOUND + 10)

    result = _run(tmp_path, "bundle.zip", content)

    assert _exit(result) == 2
    assert any("zip readers would read it differently" in reason for reason in _unscanned(result))


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("size", [0, 10, FURTHEST_END_RECORD, 3 * FURTHEST_END_RECORD])
def test_the_end_of_a_member_is_its_last_bytes(method: int, size: int) -> None:
    data = bytes(index % 251 for index in range(size))
    handle = io.BytesIO(_zip({"first.txt": _TEXT, "weights.pt": data, "last.txt": _TEXT}, method))

    with zipfile.ZipFile(handle) as archive:
        disagreement, end = member_end(handle, archive.getinfo("weights.pt"))

    assert (disagreement, end) == (None, data[-FURTHEST_END_RECORD:])


class _Counting(io.BytesIO):
    """Bytes that count how many of them are read."""

    count = 0

    def read(self, size: int | None = -1, /) -> bytes:
        data = super().read(size)
        self.count += len(data)
        return data


@pytest.mark.parametrize("searched", [True, False])
def test_a_long_member_of_a_tar_is_not_read_whole_to_find_what_it_ends_in(
    monkeypatch: pytest.MonkeyPatch, *, searched: bool
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", _BOUND)
    data = _behind(bytes(10 * FURTHEST_END_RECORD))
    member = _Counting(data)

    raw, ended = pickle_opcode._tar_member_bytes(member, len(data), searched=searched)

    assert (raw, ended) == (data[: _BOUND + 1], searched)
    assert member.count == _BOUND + 1 + (FURTHEST_END_RECORD if searched else 0)
