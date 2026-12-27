"""A zip member that shares bytes with another entry is not read, whichever Python runs the scan.

`zipfile` refuses a member whose data runs into the next entry only from 3.11.8 and 3.12.2 on,
and one of several entries on one local header only on some releases. These tests take its check
away, so they hold the scanner's own one. Every archive is built in code; nothing is unpickled.
"""

import io
import struct
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest
from guardana.core.rule import Rule, RuleContext
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain._zip import BoundedZipFile, data_start
from guardana.rules.supply_chain.keras_lambda import KerasLambdaRule
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_CLEAN = b"\x80\x02K\x00."
_CONFIG = b'{"class_name": "Sequential", "config": {"layers": []}}'
_NPY_HEADER = b"{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }".ljust(117) + b"\n"
_ARRAY = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(_NPY_HEADER)) + _NPY_HEADER + bytes(4)
_REFUSED = "runs into the next entry"


@pytest.fixture(autouse=True)
def _a_zipfile_without_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    listing = "_RealGetContents"
    read = getattr(zipfile.ZipFile, listing)

    def read_without_ends(self: zipfile.ZipFile) -> None:
        read(self)
        for info in self.infolist():
            if hasattr(info, "_end_offset"):
                info._end_offset = None

    monkeypatch.setattr(zipfile.ZipFile, listing, read_without_ends)


def _zip(members: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _overlapping(name: str, content: bytes, method: int = zipfile.ZIP_STORED) -> bytes:
    """Build a zip whose first member is declared to reach over the entry of the second.

    A deflated stream ends before that entry; a stored member holds its bytes.
    """
    data = bytearray(_zip({name: content, "next": _CLEAN}, method))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        first, second = archive.infolist()
        directory = archive.start_dir
    start = second.header_offset - first.compress_size
    packed = directory - start
    size, crc = first.file_size, first.CRC
    if method == zipfile.ZIP_STORED:
        size, crc = packed, zlib.crc32(data[start:directory])
    declared = struct.pack("<3L", crc, packed, size)
    data[14:26] = declared
    data[directory + 16 : directory + 28] = declared
    return bytes(data)


def _sharing(name: str, content: bytes) -> bytes:
    """Build a zip that lists its one member twice, both entries on one local header."""
    data = _zip({name: content})
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        directory = archive.start_dir
    end = bytearray(data[-22:])
    entry = data[directory:-22]
    end[8:16] = struct.pack("<2HL", 2, 2, 2 * len(entry))
    return data[:directory] + entry * 2 + bytes(end)


def _through_the_directory(name: str, content: bytes) -> bytes:
    """Build a zip whose first member reaches through the directory to the second's entry.

    That entry lies in the archive's comment, behind the end record.
    """
    data = bytearray(_zip({name: content, "behind": _CLEAN}, zipfile.ZIP_DEFLATED))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        first, second = archive.infolist()
        directory = archive.start_dir
    kept, moved = data[: second.header_offset], data[second.header_offset : directory]
    listing, end = data[directory:-22], data[-22:]
    behind = len(kept) + len(listing) + len(end)
    packed = struct.pack("<L", behind - (len(kept) - first.compress_size))
    kept[18:22] = listing[20:24] = packed
    struct.pack_into("<L", listing, listing.rindex(b"PK\x01\x02") + 42, behind)
    struct.pack_into("<LH", end, 16, len(kept), len(moved))
    return bytes(kept + listing + end + moved)


def _listed_backwards(data: bytes) -> bytes:
    """Return the zip `data` with the entries of its directory in the other order."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        directory = archive.start_dir
    entries = data[directory:-22].split(b"PK\x01\x02")[1:]
    listing = b"".join(b"PK\x01\x02" + entry for entry in reversed(entries))
    return data[:directory] + listing + data[-22:]


_ORDERS = pytest.mark.parametrize(
    "listed", [bytes, _listed_backwards], ids=["in order", "backwards"]
)


def _unread(rule: Rule, path: Path) -> list[str]:
    """Run one rule on one file; return why it could not read it."""
    ctx = RuleContext()
    list(rule.run(ArtifactTarget(root=path.parent), ctx))
    return [gap.detail.partition(" could not read it: ")[2] for gap in ctx.shortfalls()]


@_ORDERS
@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_a_member_running_into_the_next_is_refused_and_the_next_is_read(
    method: int, listed: Callable[[bytes], bytes]
) -> None:
    content = listed(_overlapping("first", b"data", method))
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        assert archive.read("first").startswith(b"data")

    with BoundedZipFile(io.BytesIO(content)) as archive:
        assert archive.read("next") == _CLEAN
        with pytest.raises(zipfile.BadZipFile, match=_REFUSED):
            archive.read("first")


def test_a_member_running_into_the_directory_is_refused() -> None:
    data = bytearray(_zip({"only": b"data"}))
    at = data.index(b"PK\x01\x02")
    data[at + 20 : at + 28] = struct.pack("<2L", 5, 5)

    with (
        BoundedZipFile(io.BytesIO(data)) as archive,
        pytest.raises(zipfile.BadZipFile, match=_REFUSED),
    ):
        archive.read("only")


def test_a_member_running_through_the_directory_is_refused() -> None:
    content = _through_the_directory("first", b"data")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        assert archive.read("first") == b"data"

    with BoundedZipFile(io.BytesIO(content)) as archive:
        for name in ("first", "behind"):
            with pytest.raises(zipfile.BadZipFile, match=_REFUSED):
                archive.open(name)


def test_every_entry_on_a_shared_local_header_is_refused() -> None:
    with BoundedZipFile(io.BytesIO(_sharing("twice", b"data"))) as archive:
        assert [info.filename for info in archive.infolist()] == ["twice", "twice"]
        for info in archive.infolist():
            with pytest.raises(zipfile.BadZipFile, match=_REFUSED):
                archive.open(info)


@pytest.mark.parametrize("found", [bytes(64), b"PK\x03\x04", b""], ids=["zeros", "cut", "end"])
def test_data_starts_nowhere_when_no_local_header_is_there(found: bytes) -> None:
    info = zipfile.ZipInfo("m")
    info.header_offset = 0

    assert data_start(io.BytesIO(found), info) is None


def test_finding_where_data_starts_reads_only_the_fixed_part_of_the_header() -> None:
    read: list[int] = []

    class Counting(io.BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            data = super().read(size)
            read.append(len(data))
            return data

    info = zipfile.ZipInfo("m")
    info.extra = struct.pack("<2H", 0xFFFF, 0xFFF0) + bytes(0xFFF0)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(info, b"data")
    handle = Counting(buffer.getvalue())

    start = data_start(handle, info)

    assert start == 30 + len("m") + len(info.extra)
    assert read == [30]


@_ORDERS
@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_members_that_end_where_the_next_starts_are_read(
    method: int, listed: Callable[[bytes], bytes]
) -> None:
    members = {name: name.encode() * 100 for name in ("a", "b", "c")}

    with BoundedZipFile(io.BytesIO(listed(_zip(members, method)))) as archive:
        assert {info.filename: archive.read(info) for info in archive.infolist()} == members
        assert archive.read("b") == members["b"]


def test_a_pickle_running_into_the_next_member_is_not_scanned(tmp_path: Path) -> None:
    path = tmp_path / "m.pt"
    path.write_bytes(_overlapping("m/data.pkl", _CLEAN))

    assert _unread(PickleOpcodeRule(), path) == [
        "zip member could not be read (m/data.pkl); not scanned"
    ]


def test_a_keras_config_running_into_the_next_member_is_not_read(tmp_path: Path) -> None:
    path = tmp_path / "m.keras"
    path.write_bytes(_overlapping("config.json", _CONFIG, zipfile.ZIP_DEFLATED))

    assert _unread(KerasLambdaRule(), path) == ["not a readable .keras archive"]


@pytest.mark.parametrize(
    ("weights", "unread"),
    [
        (_overlapping("a.npy", _ARRAY, zipfile.ZIP_DEFLATED), 1),
        (_sharing("a.npy", _ARRAY), 2),
        (_zip({"a.npy": _ARRAY, "b.npy": _ARRAY}), 0),
    ],
    ids=["runs into the next", "shares a header", "apart"],
)
def test_an_npz_array_that_shares_bytes_with_another_entry_is_not_scanned(
    tmp_path: Path, weights: bytes, unread: int
) -> None:
    path = tmp_path / "m.keras"
    path.write_bytes(_zip({"config.json": _CONFIG, "model.weights.npz": weights}))

    assert (
        _unread(PickleOpcodeRule(), path)
        == ["zip member could not be read (model.weights.npz/a.npy); not scanned"] * unread
    )
