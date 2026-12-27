"""An archive is refused before `zipfile` or `tarfile` lists it when it declares too much.

Both libraries read a zip's whole central directory, and a tar's extended headers, before
any member can be read. Each archive here declares its size in a few crafted bytes rather
than holding it; nothing is unpickled.
"""

import gzip
import io
import os
import re
import struct
import tarfile
import threading
import zipfile
from pathlib import Path
from typing import Literal

import pytest
from guardana.core.gate import exit_code_for, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult, ShortfallKind
from guardana.core.rule import Rule
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _samples, _tar, keras_lambda, pickle_opcode
from guardana.rules.supply_chain._zip import declared_directories, declared_directory_start
from guardana.rules.supply_chain.keras_lambda import KerasLambdaRule

_RULE_ID = "guardana.supply_chain.pickle_opcode"
_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_HUGE = 200 * 1024 * 1024
_ZIP64_END = struct.Struct("<4sQ2H2L4Q")


def _run(tmp_path: Path, name: str, content: bytes, rule: Rule | None = None) -> ScanResult:
    (tmp_path / name).write_bytes(content)
    registry = Registry()
    registry.register_rule(rule or pickle_opcode.PickleOpcodeRule())
    return Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(tmp_path)
    )


def _unscanned(result: ScanResult, rule_id: str = _RULE_ID) -> list[str]:
    return [f.evidence.summary for f in result.unverified if f.rule_id == rule_id]


def _unread(result: ScanResult, rule_id: str = _RULE_ID) -> list[str]:
    return [
        gap.name
        for gap in result.coverage_shortfall
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT and gap.detail.startswith(rule_id)
    ]


def _critical(result: ScanResult) -> list[str]:
    return [
        f.evidence.summary
        for f in result.findings
        if f.rule_id == _RULE_ID and f.severity.name == "CRITICAL"
    ]


def _assert_refused(result: ScanResult, path: Path, bound: int) -> None:
    summaries = _unscanned(result)
    assert any(str(bound) in summary for summary in summaries), summaries
    assert _unread(result) == [str(path)]
    assert exit_code_for(gate_outcome(result, Policy())) == 2


def _assert_refused_saying(result: ScanResult, path: Path, reason: str) -> None:
    summaries = _unscanned(result)
    assert any(reason in summary for summary in summaries), summaries
    assert _unread(result) == [str(path)]
    assert exit_code_for(gate_outcome(result, Policy())) == 2


def _spy(monkeypatch: pytest.MonkeyPatch, owner: object, name: str) -> list[object]:
    """Record every call to `owner.name`, which still runs, so a test can say none came."""
    calls: list[object] = []
    real = getattr(owner, name)

    def recording(*args: object, **kwargs: object) -> object:
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, recording)
    return calls


def _zip_spy(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Record every zip opened, by `zipfile.ZipFile` or a subclass of it."""
    return _spy(monkeypatch, zipfile.ZipFile, "__init__")


def _tar_spy(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    return _spy(monkeypatch, tarfile, "open")


def _zip(
    members: dict[str, bytes],
    *,
    force_zip64: bool = False,
    zip64_end: bool = False,
    comment: bytes = b"",
) -> bytes:
    buffer = io.BytesIO()
    with pytest.MonkeyPatch.context() as patch:
        if zip64_end:
            # The end record takes its ZIP64 form past this many entries.
            patch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 0)
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in members.items():
                with archive.open(name, "w", force_zip64=force_zip64) as member:
                    member.write(data)
            archive.comment = comment
    return buffer.getvalue()


def _with_zip64_end(content: bytes, **fields: int) -> bytes:
    """`content` with the named fields of its ZIP64 end record replaced."""
    at = content.rindex(b"PK\x06\x06")
    names = ("sig", "size", "made", "needed", "disk", "start", "here", "total", "bytes", "offset")
    values = dict(zip(names, _ZIP64_END.unpack_from(content, at), strict=True))
    values.update(fields)
    record = _ZIP64_END.pack(*(values[name] for name in names))
    return content[:at] + record + content[at + _ZIP64_END.size :]


def _with_end_directory_bytes(content: bytes, size: int) -> bytes:
    """`content` with the central directory size its 32-bit end record declares replaced."""
    at = content.rindex(b"PK\x05\x06") + 12
    return content[:at] + struct.pack("<L", size) + content[at + 4 :]


_CHECKPOINT = {"archive/data.pkl": _SYSTEM, "archive/version": b"3\n"}


def test_a_zip64_end_record_declaring_too_many_entries_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = _with_zip64_end(_zip(_CHECKPOINT, zip64_end=True), here=300_000, total=300_000)
    calls = _zip_spy(monkeypatch)

    result = _run(tmp_path, "model.pt", content)

    assert calls == []
    _assert_refused(result, tmp_path / "model.pt", pickle_opcode._ARCHIVE_MAX_ENTRIES)


def test_a_keras_archive_declaring_too_many_entries_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = b'{"class_name": "Sequential", "config": {"layers": []}}'
    content = _with_zip64_end(
        _zip({"config.json": config}, zip64_end=True), here=300_000, total=300_000
    )
    calls = _zip_spy(monkeypatch)
    rule = KerasLambdaRule()

    result = _run(tmp_path, "model.keras", content, rule)

    assert calls == []
    summaries = _unscanned(result, rule.meta.id)
    assert any(str(pickle_opcode._ARCHIVE_MAX_ENTRIES) in s for s in summaries), summaries
    assert _unread(result, rule.meta.id) == [str(tmp_path / "model.keras")]
    assert exit_code_for(gate_outcome(result, Policy())) == 2


@pytest.mark.parametrize("zip64", [False, True], ids=["end-record", "zip64-end-record"])
def test_a_zip_declaring_a_central_directory_past_the_bound_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zip64: bool
) -> None:
    oversized = pickle_opcode._ZIP_DIRECTORY_MAX_BYTES + 1
    archive = _zip(_CHECKPOINT, zip64_end=zip64)
    if zip64:
        content = _with_zip64_end(archive, bytes=oversized)
    else:
        content = _with_end_directory_bytes(archive, oversized)
    calls = _zip_spy(monkeypatch)

    result = _run(tmp_path, "model.pt", content)

    assert calls == []
    _assert_refused(result, tmp_path / "model.pt", pickle_opcode._ZIP_DIRECTORY_MAX_BYTES)


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("bundle.zip", _zip({f"img/{n}.jpg": b"\xff\xd8\xff" for n in range(5)})),
        (
            "bundle.tar",
            b"".join(tarfile.TarInfo(f"img/{n}.jpg").tobuf(tarfile.USTAR_FORMAT) for n in range(5))
            + bytes(2 * tarfile.BLOCKSIZE),
        ),
    ],
    ids=["zip", "tar"],
)
def test_an_archive_listing_more_entries_than_the_bound_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, content: bytes
) -> None:
    """Every entry counts, read or not: the library parses each one before any is read."""
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 4)
    zip_calls = _zip_spy(monkeypatch)
    tar_calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, name, content)

    assert zip_calls == []
    assert tar_calls == []
    _assert_refused(result, tmp_path / name, 4)


@pytest.mark.parametrize(
    "archive",
    [
        _zip(_CHECKPOINT),
        _zip(_CHECKPOINT, force_zip64=True),
        _zip(_CHECKPOINT, zip64_end=True),
        _zip(_CHECKPOINT, force_zip64=True, zip64_end=True),
        _zip(_CHECKPOINT, comment=b"a release comment"),
        _zip(_CHECKPOINT, zip64_end=True, comment=b"release"),
    ],
    ids=["plain", "zip64-entries", "zip64-end-record", "zip64-both", "comment", "zip64-comment"],
)
def test_a_zip_within_the_bounds_is_still_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive: bytes
) -> None:
    calls = _zip_spy(monkeypatch)

    result = _run(tmp_path, "model.pt", archive)

    assert calls
    assert _critical(result)
    assert _unscanned(result) == []


def test_a_zip_with_no_end_record_is_reported_by_zipfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tail the bound cannot read is left to `zipfile`, which refuses it as before."""
    content = _zip(_CHECKPOINT)
    content = content[: content.rindex(b"PK\x05\x06")]
    calls = _zip_spy(monkeypatch)

    result = _run(tmp_path, "model.pt", content)

    assert calls
    assert _unscanned(result) == ["malformed zip container (BadZipFile); not scanned"]


_CENTRAL_RECORD = struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, *([0] * 14))


def _declaring_one_entry(records: int) -> bytes:
    """A zip whose end record declares one entry in front of `records` more of them."""
    archive = _zip(_CHECKPOINT)
    directory_at = archive.index(b"PK\x01\x02")
    end_at = archive.rindex(b"PK\x05\x06")
    directory = archive[directory_at:end_at] + _CENTRAL_RECORD * records
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(directory), directory_at, 0)
    return archive[:directory_at] + directory + end


def test_a_zip_directory_holding_more_records_than_it_declares_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`zipfile` lists every record in the directory, whatever count the end record gives."""
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 4)
    content = _declaring_one_entry(8)
    calls = _zip_spy(monkeypatch)

    result = _run(tmp_path, "model.pt", content)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "model.pt", "holds more than 4 entries")


def test_the_32_bit_end_record_beside_a_zip64_one_is_checked_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    oversized = pickle_opcode._ZIP_DIRECTORY_MAX_BYTES + 1
    content = _with_end_directory_bytes(_zip(_CHECKPOINT, zip64_end=True), oversized)
    calls = _zip_spy(monkeypatch)

    result = _run(tmp_path, "model.pt", content)

    assert calls == []
    _assert_refused(result, tmp_path / "model.pt", pickle_opcode._ZIP_DIRECTORY_MAX_BYTES)


def test_the_directory_bound_holds_a_checkpoint_with_the_entry_bound_of_tensors() -> None:
    """A checkpoint with as many entries as an archive may list, each named at length."""
    stem = "a-fine-tuned-model-checkpoint-named-at-length/data/"
    entries = 2000
    members = {f"{stem}{99_999 - n}": b"" for n in range(entries)}
    archive = _zip(members, force_zip64=True, zip64_end=True)

    directory = declared_directories(io.BytesIO(archive))[0]

    assert directory.entries == entries
    per_entry = directory.size / entries
    assert per_entry * pickle_opcode._ARCHIVE_MAX_ENTRIES <= pickle_opcode._ZIP_DIRECTORY_MAX_BYTES


def _header(
    name: str, kind: bytes, size: int, fmt: Literal[0, 1, 2] = tarfile.USTAR_FORMAT
) -> bytes:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = size
    return info.tobuf(fmt)


def _padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % tarfile.BLOCKSIZE)


def _record(keyword: str, value: str) -> bytes:
    body = f" {keyword}={value}\n".encode()
    length = len(body)
    while length != len(str(length)) + len(body):
        length = len(str(length)) + len(body)
    return str(length).encode() + body


def _pax(kind: bytes, *records: bytes) -> bytes:
    payload = b"".join(records)
    return _header("././@PaxHeader", kind, len(payload)) + _padded(payload)


def _member(name: str, data: bytes, *, declared: int | None = None) -> bytes:
    size = len(data) if declared is None else declared
    return _header(name, tarfile.REGTYPE, size) + _padded(data)


_END = bytes(2 * tarfile.BLOCKSIZE)


@pytest.mark.parametrize(
    "kind",
    [
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    ],
    ids=["pax", "pax-global", "solaris", "gnu-long-name", "gnu-long-link"],
)
def test_a_tar_declaring_an_oversized_extended_header_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: bytes
) -> None:
    content = _member("sys_info", b"\x80\x02}q\x00.") + _header("././@Long", kind, _HUGE) + _END
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls == []
    _assert_refused(result, tmp_path / "model.pth.tar", _tar.TAR_EXTENDED_HEADER_MAX_BYTES)


def test_extended_headers_in_front_of_one_member_count_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_tar, "TAR_EXTENDED_HEADER_MAX_BYTES", 1024)
    long_name = _header("././@LongLink", tarfile.GNUTYPE_LONGNAME, 768) + _padded(
        b"pickle".ljust(768, b"\x00")
    )
    pax = _header("././@PaxHeader", tarfile.XHDTYPE, 768) + _padded(bytes(768))
    content = long_name + pax + _member("pickle", _SYSTEM) + _END
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls == []
    _assert_refused(result, tmp_path / "model.pth.tar", 1024)


def _fake_oversized_header() -> bytes:
    """Member data that reads as a PAX header declaring far more than the bound."""
    return _header("././@PaxHeader", tarfile.XHDTYPE, _HUGE)


def test_a_pax_size_past_data_shaped_as_no_header_is_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The member's PAX size, not its header's, says where `tarfile` reads the next header."""
    data = b"\xff" * tarfile.BLOCKSIZE
    content = (
        _pax(tarfile.XHDTYPE, _record("size", str(len(data))))
        + _member("notes.txt", data, declared=0)
        + _member("pickle", _SYSTEM)
        + _END
    )
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls
    assert _critical(result)


def test_a_pax_size_past_a_header_shaped_block_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """busybox keeps the header's own size, so it reads the member's first block as a header."""
    data = _member("model.pkl", _SYSTEM)
    content = (
        _pax(tarfile.XHDTYPE, _record("size", str(len(data))))
        + _member("notes.txt", data, declared=0)
        + _END
    )
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "model.pth.tar", "read a header at byte 1536")


def test_a_pax_size_that_uncovers_a_header_shaped_block_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A PAX size of zero makes `tarfile` read the member's data as the next header."""
    data = _fake_oversized_header()
    content = (
        _pax(tarfile.XHDTYPE, _record("path", "notes.txt"), _record("size", "0"))
        + _member("notes.txt", data)
        + _END
    )
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "model.pth.tar", "smaller than its header's")


def _checksummed(block: bytearray) -> bytes:
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\x00 " % sum(block)
    return bytes(block)


def test_a_header_tarfile_releases_read_differently_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a long name, an old-style file header named as a directory has no agreed size."""
    long_name = _header("././@LongLink", tarfile.GNUTYPE_LONGNAME, 4) + _padded(b"dir/")
    content = long_name + _header("dir/", tarfile.AREGTYPE, tarfile.BLOCKSIZE) + _END
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls == []
    assert [s for s in _unscanned(result) if "ambiguous header at byte 1024" in s]
    assert _unread(result) == [str(tmp_path / "model.pth.tar")]


def _damaged(member: bytes) -> bytes:
    block = bytearray(member)
    block[148:156] = b"0000000\x00"
    return bytes(block)


def _sparse_old_gnu(*, extended: bool = False, name: str = "disk.img", data: bytes = b"") -> bytes:
    """An old GNU sparse member holding `data` as one region, with an extension block if
    `extended`."""
    block = bytearray(_header(name, tarfile.GNUTYPE_SPARSE, len(data), tarfile.GNU_FORMAT))
    if data:
        block[386:410] = b"%011o\x00%011o\x00" % (0, len(data))
        block[483:495] = b"%011o\x00" % len(data)
    block[482] = extended
    return _checksummed(block) + bytes(tarfile.BLOCKSIZE * extended) + _padded(data)


_SIBLING = _member("ck/data.pkl", _SYSTEM) + _END


def _sparse_10(
    fields: list[int],
    data: bytes = b"",
    *,
    name: str = "ck/disk.img",
    real_size: int = 20971520,
    extra: bytes = b"",
) -> bytes:
    """A sparse 1.0 member as bsdtar writes one: its map at the start of its data."""
    sparse_map = _padded(f"{len(fields) // 2}\n".encode() + b"".join(b"%d\n" % n for n in fields))
    records = (
        _record("GNU.sparse.major", "1"),
        _record("GNU.sparse.minor", "0"),
        _record("GNU.sparse.name", name),
        _record("GNU.sparse.realsize", str(real_size)),
    )
    directory, _, base = name.rpartition("/")
    stored_as = f"{directory}/GNUSparseFile.0/{base}" if directory else f"GNUSparseFile.0/{base}"
    header = _header(stored_as, tarfile.REGTYPE, len(sparse_map) + len(data))
    return _pax(tarfile.XHDTYPE, *records, extra) + header + sparse_map + _padded(data)


@pytest.mark.parametrize(
    "content",
    [
        _sparse_10([0, 0, 20971520, 0]) + _SIBLING,
        _sparse_10([0, 3], b"abc") + _SIBLING,
        _sparse_old_gnu() + _SIBLING,
        _pax(tarfile.XHDTYPE, _record("GNU.sparse.map", "0,3"))
        + _member("ck/disk.img", b"abc")
        + _SIBLING,
        _pax(
            tarfile.XHDTYPE,
            _record("GNU.sparse.size", "3"),
            _record("GNU.sparse.offset", "0"),
            _record("GNU.sparse.numbytes", "3"),
        )
        + _member("ck/disk.img", b"abc")
        + _SIBLING,
    ],
    ids=["bsdtar-1.0", "1.0-with-data", "gnu-type-s", "pax-0.1", "pax-0.0"],
)
def test_a_sparse_member_is_followed_to_the_members_after_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content)

    assert calls
    assert _critical(result)
    assert _unscanned(result) == []


_NONE = b"\x80\x02N."
_SPARSE_LAYOUTS = ["gnu-type-s", "1.0", "pax-0.1", "pax-0.0", "real-size-alone"]


def _stored_sparse(layout: str, name: str, data: bytes) -> bytes:
    """`data` stored as one sparse region of the member `name`, laid out as `layout`."""
    size = str(len(data))
    if layout == "gnu-type-s":
        return _sparse_old_gnu(name=name, data=data)
    if layout == "1.0":
        return _sparse_10([0, len(data)], data, name=name, real_size=len(data))
    records = {
        "pax-0.1": (_record("GNU.sparse.map", f"0,{size}"),),
        "pax-0.0": (
            _record("GNU.sparse.size", size),
            _record("GNU.sparse.offset", "0"),
            _record("GNU.sparse.numbytes", size),
        ),
        "real-size-alone": (_record("GNU.sparse.realsize", size),),
    }[layout]
    return _pax(tarfile.XHDTYPE, *records) + _member(name, data)


def _as(archive: str, content: bytes) -> bytes:
    return gzip.compress(content) if archive.endswith(".gz") else content


@pytest.mark.parametrize("layout", _SPARSE_LAYOUTS)
@pytest.mark.parametrize("archive", ["bundle.tar", "bundle.tar.gz"])
def test_a_sparse_member_named_as_a_model_is_read_as_tarfile_unpacks_it_and_reported(
    tmp_path: Path, archive: str, layout: str
) -> None:
    """Tar readers fill a sparse member's holes each their own way, or not at all."""
    content = _stored_sparse(layout, "ck/weights.pkl", _SYSTEM) + _END

    result = _run(tmp_path, archive, _as(archive, content))

    assert _critical(result)
    assert [s for s in _unscanned(result) if "stored sparse" in s and "ck/weights.pkl" in s]


@pytest.mark.parametrize("layout", _SPARSE_LAYOUTS)
@pytest.mark.parametrize("archive", ["bundle.tar", "bundle.tar.gz"])
def test_a_clean_sparse_member_named_as_a_model_never_passes(
    tmp_path: Path, archive: str, layout: str
) -> None:
    content = _stored_sparse(layout, "ck/weights.pkl", _NONE) + _END

    result = _run(tmp_path, archive, _as(archive, content))

    assert _critical(result) == []
    assert [s for s in _unscanned(result) if "stored sparse" in s and "ck/weights.pkl" in s]
    assert exit_code_for(gate_outcome(result, Policy())) == 2


def test_a_link_to_a_sparse_member_is_reported_by_the_link_name(tmp_path: Path) -> None:
    link = tarfile.TarInfo("ck/weights.pkl")
    link.type = tarfile.LNKTYPE
    link.linkname = "ck/disk.img"
    content = _stored_sparse("pax-0.1", "ck/disk.img", _NONE) + link.tobuf() + _END

    result = _run(tmp_path, "bundle.tar", content)

    assert [s for s in _unscanned(result) if "stored sparse" in s and "ck/weights.pkl" in s]
    assert exit_code_for(gate_outcome(result, Policy())) == 2


def _long_name(name: bytes = b"ck/weights.bin", kind: bytes = tarfile.GNUTYPE_LONGNAME) -> bytes:
    return _header("././@LongLink", kind, len(name)) + _padded(name)


def _sized(*records: bytes) -> bytes:
    return _pax(tarfile.XHDTYPE, _record("size", "0"), *records)


@pytest.mark.parametrize(
    "content",
    [
        _pax(
            tarfile.XHDTYPE,
            _record("GNU.sparse.major", "1"),
            _record("GNU.sparse.minor", "0"),
            _record("size", "0"),
        )
        + _header("ck/weights.bin", tarfile.REGTYPE, 2 * tarfile.BLOCKSIZE)
        + _padded(b"0\n")
        + _SIBLING,
        _sized() + _sparse_old_gnu() + _SIBLING,
        _sized() + _long_name() + _member("ck/weights.bin", b"") + _SIBLING,
        _sized(_record("GNU.sparse.realsize", "0")) + _member("ck/weights.bin", b"") + _SIBLING,
    ],
    ids=["sparse-1.0-map", "gnu-type-s", "long-name-between", "sparse-realsize"],
)
def test_a_pax_size_tarfile_releases_place_differently_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    """Some releases count a PAX size from the member's header, others from its data."""
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "bundle.tar", "releases read differently")


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (_sparse_10([0, 1] * 5) + _SIBLING, "more than 4 regions"),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.map", ",".join(["0,1"] * 5)))
            + _member("ck/weights.bin", b"")
            + _SIBLING,
            "more than 4 regions",
        ),
        (
            _pax(
                tarfile.XHDTYPE,
                _record("GNU.sparse.size", "0"),
                *[_record("GNU.sparse.offset", "0")] * 5,
            )
            + _member("ck/weights.bin", b"")
            + _SIBLING,
            "more than 4 regions",
        ),
        (_sparse_old_gnu() * 2 + _SIBLING, "more than 4 regions"),
        (_sparse_10([10**500] * 6) + _SIBLING, "oversized map"),
    ],
    ids=[
        "1.0-entries",
        "0.1-entries",
        "0.0-entries",
        "gnu-s-headers",
        "1.0-bytes",
    ],
)
def test_a_sparse_map_past_its_bounds_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes, reason: str
) -> None:
    monkeypatch.setattr(_tar, "TAR_SPARSE_MAP_MAX_ENTRIES", 4)
    monkeypatch.setattr(_tar, "TAR_EXTENDED_HEADER_MAX_BYTES", 1024)
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "bundle.tar", reason)


def _global_records(records: int, members: int, *, pax_per_member: bool) -> bytes:
    found = b"".join(_record(f"key{n}", "v") for n in range(records))
    each = _pax(tarfile.XHDTYPE, _record("comment", "m")) if pax_per_member else b""
    entries = b"".join(each + _member(f"img/{n}.jpg", b"\xff\xd8\xff") for n in range(members))
    return _pax(tarfile.XGLTYPE, found) + entries + _SIBLING


@pytest.mark.parametrize(
    ("pax_per_member", "refused"), [(False, False), (True, True)], ids=["members", "pax-headers"]
)
def test_global_records_count_once_for_every_member_and_pax_header_after_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pax_per_member: bool, refused: bool
) -> None:
    """`tarfile` copies the global records into each member and each PAX header."""
    monkeypatch.setattr(_tar, "TAR_GLOBAL_RECORDS_APPLIED_MAX", 100)
    content = _global_records(20, 3, pax_per_member=pax_per_member)
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content)

    if refused:
        assert calls == []
        _assert_refused_saying(result, tmp_path / "bundle.tar", "more than the 100")
    else:
        assert calls
        assert _critical(result)


def test_a_git_archive_global_record_stays_far_inside_the_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`git archive` writes one global `comment` record in front of every member."""
    content = _pax(tarfile.XGLTYPE, _record("comment", "326a98b7f07968f4daf9e36007862c91ad440ae4"))
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "repo.tar", content + _SIBLING)

    assert calls
    assert _critical(result)
    applied_at_most = _tar.TAR_HEADERS_PER_ENTRY * pickle_opcode._ARCHIVE_MAX_ENTRIES
    assert applied_at_most * 2 <= _tar.TAR_GLOBAL_RECORDS_APPLIED_MAX
    assert _tar.TAR_GLOBAL_RECORDS_APPLIED_MAX < 814 * 10_000


def test_an_error_tarfile_raises_while_listing_is_reported_unscanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`tarfile` raises IndexError on a sparse member cut inside its extension blocks."""
    monkeypatch.setattr(pickle_opcode, "listing_refusal", lambda *_args, **_kwargs: None)
    content = _sparse_old_gnu(extended=True)[: tarfile.BLOCKSIZE]

    result = _run(tmp_path, "model.pth.tar", content)

    assert result.errors == ()
    _assert_refused_saying(result, tmp_path / "model.pth.tar", "malformed tar archive")


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (
            _member("pickle", b"\x80\x02}q\x00.")
            + _damaged(_member("tensors", b"\x80\x02}q\x00."))
            + _END,
            "damaged header at byte 1024",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("size", "-512")) + _member("m", b"") + _END,
            "PAX header at byte 0 whose size record",
        ),
        (
            _pax(tarfile.XHDTYPE, b"99 size=1\n") + _member("m", b"") + _END,
            "malformed PAX header at byte 0",
        ),
        (_long_name(), "damaged header at byte 1024"),
    ],
    ids=["damaged-checksum", "negative-pax-size", "pax-framing", "ends-in-extended"],
)
def test_a_header_the_walk_cannot_follow_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes, reason: str
) -> None:
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", content)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "model.pth.tar", reason)


def test_more_extended_headers_in_front_of_one_member_than_the_bound_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bound = _tar.TAR_EXTENDED_HEADERS_PER_MEMBER
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", _long_name() * (bound + 1) + _member("m", b"") + _END)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "model.pth.tar", f"more than {bound} extended")


def test_headers_past_the_bound_for_the_entries_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every header counts, the extended ones in front of each member included."""
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 2)
    bound = 2 * _tar.TAR_HEADERS_PER_ENTRY
    member = _pax(tarfile.XGLTYPE, _record("comment", "x")) * 3 + _long_name() + _member("m", b"")
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "model.pth.tar", member * 2 + _END)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "model.pth.tar", f"more than {bound} headers")


_LONG_DIRECTORY = "checkpoints/" + "epoch-0042-" * 10 + "/"


def _formatted_tar(fmt: int, *, pax_headers: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=fmt, pax_headers=pax_headers) as archive:
        payload = tarfile.TarInfo(_LONG_DIRECTORY + "model.pkl")
        payload.size = len(_SYSTEM)
        archive.addfile(payload, io.BytesIO(_SYSTEM))
        if fmt != tarfile.USTAR_FORMAT:
            link = tarfile.TarInfo("weights/model.pkl")
            link.type = tarfile.SYMTYPE
            link.linkname = "../" + _LONG_DIRECTORY + "model.pkl"
            archive.addfile(link)
    return buffer.getvalue()


@pytest.mark.parametrize(
    "content",
    [
        _formatted_tar(tarfile.USTAR_FORMAT),
        _formatted_tar(tarfile.GNU_FORMAT),
        _formatted_tar(tarfile.PAX_FORMAT),
        _formatted_tar(tarfile.PAX_FORMAT, pax_headers={"comment": "release"}),
    ],
    ids=["ustar", "gnu", "pax", "pax-global"],
)
def test_a_tar_within_the_bounds_is_still_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content)

    assert calls
    assert _critical(result)
    assert _unscanned(result) == []


def _edited(member: bytes, *fields: tuple[int, bytes]) -> bytes:
    """`member` with each `(offset, bytes)` written into its header, the checksum redone."""
    header = bytearray(member[: tarfile.BLOCKSIZE])
    for at, value in fields:
        header[at : at + len(value)] = value
    return _checksummed(header) + member[tarfile.BLOCKSIZE :]


def _prefixed(member: bytes, magic: bytes) -> bytes:
    """`member` with its magic and version set to `magic` and its prefix field holding `zz`."""
    return _edited(member, (257, magic), (345, b"zz"))


_POSIX_MAGIC = b"ustar\x0000"
_GNU_MAGIC = b"ustar  \x00"
_PICKLE = _member("model.pkl", _SYSTEM)
_LINK_TO_PICKLE = _header("link", tarfile.SYMTYPE, 0)


def _hard_link(name: str, target: str) -> bytes:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE
    info.linkname = target
    return info.tobuf(tarfile.USTAR_FORMAT)


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (
            _pax(tarfile.XGLTYPE, _record("path", "readme.txt")) + _PICKLE,
            "global PAX header at byte 0",
        ),
        (
            _pax(tarfile.XGLTYPE, _record("linkpath", "a.txt")) + _PICKLE,
            "global PAX header at byte 0",
        ),
        (
            _pax(tarfile.XGLTYPE, _record("GNU.sparse.name", "model.pkl")) + _PICKLE,
            "global PAX header at byte 0",
        ),
        (_long_name(b"readme.txt") + _long_name(b"model.pkl") + _PICKLE, "more than one name"),
        (
            _pax(tarfile.XHDTYPE, _record("path", "readme.txt"))
            + _pax(tarfile.XHDTYPE, _record("path", "model.pkl"))
            + _PICKLE,
            "more than one name",
        ),
        (_sized() + _sized() + _member("ck/weights.bin", b"") + _SIBLING, "more than one name"),
        (
            _long_name(b"readme.txt")
            + _pax(tarfile.XHDTYPE, _record("path", "model.pkl"))
            + _PICKLE,
            "more than one name",
        ),
        (
            _long_name(b"a.txt", tarfile.GNUTYPE_LONGLINK)
            + _long_name(b"model.pkl", tarfile.GNUTYPE_LONGLINK)
            + _LINK_TO_PICKLE
            + _PICKLE,
            "more than one name",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "model.pkl"), _record("path", "a.txt"))
            + _PICKLE,
            "more than one name",
        ),
        (_pax(tarfile.XHDTYPE, _record("path", "")) + _PICKLE, "empty name"),
        (_pax(tarfile.XHDTYPE, _record("linkpath", "")) + _LINK_TO_PICKLE + _PICKLE, "empty name"),
        (_long_name(b"") + _PICKLE, "empty name"),
        (_long_name(bytes(4)) + _PICKLE, "empty name"),
        (_pax(tarfile.XHDTYPE, _record("path", "model.pkl\x00.txt")) + _PICKLE, "NUL byte"),
        (
            _long_name(b"a.txt", tarfile.GNUTYPE_LONGLINK)
            + _pax(tarfile.XHDTYPE, _record("linkpath", "model.pkl"))
            + _LINK_TO_PICKLE
            + _PICKLE,
            "more than one name",
        ),
        (_prefixed(_PICKLE, _GNU_MAGIC), "prefix field"),
        (_prefixed(_PICKLE, bytes(8)), "prefix field"),
        (_prefixed(_PICKLE, b"ustar\x00xx"), "prefix field"),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "readme.txt")) + _PICKLE,
            "sparse name busybox does not read",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "ck/readme.txt"))
            + _member("ck/GNUSparseFile.0/model.pkl", _SYSTEM),
            "sparse name busybox does not read",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "ck/model.pkl"))
            + _member("ck/GNUSparseFiles/model.pkl", _SYSTEM),
            "sparse name busybox does not read",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "model.pkl"))
            + _member("ck/GNUSparseFile.0/model.pkl", _SYSTEM),
            "sparse name busybox does not read",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "ck/model.pkl"))
            + _member("ck/GNUSparseFile./model.pkl", _SYSTEM),
            "sparse name busybox does not read",
        ),
        (_sparse_10([0, 3], b"abc") + _LINK_TO_PICKLE, "a link at byte"),
        (_LINK_TO_PICKLE + _sparse_10([0, 3], b"abc"), "a link at byte"),
        (_sparse_10([0, 3], b"abc") + _hard_link("hard", "ck/disk.img"), "a link at byte"),
    ],
    ids=[
        "global-path",
        "global-link-path",
        "global-sparse-name",
        "two-long-names",
        "two-pax-paths",
        "two-pax-headers",
        "long-name-and-pax-path",
        "two-long-links",
        "sparse-name-and-path",
        "empty-pax-path",
        "empty-pax-link-path",
        "empty-long-name",
        "long-name-of-nuls",
        "pax-path-holding-a-nul",
        "long-link-and-pax-link-path",
        "prefix-under-gnu-magic",
        "prefix-under-no-magic",
        "prefix-under-another-version",
        "sparse-name-busybox-does-not-read",
        "sparse-directory-of-another-file",
        "sparse-directory-misnamed",
        "sparse-directory-elsewhere",
        "sparse-directory-without-a-number",
        "sparse-directory-then-link",
        "link-then-sparse-directory",
        "sparse-directory-then-hard-link",
    ],
)
def test_a_header_tar_readers_name_differently_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes, reason: str
) -> None:
    """`tarfile` and a `tar` command may give the member different names; neither is trusted."""
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content + _END)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "bundle.tar", reason)


@pytest.mark.parametrize(
    "content",
    [
        _pax(tarfile.XHDTYPE, _record("path", "model.pkl"), _record("GNU.sparse.name", "model.pkl"))
        + _PICKLE,
        _long_name(b"model.pkl") + _pax(tarfile.XHDTYPE, _record("mtime", "0")) + _PICKLE,
        _pax(tarfile.XGLTYPE, _record("comment", "release")) + _PICKLE,
        _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "./model.pkl")) + _PICKLE,
        _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "model.pkl"))
        + _member("./GNUSparseFile.4242/model.pkl", _SYSTEM),
        _pax(tarfile.XHDTYPE, _record("path", "model.pkl"), _record("GNU.sparse.name", "model.pkl"))
        + _member("other.bin", _SYSTEM),
        _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "ck/model.pkl"))
        + _edited(_member("model.pkl", _SYSTEM), (345, b"ck")),
        _pax(tarfile.XHDTYPE, _record("GNU.sparse.name", "ck/model.pkl"))
        + _member("ck//model.pkl", _SYSTEM),
        _pax(tarfile.XHDTYPE, _record("linkpath", "x/")) + _PICKLE,
    ],
    ids=[
        "path-and-sparse-name-agree",
        "long-name-and-unnamed-pax",
        "global-comment",
        "sparse-name-repeats-the-header-name",
        "gnu-tar-sparse-directory",
        "path-and-sparse-name-agree-over-another-header-name",
        "sparse-name-repeats-the-prefixed-header-name",
        "sparse-name-repeats-the-header-name-past-a-doubled-slash",
        "pax-link-path-ending-in-a-slash-on-a-file",
    ],
)
def test_headers_tar_readers_name_alike_are_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content + _END)

    assert calls
    assert _critical(result)
    assert _unscanned(result) == []


_HIDDEN = _member("model.pkl", _SYSTEM)
_FIRST = _member("readme0.txt", b"hello\n")


def _sized_as(text: bytes) -> bytes:
    """A member whose size field reads `text`, holding `_HIDDEN` for whoever reads 1024 bytes."""
    return _edited(_header("readme.txt", tarfile.REGTYPE, 0), (124, text)) + _HIDDEN


def _checksum_as(spell: bytes) -> bytes:
    """A 1024-byte member holding `_HIDDEN`, its checksum spelled `spell` % the checksum."""
    header = bytearray(_header("readme.txt", tarfile.REGTYPE, 2 * tarfile.BLOCKSIZE))
    header[148:156] = b" " * 8
    total = sum(header)
    header[148:156] = spell % total if b"%" in spell else spell + total.to_bytes(7, "big")
    return bytes(header) + _HIDDEN


def _checksum_read_as_zero(spell: bytes) -> bytes:
    """A 1024-byte member holding `_HIDDEN` whose checksum field, spelled `spell`, `tarfile`
    reads as 0, which matches once 0x80 bytes in the owner names bring the signed sum to 0."""
    header = bytearray(_header("readme.txt", tarfile.REGTYPE, len(_HIDDEN)))
    header[148:156] = b" " * 8
    signed = sum(byte - 256 if byte >= 0x80 else byte for byte in header)
    owner = b"\x80" * (signed // 128) + (bytes([256 - signed % 128]) if signed % 128 else b"")
    header[265 : 265 + len(owner)] = owner
    header[148:156] = spell
    return bytes(header) + _HIDDEN


def _gnu_sparse_fields(member: bytes) -> bytes:
    """`member` under the GNU magic with an old sparse entry, which only some readers apply."""
    return _edited(member, (257, _GNU_MAGIC), (386, b"00000000001\x00"), (398, b"00000000001\x00"))


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (_FIRST + _sized_as(b"+0000002000\x00"), "size or checksum field"),
        (_FIRST + _sized_as(b"0_000002000\x00"), "size or checksum field"),
        (_FIRST + _sized_as(b"0o000002000\x00"), "size or checksum field"),
        (_FIRST + _sized_as(b"\n0000002000\x00"), "size or checksum field"),
        (_FIRST + _sized_as(b"\x000000002000\x00"), "size or checksum field"),
        (_FIRST + _sized_as(b"\t0000002000\x00"), "size or checksum field"),
        (_FIRST + _sized_as(b"\x80\x00\x00\x00\x80" + bytes(7)), "size or checksum field"),
        (_FIRST + _checksum_as(b"+%06o\x00"), "size or checksum field"),
        (_FIRST + _checksum_as(b"\x80"), "size or checksum field"),
        (_checksum_read_as_zero(b"\x00777777 "), "size or checksum field"),
        (_checksum_read_as_zero(b" " * 8), "size or checksum field"),
        (_edited(_sparse_old_gnu(), (257, _POSIX_MAGIC)) + _SIBLING, "without the GNU magic"),
        (_sparse_old_gnu(extended=True) + _SIBLING, "extension blocks"),
        (_gnu_sparse_fields(_PICKLE) + _END, "GNU sparse fields"),
        (_edited(_PICKLE, (257, _GNU_MAGIC), (386, b"\x01")) + _END, "GNU sparse fields"),
        (_edited(_PICKLE, (257, _GNU_MAGIC), (483, b"00000000001\x00")) + _END, "GNU sparse"),
        (_member("dir/", _HIDDEN), "as a directory"),
        (_pax(tarfile.XHDTYPE, _record("path", "dir/")) + _member("x", _HIDDEN), "as a directory"),
        (_long_name(b"dir/") + _member("x", _HIDDEN), "as a directory"),
        (
            _pax(tarfile.XHDTYPE, _record("path", "dir/"))
            + _header("x", tarfile.AREGTYPE, len(_HIDDEN))
            + _HIDDEN,
            "as a directory",
        ),
        (
            _header("x", tarfile.LNKTYPE, tarfile.BLOCKSIZE) + _member("model.pkl", b""),
            "a size although",
        ),
        (
            _pax(tarfile.XHDTYPE, _record("size", "1024")) + _header("l", tarfile.SYMTYPE, 0),
            "a size although",
        ),
        (_header("d", tarfile.DIRTYPE, len(_HIDDEN)) + _HIDDEN, "a size although"),
        (_pax(tarfile.XHDTYPE, _record("size", "+1024")) + _member("m", b""), "size record"),
        (_pax(tarfile.XHDTYPE, _record("size", "1_024")) + _member("m", b""), "size record"),
        (_pax(tarfile.XHDTYPE, _record("size", "")) + _member("m", b""), "size record"),
        (_pax(tarfile.XGLTYPE, _record("size", "0")) + _PICKLE, "global PAX header at byte 0"),
        (
            _pax(tarfile.XGLTYPE, _record("GNU.sparse.map", "0,0")) + _PICKLE,
            "global PAX header at byte 0",
        ),
        (
            _pax(tarfile.XGLTYPE, _record("GNU.sparse.size", str(len(_SYSTEM)))) + _PICKLE,
            "global PAX header at byte 0",
        ),
    ],
    ids=[
        "size-plus",
        "size-underscore",
        "size-0o",
        "size-leading-newline",
        "size-leading-nul",
        "size-leading-tab",
        "size-base256-of-63-bits",
        "checksum-plus",
        "checksum-base256",
        "checksum-gnu-tar-reads-past-a-leading-nul",
        "checksum-gnu-tar-reads-no-number-from",
        "sparse-under-posix-magic",
        "sparse-with-extension-blocks",
        "gnu-sparse-entry-on-a-file",
        "gnu-sparse-first-byte-on-a-file",
        "gnu-real-size-on-a-file",
        "file-named-as-a-directory",
        "pax-path-named-as-a-directory",
        "long-name-named-as-a-directory",
        "old-file-with-a-pax-path-named-as-a-directory",
        "hard-link-with-data",
        "symlink-with-a-pax-size",
        "directory-with-a-size",
        "pax-size-plus",
        "pax-size-underscore",
        "pax-size-empty",
        "global-size",
        "global-sparse-map",
        "global-sparse-size",
    ],
)
def test_a_header_tar_readers_lay_out_differently_is_refused_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes, reason: str
) -> None:
    """A reader that reads another size, skip or layout unpacks members `tarfile` never lists."""
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content + _END)

    assert calls == []
    _assert_refused_saying(result, tmp_path / "bundle.tar", reason)


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tar"])
def test_a_compressed_header_gnu_tar_reads_another_checksum_from_is_refused(
    tmp_path: Path, name: str
) -> None:
    """GNU tar decompresses first, then skips the header and reads its data as the next one."""
    content = gzip.compress(_checksum_read_as_zero(b"\x00777777 ") + _END, mtime=0)

    result = _run(tmp_path, name, content)

    _assert_refused_saying(result, tmp_path / name, "size or checksum field")


@pytest.mark.parametrize(
    "content",
    [
        _edited(_PICKLE, (124, (b"     %o " % len(_SYSTEM)).ljust(12, b"\x00"))) + _END,
        _header("dir/", tarfile.AREGTYPE, 0) + _PICKLE + _END,
        _member("dir/", b"") + _PICKLE + _END,
        _header("l", tarfile.LNKTYPE, 0, tarfile.GNU_FORMAT) + _PICKLE + _END,
        _edited(_member("empty.txt", b""), (124, bytes(12))) + _PICKLE + _END,
        _pax(tarfile.XHDTYPE, _record("size", "200"))
        + _member("notes.txt", bytes(200), declared=100)
        + _PICKLE
        + _END,
    ],
    ids=[
        "size-padded-with-spaces",
        "old-directory",
        "empty-file-named-as-a-directory",
        "gnu-hard-link",
        "size-all-nul",
        "pax-size-in-the-blocks-of-the-header-size",
    ],
)
def test_headers_tar_readers_lay_out_alike_are_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", content)

    assert calls
    assert _critical(result)
    assert _unscanned(result) == []


class _CountingReader(io.BytesIO):
    """A file that counts its reads and the bytes they return."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.reads = 0
        self.read_bytes = 0

    def read(self, size: int | None = -1, /) -> bytes:
        data = super().read(size)
        self.reads += 1
        self.read_bytes += len(data)
        return data


def test_the_tar_walk_reads_one_block_per_header() -> None:
    members = 200
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for n in range(members):
            info = tarfile.TarInfo(f"archive/data/{n}")
            info.size = 3000
            archive.addfile(info, io.BytesIO(bytes(3000)))
    handle = _CountingReader(buffer.getvalue())

    refusal = _tar.listing_refusal(handle, max_entries=members)

    assert refusal is None
    assert handle.reads == members + 1
    assert handle.read_bytes <= (members + 1) * tarfile.BLOCKSIZE


_MIB = 1024 * 1024
_DOCS = Path(__file__).resolve().parents[4] / "docs"


def _passage(page: str, opening: str, closing: str = "\n\n") -> str:
    text = (_DOCS / page).read_text(encoding="utf-8")
    start = text.index(opening)
    return text[start : text.index(closing, start + len(opening))]


def test_the_scan_page_states_each_archive_bound_as_the_code_sets_it() -> None:
    paragraph = _passage("usage-scan.md", "An archive is refused before it is opened")
    entries = f"{pickle_opcode._ARCHIVE_MAX_ENTRIES:,}"

    stated = re.findall(r"\b\d[\d,]*(?: MiB)?", paragraph)

    assert _tar.TAR_EXTENDED_HEADER_MAX_BYTES % _MIB == 0
    assert stated == [
        entries,
        f"{pickle_opcode._ZIP_DIRECTORY_MAX_BYTES:,}",
        entries,
        entries,
        f"{_tar.TAR_HEADERS_PER_ENTRY * pickle_opcode._ARCHIVE_MAX_ENTRIES:,}",
        str(_tar.TAR_EXTENDED_HEADERS_PER_MEMBER),
        f"{_tar.TAR_EXTENDED_HEADER_MAX_BYTES // _MIB} MiB",
        f"{_tar.TAR_GLOBAL_RECORDS_APPLIED_MAX:,}",
        f"{_tar.TAR_SPARSE_MAP_MAX_ENTRIES:,}",
        f"{_tar.TAR_EXTENDED_HEADER_MAX_BYTES // _MIB} MiB",
    ]


def test_the_known_limit_states_the_entry_bound_as_the_code_sets_it() -> None:
    section = _passage("product-status.md", "### An archive with more than", "\n### ")

    assert re.findall(r"\b\d[\d,]+", section) == [f"{pickle_opcode._ARCHIVE_MAX_ENTRIES:,}"] * 2


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
def test_the_zip_listing_check_never_opens_a_fifo(tmp_path: Path) -> None:
    fifo = tmp_path / "model.keras"
    os.mkfifo(fifo)
    refusals: list[keras_lambda._KerasArchive] = []
    worker = threading.Thread(
        target=lambda: refusals.append(keras_lambda._checked_keras_config(fifo)),
        daemon=True,
    )

    worker.start()
    worker.join(timeout=10)
    blocked = worker.is_alive()
    if blocked:
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(timeout=10)

    assert not blocked
    assert refusals == [keras_lambda._KerasArchive(None, None, keras_lambda._UNREADABLE)]


def _replaced_after(
    monkeypatch: pytest.MonkeyPatch, owner: object, name: str, path: Path, replacement: bytes
) -> list[object]:
    """Swap the file at `path` for `replacement` the moment `owner.name` returns."""
    swaps: list[object] = []
    real = getattr(owner, name)
    spare = path.parent.parent / "spare"

    def swapping(*args: object, **kwargs: object) -> object:
        refusal = real(*args, **kwargs)
        spare.write_bytes(replacement)
        spare.replace(path)
        swaps.append(refusal)
        return refusal

    monkeypatch.setattr(owner, name, swapping)
    return swaps


_BENIGN = b"\x80\x02}q\x00."


def test_a_zip_replaced_after_its_listing_check_is_read_as_it_was_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 4)
    root = tmp_path / "scanned"
    root.mkdir()
    replacement = _zip({f"archive/data{n}.pkl": _BENIGN for n in range(6)})
    swaps = _replaced_after(
        monkeypatch, pickle_opcode, "zip_listing_refusal", root / "model.pt", replacement
    )

    result = _run(root, "model.pt", _zip(_CHECKPOINT))

    assert swaps == [None]
    assert (root / "model.pt").read_bytes() == replacement
    assert _critical(result)
    assert _unscanned(result) == []


def test_a_keras_archive_replaced_after_its_listing_check_is_read_as_it_was_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "scanned"
    root.mkdir()
    dense = _samples.keras_archive([{"class_name": "Dense", "config": {"units": 1}}])
    replacement = _with_zip64_end(
        _zip({"config.json": dense}, zip64_end=True), here=300_000, total=300_000
    )
    swaps = _replaced_after(
        monkeypatch, keras_lambda, "listing_refusal", root / "model.keras", replacement
    )
    lambda_layer: dict[str, object] = {"class_name": "Lambda", "config": {"function": "x"}}
    rule = KerasLambdaRule()

    result = _run(root, "model.keras", _samples.keras_archive([lambda_layer]), rule)

    assert swaps == [None]
    assert (root / "model.keras").read_bytes() == replacement
    assert [f.evidence.summary for f in result.findings if f.rule_id == rule.meta.id] == [
        "Keras Lambda layer runs arbitrary code on load"
    ]
    assert _unscanned(result, rule.meta.id) == []


def test_a_tar_replaced_after_its_listing_check_is_read_as_it_was_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 2)
    root = tmp_path / "scanned"
    root.mkdir()
    replacement = b"".join(_member(f"model{n}.pkl", _BENIGN) for n in range(4)) + _END
    swaps = _replaced_after(
        monkeypatch, pickle_opcode, "listing_refusal", root / "bundle.tar", replacement
    )

    result = _run(root, "bundle.tar", _formatted_tar(tarfile.USTAR_FORMAT))

    assert swaps == [None]
    assert (root / "bundle.tar").read_bytes() == replacement
    assert _critical(result)
    assert _unscanned(result) == []


def _with_base256_size(content: bytes, size: int) -> bytes:
    """`content`, a tar, with its first header's size field in base-256 and its checksum redone."""
    header = bytearray(content[: tarfile.BLOCKSIZE])
    header[124:136] = b"\x80" + size.to_bytes(11, "big")
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\x00 " % sum(header)
    return bytes(header) + content[tarfile.BLOCKSIZE :]


@pytest.mark.parametrize(
    ("size", "reason"),
    [(2**62, "past its"), (2**80, "size or checksum field")],
    ids=["past-the-end", "past-what-tar-readers-agree-on"],
)
def test_a_tar_member_sized_past_the_archive_is_refused_without_a_rule_error(
    tmp_path: Path, size: int, reason: str
) -> None:
    content = _with_base256_size(_formatted_tar(tarfile.USTAR_FORMAT), size)

    result = _run(tmp_path, "model.pth.tar", content)

    assert result.errors == ()
    _assert_refused_saying(result, tmp_path / "model.pth.tar", reason)


def test_a_base256_size_tar_readers_agree_on_is_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GNU tar writes a size past 8 GiB in base-256, which every reader takes alike."""
    member = _member("model.pkl", _SYSTEM)
    calls = _tar_spy(monkeypatch)

    result = _run(tmp_path, "bundle.tar", _with_base256_size(member, len(_SYSTEM)) + _END)

    assert calls
    assert _critical(result)


def _with_far_zip64_locator(content: bytes) -> bytes:
    """`content`, a zip, with a ZIP64 locator before its end record naming offset 2**64 - 1."""
    end_at = content.rindex(b"PK\x05\x06")
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, 2**64 - 1, 1)
    return content[:end_at] + locator + content[end_at:]


def test_a_zip64_locator_past_the_file_leaves_the_checkpoint_unscanned_without_a_rule_error(
    tmp_path: Path,
) -> None:
    result = _run(tmp_path, "model.pt", _with_far_zip64_locator(_zip(_CHECKPOINT)))

    assert result.errors == ()
    _assert_refused_saying(result, tmp_path / "model.pt", "malformed zip container")


def test_a_keras_archive_with_a_zip64_locator_past_the_file_still_shows_its_lambda_layer(
    tmp_path: Path,
) -> None:
    lambda_layer: dict[str, object] = {"class_name": "Lambda", "config": {"function": "x"}}
    content = _with_far_zip64_locator(_samples.keras_archive([lambda_layer]))
    rule = KerasLambdaRule()

    result = _run(tmp_path, "model.keras", content, rule)

    assert result.errors == ()
    assert [f.evidence.summary for f in result.findings if f.rule_id == rule.meta.id] == [
        "model config declares a Lambda layer, which runs on load"
    ]


def test_end_records_never_seek_to_an_offset_a_locator_names_past_the_file() -> None:
    content = _with_far_zip64_locator(_zip(_CHECKPOINT))

    assert declared_directory_start(io.BytesIO(content)) is None
    assert declared_directories(io.BytesIO(content))[0].entries == len(_CHECKPOINT)
