"""Zip data a file holds behind other bytes is read where a loader finds it, by its end record.

`torch.package` and `torch.jit.load` open a file through miniz, which finds a zip by its end
record whatever the file starts with, under any name. Under every name this rule reads, such a
zip is read and reported, or the file is reported unread. Everything here is built in code;
nothing is unpickled.
"""

import gzip
import hashlib
import io
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import IO

import pytest
from guardana.core.formats import zip_end
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult, ShortfallKind
from guardana.core.rule import Rule, RuleContext
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.core.testing import build_gguf
from guardana.rules.supply_chain import _other_formats, pickle_opcode
from guardana.rules.supply_chain._forms import SHARED_SUFFIXES
from guardana.rules.supply_chain._zip import torch_finds_directory
from guardana.rules.supply_chain.chat_template import ChatTemplateRule
from guardana.rules.supply_chain.keras_lambda import KerasLambdaRule
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00X\x01\x00\x00\x00wq\x01G?\xf0\x00\x00\x00\x00\x00\x00s."
_CRITICAL = "Dangerous pickle opcode (arbitrary code on load)"
_HEAD = b"JUNKJUNK"
_HDF5 = b"\x89HDF\r\n\x1a\n"
_NOT_OPENED = pickle_opcode._END_RECORD_UNOPENED
_PAST_ZIPFILE = 69_000
"""Bytes after the end record that put it past `zipfile`'s search but within miniz's."""

_CONTENT_NAMES = [
    "model.bin",
    "model.sav",
    "weights.p",
    "word2vec.model",
    "model.package",
    "x.dat",
    "blob",
    "clf.gz",
]


def _tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1_577_836_800
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _jar() -> bytes:
    """A small jar: a manifest whose text reads as protocol-0 opcodes, beside a class file."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in (
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nCreated-By: 21 (Oracle)\r\n"),
            ("app/Main.class", b"\xca\xfe\xba\xbe" + bytes(32)),
        ):
            archive.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def _members(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def _zip(payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("archive/data.pkl", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(info, payload)
    return buffer.getvalue()


def _behind(head: bytes, payload: bytes, trailing: int = 0, *, absolute: bool = True) -> bytes:
    """`head`, then a zip holding `payload`, its offsets counted from the file's start."""
    data = bytearray(_zip(payload))
    if absolute:
        end = data.rfind(b"PK\x05\x06")
        directory = struct.unpack_from("<I", data, end + 16)[0]
        struct.pack_into("<I", data, end + 16, directory + len(head))
        at = directory
        while data[at : at + 4] == b"PK\x01\x02":
            name, extra, comment = struct.unpack_from("<HHH", data, at + 28)
            local = struct.unpack_from("<I", data, at + 42)[0]
            struct.pack_into("<I", data, at + 42, local + len(head))
            at += 46 + name + extra + comment
    return head + bytes(data) + b" " * trailing


def _scan(root: Path) -> tuple[list[tuple[str, str]], RuleContext]:
    ctx = RuleContext()
    findings = [
        (f.title, f.evidence.summary) for f in PickleOpcodeRule().run(ArtifactTarget(root), ctx)
    ]
    return findings, ctx


def _unread(ctx: RuleContext) -> list[str]:
    return [gap.name for gap in ctx.shortfalls() if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT]


def _run(root: Path, *rules: Rule) -> ScanResult:
    registry = Registry()
    for rule in rules:
        registry.register_rule(rule)
    return Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(root)
    )


@pytest.mark.parametrize("name", _CONTENT_NAMES)
@pytest.mark.parametrize("trailing", [0, 65_000], ids=["at the end", "where zipfile looks last"])
def test_a_pickle_in_a_zip_behind_other_bytes_is_reported(
    tmp_path: Path, name: str, trailing: int
) -> None:
    (tmp_path / name).write_bytes(_behind(_HEAD, _SYSTEM, trailing))

    findings, ctx = _scan(tmp_path)

    assert [title for title, _ in findings] == [_CRITICAL]
    assert "os.system" in findings[0][1]
    shared = (tmp_path / name).suffix in SHARED_SUFFIXES
    assert ctx.examined_formats() == ({(str(tmp_path / name), "zip")} if shared else set())
    assert ctx.unread_formats() == set()


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_clean_zip_behind_other_bytes_passes_without_a_shortfall(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(_behind(_HEAD, _CLEAN))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_zip_only_torch_finds_is_reported_unread(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_behind(_HEAD, _SYSTEM, _PAST_ZIPFILE))

    findings, ctx = _scan(tmp_path)

    assert findings == [("Unscanned model file", _NOT_OPENED)]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize("name", [*_CONTENT_NAMES, "model.pth", "weights.pkl", "model.tar"])
def test_a_zip_only_zipfile_finds_is_read_as_zipfile_reads_it(tmp_path: Path, name: str) -> None:
    head = _tar({"a.txt": b"hi"}) if name.endswith(".tar") else _CLEAN
    (tmp_path / name).write_bytes(_behind(head, _SYSTEM, absolute=False))

    findings, _ = _scan(tmp_path)

    assert [title for title, _ in findings] == [_CRITICAL]
    assert "os.system" in findings[0][1]


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_zip_torch_and_zipfile_read_from_different_directories_is_reported_unread(
    tmp_path: Path, name: str
) -> None:
    relative = _zip(_SYSTEM)
    end = relative.rfind(b"PK\x05\x06")
    size, directory = struct.unpack_from("<II", relative, end + 12)
    head = bytearray(directory + size + 8)
    head[directory : directory + size] = relative[directory : directory + size]
    (tmp_path / name).write_bytes(bytes(head) + relative)

    findings, ctx = _scan(tmp_path)

    assert [title for title, _ in findings] == ["Unscanned model file"]
    assert "readers would disagree" in findings[0][1]
    assert _unread(ctx) == [str(tmp_path / name)]


def _with_zip64_records(data: bytes, *, plain_offset_shift: int) -> bytes:
    """`data` with ZIP64 end records before its end record, which declares its own offset."""
    end = data.rfind(b"PK\x05\x06")
    entries, size, offset = struct.unpack_from("<HII", data, end + 10)
    record = struct.pack(
        "<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, entries, entries, size, offset
    )
    locator = struct.pack("<IIQI", 0x07064B50, 0, end, 1)
    plain = bytearray(data[end:])
    struct.pack_into("<I", plain, 16, offset + plain_offset_shift)
    return data[:end] + record + locator + bytes(plain)


@pytest.mark.parametrize("name", ["model.bin", "x.dat", "model.pt"])
def test_a_zip64_zip_behind_other_bytes_is_read(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(
        _with_zip64_records(_behind(_HEAD, _SYSTEM), plain_offset_shift=0)
    )

    findings, _ = _scan(tmp_path)

    assert _CRITICAL in [title for title, _ in findings]


@pytest.mark.parametrize("name", ["model.bin", "x.dat", "model.pt"])
def test_end_records_that_declare_two_directories_are_reported_unread(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(
        _with_zip64_records(_behind(_HEAD, _SYSTEM), plain_offset_shift=1)
    )

    findings, _ = _scan(tmp_path)

    assert _CRITICAL not in [title for title, _ in findings]
    assert any("readers would disagree" in summary for _, summary in findings)


@pytest.mark.parametrize("name", ["model.pt", "model.pth", "weights.pkl", "model.joblib"])
def test_a_zip_behind_a_pickle_under_a_pickle_name_is_reported(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_behind(_CLEAN, _SYSTEM))

    findings, _ = _scan(tmp_path)

    assert [title for title, _ in findings] == [_CRITICAL]
    assert "os.system" in findings[0][1]


@pytest.mark.parametrize(
    ("name", "codec"),
    [
        ("model.tar", None),
        ("ckpt.pth.tar", None),
        ("model_best.pt.tar", None),
        ("weights.tar.gz", gzip.compress),
        ("weights.tgz", gzip.compress),
    ],
)
def test_a_zip_behind_a_tar_is_reported(tmp_path: Path, name: str, codec: object) -> None:
    tar = _tar({"a.txt": b"hello\n"})
    head = codec(tar) if callable(codec) else tar
    (tmp_path / name).write_bytes(_behind(head, _SYSTEM))

    findings, _ = _scan(tmp_path)

    assert [title for title, _ in findings] == [_CRITICAL]
    assert "os.system" in findings[0][1]


@pytest.mark.parametrize("name", ["model.tar", "ckpt.pth.tar", "bundle", "x.dat"])
def test_a_tar_whose_last_member_is_a_document_passes(tmp_path: Path, name: str) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as document:
        for member in ("[Content_Types].xml", "word/document.xml", "docProps/core.xml"):
            info = zipfile.ZipInfo(member, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            document.writestr(info, b'<?xml version="1.0"?><w:document/>')
    (tmp_path / name).write_bytes(_tar({"a.txt": b"hello\n", "report.docx": buffer.getvalue()}))

    findings, _ = _scan(tmp_path)

    assert findings == []


@pytest.mark.parametrize("name", ["model.tar", "ckpt.pth.tar", "bundle", "x.dat"])
def test_a_tar_whose_last_member_is_a_zip_is_not_refused(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_tar({"a.txt": b"hello\n", "data.zip": _zip(_CLEAN)}))

    findings, _ = _scan(tmp_path)

    assert findings == []


@pytest.mark.parametrize("name", ["model.bin", "word2vec.model", "model.sav", "weights.p", "x.dat"])
@pytest.mark.parametrize(
    "head",
    [_SYSTEM, b"", _behind(b"", _SYSTEM)],
    ids=["a pickle before it", "a zip after it", "a zip before it"],
)
def test_hdf5_that_also_opens_otherwise_is_left_to_the_rule_for_that_form(
    tmp_path: Path, name: str, head: bytes
) -> None:
    hdf5 = _HDF5 + b'...{"class_name": "Dense", "config": {}}...' + bytes(64)
    body = head.ljust(512, b"\x00") + hdf5
    if not head:
        body = _behind(body, _SYSTEM)
    (tmp_path / name).write_bytes(body)

    result = _run(tmp_path, KerasLambdaRule())

    assert not result.findings
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("name", ["bundle.zip", "weights.tar"])
def test_an_archive_name_holding_a_zip_only_torch_finds_is_reported_unread(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(_behind(_HEAD, _SYSTEM, _PAST_ZIPFILE))

    findings, ctx = _scan(tmp_path)

    assert {title for title, _ in findings} == {"Unscanned model file"}
    assert _NOT_OPENED in [summary for _, summary in findings]
    assert set(_unread(ctx)) == {str(tmp_path / name)}


def test_a_gguf_followed_by_a_zip_fails_on_the_pickle_it_holds(tmp_path: Path) -> None:
    gguf = build_gguf({"tokenizer.chat_template": "{{ messages }}"})
    (tmp_path / "model.bin").write_bytes(_behind(gguf, _SYSTEM))

    result = _run(tmp_path, PickleOpcodeRule(), ChatTemplateRule(), KerasLambdaRule())

    assert gate_outcome(result, Policy()) is GateOutcome.FAIL


def test_a_gguf_followed_by_a_clean_zip_passes_once_both_were_read(tmp_path: Path) -> None:
    gguf = build_gguf({"tokenizer.chat_template": "{{ messages }}"})
    (tmp_path / "model.bin").write_bytes(_behind(gguf, _CLEAN))

    both = _run(tmp_path, PickleOpcodeRule(), ChatTemplateRule())
    template_only = _run(tmp_path, ChatTemplateRule(), KerasLambdaRule())
    pickles_only = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule())

    assert (both.findings, both.coverage_shortfall) == ((), ())
    assert gate_outcome(both, Policy()) is GateOutcome.PASS
    assert [gap.name for gap in template_only.coverage_shortfall] == ["zip"]
    assert [gap.name for gap in pickles_only.coverage_shortfall] == ["gguf"]


@pytest.mark.parametrize("name", ["model.bin", "model.sav", "blob"])
def test_an_hdf5_file_holding_a_zip_is_not_cleared_by_reading_the_zip(
    tmp_path: Path, name: str
) -> None:
    head = bytes(512) + _HDF5 + b'...{"class_name": "Lambda", "config": {}}...' + bytes(64)
    (tmp_path / name).write_bytes(_behind(head, _CLEAN))

    without_keras = _run(tmp_path, PickleOpcodeRule())
    with_keras = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule())

    assert not without_keras.findings
    assert gate_outcome(without_keras, Policy()) is GateOutcome.INDETERMINATE
    assert gate_outcome(with_keras, Policy()) is GateOutcome.FAIL


@pytest.mark.parametrize("name", ["model.bin", "word2vec.model", "model.sav", "x.dat", "blob"])
@pytest.mark.parametrize(
    "tail",
    [_jar(), b"PK\x05\x06" + bytes(18)],
    ids=["a jar torch finds no directory for", "a stray end record"],
)
def test_hdf5_beside_an_end_record_no_loader_opens_passes(
    tmp_path: Path, name: str, tail: bytes
) -> None:
    hdf5 = _HDF5 + b'...{"class_name": "Dense", "config": {}}...' + bytes(64)
    (tmp_path / name).write_bytes(hdf5 + tail)

    result = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule(), ChatTemplateRule())

    assert not result.findings
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


def test_a_gguf_beside_an_end_record_no_loader_opens_passes(tmp_path: Path) -> None:
    gguf = build_gguf({"tokenizer.chat_template": "{{ messages }}"})
    (tmp_path / "model.bin").write_bytes(gguf + b"PK\x05\x06" + bytes(18))

    result = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule(), ChatTemplateRule())

    assert not result.findings
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


@pytest.mark.parametrize("name", ["model.bin", "model.sav", "weights.p", "x.dat", "blob"])
def test_hdf5_behind_a_gguf_header_is_left_to_the_rule_for_gguf(tmp_path: Path, name: str) -> None:
    gguf = build_gguf({"tokenizer.chat_template": "{{ messages }}"})
    userblock = 512
    while userblock < len(gguf):
        userblock *= 2
    hdf5 = _HDF5 + b'...{"class_name": "Dense", "config": {}}...' + bytes(64)
    (tmp_path / name).write_bytes(gguf.ljust(userblock, b"\x00") + hdf5)

    result = _run(tmp_path, KerasLambdaRule())

    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("name", ["model.bin", "model.sav", "weights.p", "x.dat", "blob"])
def test_a_pickle_with_hdf5_behind_it_is_left_to_the_rule_for_hdf5(
    tmp_path: Path, name: str
) -> None:
    hdf5 = _HDF5 + b'...{"class_name": "Lambda", "config": {}}...' + bytes(64)
    (tmp_path / name).write_bytes(_CLEAN.ljust(512, b"\x00") + hdf5)

    without_keras = _run(tmp_path, PickleOpcodeRule())
    with_keras = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule())

    assert not without_keras.findings
    assert gate_outcome(without_keras, Policy()) is GateOutcome.INDETERMINATE
    assert gate_outcome(with_keras, Policy()) is GateOutcome.FAIL


@pytest.mark.parametrize("name", ["model.bin", "model.sav", "x.dat"])
def test_hdf5_beside_a_zip_only_torch_finds_is_left_to_the_rule_for_zips(
    tmp_path: Path, name: str
) -> None:
    hdf5 = _HDF5 + b'...{"class_name": "Dense", "config": {}}...' + bytes(64)
    (tmp_path / name).write_bytes(_behind(hdf5, _CLEAN, _PAST_ZIPFILE))

    result = _run(tmp_path, KerasLambdaRule())

    assert not result.findings
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize(
    "head",
    [
        _HDF5 + b'...{"class_name": "Dense", "config": {}}...' + bytes(64),
        build_gguf({"tokenizer.chat_template": "{{ messages }}"}),
    ],
    ids=["HDF5", "GGUF"],
)
@pytest.mark.parametrize("name", ["model.bin", "model.sav", "x.dat", "blob"])
def test_a_zip_only_zipfile_loaders_read_keeps_the_file_from_the_other_rule(
    tmp_path: Path, name: str, head: bytes
) -> None:
    (tmp_path / name).write_bytes(head + _zip(_SYSTEM))
    other = KerasLambdaRule() if head.startswith(_HDF5) else ChatTemplateRule()

    alone = _run(tmp_path, other)
    with_pickles = _run(tmp_path, other, PickleOpcodeRule())

    assert gate_outcome(alone, Policy()) is GateOutcome.INDETERMINATE
    assert gate_outcome(with_pickles, Policy()) is GateOutcome.FAIL


@pytest.mark.parametrize("name", ["release.tar", "model.tar", "ckpt.pth.tar", "dist.bin", "bundle"])
def test_a_tar_whose_last_member_is_a_jar_passes(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_tar({"README": b"hello\n", "app.jar": _jar()}))

    findings, _ = _scan(tmp_path)

    assert findings == []


@pytest.mark.parametrize("name", ["app.bin", "word2vec.model", "model.sav", "x.dat"])
def test_a_jar_behind_a_shell_stub_passes(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(b'#!/bin/sh\nexec java -jar "$0"\n' + _jar())

    findings, _ = _scan(tmp_path)

    assert findings == []


@pytest.mark.parametrize(
    ("members", "found"),
    [
        ({"version": b"8.0.0", "serialized_state_dict.pt": _SYSTEM, "a.json": b"{}"}, True),
        ({"version": b"8.0.0", "serialized_constants.json": _SYSTEM, "a.json": b"{}"}, True),
        ({"version": b"8.0.0", "other.pkl": _SYSTEM, "a.json": b"{}"}, False),
        ({"weights.pkl": _SYSTEM, "a.json": b"{}"}, False),
    ],
    ids=["export state", "export constants", "export other member", "two members"],
)
def test_only_members_zipfile_loaders_unpickle_are_read_from_zipfile_s_view(
    tmp_path: Path, members: dict[str, bytes], found: bool
) -> None:
    (tmp_path / "model.bin").write_bytes(_HEAD + _members(members))

    findings, _ = _scan(tmp_path)

    assert ([title for title, _ in findings] == [_CRITICAL]) is found
    assert findings == [] or found


@pytest.mark.parametrize("name", ["model.tar", "ckpt.pth.tar", "bundle"])
def test_a_tar_followed_by_an_exported_program_reports_only_its_pickle(
    tmp_path: Path, name: str
) -> None:
    export = _members({"version": b"8.0.0", "a.json": b"{}", "serialized_state_dict.pt": _SYSTEM})
    (tmp_path / name).write_bytes(_tar({"README": b"hello\n"}) + export)

    findings, _ = _scan(tmp_path)

    assert [title for title, _ in findings] == [_CRITICAL]


def test_a_file_two_rules_each_read_part_of_passes_only_beside_both(tmp_path: Path) -> None:
    hdf5 = _HDF5 + b'...{"class_name": "Dense"}...' + bytes(64)
    (tmp_path / "bundle").write_bytes(_CLEAN.ljust(512, b"\x00") + hdf5)

    both = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule())

    assert (both.findings, both.coverage_shortfall) == ((), ())
    assert gate_outcome(both, Policy()) is GateOutcome.PASS
    for rule, left in ((PickleOpcodeRule(), "keras-hdf5"), (KerasLambdaRule(), "pickle")):
        alone = _run(tmp_path, rule, ChatTemplateRule())
        assert {gap.name for gap in alone.coverage_shortfall} == {left}
        assert gate_outcome(alone, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize(
    ("name", "member"),
    [
        ("bundle", "weights.h5"),
        ("backup.dat", "weights.h5"),
        ("model.bin", "weights"),
        # zlib data starts as this name does, and a name read by its head has both readings made.
        ("bundle", "xgboost"),
        ("backup.dat", "xgboost"),
    ],
)
def test_a_tar_whose_first_member_is_hdf5_passes_once_both_were_read(
    tmp_path: Path, name: str, member: str
) -> None:
    """The HDF5 library opens such a tar as a file with a userblock."""
    hdf5 = _HDF5 + b'...{"class_name": "Dense"}...' + bytes(64)
    (tmp_path / name).write_bytes(_tar({member: hdf5, "README": b"hello\n"}))

    both = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule())
    keras_only = _run(tmp_path, KerasLambdaRule())
    pickles_only = _run(tmp_path, PickleOpcodeRule())

    assert (both.findings, both.coverage_shortfall) == ((), ())
    assert [gap.name for gap in keras_only.coverage_shortfall] == ["pickle"]
    assert [gap.name for gap in pickles_only.coverage_shortfall] == ["keras-hdf5"]


@pytest.mark.parametrize("name", ["model.bin", "x.dat"])
@pytest.mark.parametrize(
    ("pickled", "gate"),
    [(_SYSTEM, GateOutcome.FAIL), (_CLEAN, GateOutcome.PASS)],
    ids=["harmful", "clean"],
)
def test_a_file_that_is_a_tar_and_a_gzip_of_one_is_cleared_only_where_both_are_read(
    tmp_path: Path, name: str, pickled: bytes, gate: GateOutcome
) -> None:
    """The block is a valid v7 tar header and a gzip header whose extra field skips the rest."""
    rows = b"".join(hashlib.sha256(bytes([n])).digest() for n in range(128))
    inner = gzip.compress(_tar({"model.pkl": pickled, "rows": rows}), mtime=0)
    hdf5 = _HDF5 + b'...{"class_name": "Dense"}...' + bytes(64)
    skipped = 2048 - 12
    block = bytearray(b"\x1f\x8b\x08\x04" + inner[4:10] + struct.pack("<H", skipped))
    block += bytes(512 - len(block))
    block[100:108], block[124:136] = b"0000644\0", b"%011o\0" % len(hdf5)
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    data = bytes(block) + hdf5.ljust(512, b"\0")
    (tmp_path / name).write_bytes(data[: skipped + 12].ljust(skipped + 12, b"\0") + inner[10:])
    with tarfile.open(tmp_path / name) as archive:
        assert archive.getmembers(), "the file is no tar, so this measures nothing"
    assert gzip.decompress((tmp_path / name).read_bytes())[:9] == b"model.pkl"

    result = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule(), ChatTemplateRule())

    assert gate_outcome(result, Policy()) is gate
    assert result.coverage_shortfall == ()

    (tmp_path / name).write_bytes((tmp_path / name).read_bytes()[:-2048])
    damaged = _run(tmp_path, PickleOpcodeRule(), KerasLambdaRule(), ChatTemplateRule())

    assert damaged.unverified


def test_hdf5_whose_second_read_fails_is_still_read_and_leaves_the_rest_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(handle: IO[bytes]) -> bool:
        raise OSError("read failed")

    monkeypatch.setattr(_other_formats, "opens_by_its_end", fail)
    hdf5 = _HDF5 + b'...{"class_name": "Lambda", "config": {}}...' + bytes(64)
    (tmp_path / "model.bin").write_bytes(hdf5)
    ctx = RuleContext()

    findings = list(KerasLambdaRule().run(ArtifactTarget(tmp_path), ctx))

    assert [finding.severity.name for finding in findings] == ["HIGH"]
    assert ctx.examined_formats() == {(str(tmp_path / "model.bin"), "keras-hdf5")}
    assert {form for _, form in ctx.unread_formats()} == {"gguf", "pickle", "zip"}


def test_a_directory_declared_past_the_end_of_the_file_is_not_found() -> None:
    data = bytearray(_with_zip64_records(_behind(_HEAD, _CLEAN), plain_offset_shift=0))
    record = data.rfind(b"PK\x06\x06")
    struct.pack_into("<Q", data, record + 48, 2**64 - 1)
    end = data.rfind(b"PK\x05\x06")
    struct.pack_into("<I", data, end + 16, 0xFFFFFFFF)

    assert torch_finds_directory(io.BytesIO(bytes(data))) is False


def test_a_zip_read_after_a_tar_names_its_members_as_zip_members(tmp_path: Path) -> None:
    head = _tar({"a.txt": b"hello\n"})
    (tmp_path / "model.tar").write_bytes(_behind(head, b"\x80\x02cos\nsystem\n"))

    findings, _ = _scan(tmp_path)

    summaries = [summary for _, summary in findings]
    assert any(
        summary.startswith("zip member is a pickle that ends before") for summary in summaries
    )
    assert not any(summary.startswith("tar member is a pickle") for summary in summaries)


class _Recorder:
    """Counts the end-record searches and the `zipfile` probes the rule makes."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.searches: list[tuple[str, bool]] = []
        self.probes: list[str] = []
        real_search, real_probe = zip_end.holds_end_record, pickle_opcode._is_zip

        def search(handle: IO[bytes]) -> bool:
            self.searches.append((type(handle).__name__, real_search(handle)))
            return self.searches[-1][1]

        def probe(path: Path) -> bool:
            self.probes.append(path.name)
            return real_probe(path)

        monkeypatch.setattr(pickle_opcode, "holds_end_record", search)
        monkeypatch.setattr(pickle_opcode, "_is_zip", probe)


def test_each_file_and_member_read_that_does_not_start_as_a_zip_costs_one_end_record_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "large.bin").write_bytes(bytes(200_000))
    (tmp_path / "small").write_bytes(b"#!/bin/sh\necho hi\n")
    (tmp_path / "large").write_bytes(bytes(200_000))
    (tmp_path / "model.pkl").write_bytes(_CLEAN)
    (tmp_path / "pytorch_model.bin").write_bytes(_zip(_CLEAN))
    (tmp_path / "model.pt").write_bytes(_zip(_CLEAN))
    (tmp_path / "notes.txt").write_bytes(_behind(_HEAD, _SYSTEM))
    recorder = _Recorder(monkeypatch)

    findings, _ = _scan(tmp_path)

    assert findings == []
    assert sorted(recorder.searches) == [
        ("BufferedReader", False),
        ("BufferedReader", False),
        ("BufferedReader", False),
        ("BytesIO", False),
        ("BytesIO", False),
    ]
    assert recorder.probes == []


def test_only_a_file_holding_an_end_record_is_probed_with_zipfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "model.bin").write_bytes(_behind(_HEAD, _CLEAN))
    (tmp_path / "other.bin").write_bytes(bytes(1000))
    recorder = _Recorder(monkeypatch)

    _scan(tmp_path)

    assert sorted(recorder.searches) == [
        ("BufferedReader", False),
        ("BufferedReader", True),
        ("BytesIO", False),
    ]
    assert recorder.probes == ["model.bin"]
