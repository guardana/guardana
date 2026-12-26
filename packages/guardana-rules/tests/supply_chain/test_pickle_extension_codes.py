"""An extension code names a callable through a registry only the loading process holds.

A stream a loader reads as a pickle that uses one is left unread wherever it sits, raw or
inside an archive: from its first byte when it is named as a pickle, in the four pickles
after a legacy `torch.save` magic number, under a name other formats share when the stream
reaches a clean STOP, and wherever a pickle opens with a PROTO opcode. Tensor storages,
numeric arrays and other bytes that merely contain the opcode stay quiet. Every file here
is built in code; nothing is unpickled.
"""

import gzip
import io
import math
import pickle
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest
from _zip_entries import write_entry
from guardana.core.report import ShortfallKind
from guardana.core.rule import RuleContext
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_EXTENSION_CODES = {
    "EXT1": b"\x82\x01",
    "EXT2": b"\x83\x01\x00",
    "EXT4": b"\x84\x01\x00\x00\x00",
}
_UNSCANNED = "Unscanned model file"
_RAW_EXTENSION = (
    "pickle names a callable by an extension-registry code this scanner cannot resolve; "
    "not scanned past it"
)
_Wrap = Callable[[bytes], bytes]
_NPY_OBJECTS = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
_NPY_FLOATS = b"{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }\n"


def _stream(code: bytes) -> bytes:
    return b"\x80\x02" + code + b"."


def _zip(members: dict[str, bytes], compression: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


def _tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _array(header: bytes, data: bytes) -> bytes:
    return b"\x93NUMPY\x01\x00" + len(header).to_bytes(2, "little") + header + data


def _object_array(stream: bytes) -> bytes:
    return _array(_NPY_OBJECTS, stream)


def _unread(ctx: RuleContext) -> list[str]:
    return [
        gap.name
        for gap in ctx.shortfalls()
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
        and gap.detail.startswith("guardana.supply_chain.pickle_opcode could not read it: ")
    ]


def _run(tmp_path: Path, name: str, content: bytes) -> tuple[list[tuple[str, str]], RuleContext]:
    path = tmp_path / name
    path.write_bytes(content)
    ctx = RuleContext()
    findings = list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx))
    return [(f.title, f.evidence.summary) for f in findings], ctx


_CONTAINERS: dict[str, tuple[str, str, str, _Wrap]] = {
    "zip-checkpoint-member": (
        "model.pt",
        "zip",
        "archive/data.pkl",
        lambda stream: _zip({"archive/version": b"3", "archive/data.pkl": stream}),
    ),
    "plain-zip-sniffed-member": (
        "bundle.zip",
        "zip",
        "weights.bin",
        lambda stream: _zip({"weights.bin": stream}),
    ),
    "npz-object-array": (
        "arrays.npz",
        "zip",
        "x.npy",
        lambda stream: _zip({"x.npy": _object_array(stream)}),
    ),
    "legacy-tar-member": (
        "checkpoint.tar",
        "tar",
        "pickle",
        lambda stream: _tar({"sys_info": pickle.dumps({}, protocol=2), "pickle": stream}),
    ),
    "plain-tar-sniffed-member": (
        "bundle.tar",
        "tar",
        "model.bin",
        lambda stream: _tar({"model.bin": stream}),
    ),
}


@pytest.mark.parametrize("code", _EXTENSION_CODES.values(), ids=_EXTENSION_CODES.keys())
@pytest.mark.parametrize("container", _CONTAINERS.values(), ids=_CONTAINERS.keys())
def test_an_archive_member_using_an_extension_code_is_unscanned_and_named(
    tmp_path: Path, container: tuple[str, str, str, _Wrap], code: bytes
) -> None:
    name, kind, member, build = container

    findings, ctx = _run(tmp_path, name, build(_stream(code)))

    assert findings == [
        (
            _UNSCANNED,
            f"{kind} member is a pickle that names a callable by an extension-registry code "
            f"this scanner cannot resolve ({member})",
        )
    ]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize("code", _EXTENSION_CODES.values(), ids=_EXTENSION_CODES.keys())
@pytest.mark.parametrize(
    ("name", "wrap"),
    [
        ("model.pt", lambda stream: _zip({"archive/data.pkl": stream})),
        ("checkpoint.tar", lambda stream: _tar({"pickle": stream})),
    ],
    ids=["zip", "tar"],
)
def test_an_extension_code_has_the_verdict_of_the_same_bytes_as_a_raw_pickle(
    tmp_path: Path, name: str, wrap: _Wrap, code: bytes
) -> None:
    raw_dir, archived_dir = tmp_path / "raw", tmp_path / "archived"
    raw_dir.mkdir()
    archived_dir.mkdir()

    raw, raw_ctx = _run(raw_dir, "model.pkl", _stream(code))
    archived, archived_ctx = _run(archived_dir, name, wrap(_stream(code)))

    assert [title for title, _summary in raw] == [_UNSCANNED]
    assert [title for title, _summary in archived] == [_UNSCANNED]
    assert _unread(raw_ctx) == [str(raw_dir / "model.pkl")]
    assert _unread(archived_ctx) == [str(archived_dir / name)]


@pytest.mark.parametrize("code", _EXTENSION_CODES.values(), ids=_EXTENSION_CODES.keys())
def test_a_bin_that_is_a_pickle_using_an_extension_code_is_unscanned(
    tmp_path: Path, code: bytes
) -> None:
    findings, ctx = _run(tmp_path, "pytorch_model.bin", _stream(code))

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / "pytorch_model.bin")]


@pytest.mark.parametrize("header", [b"\x80\x00", b"\x80\x01", b"\x80\x02"], ids=["0", "1", "2"])
def test_an_extension_code_in_a_second_pickle_after_a_complete_one_is_unscanned(
    tmp_path: Path, header: bytes
) -> None:
    findings, ctx = _run(
        tmp_path, "model.pkl", pickle.dumps({}, protocol=2) + header + b"\x82\x01."
    )

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / "model.pkl")]


def test_a_tensor_storage_holding_an_extension_opcode_byte_stays_clean(tmp_path: Path) -> None:
    storage = b"\x82\x01\x00\x00" + bytes(range(256)) * 4

    findings, ctx = _run(
        tmp_path,
        "model.pt",
        _zip({"archive/data.pkl": pickle.dumps({}, protocol=2), "archive/data/0": storage}),
    )

    assert findings == []
    assert _unread(ctx) == []


def test_tensor_bytes_after_a_complete_pickle_stay_data_when_they_hold_an_extension_opcode(
    tmp_path: Path,
) -> None:
    trailing = b"\x82\x01\x00\x00" + bytes(range(256))

    findings, ctx = _run(
        tmp_path, "checkpoint.tar", _tar({"pickle": pickle.dumps({}, protocol=2) + trailing})
    )

    assert findings == []
    assert _unread(ctx) == []


def test_bytes_after_a_complete_pickle_that_run_short_of_operands_stay_data(
    tmp_path: Path,
) -> None:
    findings, ctx = _run(tmp_path, "model.pkl", pickle.dumps({}, protocol=2) + b"\x93")

    assert findings == []
    assert _unread(ctx) == []


_HEADERLESS_FIRST = b"I1\n." + _stream(_EXTENSION_CODES["EXT1"])


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("pytorch_model.bin", _HEADERLESS_FIRST),
        ("bundle.zip", _zip({"weights.bin": _HEADERLESS_FIRST})),
        ("bundle.tar", _tar({"model.bin": _HEADERLESS_FIRST})),
    ],
    ids=["bin", "zip-sniffed-member", "tar-sniffed-member"],
)
def test_a_sniffed_file_whose_later_pickle_uses_an_extension_code_is_unscanned(
    tmp_path: Path, name: str, content: bytes
) -> None:
    findings, ctx = _run(tmp_path, name, content)

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / name)]


def _legacy_checkpoint(numel: int) -> bytes:
    """A legacy `torch.save` stream: its pickles, then one storage's element count and bytes."""
    pickles = (
        0x1950A86A20F9469CFC6C,
        1001,
        {"protocol_version": 1001, "little_endian": True},
        {"weight": None},
        ["0"],
    )
    return (
        b"".join(pickle.dumps(value, protocol=2) for value in pickles)
        + numel.to_bytes(8, "little")
        + bytes(range(64))
    )


@pytest.mark.parametrize(
    "numel", [0x00820280, 0x01820280, 0x01820180], ids=["code-zero", "code-one", "protocol-1"]
)
def test_a_legacy_checkpoint_whose_storage_size_reads_as_an_extension_code_stays_clean(
    tmp_path: Path, numel: int
) -> None:
    """`torch.load` reads the storage size and bytes after the five pickles raw."""
    findings, ctx = _run(tmp_path, "model.pt", _legacy_checkpoint(numel))

    assert findings == []
    assert _unread(ctx) == []


_LEGACY_MAGIC_PICKLE = pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2)
_LEGACY_FOLLOWING = (
    pickle.dumps(1001, protocol=2),
    pickle.dumps({"protocol_version": 1001}, protocol=2),
    pickle.dumps({"weight": None}, protocol=2),
    pickle.dumps(["0"], protocol=2),
)


_MAGIC = 0x1950A86A20F9469CFC6C.to_bytes(10, "little")
_MAGIC_FORMS = {
    "after-a-popped-value": b"N0\x8a\x0a" + _MAGIC + b".",
    "through-the-memo": b"\x8a\x0a" + _MAGIC + b"q\x000h\x00.",
    "text": b"L%dL\n." % 0x1950A86A20F9469CFC6C,
}


@pytest.mark.parametrize("magic", _MAGIC_FORMS.values(), ids=_MAGIC_FORMS.keys())
@pytest.mark.parametrize("name", ["model.pt", "pytorch_model.bin"])
def test_a_magic_number_a_first_pickle_returns_in_any_form_starts_the_legacy_pickles(
    tmp_path: Path, name: str, magic: bytes
) -> None:
    content = magic + b"M\xe9\x03.}.\x82\x01.]." + (1).to_bytes(8, "little") + bytes(4)

    findings, ctx = _run(tmp_path, name, content)

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / name)]


_NOT_RETURNED = {
    "popped": b"\x80\x02\x8a\x0a" + _MAGIC + b"0N.",
    "inside-a-list": b"\x80\x02]\x8a\x0a" + _MAGIC + b"a.",
    "as-a-call-argument": b"\x80\x02cbuiltins\nint\n\x8a\x0a" + _MAGIC + b"\x85R.",
    "in-a-tuple": b"\x80\x02\x8a\x0a" + _MAGIC + b"N\x86.",
}


@pytest.mark.parametrize("first", _NOT_RETURNED.values(), ids=_NOT_RETURNED.keys())
def test_a_magic_number_the_first_pickle_does_not_return_starts_no_legacy_pickles(
    tmp_path: Path, first: bytes
) -> None:
    """`torch.load` refuses a file whose first pickle returns anything but the magic."""
    content = first + b"\x80\x02N." * 4 + _stream(_EXTENSION_CODES["EXT1"])

    findings, ctx = _run(tmp_path, "model.pkl", content)

    assert (_UNSCANNED, _RAW_EXTENSION) in findings
    assert _unread(ctx) == [str(tmp_path / "model.pkl")]


@pytest.mark.parametrize("name", ["model.pt", "pytorch_model.bin"])
@pytest.mark.parametrize("position", range(len(_LEGACY_FOLLOWING)))
def test_a_headerless_extension_code_in_a_pickle_torch_reads_after_its_magic_is_unscanned(
    tmp_path: Path, name: str, position: int
) -> None:
    """`torch.load` unpickles the four pickles after the magic, whatever they open with."""
    following = list(_LEGACY_FOLLOWING)
    following[position] = b"\x82\x01."
    content = _LEGACY_MAGIC_PICKLE + b"".join(following) + (1).to_bytes(8, "little") + bytes(4)

    findings, ctx = _run(tmp_path, name, content)

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize("name", ["model.pt", "pytorch_model.bin"])
@pytest.mark.parametrize("framed", [1, 2], ids=["protocol number", "system info"])
def test_an_extension_code_in_the_pickle_a_longer_frame_ends_at_is_unscanned(
    tmp_path: Path, name: str, framed: int
) -> None:
    """The frame the magic number opens goes on over the pickles `torch.load` reads next."""
    following = [b"M\xe9\x03.", b"}.", b"\x82\x01.", b"]."]
    first = b"\x8a\x0a" + _MAGIC + b"." + b"".join(following[:framed])
    content = b"\x95" + len(first).to_bytes(8, "little") + first + b"".join(following[framed:])

    findings, ctx = _run(tmp_path, name, content + (1).to_bytes(8, "little") + bytes(4))

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize("name", ["model.pkl", "weights.bin", "model.pt"])
@pytest.mark.parametrize("header", [b"", b"\x80\x04"], ids=["headerless", "protocol 4"])
def test_an_import_behind_an_extension_code_in_the_second_pickle_is_flagged(
    tmp_path: Path, name: str, header: bytes
) -> None:
    findings, _ctx = _run(tmp_path, name, header + b"K\x01.\x82\x070cos\ngetcwd\n)R.")

    assert "Dangerous pickle opcode (arbitrary code on load)" in [title for title, _ in findings]


@pytest.mark.parametrize("name", ["weights.bin", "pytorch_model.bin", "model.pkl"])
@pytest.mark.parametrize(
    ("rest", "behind"),
    [
        pytest.param(b"\xff\xff", b"cos\ngetcwd\n)R.", id="refused"),
        pytest.param(b"N0N", b"X\xff\xff\xff\x7f", id="cut in a string"),
    ],
)
def test_a_stop_inside_a_frame_behind_an_extension_code_is_not_clean(
    tmp_path: Path, name: str, rest: bytes, behind: bytes
) -> None:
    """The next load goes on in the frame or where it ends, however the first reading ends."""
    framed = b"K\x01." + rest
    content = b"\x82\x07\x95" + len(framed).to_bytes(8, "little") + framed + behind

    findings, _ctx = _run(tmp_path, name, content)

    assert findings


@pytest.mark.parametrize(
    "before",
    [b"\x80\x04", _LEGACY_MAGIC_PICKLE + b"".join(_LEGACY_FOLLOWING[:2])],
    ids=["protocol 4", "read by torch after its magic"],
)
def test_an_extension_code_in_a_pickle_that_breaks_behind_it_is_unscanned(
    tmp_path: Path, before: bytes
) -> None:
    """The unpickler imported what the code names by the time it gets to the broken byte."""
    findings, ctx = _run(tmp_path, "pytorch_model.bin", before + b"\x82\x07\xff")

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / "pytorch_model.bin")]


@pytest.mark.parametrize(
    "storage",
    [
        pytest.param((3).to_bytes(8, "little") + b"\x82\x01.\x80\x01\x82\x01.", id="in the values"),
        pytest.param(b"\x82\x07.".ljust(8, b"\0") + bytes(16), id="in the count of values"),
    ],
)
def test_extension_shaped_bytes_in_legacy_storage_data_stay_quiet(
    tmp_path: Path, storage: bytes
) -> None:
    content = _LEGACY_MAGIC_PICKLE + b"".join(_LEGACY_FOLLOWING) + storage

    findings, ctx = _run(tmp_path, "model.pt", content)

    assert findings == []
    assert _unread(ctx) == []


def test_callables_before_an_extension_code_in_a_raw_pickle_do_not_clear_what_follows(
    tmp_path: Path,
) -> None:
    findings, ctx = _run(
        tmp_path, "model.pkl", b"\x80\x02cos\nsystem\n" + _EXTENSION_CODES["EXT1"] + b"."
    )

    assert [title for title, _summary in findings] == [
        "Dangerous pickle opcode (arbitrary code on load)",
        _UNSCANNED,
    ]
    assert findings[1][1] == _RAW_EXTENSION
    assert _unread(ctx) == [str(tmp_path / "model.pkl")]


def test_a_raw_pickle_using_an_extension_code_says_so(tmp_path: Path) -> None:
    findings, _ctx = _run(tmp_path, "model.pkl", _stream(_EXTENSION_CODES["EXT2"]))

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]


_UNHEADED_PREFIXES = {"protocol-0": b"\x80\x00", "protocol-1": b"\x80\x01", "no-header": b""}
"""What a stream of protocol 0 or 1 opens with: a PROTO opcode no writer emits, or nothing."""


def _unheaded(prefix: bytes) -> bytes:
    return prefix + b"\x82\x01U\x03abc\x85R."


_NO_STOP = b"\x82\x01\x00\x00" + bytes(range(256))
"""Bytes that open with an extension code and never reach a clean STOP."""


def _framed(stream: bytes) -> bytes:
    return b"\x80\x04\x95" + len(stream).to_bytes(8, "little") + stream


_NAMED_MEMBERS: dict[str, tuple[str, str, str, _Wrap]] = {
    "zip-checkpoint-pickle": (
        "model.pt",
        "zip",
        "archive/data.pkl",
        lambda stream: _zip({"archive/version": b"3", "archive/data.pkl": stream}),
    ),
    "zip-checkpoint-framed-pickle": (
        "model.pt",
        "zip",
        "archive/data.pkl",
        lambda stream: _zip({"archive/data.pkl": _framed(stream)}),
    ),
    "npz-object-array": (
        "arrays.npz",
        "zip",
        "x.npy",
        lambda stream: _zip({"x.npy": _object_array(stream)}),
    ),
    "legacy-tar-pickle": (
        "checkpoint.tar",
        "tar",
        "pickle",
        lambda stream: _tar({"sys_info": pickle.dumps({}, protocol=2), "pickle": stream}),
    ),
    "plain-zip-compressed-pickle": (
        "bundle.zip",
        "zip",
        "model.pkl.gz",
        lambda stream: _zip({"model.pkl.gz": gzip.compress(stream)}),
    ),
}


@pytest.mark.parametrize("prefix", _UNHEADED_PREFIXES.values(), ids=_UNHEADED_PREFIXES.keys())
@pytest.mark.parametrize("container", _NAMED_MEMBERS.values(), ids=_NAMED_MEMBERS.keys())
def test_a_member_named_as_a_pickle_is_unscanned_for_an_extension_code_without_a_modern_header(
    tmp_path: Path, container: tuple[str, str, str, _Wrap], prefix: bytes
) -> None:
    name, kind, member, build = container

    findings, ctx = _run(tmp_path, name, build(_unheaded(prefix)))

    assert findings == [
        (
            _UNSCANNED,
            f"{kind} member is a pickle that names a callable by an extension-registry code "
            f"this scanner cannot resolve ({member})",
        )
    ]
    assert _unread(ctx) == [str(tmp_path / name)]


_NAMED_FILES: dict[str, tuple[str, _Wrap]] = {
    "pkl": ("model.pkl", lambda stream: stream),
    "pt-stream": ("model.pt", lambda stream: stream),
    "compressed-pkl": ("model.pkl.gz", gzip.compress),
    "object-npy": ("weights.npy", _object_array),
}


@pytest.mark.parametrize("prefix", _UNHEADED_PREFIXES.values(), ids=_UNHEADED_PREFIXES.keys())
@pytest.mark.parametrize("file", _NAMED_FILES.values(), ids=_NAMED_FILES.keys())
def test_a_file_named_as_a_pickle_says_it_uses_an_extension_code_without_a_modern_header(
    tmp_path: Path, file: tuple[str, _Wrap], prefix: bytes
) -> None:
    name, build = file

    findings, ctx = _run(tmp_path, name, build(_unheaded(prefix)))

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("pytorch_model.bin", _unheaded(b"\x80\x01")),
        ("model.sav", gzip.compress(_unheaded(b"\x80\x00"))),
        ("bundle.zip", _zip({"weights.bin": _unheaded(b"\x80\x01")})),
        ("bundle.zip", _zip({"README": b"text", "blob": _unheaded(b"\x80\x01")})),
        ("bundle.zip", _zip({"README": b"text", "blob": _unheaded(b"")})),
        ("bundle.tar", _tar({"model.bin": _unheaded(b"\x80\x00")})),
    ],
    ids=[
        "bin",
        "compressed-sav",
        "zip-sniffed-member",
        "zip-unnamed-member",
        "zip-unnamed-member-without-proto",
        "tar-sniffed-member",
    ],
)
def test_a_sniffed_file_that_opens_with_any_proto_opcode_is_a_pickle_for_an_extension_code(
    tmp_path: Path, name: str, content: bytes
) -> None:
    findings, ctx = _run(tmp_path, name, content)

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("pytorch_model.bin", _NO_STOP),
        ("model.sav", gzip.compress(_NO_STOP)),
        ("bundle.zip", _zip({"weights.bin": _NO_STOP})),
        ("bundle.zip", _zip({"README": b"text", "blob.txt": _unheaded(b"")})),
        ("bundle.tar", _tar({"model.bin": _NO_STOP})),
        (
            "model.pt",
            _zip({"archive/data.pkl": pickle.dumps({}, protocol=2), "archive/extra": b"\x82\x01."}),
        ),
        (
            "model.pt",
            _zip(
                {"archive/data.pkl": pickle.dumps({}, protocol=2), "archive/data/0": b"\x82\x01."}
            ),
        ),
        (
            "model.pt",
            _zip(
                {
                    "archive/data.pkl": pickle.dumps({}, protocol=2),
                    "archive/data/0": _stream(_EXTENSION_CODES["EXT1"]),
                }
            ),
        ),
        (
            "weights.npy",
            _array(_NPY_FLOATS, b"\x82\x01\x00\x00"),
        ),
    ],
    ids=[
        "bin",
        "compressed-sav",
        "zip-sniffed-member",
        "zip-text-member",
        "tar-sniffed-member",
        "checkpoint-extra-member",
        "tensor-storage",
        "tensor-storage-with-a-proto-opcode",
        "numeric-npy",
    ],
)
def test_bytes_read_as_no_pickle_stay_quiet_when_they_start_with_an_extension_opcode(
    tmp_path: Path, name: str, content: bytes
) -> None:
    findings, ctx = _run(tmp_path, name, content)

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize("code", [b"\x82\x00", b"\x84\xff\xff\xff\xff"], ids=["zero", "negative"])
def test_a_pickle_member_refused_for_a_code_no_registry_holds_stays_quiet(
    tmp_path: Path, code: bytes
) -> None:
    findings, ctx = _run(tmp_path, "model.pt", _zip({"archive/data.pkl": code + b"."}))

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize("layout", ["storages", "tensors"])
def test_a_legacy_member_whose_later_pickle_uses_an_extension_code_is_unscanned(
    tmp_path: Path, layout: str
) -> None:
    # Torch reads the pickle after the count where `pickle.load` would stop, so only a
    # walk in torch's order reaches the headerless extension code.
    member = pickle.dumps(1, protocol=2) + b"\x82\x01."

    findings, ctx = _run(tmp_path, "checkpoint.tar", _tar({"pickle": b"N.", layout: member}))

    assert findings == [
        (
            _UNSCANNED,
            "tar member is a pickle that names a callable by an extension-registry code "
            f"this scanner cannot resolve ({layout})",
        )
    ]
    assert _unread(ctx) == [str(tmp_path / "checkpoint.tar")]


def test_an_extension_code_after_an_embedded_pickle_is_read_as_part_of_the_pickle(
    tmp_path: Path,
) -> None:
    # The STOP leaves an object below it, so a loader reads on past it as joblib does.
    findings, ctx = _run(tmp_path, "model.joblib", b"NN.\x82\x01.")

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / "model.joblib")]


_SNIFFED_NAMES = ("model.p", "model.sav", "w2v.model", "pytorch_model.bin")


@pytest.mark.parametrize(
    "stream", [b"\x82\x01.", b"(l\x82\x01a.", _unheaded(b"")], ids=["bare", "list", "call"]
)
@pytest.mark.parametrize("name", _SNIFFED_NAMES)
def test_a_sniffed_file_that_reaches_a_clean_stop_past_an_extension_code_is_unscanned(
    tmp_path: Path, name: str, stream: bytes
) -> None:
    """`pickle.load` reads these names whatever their first byte is."""
    findings, ctx = _run(tmp_path, name, stream)

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("bundle.zip", _zip({"weights.bin": b"(l\x82\x01a."})),
        ("bundle.tar", _tar({"model.bin": b"\x82\x01."})),
        ("model.sav", gzip.compress(b"\x82\x01.")),
    ],
    ids=["zip-member", "tar-member", "compressed"],
)
def test_a_sniffed_member_that_reaches_a_clean_stop_past_an_extension_code_is_unscanned(
    tmp_path: Path, name: str, content: bytes
) -> None:
    findings, ctx = _run(tmp_path, name, content)

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / name)]


def test_a_sniffed_stream_read_past_an_extension_code_counts_at_stop_or_at_a_real_import(
    tmp_path: Path,
) -> None:
    (tmp_path / "broken").mkdir()
    (tmp_path / "whole").mkdir()

    (tmp_path / "called").mkdir()
    (tmp_path / "data").mkdir()

    broken, _ctx = _run(tmp_path / "broken", "model.p", b"\x82\x01cos\nsystem\n\x00")
    whole, _ctx = _run(tmp_path / "whole", "model.p", b"\x82\x01\x85cos\nsystem\n0.")
    called, _ctx = _run(tmp_path / "called", "model.p", b"\x82\x01cos\nsystem\n(S'id'\ntR\xff")
    data, data_ctx = _run(tmp_path / "data", "model.p", b"\x82\x01I1\n\xff")

    critical = "Dangerous pickle opcode (arbitrary code on load)"
    assert [title for title, _summary in broken] == [critical, _UNSCANNED]
    assert [title for title, _summary in whole] == [critical, _UNSCANNED]
    assert [title for title, _summary in called] == [critical, _UNSCANNED]
    assert data == []
    assert _unread(data_ctx) == []


_CALLED = {
    "reduce": b"\x82\x01X\x02\x00\x00\x00id\x85R\xff\xff",
    "reduce-through-the-memo": b"\x82\x01q\x000h\x00)R\xff",
    "duplicated": b"\x82\x012)R\xff",
    "newobj": b"\x82\x01)\x81\xff",
    "newobj-ex": b"\x82\x01)}\x92\xff",
    "obj": b"(\x82\x01o\xff",
}


@pytest.mark.parametrize("stream", _CALLED.values(), ids=_CALLED.keys())
@pytest.mark.parametrize("name", _SNIFFED_NAMES)
def test_a_sniffed_stream_that_calls_what_an_extension_code_named_is_unscanned(
    tmp_path: Path, name: str, stream: bytes
) -> None:
    """`pickle.load` calls the registered callable before the bytes after it break the load."""
    findings, ctx = _run(tmp_path, name, stream)

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / name)]


_NOT_CALLED = {
    "an-argument": b"cbuiltins\nlist\n\x82\x01\x85R\xff",
    "built-on": b"\x82\x01}b\xff",
    "never-used": b"\x82\x01N\xff",
}


@pytest.mark.parametrize("stream", _NOT_CALLED.values(), ids=_NOT_CALLED.keys())
def test_a_sniffed_stream_that_never_calls_what_an_extension_code_named_stays_quiet(
    tmp_path: Path, stream: bytes
) -> None:
    findings, ctx = _run(tmp_path, "model.p", stream)

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize("later", [{}, {"z.pkl": b"\x80\x02N."}], ids=["alone", "before-another"])
def test_a_sniffed_member_that_outlasts_the_archive_bound_past_an_extension_code_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, later: dict[str, bytes]
) -> None:
    """Opcodes past the code that outlast the bound may hide what shows the code was real."""
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 2000)
    member = b"\x82\x01" + b"N0" * 3000 + b"cos\nsystem\n."
    archive = _zip({"weights.bin": member, **later}, zipfile.ZIP_DEFLATED)

    findings, ctx = _run(tmp_path, "bundle.zip", archive)

    assert findings == [
        (
            _UNSCANNED,
            f"zip members hold more than {2000 + len(archive)} pickle opcodes, the bound for "
            "an archive of this size; weights.bin and the members after it not scanned",
        )
    ]
    assert _unread(ctx) == [str(tmp_path / "bundle.zip")]


def test_a_sniffed_file_whose_import_lies_past_its_first_bytes_is_read_on_past_a_code(
    tmp_path: Path,
) -> None:
    """The bytes read to sniff a file can end before the import that shows a pickle."""
    filler = b"N0" * (pickle_opcode._BIN_PROBE_BYTES // 2)
    content = b"\x82\x01" + filler + b"cos\nsystem\n."

    findings, ctx = _run(tmp_path, "weights.bin", content)

    critical = "Dangerous pickle opcode (arbitrary code on load)"
    assert [title for title, _summary in findings] == [critical, _UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / "weights.bin")]


_HIDDEN_PAST_A_CODE = {
    "crossed-frame": b"\x82\x010\x95" + (2).to_bytes(8, "little") + b"cos\nsystem\n(Vid\ntR.",
    "hidden-operands": b"\x82\x01N\x93.",
}


_READ_BY_CONTENT: dict[str, tuple[str, _Wrap]] = {
    "bin": ("weights.bin", lambda stream: stream),
    "dat": ("weights.dat", lambda stream: stream),
    "no-suffix": ("weights", lambda stream: stream),
    "zip-member": ("bundle.zip", lambda stream: _zip({"weights.bin": stream})),
}


@pytest.mark.parametrize("stream", _HIDDEN_PAST_A_CODE.values(), ids=_HIDDEN_PAST_A_CODE)
@pytest.mark.parametrize(("name", "wrap"), _READ_BY_CONTENT.values(), ids=_READ_BY_CONTENT)
def test_a_sniffed_stream_that_hides_what_follows_an_extension_code_is_unscanned(
    tmp_path: Path, name: str, wrap: _Wrap, stream: bytes
) -> None:
    """A frame the stream crosses, or an import whose operands it hides, past the code."""
    findings, ctx = _run(tmp_path, name, wrap(stream))

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / name)]


@pytest.mark.parametrize(("name", "wrap"), _READ_BY_CONTENT.values(), ids=_READ_BY_CONTENT)
def test_a_sniffed_stream_whose_import_after_an_extension_code_lacks_operands_stays_data(
    tmp_path: Path, name: str, wrap: _Wrap
) -> None:
    """Random bytes end this way, and an unpickler refuses the stream there."""
    findings, ctx = _run(tmp_path, name, wrap(b"\x82\x01\x93" + bytes(range(256))))

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize("seed", range(64))
def test_tensor_values_in_a_sniffed_file_stay_quiet(tmp_path: Path, seed: int) -> None:
    values = [math.sin(seed * 7919 + n * n) * (1 + n % 5) for n in range(1024)]
    content = struct.pack(f"<{len(values)}f", *values)
    if seed % 2:
        content = struct.pack(f"<{len(values)}e", *values)

    findings, ctx = _run(tmp_path, "pytorch_model.bin", content)

    assert findings == []
    assert _unread(ctx) == []


def test_an_extension_code_outranks_a_read_that_ran_out_beside_it(tmp_path: Path) -> None:
    """A frame's STOP starts two reads: one hits an extension code, the other runs out."""
    later = b"\x80\x02\x82\x01."
    content = _framed(b"N." + later) + b"\x80\x02("

    findings, ctx = _run(tmp_path, "model.pkl", content)

    assert findings == [(_UNSCANNED, _RAW_EXTENSION)]
    assert _unread(ctx) == [str(tmp_path / "model.pkl")]


def test_a_member_named_as_a_pickle_only_by_its_unicode_path_is_read_as_one(
    tmp_path: Path,
) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("blob")
        unicode_path = b"model.pkl"
        info.extra = (
            struct.pack("<HH", 0x7075, 5 + len(unicode_path))
            + struct.pack("<BL", 1, zlib.crc32(b"blob"))
            + unicode_path
        )
        archive.writestr(info, b"\x82\x01.")

    findings, ctx = _run(tmp_path, "bundle.zip", buffer.getvalue())

    assert findings == [
        (
            _UNSCANNED,
            "zip member is a pickle that names a callable by an extension-registry code "
            f"this scanner cannot resolve ({name})",
        )
        for name in ("blob", "model.pkl")
    ]
    assert _unread(ctx) == [str(tmp_path / "bundle.zip")] * 2


@pytest.mark.parametrize("header", [b"\x80\x00", b"\x80\x01"], ids=["protocol-0", "protocol-1"])
def test_a_proto_opcode_of_any_protocol_makes_an_unnamed_member_a_pickle(
    tmp_path: Path, header: bytes
) -> None:
    """The stream never reaches a STOP, so only its PROTO opcode says it is a pickle."""
    content = _zip(
        {"archive/data.pkl": pickle.dumps({}, protocol=2), "archive/extra": header + _NO_STOP}
    )

    findings, ctx = _run(tmp_path, "model.pt", content)

    assert [title for title, _summary in findings] == [_UNSCANNED]
    assert _unread(ctx) == [str(tmp_path / "model.pt")]
