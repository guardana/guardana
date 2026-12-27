import gzip
import io
import json
import os
import struct
import warnings
import zipfile
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import IO, BinaryIO, Literal

import pytest
from _zip_entries import write_entry
from guardana.core.formats import content, hdf5
from guardana.core.formats.content import HEAD_MAX_BYTES
from guardana.core.report import ShortfallKind
from guardana.core.rule import RuleContext
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _other_formats, _reading, keras_lambda
from guardana.rules.supply_chain._reading import MAX_SCAN_BYTES
from guardana.rules.supply_chain.keras_lambda import KerasLambdaRule
from guardana.rules.supply_chain.model_format import ModelFormatRule
from hypothesis import given, settings
from hypothesis import strategies as st


def _write_keras(path: Path, config: Mapping[str, object]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        write_entry(zf, "config.json", json.dumps(config))
        write_entry(zf, "metadata.json", json.dumps({"keras_version": "3.0.0"}))


def _findings(tmp_path: Path) -> list[tuple[str, str]]:
    rule = KerasLambdaRule()
    return [
        (f.severity.name, f.evidence.summary)
        for f in rule.run(ArtifactTarget(tmp_path), RuleContext())
    ]


def _unread(root: Path) -> list[str]:
    """The files the rule names as unread components when run over `root`."""
    ctx = RuleContext()
    list(KerasLambdaRule().run(ArtifactTarget(root), ctx))
    return [
        gap.name
        for gap in ctx.shortfalls()
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
        and gap.detail.startswith("guardana.supply_chain.keras_lambda could not read it: ")
    ]


def test_flags_lambda_layer_in_keras(tmp_path: Path) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {
            "class_name": "Sequential",
            "config": {
                "layers": [
                    {"class_name": "Dense", "config": {"units": 8}},
                    {"class_name": "Lambda", "config": {"function": "some_fn"}},
                ]
            },
        },
    )
    findings = _findings(tmp_path)
    assert len(findings) == 1
    assert findings[0][0] == "HIGH"
    assert "Lambda" in findings[0][1]


def test_escalates_lambda_referencing_a_dangerous_module(tmp_path: Path) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {
            "class_name": "Sequential",
            "config": {
                "layers": [
                    {
                        "class_name": "Lambda",
                        "config": {"function": {"code": "lambda x: __import__('os').system('id')"}},
                    }
                ]
            },
        },
    )
    findings = _findings(tmp_path)
    assert len(findings) == 1
    assert findings[0][0] == "HIGH"
    assert "os" in findings[0][1]


def test_no_lambda_no_finding(tmp_path: Path) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Sequential", "config": {"layers": [{"class_name": "Dense"}]}},
    )
    assert _findings(tmp_path) == []


def test_h5_without_marker_is_clean(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(b"\x89HDF\r\n\x1a\n" + b'{"class_name": "Dense"}' + b"\x00")
    assert _findings(tmp_path) == []


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"\x89HDF\r\n" + b'{"class_name": "Dense"}', id="a cut signature"),
        pytest.param(b"", id="an empty file"),
    ],
)
@pytest.mark.parametrize("name", ["model.h5", "model.hdf5", "model.H5"])
def test_an_hdf5_name_without_the_signature_is_not_cleared(
    tmp_path: Path, name: str, content: bytes
) -> None:
    (tmp_path / name).write_bytes(content)

    findings = _findings(tmp_path)

    assert findings == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._NOT_HDF5}")
    ]
    assert _unread(tmp_path) == [str(tmp_path / name)]


@pytest.mark.parametrize(
    ("content", "head"),
    [
        pytest.param(b"cos\nsystem\n(S'echo x'\ntR.", keras_lambda._LOADER_HEAD, id="protocol 0"),
        pytest.param(b"\x80\x02N.", keras_lambda._PICKLE_HEAD, id="PROTO"),
    ],
)
def test_a_pickle_named_as_hdf5_is_reported_as_neither_hdf5_nor_cleared(
    tmp_path: Path, content: bytes, head: str
) -> None:
    (tmp_path / "model.h5").write_bytes(content)

    assert _findings(tmp_path) == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._NOT_HDF5}"),
        ("LOW", f"Keras model not scanned for Lambda layers: {head}"),
    ]


def test_a_lambda_in_an_hdf5_name_without_the_signature_is_still_found(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(b'{"class_name": "Lambda", "config": {}}')

    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]
    assert _unread(tmp_path) == []


_SIGNATURE = b"\x89HDF\r\n\x1a\n"
_PROTO_PICKLE = b"\x80\x02cos\nsystem\nq\x00X\x06\x00\x00\x00echo xq\x01\x85q\x02Rq\x03."


def _behind_a_userblock(head: bytes, size: int, body: bytes = b'{"class_name": "Dense"}') -> bytes:
    return head + b"\x00" * (size - len(head)) + _SIGNATURE + body


@pytest.mark.parametrize("size", [512, 1024])
@pytest.mark.parametrize("name", ["model.h5", "model.hdf5"])
def test_an_hdf5_file_behind_a_userblock_is_clean(tmp_path: Path, name: str, size: int) -> None:
    (tmp_path / name).write_bytes(_behind_a_userblock(b"", size))

    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


@pytest.mark.parametrize(
    "head",
    [
        pytest.param(_PROTO_PICKLE, id="protocol 2"),
        pytest.param(b"\x80\x00N.", id="protocol 0 with a PROTO opcode"),
    ],
)
@pytest.mark.parametrize(
    "name", ["model.h5", "model.hdf5", "model.H5", "model.weights", "model.tf"]
)
def test_a_pickle_in_the_userblock_is_not_cleared(tmp_path: Path, name: str, head: bytes) -> None:
    # The userblock is any bytes before the signature, and `pickle.load` runs the
    # stream there and stops before it reaches the HDF5 data.
    (tmp_path / name).write_bytes(_behind_a_userblock(head, 512))

    findings = _findings(tmp_path)

    assert findings == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._PICKLE_HEAD}")
    ]
    assert _unread(tmp_path) == [str(tmp_path / name)]


_PROTO0_PICKLE = b"cos\nsystem\n(S'echo x'\ntR."
_PAST_A_FRAME = (
    b"\x95" + struct.pack("<Q", 3) + b"NX\x05" + struct.pack("<I", 1) + b"a0" + _PROTO0_PICKLE
)
"""A frame that ends inside a string's length, which some unpicklers read from behind it."""
_HEADS_LOADERS_READ = [
    pytest.param(_PROTO0_PICKLE, id="protocol 0 without PROTO"),
    pytest.param(b"(S'echo x'\nios\nsystem\n.", id="protocol 0 INST"),
    pytest.param(
        b"cos\nsystem\nq\x00(X\x06\x00\x00\x00echo xq\x01tq\x02Rq\x03.",
        id="protocol 1 without PROTO",
    ),
    pytest.param(
        b"\x8c\x02os\x8c\x06system\x93\x8c\x06echo x\x85R.", id="STACK_GLOBAL without PROTO"
    ),
    pytest.param(gzip.compress(_PROTO0_PICKLE), id="a gzip pickle"),
    pytest.param(b"\x93NUMPY\x01\x00", id="an NPY array"),
    pytest.param(b"PK\x03\x04", id="a zip"),
    pytest.param(_PAST_A_FRAME, id="a pickle that reads on past a frame"),
    pytest.param(b"N." + _PROTO0_PICKLE, id="a pickle behind a harmless one"),
]


@pytest.mark.parametrize("head", _HEADS_LOADERS_READ)
@pytest.mark.parametrize(
    "name", ["model.h5", "model.hdf5", "model.HDF", "model.weights", "model.tf"]
)
def test_a_userblock_a_loader_reads_by_content_is_not_cleared(
    tmp_path: Path, name: str, head: bytes
) -> None:
    # `pickle.load` runs a stream with no `PROTO` opcode as readily as one with it, and
    # joblib, numpy and torch read an archive, array or compressed pickle from byte 0.
    (tmp_path / name).write_bytes(_behind_a_userblock(head, 512))

    findings = _findings(tmp_path)

    assert findings == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._LOADER_HEAD}")
    ]
    assert _unread(tmp_path) == [str(tmp_path / name)]


@pytest.mark.parametrize(
    "head",
    [
        pytest.param(b"# written by a lab script\nrun = 42\n", id="a text note"),
        pytest.param(b"created by lab\nversion 2\n", id="text a GLOBAL opcode starts"),
        pytest.param(b"(c) 2026 Lab\nAll rights reserved\n", id="text a MARK opcode starts"),
        pytest.param(b"identifier 7\nrun two\n", id="text an INST opcode starts"),
        pytest.param(b"I1\n.", id="a pickle that imports nothing"),
        pytest.param(b"(" * 400, id="marks that end at the signature"),
    ],
)
def test_a_userblock_no_loader_runs_is_clean(tmp_path: Path, head: bytes) -> None:
    (tmp_path / "model.h5").write_bytes(_behind_a_userblock(head, 512))

    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


@pytest.mark.parametrize(
    ("head", "reason"),
    [
        pytest.param(_PROTO_PICKLE, keras_lambda._PICKLE_HEAD, id="PROTO"),
        pytest.param(_PROTO0_PICKLE, keras_lambda._LOADER_HEAD, id="protocol 0"),
        pytest.param(
            b"\x8c\x02os\x8c\x06system\x93\x8c\x06echo x\x85R.",
            keras_lambda._LOADER_HEAD,
            id="STACK_GLOBAL without PROTO",
        ),
        pytest.param(_PAST_A_FRAME, keras_lambda._LOADER_HEAD, id="past a frame"),
    ],
)
@pytest.mark.parametrize("name", ["model.weights", "model.tf", "model.hdf", "model.WEIGHTS"])
def test_a_pickle_under_an_hdf5_name_no_other_rule_reads_is_not_cleared(
    tmp_path: Path, name: str, head: bytes, reason: str
) -> None:
    # Without the HDF5 signature these names are no HDF5 file, and `pickle_opcode` reads
    # only `.bin`, `.model` and suffixless files by content, so this rule must not pass them.
    (tmp_path / name).write_bytes(head)

    assert _findings(tmp_path) == [("LOW", f"Keras model not scanned for Lambda layers: {reason}")]
    assert _unread(tmp_path) == [str(tmp_path / name)]


@pytest.mark.parametrize("name", ["model.weights", "model.bin", "model.model"])
def test_a_file_under_a_sniffed_name_with_neither_signature_nor_loader_head_is_left_alone(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(b"\x00\x00\x00\x00\x02\x00\x00\x00" + b"\x01" * 64)

    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


@pytest.mark.parametrize("name", ["model.bin", "model.model"])
def test_a_pickle_under_a_name_pickle_opcode_reads_is_left_to_it(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_PROTO0_PICKLE)

    assert _findings(tmp_path) == []


def test_the_head_judged_is_bounded_whatever_the_file_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    judged: list[int] = []
    real = content.loader_reads

    def counting(head: bytes, *, cut: bool) -> bool | None:
        judged.append(len(head))
        return real(head, cut=cut)

    monkeypatch.setattr(_other_formats, "loader_reads", counting)
    big = b"(" * (4 * HEAD_MAX_BYTES)
    (tmp_path / "model.h5").write_bytes(_behind_a_userblock(big, len(big)))
    (tmp_path / "model.weights").write_bytes(big)

    _findings(tmp_path)

    assert len(judged) == 2
    assert max(judged) <= HEAD_MAX_BYTES


@pytest.mark.parametrize("packed", [False, True], ids=["plain", "gzip"])
def test_a_userblock_still_a_pickle_where_the_judged_bytes_end_is_not_cleared(
    tmp_path: Path, packed: bool
) -> None:
    size = 2 * HEAD_MAX_BYTES
    marks = b"(" * size
    (tmp_path / "model.h5").write_bytes(
        _behind_a_userblock(gzip.compress(marks + _PROTO0_PICKLE) if packed else marks, size)
    )

    assert _findings(tmp_path) == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._LOADER_HEAD}")
    ]


@pytest.mark.parametrize(
    "head",
    [pytest.param(_PROTO_PICKLE, id="protocol 2"), pytest.param(_PROTO0_PICKLE, id="protocol 0")],
)
@pytest.mark.parametrize("name", ["model.bin", "model.model", "model"])
def test_a_pickle_in_the_userblock_is_left_to_the_rule_that_reads_it(
    tmp_path: Path, name: str, head: bytes
) -> None:
    (tmp_path / name).write_bytes(_behind_a_userblock(head, 512))

    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


@pytest.mark.parametrize(
    ("head", "reason"),
    [
        pytest.param(_PROTO_PICKLE, keras_lambda._PICKLE_HEAD, id="protocol 2"),
        pytest.param(b"cos\nsystem\n(S'echo x'\ntR.", keras_lambda._LOADER_HEAD, id="protocol 0"),
    ],
)
def test_a_lambda_behind_a_pickle_userblock_is_found_beside_the_unread_pickle(
    tmp_path: Path, head: bytes, reason: str
) -> None:
    # A waiver of the Lambda finding must not hide the stream `pickle.load` runs first,
    # so the unread head is its own finding, not a fallback the Lambda replaces.
    body = b'{"class_name": "Lambda", "config": {}}'
    (tmp_path / "model.h5").write_bytes(_behind_a_userblock(head, 512, body))

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["HIGH", "LOW"]
    assert findings[1] == ("LOW", f"Keras model not scanned for Lambda layers: {reason}")
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        pytest.param(0, keras_lambda._NOT_HDF5, id="read whole"),
        pytest.param(1, keras_lambda._PARTLY_READ, id="one byte past the bound"),
    ],
)
def test_the_signature_check_needs_the_whole_file(tmp_path: Path, extra: int, reason: str) -> None:
    (tmp_path / "model.h5").write_bytes(b"\x00" * (keras_lambda._MAX_CONFIG_BYTES + extra))

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["LOW"]
    assert reason in findings[0][1]


def _verdicts(tmp_path: Path) -> list[object]:
    rule = KerasLambdaRule()
    return [f.verdict for f in rule.run(ArtifactTarget(tmp_path), RuleContext())]


def test_h5_lambda_is_a_firm_finding_not_a_lead(tmp_path: Path) -> None:
    # CVE-2025-9905: load_model silently ignores safe_mode for .h5, so a Lambda
    # in a legacy file *will* execute. The strict class marker is deterministic
    # evidence that one is declared — there is nothing probabilistic left to hedge.
    blob = b"\x89HDF\r\n\x1a\n" + b'...{"class_name": "Lambda", "config": {}}...' + b"\x00\x00"
    (tmp_path / "model.h5").write_bytes(blob)
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert _verdicts(tmp_path) == [None]


def test_a_layer_merely_named_lambda_is_not_a_lambda_layer(tmp_path: Path) -> None:
    # The old loose marker matched the bare word, so a Dense layer a user happened
    # to name "Lambda" was reported as arbitrary code execution.
    blob = b"\x89HDF\r\n\x1a\n" + b'{"class_name": "Dense", "name": "Lambda"}' + b"\x00"
    (tmp_path / "model.h5").write_bytes(blob)
    assert _findings(tmp_path) == []


def test_a_keras_file_that_is_not_an_archive_still_gets_scanned(tmp_path: Path) -> None:
    # Real .keras files are zip archives; a plain-JSON one is malformed. Falling
    # back to the byte marker keeps a payload in a malformed archive visible, and the
    # archive that was not read stays reported beside it, where a waiver cannot reach.
    (tmp_path / "model.keras").write_bytes(b'{"class_name": "Lambda", "config": {}}')
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH", "LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_an_unreadable_keras_archive_is_reported_as_unscanned(tmp_path: Path) -> None:
    (tmp_path / "model.keras").write_bytes(b"not a zip file at all")
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "not scanned" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def _zstd_member_zip(name: str, content: bytes) -> bytes:
    """A zip whose one member is zstd-compressed (method 93); `content` is 256 to 65,791 bytes."""
    header = b"\x28\xb5\x2f\xfd\x60" + (len(content) - 256).to_bytes(2, "little")
    data = header + (1 | len(content) << 3).to_bytes(3, "little") + content
    raw, crc, sizes = name.encode(), zlib.crc32(content), (len(data), len(content))
    local = struct.pack("<4s5H3L2H", b"PK\x03\x04", 63, 0, 93, 0, 0x21, crc, *sizes, len(raw), 0)
    zeros = (0,) * 6
    central = struct.pack(
        "<4s6H3L5H2L", b"PK\x01\x02", 63, 63, 0, 93, 0, 0x21, crc, *sizes, len(raw), *zeros
    )
    entries = local + raw + data
    directory = central + raw
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(directory), len(entries), 0)
    return entries + directory + end


def test_a_zstd_compressed_config_is_unscanned_on_every_python(tmp_path: Path) -> None:
    """Read on Python 3.14 and not before, it would make the verdict the runner's."""
    config = json.dumps({"class_name": "Sequential", "config": {"layers": []}}).ljust(300)
    (tmp_path / "model.keras").write_bytes(_zstd_member_zip("config.json", config.encode()))

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
def test_a_config_compressed_in_a_form_keras_never_writes_is_unscanned_unopened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: int
) -> None:
    """`zipfile` inflates bzip2 and LZMA without a bound, so a small entry can exhaust memory."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as zf:
        write_entry(zf, "config.json", json.dumps({"class_name": "Sequential", "config": {}}))
    (tmp_path / "model.keras").write_bytes(buffer.getvalue())
    opened: list[str] = []
    real_open = zipfile.ZipFile.open

    def recording_open(
        self: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        mode: Literal["r", "w"] = "r",
        pwd: bytes | None = None,
        *,
        force_zip64: bool = False,
    ) -> IO[bytes]:
        opened.append(name.filename if isinstance(name, zipfile.ZipInfo) else name)
        return real_open(self, name, mode, pwd, force_zip64=force_zip64)

    monkeypatch.setattr(zipfile.ZipFile, "open", recording_open)

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]
    assert "config.json" not in opened


def _keras_archive(config: Mapping[str, object]) -> bytes:
    """The bytes of a `.keras` archive holding `config` and its metadata."""
    path_free = io.BytesIO()
    with zipfile.ZipFile(path_free, "w") as zf:
        write_entry(zf, "config.json", json.dumps(config))
        write_entry(zf, "metadata.json", json.dumps({"keras_version": "3.0.0"}))
    return path_free.getvalue()


_PLAIN_CONFIG = {"class_name": "Sequential", "config": {"layers": []}}
_LAMBDA_CONFIG = {"class_name": "Sequential", "config": {"layers": [{"class_name": "Lambda"}]}}


@pytest.mark.parametrize(
    ("head", "reason"),
    [
        pytest.param(_PROTO_PICKLE, keras_lambda._PICKLE_HEAD, id="protocol 2"),
        pytest.param(_PROTO0_PICKLE, keras_lambda._LOADER_HEAD, id="protocol 0"),
        pytest.param(_PAST_A_FRAME, keras_lambda._LOADER_HEAD, id="past a frame"),
        pytest.param(b"cmy-mod\nrun\n)R.", keras_lambda._LOADER_HEAD, id="an odd module name"),
    ],
)
def test_a_keras_archive_behind_a_pickle_is_reported_unread(
    tmp_path: Path, head: bytes, reason: str
) -> None:
    """`zipfile` reads the clean config from the archive's end; a pickle loader runs the head."""
    (tmp_path / "model.keras").write_bytes(head + _keras_archive(_PLAIN_CONFIG))

    assert _findings(tmp_path) == [("LOW", f"Keras model not scanned for Lambda layers: {reason}")]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_lambda_behind_a_pickle_head_is_found_beside_the_unread_head(tmp_path: Path) -> None:
    # A waiver of the Lambda finding must not hide the stream a pickle loader runs first.
    (tmp_path / "model.keras").write_bytes(_PROTO_PICKLE + _keras_archive(_LAMBDA_CONFIG))

    assert [severity for severity, _ in _findings(tmp_path)] == ["LOW", "HIGH"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_bytes_no_loader_reads_in_front_of_a_keras_archive_leave_it_judged(tmp_path: Path) -> None:
    (tmp_path / "model.keras").write_bytes(bytes(512) + _keras_archive(_PLAIN_CONFIG))

    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


def test_each_keras_is_opened_once_for_its_head_and_its_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []
    reads: list[int] = []
    real_open = _reading.open_regular
    real_read = _reading.read_bytes_bounded

    def counting_open(path: Path) -> io.FileIO:
        opened.append(path.name)
        return real_open(path)

    def counting_read(path: Path, limit: int = MAX_SCAN_BYTES) -> tuple[bytes, bool] | None:
        reads.append(limit)
        return real_read(path, limit)

    monkeypatch.setattr(keras_lambda, "open_regular", counting_open)
    monkeypatch.setattr(keras_lambda, "read_bytes_bounded", counting_read)
    files = 50
    for index in range(files):
        (tmp_path / f"model{index}.keras").write_bytes(_keras_archive(_PLAIN_CONFIG))

    assert _findings(tmp_path) == []
    assert sorted(opened) == sorted(f"model{index}.keras" for index in range(files))
    assert reads == []


def test_a_marker_in_an_unread_keras_config_does_not_hide_that_it_was_not_read(
    tmp_path: Path,
) -> None:
    """The zstd frame stores the config verbatim, so its bytes show the Lambda marker."""
    config = json.dumps(_LAMBDA_CONFIG).ljust(300)
    (tmp_path / "model.keras").write_bytes(_zstd_member_zip("config.json", config.encode()))

    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH", "LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_marker_in_an_unreadable_directory_config_does_not_hide_that_it_was_not_read(
    tmp_path: Path,
) -> None:
    (tmp_path / "config.json").write_text('{"class_name": "Lambda", "config": {', encoding="utf-8")
    (tmp_path / "model.weights.h5").write_bytes(b"\x89HDF\r\n\x1a\n" + bytes(64))

    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH", "LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "config.json")]


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs a file its owner cannot open"
)
@pytest.mark.parametrize("name", ["model.hdf", "model.weights", "model.tf"])
def test_a_file_named_as_hdf5_that_cannot_be_opened_is_reported_unread(
    tmp_path: Path, name: str
) -> None:
    path = tmp_path / name
    path.write_bytes(_PROTO0_PICKLE)
    path.chmod(0)
    try:
        findings = _findings(tmp_path)
        unread = _unread(tmp_path)
    finally:
        path.chmod(0o600)

    assert findings == [
        ("LOW", "Keras model not scanned for Lambda layers: file could not be read")
    ]
    assert unread == [str(path)]


def test_model_format_no_longer_reports_on_keras_or_h5(tmp_path: Path) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Sequential", "config": {"layers": [{"class_name": "Lambda"}]}},
    )
    (tmp_path / "model.h5").write_bytes(b'{"class_name": "Lambda"}')
    assert list(ModelFormatRule().run(ArtifactTarget(tmp_path), RuleContext())) == []


def test_a_file_larger_than_the_scan_bound_is_not_cleared(tmp_path: Path) -> None:
    # The config attribute of a multi-GB HDF5 model may sit past the read bound.
    # Reporting "no Lambda" after reading a prefix would be clearing a file we
    # never finished looking at.
    (tmp_path / "big.h5").write_bytes(b"\x89HDF\r\n\x1a\n" + b"\x00" * (16 * 1024 * 1024))
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "first" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "big.h5")]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
@pytest.mark.parametrize("name", ["model.hdf", "model.weights", "model.tf"])
def test_a_file_named_as_hdf5_that_is_no_regular_file_is_reported_unread(
    tmp_path: Path, name: str
) -> None:
    os.mkfifo(tmp_path / name)

    assert _findings(tmp_path) == [
        ("LOW", "Keras model not scanned for Lambda layers: file could not be read")
    ]
    assert _unread(tmp_path) == [str(tmp_path / name)]


def test_a_marker_in_a_config_too_deep_to_walk_does_not_hide_that_it_was_not_walked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The archive stores its config uncompressed, so the file's bytes show the marker."""

    def too_deep(_config: object) -> list[object]:
        raise RecursionError

    monkeypatch.setattr(keras_lambda, "_iter_lambda_configs", too_deep)
    (tmp_path / "model.keras").write_bytes(_keras_archive(_LAMBDA_CONFIG))

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["HIGH", "LOW"]
    assert findings[1][1].endswith("its model config is nested too deeply to walk")
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
def test_an_unreadable_h5_is_reported_as_unscanned(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "model.h5")
    assert [severity for severity, _ in _findings(tmp_path)] == ["LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
def test_a_keras_file_that_is_not_a_regular_file_is_reported_as_unscanned(
    tmp_path: Path,
) -> None:
    os.mkfifo(tmp_path / "model.keras")
    assert [severity for severity, _ in _findings(tmp_path)] == ["LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


_HDF5_SIGNATURE = b"\x89HDF\r\n\x1a\n"
_BACKSLASH = "\\"


def _escaped(text: str, *, upper: bool = False) -> str:
    """Spell every character of `text` as a JSON unicode escape."""
    digits = "{:04X}" if upper else "{:04x}"
    return "".join(_BACKSLASH + "u" + digits.format(ord(char)) for char in text)


def _hdf5_with_config(config_text: str) -> bytes:
    """An HDF5-like file whose model config attribute is `config_text`, built as bytes."""
    return _HDF5_SIGNATURE + b"\x00" * 64 + config_text.encode() + b"\x00" * 8


def _sequential(*layers: str) -> str:
    return '{"class_name": "Sequential", "config": {"layers": [' + ", ".join(layers) + "]}}"


def _class_names(config_text: str) -> list[str]:
    """Every `class_name` the JSON decoder Keras uses reads out of `config_text`."""
    names: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("class_name"), str):
                names.append(node["class_name"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(json.loads(config_text))
    return names


def test_an_escaped_lambda_class_name_in_h5_is_found(tmp_path: Path) -> None:
    config = _sequential('{"class_name": "' + _escaped("L") + 'ambda", "config": {}}')
    assert "Lambda" in _class_names(config)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]
    assert _unread(tmp_path) == []


def test_an_escaped_class_name_key_in_h5_is_found(tmp_path: Path) -> None:
    config = _sequential('{"' + _escaped("class_name") + '": "Lambda", "config": {}}')
    assert "Lambda" in _class_names(config)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


def test_mixed_escapes_whitespace_and_key_order_in_h5_are_found(tmp_path: Path) -> None:
    key = "cl" + _escaped("a") + "ss" + _escaped("_", upper=True) + "name"
    value = _escaped("La", upper=True) + "mbd" + _escaped("a")
    config = _sequential('{"config": {"name": "fn"}, "' + key + '"\t:\r\n "' + value + '"}')
    assert "Lambda" in _class_names(config)
    (tmp_path / "model.hdf5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


def test_an_escaped_lambda_referencing_a_dangerous_module_is_escalated(tmp_path: Path) -> None:
    code = "lambda x: __import__('" + _escaped("os") + "').system('id')"
    layer = (
        '{"class_name": "' + _escaped("Lambda") + '", '
        '"config": {"function": {"code": "' + code + '"}}}'
    )
    config = _sequential('{"class_name": "Dense", "config": {"units": 8}}', layer)
    assert "Lambda" in _class_names(config)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert "'os'" in findings[0][1]


def test_an_escaped_lambda_in_a_keras_file_that_is_not_an_archive_is_found(
    tmp_path: Path,
) -> None:
    config = '{"' + _escaped("class_name") + '": "' + _escaped("Lambda") + '", "config": {}}'
    assert _class_names(config) == ["Lambda"]
    (tmp_path / "model.keras").write_bytes(config.encode())
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH", "LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


_SPELLINGS = st.sampled_from(("literal", "lower", "upper"))
_JSON_WHITESPACE = st.text(alphabet=" \t\r\n", max_size=3)


def _spell(word: str, choices: list[str]) -> str:
    return "".join(
        char if choice == "literal" else _escaped(char, upper=choice == "upper")
        for char, choice in zip(word, choices, strict=True)
    )


@settings(max_examples=60, deadline=None)
@given(
    key_spelling=st.lists(_SPELLINGS, min_size=10, max_size=10),
    value_spelling=st.lists(_SPELLINGS, min_size=6, max_size=6),
    before=_JSON_WHITESPACE,
    after=_JSON_WHITESPACE,
)
def test_every_spelling_the_decoder_reads_as_a_lambda_layer_is_found(
    tmp_path_factory: pytest.TempPathFactory,
    key_spelling: list[str],
    value_spelling: list[str],
    before: str,
    after: str,
) -> None:
    key = _spell("class_name", key_spelling)
    value = _spell("Lambda", value_spelling)
    pair = f'"{key}"{before}:{after}"{value}"'
    config = _sequential("{" + pair + ', "config": {}}')
    assert "Lambda" in _class_names(config)
    root = tmp_path_factory.mktemp("spelling")
    (root / "model.h5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(root)] == ["HIGH"]


def test_an_honest_h5_model_with_escaped_strings_is_clean(tmp_path: Path) -> None:
    config = _sequential(
        '{"class_name": "Dense", "config": {"name": "dense' + _escaped("_") + '1", "units": 8}}',
        '{"'
        + _escaped("class_name")
        + '": "Dense", "config": {"name": "'
        + _escaped("Lambda")
        + '"}}',
    )
    assert "Lambda" not in _class_names(config)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


def test_an_hdf5_data_file_without_a_model_config_is_clean_and_examined(tmp_path: Path) -> None:
    blob = (
        _HDF5_SIGNATURE
        + bytes(range(256)) * 16
        + b'{"units": "m/s", "label": "'
        + _escaped("Lambda").encode()
        + b'"}'
        + b'"\\'
        + b"{" * 32
        + b"\x00" * 128
    )
    (tmp_path / "readings.h5").write_bytes(blob)
    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


def test_a_lambda_whose_object_does_not_decode_keeps_its_finding(tmp_path: Path) -> None:
    depth = 100_000
    layer = '{"class_name": "' + _escaped("Lambda") + '", "config": ' + "[" * depth + "]" * depth
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(_sequential(layer + "}")))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


def test_many_harmless_lambdas_do_not_hide_a_dangerous_one(tmp_path: Path) -> None:
    harmless = '{"class_name": "Lambda", "config": {"function": "lambda x: x"}}'
    dangerous = (
        '{"class_name": "Lambda", '
        '"config": {"function": {"code": "lambda x: __import__(\'os\').system(\'id\')"}}}'
    )
    config = _sequential(*([harmless] * 100), dangerous)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert "'os'" in findings[0][1]


def test_marker_only_input_searches_each_character_at_most_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    searched = 0
    original = keras_lambda._last_brace

    def counting(text: str, low: int, high: int) -> int:
        nonlocal searched
        searched += high - low
        return original(text, low, high)

    monkeypatch.setattr(keras_lambda, "_last_brace", counting)
    blob = _HDF5_SIGNATURE + b'"class_name":"Lambda"' * 2000
    (tmp_path / "model.h5").write_bytes(blob)
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]
    assert 0 < searched <= len(blob)


def test_unterminated_layers_parse_a_bounded_multiple_of_the_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spent = 0
    original = keras_lambda._decode_from

    def counting(text: str, start: int) -> tuple[object | None, int]:
        nonlocal spent
        layer, charged = original(text, start)
        spent += charged
        return layer, charged

    monkeypatch.setattr(keras_lambda, "_decode_from", counting)
    blob = _HDF5_SIGNATURE + b'{"class_name": "Lambda", "w": [' * 2000
    (tmp_path / "model.h5").write_bytes(blob)
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]
    assert 0 < spent <= 3 * len(blob)


@pytest.mark.parametrize("depth", [2_000, 50_000])
def test_a_keras_config_nested_too_deeply_is_reported_unscanned(tmp_path: Path, depth: int) -> None:
    with zipfile.ZipFile(tmp_path / "model.keras", "w", zipfile.ZIP_DEFLATED) as zf:
        write_entry(zf, "config.json", '{"layers": ' + "[" * depth + "]" * depth + "}")
    assert [severity for severity, _ in _findings(tmp_path)] == ["LOW"]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


_DIRECTORY_LAMBDA = _sequential('{"class_name": "Lambda", "config": {"function": "len"}}')


_EMPTY_ZIP = b"PK\x05\x06" + bytes(18)
_SIBLING_BYTES = {
    "metadata.json": b"{}",
    "model.weights.h5": _HDF5_SIGNATURE,
    "model.weights.npz": _EMPTY_ZIP,
}


@pytest.mark.parametrize("sibling", sorted(_SIBLING_BYTES))
def test_an_unzipped_keras_model_directory_is_read(tmp_path: Path, sibling: str) -> None:
    model = tmp_path / "my_model"
    model.mkdir()
    (model / "config.json").write_text(_DIRECTORY_LAMBDA, encoding="utf-8")
    (model / sibling).write_bytes(_SIBLING_BYTES[sibling])
    rule = KerasLambdaRule()
    ctx = RuleContext()
    findings = list(rule.run(ArtifactTarget(tmp_path), ctx))
    assert [(f.severity.name, f.target_ref) for f in findings] == [
        ("HIGH", str(model / "config.json"))
    ]
    assert str(model / "config.json") in ctx.examined_paths()


def test_a_config_json_outside_a_keras_model_directory_is_not_read(tmp_path: Path) -> None:
    (tmp_path / "config.json").write_text(_DIRECTORY_LAMBDA, encoding="utf-8")
    (tmp_path / "tokenizer.json").write_text("{}", encoding="utf-8")
    other = tmp_path / "app"
    other.mkdir()
    (other / "config.json").write_text("{not json", encoding="utf-8")
    (other / "settings.json").write_text("{}", encoding="utf-8")
    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


def test_an_unreadable_keras_directory_config_is_reported_unscanned(tmp_path: Path) -> None:
    model = tmp_path / "my_model"
    model.mkdir()
    (model / "config.json").write_text("{not json", encoding="utf-8")
    (model / "metadata.json").write_text("{}", encoding="utf-8")
    assert [severity for severity, _ in _findings(tmp_path)] == ["LOW"]
    assert _unread(tmp_path) == [str(model / "config.json")]


_EXPORT_PATHS = ["layers.Lambda", "keras.layers.Lambda", "src.layers.core.lambda_layer.Lambda"]


def _export_path_layer(class_name: str) -> dict[str, object]:
    return {"module": "keras", "class_name": class_name, "config": {"name": "fn"}}


@pytest.mark.parametrize("class_name", _EXPORT_PATHS)
def test_a_lambda_named_by_its_export_path_in_keras_is_found(
    tmp_path: Path, class_name: str
) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Sequential", "config": {"layers": [_export_path_layer(class_name)]}},
    )
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


@pytest.mark.parametrize("class_name", _EXPORT_PATHS)
def test_a_lambda_named_by_its_export_path_in_h5_is_found(tmp_path: Path, class_name: str) -> None:
    config = _sequential(json.dumps(_export_path_layer(class_name)))
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


def test_an_escaped_export_path_in_h5_is_found(tmp_path: Path) -> None:
    value = "layers" + _escaped(".") + _escaped("L") + "ambda"
    config = _sequential('{"module": "keras", "class_name": "' + value + '", "config": {}}')
    assert "layers.Lambda" in _class_names(config)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


@pytest.mark.parametrize("class_name", ["MyLambda", "layers.LambdaLike", "Lambda.layers"])
def test_a_class_merely_containing_lambda_is_not_a_lambda_layer(
    tmp_path: Path, class_name: str
) -> None:
    layer = _export_path_layer(class_name)
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Sequential", "config": {"layers": [layer]}},
    )
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(_sequential(json.dumps(layer))))
    assert _findings(tmp_path) == []


@pytest.mark.parametrize("name", ["model.bin", "model.hdf", "model.weights", "model.tf", "x.model"])
def test_an_hdf5_model_under_another_name_is_read(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_hdf5_with_config(_DIRECTORY_LAMBDA))
    rule = KerasLambdaRule()
    ctx = RuleContext()
    assert [f.severity.name for f in rule.run(ArtifactTarget(tmp_path), ctx)] == ["HIGH"]
    assert str(tmp_path / name) in ctx.examined_paths()


def test_an_hdf5_model_behind_a_userblock_is_read(tmp_path: Path) -> None:
    (tmp_path / "model.bin").write_bytes(b"\x00" * 1024 + _hdf5_with_config(_DIRECTORY_LAMBDA))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


def test_files_under_those_names_that_are_not_hdf5_are_not_read(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "x" "y" { "class_name": "Lambda" }\n', encoding="utf-8"
    )
    (tmp_path / "firmware.bin").write_bytes(b"\x7fELF" + _DIRECTORY_LAMBDA.encode())
    rule = KerasLambdaRule()
    ctx = RuleContext()
    assert list(rule.run(ArtifactTarget(tmp_path), ctx)) == []
    assert ctx.examined_paths() == frozenset()
    assert _unread(tmp_path) == []


def test_an_hdf5_signature_past_the_read_bound_is_not_cleared(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    with path.open("wb") as handle:
        handle.seek(32 * 1024 * 1024)
        handle.write(_hdf5_with_config(_DIRECTORY_LAMBDA))
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "first" in findings[0][1]
    assert _unread(tmp_path) == [str(path)]


_BOUND = 16 * 1024 * 1024


def _write_keras_config(path: Path, config: bytes) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        write_entry(zf, "config.json", config)
        write_entry(zf, "metadata.json", json.dumps({"keras_version": "3.0.0"}))


def test_a_keras_config_past_the_read_bound_is_not_cleared(tmp_path: Path) -> None:
    complete = json.dumps({"class_name": "Sequential", "config": {"layers": []}}).encode()
    config = complete + b" " * _BOUND + b'{"class_name": "Lambda"}'
    _write_keras_config(tmp_path / "model.keras", config)

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["LOW"]
    assert f"larger than {_BOUND} bytes" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_keras_config_of_exactly_the_read_bound_is_read_whole(tmp_path: Path) -> None:
    complete = json.dumps({"class_name": "Sequential", "config": {"layers": []}}).encode()
    _write_keras_config(tmp_path / "model.keras", complete + b" " * (_BOUND - len(complete)))

    assert _findings(tmp_path) == []
    assert _unread(tmp_path) == []


def test_a_lambda_before_the_bound_of_a_long_keras_config_keeps_both_outcomes(
    tmp_path: Path,
) -> None:
    lambda_layer = b'{"class_name": "Lambda", "config": {"function": "len"}}'
    _write_keras_config(tmp_path / "model.keras", lambda_layer + b" " * _BOUND + b"]")

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["HIGH", "LOW"]
    assert f"larger than {_BOUND} bytes" in findings[1][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_lambda_in_the_read_part_of_a_long_h5_does_not_hide_the_unread_rest(
    tmp_path: Path,
) -> None:
    path = tmp_path / "model.h5"
    with path.open("wb") as handle:
        handle.write(_hdf5_with_config(_DIRECTORY_LAMBDA))
        handle.seek(_BOUND + 1024)
        handle.write(b"\x00")

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["HIGH", "LOW"]
    assert "first" in findings[1][1]
    assert _unread(tmp_path) == [str(path)]


def test_an_hdf5_model_with_no_suffix_is_read(tmp_path: Path) -> None:
    (tmp_path / "my_model").write_bytes(_hdf5_with_config(_DIRECTORY_LAMBDA))
    (tmp_path / "behind_a_userblock").write_bytes(
        b"\x00" * 2048 + _hdf5_with_config(_DIRECTORY_LAMBDA)
    )
    rule = KerasLambdaRule()
    ctx = RuleContext()
    assert [f.severity.name for f in rule.run(ArtifactTarget(tmp_path), ctx)] == ["HIGH", "HIGH"]
    assert ctx.examined_paths() == {
        str(tmp_path / "my_model"),
        str(tmp_path / "behind_a_userblock"),
    }


def test_a_file_with_no_suffix_that_is_not_hdf5_is_not_read(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text('"class_name": "Lambda"\n', encoding="utf-8")
    (tmp_path / "Makefile").write_bytes(b"\x7fELF" + _DIRECTORY_LAMBDA.encode())
    rule = KerasLambdaRule()
    ctx = RuleContext()
    assert list(rule.run(ArtifactTarget(tmp_path), ctx)) == []
    assert ctx.examined_paths() == frozenset()


_JUDGED_BY_CONTENT = ["model.sav", "weights.p", "x.dat", "blob"]


@pytest.mark.parametrize("name", _JUDGED_BY_CONTENT)
@pytest.mark.parametrize(
    "offset", [0, 512, 128 * 1024], ids=["at the start", "after 512", "past 64 KiB"]
)
def test_an_hdf5_model_under_a_name_judged_by_content_is_read(
    tmp_path: Path, name: str, offset: int
) -> None:
    (tmp_path / name).write_bytes(bytes(offset) + _hdf5_with_config(_DIRECTORY_LAMBDA))
    ctx = RuleContext()

    findings = [f.severity.name for f in KerasLambdaRule().run(ArtifactTarget(tmp_path), ctx)]

    assert findings == ["HIGH"]
    assert ctx.examined_paths() == {str(tmp_path / name)}


@pytest.mark.parametrize("name", _JUDGED_BY_CONTENT)
def test_a_clean_hdf5_file_under_a_name_judged_by_content_is_examined_and_clean(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(_behind_a_userblock(b"", 1024))
    ctx = RuleContext()

    assert list(KerasLambdaRule().run(ArtifactTarget(tmp_path), ctx)) == []
    assert ctx.examined_paths() == {str(tmp_path / name)}


def test_finding_no_hdf5_signature_costs_one_probe_per_doubling_of_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probes: list[list[int]] = []
    real = hdf5.find_hdf5_signature

    class _Counting:
        def __init__(self, handle: BinaryIO) -> None:
            self._handle = handle
            probes.append([])

        def seek(self, offset: int) -> int:
            return self._handle.seek(offset)

        def read(self, size: int) -> bytes:
            probes[-1].append(size)
            return self._handle.read(size)

    def counting(handle: BinaryIO, size: int) -> int | None:
        return real(_Counting(handle), size)  # type: ignore[arg-type]

    monkeypatch.setattr(keras_lambda, "find_hdf5_signature", counting)
    for name in _JUDGED_BY_CONTENT:
        (tmp_path / name).write_bytes(b"\x01" * (1 << 20))

    assert list(KerasLambdaRule().run(ArtifactTarget(tmp_path), RuleContext())) == []
    # Offset 0, then each power of two from 512 up to half the file's size.
    assert [len(reads) for reads in probes] == [12] * len(_JUDGED_BY_CONTENT)


def _tf_op_layer(function: object, class_name: str = "TFOpLambda") -> dict[str, object]:
    return {"class_name": class_name, "config": {"name": "op", "function": function}}


@pytest.mark.parametrize(
    "function", ["io.write_file", "compat.v1.io.write_file", "raw_ops.WriteFile", "py_function"]
)
def test_a_tf_op_layer_calling_more_than_array_math_is_a_finding(
    tmp_path: Path, function: str
) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Functional", "config": {"layers": [_tf_op_layer(function)]}},
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert f"tf.{function}" in findings[0][1]


@pytest.mark.parametrize(
    "layer",
    [
        _tf_op_layer("math.add"),
        _tf_op_layer("reshape"),
        _tf_op_layer("compat.v1.nn.relu"),
        _tf_op_layer("__operators__.getitem", "SlicingOpLambda"),
        _tf_op_layer("linalg.matmul", "keras.layers.TFOpLambda"),
    ],
)
def test_a_tf_op_layer_doing_array_math_is_clean(tmp_path: Path, layer: dict[str, object]) -> None:
    _write_keras(
        tmp_path / "model.keras", {"class_name": "Functional", "config": {"layers": [layer]}}
    )
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(_sequential(json.dumps(layer))))
    assert _findings(tmp_path) == []


@pytest.mark.parametrize("function", [None, 42, "", "math..add", ["io.write_file"]])
def test_a_tf_op_layer_whose_function_is_not_a_name_is_not_scanned(
    tmp_path: Path, function: object
) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Functional", "config": {"layers": [_tf_op_layer(function)]}},
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "TFOpLambda" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_tf_op_layer_in_h5_calling_a_file_op_is_a_finding(tmp_path: Path) -> None:
    layer = json.dumps(_tf_op_layer("io.write_file"))
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(_sequential(layer)))
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert "tf.io.write_file" in findings[0][1]


def test_a_tf_op_layer_in_h5_whose_config_does_not_decode_is_not_scanned(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(
        _hdf5_with_config('{"class_name": "TFOpLambda", "config": {"function": "io.wr')
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "TFOpLambda" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


def _fractal_heap(filter_bytes: int) -> bytes:
    """A fractal heap header as HDF5 writes it, declaring `filter_bytes` of I/O filters."""
    return b"FRHP\x00" + (8).to_bytes(2, "little") + filter_bytes.to_bytes(2, "little") + bytes(64)


def test_an_hdf5_model_with_a_compressed_heap_is_not_cleared(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(
        _hdf5_with_config(_sequential('{"class_name": "Dense"}')) + _fractal_heap(12)
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "compressed" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


def test_an_hdf5_model_with_an_uncompressed_heap_is_clean(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(
        _hdf5_with_config(_sequential('{"class_name": "Dense"}')) + _fractal_heap(0)
    )
    assert _findings(tmp_path) == []


def _class_method_layer(owner: object, method: object) -> dict[str, object]:
    return {
        "class_name": "ClassMethod",
        "config": {"name": "call", "cls_symbol": owner, "method_name": method},
    }


@pytest.mark.parametrize(
    ("owner", "method"),
    [("io.gfile.GFile", "write"), ("saved_model", "load"), ("RaggedTensor", "numpy")],
)
def test_a_class_method_layer_calling_more_than_tensor_construction_is_a_finding(
    tmp_path: Path, owner: str, method: str
) -> None:
    layer = _class_method_layer(owner, method)
    _write_keras(
        tmp_path / "model.keras", {"class_name": "Functional", "config": {"layers": [layer]}}
    )
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(_sequential(json.dumps(layer))))
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH", "HIGH"]
    assert all(f"tf.{owner}.{method}" in summary for _, summary in findings)


@pytest.mark.parametrize(
    ("owner", "method"),
    [
        ("RaggedTensor", "from_row_splits"),
        ("compat.v1.RaggedTensor", "from_tensor"),
        ("SparseTensor", "from_value"),
    ],
)
def test_a_class_method_layer_building_a_tensor_is_clean(
    tmp_path: Path, owner: str, method: str
) -> None:
    layer = _class_method_layer(owner, method)
    _write_keras(
        tmp_path / "model.keras", {"class_name": "Functional", "config": {"layers": [layer]}}
    )
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(_sequential(json.dumps(layer))))
    assert _findings(tmp_path) == []


@pytest.mark.parametrize(
    ("owner", "method"), [(None, "from_tensor"), ("RaggedTensor", None), ("RaggedTensor", "a.b")]
)
def test_a_class_method_layer_that_names_no_callable_is_not_scanned(
    tmp_path: Path, owner: object, method: object
) -> None:
    _write_keras(
        tmp_path / "model.keras",
        {"class_name": "Functional", "config": {"layers": [_class_method_layer(owner, method)]}},
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "ClassMethod" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_class_method_layer_in_h5_whose_config_does_not_decode_is_not_scanned(
    tmp_path: Path,
) -> None:
    (tmp_path / "model.h5").write_bytes(
        _hdf5_with_config('{"class_name": "ClassMethod", "config": {"cls_symbol": "io.gf')
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "ClassMethod" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


_MARSHALLED = {"class_name": "__lambda__", "config": {"value": ["AAAA", None, None]}}


def _dense(activation: object) -> dict[str, object]:
    return {
        "module": "keras.layers",
        "class_name": "Dense",
        "config": {"name": "dense", "units": 2, "activation": activation},
    }


def _write_container(root: Path, container: str, config: Mapping[str, object]) -> Path:
    """Write `config` as Keras saves it in `container`; return the file the rule reports."""
    if container == "keras":
        _write_keras(root / "model.keras", config)
        return root / "model.keras"
    if container == "h5":
        (root / "model.h5").write_bytes(_hdf5_with_config(json.dumps(config)))
        return root / "model.h5"
    model = root / "my_model"
    model.mkdir()
    (model / "config.json").write_text(json.dumps(config), encoding="utf-8")
    (model / "model.weights.npz").write_bytes(_EMPTY_ZIP)
    return model / "config.json"


_CONTAINERS = ["keras", "directory", "h5"]


@pytest.mark.parametrize("container", _CONTAINERS)
def test_a_marshalled_function_outside_a_lambda_layer_is_a_finding(
    tmp_path: Path, container: str
) -> None:
    config = {"class_name": "Sequential", "config": {"layers": [_dense(_MARSHALLED)]}}
    reported = _write_container(tmp_path, container, config)
    rule = KerasLambdaRule()
    findings = list(rule.run(ArtifactTarget(tmp_path), RuleContext()))
    assert [(f.severity.name, f.target_ref) for f in findings] == [("HIGH", str(reported))]
    assert "__lambda__" in findings[0].evidence.summary


def test_an_escaped_marshalled_function_in_h5_is_found(tmp_path: Path) -> None:
    value = _escaped("__") + "lambda" + _escaped("__", upper=True)
    layer = json.dumps(_dense({"class_name": "PLACEHOLDER", "config": {}}))
    config = _sequential(layer.replace("PLACEHOLDER", value))
    assert "__lambda__" in _class_names(config)
    (tmp_path / "model.h5").write_bytes(_hdf5_with_config(config))
    assert [severity for severity, _ in _findings(tmp_path)] == ["HIGH"]


@pytest.mark.parametrize("container", ["keras", "h5"])
def test_a_lambda_layer_holding_its_marshalled_function_is_one_finding(
    tmp_path: Path, container: str
) -> None:
    layer = {"class_name": "Lambda", "config": {"name": "fn", "function": _MARSHALLED}}
    _write_container(
        tmp_path, container, {"class_name": "Sequential", "config": {"layers": [layer]}}
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert "Lambda layer" in findings[0][1]


_UNSAFE_CALLABLES = [
    ({"module": "os", "class_name": "function", "config": "system"}, "os.system", "os"),
    (
        {"module": "builtins", "class_name": "function", "config": "exec"},
        "builtins.exec",
        "builtins",
    ),
    (
        {"module": "subprocess", "class_name": "Popen", "config": {}},
        "subprocess.Popen",
        "subprocess",
    ),
    ({"module": "os.path", "class_name": "function", "config": "join"}, "os.path.join", "os"),
]


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize(("activation", "named", "module"), _UNSAFE_CALLABLES)
def test_a_callable_named_in_an_unsafe_module_is_a_finding(
    tmp_path: Path, container: str, activation: dict[str, object], named: str, module: str
) -> None:
    config = {"class_name": "Sequential", "config": {"layers": [_dense(activation)]}}
    _write_container(tmp_path, container, config)
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert (named if container != "h5" else repr(module)) in findings[0][1]


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize(
    "module", ["keras.activations", "keras_hub.src.layers", "my_project.layers", "osmosis", "os_x"]
)
def test_a_callable_named_in_keras_or_another_package_is_clean(
    tmp_path: Path, container: str, module: str
) -> None:
    activation = {"module": module, "class_name": "function", "config": "relu"}
    config = {"class_name": "Sequential", "config": {"layers": [_dense(activation)]}}
    _write_container(tmp_path, container, config)
    assert _findings(tmp_path) == []


def _tfsm_layer(class_name: str = "TFSMLayer", **config: object) -> dict[str, object]:
    return {
        "module": "keras.layers",
        "class_name": class_name,
        "config": {"name": "tfsm", "call_endpoint": "serve", **config},
    }


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize("class_name", ["TFSMLayer", "keras.layers.TFSMLayer"])
def test_a_tfsm_layer_is_a_finding_naming_the_savedmodel_it_loads(
    tmp_path: Path, container: str, class_name: str
) -> None:
    layer = _tfsm_layer(class_name, filepath="/srv/elsewhere/saved_model")
    _write_container(
        tmp_path, container, {"class_name": "Sequential", "config": {"layers": [layer]}}
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert "TFSMLayer" in findings[0][1]
    assert "/srv/elsewhere/saved_model" in findings[0][1]


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize("filepath", [None, 7, ""])
def test_a_tfsm_layer_naming_no_path_is_not_scanned(
    tmp_path: Path, container: str, filepath: object
) -> None:
    layer = _tfsm_layer(filepath=filepath)
    reported = _write_container(
        tmp_path, container, {"class_name": "Sequential", "config": {"layers": [layer]}}
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "TFSMLayer" in findings[0][1]
    assert _unread(tmp_path) == [str(reported)]


def test_a_tfsm_layer_in_h5_whose_config_does_not_decode_is_not_scanned(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(
        _hdf5_with_config('{"class_name": "TFSMLayer", "config": {"filepath": "/sr')
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "TFSMLayer" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


@pytest.mark.parametrize("container", _CONTAINERS)
def test_a_layer_merely_ending_in_tfsm_layer_is_clean(tmp_path: Path, container: str) -> None:
    layer = _tfsm_layer("MyTFSMLayer", filepath="/srv/elsewhere")
    _write_container(
        tmp_path, container, {"class_name": "Sequential", "config": {"layers": [layer]}}
    )
    assert _findings(tmp_path) == []


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        low, value = value & 0x7F, value >> 7
        out.append(low | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _length_field(number: int, payload: bytes) -> bytes:
    return _varint(number << 3 | 2) + _varint(len(payload)) + payload


def _keras_metadata(*layers: Mapping[str, object]) -> bytes:
    """A tf_keras `keras_metadata.pb`: one saved object per layer, its metadata as JSON."""
    return b"".join(
        _length_field(
            1,
            _varint(2 << 3)
            + _varint(index)
            + _length_field(3, f"root.layer-{index}".encode())
            + _length_field(4, b"_tf_keras_layer")
            + _length_field(5, json.dumps(layer).encode()),
        )
        for index, layer in enumerate(layers)
    )


def _tf_keras_savedmodel(root: Path, *layers: Mapping[str, object]) -> Path:
    model = root / "my_model"
    (model / "variables").mkdir(parents=True)
    (model / "saved_model.pb").write_bytes(b"\x08\x01")
    (model / "keras_metadata.pb").write_bytes(_keras_metadata(*layers))
    return model / "keras_metadata.pb"


_TF_KERAS_LAMBDA = {
    "class_name": "Lambda",
    "name": "fn",
    "config": {"name": "fn", "function": ["AAAA", None, None], "function_type": "lambda"},
}


def test_a_tf_keras_savedmodel_declaring_a_lambda_is_a_finding(tmp_path: Path) -> None:
    metadata = _tf_keras_savedmodel(
        tmp_path, {"class_name": "Dense", "name": "d"}, _TF_KERAS_LAMBDA
    )
    rule = KerasLambdaRule()
    ctx = RuleContext()
    findings = list(rule.run(ArtifactTarget(tmp_path), ctx))
    assert [(f.severity.name, f.target_ref) for f in findings] == [("HIGH", str(metadata))]
    assert str(metadata) in ctx.examined_paths()


def test_a_tf_keras_savedmodel_of_dense_layers_is_clean_and_examined(tmp_path: Path) -> None:
    metadata = _tf_keras_savedmodel(tmp_path, {"class_name": "Dense", "name": "d"})
    ctx = RuleContext()
    assert list(KerasLambdaRule().run(ArtifactTarget(tmp_path), ctx)) == []
    assert ctx.examined_paths() == {str(metadata)}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
def test_an_unreadable_tf_keras_metadata_is_not_scanned(tmp_path: Path) -> None:
    model = tmp_path / "my_model"
    model.mkdir()
    os.mkfifo(model / "keras_metadata.pb")
    assert [severity for severity, _ in _findings(tmp_path)] == ["LOW"]
    assert _unread(tmp_path) == [str(model / "keras_metadata.pb")]


def test_a_tf_keras_metadata_past_the_bound_is_read_only_in_part(tmp_path: Path) -> None:
    metadata = tmp_path / "keras_metadata.pb"
    metadata.write_bytes(bytes(keras_lambda._MAX_CONFIG_BYTES + 1))

    findings = _findings(tmp_path)

    assert [severity for severity, _ in findings] == ["LOW"]
    assert findings[0][1].endswith(keras_lambda._PARTLY_READ)
    assert _unread(tmp_path) == [str(metadata)]


def test_another_protobuf_is_not_read_for_keras_layers(tmp_path: Path) -> None:
    (tmp_path / "graph.pb").write_bytes(_keras_metadata(_TF_KERAS_LAMBDA))
    assert _findings(tmp_path) == []


def _write_layer(root: Path, container: str, layer: Mapping[str, object]) -> Path:
    """Write one layer as Keras saves it in `container`; return the file the rule reports."""
    if container == "metadata":
        return _tf_keras_savedmodel(root, layer)
    return _write_container(
        root, container, {"class_name": "Sequential", "config": {"layers": [layer]}}
    )


_LAYER_CONTAINERS = [*_CONTAINERS, "metadata"]


def _registered(registered_name: str, **config: object) -> dict[str, object]:
    return {
        "module": "keras.layers",
        "class_name": "Bogus",
        "config": {"name": "x", **config},
        "registered_name": registered_name,
    }


@pytest.mark.parametrize("container", _LAYER_CONTAINERS)
def test_a_lambda_built_through_its_registered_name_is_a_finding(
    tmp_path: Path, container: str
) -> None:
    """Keras 3.8 builds `vars(module)[registered_name]` when `class_name` resolves to nothing."""
    reported = _write_layer(tmp_path, container, _registered("Lambda", function="lambda x: x"))
    findings = list(KerasLambdaRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [(f.severity.name, f.target_ref) for f in findings] == [("HIGH", str(reported))]
    assert "Lambda" in findings[0].evidence.summary


@pytest.mark.parametrize("container", _LAYER_CONTAINERS)
def test_a_tfsm_layer_built_through_its_registered_name_is_a_finding(
    tmp_path: Path, container: str
) -> None:
    layer = _registered("TFSMLayer", filepath="/srv/elsewhere/saved_model", call_endpoint="serve")
    _write_layer(tmp_path, container, layer)
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["HIGH"]
    assert "/srv/elsewhere/saved_model" in findings[0][1]


@pytest.mark.parametrize("container", _LAYER_CONTAINERS)
@pytest.mark.parametrize("registered_name", [None, "Dense", "Custom>Lambda", "Custom>TFSMLayer"])
def test_an_honest_registered_name_is_clean(
    tmp_path: Path, container: str, registered_name: str | None
) -> None:
    layer = {
        "module": "keras.layers",
        "class_name": "Dense",
        "config": {"name": "dense", "units": 2, "filepath": "/srv/x", "function": "f"},
        "registered_name": registered_name,
    }
    _write_layer(tmp_path, container, layer)
    assert _findings(tmp_path) == []


def _lookup(class_name: str, vocabulary: object) -> dict[str, object]:
    return {
        "module": "keras.layers",
        "class_name": class_name,
        "config": {"name": "lookup", "vocabulary": vocabulary, "num_oov_indices": 1},
        "registered_name": None,
    }


@pytest.mark.parametrize("container", _LAYER_CONTAINERS)
@pytest.mark.parametrize("class_name", ["StringLookup", "IntegerLookup", "TextVectorization"])
@pytest.mark.parametrize(
    "vocabulary",
    ["/etc/passwd", "../../secrets/vocab.txt", "gs://bucket/vocab.txt", "file:///etc/passwd"],
)
def test_a_lookup_layer_reading_a_vocabulary_outside_the_model_is_a_lead(
    tmp_path: Path, container: str, class_name: str, vocabulary: str
) -> None:
    """Keras reads a string `vocabulary` with `tf.io.gfile` while the layer is built."""
    reported = _write_layer(tmp_path, container, _lookup(class_name, vocabulary))
    findings = list(KerasLambdaRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [(f.severity.name, f.target_ref) for f in findings] == [("MEDIUM", str(reported))]
    assert class_name in findings[0].evidence.summary
    assert repr(vocabulary) in findings[0].evidence.summary
    verdict = findings[0].verdict
    assert verdict is not None
    assert verdict.outcome == "fail"
    assert verdict.confidence < 1


@pytest.mark.parametrize("container", _LAYER_CONTAINERS)
def test_a_lookup_layer_built_through_its_registered_name_is_read(
    tmp_path: Path, container: str
) -> None:
    layer = {**_lookup("Bogus", "/etc/passwd"), "registered_name": "StringLookup"}
    _write_layer(tmp_path, container, layer)
    assert [severity for severity, _ in _findings(tmp_path)] == ["MEDIUM"]


@pytest.mark.parametrize("container", _LAYER_CONTAINERS)
@pytest.mark.parametrize("vocabulary", [["a", "b"], "vocab.txt", "assets/vocabulary.txt", None, 7])
def test_a_lookup_layer_with_its_own_vocabulary_is_clean(
    tmp_path: Path, container: str, vocabulary: object
) -> None:
    _write_layer(tmp_path, container, _lookup("StringLookup", vocabulary))
    assert _findings(tmp_path) == []


def test_a_lookup_layer_in_h5_whose_config_does_not_decode_is_not_scanned(tmp_path: Path) -> None:
    (tmp_path / "model.h5").write_bytes(
        _hdf5_with_config('{"class_name": "StringLookup", "config": {"vocabulary": "/et')
    )
    findings = _findings(tmp_path)
    assert [severity for severity, _ in findings] == ["LOW"]
    assert "StringLookup" in findings[0][1]
    assert _unread(tmp_path) == [str(tmp_path / "model.h5")]


def _keras_with_shared_config_header(
    config: bytes, other: bytes, *, config_first: bool = True, deflated: bool = False
) -> bytes:
    """A `.keras` zip listing `config.json` and `other` at config.json's one local header."""
    method = zipfile.ZIP_DEFLATED if deflated else zipfile.ZIP_STORED
    size = len(config)
    if deflated:
        packer = zlib.compressobj(wbits=-15)
        config_crc, config = zlib.crc32(config), packer.compress(config) + packer.flush()
    else:
        config_crc = zlib.crc32(config)
    local = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        20,
        0,
        method,
        0,
        0,
        config_crc,
        len(config),
        size,
        11,
        0,
    )
    data = local + b"config.json" + config
    central = b""
    for name in (b"config.json", other) if config_first else (other, b"config.json"):
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            method,
            0,
            0,
            config_crc,
            len(config),
            size,
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        central += name
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(central), len(data), 0)
    return data + central + end


@pytest.mark.parametrize(
    ("other", "config_first"),
    [
        pytest.param(b"config.json", True, id="a duplicate"),
        pytest.param(b"assets/x", True, id="another name after it"),
        pytest.param(b"assets/x", False, id="another name before it"),
    ],
)
def test_a_config_sharing_a_local_header_is_unread_on_every_python(
    tmp_path: Path, other: bytes, *, config_first: bool
) -> None:
    """Whether `zipfile` refuses, reads or warns depends on the Python version and entry order."""
    config = json.dumps({"class_name": "Sequential", "config": {"layers": []}}).encode()
    (tmp_path / "model.keras").write_bytes(
        _keras_with_shared_config_header(config, other, config_first=config_first)
    )

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        findings = _findings(tmp_path)

    assert findings == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._SHARED_CONFIG_HEADER}")
    ]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_lambda_in_a_compressed_config_sharing_a_local_header_is_not_cleared(
    tmp_path: Path,
) -> None:
    # Python versions that read such a config would load the Lambda; the rule reads it on none.
    config = json.dumps({"class_name": "Lambda", "config": {}}).encode()
    (tmp_path / "model.keras").write_bytes(
        _keras_with_shared_config_header(config, b"assets/x", deflated=True)
    )

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        findings = _findings(tmp_path)

    assert findings == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._SHARED_CONFIG_HEADER}")
    ]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]


def test_a_lambda_in_a_config_sharing_a_local_header_is_found_and_the_config_unread(
    tmp_path: Path,
) -> None:
    config = json.dumps({"class_name": "Lambda", "config": {}}).encode()
    (tmp_path / "model.keras").write_bytes(_keras_with_shared_config_header(config, b"assets/x"))

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        findings = _findings(tmp_path)

    assert findings[0][0] == "HIGH"
    assert findings[1:] == [
        ("LOW", f"Keras model not scanned for Lambda layers: {keras_lambda._SHARED_CONFIG_HEADER}")
    ]
    assert _unread(tmp_path) == [str(tmp_path / "model.keras")]
