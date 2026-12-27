"""A file compressed on its own is read as the file a person decompresses it to.

Under the name it then has and by the same reading, within the bounds the compressed file sets.
A model in a format only another rule reads is not scanned. Every file is built in code; nothing
is unpickled.
"""

import bz2
import dataclasses
import gzip
import hashlib
import io
import lzma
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
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain._compressed import (
    MAX_STREAMS,
    Inflated,
    inflate,
)
from guardana.rules.supply_chain._npy import NpyHeader, read_npy_header
from guardana.rules.supply_chain._pickle_state import StorageSource
from guardana.rules.supply_chain._zip import LastBytes

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02K\x00."
_GGUF = b"GGUF" + struct.pack("<IQQ", 3, 0, 0) + bytes(64)
_HDF5 = b"\x89HDF\r\n\x1a\n" + bytes(64)
_COMPRESSORS: dict[str, Callable[[bytes], bytes]] = {
    ".gz": gzip.compress,
    ".bz2": bz2.compress,
    ".xz": lzma.compress,
    ".lzma": lambda data: lzma.compress(data, lzma.FORMAT_ALONE),
    ".z": zlib.compress,
}
_NAMES = [
    "model.gz",
    "model.zip.gz",
    "model.pt2.gz",
    "model.pt.gz",
    "model.pkl.gz",
    "model.bin.gz",
    "model.npz.gz",
    "model",
    "model.dat",
    "model.bin",
    "model.model",
    "model.sav",
    "model.p",
]
"""Names of a compressed file, which decompresses to the name before its codec's suffix."""
_FORMAT = "holds a model this scanner opens only uncompressed; not scanned"


def _zip(members: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def _npy(descr: str, data: bytes, *, pad: int = 0) -> bytes:
    spaces = " " * pad
    header = f"{{'descr': '{descr}', 'fortran_order': False, 'shape': (1,), }}{spaces}\n".encode()
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + data


def _with_a_zip_behind(front: bytes, member: bytes) -> bytes:
    buffer = io.BytesIO(front)
    with zipfile.ZipFile(buffer, "a") as archive:
        archive.writestr("model.pkl", member)
    return buffer.getvalue()


_NUMBERS = _npy("<f4", bytes(4))
_FRONT = bytes(range(1, 256)) * 1024
"""More bytes than the first read of a file takes."""
_NOISE = hashlib.shake_256(b"noise").digest(2 * pickle_opcode._BIN_PROBE_BYTES)
"""More bytes than the first read of a file takes, which no codec makes fewer."""
_CONTENTS: dict[str, bytes] = {
    "a harmful pickle": _SYSTEM,
    "a pickle": _CLEAN,
    "a pickle of a module no Python name spells": b"cmy-mod\nrun\n(S'id'\ntR.",
    "a pickle with a zip behind it": _with_a_zip_behind(_CLEAN, _SYSTEM),
    "an array with a zip behind it": _with_a_zip_behind(_NUMBERS, _SYSTEM),
    "a harmful array": _npy("|O", _SYSTEM),
    "an array": _NUMBERS,
    "a harmful zip": _zip({"model.pkl": _SYSTEM}),
    "a zip": _zip({"model.pkl": _CLEAN}),
    "a harmful zip in a zip": _zip({"inner.zip": _zip({"model.pkl": _SYSTEM})}),
    "a document in a zip": _zip({"report.docx": _zip({"word/document.xml": b"<x/>"})}),
    "a harmful tar": _tar({"model.pkl": _SYSTEM}),
    "a tar of a Keras model": _tar({"notes.txt": b"hi\n", "model.h5": _HDF5}),
    "an archive no reader opens": b"Rar!\x1a\x07\x01\x00" + bytes(40),
    "text": b"a,b\n1,2\n" * 40,
    "a long harmful array": _npy("|O", _SYSTEM + _NOISE),
    "long data no reader decompresses": b"\x28\xb5\x2f\xfd" + _NOISE,
    "a long harmful zip": _zip({"noise": _NOISE, "model.pkl": _SYSTEM}),
    "a long harmful zip compressed in turn": gzip.compress(
        _zip({"noise": _NOISE, "model.pkl": _SYSTEM})
    ),
}
_SPELLS_AN_IMPORT = b"cos\nsystem\n(S'id'\ntR."
_ZIPS: dict[str, bytes] = {
    "a pickle named as text": _zip({"run.txt": _SPELLS_AN_IMPORT}),
    "a pickle named as text in a zip": _zip({"nested.zip": _zip({"run.txt": _SPELLS_AN_IMPORT})}),
    "a harmful zip compressed twice": _zip(
        {"nested.gz": gzip.compress(gzip.compress(_zip({"model.pkl": _SYSTEM})))}
    ),
    "a harmful zip compressed twice under its name": _zip(
        {"nested.zip": gzip.compress(gzip.compress(_zip({"model.pkl": _SYSTEM})))}
    ),
}
_TARS: dict[str, bytes] = {
    "a pickle named as text": _tar({"run.txt": _SPELLS_AN_IMPORT}),
    "a harmful tar compressed twice": _tar(
        {"nested.gz": gzip.compress(gzip.compress(_tar({"model.pkl": _SYSTEM})))}
    ),
    "a harmful zip compressed twice under its name": _tar(
        {"nested.zip": gzip.compress(gzip.compress(_zip({"model.pkl": _SYSTEM})))}
    ),
    "a Keras model": _tar({"notes.txt": b"hi\n", "model.h5": _HDF5}),
}


def _run(tmp_path: Path, name: str, content: bytes) -> ScanResult:
    (tmp_path / name).write_bytes(content)
    registry = Registry()
    registry.register_rule(pickle_opcode.PickleOpcodeRule())
    return Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(tmp_path)
    )


def _exit(result: ScanResult) -> int:
    return exit_code_for(gate_outcome(result, Policy()))


def _is_examined(path: Path, content: bytes) -> bool:
    path.write_bytes(content)
    ctx = RuleContext()
    list(pickle_opcode.PickleOpcodeRule().run(ArtifactTarget(path.parent), ctx))
    return str(path) in ctx.examined_paths()


def _imports(result: ScanResult) -> list[str]:
    return [finding.evidence.detail or "" for finding in result.findings]


def _unscanned(result: ScanResult) -> list[str]:
    return [finding.evidence.summary for finding in result.unverified]


@pytest.mark.parametrize("content", _CONTENTS)
@pytest.mark.parametrize(
    "held",
    [
        "model",
        "model.dat",
        "model.bin",
        "model.sav",
        "model.pkl",
        "model.pt",
        "model.npy",
        "model.npz",
        "model.dill",
        "model.zip",
    ],
)
def test_a_compressed_file_gets_the_verdict_of_the_file_it_decompresses_to(
    tmp_path: Path, held: str, content: str
) -> None:
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()

    expected = _run(raw, held, _CONTENTS[content])
    result = _run(compressed, f"{held}.gz", gzip.compress(_CONTENTS[content]))

    assert _exit(result) == _exit(expected)
    assert _imports(result) == [
        found.replace(f" in {held}", f" in {held}.gz") for found in _imports(expected)
    ]


@pytest.mark.parametrize("bundled", [False, True], ids=["on disk", "in an archive"])
@pytest.mark.parametrize(
    ("held", "content"),
    [
        *(
            pytest.param(held, content, id=f"{held}-{what}")
            for held in ("weights.zip", "weights.npz", "weights.pt2")
            for what, content in _ZIPS.items()
        ),
        *(
            pytest.param(held, content, id=f"{held}-{what}")
            for held in ("weights.tar", "weights.pth.tar")
            for what, content in _TARS.items()
        ),
    ],
)
def test_a_compressed_archive_is_read_by_the_name_it_decompresses_to(
    tmp_path: Path, held: str, content: bytes, bundled: bool
) -> None:
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()
    files = {held: content, f"{held}.gz": gzip.compress(content)}
    expected, result = (
        _run(folder, "bundle.zip", _zip({name: files[name]}))
        if bundled
        else _run(folder, name, files[name])
        for folder, name in ((raw, held), (compressed, f"{held}.gz"))
    )

    assert _exit(result) == _exit(expected)
    assert _imports(result) == [found.replace(held, f"{held}.gz") for found in _imports(expected)]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("bundle.zip", _zip({"nested.tar.gz": gzip.compress(b"hi\n")})),
        ("bundle.zip", gzip.compress(_NUMBERS)),
        ("bundle.tar", gzip.compress(_NUMBERS)),
    ],
    ids=["a nested one", "named as a zip", "named as a tar"],
)
@pytest.mark.parametrize("compress", [gzip.compress, zlib.compress], ids=["gzip", "zlib"])
def test_what_a_tar_command_may_unpack_is_reported_once_whether_it_decodes_the_codec_or_not(
    tmp_path: Path, compress: Callable[[bytes], bytes], name: str, content: bytes
) -> None:
    """No `tar` command decodes zlib, so what it makes of the content is judged on its own."""
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()

    reasons = _unscanned(_run(raw, name, content))
    result = _run(compressed, name, compress(content))

    assert len(reasons) == 1
    assert _unscanned(result).count(reasons[0]) == 1


@pytest.mark.parametrize("suffix", list(_COMPRESSORS))
def test_a_pickle_in_a_compressed_zip_is_read(tmp_path: Path, suffix: str) -> None:
    content = _COMPRESSORS[suffix](_zip({"README.md": b"# weights\n", "model.pkl": _SYSTEM}))

    result = _run(tmp_path, f"model.zip{suffix}", content)

    assert _imports(result) == [f"os.system in model.zip{suffix}::model.pkl"]
    assert _unscanned(result) == []


@pytest.mark.parametrize("name", _NAMES)
def test_a_compressed_zip_is_read_as_the_zip_it_decompresses_to(tmp_path: Path, name: str) -> None:
    harmful, clean = tmp_path / "harmful", tmp_path / "clean"
    harmful.mkdir()
    clean.mkdir()

    found = _run(harmful, name, gzip.compress(_zip({"model/data.pkl": _SYSTEM})))
    quiet = _run(clean, name, gzip.compress(_zip({"model/data.pkl": _CLEAN})))

    assert _imports(found) == [f"os.system in {name}::model/data.pkl"]
    assert _exit(found) == 1
    assert (_exit(quiet), quiet.findings, quiet.unverified) == (0, (), ())


def test_a_compressed_zip_without_a_model_stays_quiet(tmp_path: Path) -> None:
    members = {"[Content_Types].xml": b"<x/>", "word/document.xml": b"<x/>"}

    result = _run(tmp_path, "data.zip.gz", gzip.compress(_zip(members)))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("picture", [b"", _NOISE], ids=["short", "long"])
@pytest.mark.parametrize("name", ["report.docx", "package.whl", "library.jar"])
def test_a_compressed_zip_is_left_alone_under_a_name_its_zip_is_left_alone_by(
    tmp_path: Path, name: str, picture: bytes
) -> None:
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()
    content = _zip(
        {
            "model.pkl": _SYSTEM,
            "lib/inner.jar": _zip({"a.class": b"\xca\xfe"}),
            "logo.png": picture,
        }
    )

    left = _run(raw, name, content)
    result = _run(compressed, f"{name}.gz", gzip.compress(content))

    assert (_exit(left), left.findings, left.unverified) == (0, (), ())
    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("front", [b"\n", b"#!/bin/sh\n", b"PK00", _CLEAN], ids=repr)
@pytest.mark.parametrize("name", ["model.npz.gz", "model.pt2.xz", "model.bin", "model.gz"])
def test_a_compressed_zip_behind_other_bytes_is_found_by_its_end(
    tmp_path: Path, name: str, front: bytes
) -> None:
    compress = lzma.compress if name.endswith(".xz") else gzip.compress

    result = _run(tmp_path, name, compress(front + _zip({"model/data.pkl": _SYSTEM})))

    assert _imports(result) == [f"os.system in {name}::model/data.pkl"]
    assert _exit(result) == 1


@pytest.mark.parametrize("tail", [b"", bytes(10)], ids=["whole", "with bytes behind"])
@pytest.mark.parametrize(
    "front", [b"\n", _NUMBERS, _tar({"notes.txt": b"hi\n"})], ids=["a line", "an array", "a tar"]
)
def test_a_compressed_zip_file_with_bytes_in_front_is_not_scanned(
    tmp_path: Path, front: bytes, tail: bytes
) -> None:
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()
    content = _with_a_zip_behind(front, _CLEAN)

    reasons = _unscanned(_run(raw, "model.zip", content))
    result = _run(compressed, "model.zip.gz", gzip.compress(content) + tail)

    assert reasons[0].startswith("zip data does not start at the file's first byte")
    assert reasons[0] in _unscanned(result)
    assert _exit(result) == 2


@pytest.mark.parametrize(
    "name",
    ["model.zip.gz", "model.npz.gz", "model.pt.gz", "model.pt.xz", "model.bin.gz", "model.sav.xz"],
)
def test_a_large_compressed_file_named_as_a_model_is_searched_to_its_end(
    tmp_path: Path, name: str
) -> None:
    compress = lzma.compress if name.endswith(".xz") else gzip.compress
    content = _with_a_zip_behind(_FRONT, _SYSTEM)

    result = _run(tmp_path, name, compress(content))

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", ["rows.bin.gz", "rows.bin"])
def test_a_large_compressed_data_file_past_the_bound_stays_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", len(_FRONT) // 2)

    result = _run(tmp_path, name, gzip.compress(_FRONT))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("name", ["embeddings.npy.gz", "embeddings.gz", "embeddings.bin"])
def test_a_compressed_array_of_numbers_past_the_bound_stays_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", len(_FRONT) // 2)

    result = _run(tmp_path, name, gzip.compress(_npy("<f4", _FRONT)))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


def _gzip_whose_start_says_little(content: bytes) -> bytes:
    """`content` as two gzip members, the second behind a name longer than a first read takes."""
    second = bytearray(gzip.compress(content[2:], mtime=0))
    second[3] |= 8
    second[10:10] = b"n" * (pickle_opcode._BIN_PROBE_BYTES + 1) + b"\0"
    return gzip.compress(content[:2], mtime=0) + bytes(second)


@pytest.mark.parametrize("name", ["model.gz", "model", "model.bin.gz", "model.dat", "rows.csv.gz"])
def test_a_compressed_file_whose_first_read_yields_too_little_is_read_on(
    tmp_path: Path, name: str
) -> None:
    content = _gzip_whose_start_says_little(_SYSTEM)
    assert gzip.decompress(content) == _SYSTEM

    result = _run(tmp_path, name, content)

    assert _imports(result) == [f"os.system in {name}"]


@pytest.mark.parametrize("name", ["model.gz", "model", "model.dat"])
def test_a_compressed_array_whose_first_read_yields_too_little_is_read_on(
    tmp_path: Path, name: str
) -> None:
    content = _gzip_whose_start_says_little(_npy("|O", _SYSTEM))

    assert _imports(_run(tmp_path, name, content)) == [f"os.system in {name}"]


@pytest.mark.parametrize("name", ["rows.csv.gz", "part-00000.gz", "events.dat.gz"])
def test_a_large_compressed_data_file_is_decompressed_only_at_its_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    limits: list[int] = []

    def noted(source: IO[bytes], head: bytes, *, limit: int, input_limit: int) -> Inflated | None:
        limits.append(limit)
        return inflate(source, head, limit=limit, input_limit=input_limit)

    monkeypatch.setattr(pickle_opcode, "inflate", noted)

    result = _run(tmp_path, name, gzip.compress(b"id,value\n" + b"17,0.25\n" * 100_000))

    assert (_exit(result), result.unverified) == (0, ())
    assert limits
    assert max(limits) <= pickle_opcode._BIN_PROBE_BYTES


def test_an_empty_compressed_zip_stays_quiet(tmp_path: Path) -> None:
    result = _run(tmp_path, "data.zip.gz", gzip.compress(_zip({})))

    assert (_exit(result), result.unverified) == (0, ())


_JUNK = b"\x01\x02junk"
_HARMFUL_ZIPS: dict[str, bytes] = {
    "a zip": _zip({"model.pkl": _SYSTEM}),
    "a zip behind other bytes": _with_a_zip_behind(_JUNK, _SYSTEM),
    "a zip behind a tar": _with_a_zip_behind(_tar({"notes.txt": b"hi\n"}), _SYSTEM),
}


@pytest.mark.parametrize("tail", [bytes(10), b"garbage"], ids=["zeros", "other bytes"])
@pytest.mark.parametrize("content", list(_HARMFUL_ZIPS))
@pytest.mark.parametrize("suffix", list(_COMPRESSORS))
@pytest.mark.parametrize("held", ["model.bin", "model.model", "model.dat", "model"])
def test_bytes_after_a_compressed_stream_hide_nothing_the_stream_holds(
    tmp_path: Path, held: str, suffix: str, content: str, tail: bytes
) -> None:
    """A decompressor writes the file out whatever follows its stream."""
    name = f"{held}{suffix}"

    result = _run(tmp_path, name, _COMPRESSORS[suffix](_HARMFUL_ZIPS[content]) + tail)

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


def test_bytes_after_a_compressed_zip_are_reported_beside_what_it_holds(tmp_path: Path) -> None:
    content = _zip({"model.pkl": _SYSTEM})

    result = _run(tmp_path, "model.zip.gz", gzip.compress(content) + b"garbage")

    assert _imports(result) == ["os.system in model.zip.gz::model.pkl"]
    assert _unscanned(result) == [
        f"gzip-compressed file damaged after {len(content)} decompressed bytes; "
        "not scanned past that point"
    ]


@pytest.mark.parametrize("name", ["model.bin.gz", "model.bin", "model.gz"])
@pytest.mark.parametrize(
    "content",
    [
        gzip.compress(_HARMFUL_ZIPS["a zip behind other bytes"]) + gzip.compress(b"") * MAX_STREAMS,
        gzip.compress(gzip.compress(_HARMFUL_ZIPS["a zip behind other bytes"]) + bytes(10)),
    ],
    ids=["more streams than are read", "bytes after the inner stream"],
)
def test_a_compressed_file_that_is_not_read_to_its_end_is_read_as_far_as_it_goes(
    tmp_path: Path, name: str, content: bytes
) -> None:
    result = _run(tmp_path, name, content)

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", ["rows.csv.gz", "rows.gz", "rows.bin.gz", "rows.bin"])
def test_bytes_after_compressed_text_are_not_reported(tmp_path: Path, name: str) -> None:
    result = _run(tmp_path, name, gzip.compress(b"a,b\n1,2\n" * 40) + bytes(10))

    assert (_exit(result), result.unverified) == (0, ())


@pytest.mark.parametrize("name", ["model.zip.gz", "model.bin"])
def test_a_compressed_zip_that_was_cut_is_not_scanned(tmp_path: Path, name: str) -> None:
    content = gzip.compress(_zip({"notes.txt": bytes(range(256)) * 512, "model.pkl": _SYSTEM}))

    result = _run(tmp_path, name, content[: len(content) // 2])

    assert _unscanned(result)
    assert _exit(result) == 2


def test_a_compressed_zip_past_the_bound_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 4096)
    content = gzip.compress(_zip({"notes.txt": bytes(8192), "model.pkl": _SYSTEM}))

    result = _run(tmp_path, "model.zip.gz", content)

    assert _unscanned(result) == [
        "gzip-compressed file larger than 4096 bytes once decompressed; not scanned past that point"
    ]
    assert _exit(result) == 2


@pytest.mark.parametrize(
    "name", ["model.zip.gz", "model.tar.gz", "model.npz.gz", "model.dill.gz", "model.pt2.gz"]
)
def test_a_model_past_the_bound_is_not_scanned_whatever_its_start_reads_as(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 4096)

    result = _run(tmp_path, name, gzip.compress(_with_a_zip_behind(_FRONT, _SYSTEM)))

    assert any(reason.endswith("not scanned past that point") for reason in _unscanned(result))
    assert _exit(result) == 2


@pytest.mark.parametrize(
    "name", [*_NAMES, "model.dill.gz", "model.tar.gz", "model.pth.tar.gz", "model.zip", "model.tar"]
)
def test_a_pickle_past_the_bound_is_read_up_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 4096)

    result = _run(tmp_path, name, gzip.compress(_SYSTEM + _FRONT))

    assert _imports(result) == [f"os.system in {name}"]
    assert any(reason.endswith("not scanned past that point") for reason in _unscanned(result))


@pytest.mark.parametrize("name", ["clf.v1.gz", "clf.gz"])
def test_a_long_compressed_pickle_is_read_to_its_end(tmp_path: Path, name: str) -> None:
    late = b"T" + struct.pack("<I", len(_NOISE)) + _NOISE + b"0" + _SYSTEM[2:]

    assert _imports(_run(tmp_path, name, gzip.compress(late))) == [f"os.system in {name}"]


@pytest.mark.parametrize("name", ["model.bin.gz", "model.bin", "model.pkl.gz"])
def test_a_model_of_another_format_past_the_bound_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 4096)

    result = _run(tmp_path, name, gzip.compress(_GGUF + _FRONT))

    assert f"gzip-compressed file {_FORMAT}" in _unscanned(result)
    assert _exit(result) == 2


def test_a_compressed_checkpoint_named_as_a_tar_is_read_as_the_pickle_it_is(tmp_path: Path) -> None:
    content = _CONTENTS["a pickle of a module no Python name spells"]

    result = _run(tmp_path, "model.pth.tar.gz", gzip.compress(content))

    assert _imports(result) == ["my-mod.run in model.pth.tar.gz"]


def test_an_archive_inside_a_compressed_zip_is_read_one_level_down(tmp_path: Path) -> None:
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    inner = _zip({"model.pkl": _SYSTEM})

    read = _run(one, "a.zip.gz", gzip.compress(_zip({"b.zip": inner})))
    unread = _run(two, "a.zip.gz", gzip.compress(_zip({"b.zip": _zip({"c.zip": inner})})))

    assert _imports(read) == ["os.system in a.zip.gz::b.zip ▸ model.pkl"]
    assert _unscanned(unread) == [
        "zip member b.zip ▸ zip member is a nested archive (c.zip); not scanned"
    ]


@pytest.mark.parametrize("name", ["model.zip.gz", "model.xz", "weights.dat", "model.pt.gz"])
@pytest.mark.parametrize("pack", [_zip, _tar], ids=["zip", "tar"])
def test_a_compressed_archive_inside_an_archive_is_read_one_level_down(
    tmp_path: Path, pack: Callable[[dict[str, bytes]], bytes], name: str
) -> None:
    members = {
        "harmful": {"model.pkl": _SYSTEM},
        "clean": {"model.pkl": _CLEAN},
        "deeper": {"nested.tar.gz": gzip.compress(_tar({"model.pkl": _SYSTEM}))},
    }
    compress = lzma.compress if name.endswith(".xz") else zlib.compress
    results = {}
    for kind, held in members.items():
        (tmp_path / kind).mkdir()
        bundle = _zip({name: compress(pack(held))})
        results[kind] = _run(tmp_path / kind, "bundle.zip", bundle)

    assert _imports(results["harmful"]) == [f"os.system in bundle.zip::{name} ▸ model.pkl"]
    assert [_exit(result) for result in results.values()] == [1, 0, 2]
    assert len(results["deeper"].unverified) == 1


@pytest.mark.parametrize("name", ["model.gz", "model.bin"])
def test_a_file_compressed_twice_is_read_and_one_compressed_again_is_not(
    tmp_path: Path, name: str
) -> None:
    contents = {
        "pickle": _SYSTEM,
        "zip": _zip({"model.pkl": _SYSTEM}),
        "text": b"a,b\n1,2\n" * 200,
        "again": gzip.compress(_SYSTEM),
    }
    results = {}
    for kind, content in contents.items():
        (tmp_path / kind).mkdir()
        results[kind] = _run(tmp_path / kind, name, lzma.compress(gzip.compress(content)))

    assert [_exit(result) for result in results.values()] == [1, 1, 0, 2]
    assert _unscanned(results["again"]) == ["file is compressed more than twice; not scanned"]


@pytest.mark.parametrize("bundled", [False, True], ids=["on disk", "in an archive"])
def test_a_file_that_decompresses_to_itself_ends_the_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bundled: bool
) -> None:
    held = gzip.compress(b"x")

    def to_itself(source: IO[bytes], head: bytes, *, limit: int, input_limit: int) -> object:
        inflated = inflate(source, head, limit=limit, input_limit=input_limit)
        return None if inflated is None else dataclasses.replace(inflated, data=held)

    monkeypatch.setattr(pickle_opcode, "inflate", to_itself)

    result = (
        _run(tmp_path, "bundle.zip", _zip({"model.gz": held}))
        if bundled
        else _run(tmp_path, "model.gz", held)
    )

    assert (_exit(result), len(result.unverified)) == (2, 1)


_MEMBERS: dict[str, tuple[bytes, int]] = {
    "an array of objects": (_npy("|O", _SYSTEM), 1),
    "an array of numbers": (_npy("<f4", bytes(4)), 0),
    "a harmful pickle compressed": (gzip.compress(_SYSTEM), 1),
    "a harmful zip compressed": (lzma.compress(_zip({"model.pkl": _SYSTEM})), 1),
    "a pickle compressed": (gzip.compress(_CLEAN), 0),
    "a text compressed": (gzip.compress(b"a,b\n1,2\n"), 0),
    "a GGUF compressed": (gzip.compress(_GGUF), 2),
    "a text compressed twice": (gzip.compress(gzip.compress(b"a,b\n1,2\n")), 2),
}


@pytest.mark.parametrize("name", ["weights.gz", "weights.bin.gz", "weights.bin"])
@pytest.mark.parametrize("content", list(_MEMBERS))
@pytest.mark.parametrize(("bundle", "pack"), [("bundle.zip", _zip), ("bundle.tar", _tar)])
def test_a_compressed_member_is_read_as_the_file_it_is_once_extracted(
    tmp_path: Path, bundle: str, pack: Callable[[dict[str, bytes]], bytes], content: str, name: str
) -> None:
    held, expected = _MEMBERS[content]
    member, loose = tmp_path / "member", tmp_path / "loose"
    member.mkdir()
    loose.mkdir()

    results = (
        _run(member, bundle, pack({name: gzip.compress(held)})),
        _run(loose, name, gzip.compress(held)),
    )

    assert [_exit(result) for result in results] == [expected, expected]


def _streams_read(monkeypatch: pytest.MonkeyPatch) -> tuple[list[int], list[int]]:
    """Note the length of each stream read, by whether a budget paid for it: free, then paid."""
    free: list[int] = []
    paid: list[int] = []
    real = pickle_opcode._scan_opcodes

    def noted(
        data: bytes,
        budget: pickle_opcode._OpcodeBudget | None = None,
        *,
        as_pickle: pickle_opcode._AsPickle,
        cut: bool = False,
        storages: StorageSource | None = None,
    ) -> pickle_opcode._OpcodeScan:
        (free if budget is None else paid).append(len(data))
        return real(data, budget, as_pickle=as_pickle, cut=cut, storages=storages)

    monkeypatch.setattr(pickle_opcode, "_scan_opcodes", noted)
    return free, paid


_CHEAP = b"N0" * 40_000
_CHEAP_ARRAY = _npy("|O", _CHEAP)
_WHOLE = 1024 * 1024


@pytest.mark.parametrize(
    ("name", "content", "bound"),
    [
        pytest.param("inner.zip", _CHEAP, _WHOLE, id="a stream named as an archive"),
        pytest.param("inner.zip", _CHEAP_ARRAY, _WHOLE, id="an array named as an archive"),
        pytest.param("a.gz", gzip.compress(gzip.compress(_CHEAP)), _WHOLE, id="a stream"),
        pytest.param("a.gz", gzip.compress(gzip.compress(_CHEAP)), 4096, id="a cut stream"),
        pytest.param("a.gz", gzip.compress(gzip.compress(_CHEAP_ARRAY)), 4096, id="a cut array"),
        pytest.param("a.csv.gz", gzip.compress(gzip.compress(_SYSTEM)), _WHOLE, id="data"),
        pytest.param("a.tgz", gzip.compress(_tar({"N0N0": _CHEAP})), _WHOLE, id="a tar"),
    ],
)
def test_every_stream_in_an_archive_is_paid_for_by_the_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, content: bytes, bound: int
) -> None:
    """Opcodes decompress from next to nothing, and an archive may hold any number of members."""
    free, paid = _streams_read(monkeypatch)
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", bound)

    _run(tmp_path, "bundle.zip", _zip({name: content}))

    assert paid
    assert max(free, default=0) <= pickle_opcode._MAGIC_SNIFF_BYTES


@pytest.mark.parametrize(
    ("pack", "bound"),
    [
        pytest.param(gzip.compress, _WHOLE, id="whole"),
        pytest.param(lambda data: gzip.compress(data) + bytes(9), _WHOLE, id="bytes behind it"),
        pytest.param(lambda data: gzip.compress(data)[:-9], _WHOLE, id="cut"),
        pytest.param(gzip.compress, len(_CHEAP) - 1000, id="past the bound"),
    ],
)
@pytest.mark.parametrize("content", [_CHEAP, _CHEAP_ARRAY], ids=["a stream", "an array"])
@pytest.mark.parametrize("name", ["model.pkl.gz", "model.bin", "model.gz"])
def test_a_stream_compressed_twice_is_paid_for_by_its_file(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    content: bytes,
    pack: Callable[[bytes], bytes],
    bound: int,
) -> None:
    """One codec makes a thousand bytes of one; two make a million."""
    free, paid = _streams_read(monkeypatch)
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", bound)

    _run(tmp_path, name, gzip.compress(pack(content)))

    assert max(paid) >= len(_CHEAP) - 2000
    assert max(free, default=0) <= pickle_opcode._BIN_PROBE_BYTES


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("nested{}.zip", _CHEAP),
        ("weights{}.gz", gzip.compress(gzip.compress(_CHEAP))),
        ("weights{}.bin", gzip.compress(gzip.compress(_CHEAP))),
        ("nested{}.tar.gz", gzip.compress(_CHEAP)),
    ],
)
def test_an_archive_ends_at_the_nested_file_that_spends_its_opcodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, content: bytes
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 1000)
    first, *later = (name.format(index) for index in range(3))
    bundle = _zip(dict.fromkeys((first, *later), content), zipfile.ZIP_DEFLATED)

    reasons = _unscanned(_run(tmp_path, "bundle.zip", bundle))

    assert reasons[-1] == (
        f"zip members hold more than {1000 + len(bundle)} pickle opcodes, the bound for an "
        f"archive of this size; {first} and the members after it not scanned"
    )
    assert not [reason for reason in reasons for each in later if each in reason]


def test_a_nested_file_that_leaves_opcodes_does_not_end_its_archive(tmp_path: Path) -> None:
    members = {"nested.zip": _zip({"model.pkl": _CLEAN}), "model.pkl": _SYSTEM}

    result = _run(tmp_path, "bundle.zip", _zip(members))

    assert (_exit(result), _unscanned(result)) == (1, [])


@pytest.mark.parametrize("bundled", [False, True], ids=["on disk", "in an archive"])
@pytest.mark.parametrize("codecs", [0, 1, 2])
def test_an_archive_pays_for_a_nested_array_header_before_it_is_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, codecs: int, bundled: bool
) -> None:
    """So does a file compressed twice, which may hold a long header in next to nothing."""
    parsed: list[int] = []

    def noted(head: bytes) -> NpyHeader:
        parsed.append(len(head))
        return read_npy_header(head)

    monkeypatch.setattr(pickle_opcode, "read_npy_header", noted)
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 1000)
    content = _npy("<f4", bytes(4), pad=20_000)
    for _ in range(codecs):
        content = gzip.compress(content)
    name = "weights.gz" if codecs else "nested.zip"
    bundle = _zip({name: content}, zipfile.ZIP_DEFLATED)

    result = _run(tmp_path, *(("bundle.zip", bundle) if bundled else (name, content)))

    paid = bundled or codecs == 2
    assert (_exit(result), bool(parsed)) == ((2, False) if paid else (0, True))
    assert bool(_unscanned(result)) == paid


def test_a_budget_covers_its_limit_and_keeps_that_it_refused() -> None:
    budget = pickle_opcode._OpcodeBudget(limit=3)

    counted = [budget.spend(2), budget.spend()]
    kept = budget.over
    refused = budget.spend()

    assert (counted, kept, refused) == ([True, True], False, False)
    assert (budget.spent, budget.over) == (3, True)


def test_no_archive_member_is_judged_for_the_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The inventory lists files on disk, and that judgement reads opcodes no archive pays for."""
    judged: list[int] = []
    real = pickle_opcode._listed_as_pickle

    def noted(head: bytes, *, cut: bool) -> bool:
        judged.append(len(head))
        return real(head, cut=cut)

    monkeypatch.setattr(pickle_opcode, "_listed_as_pickle", noted)
    members = {"nested.zip": _CHEAP, "weights.gz": gzip.compress(gzip.compress(_CHEAP))}

    _run(tmp_path, "bundle.zip", _zip(members))

    assert judged == []


def test_a_member_without_a_suffix_that_is_compressed_twice_is_not_clean(tmp_path: Path) -> None:
    result = _run(
        tmp_path, "bundle.zip", _zip({"blobs/weights": gzip.compress(gzip.compress(_SYSTEM))})
    )

    assert _unscanned(result) == ["zip member is a nested archive (blobs/weights); not scanned"]


_ZSTD = b"\x28\xb5\x2f\xfd" + bytes(60)
_7Z = b"7z\xbc\xaf\x27\x1c" + bytes(60)
_RAR = b"Rar!\x1a\x07\x01\x00" + bytes(60)


@pytest.mark.parametrize(("bundle", "pack"), [("bundle.zip", _zip), ("bundle.tar", _tar)])
@pytest.mark.parametrize(
    ("held", "content"),
    [
        ("weights", _ZSTD),
        ("weights.dat", _ZSTD),
        ("weights.dat", _7Z),
        ("weights.bin", _7Z),
        ("weights.npz", _7Z),
        *(("weights.zip", content) for content in (_ZSTD, _7Z, _RAR, b"070701" + b"0" * 110)),
    ],
)
def test_a_member_nothing_here_opens_is_not_scanned_however_often_compressed(
    tmp_path: Path,
    bundle: str,
    pack: Callable[[dict[str, bytes]], bytes],
    held: str,
    content: bytes,
) -> None:
    exits = []
    for codecs in range(3):
        folder = tmp_path / str(codecs)
        folder.mkdir()
        exits.append(_exit(_run(folder, bundle, pack({held: content}))))
        held, content = f"{held}.gz", gzip.compress(content)

    assert exits == [2, 2, 2]


@pytest.mark.parametrize("held", [_ZSTD, _7Z], ids=["zstd", "7z"])
@pytest.mark.parametrize("name", ["rows.csv.gz", "backup.7z.gz", "events.jsonl.gz"])
def test_a_compressed_member_is_left_alone_under_a_name_it_is_left_alone_by(
    tmp_path: Path, name: str, held: bytes
) -> None:
    result = _run(tmp_path, "bundle.zip", _zip({name: gzip.compress(held)}))

    assert (_exit(result), result.unverified) == (0, ())


@pytest.mark.parametrize("name", ["rows.csv", "notes.txt"])
def test_an_archive_compressed_twice_as_its_name_says_is_not_clean(
    tmp_path: Path, name: str
) -> None:
    """The member it decompresses to is read by its first bytes, whatever its name."""
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()
    held = _zip({"model.pkl": _SYSTEM})
    twice = {f"{name}.gz.gz": gzip.compress(gzip.compress(held))}

    expected = _run(raw, "bundle.zip", _zip({name: held}))
    result = _run(compressed, "bundle.zip", _zip(twice))

    assert _exit(expected) == 1
    assert _unscanned(result) == [f"zip member is a nested archive ({name}.gz.gz); not scanned"]


@pytest.mark.parametrize(
    ("name", "held"),
    [
        ("rows.csv.gz.gz", b"a,b\n1,2\n"),
        ("weights.dat.gz.gz", _zip({"readme.txt": b"hi\n"})),
        ("weights.gz", _CLEAN),
    ],
)
def test_harmless_data_compressed_twice_in_an_archive_stays_quiet(
    tmp_path: Path, name: str, held: bytes
) -> None:
    result = _run(tmp_path, "bundle.zip", _zip({name: gzip.compress(gzip.compress(held))}))

    assert (_exit(result), result.unverified) == (0, ())


@pytest.mark.parametrize("name", ["notes.gz", "notes.txt.gz.gz", "model.bin.gz"])
@pytest.mark.parametrize("bundle", ["bundle.zip", "bundle.tar"])
def test_text_compressed_twice_whose_first_block_reads_as_opcodes_stays_quiet(
    tmp_path: Path, bundle: str, name: str
) -> None:
    """`T` opens a string longer than the block, so only reading on tells the text is no pickle."""
    content = gzip.compress(gzip.compress(b"The quick brown fox, 1.25\n" * 4000))
    pack = _zip if bundle.endswith(".zip") else _tar

    result = _run(tmp_path, bundle, pack({name: content}))
    loose = _run(tmp_path, name, content)

    assert (_exit(result), result.unverified, _exit(loose)) == (0, (), 0)


@pytest.mark.parametrize("held", [_SYSTEM, _zip({"model.pkl": _SYSTEM}), b"a,b\n1,2\n"])
def test_data_compressed_twice_in_an_archive_is_left_alone(tmp_path: Path, held: bytes) -> None:
    content = gzip.compress(gzip.compress(held))

    result = _run(tmp_path, "bundle.zip", _zip({"rows.csv.gz": content}))
    loose = _run(tmp_path, "rows.csv.gz", content)

    assert (_exit(result), _exit(loose)) == (0, 0)


@pytest.mark.parametrize("name", ["weights.gz", "weights.bin", "weights.npy.xz"])
def test_a_compressed_array_of_objects_is_read(tmp_path: Path, name: str) -> None:
    compress = lzma.compress if name.endswith(".xz") else gzip.compress
    harmful, numeric = tmp_path / "harmful", tmp_path / "numeric"
    harmful.mkdir()
    numeric.mkdir()

    found = _run(harmful, name, compress(_npy("|O", _SYSTEM)))
    quiet = _run(numeric, name, compress(_npy("<f4", bytes(4))))

    assert (_exit(found), len(found.findings)) == (1, 1)
    assert (_exit(quiet), quiet.findings, quiet.unverified) == (0, (), ())


def test_a_tar_compressed_under_a_model_name_is_read(tmp_path: Path) -> None:
    result = _run(tmp_path, "model.bin", gzip.compress(_tar({"model.pkl": _SYSTEM})))

    assert _imports(result) == ["os.system in model.bin::model.pkl"]


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tgz", "bundle.gz", "bundle"])
@pytest.mark.parametrize("member", ["inner.zip", "notes.txt", "model.pt", "data.bin"])
def test_a_compressed_tar_that_ends_in_a_zip_it_holds_is_read_as_a_tar_alone(
    tmp_path: Path, name: str, member: str
) -> None:
    clean, harmful = tmp_path / "clean", tmp_path / "harmful"
    clean.mkdir()
    harmful.mkdir()

    quiet = _run(clean, name, gzip.compress(_tar({member: _zip({"model.pkl": _CLEAN})})))
    found = _run(harmful, name, gzip.compress(_tar({member: _zip({"model.pkl": _SYSTEM})})))

    assert (_exit(quiet), quiet.findings, quiet.unverified) == (0, (), ())
    assert (_exit(found), len(found.findings), found.unverified) == (1, 1, ())


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tar.lzma", "bundle.gz", "bundle"])
def test_a_compressed_tar_of_a_wheel_stays_quiet(tmp_path: Path, name: str) -> None:
    compress = _COMPRESSORS[".lzma"] if name.endswith(".lzma") else gzip.compress

    result = _run(tmp_path, name, compress(_tar({"lib.whl": _zip({"lib/__init__.py": b""})})))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.gz", "bundle"])
def test_a_compressed_tar_past_its_bound_is_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    for bound in ("_COMPRESSED_TAR_MIN_BYTES", "_MEMBER_MAX_BYTES"):
        monkeypatch.setattr(pickle_opcode, bound, 1 << 19)

    result = _run(tmp_path, name, gzip.compress(_tar({"rows.csv": bytes(1 << 20)})))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


def _gzip_that_is_a_tar(data: bytes) -> bytes:
    """Store `data` behind a gzip header that is, by its extra field, a tar header too."""
    packer = zlib.compressobj(level=0, wbits=-zlib.MAX_WBITS)
    body = packer.compress(data) + packer.flush() + struct.pack("<II", zlib.crc32(data), len(data))
    entry = tarfile.TarInfo("notes.txt")
    entry.size = len(body)
    header = bytearray(entry.tobuf(tarfile.USTAR_FORMAT))
    header[:12] = b"\x1f\x8b\x08\x04" + bytes(5) + b"\x03" + struct.pack("<H", len(header) - 12)
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header) + body


@pytest.mark.parametrize("name", ["weights.bin", "weights.gz", "weights"])
def test_a_gzip_file_that_is_a_plain_tar_too_has_its_array_read(tmp_path: Path, name: str) -> None:
    short = -len(_gzip_that_is_a_tar(_npy("|O", _SYSTEM))) % tarfile.BLOCKSIZE
    array = _npy("|O", _SYSTEM, pad=short)
    content = _gzip_that_is_a_tar(array)
    assert gzip.decompress(content) == array
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as archive:
        assert len(archive.getmembers()) == 1

    result = _run(tmp_path, name, content)

    assert _imports(result) == [f"os.system in {name}"]
    assert _exit(result) == 1


@pytest.mark.parametrize(
    ("name", "content"),
    [("model.bin", b"7z\xbc\xaf\x27\x1c" + bytes(26)), ("model.gz", b"\x28\xb5\x2f\xfd" * 8)],
    ids=["7z", "zstd"],
)
def test_a_compressed_file_holding_data_no_reader_decompresses_is_not_scanned(
    tmp_path: Path, name: str, content: bytes
) -> None:
    result = _run(tmp_path, name, gzip.compress(content))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


@pytest.mark.parametrize(
    ("members", "reason"),
    [
        pytest.param(
            {
                f"{i}.pkl": b"\x80\x02B" + struct.pack("<I", 40_000) + bytes(40_000)
                for i in range(9)
            },
            "decompress to more than",
            id="bytes",
        ),
        pytest.param({"model.pkl": b"\x80\x02" + b"N0" * 5_000 + b"N."}, "opcodes", id="opcodes"),
    ],
)
def test_what_a_small_compressed_file_costs_is_bounded_by_its_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, members: dict[str, bytes], reason: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_NESTED_MIN_BYTES", 100_000)
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 1_000)

    result = _run(tmp_path, "model.zip.gz", gzip.compress(_zip(members, zipfile.ZIP_DEFLATED)))

    assert [reason in said for said in _unscanned(result)][-1:] == [True]
    assert _exit(result) == 2


def _tar_that_is_a_zip(notes: bytes = b"hi\n") -> bytes:
    """A tar whose first header is a zip's local header too, with that zip's directory behind it."""
    data = bytearray(_with_a_zip_behind(_tar({"notes.txt": notes}), _SYSTEM))
    data[:6] = b"PK\x03\x04\x0a\x00"
    data[148:156] = b" " * 8
    data[148:156] = b"%06o\0 " % sum(data[: tarfile.BLOCKSIZE])
    return bytes(data)


@pytest.mark.parametrize("notes", [b"hi\n", b"hi\n" * 50_000], ids=["small", "past the probe"])
@pytest.mark.parametrize("name", ["bundle.gz", "bundle.tar.gz", "bundle.zip.gz", "bundle.bin"])
def test_a_compressed_file_that_opens_as_a_tar_and_as_a_zip_is_read_as_both(
    tmp_path: Path, name: str, notes: bytes
) -> None:
    content = _tar_that_is_a_zip(notes)
    assert tarfile.TarInfo.frombuf(content[: tarfile.BLOCKSIZE], "utf-8", "strict").isreg()
    assert zipfile.is_zipfile(io.BytesIO(content))

    result = _run(tmp_path, name, gzip.compress(content))

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", ["notes.txt.gz", "GGUF.md.gz", "rows.csv.xz", "app.log.gz"])
def test_compressed_text_that_starts_with_the_letters_of_gguf_stays_quiet(
    tmp_path: Path, name: str
) -> None:
    text = b"GGUF is the file format llama.cpp reads.\n" * 9

    result = _run(tmp_path, name, gzip.compress(text))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("member", ["GGUF-notes.txt", "GGUF", "GGUF "])
def test_a_compressed_tar_whose_first_name_starts_with_the_letters_of_gguf_stays_quiet(
    tmp_path: Path, member: str
) -> None:
    result = _run(tmp_path, "bundle.gz", gzip.compress(_tar({member: b"hi\n"})))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


def _gguf_that_is_a_tar(version: bytes) -> bytes:
    """A tar whose first member's name starts with the letters of GGUF and a format version."""
    block = bytearray(_tar({"GGUF-notes.txt": b"hi\n"}))
    block[4:8] = version
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block[:512])
    assert tarfile.is_tarfile(io.BytesIO(block))
    return bytes(block)


@pytest.mark.parametrize("version", [1, 3, 31])
@pytest.mark.parametrize("order", ["<", ">"], ids=["little-endian", "big-endian"])
@pytest.mark.parametrize("name", ["model.bin.gz", "model.gz", "model.dat"])
def test_a_compressed_gguf_model_that_also_opens_as_a_tar_is_not_scanned(
    tmp_path: Path, name: str, order: str, version: int
) -> None:
    """llama.cpp goes by the first bytes, whatever tar header they are part of."""
    content = _gguf_that_is_a_tar(struct.pack(f"{order}I", version))

    result = _run(tmp_path, name, gzip.compress(content))

    assert f"gzip-compressed file {_FORMAT}" in _unscanned(result)


@pytest.mark.parametrize("version", [bytes(4), b"\x00\x00\x00 ", b"\xff" * 4])
def test_a_compressed_gguf_model_of_a_version_no_release_wrote_is_not_scanned(
    tmp_path: Path, version: bytes
) -> None:
    """Only in a tar is a version needed to tell the model from a member's name."""
    result = _run(tmp_path, "model.gz", gzip.compress(b"GGUF" + version + bytes(80)))

    assert _unscanned(result) == [f"gzip-compressed file {_FORMAT}"]


@pytest.mark.parametrize("name", ["model.pkl.gz", "model.bin.gz", "model.bin", "model.gz"])
def test_hdf5_behind_a_compressed_pickle_is_not_scanned(tmp_path: Path, name: str) -> None:
    result = _run(tmp_path, name, gzip.compress(_CLEAN.ljust(512, b"\0") + _HDF5))

    assert _unscanned(result) == [f"gzip-compressed file {_FORMAT}"]
    assert _exit(result) == 2


def test_compressed_hdf5_with_a_zip_behind_it_is_not_scanned(tmp_path: Path) -> None:
    result = _run(tmp_path, "model.bin.gz", gzip.compress(_with_a_zip_behind(_HDF5, _CLEAN)))

    assert _unscanned(result) == [f"gzip-compressed file {_FORMAT}"]
    assert _exit(result) == 2


@pytest.mark.parametrize("bundled", [False, True], ids=["on disk", "in an archive"])
@pytest.mark.parametrize(
    "name", ["model.onnx.gz", "model.keras.gz", "model.onnx.xz.gz", "model.keras.xz.gz"]
)
def test_a_format_read_elsewhere_is_reported_once_however_often_compressed(
    tmp_path: Path, name: str, bundled: bool
) -> None:
    held = gzip.compress(lzma.compress(b"\x08\x07weights" * 40))

    result = (
        _run(tmp_path, "bundle.zip", _zip({name: held})) if bundled else _run(tmp_path, name, held)
    )

    assert (_exit(result), len(result.unverified)) == (2, 1)


def test_the_codec_that_held_no_pickle_is_the_one_named(tmp_path: Path) -> None:
    result = _run(tmp_path, "model.pkl.gz", gzip.compress(lzma.compress(b"a,b\n1,2\n")))

    assert _unscanned(result) == ["xz-compressed file that is not a pickle stream; not scanned"]


@pytest.mark.parametrize("name", ["data.h5.gz", "data.gz", "data.bin"])
def test_compressed_hdf5_stays_quiet_as_in_an_archive(tmp_path: Path, name: str) -> None:
    result = _run(tmp_path, name, gzip.compress(_HDF5))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("name", ["model.onnx.gz", "model.gguf.gz", "model.safetensors.xz"])
@pytest.mark.parametrize("content", [_CLEAN, _SYSTEM], ids=["clean", "harmful"])
def test_a_pickle_does_not_clear_a_model_no_reader_opens_compressed(
    tmp_path: Path, name: str, content: bytes
) -> None:
    compress = lzma.compress if name.endswith(".xz") else gzip.compress

    result = _run(tmp_path, name, compress(content))

    assert _exit(result) != 0
    assert [reason.endswith(_FORMAT) for reason in _unscanned(result)] == [True]


@pytest.mark.parametrize("name", ["model.gguf.gz", "model.gz", "model", "model.bin", "model.dat"])
def test_a_compressed_gguf_model_is_not_scanned(tmp_path: Path, name: str) -> None:
    result = _run(tmp_path, name, gzip.compress(_GGUF))

    assert _unscanned(result) == [f"gzip-compressed file {_FORMAT}"]
    assert _exit(result) == 2


@pytest.mark.parametrize("held", ["model.onnx", "model.safetensors", "model.tflite"])
@pytest.mark.parametrize("suffix", [".gz", ".xz"])
def test_a_compressed_file_named_as_a_model_no_reader_opens_is_not_scanned(
    tmp_path: Path, held: str, suffix: str
) -> None:
    result = _run(tmp_path, held + suffix, _COMPRESSORS[suffix](b"\x08\x07weights" * 40))

    assert len(_unscanned(result)) == 1
    assert _unscanned(result)[0].endswith(_FORMAT)
    assert _exit(result) == 2


def test_a_compressed_keras_archive_is_not_scanned_and_its_pickles_are_read(
    tmp_path: Path,
) -> None:
    content = _zip({"config.json": b"{}", "model.pkl": _SYSTEM})

    result = _run(tmp_path, "model.keras.gz", gzip.compress(content))

    assert _imports(result) == ["os.system in model.keras.gz::model.pkl"]
    assert _unscanned(result) == [f"gzip-compressed file {_FORMAT}"]


@pytest.mark.parametrize("name", ["data.csv.gz", "notes.txt.xz", "log.gz", "data.h5.gz", "data"])
def test_other_compressed_files_stay_quiet(tmp_path: Path, name: str) -> None:
    result = _run(tmp_path, name, gzip.compress(b"a,b\n1,2\n" * 200))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


def test_a_file_named_as_a_compressed_model_that_is_not_compressed_stays_quiet(
    tmp_path: Path,
) -> None:
    result = _run(tmp_path, "model.onnx.gz", b"version https://example.invalid/spec\n")

    assert (_exit(result), result.unverified) == (0, ())


@pytest.mark.parametrize("more", [0, 200_000])
@pytest.mark.parametrize("name", ["bundle", "bundle.gz", "bundle.tar.gz", "bundle.bin"])
def test_a_compressed_tar_that_starts_as_a_zip_without_a_directory_is_not_scanned(
    tmp_path: Path, name: str, more: int
) -> None:
    raw, compressed = tmp_path / "raw", tmp_path / "compressed"
    raw.mkdir()
    compressed.mkdir()
    whole = _tar_that_is_a_zip()
    content = whole[: whole.rindex(b"PK\x01\x02")] + bytes(more)

    reasons = _unscanned(_run(raw, name, content))
    result = _run(compressed, name, gzip.compress(content))

    assert reasons
    assert _unscanned(result) == reasons


_TAR_AND_ZIP_NAMES = [
    "bundle.gz",
    "bundle",
    "bundle.bin",
    "bundle.pt",
    "bundle.tar",
    "bundle.pth.tar",
    "bundle.zip",
    "bundle.tgz",
    "bundle.tar.gz",
    "bundle.zip.gz",
]


@pytest.mark.parametrize("between", [0, 200_000])
@pytest.mark.parametrize("notes", [b"hi\n", _NOISE], ids=["small", "past the first read"])
@pytest.mark.parametrize("name", _TAR_AND_ZIP_NAMES)
def test_a_zip_behind_a_compressed_tar_is_read(
    tmp_path: Path, name: str, notes: bytes, between: int
) -> None:
    content = _with_a_zip_behind(_tar({"notes.txt": notes}) + bytes(between), _SYSTEM)

    result = _run(tmp_path, name, gzip.compress(content))

    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("past", [1, 10, 21])
@pytest.mark.parametrize("piece", [1000, FURTHEST_END_RECORD, 1 << 20])
def test_a_zip_is_found_where_its_end_lies_across_two_pieces_read(piece: int, past: int) -> None:
    archive = _zip({"notes.txt": b""})
    data = bytes(3 * FURTHEST_END_RECORD - len(archive) + past) + archive
    last = LastBytes()

    for start in range(0, len(data), piece):
        last.take(start, data[start : start + piece])

    end = last.zip_end()
    assert last.size == len(data)
    assert end is not None
    assert end.opens()


@pytest.mark.parametrize(
    "name", ["bundle.gz", "bundle", "bundle.bin", "bundle.tar", "bundle.tar.gz"]
)
def test_a_clean_zip_behind_a_compressed_tar_stays_quiet(tmp_path: Path, name: str) -> None:
    content = _with_a_zip_behind(_tar({"notes.txt": _NOISE}), _CLEAN)

    result = _run(tmp_path, name, gzip.compress(content))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("member", ["inner.tar.gz", "inner.zip", "inner.gz", "inner.bin"])
@pytest.mark.parametrize("archive", ["bundle.zip", "bundle.tar", "bundle.tar.gz"])
def test_a_zip_behind_a_compressed_tar_in_an_archive_is_read(
    tmp_path: Path, archive: str, member: str
) -> None:
    held = gzip.compress(_with_a_zip_behind(_tar({"notes.txt": _NOISE}), _SYSTEM))
    pack = {"bundle.zip": _zip, "bundle.tar": _tar}.get(
        archive, lambda members: gzip.compress(_tar(members))
    )

    result = _run(tmp_path, archive, pack({member: held}))

    assert _imports(result) == [f"os.system in {archive}::{member} ▸ model.pkl"]


@pytest.mark.parametrize("name", _TAR_AND_ZIP_NAMES)
def test_a_zip_behind_a_compressed_tar_past_the_bound_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 1 << 19)
    content = _with_a_zip_behind(_tar({"notes.txt": bytes(1 << 20)}), _SYSTEM)

    result = _run(tmp_path, name, gzip.compress(content))

    assert _unscanned(result) == [
        f"gzip-compressed file larger than {1 << 19} bytes once decompressed; not scanned past "
        "that point"
    ]


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.gz", "bundle"])
def test_what_follows_a_compressed_tar_is_decompressed_within_its_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    for bound in ("_COMPRESSED_TAR_MIN_BYTES", "_MEMBER_MAX_BYTES"):
        monkeypatch.setattr(pickle_opcode, bound, 1 << 19)

    result = _run(tmp_path, name, gzip.compress(_tar({"notes.txt": b"hi\n"}) + bytes(1 << 20)))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


def test_what_follows_a_compressed_tar_in_an_archive_is_paid_for_by_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_NESTED_MIN_BYTES", 3 << 19)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", 1)
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    held = gzip.compress(_tar({"notes.txt": b"hi\n"}) + bytes(1 << 20))

    alone = _run(one, "bundle.zip", _zip({"a.tar.gz": held}))
    result = _run(two, "bundle.zip", _zip({"a.tar.gz": held, "b.tar.gz": held}))

    assert (_exit(alone), _exit(result)) == (0, 2)
    assert ["b.tar.gz" in reason for reason in _unscanned(result)] == [True]


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tgz", "bundle.gz", "bundle"])
def test_other_bytes_behind_a_compressed_tar_stay_quiet(tmp_path: Path, name: str) -> None:
    tar = _tar({"notes.txt": _NOISE, "lib.whl": _zip({"lib/__init__.py": b""})})
    packed = gzip.compress(tar + bytes(1 << 18)) + gzip.compress(b"") + b"signature\n" * 40

    result = _run(tmp_path, name, packed)

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.tgz", "bundle.gz", "bundle"])
def test_a_compressed_tar_that_goes_on_into_damage_is_read_and_not_clean(
    tmp_path: Path, name: str
) -> None:
    packed = gzip.compress(_tar({"model.pkl": _SYSTEM, "notes.txt": _NOISE}) + bytes(1 << 18))

    result = _run(tmp_path, name, packed[:-8] + bytes(8))

    (reason,) = _unscanned(result)
    assert reason.startswith("gzip-compressed file damaged after ")
    assert _imports(result) == [f"os.system in {name}::model.pkl"]


@pytest.mark.parametrize("name", ["bundle.gz", "bundle", "bundle.bin"])
def test_a_compressed_tar_that_starts_as_a_pickle_with_a_zip_behind_it_is_read_as_all_three(
    tmp_path: Path, name: str
) -> None:
    tar = _tar({"cos\nsystem\n(S'id'\ntR.": b"hi\n"})

    result = _run(tmp_path, name, gzip.compress(_with_a_zip_behind(tar, _CLEAN)))

    assert _imports(result) == [f"os.system in {name}"]


@pytest.mark.parametrize("name", ["bundle.tar.gz", "bundle.gz", "bundle"])
def test_a_compressed_tar_of_many_zips_past_the_stream_bound_stays_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 1 << 17)
    document = _zip({"word/document.xml": b"<x/>" * 256})

    result = _run(tmp_path, name, gzip.compress(_tar({f"{i}.docx": document for i in range(200)})))

    assert (_exit(result), result.findings, result.unverified) == (0, (), ())


@pytest.mark.parametrize("member", ["inner.tar.gz", "inner.gz", "inner"])
def test_a_compressed_tar_in_an_archive_reports_the_zip_it_ends_in_once(
    tmp_path: Path, member: str
) -> None:
    held = gzip.compress(_tar({"notes.txt": b"hi\n", "last.zip": _zip({"model.pkl": _CLEAN})}))

    result = _run(tmp_path, "bundle.zip", _zip({member: held}))

    assert (_exit(result), result.findings, len(result.unverified)) == (2, (), 1)


@pytest.mark.parametrize(
    ("name", "content", "examined"),
    [
        ("model.gz", _zip({"model/data.pkl": _CLEAN}), True),
        ("model.gz", _GGUF, False),
        ("model.keras.gz", _zip({"config.json": b"{}"}), True),
        ("model.keras.gz", b"PK\x03\x04" + bytes(64), True),
        ("weights.gz", _npy("<f4", bytes(4)), True),
        ("notes.gz", b"a,b\n1,2\n" * 200, False),
    ],
    ids=["zip", "gguf", "keras", "malformed keras", "array", "text"],
)
def test_a_compressed_file_is_listed_as_examined_only_when_a_model_in_it_was_read(
    tmp_path: Path, name: str, content: bytes, examined: bool
) -> None:
    assert _is_examined(tmp_path / name, gzip.compress(content)) is examined


@pytest.mark.parametrize(
    ("behind", "examined"), [(_zip({"model.pkl": _CLEAN}), True), (b"", False)], ids=["zip", "none"]
)
def test_a_damaged_compressed_file_is_listed_as_examined_when_a_zip_in_it_was_read(
    tmp_path: Path, behind: bytes, examined: bool
) -> None:
    content = gzip.compress(_JUNK + behind) + b"garbage"

    assert _is_examined(tmp_path / "model.bin.gz", content) is examined
