"""A `.keras` archive's members are read for what a load may unpickle.

A `.keras` file is a zip. Keras opens its `model.weights.npz` with
`np.load(..., allow_pickle=True)`, which unpickles every array of Python objects in it,
and the archive's other members are files a by-content loader (`torch.load`, `np.load`)
may be pointed at. Every sample here is bytes built in code: nothing is unpickled and
neither numpy nor Keras is imported.
"""

import collections
import io
import json
import os
import struct
import threading
import zipfile
import zlib
from pathlib import Path
from typing import IO, Any, Literal

import pytest
from _zip_entries import write_entry
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile.model import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import Finding, ShortfallKind
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _reading, pickle_opcode
from guardana.rules.supply_chain._zip import ZSTD_METHOD
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_RULE = "guardana.supply_chain.pickle_opcode"
_TITLE = "Dangerous pickle opcode (arbitrary code on load)"

_SYSTEM = b"cos\nsystem\n(Vid\ntR."
"""A protocol-0 pickle that imports `os.system` and calls it."""

_SYSTEM_V2 = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
"""A protocol-2 pickle that imports `os.system` and calls it."""

_NUMPY_OBJECT_ARRAY = (
    b"\x80\x04\x95\xa3\x00\x00\x00\x00\x00\x00\x00\x8c\x16numpy._core.multiarray\x94"
    b"\x8c\x0c_reconstruct\x94\x93\x94\x8c\x05numpy\x94\x8c\x07ndarray\x94\x93\x94K\x00"
    b"\x85\x94C\x01b\x94\x87\x94R\x94(K\x01K\x04\x85\x94h\x03\x8c\x05dtype\x94\x93\x94"
    b"\x8c\x02O8\x94\x89\x88\x87\x94R\x94(K\x03\x8c\x01|\x94NNNJ\xff\xff\xff\xffJ\xff\xff"
    b"\xff\xffK?t\x94b\x89]\x94(}\x94\x8c\x01a\x94K\x01s]\x94(K\x01K\x02e\x8c\x01s\x94"
    b"C\x01x\x94et\x94b."
)
"""The stream `np.save` writes for `np.array([{"a": 1}, [1, 2], "s", b"x"], dtype=object)`."""

_CONFIG = json.dumps(
    {"class_name": "Sequential", "config": {"name": "sequential", "layers": []}}
).encode()
_METADATA = json.dumps({"keras_version": "3.6.0", "date_saved": "2000-01-01@00:00:00"}).encode()
_HDF5 = b"\x89HDF\r\n\x1a\n" + bytes(2048)
"""The start of an HDF5 file: its signature, then a superblock this rule never reads."""

_METHODS = pytest.mark.parametrize(
    "method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED], ids=["stored", "deflated"]
)


def _npy(descr: str, body: bytes) -> bytes:
    """An NPY file declaring `descr`, laid out as `np.save` writes it, followed by `body`."""
    raw = f"{{'descr': {descr!r}, 'fortran_order': False, 'shape': (1,), }}".encode("latin1")
    raw += b" " * (63 - (10 + len(raw)) % 64) + b"\n"
    return b"\x93NUMPY\x01\x00" + len(raw).to_bytes(2, "little") + raw + body


def _zip(members: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


def _keras(members: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> bytes:
    """A `.keras` archive: its config and metadata, then `members`."""
    return _zip({"metadata.json": _METADATA, "config.json": _CONFIG, **members}, method)


def _npz_weights(arrays: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> dict[str, bytes]:
    return {"model.weights.npz": _zip(arrays, method)}


def _unread(ctx: RuleContext) -> list[str]:
    return [
        gap.detail
        for gap in ctx.shortfalls()
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
        and gap.detail.startswith(f"{_RULE} could not read it: ")
    ]


def _scan(
    tmp_path: Path, content: bytes, name: str = "model.keras"
) -> tuple[list[Finding], RuleContext]:
    """Run the rule alone on one file; return its findings and the context."""
    (tmp_path / name).write_bytes(content)
    ctx = RuleContext()
    return list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx)), ctx


def _critical_details(findings: list[Finding]) -> list[str]:
    return [f.evidence.detail for f in findings if f.severity is Severity.CRITICAL]


@_METHODS
def test_an_object_array_in_the_npz_weights_importing_os_system_is_critical(
    tmp_path: Path, method: int
) -> None:
    # Deflated twice over, the payload's bytes appear nowhere in the file: only opening the
    # npz finds it.
    weights = _npz_weights({"__root__.npy": _npy("|O", _SYSTEM)}, method)
    content = _keras(weights, method)
    if method == zipfile.ZIP_DEFLATED:
        assert b"system" not in content

    findings, ctx = _scan(tmp_path, content)

    assert [(f.severity, f.title) for f in findings] == [(Severity.CRITICAL, _TITLE)]
    assert "os.system" in findings[0].evidence.summary
    assert findings[0].evidence.detail == "os.system in model.keras::model.weights.npz/__root__.npy"
    assert _unread(ctx) == []


@pytest.mark.parametrize(
    "array",
    [_npy("|O", _NUMPY_OBJECT_ARRAY), _npy("<f4", _SYSTEM_V2[:4])],
    ids=["object-array-of-numpy-data", "numeric"],
)
@_METHODS
def test_genuine_npz_weights_are_clean(tmp_path: Path, array: bytes, method: int) -> None:
    findings, ctx = _scan(tmp_path, _keras(_npz_weights({"__root__.npy": array}, method), method))

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize("name", ["model.npz", "weights.npz", "a/model.weights.npz"])
def test_an_npz_keras_does_not_load_as_its_weights_is_read_as_a_nested_archive(
    tmp_path: Path, name: str
) -> None:
    """`np.load` reads the arrays of such a file, and other loaders the pickle beside them."""
    arrays = {"__root__.npy": _npy("<f4", bytes(4)), "data.pkl": _SYSTEM_V2}

    findings, _ctx = _scan(tmp_path, _keras({name: _zip(arrays)}))

    assert _critical_details(findings) == [f"os.system in model.keras::{name} ▸ data.pkl"]


def test_a_torch_pickle_beside_the_config_is_critical(tmp_path: Path) -> None:
    content = _keras({"archive/data.pkl": _SYSTEM_V2, "archive/version": b"3\n"})

    findings, _ctx = _scan(tmp_path, content)

    assert _critical_details(findings) == ["os.system in model.keras::archive/data.pkl"]


def test_an_object_array_member_beside_the_config_is_critical(tmp_path: Path) -> None:
    findings, _ctx = _scan(tmp_path, _keras({"x.npy": _npy("|O", _SYSTEM)}))

    assert _critical_details(findings) == ["os.system in model.keras::x.npy"]


@_METHODS
def test_a_genuine_hdf5_layout_is_clean(tmp_path: Path, method: int) -> None:
    findings, ctx = _scan(tmp_path, _keras({"model.weights.h5": _HDF5}, method))

    assert findings == []
    assert _unread(ctx) == []


def test_a_pickle_prepended_to_the_archive_is_read_as_the_stream_a_loader_reads(
    tmp_path: Path,
) -> None:
    # `zipfile` still finds the members from the end record, while `torch.load` and
    # `pickle.load` read the pickle at byte 0. The zip path adds its own result: the end
    # record declares a directory offset other than where `zipfile` reads it.
    content = _SYSTEM_V2 + _keras({"model.weights.h5": _HDF5})

    findings, ctx = _scan(tmp_path, content)

    assert _critical_details(findings) == ["os.system in model.keras"]
    unread = _unread(ctx)
    assert len(unread) == 1
    assert "zip readers would disagree on its members" in unread[0]


def test_npz_weights_larger_than_the_member_bound_are_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 4096)
    weights = _npz_weights({"__root__.npy": _npy("<f4", bytes(10_000))})

    findings, ctx = _scan(tmp_path, _keras(weights))

    assert _critical_details(findings) == []
    assert any(
        "is an .npz larger than 4096 bytes (model.weights.npz); not scanned" in gap
        for gap in _unread(ctx)
    ), _unread(ctx)


def test_npz_weights_listing_more_entries_than_allowed_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 3)
    arrays = {f"layer{index}.npy": _npy("<f4", bytes(4)) for index in range(5)}

    findings, ctx = _scan(tmp_path, _keras(_npz_weights(arrays)))

    assert _critical_details(findings) == []
    assert any(
        "refuses to list (model.weights.npz: zip declares 5 entries" in gap for gap in _unread(ctx)
    ), _unread(ctx)


def test_npz_members_inflating_past_the_total_bound_stop_the_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 64 * 1024)
    calls: list[str] = []
    real = PickleOpcodeRule._scan_npy_member

    def spy(self: PickleOpcodeRule, report: Any, name: str, *args: Any, **kwargs: Any) -> bool:  # noqa: ANN401
        calls.append(name)
        return real(self, report, name, *args, **kwargs)

    monkeypatch.setattr(PickleOpcodeRule, "_scan_npy_member", spy)
    arrays = {
        "big.npy": _npy("<f4", bytes(200_000)),
        "late.npy": _npy("|O", _SYSTEM),
    }
    weights = _npz_weights(arrays, zipfile.ZIP_DEFLATED)
    assert len(weights["model.weights.npz"]) < 64 * 1024

    findings, ctx = _scan(tmp_path, _keras(weights))

    assert calls == ["model.weights.npz/big.npy"]
    assert _critical_details(findings) == []
    assert any(
        f"members decompress to more than {64 * 1024} bytes (model.weights.npz); "
        "model.weights.npz/big.npy and the members after it not scanned" in gap
        for gap in _unread(ctx)
    ), _unread(ctx)


@pytest.mark.parametrize(("ratio", "read"), [(1, 0), (32, 1)])
def test_what_npz_members_may_inflate_to_grows_with_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ratio: int, read: int
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", 50_000)
    monkeypatch.setattr(pickle_opcode, "_COMPRESSED_TAR_MAX_RATIO", ratio)
    repeated = bytes(value for index in range(5_000) for value in index.to_bytes(2, "big")) * 10
    arrays = {"big.npy": _npy("<f4", repeated), "late.npy": _npy("|O", _SYSTEM)}

    findings, ctx = _scan(tmp_path, _keras(_npz_weights(arrays, zipfile.ZIP_DEFLATED)))

    assert len(_critical_details(findings)) == read
    assert len(_unread(ctx)) == 1 - read


def _npz_with_foreign_methods(after: dict[str, bytes]) -> bytes:
    """An npz whose first members are bzip2, LZMA and zstd, then `after`, stored.

    The zstd member is written stored and its directory entry then declares zstd, which
    `zipfile` cannot write on every Python.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, method in (("a.npy", zipfile.ZIP_BZIP2), ("b.npy", zipfile.ZIP_LZMA)):
            info = zipfile.ZipInfo(name)
            info.compress_type = method
            archive.writestr(info, _npy("|O", _SYSTEM))
        zstd = zipfile.ZipInfo("c.npy")
        archive.writestr(zstd, _npy("<f4", bytes(4)))
        zstd.compress_type = ZSTD_METHOD
        for other, content in after.items():
            write_entry(archive, other, content)
    return buffer.getvalue()


def test_npz_members_np_savez_never_writes_are_never_opened_and_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `zipfile` decompresses bzip2 and LZMA without bounding a read, so a few hundred bytes
    # could inflate to gigabytes: such a member must not be opened at all.
    npz = _npz_with_foreign_methods({"d.npy": _npy("|O", _SYSTEM)})
    content = _keras({"model.weights.npz": npz})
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

    findings, ctx = _scan(tmp_path, content)

    assert "d.npy" in opened, opened
    assert not {"a.npy", "b.npy", "c.npy"} & set(opened), opened
    assert _critical_details(findings) == ["os.system in model.keras::model.weights.npz/d.npy"]
    foreign = [gap for gap in _unread(ctx) if "`np.savez` never writes" in gap]
    assert len(foreign) == 1, _unread(ctx)
    assert "holding 3 member(s)" in foreign[0]
    assert "(model.weights.npz/a.npy first); not scanned" in foreign[0]


def _keras_with_one_member_in(method: int, member: str) -> bytes:
    """A `.keras` whose `member` alone is compressed with `method`; the rest are stored."""
    members = {"metadata.json": _METADATA, "config.json": _CONFIG}
    members.setdefault(member, _npy("|O", _SYSTEM))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name)
            info.compress_type = method if name == member else zipfile.ZIP_STORED
            archive.writestr(info, data)
    return buffer.getvalue()


def _recording_opens(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the name of every zip member opened from now on."""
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
    return opened


_FOREIGN = pytest.mark.parametrize(
    "method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"]
)
_OUTER = pytest.mark.parametrize("member", ["config.json", "model.weights.npz", "x.bin"])


@_FOREIGN
@_OUTER
def test_keras_members_in_a_form_keras_never_writes_are_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: int, member: str
) -> None:
    # `zipfile` decompresses bzip2 and LZMA without bounding a read, so a member of a few
    # hundred bytes could inflate to gigabytes.
    content = _keras_with_one_member_in(method, member)
    opened = _recording_opens(monkeypatch)

    findings, ctx = _scan(tmp_path, content)

    assert member not in opened, opened
    assert _unread(ctx) == [
        f"{_RULE} could not read it: zip holds 1 member(s) compressed in a form Keras never "
        f"writes, which this scanner does not decompress ({member} first); not scanned"
    ]
    assert not _critical_details(findings)


@_FOREIGN
@_OUTER
def test_a_full_scan_never_opens_a_keras_member_in_a_form_keras_never_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: int, member: str
) -> None:
    (tmp_path / "model.keras").write_bytes(_keras_with_one_member_in(method, member))
    runner = Runner(
        registry=Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile=Profile(name="t", policy=Policy()),
    )
    opened = _recording_opens(monkeypatch)

    result = runner.run(ArtifactTarget(tmp_path))

    assert member not in opened, opened
    assert any(
        "compressed in a form Keras never writes" in gap.detail for gap in result.coverage_shortfall
    ), result.coverage_shortfall


def test_npz_weights_written_as_keras_writes_them_are_clean(tmp_path: Path) -> None:
    """Keras streams `np.savez` into the archive, so the npz members carry data descriptors."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as outer:
        write_entry(outer, "metadata.json", _METADATA)
        write_entry(outer, "config.json", _CONFIG)
        with (
            outer.open("model.weights.npz", "w", force_zip64=True) as stream,
            zipfile.ZipFile(stream, "w", allowZip64=True) as npz,
        ):
            for name, array in (("a.npy", _npy("<f4", bytes(4))), ("b.npy", _npy("<i8", bytes(8)))):
                with npz.open(name, "w", force_zip64=True) as entry:
                    entry.write(array)

    findings, ctx = _scan(tmp_path, buffer.getvalue())

    assert findings == []
    assert _unread(ctx) == []


def _local(name: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data)
    sizes = (crc, len(data), len(data), len(name), 0)
    return struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0x21, *sizes) + name + data


def _central(name: bytes, data: bytes, offset: int, comment_bytes: int = 0) -> bytes:
    sizes = (zlib.crc32(data), len(data), len(data), len(name), 0, comment_bytes, 0, 0, 0)
    return struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, 0, 0, 0x21, *sizes, offset) + name


def _split_directory_npz(name: str, loaded_by_old: bytes, loaded_by_new: bytes) -> bytes:
    """An npz whose plain end record and ZIP64 end record lead to different directories.

    The plain record declares directory B, listing `loaded_by_old`; B's one entry carries a
    comment that spans directory A, listing `loaded_by_new`, the ZIP64 end record pointing
    at A and its locator. A `zipfile` that trusts the plain record lists B, one that
    follows the locator lists A; both list one member under the same name.
    """
    key = name.encode()
    padding = 8
    out = bytearray()
    old_at = len(out)
    out += _local(key, loaded_by_old)
    new_at = len(out)
    out += _local(key, loaded_by_new)
    entry_a = _central(key, loaded_by_new, new_at)
    zip64_end_bytes = 56 + padding
    locator_bytes = 20
    b_at = len(out)
    out += _central(key, loaded_by_old, old_at, len(entry_a) + zip64_end_bytes + locator_bytes)
    a_at = len(out)
    out += entry_a
    zip64_end_at = len(out)
    out += struct.pack(
        "<4sQ2H2L4Q", b"PK\x06\x06", 44 + padding, 45, 45, 0, 0, 1, 1, len(entry_a), a_at
    )
    out += bytes(padding)
    out += struct.pack("<4sLQL", b"PK\x06\x07", 0, zip64_end_at, 1)
    out += struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(out) - b_at, b_at, 0)
    return bytes(out)


def test_npz_weights_whose_end_records_disagree_are_unread(tmp_path: Path) -> None:
    # Which directory `zipfile` lists depends on the Python that loads the model, so the
    # array this scan reads may not be the one Keras unpickles.
    npz = _split_directory_npz("__root__.npy", _npy("|O", _SYSTEM), _npy("<f4", bytes(8)))

    findings, ctx = _scan(tmp_path, _keras({"model.weights.npz": npz}))

    assert [f.severity for f in findings] == [Severity.LOW]
    unread = _unread(ctx)
    assert len(unread) == 1, unread
    assert "is an .npz zip readers would disagree on (model.weights.npz)" in unread[0]


def test_genuine_zip64_npz_weights_are_clean(tmp_path: Path) -> None:
    # `np.savez` writes every member with `force_zip64=True`.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for index in range(3):
            with archive.open(f"layer{index}.npy", "w", force_zip64=True) as member:
                member.write(_npy("|O", _NUMPY_OBJECT_ARRAY))

    findings, ctx = _scan(tmp_path, _keras({"model.weights.npz": buffer.getvalue()}))

    assert findings == []
    assert _unread(ctx) == []


def test_an_unreadable_npz_member_does_not_hide_the_members_after_it(tmp_path: Path) -> None:
    # A CRC that does not match fails only that member's read: `np.load` still hands Keras
    # every other array it asks for.
    first = _npy("<f4", b"\x00\x01\x02\x03")
    npz = bytearray(_zip({"a.npy": first, "b.npy": _npy("|O", _SYSTEM)}))
    at = bytes(npz).index(first) + len(first) - 1
    npz[at] ^= 0xFF

    findings, ctx = _scan(tmp_path, _keras({"model.weights.npz": bytes(npz)}))

    assert _critical_details(findings) == ["os.system in model.keras::model.weights.npz/b.npy"]
    assert any(
        "zip member could not be read (model.weights.npz/a.npy); not scanned" in gap
        for gap in _unread(ctx)
    ), _unread(ctx)


def test_npz_weights_that_are_no_zip_past_their_magic_are_unread(tmp_path: Path) -> None:
    findings, ctx = _scan(tmp_path, _keras({"model.weights.npz": b"PK\x03\x04" + bytes(200)}))

    assert _critical_details(findings) == []
    assert any(
        "is no .npz this scanner reads (model.weights.npz: BadZipFile); not scanned" in gap
        for gap in _unread(ctx)
    ), _unread(ctx)


@pytest.mark.parametrize("pickle", [_SYSTEM, _SYSTEM_V2], ids=["protocol-0", "protocol-2"])
def test_a_raw_pickle_saved_as_keras_is_critical(tmp_path: Path, pickle: bytes) -> None:
    # `torch.load`, `pickle.load` and `joblib.load` read it whatever it is named.
    findings, _ctx = _scan(tmp_path, pickle)

    assert _critical_details(findings) == ["os.system in model.keras"]


@pytest.mark.parametrize("content", [b"not a zip at all\n", b""], ids=["text", "empty"])
def test_a_keras_file_that_is_no_zip_is_left_to_the_keras_rule(
    tmp_path: Path, content: bytes
) -> None:
    findings, ctx = _scan(tmp_path, content)

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
def test_a_keras_name_on_a_fifo_never_blocks_the_scan(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "model.keras")
    results: list[list[Finding]] = []
    worker = threading.Thread(
        target=lambda: results.append(
            list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), RuleContext()))
        ),
        daemon=True,
    )

    worker.start()
    worker.join(timeout=10)
    blocked = worker.is_alive()
    if blocked:
        os.close(os.open(tmp_path / "model.keras", os.O_WRONLY | os.O_NONBLOCK))
        worker.join(timeout=10)

    assert not blocked
    assert results == [[]]


def test_a_keras_file_has_its_members_marked_read_and_its_config_unread(tmp_path: Path) -> None:
    # Its config is the Keras rule's to clear: marked here, a profile without that rule
    # would count an unread config as examined.
    for name, content in {
        "clean.keras": _keras({"model.weights.h5": _HDF5}),
        "npz.keras": _keras(_npz_weights({"__root__.npy": _npy("|O", _NUMPY_OBJECT_ARRAY)})),
        "payload.keras": _keras({"x.npy": _npy("|O", _SYSTEM)}),
    }.items():
        (tmp_path / name).write_bytes(content)
    ctx = RuleContext()

    findings = list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx))

    assert _critical_details(findings), "nothing was read, so this measures nothing"
    names = {"clean.keras", "npz.keras", "payload.keras"}
    assert ctx.examined_formats() == {(str(tmp_path / name), "keras-members") for name in names}
    assert ctx.unread_formats() == {(str(tmp_path / name), "keras") for name in names}


def test_a_full_scan_reports_the_npz_weights_payload(tmp_path: Path) -> None:
    weights = _npz_weights({"__root__.npy": _npy("|O", _SYSTEM)}, zipfile.ZIP_DEFLATED)
    (tmp_path / "model.keras").write_bytes(_keras(weights, zipfile.ZIP_DEFLATED))
    runner = Runner(
        registry=Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile=Profile(name="t", policy=Policy()),
    )

    result = runner.run(ArtifactTarget(tmp_path))

    assert [
        f.evidence.detail
        for f in result.findings
        if f.rule_id == _RULE and f.severity is Severity.CRITICAL
    ] == ["os.system in model.keras::model.weights.npz/__root__.npy"]


def test_genuine_keras_files_cost_this_rule_at_most_two_opens_each(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for index in range(50):
        (tmp_path / f"model{index}.keras").write_bytes(_keras({"model.weights.h5": _HDF5}))
    opens: collections.Counter[str] = collections.Counter()
    real_open, real_read = _reading.open_regular, _reading.read_bytes_bounded

    def open_regular(path: Path) -> io.FileIO:
        opens[Path(path).name] += 1
        return real_open(path)

    def read_bytes_bounded(path: Path, limit: int) -> tuple[bytes, bool] | None:
        opens[Path(path).name] += 1
        return real_read(path, limit)

    monkeypatch.setattr(pickle_opcode, "open_regular", open_regular)
    monkeypatch.setattr(pickle_opcode, "read_bytes_bounded", read_bytes_bounded)
    ctx = RuleContext()

    findings = list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx))

    assert findings == []
    assert len(opens) == 50, f"not every file was opened, so this measures nothing: {opens}"
    assert max(opens.values()) <= 2, dict(opens)


@pytest.mark.parametrize("count", [1, 40])
def test_npz_weights_cost_one_array_read_per_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    calls: list[str] = []
    real = PickleOpcodeRule._scan_npy_member

    def spy(self: PickleOpcodeRule, report: Any, name: str, *args: Any, **kwargs: Any) -> bool:  # noqa: ANN401
        calls.append(name)
        return real(self, report, name, *args, **kwargs)

    monkeypatch.setattr(PickleOpcodeRule, "_scan_npy_member", spy)
    arrays = {f"layer{index}.npy": _npy("|O", _NUMPY_OBJECT_ARRAY) for index in range(count)}

    findings, ctx = _scan(tmp_path, _keras(_npz_weights(arrays, zipfile.ZIP_DEFLATED)))

    assert findings == []
    assert _unread(ctx) == []
    assert len(calls) == count
