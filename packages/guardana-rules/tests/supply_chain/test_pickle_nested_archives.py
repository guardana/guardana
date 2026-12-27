"""An archive inside an archive is read one level down, within the outer file's bounds.

A person who unpacks a release unpacks the archives inside it too, so a pickle one level
down is judged as one at the top is. A nested archive that cannot be read, one nested
deeper, and a read past the outer file's bounds are never clean. Every archive here is
built in code; nothing is unpickled.
"""

import gzip
import io
import pickle
import pickletools
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO

import pytest
from _zip_entries import write_entry
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import Finding
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain._opcodes import read_opcodes
from guardana.rules.supply_chain._unpacking import UNPACKING_PROBE_BYTES

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00."
_UNSCANNED = "Unscanned model file"
_NESTED = " ▸ "
_FAR_FROM_THE_END = bytes(200 * 1024)
"""Placed after a nested zip, so its end record lies past where the outer file's end is searched."""


def _zip(members: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


def _tar(members: dict[str, bytes], mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _link(name: str, target: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    return info


def _tar_of(*entries: tarfile.TarInfo | tuple[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for entry in entries:
            if isinstance(entry, tarfile.TarInfo):
                archive.addfile(entry)
                continue
            info = tarfile.TarInfo(entry[0])
            info.size = len(entry[1])
            archive.addfile(info, io.BytesIO(entry[1]))
    return buffer.getvalue()


_Builder = Callable[[dict[str, bytes]], bytes]

_OUTERS: dict[str, tuple[str, _Builder]] = {
    "zip": ("release.zip", _zip),
    "tar": ("release.tar", lambda members: _tar({**members, "notes.txt": _FAR_FROM_THE_END})),
    "tar.gz": (
        "release.tar.gz",
        lambda members: _tar({**members, "notes.txt": _FAR_FROM_THE_END}, "w:gz"),
    ),
}
_INNERS: dict[str, tuple[str, _Builder]] = {
    "zip": ("inner.zip", _zip),
    "tar": ("inner.tar", lambda members: _tar({**members, "notes.txt": _FAR_FROM_THE_END})),
}
_SHAPES = {
    "zip-in-zip": ("zip", "zip"),
    "tar-in-zip": ("zip", "tar"),
    "zip-in-tar": ("tar", "zip"),
    "zip-in-tar.gz": ("tar.gz", "zip"),
}


def _nest(root: Path, shape: str, inner_members: dict[str, bytes]) -> tuple[Path, str]:
    """Write an outer archive holding an inner one of `inner_members`; return it and the member."""
    outer, inner = _SHAPES[shape]
    outer_name, build_outer = _OUTERS[outer]
    member, build_inner = _INNERS[inner]
    path = root / outer_name
    path.write_bytes(build_outer({member: build_inner(inner_members)}))
    return path, member


def _scan(root: Path) -> tuple[list[Finding], RuleContext]:
    ctx = RuleContext()
    return list(pickle_opcode.PickleOpcodeRule().run(ArtifactTarget(root), ctx)), ctx


def _gate(root: Path) -> GateOutcome:
    registry = Registry()
    registry.register_rule(pickle_opcode.PickleOpcodeRule())
    result = Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(root)
    )
    return gate_outcome(result, Policy())


def _criticals(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.severity is Severity.CRITICAL]


def _unscanned(findings: list[Finding]) -> list[str]:
    return [f.evidence.summary for f in findings if f.title == _UNSCANNED]


@pytest.mark.parametrize("shape", _SHAPES)
def test_a_pickle_one_level_down_is_found_and_named_through_both_archives(
    tmp_path: Path, shape: str
) -> None:
    path, member = _nest(tmp_path, shape, {"model/evil.pkl": _SYSTEM})

    findings, ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert f"{path.name}::{member}{_NESTED}model/evil.pkl" in critical.evidence.detail
    assert critical.target_ref == str(path)
    assert _unscanned(findings) == []
    assert str(path) in ctx.examined_paths()
    assert _gate(tmp_path) is GateOutcome.FAIL


@pytest.mark.parametrize("shape", _SHAPES)
def test_a_benign_nested_archive_is_clean_and_examined(tmp_path: Path, shape: str) -> None:
    path, _member = _nest(tmp_path, shape, {"model/weights.pkl": _CLEAN, "README.md": b"hi"})

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert ctx.shortfalls() == ()
    assert str(path) in ctx.examined_paths()
    assert _gate(tmp_path) is GateOutcome.PASS


@pytest.mark.parametrize("shape", _SHAPES)
def test_an_archive_nested_two_levels_down_is_unread_not_clean(tmp_path: Path, shape: str) -> None:
    path, member = _nest(tmp_path, shape, {"deeper.zip": _zip({"evil.pkl": _SYSTEM})})
    outer, inner = (_SHAPES[shape][0].partition(".")[0], _SHAPES[shape][1])

    findings, ctx = _scan(tmp_path)

    assert _criticals(findings) == []
    assert _unscanned(findings) == [
        f"{outer} member {member}{_NESTED}{inner} member is a nested archive (deeper.zip); "
        "not scanned"
    ]
    assert [gap.name for gap in ctx.shortfalls()] == [str(path)]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_a_pickle_two_levels_down_under_archive_names_is_unread_not_clean(tmp_path: Path) -> None:
    (tmp_path / "outer.zip").write_bytes(
        _zip({"a.zip": _zip({"b.zip": _zip({"evil.pkl": _SYSTEM})})})
    )

    findings, _ctx = _scan(tmp_path)

    assert _criticals(findings) == []
    assert [s for s in _unscanned(findings) if "nested archive (b.zip)" in s]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def _patched_zip(offset: int, value: int) -> bytes:
    """A stored zip of one pickle whose local header and directory entry carry `value`.

    `offset` is the field's place in the local header; the directory entry holds it two
    bytes further on.
    """
    content = bytearray(_zip({"evil.pkl": _SYSTEM}, zipfile.ZIP_STORED))
    content[offset : offset + 2] = value.to_bytes(2, "little")
    directory = content.rindex(b"PK\x01\x02") + 2
    content[directory + offset : directory + offset + 2] = value.to_bytes(2, "little")
    return bytes(content)


_FLAGS, _METHOD = 6, 8
_STORED = _zip({"evil.pkl": _SYSTEM}, zipfile.ZIP_STORED)


_UNREADABLE = {
    "malformed-zip": ("inner.zip", b"PK\x03\x04" + b"\x00" * 64),
    "cut-zip": ("inner.zip", _zip({"evil.pkl": _SYSTEM, "b.pkl": _CLEAN})[:-30]),
    "encrypted-member": ("inner.zip", _patched_zip(_FLAGS, 0x1)),
    "zstd-member": ("inner.zip", _patched_zip(_METHOD, 93)),
    "bzip2-member": ("inner.zip", _patched_zip(_METHOD, zipfile.ZIP_BZIP2)),
    "malformed-tar": ("inner.tar", b"not a tar at all\n" * 64),
    "cut-tar": ("inner.tar", _tar({"evil.pkl": _SYSTEM + bytes(4096)})[:700]),
    "zstd-tar": ("inner.tar.zst", b"\x28\xb5\x2f\xfd" + bytes(64)),
    "seven-zip": ("inner.zip", b"7z\xbc\xaf\x27\x1c" + bytes(32)),
    "local-entries-only": ("blob.data", _STORED[: _STORED.index(b"PK\x01\x02")]),
}


@pytest.mark.parametrize("case", _UNREADABLE)
@pytest.mark.parametrize("outer", ["zip", "tar"])
def test_a_nested_archive_that_cannot_be_read_is_unread_not_clean(
    tmp_path: Path, outer: str, case: str
) -> None:
    member, content = _UNREADABLE[case]
    outer_name, build_outer = _OUTERS[outer]
    (tmp_path / outer_name).write_bytes(build_outer({member: content}))

    findings, ctx = _scan(tmp_path)

    assert _criticals(findings) == []
    assert _unscanned(findings), findings
    assert any(member in summary for summary in _unscanned(findings)), _unscanned(findings)
    assert [gap.name for gap in ctx.shortfalls()] == [str(tmp_path / outer_name)] * len(
        ctx.shortfalls()
    )
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_a_nested_zip_cut_at_the_member_bound_is_not_read_by_a_decoy_end_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first bytes of a cut member may hold a whole zip; the rest is what a person unpacks."""
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 4096)
    decoy = _zip({"weights.pkl": _CLEAN})
    real = _zip({"evil.pkl": _SYSTEM + bytes(8192)}, zipfile.ZIP_STORED)
    (tmp_path / "release.zip").write_bytes(_zip({"inner.zip": decoy + real}))

    findings, _ctx = _scan(tmp_path)

    assert _criticals(findings) == []
    assert any("inner.zip" in summary for summary in _unscanned(findings)), findings
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_names_that_climb_out_of_a_nested_tar_are_still_read(tmp_path: Path) -> None:
    inner = _tar_of(("../evil.pkl", _SYSTEM), ("/abs/weights.pkl", _CLEAN))
    (tmp_path / "release.zip").write_bytes(_zip({"inner.tar": inner}))

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert f"release.zip::inner.tar{_NESTED}../evil.pkl" in critical.evidence.detail


def test_a_link_out_of_a_nested_tar_is_unread_not_clean(tmp_path: Path) -> None:
    inner = _tar_of(("weights.pkl", _CLEAN), _link("model.pkl", "../../outside.pkl"))
    (tmp_path / "release.zip").write_bytes(_zip({"inner.tar": inner}))

    findings, _ctx = _scan(tmp_path)

    assert _criticals(findings) == []
    assert any("model.pkl" in s and "inner.tar" in s for s in _unscanned(findings)), findings
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


_HIDDEN_TAR = gzip.compress(b"A" * 8192 + _tar({"evil.pkl": _SYSTEM}), mtime=0)
"""A tar `tar` finds after a run of other bytes, which no reading here lists."""


@pytest.mark.parametrize("outer", ["zip", "tar"])
@pytest.mark.parametrize(
    ("name", "data"),
    [("inner.tar.gz", _HIDDEN_TAR), ("inner.tgz", gzip.compress(b"A" * 8192, mtime=0))],
    ids=["tar-after-data", "data-only"],
)
def test_a_member_named_as_a_compressed_tar_is_judged_as_the_loose_file(
    tmp_path: Path, outer: str, name: str, data: bytes
) -> None:
    """A first block of plain data does not clear a member a person unpacks with `tar`."""
    loose = tmp_path / "loose"
    loose.mkdir()
    (loose / name).write_bytes(data)
    outer_name, build = _OUTERS[outer]
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / outer_name).write_bytes(build({name: data}))

    loose_findings, _ = _scan(loose)
    nested_findings, _ = _scan(nested)

    assert _unscanned(loose_findings)
    assert _unscanned(nested_findings) == [
        f"{outer} member {name}{_NESTED}{summary}" for summary in _unscanned(loose_findings)
    ]
    assert _gate(nested) is GateOutcome.INDETERMINATE


def test_a_spelled_separator_inside_a_member_name_stays_apart_from_one(tmp_path: Path) -> None:
    (tmp_path / "release.zip").write_bytes(_zip({"inner.zip\\u25b8 evil.pkl": _SYSTEM}))

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert critical.evidence.detail.endswith("release.zip::inner.zip\\\\u25b8 evil.pkl")


def test_a_separator_inside_a_member_name_cannot_pass_for_a_level(tmp_path: Path) -> None:
    (tmp_path / "release.zip").write_bytes(_zip({f"inner.zip{_NESTED}evil.pkl": _SYSTEM}))

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert _NESTED not in critical.evidence.detail
    assert critical.evidence.detail.endswith("release.zip::inner.zip \\u25b8 evil.pkl")


def test_an_archive_a_codec_no_tar_command_decodes_hides_is_read(tmp_path: Path) -> None:
    """joblib decompresses zlib by its first bytes, whatever the member is named."""
    hidden = zlib.compress(_tar({"evil.pkl": _SYSTEM}))
    (tmp_path / "release.zip").write_bytes(_zip({"weights.dat": hidden}))

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert critical.evidence.detail.endswith(f"release.zip::weights.dat{_NESTED}evil.pkl")
    assert _unscanned(findings) == []


def test_the_member_bound_counts_the_members_read_at_both_levels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_MEMBERS", 3)
    inner = _zip({f"w{index}.pkl": _CLEAN for index in range(3)})
    (tmp_path / "release.zip").write_bytes(
        _zip({"a.pkl": _CLEAN, "b.pkl": _CLEAN, "inner.zip": inner})
    )

    findings, _ctx = _scan(tmp_path)

    assert _unscanned(findings) == [
        f"zip member inner.zip{_NESTED}zip holds 3 members named or shaped as models; "
        "members past the first 0 not scanned"
    ]


def test_the_listing_bound_counts_the_entries_listed_at_both_levels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_MAX_ENTRIES", 4)
    inner = _zip({f"w{index}.pkl": _CLEAN for index in range(3)})
    (tmp_path / "release.zip").write_bytes(
        _zip({"a.pkl": _CLEAN, "b.pkl": _CLEAN, "inner.zip": inner})
    )

    findings, _ctx = _scan(tmp_path)

    [summary] = _unscanned(findings)
    assert summary.startswith(f"zip member inner.zip{_NESTED}"), summary
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_the_peek_bound_counts_the_members_peeked_at_both_levels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_PEEK_MAX_MEMBERS", 2)
    inner = _zip({"notes.txt": b"hi"})
    (tmp_path / "release.zip").write_bytes(_zip({"a.txt": b"a", "b.txt": b"b", "inner.zip": inner}))

    findings, _ctx = _scan(tmp_path)

    [summary] = _unscanned(findings)
    assert summary.startswith(f"zip member inner.zip{_NESTED}zip holds 1 member(s)"), summary


def _torch_zip(data_pkl: bytes) -> bytes:
    return _zip(
        {
            "archive/data.pkl": data_pkl,
            "archive/version": b"3",
            "archive/data/0": b"\x00\x00\x80?" * 16,
        },
        zipfile.ZIP_STORED,
    )


@pytest.mark.parametrize(
    ("data_pkl", "expected"), [(_SYSTEM, 1), (_CLEAN, 0)], ids=["malicious", "benign"]
)
def test_a_torch_checkpoint_inside_a_plain_zip_is_read_as_one(
    tmp_path: Path, data_pkl: bytes, expected: int
) -> None:
    (tmp_path / "release.zip").write_bytes(_zip({"checkpoints/model.pt": _torch_zip(data_pkl)}))

    findings, ctx = _scan(tmp_path)

    assert len(_criticals(findings)) == expected
    assert _unscanned(findings) == []
    assert ctx.shortfalls() == ()


def test_a_keras_archive_inside_a_plain_zip_is_read_and_still_left_to_the_keras_rule(
    tmp_path: Path,
) -> None:
    keras = _zip({"config.json": b"{}", "assets/evil.pkl": _SYSTEM})
    (tmp_path / "release.zip").write_bytes(_zip({"model.keras": keras}))

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert f"release.zip::model.keras{_NESTED}assets/evil.pkl" in critical.evidence.detail
    assert any("does not open inside an archive" in s for s in _unscanned(findings))


def test_a_gguf_model_one_level_down_is_named_unread(tmp_path: Path) -> None:
    inner = _zip({"model.gguf": b"GGUF" + bytes(64)})
    (tmp_path / "release.zip").write_bytes(_zip({"inner.zip": inner}))

    findings, _ctx = _scan(tmp_path)

    assert any("inner.zip" in s and "model.gguf" in s for s in _unscanned(findings)), findings
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_a_zip_found_by_its_first_bytes_under_another_name_is_read(tmp_path: Path) -> None:
    (tmp_path / "release.zip").write_bytes(
        _zip({"docs/manual.pdf": _zip({"evil.pkl": _SYSTEM}, zipfile.ZIP_STORED)})
    )

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert f"docs/manual.pdf{_NESTED}evil.pkl" in critical.evidence.detail


def test_a_tar_also_read_as_a_zip_by_its_end_reports_one_finding(tmp_path: Path) -> None:
    (tmp_path / "release.tar").write_bytes(_tar({"inner.zip": _zip({"evil.pkl": _SYSTEM})}))

    findings, _ctx = _scan(tmp_path)

    [critical] = _criticals(findings)
    assert "posix.system" in critical.evidence.summary or "os.system" in critical.evidence.summary
    assert critical.evidence.summary.count("system") == 1
    assert _unscanned(findings) == []


def test_an_image_layout_blob_stays_an_unread_nested_archive(tmp_path: Path) -> None:
    layer = _tar({"app/model.pkl": _CLEAN}, "w:gz")
    (tmp_path / "image.tar").write_bytes(
        _tar({"blobs/sha256/" + "ab" * 32: layer, "index.json": b"{}"})
    )

    findings, _ctx = _scan(tmp_path)

    assert any("nested archive" in s for s in _unscanned(findings)), findings
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


class _CountedInflater:
    """A zlib decompressor that adds every byte it returns to a shared count."""

    def __init__(self, inner: "zlib._Decompress", count: list[int]) -> None:
        self._inner = inner
        self._count = count

    def decompress(self, data: bytes, max_length: int = 0) -> bytes:
        out = self._inner.decompress(data, max_length)
        self._count[0] += len(out)
        return out

    def flush(self, length: int = zlib.DEF_BUF_SIZE) -> bytes:
        out = self._inner.flush(length)
        self._count[0] += len(out)
        return out

    def __getattr__(self, name: str) -> object:
        return getattr(self._inner, name)


def _count_inflated(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count every byte any zlib decompressor returns during the scan; read `[0]` after."""
    count = [0]
    real = zlib.decompressobj

    def counted(wbits: int = zlib.MAX_WBITS) -> _CountedInflater:
        return _CountedInflater(real(wbits), count)

    monkeypatch.setattr(zlib, "decompressobj", counted)
    return count


_FLOOR = 1024 * 1024
"""The allowance the bomb tests set, small enough to build a bomb past it in memory."""
_MANY = {f"w{index}.pkl": bytes(_FLOOR) for index in range(64)}
_EIGHT = {f"w{index}.pkl": bytes(_FLOOR) for index in range(8)}
_TWO_THIRDS = {"w.pkl": bytes(2 * _FLOOR // 3)}
_SLACK = UNPACKING_PROBE_BYTES + 64 * zipfile.ZipExtFile.MIN_READ_SIZE + 64 * 1024
"""What a nested read may inflate unpaid: a compressed tar's probe, which its header walk
pays for again, a first block per member peeked, and the chunk a decoding stops after."""


class _Sink(io.RawIOBase):
    """A sink that cannot seek, so `zipfile` follows each member with a data descriptor."""

    def __init__(self) -> None:
        self.written = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data: bytes) -> int:  # type: ignore[override]
        self.written += data
        return len(data)


def _described(members: dict[str, bytes], *, declared: int | None = None) -> bytes:
    """A deflated zip whose members end in data descriptors, which an unpacking walk decodes.

    With `declared`, the central directory gives each member that decompressed size instead.
    """
    sink = _Sink()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            with archive.open(name, "w") as member:
                member.write(data)
    content = bytearray(sink.written)
    if declared is not None:
        at = 0
        while (at := content.find(b"PK\x01\x02", at)) >= 0:
            content[at + 24 : at + 28] = declared.to_bytes(4, "little")
            at += 4
    return bytes(content)


def _declared_short(members: dict[str, bytes], under: str = "") -> bytes:
    """A deflated zip whose headers declare each member `under` a prefix one byte long."""
    content = bytearray(_zip(members))
    # Each header's signature, where its size field and its name length and name start.
    for signature, size, length, name in ((b"PK\x01\x02", 24, 28, 46), (b"PK\x03\x04", 22, 26, 30)):
        at = 0
        while (at := content.find(signature, at)) >= 0:
            end = at + name + int.from_bytes(content[at + length : at + length + 2], "little")
            if content[at + name : end].decode().startswith(under):
                content[at + size : at + size + 4] = (1).to_bytes(4, "little")
            at += 4
    return bytes(content)


_OVERRUN = {f"w{index}.pkl": bytes(128 * 1024) for index in range(300)}
"""Members each decoding a chunk past their declared size before the check stops them."""
_PT2 = {
    "m/archive_format": b"pt2",
    "m/version": b"1",
    **{f"m/data/weights/c{index}_config.json": b" " * (4 * _FLOOR) for index in range(20)},
}
_BOMBS: dict[str, tuple[dict[str, bytes], int, int]] = {
    # The walk pays for what it inflates and stops at what is left.
    "walked": ({"inner.zip": _described({"w.pkl": bytes(4 * _FLOOR)})}, 1, 0),
    # Members that declare one byte each; once the allowance is spent no nested archive opens.
    "declared-short": (
        {
            f"i{index}.zip": _described({"w.pkl": bytes(8 * _FLOOR)}, declared=1)
            for index in range(30)
        },
        1,
        0,
    ),
    # Not walked: a member is paid for by its declared size, then checked and read.
    "read": ({"checkpoint.pt": _zip(_MANY)}, 2, 0),
    # A decoding stopped past a member's declared size is paid for up to where it stopped.
    "decoded-past-declared": ({"model.pt": _declared_short(_OVERRUN)}, 1, 0),
    "configs-decoded-past-declared": (
        {
            "model.pt2": _declared_short(
                {
                    "m/archive_format": b"pt2",
                    "m/version": b"1",
                    **{
                        f"m/data/weights/c{index}_config.json": b" " * (128 * 1024)
                        for index in range(300)
                    },
                },
                under="m/data/",
            )
        },
        1,
        0,
    ),
    # A pt2's payload configs are paid for before they are decoded.
    "pt2-configs": ({"model.pt2": _zip(_PT2)}, 1, 0),
    # A codec inside a stored member stops where the allowance does.
    "codec": (
        {"inner.zip": _zip({"w.pkl": zlib.compress(bytes(4 * _FLOOR))}, zipfile.ZIP_STORED)},
        1,
        0,
    ),
    # A compressed tar's header walk stops where the allowance does; the outer archive's
    # own reading of the member, as joblib would decompress it, is bounded as any member's is.
    "compressed-tar": ({"inner.tar.gz": _tar(_EIGHT, "w:gz")}, 1, len(_tar(_EIGHT))),
    # Each compressed tar's walk is paid for, so the second finds the allowance spent; the
    # first, walked whole, is inflated again by its member pass.
    "compressed-tars": (
        {f"inner{index}.tar.gz": _tar(_TWO_THIRDS, "w:gz") for index in range(2)},
        2,
        2 * len(_tar(_TWO_THIRDS)),
    ),
}


@pytest.mark.parametrize("outer", _OUTERS)
def test_an_archive_known_by_its_name_alone_is_read_one_level_down(
    tmp_path: Path, outer: str
) -> None:
    """A zip whose data starts after other bytes is still opened by a tool its name picks."""
    outer_name, build = _OUTERS[outer]
    (tmp_path / outer_name).write_bytes(
        build({"inner.zip": b"not an archive head " + _zip({"evil.pkl": _SYSTEM})})
    )

    findings, _ctx = _scan(tmp_path)

    assert [
        s
        for s in _unscanned(findings)
        if s.startswith(f"{outer.split('.', 1)[0]} member inner.zip{_NESTED}")
    ]


@pytest.mark.parametrize("member", ["inner.zip", ".zip"])
def test_a_text_in_a_nested_zip_that_names_no_model_is_left_alone(
    tmp_path: Path, member: str
) -> None:
    (tmp_path / "bundle.zip").write_bytes(_zip({member: _zip({"run.txt": b"cos\nsystem\n)R."})}))

    findings, _ctx = _scan(tmp_path)

    assert findings == []


@pytest.mark.parametrize("bomb", _BOMBS)
def test_a_nested_bomb_stops_at_the_outer_files_allowance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bomb: str
) -> None:
    """What lies one level down decompresses no more than the outer file allows."""
    members, passes, outside = _BOMBS[bomb]
    monkeypatch.setattr(pickle_opcode, "_NESTED_MIN_BYTES", _FLOOR)
    content = _zip(members, zipfile.ZIP_STORED)
    (tmp_path / "release.zip").write_bytes(content)
    allowance = max(_FLOOR, pickle_opcode._COMPRESSED_TAR_MAX_RATIO * len(content))
    inflated = _count_inflated(monkeypatch)

    findings, _ctx = _scan(tmp_path)

    # `passes` is how often the scan decodes the bytes the allowance paid for.
    assert inflated[0] <= passes * allowance + _SLACK + outside
    spent = f"decompress to more than {allowance} bytes"
    assert [
        s
        for s in _unscanned(findings)
        if spent in s and s.removeprefix("zip member ").split(_NESTED)[0] in members
    ]
    # A walk the allowance stopped is reported as that, not as the walk's own bound.
    assert not [s for s in _unscanned(findings) if "requires inflating" in s]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


_LARGE_CLEAN = pickle.dumps(bytes(400 * 1024), protocol=4)


@pytest.mark.parametrize("build", [_zip, _described], ids=["read", "walked"])
def test_a_benign_nested_member_is_paid_for_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build: Callable[[dict[str, bytes]], bytes]
) -> None:
    """A member walked, checked and read costs the allowance its size once."""
    monkeypatch.setattr(pickle_opcode, "_NESTED_MIN_BYTES", _FLOOR)
    content = _zip({"inner.zip": build({"weights.pkl": _LARGE_CLEAN})}, zipfile.ZIP_STORED)
    (tmp_path / "release.zip").write_bytes(content)
    assert pickle_opcode._COMPRESSED_TAR_MAX_RATIO * len(content) < _FLOOR < 3 * len(_LARGE_CLEAN)

    findings, _ctx = _scan(tmp_path)

    assert findings == []
    assert _gate(tmp_path) is GateOutcome.PASS


def test_opcodes_one_level_down_stop_at_the_outer_archives_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 2000)
    member = b"\x80\x02" + b"N0" * 3000 + b"."
    content = _zip({"inner.zip": _zip({f"p{index}.pkl": member for index in range(3)})})
    (tmp_path / "release.zip").write_bytes(content)
    bound = 2000 + len(content)
    walked = [0]
    real_reader = read_opcodes

    def counting(stream: IO[bytes]) -> Iterator[tuple[pickletools.OpcodeInfo, object]]:
        for item in real_reader(stream):
            walked[0] += 1
            yield item

    monkeypatch.setattr(pickle_opcode, "read_opcodes", counting)

    findings, _ctx = _scan(tmp_path)

    assert walked[0] <= bound
    assert [s for s in _unscanned(findings) if "inner.zip" in s and str(bound) in s], findings
    assert _criticals(findings) == []


_GGUF = b"GGUF\x03" + bytes(83)
_BEHIND_A_CODEC = ["model.zip.gz", "model.tar.lz4", "model.tar.lzma", "model.txz.gz", "a.zip.zst"]


@pytest.mark.parametrize("name", ["inner.zip", "inner.tar.gz", "model.gz", *_BEHIND_A_CODEC])
@pytest.mark.parametrize("outer", list(_OUTERS))
def test_a_gguf_model_named_as_an_archive_is_named_unread(
    tmp_path: Path, outer: str, name: str
) -> None:
    file_name, build = _OUTERS[outer]
    (tmp_path / file_name).write_bytes(build({name: _GGUF}))

    findings, _ = _scan(tmp_path)

    assert len(_unscanned(findings)) == 1
    assert name in _unscanned(findings)[0]


@pytest.mark.parametrize("outer", list(_OUTERS))
def test_a_nested_tar_whose_first_name_spells_the_letters_of_gguf_stays_quiet(
    tmp_path: Path, outer: str
) -> None:
    file_name, build = _OUTERS[outer]
    (tmp_path / file_name).write_bytes(build({"inner.tar": _tar({"GGUF-notes.txt": b"hi\n"})}))

    findings, ctx = _scan(tmp_path)

    assert (findings, list(ctx.shortfalls())) == ([], [])


def test_a_gguf_model_that_is_a_tar_too_is_named_unread_in_an_archive(tmp_path: Path) -> None:
    block = bytearray(_tar({"GGUF-notes.txt": b"hi\n"}))
    block[4:8] = (3).to_bytes(4, "little")
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block[:512])
    (tmp_path / "release.zip").write_bytes(_zip({"model.bin": bytes(block)}))

    findings, _ = _scan(tmp_path)

    assert _unscanned(findings) == [
        "zip member is a GGUF model, a format this scanner does not open inside an archive "
        "(model.bin); not scanned"
    ]


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize("name", _BEHIND_A_CODEC)
@pytest.mark.parametrize("shape", list(_SHAPES))
def test_a_pickle_two_levels_down_under_a_compressed_archive_s_name_is_found(
    tmp_path: Path, shape: str, name: str, pack: Callable[[bytes], bytes]
) -> None:
    """No archive is opened that deep, but the name does not make one of a pickle."""
    path, member = _nest(tmp_path, shape, {name: pack(_SYSTEM)})

    findings, _ = _scan(tmp_path)

    assert [f.evidence.detail for f in _criticals(findings)] == [
        f"os.system in {path.name}::{member}{_NESTED}{name}"
    ]


@pytest.mark.parametrize("name", _BEHIND_A_CODEC)
@pytest.mark.parametrize("shape", list(_SHAPES))
def test_text_two_levels_down_under_a_compressed_archive_s_name_stays_quiet(
    tmp_path: Path, shape: str, name: str
) -> None:
    _nest(tmp_path, shape, {name: b"a,b\n1,2\n" * 9})

    findings, ctx = _scan(tmp_path)

    assert (findings, list(ctx.shortfalls())) == ([], [])


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize("name", [*_BEHIND_A_CODEC, "inner.gz"])
def test_an_archive_two_levels_down_is_unread_whatever_codec_its_name_ends_in(
    tmp_path: Path, name: str, pack: Callable[[bytes], bytes]
) -> None:
    _path, member = _nest(tmp_path, "zip-in-zip", {name: pack(_zip({"model.pkl": _SYSTEM}))})

    findings, _ = _scan(tmp_path)

    assert _unscanned(findings) == [
        f"zip member {member}{_NESTED}zip member is a nested archive ({name}); not scanned"
    ]
