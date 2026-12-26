"""A member not named as a model is read when the same file, extracted, would be.

An NPY array or a `PROTO` stream is read under any name, in a zip and in a tar alike. A
member named as a loose file that is judged by its content (no suffix, `.dat`, a codec or
an HDF5 suffix) is judged by its first bytes the same way. Everything here is built in
code; nothing is unpickled.
"""

import bz2
import gzip
import io
import lzma
import stat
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
from guardana.rules.supply_chain import _tar, pickle_opcode
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_PROTO_2 = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_PROTOCOL_0 = b"cos\nsystem\n(Vid\ntR."
_STACK_GLOBAL = b"\x8c\x02os\x8c\x06system\x93\x8c\x02id\x85R."
_HDF5 = b"\x89HDF\r\n\x1a\n" + bytes(504)
_CRITICAL = "Dangerous pickle opcode (arbitrary code on load)"
_UNSCANNED = "Unscanned model file"


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


def _tar_packer(mode: str) -> Callable[[dict[str, bytes]], bytes]:
    def pack(members: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    return pack


def _linked_tar(mode: str, link: tarfile.TarInfo, target: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        info = tarfile.TarInfo(target)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
        archive.addfile(link)
    return buffer.getvalue()


_ARCHIVES = [
    pytest.param("bundle.zip", _zip, id="zip"),
    pytest.param("bundle.tar", _tar_packer("w"), id="tar"),
    pytest.param("bundle.tar.gz", _tar_packer("w:gz"), id="tar.gz"),
    pytest.param("bundle.tar.xz", _tar_packer("w:xz"), id="tar.xz"),
]
_TARS = _ARCHIVES[1:]


def _scan(root: Path) -> tuple[list[tuple[str, str]], RuleContext]:
    ctx = RuleContext()
    findings = [
        (f.title, f.target_ref.rsplit("/", 1)[-1])
        for f in PickleOpcodeRule().run(ArtifactTarget(root), ctx)
    ]
    return findings, ctx


def _unread(ctx: RuleContext) -> list[str]:
    return [gap.name for gap in ctx.shortfalls() if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT]


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize(
    ("member", "content"),
    [
        pytest.param("weights", _PROTOCOL_0, id="no suffix, protocol 0"),
        pytest.param("ckpt/model", _STACK_GLOBAL, id="no suffix, STACK_GLOBAL without PROTO"),
        pytest.param("weights", gzip.compress(_PROTOCOL_0), id="no suffix, gzip"),
        pytest.param("model.h5", _PROTOCOL_0, id="h5, protocol 0"),
        pytest.param(
            "model.hdf5", _PROTOCOL_0 + bytes(512 - len(_PROTOCOL_0)) + _HDF5, id="userblock"
        ),
        pytest.param("model.WEIGHTS", _STACK_GLOBAL, id="weights, upper case"),
        pytest.param("model.dat", _PROTOCOL_0, id="dat"),
        pytest.param("clf.gz", gzip.compress(_PROTOCOL_0), id="gz"),
        pytest.param("clf.xz", lzma.compress(_STACK_GLOBAL), id="xz"),
    ],
)
def test_a_member_judged_by_content_is_read_when_it_is_a_pickle(
    tmp_path: Path,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
    member: str,
    content: bytes,
) -> None:
    (tmp_path / archive).write_bytes(pack({member: content, "README.txt": b"hello\n"}))

    findings, ctx = _scan(tmp_path)

    assert findings == [(_CRITICAL, archive)]
    assert _unread(ctx) == []


@pytest.mark.parametrize(("archive", "pack"), _TARS)
@pytest.mark.parametrize("member", ["notes.txt", "data.json", "model.h5", "weights", "w.hdf5"])
def test_a_tar_member_that_starts_as_a_pickle_is_read_whatever_its_name(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes], member: str
) -> None:
    (tmp_path / archive).write_bytes(pack({member: _PROTO_2}))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_CRITICAL, archive)]


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize(
    ("member", "content"),
    [
        ("LICENSE", b"Permission is hereby granted, free of charge, to any person\n"),
        ("Makefile", b"all:\n\tpython -m build\n"),
        ("run", b"\x7fELF\x02\x01\x01" + bytes(64)),
        ("table.dat", bytes(range(256)) * 4),
        ("data/train.h5", _HDF5 + bytes(range(256)) * 8),
        ("layer.weights", bytes(range(256)) * 8),
        ("notes.txt", _PROTOCOL_0),
        ("values", gzip.compress(b"1.0 2.0 3.0\n" * 100)),
        ("data.csv.gz", gzip.compress(b"a,b\n1,2\n" * 500)),
        ("logs.xz", lzma.compress(b"started\n" * 500)),
        ("layers.tar.gz", gzip.compress(_tar_packer("w")({"README": b"hello\n"}))),
    ],
)
def test_a_member_whose_extracted_file_no_loader_reads_stays_quiet(
    tmp_path: Path,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
    member: str,
    content: bytes,
) -> None:
    (tmp_path / archive).write_bytes(pack({member: content}))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert _unread(ctx) == []


_TORCH_ZIP = _zip({"archive/data.pkl": _PROTO_2, "archive/version": b"3\n"})


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize(
    ("member", "content"),
    [
        pytest.param("checkpoint", _TORCH_ZIP, id="a zip"),
        pytest.param("inner", _tar_packer("w")({"model.pkl": _PROTO_2}), id="a tar"),
    ],
)
def test_a_member_judged_by_content_that_is_an_archive_is_not_cleared(
    tmp_path: Path,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
    member: str,
    content: bytes,
) -> None:
    (tmp_path / archive).write_bytes(pack({member: content}))

    findings, ctx = _scan(tmp_path)

    assert (_UNSCANNED, archive) in findings
    assert _unread(ctx) == [str(tmp_path / archive)]


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
def test_a_pickle_whose_import_lies_past_the_peeked_block_is_read_on(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes]
) -> None:
    padding = b"(" * (4 * pickle_opcode._PEEK_HEAD_BYTES)
    (tmp_path / archive).write_bytes(pack({"weights": padding + _PROTOCOL_0}))

    findings, _ctx = _scan(tmp_path)

    assert (_CRITICAL, archive) in findings


@pytest.mark.parametrize(("archive", "pack"), _TARS)
def test_tar_members_are_peeked_up_to_a_count(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
) -> None:
    monkeypatch.setattr(pickle_opcode, "_PEEK_MAX_MEMBERS", 3)
    (tmp_path / archive).write_bytes(pack({f"notes/{i}": b"plain text\n" for i in range(5)}))

    findings, ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, archive)]
    detail = next(gap.detail for gap in ctx.shortfalls())
    assert "tar holds 2 member(s)" in detail
    assert "first bytes" in detail


@pytest.mark.parametrize(("archive", "pack"), _TARS)
def test_tar_members_named_as_data_are_not_counted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
) -> None:
    monkeypatch.setattr(pickle_opcode, "_PEEK_MAX_MEMBERS", 3)
    members = {
        f"{i:06d}.{kind}": bytes(range(256)) * 20 for i in range(6) for kind in ("jpg", "cls")
    }
    (tmp_path / archive).write_bytes(pack(members))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


@pytest.mark.parametrize(("archive", "pack"), _TARS)
def test_tar_members_are_peeked_up_to_a_byte_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
) -> None:
    monkeypatch.setattr(pickle_opcode, "_PEEK_MAX_BYTES", 1000)
    members = {f"notes/{i}": b"plain text\n" * 40 for i in range(4)}
    (tmp_path / archive).write_bytes(pack(members))

    findings, ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, archive)]
    assert "tar holds 2 member(s)" in next(gap.detail for gap in ctx.shortfalls())


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
def test_peeking_judges_no_more_than_one_block_per_member(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
) -> None:
    walked: list[int] = []
    real = pickle_opcode._scan_opcodes

    def counting(data: bytes, *args: object, **kwargs: object) -> object:
        walked.append(len(data))
        return real(data, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(pickle_opcode, "_scan_opcodes", counting)
    member_bytes = bytes(range(256)) * 1024
    members = {f"shards/{i}": member_bytes for i in range(20)}
    members |= {f"notes/{i}.txt": member_bytes for i in range(20)}
    (tmp_path / archive).write_bytes(pack(members))

    findings, _ctx = _scan(tmp_path)

    assert findings == []
    assert walked.count(pickle_opcode._PEEK_HEAD_BYTES) <= len(members)
    assert len(member_bytes) not in walked


def _symlink(name: str, target: str) -> tarfile.TarInfo:
    link = tarfile.TarInfo(name)
    link.type = tarfile.SYMTYPE
    link.linkname = target
    return link


def _hardlink(name: str, target: str) -> tarfile.TarInfo:
    link = tarfile.TarInfo(name)
    link.type = tarfile.LNKTYPE
    link.linkname = target
    return link


@pytest.mark.parametrize(
    "link", [_symlink("weights", "notes.txt"), _hardlink("weights", "notes.txt")]
)
def test_a_tar_link_named_for_content_is_read_as_the_member_it_names(
    tmp_path: Path, link: tarfile.TarInfo
) -> None:
    (tmp_path / "bundle.tar").write_bytes(_linked_tar("w", link, "notes.txt", _PROTOCOL_0))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_CRITICAL, "bundle.tar")]


@pytest.mark.parametrize(
    "link", [_symlink("weights", "notes.txt"), _hardlink("weights", "notes.txt")]
)
def test_a_compressed_tar_link_to_a_pickle_it_cannot_read_back_is_not_cleared(
    tmp_path: Path, link: tarfile.TarInfo
) -> None:
    (tmp_path / "bundle.tar.gz").write_bytes(_linked_tar("w:gz", link, "notes.txt", _PROTOCOL_0))

    findings, ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, "bundle.tar.gz")]
    assert "link a compressed tar is not read back for (weights)" in next(
        gap.detail for gap in ctx.shortfalls()
    )


def test_a_compressed_tar_link_to_an_archive_it_cannot_read_back_is_not_cleared(
    tmp_path: Path,
) -> None:
    """The archive the link opens is read one level down, as the loose file it names would be."""
    (tmp_path / "bundle.tar.gz").write_bytes(
        _linked_tar("w:gz", _symlink("ckpt", "x.txt"), "x.txt", _TORCH_ZIP)
    )

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_CRITICAL, "bundle.tar.gz")]


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_tar_link_to_text_stays_quiet(tmp_path: Path, mode: str) -> None:
    (tmp_path / ("bundle.tar" if mode == "w" else "bundle.tar.gz")).write_bytes(
        _linked_tar(mode, _symlink("COPYING", "LICENSE.txt"), "LICENSE.txt", b"MIT License\n")
    )

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert _unread(ctx) == []


def _tree(mode: str, entries: list[tuple[str, str, bytes]]) -> bytes:
    """A tar of `(kind, name, payload)` entries: a file, a directory or a symlink to `payload`."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        for kind, name, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif kind == "link":
                info.type = tarfile.SYMTYPE
                info.linkname = payload.decode()
                archive.addfile(info)
            else:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


_THROUGH_A_LINKED_DIRECTORY = [
    ("dir", "real", b""),
    ("file", "real/data.txt", _PROTOCOL_0),
    ("link", "d", b"real"),
    ("link", "weights", b"d/data.txt"),
]
_UP_FROM_A_LINKED_DIRECTORY = [
    ("file", "data.txt", b"plain text\n"),
    ("dir", "x", b""),
    ("dir", "x/y", b""),
    ("file", "x/data.txt", _PROTOCOL_0),
    ("link", "sub", b"x/y"),
    ("link", "weights", b"sub/../data.txt"),
]


@pytest.mark.parametrize(
    "entries",
    [
        pytest.param(_THROUGH_A_LINKED_DIRECTORY, id="through"),
        pytest.param(_UP_FROM_A_LINKED_DIRECTORY, id="up from"),
    ],
)
def test_a_link_is_judged_by_the_member_it_opens_once_extracted(
    tmp_path: Path, entries: list[tuple[str, str, bytes]]
) -> None:
    (tmp_path / "bundle.tar").write_bytes(_tree("w", entries))
    (tmp_path / "bundle.tar.gz").write_bytes(_tree("w:gz", entries))

    findings, _ctx = _scan(tmp_path)

    assert sorted(findings) == [(_CRITICAL, "bundle.tar"), (_UNSCANNED, "bundle.tar.gz")]


@pytest.mark.parametrize(
    "links",
    [
        pytest.param([("link", "a", b"b"), ("link", "b", b"a")], id="cycle"),
        pytest.param(
            [("link", f"d{i}", f"d{i + 1}".encode()) for i in range(40)]
            + [("link", "d40", b"real")],
            id="past the hop bound",
        ),
    ],
)
@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_link_through_directory_links_no_file_system_follows_is_unread(
    tmp_path: Path, mode: str, links: list[tuple[str, str, bytes]]
) -> None:
    entries = [("file", "real/x.txt", _PROTOCOL_0), *links, ("link", "weights", b"a/x.txt")]
    if links[0][1] == "d0":
        entries[-1] = ("link", "weights", b"d0/x.txt")
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.tar")}
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


_ELF = b"\x7fELF\x02\x01\x01" + bytes(64)


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_links_of_a_merged_usr_tree_report_only_the_links_leading_outside_it(
    tmp_path: Path, mode: str
) -> None:
    """An absolute link, or one to nothing in the archive, may open any file once unpacked.

    A copy unpacked elsewhere than `/` resolves an absolute link outside the archive; the
    relative links that reach a member or a directory stay quiet.
    """
    entries = [
        ("dir", "usr", b""),
        ("dir", "usr/bin", b""),
        ("file", "usr/bin/busybox", _ELF),
        ("file", "usr/bin/python3.12", _ELF),
        ("dir", "usr/lib", b""),
        ("dir", "usr/lib/systemd", b""),
        ("file", "usr/lib/systemd/systemd", _ELF),
        ("link", "bin", b"usr/bin"),
        ("link", "sbin", b"usr/sbin"),
        ("dir", "usr/sbin", b""),
        ("link", "usr/sbin/init", b"../lib/systemd/systemd"),
        ("link", "usr/bin/python3", b"python3.12"),
        ("link", "usr/bin/sh", b"/usr/bin/busybox"),
        ("link", "usr/bin/pager", b"/bin/busybox"),
        ("link", "usr/bin/pidof", b"/sbin/killall5"),
        ("dir", "etc", b""),
        ("link", "etc/localtime", b"/usr/share/zoneinfo/UTC"),
        ("dir", "etc/alternatives", b""),
        ("link", "etc/alternatives/pager", b"/bin/busybox"),
    ]
    (tmp_path / "rootfs.tar").write_bytes(_tree(mode, entries))

    findings, ctx = _scan(tmp_path)

    reported = sorted(gap.detail for gap in ctx.shortfalls())
    absolute = [
        "etc/alternatives/pager",
        "etc/localtime",
        "usr/bin/pager",
        "usr/bin/pidof",
        "usr/bin/sh",
    ]
    assert set(findings) == {(_UNSCANNED, "rootfs.tar")}
    assert len(reported) == len(absolute), reported
    for line, link in zip(reported, absolute, strict=True):
        assert f"({link})" in line


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize(
    "member", ["ckpt.v1\\weights", "weights.", "weights. ", "model.h5.", "w.pkl ", "w.pkl."]
)
def test_a_member_is_judged_under_the_name_it_is_extracted_as(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes], member: str
) -> None:
    (tmp_path / archive).write_bytes(pack({member: _STACK_GLOBAL}))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_CRITICAL, archive)]


_ZSTD = b"\x28\xb5\x2f\xfd\x04\x58" + bytes(range(200))
_LOOSE_PAYLOADS = {
    "protocol 0": _PROTOCOL_0,
    "STACK_GLOBAL": _STACK_GLOBAL,
    "PROTO": _PROTO_2,
    "gzip": gzip.compress(_PROTOCOL_0),
    "xz": lzma.compress(_STACK_GLOBAL),
    "bz2": bz2.compress(_PROTOCOL_0),
    "zlib": zlib.compress(_PROTOCOL_0),
    "torch zip": _TORCH_ZIP,
    "legacy torch tar": _tar_packer("w")({"pickle": _PROTO_2}),
    "gzip of a tar": gzip.compress(_tar_packer("w")({"model.pkl": _PROTO_2})),
    "zstd": _ZSTD,
    "text": b"cat\ndog\n" * 50,
    "gzip of text": gzip.compress(b"a,b\n1,2\n" * 100),
}
_LOOSE_NAMES = [
    "weights",
    "README",
    "weights.dat",
    "clf.gz",
    "clf.xz",
    "clf.bz2",
    "clf.z",
    "clf.lzma",
    "clf.lz4",
    "clf.zst",
    "model.pkl.zst",
    "data.jsonl.zst",
]


def _verdict(root: Path) -> str:
    findings, ctx = _scan(root)
    if findings:
        return "found"
    return "unread" if ctx.shortfalls() else "clean"


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
def test_a_member_is_never_cleared_where_the_same_file_loose_is_not(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes]
) -> None:
    weaker = []
    for payload, data in _LOOSE_PAYLOADS.items():
        for name in _LOOSE_NAMES:
            case = tmp_path / f"{payload}-{name}"
            (case / "loose").mkdir(parents=True)
            (case / "loose" / name).write_bytes(data)
            (case / "member").mkdir()
            (case / "member" / archive).write_bytes(pack({name: data}))
            loose, member = _verdict(case / "loose"), _verdict(case / "member")
            if loose != "clean" and member == "clean":
                weaker.append((payload, name, loose))

    # A loose file is also reported when its name promises a pickle that its bytes are not.
    assert weaker == [("gzip of text", "model.pkl.zst", "found")]


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
def test_a_zstd_member_named_as_data_stays_quiet(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes]
) -> None:
    (tmp_path / archive).write_bytes(pack({"shards/data.jsonl.zst": _ZSTD}))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert _unread(ctx) == []


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize("member", ["bundle.zip", "inner.tar", "layers.tar.gz", "layers.tgz"])
@pytest.mark.parametrize(
    "content", [_PROTOCOL_0, gzip.compress(_STACK_GLOBAL)], ids=["protocol 0", "gzip"]
)
def test_a_pickle_under_an_archive_name_is_found(
    tmp_path: Path,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
    member: str,
    content: bytes,
) -> None:
    """Read as a loose file so named is: gzip that holds no tar is one a tar command may unpack."""
    (tmp_path / archive).write_bytes(pack({member: content}))
    unread = content != _PROTOCOL_0

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_CRITICAL, archive), *([(_UNSCANNED, archive)] if unread else [])]


def _chain(mode: str, hops: int) -> bytes:
    entries = [("file", "data.txt", _PROTOCOL_0), ("link", "l0.txt", b"data.txt")]
    entries += [("link", f"l{i}.txt", f"l{i - 1}.txt".encode()) for i in range(1, hops)]
    entries.append(("link", "weights", f"l{hops - 1}.txt".encode()))
    return _tree(mode, entries)


def test_a_link_chain_past_the_hop_bound_is_unread(tmp_path: Path) -> None:
    (tmp_path / "bundle.tar").write_bytes(_chain("w", 40))
    (tmp_path / "bundle.tar.gz").write_bytes(_chain("w:gz", 40))

    findings, ctx = _scan(tmp_path)

    assert sorted(findings) == [(_UNSCANNED, "bundle.tar"), (_UNSCANNED, "bundle.tar.gz")]
    assert len([gap for gap in ctx.shortfalls() if "(weights)" in gap.detail]) == 2


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_each_link_is_followed_once_however_many_links_reach_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    steps: list[int] = []
    real = _tar.TarListing._step

    def counting(
        self: _tar.TarListing, position: int, *, unpacked: bool, fold: bool, elsewhere: bool
    ) -> object:
        steps.append(position)
        return real(self, position, unpacked=unpacked, fold=fold, elsewhere=elsewhere)

    monkeypatch.setattr(_tar.TarListing, "_step", counting)
    hops, links = 20, 300
    entries = [("file", "data.txt", b"plain text\n"), ("link", "l0.txt", b"data.txt")]
    entries += [("link", f"l{i}.txt", f"l{i - 1}.txt".encode()) for i in range(1, hops)]
    entries += [("link", f"w{i}", f"l{hops - 1}.txt".encode()) for i in range(links)]
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == []
    # Once for each walk: `tarfile`'s, a copy unpacked at `/` comparing names exactly or folded,
    # and one unpacked elsewhere comparing them folded.
    assert len(steps) <= 4 * (hops + links)


@pytest.mark.parametrize(("mode", "verdict"), [("w", _CRITICAL), ("w:gz", _UNSCANNED)])
def test_a_link_to_a_member_listed_with_an_absolute_name_is_read(
    tmp_path: Path, mode: str, verdict: str
) -> None:
    entries = [("file", "/abs/notes.txt", _PROTOCOL_0), ("link", "weights", b"abs/notes.txt")]
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(verdict, "bundle.tar")]


def _hard_linked(mode: str, entries: list[tuple[str, str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        for kind, name, payload in entries:
            info = tarfile.TarInfo(name)
            if kind in ("link", "hard"):
                info.type = tarfile.SYMTYPE if kind == "link" else tarfile.LNKTYPE
                info.linkname = payload.decode()
                archive.addfile(info)
            else:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


@pytest.mark.parametrize(("mode", "verdict"), [("w", _CRITICAL), ("w:gz", _UNSCANNED)])
def test_a_hard_link_is_judged_by_a_later_member_written_through_it(
    tmp_path: Path, mode: str, verdict: str
) -> None:
    entries = [
        ("file", "notes.txt", b"plain text\n"),
        ("hard", "weights", b"notes.txt"),
        ("file", "notes.txt", _PROTOCOL_0),
    ]
    (tmp_path / "bundle.tar").write_bytes(_hard_linked(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(verdict, "bundle.tar")]


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_hard_link_to_a_symbolic_link_in_another_directory_is_unread(
    tmp_path: Path, mode: str
) -> None:
    entries = [
        ("file", "x.txt", _PROTOCOL_0),
        ("file", "a/x.txt", b"plain text\n"),
        ("link", "a/s.txt", b"x.txt"),
        ("hard", "weights", b"a/s.txt"),
    ]
    (tmp_path / "bundle.tar").write_bytes(_hard_linked(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, "bundle.tar")]


def _zip_symlink(members: dict[str, bytes], links: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
        for name, target in links.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, target)
    return buffer.getvalue()


@pytest.mark.parametrize("link", ["weights", "weights.pkl", "model.bin"])
@pytest.mark.parametrize(
    ("files", "links"),
    [
        pytest.param({"p.txt": _PROTOCOL_0}, {}, id="file"),
        pytest.param({"/p.txt": _PROTOCOL_0}, {}, id="absolute file"),
        pytest.param({"//p.txt": _PROTOCOL_0}, {}, id="double-slash file"),
        pytest.param({"a\\p.txt": _PROTOCOL_0}, {}, id="backslash file"),
        pytest.param({"real/p.txt": _PROTOCOL_0}, {"a": "real"}, id="through a linked directory"),
    ],
)
@pytest.mark.parametrize("target", ["{}", "{}\0junk"], ids=["plain", "cut at a NUL"])
def test_a_zip_member_stored_as_a_link_to_a_file_is_unread(
    tmp_path: Path, link: str, files: dict[str, bytes], links: dict[str, str], target: str
) -> None:
    path = "a/p.txt" if "a" in links or any("\\" in name for name in files) else "p.txt"
    (tmp_path / "bundle.zip").write_bytes(
        _zip_symlink({**files, "N.txt": b"N."}, {**links, link: target.format(path)})
    )

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any(
        "symbolic link" in gap.detail and f"({link})" in gap.detail for gap in ctx.shortfalls()
    )


@pytest.mark.parametrize("target", ["v1", "v1/", "."])
def test_a_zip_link_to_a_directory_stays_quiet(tmp_path: Path, target: str) -> None:
    (tmp_path / "bundle.zip").write_bytes(
        _zip_symlink({"v1/notes.txt": b"plain text\n"}, {"latest": target})
    )

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


@pytest.mark.parametrize("link", ["weights", "latest", "weights.pkl"])
def test_a_zip_link_outside_the_archive_is_unread(tmp_path: Path, link: str) -> None:
    (tmp_path / "bundle.zip").write_bytes(
        _zip_symlink({"v1/notes.txt": b"plain text\n"}, {link: "../outside/p.txt"})
    )

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any(
        "symbolic link" in gap.detail and f"({link})" in gap.detail for gap in ctx.shortfalls()
    )


def test_a_zip_link_is_read_as_zipfile_reads_it_as_a_file(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("data.pkl")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, _PROTOCOL_0)
    (tmp_path / "bundle.zip").write_bytes(buffer.getvalue())

    findings, _ctx = _scan(tmp_path)

    # Its path names nothing in the archive, so the restored link is unread as well.
    assert findings == [(_CRITICAL, "bundle.zip"), (_UNSCANNED, "bundle.zip")]


def _encrypted(data: bytes) -> bytes:
    """Mark every member of a stored zip as encrypted, as ZipCrypto does, without encrypting."""
    raw = bytearray(data)
    for signature, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = raw.find(signature)
        while at != -1:
            raw[at + flags] |= 0x01
            at = raw.find(signature, at + 4)
    return bytes(raw)


def test_a_member_judged_by_content_that_cannot_be_decrypted_is_unread(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        write_entry(archive, "weights", _PROTOCOL_0)
    (tmp_path / "bundle.zip").write_bytes(_encrypted(buffer.getvalue()))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, "bundle.zip")]


def test_a_zstd_member_not_judged_by_content_stays_quiet(tmp_path: Path) -> None:
    (tmp_path / "bundle.zip").write_bytes(_zip({"shard.bin": _ZSTD}))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
def test_compressed_data_is_judged_by_its_first_block_not_decompressed_whole(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", 300_000)
    rows = b"".join(b"%d,%d,label%d\n" % (i, i * 7, i % 9) for i in range(40_000))
    members = {f"train-{i}.csv.bz2": bz2.compress(rows) for i in range(3)}
    (tmp_path / archive).write_bytes(pack(members))

    findings, ctx = _scan(tmp_path)

    assert len(rows) * len(members) > pickle_opcode._MAX_PICKLE_BYTES
    assert findings == []
    assert not ctx.shortfalls()


def _sparse(name: str, data: bytes, *after: tarfile.TarInfo) -> bytes:
    """A plain tar holding one old GNU sparse member, `data` as its only region, then `after`."""
    info = tarfile.TarInfo(name)
    info.type = tarfile.GNUTYPE_SPARSE
    info.size = len(data)
    block = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    block[386:410] = b"%011o\x00%011o\x00" % (0, len(data))
    block[483:495] = b"%011o\x00" % len(data)
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\x00 " % sum(block)
    padding = -len(data) % tarfile.BLOCKSIZE
    rest = b"".join(entry.tobuf(tarfile.GNU_FORMAT) for entry in after)
    return bytes(block) + data + bytes(padding) + rest + bytes(2 * tarfile.BLOCKSIZE)


@pytest.mark.parametrize(("member", "unread"), [("weights", True), ("notes.txt", False)])
def test_a_sparse_member_judged_by_content_is_unread(
    tmp_path: Path, member: str, unread: bool
) -> None:
    (tmp_path / "bundle.tar").write_bytes(_sparse(member, b"plain text\n"))

    findings, ctx = _scan(tmp_path)

    assert findings == ([(_UNSCANNED, "bundle.tar")] if unread else [])
    assert any("stored sparse" in gap.detail for gap in ctx.shortfalls()) is unread


@pytest.mark.parametrize(("mode", "verdict"), [("w", _CRITICAL), ("w:gz", _UNSCANNED)])
@pytest.mark.parametrize("kind", ["link", "hard"])
def test_a_link_to_a_member_named_from_a_double_slash_root_is_read(
    tmp_path: Path, mode: str, verdict: str, kind: str
) -> None:
    entries = [("file", "//x.txt", _PROTOCOL_0), (kind, "weights", b"x.txt")]
    (tmp_path / "bundle.tar").write_bytes(_hard_linked(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(verdict, "bundle.tar")]


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_link_through_a_hard_link_standing_for_a_directory_is_unread(
    tmp_path: Path, mode: str
) -> None:
    entries = [
        ("file", "real/x.txt", _PROTOCOL_0),
        ("link", "s", b"real"),
        ("hard", "d", b"s"),
        ("link", "weights", b"d/x.txt"),
    ]
    (tmp_path / "bundle.tar").write_bytes(_hard_linked(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, "bundle.tar")]


@pytest.mark.parametrize(("mode", "verdict"), [("w", _CRITICAL), ("w:gz", _UNSCANNED)])
def test_an_absolute_link_through_a_merged_usr_directory_is_read(
    tmp_path: Path, mode: str, verdict: str
) -> None:
    entries = [
        ("file", "usr/bin/notes.txt", _PROTOCOL_0),
        ("link", "bin", b"usr/bin"),
        ("link", "weights", b"/bin/notes.txt"),
    ]
    (tmp_path / "rootfs.tar").write_bytes(_tree(mode, entries))

    findings, _ctx = _scan(tmp_path)

    # A copy unpacked elsewhere than `/` resolves the link outside the archive.
    assert set(findings) == {(verdict, "rootfs.tar"), (_UNSCANNED, "rootfs.tar")}


@pytest.mark.parametrize(("archive", "compress"), [("bundle.tar", False), ("bundle.tar.gz", True)])
def test_a_link_judged_by_content_to_a_sparse_member_is_unread(
    tmp_path: Path, archive: str, compress: bool
) -> None:
    content = _sparse("notes.txt", b"plain text\n", _symlink("weights", "notes.txt"))
    (tmp_path / archive).write_bytes(gzip.compress(content) if compress else content)

    findings, ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, archive)]
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize("magic", [b"7z\xbc\xaf\x27\x1c", b"\xfd7zXZ\x00"], ids=["7z", "xz"])
def test_a_compressed_member_holding_an_archive_is_not_cleared(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes], magic: bytes
) -> None:
    (tmp_path / archive).write_bytes(
        pack({"pytorch_model.bin": gzip.compress(magic + bytes(range(256)) * 8)})
    )

    findings, _ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, archive)]


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_zstd_member_is_unread_through_a_link_judged_by_content(
    tmp_path: Path, mode: str
) -> None:
    entries = [("file", "x.bin", _ZSTD), ("link", "weights", b"x.bin")]
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, ctx = _scan(tmp_path)

    assert findings == [(_UNSCANNED, "bundle.tar")]
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
@pytest.mark.parametrize(
    "member",
    [
        pytest.param(("m{}.bin", b"N" * 4095 + b"."), id="named as a model, a block long"),
        pytest.param(("m{}.bin", b"N" * 65_535 + b"."), id="named as a model, longer"),
        pytest.param(("w{}", b"N" * 4095 + b"."), id="judged by content"),
    ],
)
def test_judging_compressed_members_spends_the_archive_opcode_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    archive: str,
    pack: Callable[[dict[str, bytes]], bytes],
    member: tuple[str, bytes],
) -> None:
    scanned: list[int] = []
    real = pickle_opcode._scan_opcodes

    def counting(
        data: bytes, budget: pickle_opcode._OpcodeBudget | None = None, **kwargs: object
    ) -> object:
        before = 0 if budget is None else budget.spent
        scan = real(data, budget, **kwargs)  # type: ignore[arg-type]
        scanned.append(len(data) if budget is None else budget.spent - before)
        return scan

    monkeypatch.setattr(pickle_opcode, "_scan_opcodes", counting)
    monkeypatch.setattr(pickle_opcode, "_ARCHIVE_OPCODE_FLOOR", 50_000)
    name, payload = member
    block = gzip.compress(payload)
    (tmp_path / archive).write_bytes(pack({name.format(i): block for i in range(300)}))

    findings, _ctx = _scan(tmp_path)

    raw = (tmp_path / archive).read_bytes()
    tar = {"tar.gz": gzip.decompress, "tar.xz": lzma.decompress}.get(archive.split(".", 1)[1])
    limit = 50_000 + len(tar(raw) if tar else raw)
    assert findings == [(_UNSCANNED, archive)]
    assert sum(scanned) <= limit + pickle_opcode._BIN_PROBE_BYTES + pickle_opcode._PEEK_HEAD_BYTES


@pytest.mark.parametrize(("archive", "pack"), _ARCHIVES)
def test_many_small_compressed_data_members_stay_quiet(
    tmp_path: Path, archive: str, pack: Callable[[dict[str, bytes]], bytes]
) -> None:
    members = {
        f"data/{i:05d}.json.gz": gzip.compress(b'{"id": %d, "text": "row"}\n' % i * 40)
        for i in range(3000)
    }
    (tmp_path / archive).write_bytes(pack(members))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


@pytest.mark.parametrize("link", ["weights", "model.pkl"])
@pytest.mark.parametrize(
    "links",
    [
        pytest.param({"l": "deep/a/b", "{link}": "l/../data.txt"}, id="up from a linked directory"),
        pytest.param({"b": "deep/a/data.txt", "{link}": "b"}, id="a chain of links"),
        pytest.param({"a": "b", "b": "a", "{link}": "a"}, id="a cycle"),
    ],
)
def test_a_zip_link_is_followed_as_a_file_system_follows_it(
    tmp_path: Path, link: str, links: dict[str, str]
) -> None:
    members = {"deep/a/data.txt": _PROTOCOL_0, "deep/a/b/notes.txt": b"plain text\n"}
    linked = {name.format(link=link): target for name, target in links.items()}
    (tmp_path / "bundle.zip").write_bytes(_zip_symlink(members, linked))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any(f"({link})" in gap.detail for gap in ctx.shortfalls())


def test_a_framework_zip_with_versioned_links_stays_quiet(tmp_path: Path) -> None:
    macho = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01" + bytes(range(256)) * 4
    members = {
        "Foo.framework/Versions/A/Foo": macho,
        "Foo.framework/Versions/A/Resources/Info.plist": b"<?xml version='1.0'?><plist/>\n",
        "Foo.framework/Versions/A/Headers/Foo.h": b"int foo(void);\n",
        "Foo.framework/Versions/A/Modules/module.modulemap": b"framework module Foo {}\n",
    }
    links = {
        "Foo.framework/Versions/Current": "A",
        "Foo.framework/Foo": "Versions/Current/Foo",
        "Foo.framework/Resources": "Versions/Current/Resources",
        "Foo.framework/Headers": "Versions/Current/Headers",
        "Foo.framework/Modules": "Versions/Current/Modules",
        "Foo.framework/Versions/A/Resources/model.bin": "../Foo",
    }
    (tmp_path / "Foo.framework.zip").write_bytes(_zip_symlink(members, links))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_each_directory_link_is_resolved_once_however_many_links_pass_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    walks: list[int] = []
    real = _tar.TarListing._directory_of

    def counting(
        self: _tar.TarListing, start: object, parts: object, hops: int, **walk: bool
    ) -> object:
        walks.append(hops)
        return real(self, start, parts, hops, **walk)  # type: ignore[arg-type]

    monkeypatch.setattr(_tar.TarListing, "_directory_of", counting)
    depth, links = 20, 400
    entries = [("file", "real/x.txt", b"plain text\n"), ("link", "d0", b"real")]
    entries += [("link", f"d{k}", f"d{k - 1}".encode()) for k in range(1, depth)]
    entries += [("link", f"w{i}", f"d{depth - 1}/x.txt".encode()) for i in range(links)]
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, _ctx = _scan(tmp_path)

    assert findings == []
    assert len(walks) <= 4 * (links + depth)


@pytest.mark.parametrize("mode", ["w", "w:gz"])
@pytest.mark.parametrize("shadow", ["../x.txt", "q/../../x.txt"])
def test_a_link_to_a_path_a_dot_dot_member_may_write_is_unread(
    tmp_path: Path, mode: str, shadow: str
) -> None:
    entries = [
        ("file", "x.txt", _PROTOCOL_0),
        ("file", shadow, b"\x80\x04N."),
        ("link", "d", b"."),
        ("link", "model.pkl", b"d/x.txt"),
    ]
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.tar")}
    assert any("(model.pkl)" in gap.detail for gap in ctx.shortfalls())


@pytest.mark.parametrize("link", ["model.pkl", "weights"])
@pytest.mark.parametrize(
    ("members", "target"),
    [
        pytest.param({"../x.txt": _PROTOCOL_0}, "x.txt", id="a leading dot-dot"),
        pytest.param({"q/../x.txt": _PROTOCOL_0}, "q/x.txt", id="an inner dot-dot"),
        pytest.param({"x.txt": _PROTOCOL_0, "../x.txt": b"plain\n"}, "x.txt", id="a shadow"),
        pytest.param({"x.txt": _PROTOCOL_0, "./x.txt": b"plain\n"}, "x.txt", id="a second writer"),
        pytest.param({"x.txt": _PROTOCOL_0, "/x.txt": b"plain\n"}, "x.txt", id="a rooted writer"),
        pytest.param(
            {"a/x.txt": _PROTOCOL_0, "a": b"plain\n"}, "a/x.txt", id="a file over a directory"
        ),
    ],
)
def test_a_zip_link_to_a_file_unzip_writes_apart_from_its_name_is_unread(
    tmp_path: Path, link: str, members: dict[str, bytes], target: str
) -> None:
    (tmp_path / "bundle.zip").write_bytes(_zip_symlink(members, {link: target}))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any(f"({link})" in gap.detail for gap in ctx.shortfalls())


def test_each_zip_link_is_followed_once_however_its_path_is_spelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    follows: dict[bool, int] = {True: 0, False: 0}
    real = pickle_opcode._ZipLinks._follow
    depth = _tar.MAX_LINK_HOPS - 1

    def counting(self: pickle_opcode._ZipLinks, node: object, hops: int, *, fold: bool) -> object:
        follows[fold] += 1
        if follows[fold] > 2 * (depth + 1):
            raise RecursionError
        return real(self, node, hops, fold=fold)  # type: ignore[arg-type]

    monkeypatch.setattr(pickle_opcode._ZipLinks, "_follow", counting)
    links = {"model.pkl": "/a\\L1"} | {f"a\\L{k}": f"/a\\L{k + 1}" for k in range(1, depth)}
    (tmp_path / "bundle.zip").write_bytes(_zip_symlink({}, links))

    _scan(tmp_path)

    # Once for the walk that folds names and once for the one that tells them apart.
    assert 0 < follows[True] <= 2 * (depth + 1)
    assert 0 < follows[False] <= 2 * (depth + 1)


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_tar_of_members_named_from_a_parent_directory_stays_quiet(
    tmp_path: Path, mode: str
) -> None:
    entries = [
        ("file", "../hf/blobs/aaa", b"plain text\n"),
        ("link", "../hf/snapshots/r1/weights", b"../../blobs/aaa"),
    ]
    (tmp_path / "snap.tar").write_bytes(_tree(mode, entries))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


def test_a_zip_link_to_the_only_member_named_from_a_parent_directory_is_judged_by_it(
    tmp_path: Path,
) -> None:
    (tmp_path / "plain.zip").write_bytes(
        _zip_symlink({"../x.txt": b"plain\n"}, {"weights": "x.txt"})
    )

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert not ctx.shortfalls()


@pytest.mark.parametrize("mode", ["w", "w:gz"])
@pytest.mark.parametrize(
    "written",
    [
        pytest.param([("file", "d/../x.txt", _PROTOCOL_0)], id="a file"),
        pytest.param(
            [("file", "pk/p.txt", _PROTOCOL_0), ("link", "d/../x.txt", b"../pk/p.txt")],
            id="a link",
        ),
    ],
)
def test_a_link_to_a_path_written_through_a_linked_parent_is_unread(
    tmp_path: Path, mode: str, written: list[tuple[str, str, bytes]]
) -> None:
    entries = [
        ("file", "real/x.txt", b"plain text\n"),
        ("dir", "real/sub", b""),
        ("link", "d", b"real/sub"),
        *written,
        ("link", "weights", b"real/x.txt"),
    ]
    (tmp_path / "bundle.tar").write_bytes(_tree(mode, entries))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.tar")}
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


@pytest.mark.parametrize(
    ("members", "links"),
    [
        pytest.param(
            {"a\\p.txt": b"plain\n", "a/p.txt": _PROTOCOL_0}, {"weights": "a\\p.txt"}, id="a file"
        ),
        pytest.param(
            {"a\\b/p.txt": b"plain\n", "a/b/p.txt": _PROTOCOL_0},
            {"d": "a\\b", "weights": "d/p.txt"},
            id="a directory",
        ),
    ],
)
def test_a_zip_link_whose_spellings_reach_different_members_is_unread(
    tmp_path: Path, members: dict[str, bytes], links: dict[str, str]
) -> None:
    (tmp_path / "bundle.zip").write_bytes(_zip_symlink(members, links))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


def test_a_zip_link_to_a_member_named_in_utf8_without_the_flag_is_followed(
    tmp_path: Path,
) -> None:
    content = _zip_symlink({"XX.txt": _PROTOCOL_0}, {"weights": "é.txt"})
    assert content.count(b"XX.txt") == 2
    (tmp_path / "bundle.zip").write_bytes(content.replace(b"XX.txt", b"\xc3\xa9.txt"))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


def test_a_zip_link_past_the_part_bound_once_backslashes_separate_is_unread(
    tmp_path: Path,
) -> None:
    path = "a\\" * 129 + "p.txt"
    (tmp_path / "bundle.zip").write_bytes(_zip_symlink({path: b"plain\n"}, {"weights": path}))

    findings, ctx = _scan(tmp_path)

    assert set(findings) == {(_UNSCANNED, "bundle.zip")}
    assert any("(weights)" in gap.detail for gap in ctx.shortfalls())


def _tar_opening_as_a_pickle() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo(_PROTOCOL_0.decode())
        info.size = 6
        archive.addfile(info, io.BytesIO(b"hello\n"))
    data = buffer.getvalue()
    assert data.startswith(_PROTOCOL_0)
    return data


@pytest.mark.parametrize("outer", ["bundle.zip", "bundle.tar"])
@pytest.mark.parametrize("name", ["inner.tar", "inner.zip"])
def test_a_member_that_is_an_archive_and_a_pickle_is_not_cleared(
    tmp_path: Path, outer: str, name: str
) -> None:
    polyglot = _tar_opening_as_a_pickle()
    if outer.endswith(".zip"):
        (tmp_path / outer).write_bytes(_zip_symlink({name: polyglot}, {}))
    else:
        (tmp_path / outer).write_bytes(_tree("w", [("file", name, polyglot)]))

    findings, _ctx = _scan(tmp_path)

    assert (_CRITICAL, outer) in findings
