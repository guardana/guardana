"""Archive links lead where an unpacked copy goes, and members are named as they are written.

A link to a directory opens no file. A link a file system telling names apart finds nothing
for, one that is absolute or climbs past the archive's root, and one that resolves only where a
backslash separates directories may open a file the archive cannot show. `unzip` and `bsdtar`
write a zip member's stored bytes as its name whatever its flags say, and `bsdtar` restores the
links of a zip named as a tar. Every archive here is built in code; nothing is unpickled.
"""

import io
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_PICKLE = b"cposix\nsystem\n(S'echo pwned'\ntR."
_TEXT = b"plain notes, no pickle here\n" * 8
_GGUF = b"GGUF" + (3).to_bytes(4, "little") + bytes(24)
_DANGEROUS = "Dangerous pickle opcode (arbitrary code on load)"
_KINDS = ("zip", "tar")
_UNRESOLVED = {"zip": "symbolic link", "tar": "outside the archive"}
_FILE, _DIRECTORY, _SYMLINK, _HARDLINK = "file", "directory", "symlink", "hardlink"

_Entry = tuple[str, str, bytes]


def _zip(entries: list[_Entry], *, method: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for kind, name, payload in entries:
            if kind == _DIRECTORY:
                archive.writestr(zipfile.ZipInfo(f"{name}/"), b"")
                continue
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.compress_type = method
            if kind == _SYMLINK:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


def _tar(entries: list[_Entry]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for kind, name, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == _FILE:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
                continue
            info.type = {_DIRECTORY: tarfile.DIRTYPE, _HARDLINK: tarfile.LNKTYPE}.get(
                kind, tarfile.SYMTYPE
            )
            info.linkname = payload.decode()
            archive.addfile(info)
    return buffer.getvalue()


def _archive(kind: str, entries: list[_Entry]) -> tuple[str, bytes]:
    return ("bundle.zip", _zip(entries)) if kind == "zip" else ("bundle.tar", _tar(entries))


def _zip_with_stored_name(stored: bytes, payload: bytes) -> bytes:
    """A zip of one member whose name is stored as the bytes `stored`, its UTF-8 flag clear."""
    placeholder = b"n" * len(stored)
    return _zip([(_FILE, placeholder.decode(), payload)]).replace(placeholder, stored)


def _scanned(root: Path, name: str, content: bytes) -> tuple[GateOutcome, list[str], list[str]]:
    """The gate outcome of a scan of one archive, its findings' titles and its unscanned lines."""
    root.mkdir()
    (root / name).write_bytes(content)
    findings = list(PickleOpcodeRule().run(ArtifactTarget(root), RuleContext()))
    registry = Registry()
    registry.register_rule(PickleOpcodeRule())
    profile = Profile(name="t", policy=Policy())
    result = Runner(registry=registry, profile=profile).run(ArtifactTarget(root))
    unscanned = [f.evidence.summary for f in findings if f.title == "Unscanned model file"]
    return gate_outcome(result, Policy()), [f.title for f in findings], unscanned


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("link", ["weights.pkl", "model.bin", "blob"])
@pytest.mark.parametrize("listed", [False, True], ids=["implied", "listed"])
def test_a_link_to_a_directory_opens_no_file(
    tmp_path: Path, kind: str, link: str, listed: bool
) -> None:
    entries: list[_Entry] = [(_DIRECTORY, "v1", b"")] if listed else []
    entries += [(_FILE, "v1/readme.txt", _TEXT), (_SYMLINK, link, b"v1")]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", *_archive(kind, entries))

    assert verdict is GateOutcome.PASS, unscanned


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("link", ["model.bin", "blob"])
def test_a_link_only_a_file_system_folding_case_resolves_is_unscanned(
    tmp_path: Path, kind: str, link: str
) -> None:
    entries = [(_FILE, "notes.txt", _TEXT), (_SYMLINK, link, b"NOTES.TXT")]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", *_archive(kind, entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any(f"({link})" in line for line in unscanned), unscanned


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize(
    ("link", "target"),
    [
        ("model.pkl", b"../notes/payload.txt"),
        ("model.bin", b"../notes/payload.txt"),
        ("blob", b"../notes/payload.txt"),
        ("model.bin", b"/notes/payload.txt"),
        ("sub/model.bin", b"../../notes/payload.txt"),
    ],
)
def test_a_link_leading_out_of_the_archive_is_unscanned_whatever_member_it_lands_on(
    tmp_path: Path, kind: str, link: str, target: bytes
) -> None:
    entries = [(_FILE, "notes/payload.txt", _TEXT), (_SYMLINK, link, target)]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", *_archive(kind, entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any(f"({link})" in line and _UNRESOLVED[kind] in line for line in unscanned), unscanned


@pytest.mark.parametrize("kind", _KINDS)
def test_a_link_through_a_directory_link_climbing_out_of_the_archive_is_unscanned(
    tmp_path: Path, kind: str
) -> None:
    entries = [
        (_FILE, "x.txt", _TEXT),
        (_SYMLINK, "up", b".."),
        (_SYMLINK, "model.bin", b"up/x.txt"),
    ]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", *_archive(kind, entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.bin)" in line for line in unscanned), unscanned


@pytest.mark.parametrize("target", ["../notes/payload.txt", "/notes/payload.txt"])
def test_a_tar_hard_link_leading_out_of_the_archive_is_unscanned(
    tmp_path: Path, target: str
) -> None:
    entries = [(_FILE, "notes/payload.txt", _TEXT), (_HARDLINK, "model.pkl", target.encode())]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", _tar(entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.pkl)" in line and "outside the archive" in line for line in unscanned)


def test_a_tar_hard_link_through_a_linked_directory_reads_what_tarfile_links(
    tmp_path: Path,
) -> None:
    entries = [
        (_FILE, "x.txt", _TEXT),
        (_FILE, "sub/x.txt", _PICKLE),
        (_DIRECTORY, "sub/deep", b""),
        (_SYMLINK, "D.txt", b"sub/deep"),
        (_HARDLINK, "model.pkl", b"D.txt/../x.txt"),
    ]

    _verdict, titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", _tar(entries))

    assert _DANGEROUS in titles
    assert any("(model.pkl)" in line for line in unscanned), unscanned


@pytest.mark.parametrize(
    "entries",
    [
        [
            (_FILE, "c.txt", _PICKLE),
            (_FILE, "a/c.txt", _TEXT),
            (_DIRECTORY, "a/b", b""),
            (_HARDLINK, "model.pkl", b"a/b/../c.txt"),
        ],
        [
            (_FILE, "x.pkl", _TEXT),
            (_SYMLINK, "D.txt", b".."),
            (_HARDLINK, "model.pkl", b"D.txt/../x.pkl"),
        ],
    ],
    ids=["gnu-tar-keeps-the-last-part", "leaves-the-archive"],
)
def test_a_tar_hard_link_climbing_out_of_a_directory_it_names_is_unscanned(
    tmp_path: Path, entries: list[_Entry]
) -> None:
    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", _tar(entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.pkl)" in line for line in unscanned), unscanned


def test_a_tar_link_an_unpacked_copy_resolves_to_nothing_is_unscanned(tmp_path: Path) -> None:
    entries = [
        (_FILE, "x.pkl", _TEXT),
        (_DIRECTORY, "sub/deep", b""),
        (_SYMLINK, "D.txt", b"sub/deep"),
        (_SYMLINK, "model.pkl", b"D.txt/../x.pkl"),
    ]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", _tar(entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.pkl)" in line for line in unscanned), unscanned


def test_a_tar_link_to_a_name_written_as_a_file_and_a_directory_is_unscanned(
    tmp_path: Path,
) -> None:
    entries = [
        (_FILE, "data.txt", _PICKLE),
        (_SYMLINK, "model.pkl", b"data.txt"),
        (_DIRECTORY, "data.txt", b""),
    ]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", _tar(entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.pkl)" in line for line in unscanned), unscanned


def test_a_tar_hard_link_to_a_member_named_from_a_parent_directory_stays_clean(
    tmp_path: Path,
) -> None:
    entries = [
        (_FILE, "../hf/blobs/aaa", _TEXT),
        (_HARDLINK, "../hf/snapshots/r1/model.pkl", b"../hf/blobs/aaa"),
    ]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", _tar(entries))

    assert verdict is GateOutcome.PASS, unscanned


@pytest.mark.parametrize("kind", _KINDS)
def test_a_link_leaving_the_archive_only_through_a_folded_name_is_unscanned(
    tmp_path: Path, kind: str
) -> None:
    entries = [
        (_SYMLINK, "l/m/sub", b"../.."),
        (_FILE, "l/m/x", _TEXT),
        (_SYMLINK, "l/m/model.pkl", b"Sub/../x"),
    ]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", *_archive(kind, entries))

    reason = _UNRESOLVED[kind]
    assert verdict is GateOutcome.INDETERMINATE
    assert any("(l/m/model.pkl)" in line and reason in line for line in unscanned), unscanned


@pytest.mark.parametrize("kind", _KINDS)
def test_a_link_climbing_within_the_archive_stays_clean(tmp_path: Path, kind: str) -> None:
    entries = [
        (_FILE, "notes/payload.txt", _TEXT),
        (_SYMLINK, "sub/model.bin", b"../notes/payload.txt"),
    ]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", *_archive(kind, entries))

    assert verdict is GateOutcome.PASS, unscanned


@pytest.mark.parametrize(
    ("member", "target"), [("sub\\x.txt", b"sub/x.txt"), ("sub/x.txt", b"sub\\x.txt")]
)
def test_a_zip_link_resolved_only_where_a_backslash_separates_directories_is_unscanned(
    tmp_path: Path, member: str, target: bytes
) -> None:
    entries = [(_FILE, member, _TEXT), (_SYMLINK, "model.bin", target)]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.zip", _zip(entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.bin)" in line and "symbolic link" in line for line in unscanned)


@pytest.mark.parametrize("target", [b"/nowhere/evil.pkl", b"missing.pkl", b"../notes.txt"])
def test_the_links_of_a_zip_named_as_a_tar_are_followed_as_bsdtar_restores_them(
    tmp_path: Path, target: bytes
) -> None:
    content = _zip([(_FILE, "notes.txt", _TEXT), (_SYMLINK, "model.pkl", target)])

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.tar", content)

    assert verdict is GateOutcome.INDETERMINATE
    assert any("(model.pkl)" in line and "symbolic link" in line for line in unscanned)


@pytest.mark.parametrize("name", ["model.\u017fav", "model.pk\u200cl", "model.pkl\u00ad"])
def test_a_zip_name_stored_in_utf8_without_its_flag_is_judged_as_unzip_writes_it(
    tmp_path: Path, name: str
) -> None:
    content = _zip_with_stored_name(name.encode(), _PICKLE)

    _verdict, titles, _unscanned = _scanned(tmp_path / "t", "bundle.zip", content)

    assert _DANGEROUS in titles


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("member", ["model.pt", "weights.pkl", "model.joblib"])
def test_a_gguf_model_under_a_pickle_name_is_unscanned(
    tmp_path: Path, kind: str, member: str
) -> None:
    verdict, _titles, unscanned = _scanned(
        tmp_path / "t", *_archive(kind, [(_FILE, member, _GGUF)])
    )

    assert verdict is GateOutcome.INDETERMINATE
    assert any("GGUF" in line and f"({member})" in line for line in unscanned), unscanned


def test_a_gguf_model_named_as_a_tensor_storage_is_unscanned(tmp_path: Path) -> None:
    entries = [(_FILE, "archive/data.pkl", _TEXT), (_FILE, "archive/data/0", _GGUF)]

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.zip", _zip(entries))

    assert verdict is GateOutcome.INDETERMINATE
    assert any("GGUF" in line and "(archive/data/0)" in line for line in unscanned), unscanned


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_a_member_left_unopened_for_its_method_is_reported_once(
    tmp_path: Path, method: int
) -> None:
    content = _zip([(_FILE, "model.pkl", _PICKLE)], method=method)

    verdict, _titles, unscanned = _scanned(tmp_path / "t", "bundle.zip", content)

    assert verdict is GateOutcome.INDETERMINATE
    assert len([line for line in unscanned if "model.pkl" in line]) == 1, unscanned
