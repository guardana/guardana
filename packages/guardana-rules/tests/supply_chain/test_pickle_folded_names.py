"""Archive member names are judged as the coarsest file system they are unpacked to reads them.

HFS+ ignores some code points in a name, NTFS upper-cases a dotless i to `I`, Windows drops
trailing dots and `unzip` takes a backslash in a zip made on MS-DOS for a separator. A member
or link named so is judged under the name it is written as, members that fold to one name are
all read or leave the archive unscanned, and a link the archive holds nothing for is unscanned
in a zip, a tar and a directory alike. Every archive here is built in code; nothing is unpickled.
"""

import io
import stat
import tarfile
import unicodedata
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest
from guardana.core.formats import names
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _tar, _unpacking, pickle_opcode
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_PICKLE = b"cposix\nsystem\n(S'echo pwned'\ntR."
_BENIGN = b"\x80\x02K\x00."
_TEXT = b"plain notes, no pickle here\n" * 8
_ZWNJ = "\u200c"
_DOTLESS_I = "\u0131"
_HFS_IGNORED = (
    *range(0x200C, 0x2010),
    *range(0x202A, 0x202F),
    *range(0x206A, 0x2070),
    0xFEFF,
)
_KINDS = ("zip", "tar")
_FILE, _SYMLINK, _HARD_LINK = "file", "symlink", "hard link"

_Entry = tuple[str, str, bytes | str]


def _zip(entries: list[_Entry], *, made_on: int = 3) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for kind, name, payload in entries:
            info = zipfile.ZipInfo(name)
            info.create_system = made_on
            if kind != _FILE:
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


def _tar_of(entries: list[_Entry]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for kind, name, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == _FILE and isinstance(payload, bytes):
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
                continue
            info.type = tarfile.SYMTYPE if kind == _SYMLINK else tarfile.LNKTYPE
            info.linkname = str(payload)
            archive.addfile(info)
    return buffer.getvalue()


def _archive(kind: str, entries: list[_Entry], *, made_on: int = 3) -> tuple[str, bytes]:
    if kind == "zip":
        return "bundle.zip", _zip(entries, made_on=made_on)
    return "bundle.tar", _tar_of(entries)


def _verdict(root: Path) -> GateOutcome:
    registry = Registry()
    registry.register_rule(PickleOpcodeRule())
    result = Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(root)
    )
    return gate_outcome(result, Policy())


def _scanned(
    directory: Path, kind: str, entries: list[_Entry], *, made_on: int = 3
) -> tuple[GateOutcome, list[str]]:
    """The gate outcome of a scan of the archive alone, and what the rule reported unscanned."""
    directory.mkdir()
    name, content = _archive(kind, entries, made_on=made_on)
    (directory / name).write_bytes(content)
    ctx = RuleContext()
    findings = list(PickleOpcodeRule().run(ArtifactTarget(directory), ctx))
    unscanned = [f.evidence.summary for f in findings if f.title == "Unscanned model file"]
    return _verdict(directory), unscanned


@pytest.mark.parametrize(
    ("kind", "member", "made_on"),
    [
        ("zip", "export\\saved_model.pb", 0),
        ("zip", "export/saved_model.pb.", 3),
        ("zip", "sm\\model.tar.gz", 0),
        ("zip", "export/SAVED_MODEL.PB", 3),
        ("tar", "export/saved_model.pb.", 3),
        ("tar", "sm\\model.tar.gz", 3),
    ],
)
def test_a_model_no_reader_here_opens_is_named_under_the_name_it_is_extracted_as(
    tmp_path: Path, kind: str, member: str, made_on: int
) -> None:
    verdict, unscanned = _scanned(tmp_path / "t", kind, [(_FILE, member, _TEXT)], made_on=made_on)

    assert verdict is GateOutcome.INDETERMINATE
    assert [line for line in unscanned if "model format" in line and member in line], unscanned


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("member", ["export\\notes.txt", "export/saved_model.pbx", "notes.pb."])
def test_a_name_no_model_format_ends_in_stays_clean(tmp_path: Path, kind: str, member: str) -> None:
    verdict, _unscanned = _scanned(tmp_path / "t", kind, [(_FILE, member, _TEXT)], made_on=0)

    assert verdict is GateOutcome.PASS


@pytest.mark.parametrize("code_point", _HFS_IGNORED, ids=[f"U+{c:04X}" for c in _HFS_IGNORED])
def test_every_code_point_hfs_plus_ignores_is_folded_away(code_point: int) -> None:
    assert names.folded(f"model.b{chr(code_point)}in") == "model.bin"


def test_a_dotless_i_folds_with_i_as_ntfs_upper_cases_it() -> None:
    assert names.folded(f"{_DOTLESS_I}.txt") == names.folded("I.txt") == "i.txt"


@pytest.mark.parametrize("text", ["\u200b", "\u00ad", "\u034f", "\ufe0f", "\U000e0041"])
def test_a_code_point_linux_casefolding_ignores_is_folded_away(text: str) -> None:
    assert names.folded(f"p{text}.txt") == names.folded("p.txt")


@pytest.mark.parametrize("text", ["\u00a0", "\u2028", "\u200a", "\uff50"])
def test_a_code_point_no_file_system_ignores_is_kept(text: str) -> None:
    assert names.folded(f"p{text}.txt") != names.folded("p.txt")


def test_an_ascii_name_folds_to_its_lower_case() -> None:
    """`_extracted_name` lower-cases an ASCII name instead of folding it, which must agree."""
    ascii_text = "".join(map(chr, range(128)))

    assert names.folded(ascii_text) == ascii_text.lower()


def test_a_fold_keeps_canonical_order_once_an_ignored_code_point_is_dropped() -> None:
    joined = f"a\u0301{_ZWNJ}\u0323.txt"

    assert names.folded(joined) == unicodedata.normalize("NFD", "a\u0323\u0301.txt")


@pytest.mark.parametrize(
    ("kind", "entries"),
    [
        ("zip", [(_FILE, "p.txt", _PICKLE), (_SYMLINK, "model.bin", f"p{_ZWNJ}.txt")]),
        (
            "zip",
            [
                (_FILE, f"p{_ZWNJ}.txt", _TEXT),
                (_FILE, "p.txt", _PICKLE),
                (_SYMLINK, "model.bin", f"p{_ZWNJ}.txt"),
            ],
        ),
        (
            "tar",
            [
                (_FILE, f"p{_ZWNJ}.txt", _TEXT),
                (_FILE, "p.txt", _PICKLE),
                (_SYMLINK, "model.bin", f"p{_ZWNJ}.txt"),
            ],
        ),
        (
            "tar",
            [
                (_FILE, f"{_DOTLESS_I}.txt", _TEXT),
                (_FILE, "I.txt", _PICKLE),
                (_HARD_LINK, "model.bin", f"{_DOTLESS_I}.txt"),
            ],
        ),
        ("zip", [(_FILE, "I.txt", _PICKLE), (_SYMLINK, "model.bin", f"{_DOTLESS_I}.txt")]),
    ],
    ids=["zip-ignored", "zip-ignored-twins", "tar-ignored-twins", "tar-dotless-i", "zip-dotless-i"],
)
def test_a_link_a_coarser_file_system_points_at_a_pickle_is_not_cleared(
    tmp_path: Path, kind: str, entries: list[_Entry]
) -> None:
    """An exact twin of plain text does not hide the pickle a folded twin is written over."""
    verdict, unscanned = _scanned(tmp_path / "t", kind, entries)

    assert verdict is not GateOutcome.PASS
    assert [line for line in unscanned if "(model.bin)" in line], unscanned


@pytest.mark.parametrize("kind", _KINDS)
def test_members_one_file_on_hfs_plus_are_all_read(tmp_path: Path, kind: str) -> None:
    entries: list[_Entry] = [(_FILE, "model.bin", _BENIGN), (_FILE, f"model.b{_ZWNJ}in", _PICKLE)]

    verdict, _unscanned = _scanned(tmp_path / "t", kind, entries)

    assert verdict is GateOutcome.FAIL


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize(
    "entries",
    [
        [(_FILE, "model.bin", _BENIGN), (_FILE, f"model.b{_ZWNJ}in", _BENIGN)],
        [(_FILE, "notes.txt", _TEXT), (_FILE, f"no{_ZWNJ}tes.txt", _TEXT)],
        [(_FILE, "model.pkl", _BENIGN), (_FILE, f"n{_DOTLESS_I}tes.txt", _TEXT)],
    ],
    ids=["benign-model-twins", "text-twins", "real-pickle"],
)
def test_names_that_differ_only_in_a_folded_code_point_keep_a_clean_archive_clean(
    tmp_path: Path, kind: str, entries: list[_Entry]
) -> None:
    verdict, unscanned = _scanned(tmp_path / "t", kind, entries)

    assert verdict is GateOutcome.PASS, unscanned


_READ_NAMES = ["model.bin", "model.pkl", "weights.h5", "blob", "model.dat"]


def _directory_form(root: Path, link: str, target: str) -> None:
    (root / "x.txt").write_bytes(_TEXT)
    (root / link).symlink_to(target)


@pytest.mark.parametrize("link", _READ_NAMES)
def test_a_link_to_nothing_leaves_a_zip_a_tar_and_a_directory_unscanned_alike(
    tmp_path: Path, link: str
) -> None:
    verdicts = {}
    for form in ("zip", "tar", "directory"):
        root = tmp_path / form
        root.mkdir()
        if form == "directory":
            _directory_form(root, link, "missing")
        else:
            name, content = _archive(form, [(_FILE, "x.txt", _TEXT), (_SYMLINK, link, "missing")])
            (root / name).write_bytes(content)
        verdicts[form] = _verdict(root)

    assert set(verdicts.values()) == {GateOutcome.INDETERMINATE}, verdicts


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("link", ["model.bin", "blob", "model.dat"])
def test_a_link_to_plain_text_or_a_directory_in_the_archive_stays_clean(
    tmp_path: Path, kind: str, link: str
) -> None:
    for case, target in enumerate(("x.txt", "docs", "docs/")):
        entries: list[_Entry] = [
            (_FILE, "x.txt", _TEXT),
            (_FILE, "docs/readme.txt", _TEXT),
            (_SYMLINK, link, target),
        ]

        verdict, unscanned = _scanned(tmp_path / str(case), kind, entries)

        assert verdict is GateOutcome.PASS, (target, unscanned)


@pytest.mark.parametrize("kind", _KINDS)
def test_a_link_to_nothing_under_a_name_the_rule_does_not_read_stays_clean(
    tmp_path: Path, kind: str
) -> None:
    entries: list[_Entry] = [(_FILE, "x.txt", _TEXT), (_SYMLINK, "notes.txt", "missing")]

    verdict, _unscanned = _scanned(tmp_path / "t", kind, entries)

    assert verdict is GateOutcome.PASS


def _counting(original: Callable[[str], str], calls: list[str]) -> Callable[[str], str]:
    def count(text: str) -> str:
        calls.append(text)
        return original(text)

    return count


@pytest.mark.parametrize("kind", _KINDS)
def test_folding_non_ascii_names_costs_a_bounded_number_of_folds_per_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    calls: list[str] = []
    for module in (pickle_opcode, _tar, _unpacking, names):
        monkeypatch.setattr(module, "folded", _counting(names.folded, calls))
    members = 400
    entries: list[_Entry] = [(_FILE, f"p\u00e9{i}.txt", _TEXT) for i in range(members)]
    entries += [(_SYMLINK, f"model\u00e9{i}.bin", f"P\u00c9{i}.TXT") for i in range(members)]
    name, content = _archive(kind, entries)
    (tmp_path / name).write_bytes(content)

    list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), RuleContext()))

    assert members <= len(calls) <= 16 * (members + members)
