"""A link whose target differs from a member's name only in case or Unicode form opens it.

A file system that folds case, or Unicode normalization, opens `p.txt` for a link to `P.TXT`;
one that does not opens nothing in the archive. The rule judges the member such a link reaches
where they are folded, keeps what it reports for a link to nothing, and leaves a link that
several paths answer to unresolved. Every archive here is built in code; nothing is unpickled.
"""

import io
import stat
import tarfile
import unicodedata
import zipfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pytest
from _zip_entries import write_entry
from guardana.core.formats import names
from guardana.core.rule import RuleContext
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _tar, pickle_opcode
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_PICKLE = b"cposix\nsystem\n(S'echo pwned'\ntR."
_TEXT = b"plain notes, no pickle here\n" * 8
_CLEAN: tuple[list[str], list[str]] = ([], [])
_KINDS = ("zip", "tar")
_ELSEWHERE = "elsewhere.txt"
_UNRESOLVED = {"zip": "stored as a symbolic link", "tar": "open as different members"}


def _archive(kind: str, members: dict[str, bytes], links: dict[str, str]) -> tuple[str, bytes]:
    buffer = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in members.items():
                write_entry(archive, name, data)
            for name, to in links.items():
                link = zipfile.ZipInfo(name)
                link.create_system = 3
                link.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(link, to)
        return "bundle.zip", buffer.getvalue()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, to in links.items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = to
            archive.addfile(info)
    return "bundle.tar", buffer.getvalue()


def _outcome(
    directory: Path, kind: str, members: dict[str, bytes], links: dict[str, str]
) -> tuple[list[str], list[str]]:
    """The findings and coverage shortfalls a scan of the archive reports, by name only."""
    directory.mkdir()
    name, content = _archive(kind, members, links)
    (directory / name).write_bytes(content)
    ctx = RuleContext()
    findings = list(PickleOpcodeRule().run(ArtifactTarget(directory), ctx))
    return (
        sorted(f"{f.title}: {f.evidence.summary} ({f.evidence.detail})" for f in findings),
        sorted(f"{gap.kind}: {Path(gap.name).name}" for gap in ctx.shortfalls()),
    )


def _merged(*outcomes: tuple[list[str], list[str]]) -> tuple[list[str], list[str]]:
    """What reporting every one of `outcomes` for the same archive says, each line once."""
    findings: Counter[str] = Counter()
    gaps: Counter[str] = Counter()
    for found, missed in outcomes:
        findings |= Counter(found)
        gaps |= Counter(missed)
    return sorted(findings.elements()), sorted(gaps.elements())


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("link", ["model.bin", "weights.h5", "model.pt"])
def test_a_link_to_a_case_variant_reports_its_member_and_what_a_link_to_nothing_reports(
    tmp_path: Path, kind: str, link: str
) -> None:
    members = {"p.txt": _PICKLE}

    exact = _outcome(tmp_path / "exact", kind, members, {link: "p.txt"})
    nothing = _outcome(tmp_path / "nothing", kind, {_ELSEWHERE: _PICKLE}, {link: "P.TXT"})
    folded = _outcome(tmp_path / "folded", kind, members, {link: "P.TXT"})

    assert exact != _CLEAN
    assert folded == _merged(exact, nothing)


@pytest.mark.parametrize("kind", _KINDS)
def test_a_link_to_another_unicode_form_of_a_member_reports_that_member(
    tmp_path: Path, kind: str
) -> None:
    composed = unicodedata.normalize("NFC", "café.txt")
    decomposed = unicodedata.normalize("NFD", composed)
    assert composed != decomposed
    members = {composed: _PICKLE}

    exact = _outcome(tmp_path / "exact", kind, members, {"model.bin": composed})
    nothing = _outcome(tmp_path / "nothing", kind, {_ELSEWHERE: _PICKLE}, {"model.bin": decomposed})
    folded = _outcome(tmp_path / "folded", kind, members, {"model.bin": decomposed})

    assert exact != _CLEAN
    assert folded == _merged(exact, nothing)


@pytest.mark.parametrize("kind", _KINDS)
def test_a_directory_named_in_another_case_is_walked_into(tmp_path: Path, kind: str) -> None:
    members = {"Weights/p.txt": _PICKLE}

    link = {"model.bin": "weights/P.TXT"}

    exact = _outcome(tmp_path / "exact", kind, members, {"model.bin": "Weights/p.txt"})
    nothing = _outcome(tmp_path / "nothing", kind, {f"Weights/{_ELSEWHERE}": _PICKLE}, link)
    folded = _outcome(tmp_path / "folded", kind, members, link)

    assert exact != _CLEAN
    assert folded == _merged(exact, nothing)


@pytest.mark.parametrize("kind", _KINDS)
def test_a_link_to_a_case_variant_of_plain_text_adds_nothing_to_a_link_to_nothing(
    tmp_path: Path, kind: str
) -> None:
    link = {"model.bin": "P.TXT"}

    nothing = _outcome(tmp_path / "nothing", kind, {_ELSEWHERE: _TEXT}, link)
    folded = _outcome(tmp_path / "folded", kind, {"p.txt": _TEXT}, link)

    assert folded == nothing


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("target", ["P.TXT", "p.txt"], ids=["neither-twin", "one-twin"])
def test_a_link_several_case_twins_answer_to_is_a_coverage_shortfall(
    tmp_path: Path, kind: str, target: str
) -> None:
    """Twins are one file where case is folded, whichever was written last, and two elsewhere."""
    twins = {"p.txt": _TEXT, "P.txt": _PICKLE}

    findings, shortfalls = _outcome(tmp_path / "t", kind, twins, {"model.bin": target})

    assert [line for line in findings if "(model.bin)" in line and _UNRESOLVED[kind] in line]
    assert shortfalls != []


def _counting(original: Callable[[str], str], calls: list[str]) -> Callable[[str], str]:
    def count(text: str) -> str:
        calls.append(text)
        return original(text)

    return count


@pytest.mark.parametrize(("kind", "module"), [("zip", pickle_opcode), ("tar", _tar)])
def test_folding_costs_a_bounded_number_of_operations_per_member_and_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, module: object
) -> None:
    members = 400
    calls: list[str] = []
    monkeypatch.setattr(module, "folded", _counting(names.folded, calls))

    _outcome(
        tmp_path / "t",
        kind,
        {f"p{i}.txt": _TEXT for i in range(members)},
        {f"model{i}.bin": f"P{i}.TXT" for i in range(members)},
    )

    assert members <= len(calls) <= 4 * (members + members)


def _listed(name: str, *, link_to: str | None = None) -> tarfile.TarInfo:
    entry = tarfile.TarInfo(name)
    if link_to is not None:
        entry.type = tarfile.SYMTYPE
        entry.linkname = link_to
    return entry


def test_a_folded_lookup_sees_members_listed_after_an_earlier_lookup() -> None:
    listing = _tar.TarListing()
    listing.add(_listed("p.txt"))
    listing.add(_listed("first.bin", link_to="P.TXT"))
    first = listing.opened(1)
    listing.add(_listed("q.txt"))
    listing.add(_listed("second.bin", link_to="Q.TXT"))

    second = listing.opened(3)

    assert [entry.name for entry in first.members] == ["p.txt"]
    assert [entry.name for entry in second.members] == ["q.txt"]
    assert (second.unknown, second.dangling) == (False, True)
