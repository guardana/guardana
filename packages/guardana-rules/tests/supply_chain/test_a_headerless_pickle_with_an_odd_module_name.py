"""A pickle with no header, in a file whose name says nothing, that imports an odd name.

A pickle finds a module by its file name, so `my-tool.py` loads though no `import` statement
can spell it. Text and tensor values spell an import too, and must stay clean.
"""

import gzip
import io
import lzma
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest
from guardana.core.report import Finding
from guardana.core.rule import RuleContext
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_PACKED: dict[str, Callable[[bytes], bytes]] = {
    "weights.bin": bytes,
    "weights": bytes,
    "weights.sav": bytes,
    "weights.dat": bytes,
    "weights.gz": gzip.compress,
    "weights.xz": lzma.compress,
}


def _scan(tmp_path: Path, name: str, data: bytes) -> list[Finding]:
    (tmp_path / name).write_bytes(data)
    return list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), RuleContext()))


@pytest.mark.parametrize("name", _PACKED)
@pytest.mark.parametrize(
    "stream",
    [
        pytest.param(b"cmy-tool\nrun\n(tR.", id="hyphen, called"),
        pytest.param(b"cmy-tool\nrun\n.", id="hyphen, imported alone"),
        pytest.param(b"cmy-tool\nrun\n\x00\x01", id="hyphen, broken off"),
        pytest.param(b"(imy-tool\nrun\n.", id="hyphen, INST"),
        pytest.param(b"cmy tool\nrun\n(tR.", id="space, called"),
        pytest.param(b"c1tool\nrun\n(tR.", id="leading digit"),
        pytest.param(b"ca-b.c d\nrun\n(tR.", id="package"),
        pytest.param(b"\x80\x01cmy tool\nrun\n(tR.", id="protocol 1 header"),
        pytest.param("cnarzędzie-ą\nrun\n(tR.".encode(), id="not ASCII"),
        pytest.param(b"cmy-tool\nrun\n(tR.\x00\xff\xfe", id="data behind it"),
        pytest.param(b"cmy-tool\nrun\n(tR.and some text\n", id="called, text behind it"),
        pytest.param(b"cmy-tool\nrun\n(tRtext that breaks off", id="hyphen, called, then text"),
        pytest.param(b"Ncmy tool\nrun\n(tR.\xff", id="an object below the result"),
        pytest.param(b"(cmy tool\nrun\n(tR.\xff", id="an open mark below the result"),
        pytest.param(b"Ncmytool\nx-y\n(tR.\xff", id="odd attribute, an object below"),
        pytest.param(b"c mytool\nrun\n(tR.", id="leading space, called"),
        pytest.param(b"cmy-tool.\nrun\n(tR.", id="empty part, called"),
        pytest.param(
            b"L119547037146038801333356L\n.I1001\n.(d.c1tool\nrun\n(tR.(l.", id="legacy torch"
        ),
        pytest.param(
            b"NL119547037146038801333356L\n.I1001\n.(d.c1tool\nrun\n(tR.(l.\xff\xfe",
            id="legacy torch, an object below",
        ),
    ],
)
def test_an_import_from_an_oddly_named_module_is_reported(
    tmp_path: Path, name: str, stream: bytes
) -> None:
    findings = _scan(tmp_path, name, _PACKED[name](stream))

    assert [finding.severity.name for finding in findings] == ["CRITICAL"], findings


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(b"common words\n.El\n.Pp\nmanual pages\n", id="a request after a line"),
        pytest.param(b"command.\n.PP\n.SH EXAMPLES\n", id="an empty part"),
        pytest.param(b"(i.e., if it is hidden\nor closed)\n.PP\n", id="prose in parentheses"),
        pytest.param(b"(including dots, spaces)\nup to ten\n.\n", id="INST spelled by prose"),
        pytest.param(b"cat-1\ndog-2\nbird-3\n", id="a list of hyphenated words"),
        pytest.param(b"c1\nc2\nc3\n", id="a list of column names"),
        pytest.param(b"c1\n0.25\n.5\n", id="a column of numbers"),
        pytest.param(b"coverage/\ndist/\n.env\nnode_modules/\n", id="an ignore file"),
        pytest.param("cache/*\nlogs/*\n.cień\n".encode(), id="an ignore file, not ASCII"),
        pytest.param(b"ca-certificates\ncurl\ngit\n", id="a package list"),
        pytest.param("coverage/\ndist/\n.env\n# généré\n".encode("latin-1"), id="Latin-1"),
        pytest.param("coverage/\ndist/\n.env\n# 👩\u200d💻\n".encode(), id="a joined emoji"),
        pytest.param(b"coverage/\ndist/\n.env\n\x1b[31mred\x1b[0m\n\x1a", id="colour codes"),
        pytest.param(b"c1\r\n0.25\r\n.5\r\n", id="CRLF"),
        pytest.param(b"c1\n0.25\n.5\n" + bytes(64), id="padding"),
        pytest.param(b"PATH\nca-certificates\ncurl\n", id="a package list behind a line"),
        pytest.param(b"c\x01\xa1?e\xbd\n\x93>/\xdf\n.\xbf\x04", id="tensor values"),
    ],
)
@pytest.mark.parametrize("name", ["weights.bin", "notes"])
def test_text_and_values_that_spell_an_import_stay_clean(
    tmp_path: Path, name: str, text: bytes
) -> None:
    assert _scan(tmp_path, name, text) == []


@pytest.mark.parametrize("lines", [b"ca-certificates\ncurl\n", b"coverage/\ndist/\n.env\n"])
def test_a_tar_that_starts_with_a_version_file_stays_clean(tmp_path: Path, lines: bytes) -> None:
    """`V` reads the whole header as one text argument, and the member goes on as a list."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member = tarfile.TarInfo("VERSION")
        content = b"1.0\n" + lines
        member.size = len(content)
        archive.addfile(member, io.BytesIO(content))

    assert _scan(tmp_path, "bundle", buffer.getvalue()) == []
