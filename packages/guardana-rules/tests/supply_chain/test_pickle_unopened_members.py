"""Archive members this rule cannot read safely are reported unscanned, never passed over.

A GGUF model inside an archive is opened by no reader here, whatever the member is named, so
one read by its content is unscanned as one named `.gguf` is. `zipfile` decodes bzip2 and LZMA
with no bound on what one read inflates to, so a member so compressed is never opened and the
archive is unscanned. Every archive here is built in code; nothing is unpickled.
"""

import gzip
import io
import stat
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import IO, Literal

import pytest
from _zip_entries import write_entry
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_GGUF = b"GGUF" + struct.pack("<IQQ", 3, 0, 0)
_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02K\x00."
_TEXT = b"plain notes, no pickle here\n" * 8
_GGUF_UNSCANNED = "is a GGUF model, a format this scanner does not open inside an archive"
_UNBOUNDED = "compressed with bzip2 or LZMA, which this scanner does not decompress"
_CONTAINERS = ("bundle.zip", "bundle.tar", "bundle.tar.gz")
_READ_BY_CONTENT = ["model.bin", "model.dat", "model.p", "model.sav", "model.model", "blob"]


def _archive(container: str, members: dict[str, bytes], links: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    if container.endswith(".zip"):
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in members.items():
                write_entry(archive, name, data)
            for name, target in links.items():
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, target)
        return buffer.getvalue()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        for name, target in links.items():
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.SYMTYPE
            entry.linkname = target
            archive.addfile(entry)
    content = buffer.getvalue()
    return gzip.compress(content) if container.endswith(".gz") else content


def _scan(root: Path, container: str, content: bytes) -> tuple[GateOutcome, list[str], list[str]]:
    """The gate outcome, the critical summaries and the unscanned summaries of one archive."""
    root.mkdir()
    (root / container).write_bytes(content)
    ctx = RuleContext()
    findings = list(PickleOpcodeRule().run(ArtifactTarget(root), ctx))
    registry = Registry()
    registry.register_rule(PickleOpcodeRule())
    result = Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(root)
    )
    return (
        gate_outcome(result, Policy()),
        [f.evidence.summary for f in findings if f.severity is Severity.CRITICAL],
        [f.evidence.summary for f in findings if f.title == "Unscanned model file"],
    )


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize("member", _READ_BY_CONTENT)
def test_a_gguf_model_read_by_its_content_is_unscanned_as_one_named_gguf(
    tmp_path: Path, container: str, member: str
) -> None:
    named, _critical, _unscanned = _scan(
        tmp_path / "named", container, _archive(container, {"model.gguf": _GGUF}, {})
    )

    verdict, critical, unscanned = _scan(
        tmp_path / "headed", container, _archive(container, {member: _GGUF}, {})
    )

    assert named is verdict is GateOutcome.INDETERMINATE
    assert critical == []
    assert [line for line in unscanned if _GGUF_UNSCANNED in line and member in line], unscanned


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize(
    ("member", "outcome"),
    [
        ("model.onnx.gz", GateOutcome.INDETERMINATE),
        ("weights/model.safetensors.xz", GateOutcome.INDETERMINATE),
        ("model.gguf.zst", GateOutcome.INDETERMINATE),
        ("saved_model.pb.bz2", GateOutcome.INDETERMINATE),
        ("train.h5.gz", GateOutcome.PASS),
        ("rows.csv.gz", GateOutcome.PASS),
    ],
)
def test_a_compressed_member_is_judged_by_the_name_it_decompresses_to(
    tmp_path: Path, container: str, member: str, outcome: GateOutcome
) -> None:
    content = _archive(container, {member: gzip.compress(b"\x08\x07" + _TEXT)}, {})

    verdict, critical, unscanned = _scan(tmp_path / "t", container, content)

    assert (verdict, critical) == (outcome, [])
    assert [member in line for line in unscanned] == [True] * (outcome is not GateOutcome.PASS)


@pytest.mark.parametrize("container", ["bundle.zip", "bundle.tar"])
@pytest.mark.parametrize("link", ["model.bin", "blob"])
def test_a_link_read_by_its_content_to_a_gguf_model_is_unscanned(
    tmp_path: Path, container: str, link: str
) -> None:
    content = _archive(container, {"weights.txt": _GGUF}, {link: "weights.txt"})

    verdict, critical, _unscanned = _scan(tmp_path / "t", container, content)

    assert verdict is GateOutcome.INDETERMINATE
    assert critical == []


@pytest.mark.parametrize("container", _CONTAINERS)
@pytest.mark.parametrize(
    ("members", "outcome"),
    [
        ({"notes.txt": _GGUF}, GateOutcome.PASS),
        ({"model.bin": _TEXT, "blob": _TEXT}, GateOutcome.PASS),
        ({"model.bin": _CLEAN}, GateOutcome.PASS),
        ({"model.bin": b"GGUF\x03\x00\x00\x00\x00cos\nsystem\n(S'id'\ntR."}, GateOutcome.FAIL),
    ],
    ids=["gguf-named-as-text", "plain-text", "real-pickle", "gguf-header-that-is-a-pickle"],
)
def test_a_member_that_is_no_gguf_model_or_also_a_pickle_keeps_its_verdict(
    tmp_path: Path, container: str, members: dict[str, bytes], outcome: GateOutcome
) -> None:
    verdict, _critical, _unscanned = _scan(
        tmp_path / "t", container, _archive(container, members, {})
    )

    assert verdict is outcome


def _recorded_opens(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the name of every zip member `zipfile` is asked to open."""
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


def _compressed_zip(members: list[tuple[str, bytes, int, bool]]) -> bytes:
    """A zip of `(name, data, method, is_link)` members, each compressed by its own method."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data, method, is_link in members:
            info = zipfile.ZipInfo(name)
            info.compress_type = method
            if is_link:
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, data)
    return buffer.getvalue()


_BZIP2, _LZMA, _DEFLATED = zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA, zipfile.ZIP_DEFLATED


def test_a_bzip2_or_lzma_member_of_a_plain_zip_is_never_opened_and_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = _compressed_zip(
        [
            ("model.pkl", _SYSTEM, _BZIP2, False),
            ("notes.txt", _TEXT, _LZMA, False),
            ("blob", _SYSTEM, _BZIP2, False),
            ("other.pkl", _CLEAN, _DEFLATED, False),
            ("model.bin", b"blob", zipfile.ZIP_STORED, True),
            ("weights.bin", b"other.pkl", _BZIP2, True),
        ]
    )
    opened = _recorded_opens(monkeypatch)

    verdict, critical, unscanned = _scan(tmp_path / "t", "bundle.zip", content)

    assert not {"model.pkl", "notes.txt", "blob", "weights.bin"} & set(opened), opened
    assert "other.pkl" in opened, opened
    assert verdict is GateOutcome.INDETERMINATE
    assert critical == []
    (refused,) = [line for line in unscanned if _UNBOUNDED in line]
    assert refused.startswith("zip holds 4 member(s)")
    assert "(model.pkl, and others)" in refused


@pytest.mark.parametrize("method", [_BZIP2, _LZMA], ids=["bzip2", "lzma"])
def test_a_bzip2_or_lzma_member_of_a_model_zip_is_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: int
) -> None:
    content = _compressed_zip(
        [
            ("archive/data.pkl", _SYSTEM, method, False),
            ("archive/version", b"3\n", zipfile.ZIP_STORED, False),
        ]
    )
    opened = _recorded_opens(monkeypatch)

    verdict, critical, unscanned = _scan(tmp_path / "t", "model.pt", content)

    assert "archive/data.pkl" not in opened, opened
    assert "archive/version" in opened, opened
    assert verdict is GateOutcome.INDETERMINATE
    assert critical == []
    assert [line for line in unscanned if "1 member(s)" in line and "(archive/data.pkl)" in line]


def test_a_zip_of_stored_and_deflated_members_is_read_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = _compressed_zip(
        [("model.pkl", _SYSTEM, _DEFLATED, False), ("notes.txt", _TEXT, zipfile.ZIP_STORED, False)]
    )
    opened = _recorded_opens(monkeypatch)

    verdict, critical, unscanned = _scan(tmp_path / "t", "bundle.zip", content)

    assert "model.pkl" in opened
    assert verdict is GateOutcome.FAIL
    assert [line for line in critical if "os.system" in line]
    assert not [line for line in unscanned if _UNBOUNDED in line]
