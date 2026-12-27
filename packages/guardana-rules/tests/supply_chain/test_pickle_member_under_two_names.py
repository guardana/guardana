"""An archive member that readers or links show under several names is read under each of them.

A tool writes the member out under the name it goes by, and a loader opens that file by it, so
the first name says nothing for the others. Every archive is built in code; nothing is unpickled.
"""

import gzip
import io
import itertools
import lzma
import random
import stat
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import IO

import pytest
from guardana.core.gate import exit_code_for, gate_outcome
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain._zip import member_disagreement

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_NAMES = [
    "rows.csv",
    "model.pkl",
    "model.bin",
    "model",
    "model.zip",
    "model.tar",
    "model.npz",
    "model.keras",
    "model.gz",
    "model.bin.gz",
    "model.pkl.gz",
    "model.pt.xz",
    "model.zip.gz",
    "rows.csv.gz",
    "model.onnx.gz",
    "model.bin.zst",
]


def _zip(members: dict[str, bytes], front: bytes = b"") -> bytes:
    buffer = io.BytesIO(front)
    with zipfile.ZipFile(buffer, "a" if front else "w") as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def _tar(members: dict[str, bytes], mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        for name, data in members.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def _zip_naming_twice(data: bytes, listed: str, unzipped: str, *beside: str) -> bytes:
    """A zip whose member `listed` in its directory `unzip` writes out as `unzipped`.

    An empty JSON file lies `beside` it under each of the names given.
    """
    path = unzipped.encode()
    entry = zipfile.ZipInfo(listed)
    entry.extra = struct.pack("<HHBL", 0x7075, 5 + len(path), 1, zlib.crc32(listed.encode())) + path
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(entry, data)
        for name in beside:
            archive.writestr(name, b"{}")
    return buffer.getvalue()


def _tar_linking(kind: bytes, mode: str = "w") -> Callable[[bytes, str, str], bytes]:
    def pack(data: bytes, name: str, link: str) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
            other = tarfile.TarInfo(link)
            other.type, other.linkname = kind, name
            archive.addfile(other)
        return buffer.getvalue()

    return pack


_ARCHIVES: dict[
    str, tuple[Callable[[dict[str, bytes]], bytes], Callable[[bytes, str, str], bytes]]
] = {
    "bundle.zip": (_zip, _zip_naming_twice),
    "bundle.tar": (_tar, _tar_linking(tarfile.SYMTYPE)),
    "bundle.hard.tar": (_tar, _tar_linking(tarfile.LNKTYPE)),
}
_HELD: dict[str, bytes] = {
    "a pickle": _SYSTEM,
    "a zip": _zip({"model.pkl": _SYSTEM}),
    "a tar": _tar({"model.pkl": _SYSTEM}),
    "a GGUF model": b"GGUF" + struct.pack("<IQQ", 3, 0, 0) + bytes(64),
    "a zstd stream": b"\x28\xb5\x2f\xfd" + bytes(60),
    "a zip behind text": _zip({"model.pkl": _SYSTEM}, front=b"a,b\n1,2\n" * 40),
    "a zip behind a pickle": _zip({"model.pkl": _SYSTEM}, front=b"\x80\x02}q\x00."),
    "text": b"a,b\n1,2\n" * 40,
}


def _run(folder: Path, name: str, content: bytes) -> ScanResult:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(content)
    registry = Registry()
    registry.register_rule(pickle_opcode.PickleOpcodeRule())
    return Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(folder)
    )


def _exit(result: ScanResult) -> int:
    return exit_code_for(gate_outcome(result, Policy()))


def _unscanned(result: ScanResult) -> list[str]:
    return [finding.evidence.summary for finding in result.unverified]


@pytest.mark.parametrize("codecs", [0, 1, 2])
@pytest.mark.parametrize("held", list(_HELD))
@pytest.mark.parametrize("archive", list(_ARCHIVES))
def test_a_member_is_judged_at_least_as_strictly_as_under_each_of_its_names(
    tmp_path: Path, archive: str, held: str, codecs: int
) -> None:
    pack, pack_twice = _ARCHIVES[archive]
    data = _HELD[held]
    for _ in range(codecs):
        data = gzip.compress(data)
    severity = {0: 0, 2: 1, 1: 2}
    alone = {
        name: severity[_exit(_run(tmp_path / name, archive, pack({name: data})))] for name in _NAMES
    }

    weaker = []
    for first, second in itertools.permutations(_NAMES, 2):
        result = _run(tmp_path / f"{first}+{second}", archive, pack_twice(data, first, second))
        if severity[_exit(result)] < max(alone[first], alone[second]):
            weaker.append((first, second, _exit(result)))

    assert weaker == []


_NO_PYTHON_NAME = b"cmy mod\nrun\n(S'id'\ntR(("
"""A pickle the scan knows only by its name: it breaks off, and imports a name with a space."""
_STORAGE = b"(S'0'\nS'cpu'\nctorch\nFloatStorage\nt."
_PAST_A_TENSOR = b"K\x02." + _STORAGE + struct.pack("<2i", 0, 1) + bytes(8) + _SYSTEM
"""Torch reads the last pickle as a second tensor, and as a first storage too long to load."""
_RAR = b"Rar!\x1a\x07\x01\x00" + bytes(60)
_ZIP_TWICE = gzip.compress(gzip.compress(_HELD["a zip"]))
_BEHIND_TEXT = gzip.compress(_zip({"model.pkl": _SYSTEM}, front=b"a,b\n1,2\n" * 10_000))
_EXPORTED = _zip({"model/archive_format": b"pt2", "model/extra/notes": _SYSTEM})
"""`torch.export.load` reads the notes as text, and a loader of any other name's file may not."""

_PAIRS = {
    "a torch member": ("data", "pickle", _NO_PYTHON_NAME),
    "a torch layout": ("storages", "tensors", _PAST_A_TENSOR),
    "what tar unpacks": ("notes.zip.gz", "notes.tar.gz", _RAR),
    "behind two codecs": ("rows.csv.gz.gz", "model.bin.gz.gz", _ZIP_TWICE),
    "what torch.export loads": ("model.pt2", "model.pt", _EXPORTED),
    "what torch.export loads, behind two codecs": (
        "model.pt2.xz.gz",
        "model.pt.xz.gz",
        gzip.compress(lzma.compress(_EXPORTED)),
    ),
    "a name read to its end": ("model.dat.gz", "model.bin.gz", _BEHIND_TEXT),
    "a file of its own": ("model.dat", "model.bin", _BEHIND_TEXT),
}


@pytest.mark.parametrize(
    ("archive", "milder", "stricter", "data"),
    [
        pytest.param(archive, *pair, id=f"{archive}-{what}")
        for archive in _ARCHIVES
        for what, pair in _PAIRS.items()
        if archive != "bundle.zip" or what != "a torch layout"
    ],
)
def test_a_member_is_read_under_a_second_name_that_differs_in_one_thing(
    tmp_path: Path, archive: str, milder: str, stricter: str, data: bytes
) -> None:
    pack, pack_twice = _ARCHIVES[archive]
    alone = [
        _exit(_run(tmp_path / name, archive, pack({name: data}))) for name in (milder, stricter)
    ]

    both = _exit(_run(tmp_path / "both", archive, pack_twice(data, milder, stricter)))

    assert alone in ([0, 1], [0, 2], [2, 1])
    assert both == alone[1]


@pytest.mark.parametrize(
    ("data", "readings"),
    [
        pytest.param(_SYSTEM, ["model.pkl", "0/model.gz"], id="as it is"),
        pytest.param(
            gzip.compress(_SYSTEM),
            ["model.pkl", "0/model.gz", "0/model.bin.gz", "0/model.csv.gz"],
            id="compressed",
        ),
    ],
)
def test_a_member_many_links_name_is_read_once_for_all_that_have_it_read_alike(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data: bytes, readings: list[str]
) -> None:
    """A codec in a name says nothing of bytes that are not compressed."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        entry = tarfile.TarInfo("model.pkl")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
        for name in ("model.gz", "model.bin.gz", "model.csv.gz"):
            for index in range(50):
                link = tarfile.TarInfo(f"{index}/{name}")
                link.type, link.linkname = tarfile.SYMTYPE, "../model.pkl"
                archive.addfile(link)
    read: list[str] = []
    real = pickle_opcode._member_reading

    def noted(kind: pickle_opcode._Member, name: str) -> pickle_opcode._AsPickle:
        read.append(name)
        return real(kind, name)

    monkeypatch.setattr(pickle_opcode, "_member_reading", noted)

    result = _run(tmp_path / "scan", "bundle.tar", buffer.getvalue())

    assert _exit(result) == 1
    assert read == readings


def test_a_zip_member_whose_names_say_the_same_is_read_once(tmp_path: Path) -> None:
    result = _run(
        tmp_path / "scan", "bundle.zip", _zip_naming_twice(_SYSTEM, "model.pkl", "weights.pkl")
    )

    assert [finding.evidence.detail for finding in result.findings] == [
        "os.system in bundle.zip::model.pkl"
    ]


def test_the_weights_of_a_keras_archive_are_read_under_their_other_name_too(
    tmp_path: Path,
) -> None:
    """Keras loads the arrays of `model.weights.npz` and nothing beside them."""
    weights = _zip({"model.pkl": _SYSTEM})

    found = {}
    for names in itertools.product(("model.weights.npz", "arrays.npz"), repeat=2):
        archive = _zip_naming_twice(weights, *names, "config.json")
        result = _run(tmp_path / "+".join(names), "model.keras", archive)
        found[names] = [finding.evidence.detail for finding in result.findings]

    import_ = "os.system in model.keras::arrays.npz ▸ model.pkl"
    assert found == {
        ("model.weights.npz", "model.weights.npz"): [],
        ("model.weights.npz", "arrays.npz"): [import_],
        ("arrays.npz", "model.weights.npz"): [import_],
        ("arrays.npz", "arrays.npz"): [import_],
    }


_LINKS = ["model", "model.gz", "model.bin.gz", "model.csv.gz", "model.csv.gz.gz", "model.bin.zst"]


@pytest.mark.parametrize("codecs", [0, 1, 2])
@pytest.mark.parametrize("held", [held for held in _HELD if held != "text"])
def test_a_link_in_a_compressed_tar_is_not_clean_where_a_member_so_named_is_not(
    tmp_path: Path, held: str, codecs: int
) -> None:
    """Such a tar is read once, forward, so what a link opens is told by how it was read."""
    data = _HELD[held]
    for _ in range(codecs):
        data = gzip.compress(data)
    padded = {"notes.txt": bytes(100_000)}
    names = ["rows.csv", "rows.csv.gz", "weights.v2", *_LINKS, "model.pkl.gz", "tensors"]
    alone = {
        name: _exit(_run(tmp_path / name, "bundle.tar.gz", _tar({name: data, **padded}, "w:gz")))
        for name in names
    }

    clean = [
        (name, link)
        for name, link in itertools.product(names, _LINKS)
        if name != link
        and alone[link]
        and not _exit(
            _run(
                tmp_path / f"{name}+{link}",
                "bundle.tar.gz",
                _tar_linking(tarfile.SYMTYPE, "w:gz")(data, name, link),
            )
        )
    ]

    assert clean == []


@pytest.mark.parametrize("between", [100, 200_000], ids=["read whole", "past the bound"])
def test_a_link_in_a_compressed_tar_to_a_member_that_ends_in_a_zip_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, between: int
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 100_000)
    data = _zip({"model.pkl": _SYSTEM}, front=b"\x80\x02}q\x00." + bytes(between))
    content = _tar_linking(tarfile.SYMTYPE)(data, "notes.txt", "latest") + bytes(200_000)

    result = _run(tmp_path, "bundle.tar.gz", gzip.compress(content))

    assert [finding.evidence.summary for finding in result.unverified] == [
        "tar member is a link a compressed tar is not read back for (latest); not scanned"
    ]


_LONG_TEXT = b"a,b\n1,2\n" * 10_000
"""Longer than the first block a member is judged by."""


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["as it is", "compressed"])
@pytest.mark.parametrize("name", ["notes.txt", "model", "model.bin.gz"])
def test_a_link_in_a_compressed_tar_named_as_a_compressed_model_tells_what_was_not_read(
    tmp_path: Path, name: str, pack: Callable[[bytes], bytes]
) -> None:
    """A member so named is read in full, so the first block of the one it opens is no answer."""
    data = pack(_zip({"model.pkl": _SYSTEM}, front=_LONG_TEXT))

    plain = _run(
        tmp_path / "plain", "bundle.tar", _tar_linking(tarfile.SYMTYPE)(data, name, "last.npz.gz")
    )
    result = _run(
        tmp_path / "packed",
        "bundle.tar.gz",
        _tar_linking(tarfile.SYMTYPE, "w:gz")(data, name, "last.npz.gz"),
    )

    assert _exit(plain) == 1
    assert [finding.evidence.summary for finding in result.unverified] == [
        "tar member is a link a compressed tar is not read back for (last.npz.gz); not scanned"
    ]


@pytest.mark.parametrize(
    ("name", "link", "data"),
    [
        ("run3.npz.gz", "latest.npz.gz", gzip.compress(_LONG_TEXT)),
        ("run3.pt.xz", "latest.th.gz", gzip.compress(b"\x80\x02}q\x00.")),
        ("model", "latest", _HELD["text"]),
        ("rows.csv", "latest", _HELD["text"]),
        ("rows.csv.gz", "latest.gz", gzip.compress(_HELD["text"])),
        ("model.gz", "latest", gzip.compress(b"\x80\x02}q\x00.")),
        ("model.bin.gz", "latest.gz", gzip.compress(b"\x80\x02}q\x00.")),
        ("rows.csv", "latest", _zip({"model.pkl": b"\x80\x02}q\x00."})),
        ("rows.csv.gz", "lines.csv.gz", gzip.compress(b"\x80\x02}q\x00.")),
        ("notes.txt", "rows.csv.gz", gzip.compress(_HELD["a zip behind text"])),
        ("notes.txt", "latest", _HELD["a zip behind text"] + bytes(100_000)),
    ],
)
def test_a_link_in_a_compressed_tar_to_a_clean_member_read_as_it_would_be_stays_quiet(
    tmp_path: Path, name: str, link: str, data: bytes
) -> None:
    content = _tar_linking(tarfile.SYMTYPE, "w:gz")(data, name, link)

    result = _run(tmp_path, "bundle.tar.gz", content)

    assert (_exit(result), result.unverified) == (0, ())


def _zip_linking(data: bytes, name: str, *links: str) -> bytes:
    """A zip holding `data` as `name`, and symbolic links to it."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
        for link in links:
            entry = zipfile.ZipInfo(link)
            entry.create_system, entry.external_attr = 3, (stat.S_IFLNK | 0o777) << 16
            archive.writestr(entry, name)
    return buffer.getvalue()


_BEHIND_TEXT = _zip({"model.pkl": _SYSTEM}, front=_LONG_TEXT)


@pytest.mark.parametrize(
    ("name", "link", "data"),
    [
        ("notes.txt", "model.bin", _BEHIND_TEXT),
        ("notes.txt", "model.bin", gzip.compress(_BEHIND_TEXT)),
        ("notes.txt", "tokenizer.model", _BEHIND_TEXT),
        ("notes.txt", "model.npz.gz", gzip.compress(_BEHIND_TEXT)),
        ("notes.txt", "model.tar.gz", _BEHIND_TEXT),
        ("notes.txt", "model.zip", _BEHIND_TEXT),
        ("notes.txt", "model.tgz", _BEHIND_TEXT),
        ("blob", "model.sav", _BEHIND_TEXT),
        ("blob", "model.bin.gz", gzip.compress(_BEHIND_TEXT)),
    ],
)
def test_the_file_a_link_in_a_zip_opens_is_read_under_the_name_of_the_link(
    tmp_path: Path, name: str, link: str, data: bytes
) -> None:
    """`unzip` restores the link, so a loader given its path opens the file by the link's name."""
    alone = _run(tmp_path / "alone", "bundle.zip", _zip({name: data}))
    result = _run(tmp_path / "linked", "bundle.zip", _zip_linking(data, name, link))

    assert _exit(alone) == 0
    assert _exit(result) == 1
    assert [finding.evidence.detail for finding in result.findings] == [
        f"os.system in bundle.zip::{link} ▸ model.pkl"
    ]


@pytest.mark.parametrize("link", ["last.zip", "last.tgz", "last.tar.xz"])
def test_a_link_named_as_an_archive_to_one_is_reported(tmp_path: Path, link: str) -> None:
    held = gzip.compress(_tar({"model.pkl": _SYSTEM}))

    alone = _run(tmp_path / "alone", "bundle.zip", _zip({"notes.txt": held}))
    result = _run(tmp_path / "linked", "bundle.zip", _zip_linking(held, "notes.txt", link))

    assert (_exit(alone), alone.unverified) == (0, ())
    assert any(f"as a file ({link}); not scanned" in reason for reason in _unscanned(result))


def test_a_link_whose_name_says_nothing_has_its_file_judged_as_a_member_so_named(
    tmp_path: Path,
) -> None:
    alone = _run(tmp_path / "alone", "bundle.zip", _zip({"blob": _BEHIND_TEXT}))
    result = _run(tmp_path / "linked", "bundle.zip", _zip_linking(_BEHIND_TEXT, "a.txt", "blob"))

    assert (_exit(result), result.unverified) == (_exit(alone), alone.unverified) == (0, ())


def test_a_member_a_link_opens_is_still_read_under_its_own_name(tmp_path: Path) -> None:
    """A tar command may unpack the one name, and no loader opens the other."""
    alone = _run(tmp_path / "alone", "bundle.zip", _zip({"notes.tar.gz": _RAR}))
    result = _run(tmp_path / "linked", "bundle.zip", _zip_linking(_RAR, "notes.tar.gz", "x.bin"))

    assert _exit(alone) == 2
    assert _unscanned(result) == _unscanned(alone)


def test_a_link_known_by_two_names_has_its_file_read_under_both(tmp_path: Path) -> None:
    buffer = io.BytesIO(_zip_linking(_BEHIND_TEXT, "a.txt"))
    listed, unzipped = "b.txt", b"model.bin"
    with zipfile.ZipFile(buffer, "a") as archive:
        entry = zipfile.ZipInfo(listed)
        entry.create_system, entry.external_attr = 3, (stat.S_IFLNK | 0o777) << 16
        check = zlib.crc32(listed.encode())
        entry.extra = struct.pack("<HHBL", 0x7075, 5 + len(unzipped), 1, check) + unzipped
        archive.writestr(entry, "a.txt")

    result = _run(tmp_path, "bundle.zip", buffer.getvalue())

    assert [finding.evidence.detail for finding in result.findings] == [
        "os.system in bundle.zip::model.bin ▸ model.pkl"
    ]


_NUMBERS = struct.pack("<5000f", *(random.Random(7).gauss(0, 1) for _ in range(5000)))  # noqa: S311


@pytest.mark.parametrize("mode", ["zip", "w"])
@pytest.mark.parametrize(
    ("link", "data"),
    [
        ("openvino_model.bin", _NUMBERS),
        ("tokenizer.model", b"\n\x0e\n\x05<unk>\x15\x00\x00\x00\x00\x18\x02" * 500),
        ("firmware.bin", b"\xcf\xfa\xed\xfe\x07\x00\x00\x01" + bytes(range(256)) * 40),
        ("numbers.bin.gz", gzip.compress(_NUMBERS)),
        ("rows.model.xz", lzma.compress(_LONG_TEXT)),
        ("model", _LONG_TEXT),
    ],
)
def test_a_link_to_plain_data_under_a_shared_name_stays_quiet(
    tmp_path: Path, link: str, data: bytes, mode: str
) -> None:
    """A model cache keeps each file as a blob, and a link by the file's name to it."""
    pack = _zip_linking if mode == "zip" else _tar_linking(tarfile.SYMTYPE, mode)

    result = _run(tmp_path, f"bundle.{'zip' if mode == 'zip' else 'tar'}", pack(data, "3f0c", link))

    assert (_exit(result), result.unverified) == (0, ())


def test_a_zip_member_is_read_once_for_all_the_links_that_have_it_read_alike(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    links = [f"{index}/{name}" for index in range(50) for name in ("last.zip", "last.npz")]
    content = _zip_linking(_BEHIND_TEXT, "model.zip", *links[::2])
    opened: list[str] = []

    def spy(handle: IO[bytes], info: zipfile.ZipInfo) -> str | None:
        opened.append(info.filename)
        return member_disagreement(handle, info)

    monkeypatch.setattr(pickle_opcode, "member_disagreement", spy)

    result = _run(tmp_path / "alike", "bundle.zip", content)
    other = _run(tmp_path / "apart", "bundle.zip", _zip_linking(_BEHIND_TEXT, "model.npz", *links))

    assert (opened.count("model.zip"), opened.count("model.npz")) == (1, 1)

    assert [finding.evidence.detail for finding in result.findings] == [
        "os.system in bundle.zip::model.zip ▸ model.pkl"
    ]
    assert [finding.evidence.detail for finding in other.findings] == [
        "os.system in bundle.zip::model.npz ▸ model.pkl"
    ]
