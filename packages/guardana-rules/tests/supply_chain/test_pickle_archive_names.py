"""A file named as an archive is read as a `tar` command reads it: by its bytes.

GNU tar and busybox decompress a file whose first bytes are a codec's signature, and `bsdtar`
also reads other archive formats, whatever the file is named. A `.zip`, a `.tar` or a file named
as a compressed tar that such a command may unpack otherwise than this rule reads it is
unscanned. Every file is built in code; nothing is unpickled.
"""

import binascii
import bz2
import gzip
import io
import lzma
import struct
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest
from _zip_entries import write_entry
from guardana.core.inventory import read_by_model_loaders
from guardana.core.rule import RuleContext
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02K\x00."
_UNSCANNED = "Unscanned model file"


def _tar(*members: tuple[str, bytes], form: int = tarfile.PAX_FORMAT) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=form) as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _rechecked(block: bytearray) -> bytes:
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\x00 " % sum(block)
    return bytes(block)


def _first_header(content: bytes, start: int, value: bytes) -> bytes:
    """`content` with `value` written into its first tar header at `start`, rechecked."""
    block = bytearray(content[: tarfile.BLOCKSIZE])
    block[start : start + len(value)] = value
    return _rechecked(block) + content[tarfile.BLOCKSIZE :]


def _v7(content: bytes) -> bytes:
    return _first_header(content, 257, bytes(8))


def _ar_named(*, magic: bool) -> bytes:
    """A tar whose first member's name is the start of an `ar` archive holding a pickle."""
    data = _SYSTEM
    header = b"model.pkl".ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
    header += b"644".ljust(8) + str(len(data)).encode().ljust(10) + b"`\n"
    ar = b"!<arch>\n" + header + data
    content = _first_header(_tar(("placeholder", b"hello\n")), 0, ar.ljust(100, b"\x00"))
    return content if magic else _v7(content)


def _cpio(name: bytes, data: bytes) -> bytes:
    """An odc `cpio` archive of one file."""
    entries = b""
    for entry_name, entry_data, mode in ((name, data, 0o100644), (b"TRAILER!!!", b"", 0)):
        fields = (0, 0, mode, 0, 0, 1, 0)
        header = b"070707" + b"".join(b"%06o" % field for field in fields)
        header += b"%011o" % 0 + b"%06o" % (len(entry_name) + 1) + b"%011o" % len(entry_data)
        entries += header + entry_name + b"\x00" + entry_data
    return entries


def _appended_zip(prefix: bytes) -> bytes:
    buffer = io.BytesIO(prefix)
    with zipfile.ZipFile(buffer, "a") as archive:
        write_entry(archive, "model.pkl", _SYSTEM)
    return buffer.getvalue()


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


def _iso_in_zip() -> bytes:
    """A zip at byte 0 whose stored data puts an ISO 9660 signature at byte 32769."""
    name = "readme.txt"
    data = bytearray(40 * 1024)
    start = 32769 - 30 - len(name)
    data[start : start + 5] = b"CD001"
    return _zip({name: bytes(data)})


def _iso_in_tar() -> bytes:
    """A v7 tar whose one member's data puts an ISO 9660 signature at byte 32769 of the tar."""
    data = bytearray(40 * 1024)
    start = 32769 - tarfile.BLOCKSIZE
    data[start : start + 5] = b"CD001"
    return _v7(_tar(("a.bin", bytes(data))))


def _uuencoded(data: bytes) -> bytes:
    lines = [binascii.b2a_uu(data[i : i + 45]) for i in range(0, len(data), 45)]
    return b"begin 644 inner.tar\n" + b"".join(lines) + b"`\nend\n"


def _scan(tmp_path: Path, name: str, content: bytes) -> tuple[list[str], list[str], bool]:
    """Scan `content` alone, named `name`: the criticals, the unscanned summaries, examined."""
    path = Path(tempfile.mkdtemp(dir=tmp_path)) / name
    path.write_bytes(content)
    ctx = RuleContext()
    findings = list(PickleOpcodeRule().run(ArtifactTarget(path.parent), ctx))
    critical = [f.evidence.detail or "" for f in findings if f.severity.name == "CRITICAL"]
    unscanned = [f.evidence.summary for f in findings if f.title == _UNSCANNED]
    return critical, unscanned, str(path) in ctx.examined_paths()


_INNER = _tar(("model.pkl", _SYSTEM))
_NAMES = ["bundle.tar", "bundle.zip", "bundle.tar.gz"]


@pytest.mark.parametrize("name", _NAMES)
@pytest.mark.parametrize(
    ("content", "codec"),
    [
        (lzma.compress(_INNER, format=lzma.FORMAT_ALONE), "lzma"),
        (b"\x28\xb5\x2f\xfd" + _INNER, "zstd"),
        (b"\x1f\x9d\x90" + _INNER, "compress"),
        (b"LZIP\x01\x0c" + _INNER, "lzip"),
        (b"plain text, one line of it\n" * 3000 + _uuencoded(_INNER), "uuencode"),
    ],
    ids=["lzma", "zstd", "compress", "lzip", "uuencoded-after-text"],
)
def test_a_codec_this_rule_does_not_unpack_tars_from_is_unscanned(
    tmp_path: Path, name: str, content: bytes, codec: str
) -> None:
    critical, unscanned, examined = _scan(tmp_path, name, content)

    # joblib decompresses lzma, so what it holds is read; a tar command still may not agree.
    assert critical == ([f"os.system in {name}::model.pkl"] if codec == "lzma" else [])
    assert len(unscanned) == 1, unscanned
    assert f"file holds {codec} data that a tar command decodes" in unscanned[0]
    assert examined


@pytest.mark.parametrize("compress", [gzip.compress, bz2.compress, lzma.compress])
def test_a_compressed_tar_named_as_a_zip_is_read_as_a_tar(
    tmp_path: Path, compress: Callable[[bytes], bytes]
) -> None:
    critical, unscanned, _examined = _scan(tmp_path, "bundle.zip", compress(_INNER))

    assert critical == ["os.system in bundle.zip::model.pkl"]
    assert unscanned == []


@pytest.mark.parametrize(
    ("name", "content", "found"),
    [
        ("bundle.tar", _ar_named(magic=False), "ar"),
        ("bundle.zip", _cpio(b"model.pkl", _SYSTEM), "cpio"),
        ("bundle.tar", _cpio(b"model.pkl", _SYSTEM), "cpio"),
        ("bundle.zip", _iso_in_zip(), "iso9660"),
        ("bundle.tar", _appended_zip(bytes(tarfile.BLOCKSIZE) + _tar(("a.txt", b"hi\n"))), "zip"),
        ("bundle.tar", _appended_zip(_first_header(_tar(("a.txt", b"hi\n")), 156, b"!")), "zip"),
    ],
    ids=[
        "a-v7-tar-starting-as-ar",
        "cpio-named-as-a-zip",
        "cpio-named-as-a-tar",
        "a-zip-holding-an-iso-9660-signature",
        "a-zip-after-an-end-block",
        "a-zip-after-a-tar-header-of-an-odd-type",
    ],
)
def test_another_archive_format_a_tar_command_may_unpack_is_unscanned(
    tmp_path: Path, name: str, content: bytes, found: str
) -> None:
    _critical, unscanned, examined = _scan(tmp_path, name, content)

    assert unscanned == [
        f"file holds {found} archive data, which a tar command may unpack in place of what "
        "this scanner reads; not scanned"
    ]
    assert examined


@pytest.mark.parametrize(
    "content",
    [_ar_named(magic=True), _appended_zip(_v7(_tar(("a.txt", b"hi\n"))))],
    ids=["a-ustar-tar-starting-as-ar", "a-zip-after-a-v7-tar"],
)
def test_a_tar_that_outranks_the_other_format_is_read_as_a_tar(
    tmp_path: Path, content: bytes
) -> None:
    _critical, unscanned, _examined = _scan(tmp_path, "bundle.tar", content)

    assert unscanned == []


def test_a_7z_archive_named_as_a_zip_is_reported_once(tmp_path: Path) -> None:
    _critical, unscanned, _examined = _scan(
        tmp_path, "bundle.zip", b"7z\xbc\xaf\x27\x1c" + bytes(64)
    )

    assert len(unscanned) == 1, unscanned
    assert "7z" in unscanned[0]


def test_a_zip_after_another_archive_is_unscanned(tmp_path: Path) -> None:
    content = _appended_zip(_cpio(b"model.pkl", _SYSTEM))

    critical, unscanned, examined = _scan(tmp_path, "bundle.zip", content)

    assert critical == ["os.system in bundle.zip::model.pkl"]
    assert unscanned == [
        "zip data does not start at the file's first byte, and a tar command may read the "
        "bytes before it as another archive; not scanned"
    ]
    assert examined


def test_a_zip_of_text_after_another_archive_is_unscanned(tmp_path: Path) -> None:
    buffer = io.BytesIO(_cpio(b"model.pkl", _SYSTEM))
    with zipfile.ZipFile(buffer, "a") as archive:
        write_entry(archive, "readme.txt", b"hello\n")

    critical, unscanned, examined = _scan(tmp_path, "bundle.zip", buffer.getvalue())

    assert critical == []
    assert len(unscanned) == 1, unscanned
    assert unscanned[0].startswith("zip data does not start at the file's first byte")
    assert examined


@pytest.mark.parametrize(
    ("member", "imports"),
    [(_SYSTEM, ["os.system in bundle.tar.gz::model.pkl"]), (b"\x80\x02K\x00.", [])],
    ids=["harmful", "clean"],
)
def test_a_compressed_file_named_as_a_tar_that_holds_a_zip_is_unscanned(
    tmp_path: Path, member: bytes, imports: list[str]
) -> None:
    content = gzip.compress(_zip({"model.pkl": member}))

    critical, unscanned, examined = _scan(tmp_path, "bundle.tar.gz", content)

    assert critical == imports
    assert unscanned == [
        "gzip-compressed file holds no tar this scanner reads, which a tar command may still "
        "unpack; not scanned"
    ]
    assert examined


@pytest.mark.parametrize(
    ("inner", "reason"),
    [
        (_ar_named(magic=False), "decompresses to ar archive data"),
        (_iso_in_tar(), "decompresses to iso9660 archive data"),
        (_tar(("x\nbegin 644 y\nz", b"hi\n")), "holds uuencode data after decompression"),
        (_tar(("]", b"hi\n")), "holds lzma data after decompression"),
    ],
    ids=[
        "a-v7-tar-starting-as-ar",
        "a-v7-tar-holding-an-iso-9660-signature",
        "a-tar-starting-with-a-uuencode-line",
        "a-tar-starting-as-lzma",
    ],
)
def test_a_compressed_tar_whose_bytes_a_tar_command_reads_otherwise_is_unscanned(
    tmp_path: Path, inner: bytes, reason: str
) -> None:
    _critical, unscanned, examined = _scan(tmp_path, "bundle.tgz", gzip.compress(inner))

    decompressed = [s for s in unscanned if s.startswith("gzip-compressed tar ")]
    assert len(decompressed) == 1, unscanned
    assert f"gzip-compressed tar {reason}" in decompressed[0]
    assert examined


def test_a_compressed_tar_that_outranks_the_other_format_is_read_as_a_tar(tmp_path: Path) -> None:
    _critical, unscanned, _examined = _scan(
        tmp_path, "bundle.tgz", gzip.compress(_ar_named(magic=True))
    )

    assert unscanned == []


@pytest.mark.parametrize("name", ["bundle.zip", "bundle.tar", "bundle.tgz"])
def test_a_file_named_as_an_archive_that_is_none_is_unscanned(tmp_path: Path, name: str) -> None:
    critical, unscanned, examined = _scan(tmp_path, name, b"<html>not found</html>\n")

    assert critical == []
    assert unscanned == [
        "file named as an archive is no zip, tar or pickle this scanner reads, which a tar "
        "command may still unpack; not scanned"
    ]
    assert examined


@pytest.mark.parametrize("name", ["bundle.zip", "bundle.tar"])
@pytest.mark.parametrize(
    "content",
    [b"", bytes(20 * tarfile.BLOCKSIZE), bytes(pickle_opcode._BLANK_MAX_BYTES)],
    ids=["empty", "an-empty-tar", "zeros-up-to-the-bound"],
)
def test_an_archive_name_on_nothing_or_zeros_stays_quiet(
    tmp_path: Path, name: str, content: bytes
) -> None:
    critical, unscanned, examined = _scan(tmp_path, name, content)

    assert (critical, unscanned, examined) == ([], [], False)


def test_zeros_past_the_bound_are_unscanned(tmp_path: Path) -> None:
    content = bytes(pickle_opcode._BLANK_MAX_BYTES + 1)

    _critical, unscanned, _examined = _scan(tmp_path, "bundle.tar", content)

    assert len(unscanned) == 1, unscanned
    assert "is no zip, tar or pickle" in unscanned[0]


@pytest.mark.parametrize(
    ("content", "critical"),
    [(_SYSTEM, ["os.system in model.pth.tar"]), (_CLEAN, [])],
    ids=["a-pickle-importing-a-callable", "a-clean-pickle"],
)
def test_a_legacy_torch_save_named_as_a_tar_is_read_as_a_pickle(
    tmp_path: Path, content: bytes, critical: list[str]
) -> None:
    found, unscanned, _examined = _scan(tmp_path, "model.pth.tar", content)

    assert (found, unscanned) == (critical, [])


@pytest.mark.parametrize(
    "content",
    [_tar(("model.pkl", _CLEAN)), _tar(("model.pkl", _CLEAN), form=tarfile.GNU_FORMAT)],
    ids=["pax", "gnu"],
)
@pytest.mark.parametrize("name", ["bundle.tar", "bundle.zip"])
def test_a_tar_ordinary_tools_write_stays_clean(tmp_path: Path, content: bytes, name: str) -> None:
    assert _scan(tmp_path, name, content)[:2] == ([], [])


def test_a_file_without_a_suffix_holding_zstd_is_not_scanned(tmp_path: Path) -> None:
    """`tar` decompresses zstd by its bytes, and this scanner never does, so nothing is cleared."""
    critical, unscanned, examined = _scan(tmp_path, "bundle", b"\x28\xb5\x2f\xfd" + _INNER)

    assert critical == []
    assert [summary for summary in unscanned if "zstd" in summary] == unscanned != []
    assert examined


def _gnu_tar_reads_at(start: int) -> str:
    return (
        f"GNU `tar` reads a header at byte {start} and unpacks data this scanner does not "
        "read as a tar; not scanned"
    )


def _zip_hiding(content: bytes) -> tuple[bytes, int]:
    """A stored zip whose second member's data puts `content` at a 512-aligned offset."""

    def build(filler: int) -> tuple[bytes, int]:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            write_entry(archive, "archive/data.pkl", _CLEAN)
            write_entry(archive, "archive/blob.bin", b"A" * filler + content)
            info = archive.getinfo("archive/blob.bin")
        return buffer.getvalue(), info.header_offset + 30 + len(info.filename) + len(info.extra)

    _, data_at = build(0)
    filler = -data_at % tarfile.BLOCKSIZE
    return build(filler)[0], data_at + filler


def _pickle_gnu_tar_reads_as_a_long_name() -> bytes:
    """A pickle of one bytes object whose first block GNU tar alone reads as a long-name header.

    The long name and a member importing `os.system` lie inside the bytes object, so the pickle
    reads clean while GNU tar unpacks `model.pkl`.
    """
    stop = 3 * tarfile.BLOCKSIZE + 64
    first = bytearray(tarfile.BLOCKSIZE)
    first[:7] = b"\x80\x03B" + struct.pack("<I", stop - 7)
    first[124:136] = b"%011o\x00" % len(b"model.pkl\x00")
    first[156:157] = tarfile.GNUTYPE_LONGNAME
    first[148:156] = b" " * 8
    first[148:156] = b"\x00%06o " % sum(first)
    member = _tar(("model.pkl", _SYSTEM), form=tarfile.USTAR_FORMAT)
    data = bytearray(member[tarfile.BLOCKSIZE : 2 * tarfile.BLOCKSIZE])
    data[64] = ord(".")
    long_name = b"model.pkl\x00".ljust(tarfile.BLOCKSIZE, b"\x00")
    header = member[: tarfile.BLOCKSIZE]
    return bytes(first) + long_name + header + bytes(data) + bytes(2 * tarfile.BLOCKSIZE)


_AFTER_A_PICKLE = _CLEAN.ljust(tarfile.BLOCKSIZE, b"\x00")


def _gzip_gnu_tar_reads_plain(hidden: bytes) -> bytes:
    """Gzip data of a clean tar whose first block GNU tar reads as a plain tar holding `hidden`.

    The block's gzip header carries an extra field spanning `hidden`, which a gzip reader skips.
    It is also a directory header with the ustar magic and a checksum only GNU tar reads, so
    GNU tar reads the file as a plain tar and unpacks `hidden`.
    """
    extra = tarfile.BLOCKSIZE + len(hidden) - 12
    first = bytearray(tarfile.BLOCKSIZE)
    first[:12] = b"\x1f\x8b\x08\x04" + bytes(4) + b"\x00\xff" + struct.pack("<H", extra)
    first[124:136] = b"%011o\x00" % 0
    first[156:157] = tarfile.DIRTYPE
    first[257:265] = b"ustar\x0000"
    first[148:156] = b" " * 8
    first[148:156] = b"\x00%06o " % sum(first)
    clean = _tar(("model.pkl", _CLEAN), form=tarfile.USTAR_FORMAT)
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    data = deflate.compress(clean) + deflate.flush()
    return bytes(first) + hidden + data + struct.pack("<II", zlib.crc32(clean), len(clean))


@pytest.mark.parametrize("name", ["bundle.tar", "bundle.zip", "model.pth.tar"])
def test_a_tar_behind_a_pickle_gnu_tar_skips_is_unscanned(tmp_path: Path, name: str) -> None:
    critical, unscanned, examined = _scan(tmp_path, name, _AFTER_A_PICKLE + _INNER)

    assert critical == []
    assert unscanned == [_gnu_tar_reads_at(tarfile.BLOCKSIZE)]
    assert examined


@pytest.mark.parametrize("name", ["bundle.zip", "model.pth.tar", "bundle.tar"])
def test_a_tar_inside_a_stored_zip_member_is_unscanned(tmp_path: Path, name: str) -> None:
    content, start = _zip_hiding(_INNER)

    critical, unscanned, examined = _scan(tmp_path, name, content)

    assert critical == []
    assert unscanned == [_gnu_tar_reads_at(start)]
    assert examined


def test_a_first_block_only_gnu_tar_reads_as_a_header_is_unscanned(tmp_path: Path) -> None:
    content = _pickle_gnu_tar_reads_as_a_long_name()

    critical, unscanned, examined = _scan(tmp_path, "bundle.tar", content)

    assert critical == []
    assert unscanned == [_gnu_tar_reads_at(0)]
    assert examined


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("bundle.zip", _gnu_tar_reads_at(0)),
        ("bundle.tar", "tar has a damaged header at byte 0; not scanned"),
        ("bundle.tar.gz", "tar has a damaged header at byte 0; not scanned"),
    ],
)
def test_gzip_data_gnu_tar_reads_as_a_plain_tar_is_unscanned(
    tmp_path: Path, name: str, reason: str
) -> None:
    hidden = _tar(("model.pkl", _SYSTEM), form=tarfile.USTAR_FORMAT)

    critical, unscanned, examined = _scan(tmp_path, name, _gzip_gnu_tar_reads_plain(hidden))

    assert critical == []
    assert unscanned == [reason]
    assert examined


def test_a_block_of_zeros_ends_what_gnu_tar_reads(tmp_path: Path) -> None:
    content = _AFTER_A_PICKLE + bytes(tarfile.BLOCKSIZE) + _INNER

    assert _scan(tmp_path, "bundle.tar", content) == ([], [], True)


@pytest.mark.parametrize("name", ["bundle.zip", "model.pth.tar"])
def test_stored_numbers_gnu_tar_reads_no_header_from_stay_clean(tmp_path: Path, name: str) -> None:
    weights = struct.pack("<65536f", *((i % 251) / 251 - 0.5 for i in range(65536)))
    content = _zip({"archive/data.pkl": _CLEAN, "archive/data/0": weights})

    assert _scan(tmp_path, name, content) == ([], [], True)


def test_a_target_ignore_file_cannot_hide_a_name_this_rule_reads_by_name() -> None:
    """Only the profile may exclude a file a loader reads, so every name read here is kept."""
    endings = (
        *pickle_opcode._SUFFIXES,
        *pickle_opcode._COMPRESSED_MODEL_ENDINGS,
        *pickle_opcode._COMPRESSED_TAR_ENDINGS,
        *pickle_opcode._COMPRESSED_SUFFIXES,
        *(set(pickle_opcode._CONTENT_SUFFIXES) - pickle_opcode._SNIFFED_SUFFIXES),
        ".package",
    )

    hidden = [
        ending
        for ending in endings
        if not read_by_model_loaders(Path(f"x{ending}"), (), lambda _: False, by_name=True)
    ]

    assert hidden == []
