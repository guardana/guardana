"""A torch checkpoint holding a sparse tensor scans by what its index record proves.

Indices within the size pass (exit 0), an index outside it fails the policy (exit 1), and a
record the scanner cannot read as torch reads it is indeterminate (exit 2). The checkpoint is
built in code from the opcodes torch 2.15 writes for a 2 x 2 COO tensor, without its memo
puts; nothing is unpickled.
"""

import io
import struct
import zipfile
from pathlib import Path

import pytest
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()


def _text(value: str) -> bytes:
    return b"X" + len(value).to_bytes(4, "little") + value.encode()


def _ints(*values: int) -> bytes:
    """A tuple of small integers, as BININT1 items after a MARK."""
    return b"(" + b"".join(b"K" + bytes([value]) for value in values) + b"t"


def _tensor(key: str, kind: str, numel: int, size: bytes, stride: bytes) -> bytes:
    """`_rebuild_tensor_v2(storage, 0, size, stride, False, OrderedDict())`."""
    storage = b"(" + _text("storage") + f"ctorch\n{kind}\n".encode() + _text(key)
    storage += _text("cpu") + b"K" + bytes([numel]) + b"tQ"
    hooks = b"ccollections\nOrderedDict\n)R"
    return (
        b"ctorch._utils\n_rebuild_tensor_v2\n("
        + storage
        + b"K\x00"
        + size
        + stride
        + (b"\x89" + hooks + b"tR")
    )


_PICKLE = (
    b"\x80\x02ctorch._utils\n_rebuild_sparse_tensor\n"
    + b"ctorch.serialization\n_get_layout\n"
    + _text("torch.sparse_coo")
    + b"\x85R("
    + _tensor("0", "LongStorage", 4, _ints(2, 2), _ints(2, 1))
    + _tensor("1", "FloatStorage", 2, _ints(2), _ints(1))
    + b"ctorch\nSize\n"
    + _ints(3, 3)
    + b"\x85R\x89t\x86R."
)
"""`_rebuild_sparse_tensor(layout, (indices, values, torch.Size((3, 3)), False))`."""


def _checkpoint(indices: tuple[int, ...], *, method: int = zipfile.ZIP_STORED) -> bytes:
    members = {
        "archive/data.pkl": (_PICKLE, zipfile.ZIP_STORED),
        "archive/byteorder": (b"little", zipfile.ZIP_STORED),
        "archive/data/0": (struct.pack("<4q", *indices), method),
        "archive/data/1": (bytes(8), zipfile.ZIP_STORED),
        "archive/version": (b"3\n", zipfile.ZIP_STORED),
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, (data, compression) in members.items():
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o600 << 16
            info.compress_type = compression
            archive.writestr(info, data)
    return buffer.getvalue()


_CASES = {
    "indices-within-the-size": (_checkpoint((0, 1, 2, 0)), ExitCode.OK),
    "an-index-outside-the-size": (_checkpoint((0, 1, 3, 0)), ExitCode.POLICY_FAILED),
    "a-compressed-index-record": (
        _checkpoint((0, 1, 2, 0), method=zipfile.ZIP_DEFLATED),
        ExitCode.INDETERMINATE,
    ),
}


@pytest.mark.parametrize(("content", "expected"), _CASES.values(), ids=_CASES)
def test_a_sparse_checkpoint_exits_by_what_its_indices_prove(
    tmp_path: Path, content: bytes, expected: ExitCode
) -> None:
    (tmp_path / "model.pt").write_bytes(content)

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == expected, result.output
