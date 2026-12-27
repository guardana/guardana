"""A tar starts with the name of its first member, which often reads as a pickle opcode.

Every file is built in code and nothing is loaded.
"""

import io
import pickle
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain._compressed import compressed, may_decompress

_CLEAN = pickle.dumps({"a": 1}, protocol=2)
_SYSTEM = b"\x80\x02cposix\nsystem\nX\x02\x00\x00\x00id\x85R."
_HDF5 = b"\x89HDF\r\n\x1a\n" + bytes(64) + b'{"class_name": "Dense", "config": {}}'
_PICKLE_AS_A_NAME = "cos\nsystem\n(S'id'\ntR."


def _tar(member: str, data: bytes) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _zip(member: str, data: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(member, data)
    return out.getvalue()


def _gate(root: Path, name: str, data: bytes) -> GateOutcome:
    folder = root / name
    folder.mkdir()
    (folder / name).write_bytes(data)
    registry = Registry.discover(PluginTrust(mode=PluginMode.BUILTINS))
    profile = Profile(name="t", policy=Policy())
    return gate_outcome(Runner(registry, profile).run(ArtifactTarget(folder)), Policy())


@pytest.mark.parametrize("name", ["model.pt", "w.pkl"])
@pytest.mark.parametrize("member", ["cat.pkl", "images/a.png", "cat.txt", "a.pkl"])
def test_a_tar_holding_a_clean_model_passes_in_an_archive_as_on_disk(
    tmp_path: Path, name: str, member: str
) -> None:
    held = _tar(member, _CLEAN)

    assert _gate(tmp_path, name, held) is GateOutcome.PASS
    assert _gate(tmp_path, "bundle.zip", _zip(name, held)) is GateOutcome.PASS
    assert _gate(tmp_path, "bundle.tar", _tar(name, held)) is GateOutcome.PASS


@pytest.mark.parametrize("name", ["model.pt", "w.pkl"])
@pytest.mark.parametrize(
    ("member", "data"),
    [("cat.pkl", _SYSTEM), ("images/a.png", _SYSTEM), (_PICKLE_AS_A_NAME, _CLEAN)],
    ids=["harmful member", "harmful member of another name", "member name that is a pickle"],
)
def test_harm_in_such_a_tar_is_found_in_an_archive_as_on_disk(
    tmp_path: Path, name: str, member: str, data: bytes
) -> None:
    held = _tar(member, data)

    assert _gate(tmp_path, name, held) is GateOutcome.FAIL
    assert _gate(tmp_path, "bundle.zip", _zip(name, held)) is GateOutcome.FAIL
    assert _gate(tmp_path, "bundle.tar", _tar(name, held)) is GateOutcome.FAIL


@pytest.mark.parametrize("name", ["model.pt", "w.pkl"])
def test_a_member_name_that_imports_a_module_no_identifier_spells_is_found(
    tmp_path: Path, name: str
) -> None:
    held = _tar("cmy-mod\nrun\n(tR.", _CLEAN)

    assert _gate(tmp_path, "bundle.zip", _zip(name, held)) is GateOutcome.FAIL
    assert _gate(tmp_path, "bundle.tar", _tar(name, held)) is GateOutcome.FAIL


@pytest.mark.parametrize("member", ["xweights", "x1", "cweights"])
def test_a_tar_that_also_opens_as_hdf5_passes_once_both_were_read(
    tmp_path: Path, member: str
) -> None:
    assert _gate(tmp_path, "weights.bin", _tar(member, _HDF5)) is GateOutcome.PASS


@pytest.mark.parametrize("second", range(256))
def test_a_zlib_header_is_ruled_out_only_where_zlib_refuses_it(second: int) -> None:
    head = bytes((0x78, second))
    try:
        zlib.decompressobj().decompress(head)
    except zlib.error:
        refused = True
    else:
        refused = False

    assert compressed(head)
    assert may_decompress(head) or refused


def test_a_name_that_starts_as_a_zlib_stream_leaves_the_tar_unread(tmp_path: Path) -> None:
    assert may_decompress(b"x^weights")
    assert _gate(tmp_path, "weights.bin", _tar("x^weights", _HDF5)) is GateOutcome.INDETERMINATE
