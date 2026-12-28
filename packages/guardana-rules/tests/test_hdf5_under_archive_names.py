"""A Keras loader opens a file by its bytes, so an HDF5 model is read under an archive's name too.

Every file is built in code and nothing is loaded.
"""

import gzip
import io
import json
import pickle
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest
from guardana.core import inventory
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import keras_lambda
from guardana.rules.supply_chain._forms import PACKED_SUFFIXES

_SIGNATURE = b"\x89HDF\r\n\x1a\n"
_PICKLE_RULE = "guardana.supply_chain.pickle_opcode"
_KERAS_RULE = "guardana.supply_chain.keras_lambda"
_SYSTEM = b"\x80\x02cposix\nsystem\nX\x02\x00\x00\x00id\x85R."
_BOUND = 16 * 1024 * 1024
_COMPRESSED_HEAP = b"FRHP\x00\x08\x00\x07\x00"


def _model(layer: str) -> bytes:
    config = {"class_name": layer, "config": {"function": ["4wEAAAAAAAAA", None, None]}}
    return _SIGNATURE + bytes(64) + b"model_config\0" + json.dumps(config).encode()


_DATASET = _SIGNATURE + bytes(64) + b"measurements\0" + bytes(256)


def _behind(front: bytes, hdf5: bytes) -> bytes:
    offset = 512
    while offset < len(front):
        offset *= 2
    return front.ljust(offset, b"\0") + hdf5


def _tar(member: str, data: bytes) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("readme.txt", "hello")
    return out.getvalue()


def _npy() -> bytes:
    header = b"{'descr': '<f4', 'fortran_order': False, 'shape': (4,), }".ljust(117) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + bytes(16)


_HEADS = {
    "nothing": b"",
    "zeros": bytes(1),
    "text": b"plain text\n",
    "protocol 2 pickle": pickle.dumps({"a": 1}, protocol=2),
    "protocol 4 pickle": pickle.dumps([1, 2], protocol=4),
    "array": _npy(),
    "tar": _tar("readme.txt", b"hello"),
    "zip": _zip(),
    "gzip": gzip.compress(b"hello", mtime=0),
}
_NAMES = [f"model{suffix}" for suffix in PACKED_SUFFIXES] + ["model.tar.gz", "bundle.tar.gz"]
names = pytest.mark.parametrize("name", _NAMES)


def _scan(root: Path, *without: str) -> ScanResult:
    return Runner(
        Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        Profile(name="t", policy=Policy(exclude=without)),
    ).run(ArtifactTarget(root))


def _gate(root: Path, *without: str) -> GateOutcome:
    return gate_outcome(_scan(root, *without), Policy())


def _write(root: Path, name: str, head: bytes, hdf5: bytes) -> None:
    (root / name).write_bytes(_behind(head, hdf5) if head else hdf5)


@names
@pytest.mark.parametrize("head", _HEADS)
def test_a_lambda_layer_is_found_whatever_the_file_starts_with(
    tmp_path: Path, name: str, head: str
) -> None:
    _write(tmp_path, name, _HEADS[head], _model("Lambda"))

    result = _scan(tmp_path)

    assert _KERAS_RULE in {finding.rule_id for finding in result.findings}
    assert gate_outcome(result, Policy()) is GateOutcome.FAIL


@pytest.mark.parametrize("head", ["protocol 2 pickle", "array"])
@pytest.mark.parametrize("name", ["model.tar", "model.zip", "model.package", "model.gz"])
def test_a_harmless_model_behind_data_the_pickle_rule_reads_passes(
    tmp_path: Path, name: str, head: str
) -> None:
    _write(tmp_path, name, _HEADS[head], _model("Dense"))

    result = _scan(tmp_path)

    assert result.findings == ()
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


@pytest.mark.parametrize("name", ["model.tar", "model.zip", "model.package", "model.gz"])
def test_each_format_is_left_unread_when_its_rule_is_left_out(tmp_path: Path, name: str) -> None:
    _write(tmp_path, name, _HEADS["protocol 2 pickle"], _model("Dense"))

    assert _gate(tmp_path, _KERAS_RULE) is GateOutcome.INDETERMINATE
    assert _gate(tmp_path, _PICKLE_RULE) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("name", ["model.tar", "model.zip", "model.package", "model.gz"])
def test_a_harmful_pickle_in_front_of_the_model_is_still_found(tmp_path: Path, name: str) -> None:
    _write(tmp_path, name, _SYSTEM, _model("Dense"))

    assert {finding.rule_id for finding in _scan(tmp_path).findings} == {_PICKLE_RULE}


def test_an_ordinary_tar_opens_as_the_model_it_starts_with(tmp_path: Path) -> None:
    (tmp_path / "bundle.tar").write_bytes(_tar("weights.h5", _model("Lambda")))

    assert _gate(tmp_path) is GateOutcome.FAIL


@pytest.mark.parametrize("size", [0, _BOUND + 1], ids=["small", "past the read bound"])
def test_a_tar_that_starts_with_a_dataset_passes(tmp_path: Path, size: int) -> None:
    (tmp_path / "bundle.tar").write_bytes(_tar("data.h5", _DATASET + bytes(size)))

    result = _scan(tmp_path)

    assert result.findings == ()
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


@pytest.mark.parametrize("shift", range(-12, 2))
def test_a_model_config_past_the_read_bound_leaves_the_file_unread(
    tmp_path: Path, shift: int
) -> None:
    chunk = keras_lambda._SEARCH_CHUNK_BYTES
    front = _tar("weights.h5", _SIGNATURE)
    config = b"model_config\0{}"
    (tmp_path / "bundle.tar").write_bytes(front.ljust(_BOUND + chunk + shift, b"\0") + config)

    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_a_compressed_heap_anywhere_leaves_the_file_unread(tmp_path: Path) -> None:
    data = _SIGNATURE + bytes(64) + _COMPRESSED_HEAP + bytes(64)
    (tmp_path / "bundle.tar").write_bytes(_tar("weights.h5", data))

    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_the_names_here_are_every_archive_name_the_scan_opens() -> None:
    assert set(PACKED_SUFFIXES) == inventory._ARCHIVE_SUFFIXES


def _numpy_typed(tag: bytes) -> bytes:
    text = json.dumps({"class_name": "Lambda"}).encode("utf-32-le")
    return _SIGNATURE + bytes(64) + b"model_config\0" + tag + b"\0\0" + text


@pytest.mark.parametrize("name", ["model.h5", "model.hdf5", "model.bin", "model", "model.tar"])
@pytest.mark.parametrize("tag", [b"NUMPY:<U951", b"NUMPY:>U951", b"NUMPY:U9", b"NUMPY:str"])
def test_a_model_config_stored_as_a_numpy_type_leaves_the_file_unread(
    tmp_path: Path, name: str, tag: bytes
) -> None:
    (tmp_path / name).write_bytes(_numpy_typed(tag))

    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("tag", [b"NUMPY:<M8[ns]", b"NUMPY:m8[us]"])
def test_dates_stored_as_h5py_writes_them_pass(tmp_path: Path, tag: bytes) -> None:
    (tmp_path / "data.h5").write_bytes(_DATASET + tag + b"\0")

    assert _gate(tmp_path) is GateOutcome.PASS


def test_text_that_only_mentions_a_model_config_beside_a_large_dataset_passes(
    tmp_path: Path,
) -> None:
    data = _DATASET + b"model_config = {}\n" + bytes(_BOUND)
    (tmp_path / "bundle.tar").write_bytes(_tar("data.h5", data))

    assert _gate(tmp_path) is GateOutcome.PASS


@pytest.mark.parametrize("after", [b"X", b"\xff", b"\0"])
@pytest.mark.parametrize("sizes", [bytes(4), bytes(5)], ids=["first message", "newest message"])
@pytest.mark.parametrize("name", ["model.gz", "model.xz", "model.tar", "model.h5"])
def test_an_attribute_name_ended_by_its_length_alone_is_found(
    tmp_path: Path, name: str, sizes: bytes, after: bytes
) -> None:
    config = json.dumps({"class_name": "Lambda"}).encode()
    data = _SIGNATURE + bytes(64) + b"\x0d\0" + sizes + b"model_config" + after + config
    (tmp_path / name).write_bytes(data)

    assert _gate(tmp_path) is GateOutcome.FAIL
