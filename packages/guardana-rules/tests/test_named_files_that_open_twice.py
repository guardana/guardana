"""A name that fixes the format does not stop a loader from opening the file as something else.

`torch`, `h5py` and `pickle` open a file by its bytes, whatever it is called, so a model file
that also opens as a format its own rule does not read is left undecided. Every file is built
in code and nothing is executed.
"""

import bz2
import contextlib
import functools
import gzip
import io
import json
import lzma
import pickle
import struct
import sys
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest
from _zip_entries import write_entry
from guardana.core.formats import find_hdf5_signature_in_head
from guardana.core.formats.content import HEAD_MAX_BYTES, loader_reads
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.core.testing import build_gguf, build_onnx
from guardana.rules.supply_chain.keras_lambda import _LOADER_HEAD, _OTHER_FORM, _PICKLE_HEAD
from guardana.rules.supply_chain.pickle_opcode import _HDF5_UNREAD

_CLEAN = b"\x80\x02}q\x00X\x01\x00\x00\x00wq\x01G?\xf0\x00\x00\x00\x00\x00\x00s."
_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_HDF5 = b"\x89HDF\r\n\x1a\n" + bytes(64) + b'{"class_name": "Dense", "config": {}}'
_KERAS_CONFIG = b'{"class_name": "Sequential", "config": {"layers": []}}'
_DARKNET = struct.pack("<3iq", 0, 2, 5, 1) + bytes(400)
"""The weights of a YOLO model, which share the `.weights` suffix with Keras."""
_LOCAL_HEADER_BYTES = 30
_END_SIGNATURE = b"PK\x05\x06"
_UNKNOWN_FIELD = b"\x7a"
"""The tag of a length-delimited protobuf field 15, which neither ONNX nor TensorFlow defines."""


def _zip(front: bytes = b"", members: dict[str, bytes] | None = None) -> bytes:
    """`front`, then a zip, by default a torch one with a harmful pickle, found by its end."""
    buffer = io.BytesIO(front)
    buffer.seek(0, io.SEEK_END)
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in (members or {"archive/data.pkl": _SYSTEM}).items():
            write_entry(archive, name, data)
    return buffer.getvalue()


def _zip_with_a_gap(front: bytes) -> bytes:
    """`front`, then a zip with bytes between its directory and its end record.

    Its directory is found only where the record declares it, as torch looks for it.
    """
    data = _zip(front)
    end = data.rfind(_END_SIGNATURE)
    return data[:end] + b"gap!" + data[end:]


def _zip64(front: bytes) -> bytes:
    """`front`, then a zip whose plain end record leaves everything to the ZIP64 one."""
    data = _zip(front)
    end = data.rfind(_END_SIGNATURE)
    entries, size, offset = struct.unpack_from("<HLL", data, end + 10)
    wide = struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, *(entries,) * 2, size, offset)
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, end, 1)
    plain = struct.pack("<4s4H2LH", _END_SIGNATURE, 0, 0, *(0xFFFF,) * 2, *(0xFFFFFFFF,) * 2, 0)
    return data[:end] + wide + locator + plain


def _hdf5_behind(front: bytes) -> bytes:
    """`front`, then HDF5 data at the next offset the library looks at."""
    offset = 512
    while offset < len(front):
        offset *= 2
    return front.ljust(offset, b"\0") + _HDF5


def _npy(kind: bytes = b"<f4", held: bytes = bytes(4)) -> bytes:
    header = b"{'descr': '%s', 'fortran_order': False, 'shape': (1,), }" % kind
    header = header.ljust(117) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + held


def _tar() -> bytes:
    """A tar with a harmful pickle."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        entry = tarfile.TarInfo("data.pkl")
        entry.size = len(_SYSTEM)
        archive.addfile(entry, io.BytesIO(_SYSTEM))
    return buffer.getvalue()


def _gzip_with_hdf5() -> bytes:
    """A gzip whose header carries HDF5 data at offset 512, in the extra field readers skip."""
    extra = bytes(512 - 12) + _HDF5
    plain = gzip.compress(_CLEAN, mtime=0)
    return plain[:3] + b"\x04" + plain[4:10] + struct.pack("<H", len(extra)) + extra + plain[10:]


def _safetensors(size: int, header_bytes: int = 0) -> bytes:
    """The header of a valid safetensors file whose one tensor is `size` bytes long."""
    entry = {"w": {"dtype": "U8", "shape": [size], "data_offsets": [0, size]}}
    header = json.dumps(entry).encode()
    header = header.ljust(max(header_bytes, len(header)))
    return struct.pack("<Q", len(header)) + header


def _onnx() -> bytes:
    return b"\x08\x08" + build_onnx(nodes=(("Conv", ""),), producer="pytorch")


def _saved_model() -> bytes:
    return b"\x08\x01"


def _keras_metadata() -> bytes:
    """What tf_keras keeps of one layer beside a SavedModel."""
    layer = b'{"class_name": "Dense", "config": {"units": 1}}'
    return b"\x0a" + _varint(len(layer) + 2) + b"\x2a" + _varint(len(layer)) + layer


def _varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes((*out, value))


def _zip_in_a_field(message: bytes) -> bytes:
    """A protobuf `message` with a field its reader skips, which holds a zip."""
    size = len(_zip())
    return _zip(message + _UNKNOWN_FIELD + _varint(size))


def _hdf5_in_a_field(message: bytes) -> bytes:
    """A protobuf `message` with a field its reader skips, which holds HDF5 data at offset 512."""
    length_bytes = 2
    padding = 512 - len(message) - len(_UNKNOWN_FIELD) - length_bytes
    length = _varint(padding + len(_HDF5))
    assert len(length) == length_bytes
    return message + _UNKNOWN_FIELD + length + bytes(padding) + _HDF5


def _keras_with_hdf5() -> bytes:
    pad = bytes(512 - _LOCAL_HEADER_BYTES - len("pad")) + _HDF5
    return _zip(members={"pad": pad, "config.json": _KERAS_CONFIG})


def _pickle_past_a_frame() -> bytes:
    """An import that only an unpickler which drops the rest of a crossed frame reaches."""
    frame = b"\x95" + struct.pack("<Q", 3) + b"NX\x05"
    return frame + struct.pack("<I", 1) + b"a0cos\ngetcwd\n)R."


def _pickle_in_a_field(message: bytes) -> bytes:
    """A protobuf `message` behind a field its reader skips, whose tag spells BININT."""
    body = b"int" + _pickle_past_a_frame()
    length = _varint(len(body))
    assert len(length) == 1
    return b"J" + length + body + message


def _pickle_in_a_gguf() -> bytes:
    """A GGUF whose tensor count spells UNICODE, which reads up to a newline in its metadata."""
    key, value = b"general.name", b"\n0" + _pickle_past_a_frame()
    counts = struct.pack("<IQQ", 3, 0x5601, 1)
    entry = struct.pack("<Q", len(key)) + key + struct.pack("<IQ", 8, len(value)) + value
    return b"GGUF" + counts + entry + bytes(64)


_HONEST: dict[str, Callable[[], bytes]] = {
    "model.gguf": lambda: build_gguf({"tokenizer.chat_template": "{{ messages }}"}),
    "model.h5": lambda: _HDF5,
    "model.hdf5": lambda: _HDF5,
    "model.hdf": lambda: _HDF5,
    "model.weights": lambda: _HDF5,
    "model.tf": lambda: _HDF5,
    "model.safetensors": lambda: _safetensors(4) + bytes(4),
    "model.onnx": _onnx,
    "saved_model.pb": _saved_model,
    "keras_metadata.pb": _keras_metadata,
    "graph.pb": _saved_model,
    "saved_model.pbtxt": lambda: b"saved_model_schema_version: 1\n",
    "model.pmml": lambda: b'<?xml version="1.0"?><PMML version="4.4"/>',
    "model.keras": lambda: _zip(members={"config.json": _KERAS_CONFIG}),
    "model.pt": lambda: _CLEAN,
    "model.pkl": lambda: _CLEAN,
    "model.joblib": lambda: _CLEAN,
    "model.npy": _npy,
    "model.pkl.gz": lambda: gzip.compress(_CLEAN, mtime=0),
}

_PARTS_OF_A_MODEL = frozenset({"keras_metadata.pb", "graph.pb"})
"""Files a rule reads that are not listed as a model of their own."""

_HIDDEN: dict[tuple[str, str], Callable[[], bytes]] = {
    ("model.gguf", "zip"): lambda: _zip(_HONEST["model.gguf"]()),
    ("model.gguf", "keras-hdf5"): lambda: _hdf5_behind(_HONEST["model.gguf"]()),
    **{
        (name, "zip"): lambda: _zip(_HDF5)
        for name in ("model.h5", "model.hdf5", "model.hdf", "model.weights", "model.tf")
    },
    **{
        (name, "gguf"): lambda: _hdf5_behind(_HONEST["model.gguf"]())
        for name in ("model.h5", "model.hdf5", "model.hdf", "model.weights", "model.tf")
    },
    ("model.safetensors", "zip"): lambda: _zip(_safetensors(len(_zip()))),
    ("model.safetensors", "keras-hdf5"): lambda: _safetensors(len(_HDF5), 512 - 8) + _HDF5,
    ("model.onnx", "zip"): lambda: _zip_in_a_field(_onnx()),
    ("model.onnx", "keras-hdf5"): lambda: _hdf5_in_a_field(_onnx()),
    ("saved_model.pb", "zip"): lambda: _zip_in_a_field(_saved_model()),
    ("saved_model.pb", "keras-hdf5"): lambda: _hdf5_in_a_field(_saved_model()),
    ("keras_metadata.pb", "zip"): lambda: _zip_in_a_field(_keras_metadata()),
    ("keras_metadata.pb", "keras-hdf5"): lambda: _hdf5_in_a_field(_keras_metadata()),
    ("model.gguf", "pickle"): _pickle_in_a_gguf,
    ("model.onnx", "pickle"): lambda: _pickle_in_a_field(_onnx()),
    ("saved_model.pb", "pickle"): lambda: _pickle_in_a_field(_saved_model()),
    ("keras_metadata.pb", "pickle"): lambda: _pickle_in_a_field(_keras_metadata()),
    ("saved_model.pb", "gguf"): _HONEST["model.gguf"],
    ("keras_metadata.pb", "gguf"): _HONEST["model.gguf"],
    ("model.keras", "keras-hdf5"): _keras_with_hdf5,
    ("model.keras", "gguf"): lambda: _zip(_HONEST["model.gguf"](), {"config.json": _KERAS_CONFIG}),
}


def _imported_by_unpickling(data: bytes) -> str | None:
    """The first import the C unpickler makes of `data`, which is not carried out."""
    names: list[str] = []

    class Recording(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> object:
            names.append(f"{module}.{name}")
            raise pickle.UnpicklingError("recorded")

    with contextlib.suppress(pickle.UnpicklingError):
        Recording(io.BytesIO(data)).load()
    return names[0] if names else None


@functools.cache
def _builtins() -> Registry:
    return Registry.discover(PluginTrust(mode=PluginMode.BUILTINS))


def _scan(root: Path) -> ScanResult:
    return Runner(_builtins(), Profile(name="t", policy=Policy())).run(ArtifactTarget(root))


@pytest.mark.parametrize("name", _HONEST)
def test_a_file_that_is_only_what_its_name_says_is_read_whole(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_HONEST[name]())

    result = _scan(tmp_path)

    listed = [] if name in _PARTS_OF_A_MODEL else [name]
    assert [str(o.name).rsplit("/", 1)[-1] for o in result.observations] == listed
    assert (result.findings, result.coverage_shortfall) == ((), ())


@pytest.mark.parametrize(("name", "hidden"), _HIDDEN)
def test_a_file_that_also_opens_as_another_format_is_not_cleared(
    tmp_path: Path, name: str, hidden: str
) -> None:
    path = tmp_path / name
    path.write_bytes(_HIDDEN[name, hidden]())
    if hidden == "zip":
        with zipfile.ZipFile(path) as archive:
            assert archive.read("archive/data.pkl") == _SYSTEM
    if hidden == "keras-hdf5":
        assert find_hdf5_signature_in_head(path.read_bytes()) == 512
    if hidden == "pickle" and sys.version_info < (3, 13):
        assert _imported_by_unpickling(path.read_bytes()) == "os.getcwd"

    result = _scan(tmp_path)

    assert result.findings == ()
    assert [gap.name for gap in result.coverage_shortfall] == [hidden]
    detail = result.coverage_shortfall[0].detail
    assert str(path) in detail
    assert detail.endswith(f"use a rule that reads {hidden} under these names")
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("model.pt", _hdf5_behind(_CLEAN)),
        ("model.pth", _hdf5_behind(_CLEAN)),
        ("model.pkl", _hdf5_behind(_CLEAN)),
        ("model.joblib", _hdf5_behind(_CLEAN)),
        ("model.npy", _hdf5_behind(_npy())),
        ("model.pkl.gz", _gzip_with_hdf5()),
        ("checkpoint.pth.tar", _hdf5_behind(_CLEAN)),
    ],
)
def test_hdf5_data_behind_a_file_named_as_a_pickle_is_reported(
    tmp_path: Path, name: str, content: bytes
) -> None:
    (tmp_path / name).write_bytes(content)

    result = _scan(tmp_path)

    assert [f.evidence.summary for f in result.unverified if f.evidence] == [_HDF5_UNREAD]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


_FRONTS: dict[str, Callable[[int], bytes]] = {
    "model.gguf": lambda _size: _HONEST["model.gguf"](),
    "model.safetensors": _safetensors,
    "model.onnx": lambda size: _onnx() + _UNKNOWN_FIELD + _varint(size),
    "saved_model.pb": lambda size: _saved_model() + _UNKNOWN_FIELD + _varint(size),
    "keras_metadata.pb": lambda size: _keras_metadata() + _UNKNOWN_FIELD + _varint(size),
    "graph.pb": lambda size: _saved_model() + _UNKNOWN_FIELD + _varint(size),
    "saved_model.pbtxt": lambda _size: _HONEST["saved_model.pbtxt"](),
    "model.h5": lambda _size: _HDF5,
    "model.hdf5": lambda _size: _HDF5,
    "model.hdf": lambda _size: _HDF5,
    "model.weights": lambda _size: _HDF5,
    "model.tf": lambda _size: _HDF5,
}
"""What each name starts as when `size` more bytes follow that its own rule passes over."""

_ENDS: dict[str, Callable[[bytes], bytes]] = {
    "offsets counted from the start of the file": _zip,
    "offsets counted from the start of the zip": lambda front: front + _zip(),
    "bytes before the end record": _zip_with_a_gap,
    "ZIP64 end records": _zip64,
}


@pytest.mark.parametrize("end", _ENDS)
@pytest.mark.parametrize("name", _FRONTS)
def test_a_zip_behind_a_model_is_not_cleared_whichever_reader_opens_it(
    tmp_path: Path, name: str, end: str
) -> None:
    build = _ENDS[end]
    (tmp_path / name).write_bytes(build(_FRONTS[name](len(build(b"")))))

    result = _scan(tmp_path)

    assert (result.findings, result.unverified) == ((), ())
    assert [gap.name for gap in result.coverage_shortfall] == ["zip"]


_STARTS: dict[str, bytes] = {
    "pickle": _SYSTEM,
    "tar": _tar(),
    "array": _npy(b"|O", _SYSTEM),
    "zip": _zip(),
}
_PACKED: dict[str, Callable[[bytes], bytes]] = {
    "as it is": bytes,
    "gzip": gzip.compress,
    "bzip2": bz2.compress,
    "xz": lzma.compress,
    "lzma": lambda data: lzma.compress(data, format=lzma.FORMAT_ALONE),
    "zlib": zlib.compress,
    "gzip twice": lambda data: gzip.compress(gzip.compress(data)),
    "bzip2 in xz": lambda data: lzma.compress(bz2.compress(data)),
}


@pytest.mark.parametrize("packed", _PACKED)
@pytest.mark.parametrize("start", _STARTS)
@pytest.mark.parametrize("name", ["saved_model.pb", "keras_metadata.pb", "saved_model.pbtxt"])
def test_a_graph_that_starts_as_another_format_is_not_cleared(
    tmp_path: Path, name: str, start: str, packed: str
) -> None:
    (tmp_path / name).write_bytes(_PACKED[packed](_STARTS[start]))

    result = _scan(tmp_path)

    assert (result.findings, result.unverified) == ((), ())
    opens_as = "pytorch" if (start, packed) == ("zip", "as it is") else "pickle"
    assert [gap.name for gap in result.coverage_shortfall] == [opens_as]


@pytest.mark.parametrize("rule", ["keras_lambda", "saved_model_ops"])
def test_each_rule_that_reads_layer_metadata_names_another_format_on_its_own(
    tmp_path: Path, rule: str
) -> None:
    (tmp_path / "keras_metadata.pb").write_bytes(_SYSTEM)
    policy = Policy(include=(f"guardana.supply_chain.{rule}",))

    result = Runner(_builtins(), Profile(name="t", policy=policy)).run(ArtifactTarget(tmp_path))

    assert [gap.name for gap in result.coverage_shortfall] == ["pickle"]
    assert gate_outcome(result, policy) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("packed", _PACKED)
@pytest.mark.parametrize("start", _STARTS)
@pytest.mark.parametrize(
    "name", ["model.h5", "model.hdf5", "model.hdf", "model.weights", "model.tf"]
)
def test_hdf5_behind_another_format_is_not_cleared(
    tmp_path: Path, name: str, start: str, packed: str
) -> None:
    (tmp_path / name).write_bytes(_hdf5_behind(_PACKED[packed](_STARTS[start])))

    result = _scan(tmp_path)

    reason = _PICKLE_HEAD if (start, packed) == ("pickle", "as it is") else _LOADER_HEAD
    assert [f.evidence.summary.endswith(reason) for f in result.unverified if f.evidence] == [True]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("held", [b"\x0a\x04\x08\x01\x10\x02", b"", b"{}\n", _HDF5])
@pytest.mark.parametrize("packed", [packed for packed in _PACKED if packed != "as it is"])
def test_compressed_data_no_loader_opens_once_decompressed_is_no_other_format(
    tmp_path: Path, packed: str, held: bytes
) -> None:
    (tmp_path / "profile.pb").write_bytes(_PACKED[packed](held))

    result = _scan(tmp_path)

    assert (result.findings, result.unverified, result.coverage_shortfall) == ((), (), ())


@pytest.mark.parametrize("name", ["yolo.weights", "model.hdf", "model.tf"])
@pytest.mark.parametrize("opens_as", ["zip", "gguf"])
def test_a_file_without_hdf5_that_opens_as_another_model_is_reported(
    tmp_path: Path, name: str, opens_as: str
) -> None:
    data = _zip(_DARKNET) if opens_as == "zip" else _HONEST["model.gguf"]()
    (tmp_path / name).write_bytes(data)

    result = _scan(tmp_path)

    assert [_OTHER_FORM in f.evidence.summary for f in result.unverified if f.evidence] == [True]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("name", ["yolo.weights", "model.hdf", "model.tf"])
def test_a_file_that_is_no_model_a_loader_opens_is_left_alone(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_DARKNET)

    result = _scan(tmp_path)

    assert (result.findings, result.unverified, result.coverage_shortfall) == ((), (), ())


@pytest.mark.parametrize("name", ["model.h5", "model.weights"])
def test_a_pickle_in_front_of_a_named_hdf5_file_is_reported_once(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_hdf5_behind(_SYSTEM))

    result = _scan(tmp_path)

    assert len(result.unverified) == 1
    assert [gap.name for gap in result.coverage_shortfall] == [str(tmp_path / name)]


def test_a_harmful_pickle_in_front_of_hdf5_data_still_fails(tmp_path: Path) -> None:
    (tmp_path / "model.pt").write_bytes(_hdf5_behind(_SYSTEM))

    assert gate_outcome(_scan(tmp_path), Policy()) is GateOutcome.FAIL


class _Recorder(pickle.Unpickler):
    """Unpickles a stream with every import replaced by a function that does nothing."""

    def __init__(self, data: bytes) -> None:
        super().__init__(io.BytesIO(data))
        self.imported: list[str] = []

    def find_class(self, module: str, name: str) -> object:
        self.imported.append(f"{module}.{name}")
        return lambda *_args: None


_METADATA = b'{"__metadata__": {"'
_IMPORT = b"cos\ngetcwd\n)R."
_STRINGS = b"\x8c\x02os\x8c\x06getcwd"


def _safetensors_that_unpickles(call: bytes, inside: bytes = b'V": ""}', further: int = 0) -> bytes:
    """A valid safetensors file whose first bytes are also a pickle, with `call` as its tensor.

    The low byte of the header length is the opcode of a string whose size is the rest of that
    length, so the next opcode is the first byte of `inside`, in a metadata key. By default that
    takes the line up to the first newline in the tensor. `further` makes the string longer.
    """
    header_bytes = (len(_METADATA) + 3 << 8 | ord("X")) + further
    front = _METADATA.ljust(5 + (header_bytes >> 8) - 8, b"a")
    rest = {"dtype": "U8", "shape": [len(call)], "data_offsets": [0, len(call)]}
    header = front + inside + b', "w": ' + json.dumps(rest).encode() + b"}"
    return struct.pack("<Q", header_bytes) + header.ljust(header_bytes) + call


def _printable_call() -> bytes:
    """A pickle that calls `os.getcwd`, spelled without a control character or a quote."""
    module, name = b"multiprocessing.popen_spawn_posix", b"os.path.os.path.os.path.os.getcwd"
    strings = b"".join(b"U" + bytes([len(text)]) + text for text in (module, name))
    return strings + b"q\xc3\x93" + b"U" + bytes([40]) + b"id".ljust(40) + b"q\xc3\x85R."


_LEGACY_MAGIC = pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2)[2:]


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(_safetensors_that_unpickles(b"\n0" + _IMPORT), id="a name on its own lines"),
        pytest.param(
            _safetensors_that_unpickles(b"\n0" + _STRINGS + b"\x93)R."), id="a name on the stack"
        ),
        pytest.param(
            _safetensors_that_unpickles(bytes(4), _printable_call() + b'": ""}'),
            id="all of it in the metadata",
        ),
        pytest.param(
            _safetensors_that_unpickles(b"\n0" + _IMPORT, further=2 * HEAD_MAX_BYTES),
            id="past the bytes read at once",
        ),
        pytest.param(
            _safetensors_that_unpickles(b"\n0cos\n" + b"path.os." * 600 + b"getcwd\n)R."),
            id="a name longer than is kept",
        ),
        pytest.param(
            _safetensors_that_unpickles(b"\n00" + _LEGACY_MAGIC + _IMPORT),
            id="after a legacy magic number",
        ),
    ],
)
def test_a_safetensors_file_that_a_pickle_loader_runs_is_not_cleared(
    tmp_path: Path, data: bytes
) -> None:
    header_bytes = int.from_bytes(data[:8], "little")
    assert "w" in json.loads(data[8 : 8 + header_bytes])
    recorder = _Recorder(data)
    recorder.load()
    if not recorder.imported:
        recorder.load()
    assert [name.rpartition(".")[2] for name in recorder.imported] == ["getcwd"]
    (tmp_path / "model.safetensors").write_bytes(data)

    result = _scan(tmp_path)

    assert (result.unverified, [gap.name for gap in result.coverage_shortfall]) == ((), ["pickle"])


def _with_a_tensor_named(name: bytes, header_bytes: int) -> bytes:
    """A valid safetensors file whose first tensor is called `name`, which starts at offset 10."""
    entry = b'": {"dtype": "U8", "shape": [4], "data_offsets": [0, 4]}}'
    header = (b'{"' + name + entry).ljust(header_bytes)
    return struct.pack("<Q", header_bytes) + header + bytes(4)


def _safetensors_that_is_a_tar() -> bytes:
    """A valid safetensors file whose tensor name spells a tar header around the magic."""
    data = bytearray(_with_a_tensor_named(b"0" * tarfile.BLOCKSIZE, 1024))
    data[257:262] = b"ustar"
    data[148:156] = b" " * 8
    data[148:156] = b"%06o  " % sum(data[: tarfile.BLOCKSIZE])
    return bytes(data)


def _safetensors_that_is_a_gzip() -> bytes:
    """A valid safetensors file whose header length is the gzip magic, of a pickle `joblib` runs.

    The tensor name is a stored block whose length and complement are printable.
    """
    stored_block, stored_bytes = b"h=@\xc2\xbf", 0x403D
    header_bytes = int.from_bytes(b"\x1f\x8b\x08\x00", "little")
    return _with_a_tensor_named(stored_block + _printable_call().ljust(stored_bytes), header_bytes)


def test_a_safetensors_file_that_is_also_a_tar_is_not_cleared(tmp_path: Path) -> None:
    data = _safetensors_that_is_a_tar()
    assert tarfile.TarInfo.frombuf(data[: tarfile.BLOCKSIZE], "utf-8", "surrogateescape").isreg()
    (tmp_path / "model.safetensors").write_bytes(data)

    result = _scan(tmp_path)

    assert (result.unverified, [gap.name for gap in result.coverage_shortfall]) == ((), ["pickle"])


def test_a_safetensors_file_that_is_also_a_compressed_pickle_is_not_cleared(tmp_path: Path) -> None:
    data = _safetensors_that_is_a_gzip()
    recorder = _Recorder(zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, 4096))
    recorder.load()
    assert recorder.imported == [
        "multiprocessing.popen_spawn_posix.os.path.os.path.os.path.os.getcwd"
    ]
    (tmp_path / "model.safetensors").write_bytes(data)

    result = _scan(tmp_path)

    assert (result.unverified, [gap.name for gap in result.coverage_shortfall]) == ((), ["pickle"])


@pytest.mark.parametrize(
    "header_bytes",
    [
        pytest.param(HEAD_MAX_BYTES + 256 | ord("P"), id="a persistent id"),
        pytest.param(HEAD_MAX_BYTES + 256 | ord("p"), id="a memo slot"),
        pytest.param(int.from_bytes(b"\x1f\x8b", "little"), id="gzip data of no known method"),
    ],
)
def test_a_header_length_that_reads_as_a_pickle_opcode_clears_an_honest_file(
    tmp_path: Path, header_bytes: int
) -> None:
    data = _safetensors(4, header_bytes) + bytes(4)
    assert loader_reads(data[:HEAD_MAX_BYTES], cut=len(data) > HEAD_MAX_BYTES) is not False
    (tmp_path / "model.safetensors").write_bytes(data)

    result = _scan(tmp_path)

    assert (result.findings, result.coverage_shortfall) == ((), ())


@pytest.mark.parametrize("name", ["model.gguf", "model.h5", "model.safetensors", "model.onnx"])
@pytest.mark.parametrize(
    "record",
    [
        pytest.param(b"\xa7" * 18, id="fields past the file"),
        pytest.param(bytes(18), id="an empty directory"),
        pytest.param(struct.pack("<4H2LH", 0, 0, 1, 1, 46, 0, 0), id="no directory at the offset"),
        pytest.param(b"\xa7" * 18 + _END_SIGNATURE + b"\xa7" * 10, id="then one cut short"),
    ],
)
def test_an_end_record_signature_among_the_weights_is_no_zip(
    tmp_path: Path, name: str, record: bytes
) -> None:
    weights = _END_SIGNATURE + record + (b"" if _END_SIGNATURE in record else bytes(200))
    data = {
        "model.safetensors": lambda: _safetensors(len(weights)),
        "model.onnx": lambda: _onnx() + _UNKNOWN_FIELD + _varint(len(weights)),
    }.get(name, _HONEST[name])()
    (tmp_path / name).write_bytes(data + weights)

    result = _scan(tmp_path)

    assert (result.findings, result.coverage_shortfall) == ((), ())
