"""The formats one model file may open as, in the words the inventory and the rules share.

A file under a name that says nothing of its format opens as whatever a loader finds in it,
which may be several formats at once. Each rule here reads one of them, marks it, and names
the others it saw, so what one rule read never clears what another has to.
"""

import io
from pathlib import Path

from guardana.core.formats import find_hdf5_signature
from guardana.rules.supply_chain._reading import open_regular

PICKLE = "pickle"
"""Whatever a loader that opens files by content reads from the first byte and that is no zip:
a pickle stream, a tar, an NPY array or a compressed file."""
PYTORCH = "pytorch"
"""A zip that starts at the first byte, as `torch.save` writes one."""
ZIP = "zip"
"""A zip that starts further in, found by its end record."""
KERAS_HDF5 = "keras-hdf5"
"""HDF5 data, at the first byte or behind a userblock."""
GGUF = "gguf"
KERAS = "keras"
"""The config of a `.keras` archive."""
KERAS_MEMBERS = "keras-members"
"""What a `.keras` archive holds beside its config, which a loader may unpickle."""
PMML = "pmml"
SAFETENSORS = "safetensors"
ONNX = "onnx"
SAVED_MODEL = "tensorflow-savedmodel"

SHARED_SUFFIXES = (".bin", ".sav", ".p", ".model", ".dat", "")
"""Names that say nothing of the format, which every rule that opens files by content reads."""

PACKED_SUFFIXES = (
    ".zip",
    ".tar",
    ".package",
    ".tgz",
    ".tbz2",
    ".tbz",
    ".txz",
    ".tzst",
    ".gz",
    ".gzip",
    ".z",
    ".xz",
    ".bz2",
    ".lzma",
    ".lz4",
    ".zst",
    ".zstd",
)
"""Names of an archive or a compressed file, which a loader that goes by the bytes opens as the
HDF5 model it may be as well: a plain tar whose first member is one already is."""
PACKED_LISTINGS = ("zip-archive", "tar-archive", "sagemaker-model")
"""What the inventory lists a file under one of these names as."""

GGUF_MAGIC = b"GGUF"
ZIP_HEADS = (b"PK\x03\x04", b"PK\x05\x06")
"""A zip's first local header, and the end record an empty zip starts with."""
PICKLE_PROTO_HEADS = tuple(bytes((0x80, protocol)) for protocol in range(6))
"""How a pickle that states its protocol starts."""


def opens_as_hdf5(path: Path) -> bool:
    """Whether the HDF5 library opens `path`, from its first byte or behind a userblock.

    A file that cannot be read again may hold that form, so it counts.
    """
    try:
        with io.BufferedReader(open_regular(path)) as handle:
            return find_hdf5_signature(handle, handle.seek(0, io.SEEK_END)) is not None
    except OSError:
        return True
