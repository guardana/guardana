import collections
import dataclasses
import hashlib
import io
import json
import os
import pickletools
import posixpath
import re
import stat
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Generator, Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path
from typing import IO, BinaryIO

from guardana.core.formats import find_hdf5_signature
from guardana.core.formats._stream import may_be_a_file
from guardana.core.formats.content import HEAD_MAX_BYTES, raw_pickle_imports
from guardana.core.formats.names import extracted_name as _extracted_name
from guardana.core.formats.names import file_suffix, folded
from guardana.core.formats.zip_end import holds_end_record
from guardana.core.report import Evidence, Finding
from guardana.core.rule import RuleContext, RuleMeta
from guardana.core.rule.fixture import FixtureOutcome, RuleFixture, materialise
from guardana.core.safety import Detection
from guardana.core.severity import Severity
from guardana.core.target import Capability, FileReader, Target, TargetKind
from guardana.core.taxonomy import (
    ATLAS_T0018,
    NIST_SUPPLY_CHAIN,
    OWASP_ASI05_2026,
    OWASP_LLM03_2025,
    OWASP_LLM04_2026,
    OWASP_LLM05_2025,
    OWASP_LLM10_2026,
)
from guardana.rules._base import ArtifactRule
from guardana.rules.supply_chain import _samples
from guardana.rules.supply_chain._compressed import (
    Inflated,
    InflateError,
    InflatingReader,
    compressed,
    inflate,
    tar_codec,
)
from guardana.rules.supply_chain._forms import (
    GGUF,
    KERAS,
    KERAS_HDF5,
    KERAS_MEMBERS,
    PICKLE,
    PYTORCH,
    SHARED_SUFFIXES,
    ZIP,
)
from guardana.rules.supply_chain._leads import unread_component, unscanned_verdict
from guardana.rules.supply_chain._npy import (
    NPY_MAGIC,
    NPY_PREFIX_BYTES,
    NpyHeaderError,
    npy_header_span,
    read_npy_header,
)
from guardana.rules.supply_chain._opcodes import SpelledInt, read_opcodes
from guardana.rules.supply_chain._pickle_state import (
    OUT_OF_BAND,
    TORCH_OBJECTS,
    TORCH_STORAGES,
    Array,
    BlindWrites,
    ByteText,
    DictOf,
    Global,
    Items,
    ListOf,
    Literal,
    Made,
    Notes,
    StorageRef,
    StorageSource,
    TensorReading,
    Tracked,
    build,
    call_result,
    items_of,
    kept,
    placed,
    readonly_view,
    returned,
    storage_loaded,
    storage_named,
)
from guardana.rules.supply_chain._reading import (
    LFS_POINTER_REASON,
    is_lfs_pointer,
    open_regular,
    read_bytes_bounded,
)
from guardana.rules.supply_chain._tar import (
    MAX_LINK_HOPS,
    TarListing,
    TarListingError,
    holds_file_data,
    listing_refusal,
    stored_sparse,
    stream_listing,
)
from guardana.rules.supply_chain._torch_package import (
    ends_in_marker_directory,
    holds_package,
    shipped_sources,
)
from guardana.rules.supply_chain._unpacking import (
    TAR_OUTRANKS_ALL,
    TAR_OUTRANKS_ZIP,
    UNPACKING_PROBE_BYTES,
    archive_first,
    codec_first,
    gnu_header_offset,
    gnu_reads_as_tar,
    member_through_link,
    tar_bid,
)
from guardana.rules.supply_chain._zip import (
    ARCHIVE_MAX_ENTRIES,
    DECODE_OVERRUN_BYTES,
    ZIP_DIRECTORY_MAX_BYTES,
    ZIP_ERRORS,
    ZSTD_METHOD,
    data_start,
    declared_directory_start,
    decoded_disagreement,
    member_disagreement,
    torch_finds_directory,
    unpacking_disagreement,
    zipfile_loaded_members,
)
from guardana.rules.supply_chain._zip import listing_refusal as zip_listing_refusal

_NUMPY_SUFFIXES = (".npy", ".npz")
_SUFFIXES = (
    ".pkl",
    ".pkl3",
    ".pickle",
    ".pt",
    ".pth",
    ".th",
    ".ckpt",
    ".ptl",
    ".pt2",
    ".joblib",
    ".dill",
    ".pdparams",
    ".mdl",
    *_NUMPY_SUFFIXES,
)
_BIN_SUFFIX = ".bin"
_PLAIN_ZIP_SUFFIX = ".zip"
_TAR_SUFFIX = ".tar"
_CONTENT_SUFFIXES = (
    _BIN_SUFFIX,
    ".sav",
    ".p",
    ".model",
    ".package",
    _TAR_SUFFIX,
    _PLAIN_ZIP_SUFFIX,
)
"""Read by content: `pytorch_model.bin` is a torch zip, `model.package` a `torch.package` zip
and `word2vec.model` a pickle, while a file under one of these names that is neither a zip, a
tar nor a pickle stream is some other file this rule has nothing to say about, unless it is a
`.tar` or a `.zip`, which a `tar` command unpacks by its bytes whatever they are."""
_SOURCE_SUFFIX = ".py"
_TORCH_TAR_NAMES = (".pth.tar", ".pt.tar")
"""What `torch.save` is told to write as a tar: a model, whatever its first bytes are."""
_DATA_SUFFIX = ".dat"
_SNIFFED_SUFFIXES = frozenset(_CONTENT_SUFFIXES) - {_TAR_SUFFIX, _PLAIN_ZIP_SUFFIX} | {_DATA_SUFFIX}
"""Suffixes other formats share, whose file or archive member counts only when its bytes
are a pickle."""
_MODEL_MEMBER_SUFFIXES = frozenset(_SUFFIXES) | _SNIFFED_SUFFIXES
_CODEC_SUFFIXES = (".gz", ".gzip", ".z", ".xz", ".bz2", ".lzma")
_COMPRESSED_MODEL_ENDINGS = (
    ".pt.gz",
    ".pth.gz",
    ".ckpt.gz",
    ".npy.gz",
    ".joblib.lz4",
    *(f"{base}{codec}" for base in (".pkl", ".pickle", ".joblib") for codec in _CODEC_SUFFIXES),
)
"""Names of a compressed pickle, checkpoint or array, read after decompressing it."""
_HEAD_READ_SUFFIXES = (_DATA_SUFFIX, "")
"""Names that say nothing of the format, which `pickle.load` and `torch.load` open all the
same: such a file counts only when one bounded read of its first bytes shows a pickle, a
compressed one, an array or an archive holding a model."""
_COMPRESSED_TAR_ENDINGS = (
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tbz",
    ".tar.xz",
    ".txz",
    ".tar.zst",
    ".tar.zstd",
    ".tzst",
)
"""Names of a tar `tar` decompresses before it extracts the members a person then loads."""
_ZSTD_SUFFIXES = (".zst", ".zstd")
_ZSTD_UNREAD = "zstd-compressed file, which this scanner does not decompress; not scanned"
"""Reported on every Python alike, so the verdict does not depend on which one runs the scan."""
_ZSTD_UNDECODED = Inflated("zstd", None)
"""A member read by its content that is zstd, which a loose file of its name is reported as."""
_COMPRESSED_SUFFIXES = tuple(
    dict.fromkeys(
        f".{end.rsplit('.', 1)[1]}"
        for end in (
            *_COMPRESSED_MODEL_ENDINGS,
            *_COMPRESSED_TAR_ENDINGS,
        )
    )
)
"""Codec suffixes; a file named by one and nothing that says what it compresses
(`clf.gz`, which `joblib.dump` writes compressed by that suffix) is read by its first
bytes, like a file whose name says nothing of its format."""
_ZSTD_INNER_SUFFIXES = frozenset(
    {*_HEAD_READ_SUFFIXES, _PLAIN_ZIP_SUFFIX, _TAR_SUFFIX, *_COMPRESSED_SUFFIXES}
)
"""What a name before `.zst` may end in for the file to be read: nothing that says its format,
an archive, or a codec."""
_UNREAD_MODEL_SUFFIXES = frozenset(
    {
        ".gguf",
        ".safetensors",
        ".onnx",
        ".h5",
        ".hdf5",
        ".keras",
        ".mar",
        ".nemo",
        ".llamafile",
        ".pmml",
        ".tflite",
    }
)
_UNREAD_MODEL_NAMES = frozenset({"model.tar.gz", "saved_model.pb", "saved_model.pbtxt"})
"""Model files the inventory recognises that no reader here opens inside an archive."""
_DATASET_SHARED_SUFFIXES = frozenset({".h5", ".hdf5", ".hdf", ".weights", ".tf"})
"""HDF5 holds datasets as often as Keras models, so inside a plain archive it is not named."""
_HEAD_JUDGED_MEMBER_SUFFIXES = frozenset(
    {
        *_HEAD_READ_SUFFIXES,
        *_DATASET_SHARED_SUFFIXES,
        *_COMPRESSED_SUFFIXES,
        _PLAIN_ZIP_SUFFIX,
        _TAR_SUFFIX,
    }
)
"""Suffixes of a member not named as a model whose first bytes decide whether it is read, as
those of a loose file so named decide whether this rule or the Keras rule reads it."""
_ARCHIVE_NAME_ENDINGS = (_PLAIN_ZIP_SUFFIX, _TAR_SUFFIX, *_COMPRESSED_TAR_ENDINGS)
"""Names of a nested archive, which a person unpacks in turn, so a member so named is read
one level down as a file so named is, whatever its first bytes are."""
_NESTED_SEPARATOR = " ▸ "
"""Joins the member of an outer archive and the member inside it, in a finding and a reason.

Never a slash, which a member name holds; an occurrence inside a name is spelled escaped."""
_NESTED_MIN_BYTES = 64 * 1024 * 1024
"""Decompressed bytes the archives nested in one file may cost at least; past it the bound
grows with the file's size on disk by `_COMPRESSED_TAR_MAX_RATIO`."""
_KERAS_SUFFIX = ".keras"
_KERAS_NPZ_WEIGHTS = "model.weights.npz"
"""The root member of a `.keras` archive that Keras opens with `np.load(..., allow_pickle=True)`,
looked up by this exact name."""
_SAVED_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
"""The compression methods Keras, `np.savez` and `np.savez_compressed` write. `zipfile`
decompresses bzip2 and LZMA without bounding what one read returns, so a member of a `.keras`
or of its npz in any other method is never opened."""
_KERAS_DIRECTORY_FILES = frozenset({"config.json", "model.weights.h5", _KERAS_NPZ_WEIGHTS})
"""Files of a Keras model directory, named inside a model archive only, where no data sits."""
_UNREAD_MODELS_LISTED = 5
_LEGACY_STORAGES = "storages"
_LEGACY_TENSORS = "tensors"
_LEGACY_TORCH_MEMBERS = frozenset({"pickle", _LEGACY_STORAGES, _LEGACY_TENSORS})
"""The members of a legacy `torch.save` tar that `torch.load` unpickles."""
_STORAGE_ELEMENT_BYTES = {
    "BoolStorage": 1,
    "ByteStorage": 1,
    "CharStorage": 1,
    "ShortStorage": 2,
    "IntStorage": 4,
    "LongStorage": 8,
    "HalfStorage": 2,
    "FloatStorage": 4,
    "DoubleStorage": 8,
    "BFloat16Storage": 2,
    "ComplexFloatStorage": 8,
    "ComplexDoubleStorage": 16,
}
"""The bytes per element a legacy storage of each type is written with."""
_TORCH_VALUES = frozenset(
    {
        "Size",
        "device",
        "dtype",
        "float16",
        "float32",
        "float64",
        "bfloat16",
        "half",
        "float",
        "double",
        "complex64",
        "complex128",
        "uint8",
        "int8",
        "int16",
        "int32",
        "int64",
        "short",
        "int",
        "long",
        "bool",
        "strided",
        "sparse_coo",
        "contiguous_format",
        "channels_last",
        "preserve_format",
    }
)
_SAFE_GLOBALS: frozenset[tuple[str, str]] = frozenset(
    {
        *(("torch", name) for name in TORCH_STORAGES | _TORCH_VALUES),
        *(
            ("torch._utils", name)
            for name in (
                "_rebuild_tensor",
                "_rebuild_tensor_v2",
                "_rebuild_tensor_v3",
                "_rebuild_parameter",
                "_rebuild_parameter_with_state",
                "_rebuild_qtensor",
                "_rebuild_sparse_tensor",
                "_rebuild_nested_tensor",
                "_rebuild_meta_tensor_no_storage",
            )
        ),
        ("torch._tensor", "_rebuild_from_type_v2"),
        ("torch.serialization", "_get_layout"),
        *(("collections", name) for name in ("OrderedDict", "defaultdict", "deque", "Counter")),
        *(
            (module, name)
            for module in ("numpy.core.multiarray", "numpy._core.multiarray")
            for name in ("_reconstruct", "scalar")
        ),
        ("numpy.core.numeric", "_frombuffer"),
        ("numpy._core.numeric", "_frombuffer"),
        ("numpy", "ndarray"),
        ("numpy", "dtype"),
        # How protocol 2 rebuilds `bytes`; its codec lookup imports only the standard
        # `encodings` package or a codec the loading process registered, so it runs no code.
        ("_codecs", "encode"),
    }
)
"""Exactly the callables a tensor, array, byte string or plain container is rebuilt from.

Pairs, never modules: `numpy.testing._private.utils.runstring` and `torch.hub.load`
live under the same top-level names as the tensors and run whatever they are given.
The one pattern beside them is a `*DType` class of `numpy.dtypes`, `_NUMPY_DTYPE_MODULE`.
"""
_NUMPY_DTYPE_MODULE = "numpy.dtypes"
_BUILTIN_MODULES = frozenset({"builtins", "__builtin__"})
_SAFE_BUILTINS = frozenset(
    {
        "list",
        "dict",
        "set",
        "frozenset",
        "tuple",
        "bytearray",
        "bytes",
        "str",
        "int",
        "float",
        "bool",
        "complex",
        "object",
        "type",
    }
)
_RENAMED_BUILTINS = frozenset({("__builtin__", "long"), ("__builtin__", "unicode")})
"""`int` and `str` under the names protocols 0 to 2 write; an unpickler maps them back."""
_STACK_GLOBAL_ARGC = 2
_STRING_OPS = frozenset(
    {
        "SHORT_BINUNICODE",
        "BINUNICODE",
        "BINUNICODE8",
        "UNICODE",
        "SHORT_BINSTRING",
        "BINSTRING",
        "STRING",
    }
)
_BYTE_TEXT_OPS = frozenset({"SHORT_BINSTRING", "BINSTRING", "STRING"})
# Memo stores: MEMOIZE takes the next free index; the others carry it as the arg.
_MEMO_PUT_INDEXED = frozenset({"BINPUT", "LONG_BINPUT", "PUT"})
_MEMO_GET = frozenset({"BINGET", "LONG_BINGET", "GET"})
_IMPORTS_BY_ARG = frozenset({"GLOBAL", "INST"})
# An extension code names a global through the loading process's copyreg registry, which
# no file shows, so what it imports is unknown. It counts only in a stream read as a
# pickle: three of every 256 random tensor bytes are extension opcodes.
_EXTENSION_OPS = frozenset({"EXT1", "EXT2", "EXT4"})
# Both unpicklers refuse these when a MARK lies between the items and the list or dict
# under them. The model reaches under the MARK and reads on, so it may name an import no
# load reaches, never fewer.
_UNFENCED_OPS = frozenset({"APPEND", "SETITEM"})
_BOOKKEEPING_OPS = frozenset({"PROTO", "FRAME", "MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT", "STOP"})
_BINARY_INT_OPS = frozenset({"BININT", "BININT1", "BININT2", "LONG1", "LONG4"})
_TEXT_INT_OPS = frozenset({"INT", "LONG"})
_BOOL_OPS = {"NEWTRUE": True, "NEWFALSE": False}
_CALL_OPS = frozenset(
    {"REDUCE", "BUILD", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "PERSID", "BINPERSID"}
)
_SHAPE_GLOBALS_KEPT = 2
_MAX_FRAME_STARTS = 16
"""Pickles read from where a frame ends past its STOP, per byte stream; a pickle writes none."""

# Modern torch.save() writes a ZIP; a leading `PK\x03\x04` means the pickle is a
# member inside. nullifAI evaded torch.load AND picklescan with a 7z archive,
# which we cannot decompress — so we flag it loud rather than pass it clean.
_ZIP_MAGIC = b"PK\x03\x04"
_ZIP_ERRORS = ZIP_ERRORS
_EXTRA_HEADER = struct.Struct("<HH")
_UNICODE_PATH_EXTRA = 0x7075
_UNICODE_PATH_HEADER = struct.Struct("<BL")
_UTF8_NAME_FLAG = 0x800
_PAX_PATH_KEY, _PAX_CHARSET_KEY, _PAX_BINARY_CHARSET = "path", "hdrcharset", "BINARY"
_TORCH_NAME_BYTES = 511
"""How many bytes of a member name torch's zip reader lists, which its module names come from."""
_EMPTY_ZIP_MAGIC = b"PK\x05\x06"
"""An end record first: `np.load` opens such a file as an `.npz` as it does `PK\x03\x04`."""
_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_GGUF_MAGIC = b"GGUF"
"""A GGUF model, which no reader here opens inside an archive, whatever the member is named."""
_ZIP_UNBOUNDED_METHODS = frozenset({zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA})
"""Methods `zipfile` decodes with no bound on what one read inflates to, so a member so
compressed is never opened."""
_ZIP_OPENED_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
"""The only methods a zip member is ever opened with."""
# A ZIP member whose decompressed content is *itself* an archive is a container we
# cannot scan into — it could hide a pickle, so it is flagged loud, never treated
# as clean. Only long (>=4-byte) magics are used: a raw tensor storage in a torch
# `.pt` is not an archive, and a 4+ byte prefix makes an accidental collision with
# tensor bytes negligible, so ordinary models produce no noise here.
_NESTED_CONTAINER_MAGICS = (_ZIP_MAGIC, _7Z_MAGIC, _XZ_MAGIC)
_TORCH_STORAGE = re.compile(r"(?P<prefix>.+)/data/\d+")
"""A raw tensor storage `torch.save` writes beside its `<prefix>/data.pkl`.

`torch.load` unpickles only `data.pkl` and copies these bytes into tensors as they
are, so parsing them as a pickle reads float values as opcodes; `_holds_a_pickle`
tells the two apart.
"""
_PT2_SUFFIX = ".pt2"
_PT2_ARCHIVE_RECORD = "archive_format"
_PT2_ARCHIVE_MARK = b"pt2"
"""What the `archive_format` record of a `torch.export` archive root holds."""
_PT2_TEXT_RECORDS = frozenset(
    {_PT2_ARCHIVE_RECORD, "archive_version", "byteorder", ".data/version", ".data/serialization_id"}
)
"""Records under a `.pt2` archive root that `torch.export.load` reads as strings."""
_PT2_EXTRA = "extra/"
_PT2_PAYLOADS = ("data/weights/", "data/constants/")
"""Directories under a `.pt2` root whose members torch copies into tensors when a payload config
marks them not `use_pickle`, and may otherwise unpickle."""
_PT2_PAYLOAD_CONFIG = "_config.json"
_PT2_PICKLED_OBJECTS = ("custom_obj_", "opaque_obj_")
"""Name prefixes of the constants `torch.export.load` unpickles whatever their config says."""
_FOREIGN_CODE = ("data/aotinductor/", "data/executorch/", "data/mtia")
"""Where, below the first directory of any zip, torch finds shared objects, C++ sources or
programs for another runtime; its loaders check neither the archive's name nor its format."""
_PT2_LEGACY_GRAPH = "serialized_exported_program.json"
_PT2_LEGACY_TEXT = frozenset({"version", _PT2_LEGACY_GRAPH})
_PT2_LEGACY_EXTRA = "extra_files"
_PT2_EXPRESSION = re.compile(rb"expr_str|\\u00(?:5[fF]|65|7[02348])")
"""The key of a symbolic expression in a graph's JSON, or one of its characters escaped, which a
JSON writer leaves as they are."""
_TORCH_LOADED_SUFFIX = ".pt"
_JSON_SUFFIX = ".json"
_MEMBER_MAX_BYTES = 64 * 1024 * 1024
_ARCHIVE_OPCODE_FLOOR = 1_000_000
"""Opcodes an archive may cost on top of one per byte it occupies on disk.

`torch.save` stores its members uncompressed and an opcode is at least one byte, so a
checkpoint never reaches the bound; a deflated member of repeated opcodes reaches it.
"""
_ARCHIVE_MAX_MEMBERS = 100_000
"""Members read from one archive; `torch.save` writes one per tensor storage, far fewer."""
_PEEK_MAX_MEMBERS = 10_000
"""Members of a plain zip or a tar, not named as models, whose first bytes are read to find
an array or a pickle a loader would read; see `_peeked_as_model`."""
_PEEK_MAX_BYTES = 64 * 1024 * 1024
"""Bytes those peeks may read: each reads a member's first block, and a zip's local header."""
_PEEK_HEAD_BYTES = zipfile.ZipExtFile.MIN_READ_SIZE
"""A member's first block: what `zipfile` reads for a first read of any size."""
_PATH_MAX_BYTES = 4096
"""The longest path a file system resolves; a link to a longer one is not followed."""
_MAX_PATH_PARTS = 128
"""Parts of a zip link's path walked; a longer one is not followed."""
_LOCAL_HEADER_BYTES = 30
_ARCHIVE_MAX_ENTRIES = ARCHIVE_MAX_ENTRIES
_ZIP_DIRECTORY_MAX_BYTES = ZIP_DIRECTORY_MAX_BYTES
# A raw pickle stream is read whole because `pickletools` needs it, so the read
# is capped: a model checkpoint is a zip container (streamed from disk below),
# and a half-gigabyte *raw* pickle is anomalous rather than routine. Reading
# without a cap turned a multi-GB `.pt` — or a symlink to /dev/zero — into an
# out-of-memory kill of the whole scan.
_MAX_PICKLE_BYTES = 512 * 1024 * 1024
_COMPRESSED_TAR_MIN_BYTES = _MEMBER_MAX_BYTES
_COMPRESSED_TAR_MAX_RATIO = 32
"""Decompressed bytes a compressed tar may be read to, per byte on disk, above the minimum.

Each pass over it costs that many bytes decoded, so the cost grows with the file rather
than with what a few crafted bytes expand into; a model or a dataset compresses far less.
"""
_TAR_MAGIC = b"ustar"
_TAR_MAGIC_OFFSET = 257
_MAGIC_SNIFF_BYTES = tarfile.BLOCKSIZE
"""The first block: enough for every magic, and the whole first header of a tar."""
_BLANK_MAX_BYTES = 1024 * 1024
"""The largest file of zeros counted as an empty archive; past it, reading it all costs too much."""

_RULE_ID = "guardana.supply_chain.pickle_opcode"
_UNSCANNED_TITLE = "Unscanned model file"
_UNPARSED_RATIONALE = "this member could not be parsed, so nothing in it was cleared"
_UNPROVEN_RATIONALE = "this state cannot be verified, so this pickle is not proven safe to load"
_UNPROVEN_SUFFIX = "; not proven safe to load"
_CROSSED_FRAME_SUMMARY = (
    "pickle read that crosses the end of a frame, where unpicklers resume from different "
    "places; not scanned past it"
)
_UNREADABLE = "not a readable regular file; not scanned"
_END_RECORD_UNOPENED = (
    "a zip end record lies where torch's zip reader finds one, but the zip does not open; "
    "not scanned"
)
_SET_DIGEST_HEX = 12


class UnparseableStreamError(Exception):
    """Raised when the byte stream is not a valid pickle opcode stream."""


class _ShortStackError(UnparseableStreamError):
    """STACK_GLOBAL with fewer than two operands.

    What a byte of raw data parsing as an opcode looks like, as opposed to a pickle
    hiding its operands.
    """


class _RefusedError(Exception):
    """An opcode an unpickler raises on: too few operands, or no MARK to pop to.

    The load stops there, so nothing after it runs; every import before it has
    already been recorded.
    """


class _ExtensionCodeError(_RefusedError):
    """An extension code, which imports whatever the loading process registered under it."""


class _Tracked(Enum):
    """An object on the stack whose origin matters beyond its being a string."""

    LEGACY_MAGIC = "legacy_magic"
    """The integer a legacy `torch.save` file opens with."""

    EXTENSION = "extension"
    """What an extension code named, pushed by a machine reading on past the code."""


_Value = str | _Tracked | Tracked | None
# Where each call opcode finds what it calls, counted from the top of the stack; OBJ finds
# its class right above its MARK, and INST names its class in its argument.
_CALLABLE_DEPTH = {"REDUCE": 2, "NEWOBJ": 2, "NEWOBJ_EX": 3}
_TUPLE_SIZES = {"EMPTY_TUPLE": 0, "TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}
_TUPLE_OPS = frozenset({*_TUPLE_SIZES, "TUPLE"})
_LIST_OPS = frozenset({"EMPTY_LIST", "LIST", "APPEND", "APPENDS"})
_DICT_OPS = frozenset({"EMPTY_DICT", "DICT"})
# Each leaves the object it fills on the stack, or for READONLY_BUFFER a read-only view of it.
_IN_PLACE_OPS = frozenset({"BUILD", "SETITEM", "SETITEMS", "ADDITEMS", "READONLY_BUFFER"})
_SETITEM_DEPTH = 3
"""Where SETITEM finds the dict it fills, counted from the top: under its key and its value."""
_BYTES_OPS = frozenset({"SHORT_BINBYTES", "BINBYTES", "BINBYTES8"})
_LITERAL_OPS = frozenset(
    {"NONE", "BYTEARRAY8", *_BOOL_OPS, *_BINARY_INT_OPS, *_TEXT_INT_OPS, *_BYTES_OPS}
)
_MAKING_CALLS = frozenset({*_CALLABLE_DEPTH, "OBJ", "INST"})
_LITERAL_BITS = 64
"""Bits an integer may have and still be tracked; numpy reads its states into C ints."""
_BUILD_OPERANDS = 2
_NONE = Literal(None)
_BOOLS = {name: Literal(value) for name, value in _BOOL_OPS.items()}


def _is_allowed(module: str, qualname: str) -> bool:
    if module in _BUILTIN_MODULES:
        return qualname in _SAFE_BUILTINS or (module, qualname) in _RENAMED_BUILTINS
    if module == _NUMPY_DTYPE_MODULE:
        return qualname.endswith("DType") and qualname.isidentifier()
    return (module, qualname) in _SAFE_GLOBALS


def _shipped_ref(record: str) -> str:
    """Name Python source a `torch.package` archive ships, which a load from it may run."""
    return f"{record} (shipped Python source a torch.package load may run)"


def _shipped(
    report: "_FileReport",
    members: Iterable[str],
    links: Iterable[str] = (),
    coded: Iterable[str] = (),
) -> bool:
    """Keep each archive member that is Python source a `torch.package` in it ships.

    `members` holds every name a reader may give a member, directory entries left out: a zip
    name ending in `/`, which every zip reader unpacks as a directory, and a tar entry of the
    directory type. A tar entry of another type stays whatever its name ends in, since `tarfile`
    writes it as a file. `links` holds every name a reader may give a symbolic or hard link
    member, and `coded` every member name stored in non-ASCII bytes the archive does not mark
    as UTF-8, which unpacking tools decode by different code pages. A link named as the
    directory holding a package's marker leaves the archive unscanned, since unpacked it may
    make a root no listed name shows; so does any link or such name in an archive holding a
    package, since it may lead a load to source the listing does not place below a root.
    """
    listed = list(members)
    found = False
    for member, record in shipped_sources(listed):
        report.found([_shipped_ref(record)], member)
        found = True
    linked, decoded = list(links), list(coded)
    marker_links = [link for link in linked if ends_in_marker_directory(link)]
    if marker_links:
        report.unscanned(
            f"{report.container} member is a link named as the directory holding a "
            f"torch.package's marker, which may make a package once unpacked "
            f"({marker_links[0]}); not scanned"
        )
        found = True
    elif linked and holds_package(listed):
        report.unscanned(
            f"{report.container} member is a link beside a torch.package that a load from the "
            f"unpacked package may follow ({linked[0]}); not scanned"
        )
        found = True
    if decoded and holds_package(listed):
        report.unscanned(
            f"{report.container} member is named in non-ASCII bytes the archive does not mark "
            "as UTF-8, which unpacking tools decode by different code pages, beside a "
            f"torch.package it may join once unpacked ({decoded[0]}); not scanned"
        )
        found = True
    return found


def _zip_name_coded(info: zipfile.ZipInfo) -> bool:
    """Whether a zip member's stored name holds non-ASCII bytes without the UTF-8 flag."""
    return not info.flag_bits & _UTF8_NAME_FLAG and not info.orig_filename.isascii()


def _tar_name_coded(entry: tarfile.TarInfo) -> bool:
    """Whether a tar member's name is non-ASCII and not a PAX `path` marked as UTF-8.

    A header name, a GNU long name and a PAX `path` whose `hdrcharset` says binary are bytes
    each reader decodes by a code page of its own.
    """
    return not entry.name.isascii() and (
        _PAX_PATH_KEY not in entry.pax_headers
        or entry.pax_headers.get(_PAX_CHARSET_KEY) == _PAX_BINARY_CHARSET
    )


def _through_link(report: "_FileReport", members: Iterable[tuple[Iterable[str], bool]]) -> bool:
    """Report a member listed at or below a link member; see `member_through_link`.

    `members` holds, for each archive member, every name a reader may give it and whether it
    is a symbolic or hard link. Unpacked, such a member is written where the link leads, so
    what the listing shows is not what lands there.
    """
    found = member_through_link(members)
    if found is None:
        return False
    member, link = found
    report.unscanned(
        f"{report.container} member lies at or below the link member {link} ({member}), so "
        "an unpacking tool may follow or replace the link; not scanned"
    )
    return True


_MODULE_ID = "module"
_STORAGE_ID = "storage"
_PACKAGE_CALL_ID = "reduce_package"


def _persisted(saved_id: _Value) -> _Value:
    """Return what a loader's `persistent_load` hands back for `saved_id`, as far as known.

    torch's legacy loaders hand back an object the id itself carries: the item after a
    `"module"` kind, or in the tar format the first item of any tuple. `torch.package` hands
    back what a call the id names returns. A storage id stands for a storage, followed by its
    record key when it has the zip format's five literal parts. The loaders compare the kind
    with text, and only text, or what an import made, compares as itself: torch decodes a
    byte string, an array compares item by item and an object this reading lost may be
    anything, so an id of any other kind, like an id this reading lost, may stand for any
    object. Text after a `"module"` kind is not kept, since the tar loader hands back the kind
    itself instead.
    """
    if saved_id is None or saved_id is Made.DERIVED or isinstance(saved_id, TORCH_OBJECTS):
        return Made.DERIVED
    if not isinstance(saved_id, Items) or not saved_id.items:
        return None
    kind = saved_id.items[0]
    if isinstance(kind, Global):
        return kind
    if not isinstance(kind, str) or kind == _PACKAGE_CALL_ID:
        return Made.DERIVED
    if kind == _MODULE_ID and len(saved_id.items) > 1:
        carried = saved_id.items[1]
        return carried if isinstance(carried, _Tracked | Tracked) else None
    return storage_named(saved_id.items) if kind == _STORAGE_ID else kind


@dataclass(slots=True)
class _Shape:
    """What one pickle is, beyond its imports, for reading the raw bytes torch writes after it."""

    values: int = 0
    """Opcodes that build or change an object; framing, memo stores and STOP are not counted."""

    first: int | None = None
    """The integer the first such opcode pushes, when it is a binary integer or a bool."""

    globals: set[tuple[str, str]] = field(default_factory=set)
    """The globals it names, up to two: one is all a storage's arguments name."""

    calls: bool = False
    """Whether it calls anything, which could turn a named global into another object."""

    def note(self, name: str, arg: object) -> None:
        """Count one opcode."""
        if name in _BOOKKEEPING_OPS:
            return
        self.values += 1
        if self.values == 1:
            literal = _BOOL_OPS.get(name, arg if name in _BINARY_INT_OPS else None)
            self.first = literal if isinstance(literal, int) else None
        self.calls = self.calls or name in _CALL_OPS

    def named(self, module: str, qualname: str) -> None:
        """Keep a global the pickle names."""
        if len(self.globals) < _SHAPE_GLOBALS_KEPT:
            self.globals.add((module, qualname))

    @property
    def count(self) -> int | None:
        """The integer the pickle is, when it is nothing but one binary integer or bool."""
        return self.first if self.values == 1 else None

    @property
    def element_bytes(self) -> int | None:
        """The element size of the one torch storage type the pickle names and nothing else."""
        if self.calls or len(self.globals) != 1:
            return None
        ((module, qualname),) = self.globals
        return _STORAGE_ELEMENT_BYTES.get(qualname) if module == "torch" else None


@dataclass(slots=True)
class _PickleMachine:
    """The object stack, MARK positions and memo of one unpickler, read statically.

    Every opcode moves the stack by the effect `pickletools` declares for it, so
    STACK_GLOBAL takes the operands an unpickler would. `None` is an object whose
    value is not tracked; a string is kept only while it is the string an unpickler
    holds, a `_Tracked` object while it is the object it stands for, and a `Tracked` one
    while a state applied to it can be judged. MARKs are kept apart from the objects, as
    the C unpickler keeps them: a pop never reaches below the newest one.
    """

    refs: list[str]
    shape: _Shape | None = None
    tentative: bool = False
    """Read on past an extension code, pushing an object of unknown value, instead of ending."""

    unproven: list[str] = field(default_factory=list)
    """Why a state it applies could not be proven safe; see `Notes`."""

    setstates: dict[Global, str] = field(default_factory=dict)
    """The `__setstate__` of each class a state was applied to; see `Notes`."""

    allocations: list[Array] = field(default_factory=list)
    """The arrays allocated with unset items in the pickle being read; see `Notes`."""

    blind: BlindWrites = field(default_factory=BlindWrites)
    """The changes to dicts it could not follow; see `Notes`."""

    tensors: TensorReading = field(default_factory=TensorReading)
    """The torch storages and tensors it follows; see `Notes`."""

    passed: bool = False
    """Whether it read on past an extension code."""

    imported: bool = False
    """Whether it imported a callable under a real dotted name, which data rarely spells."""

    kept: tuple[int, int, int] | None = None
    """The imports, unproven states and embedded STOPs recorded before the first code it
    read on past."""

    returns_legacy_magic: bool = False
    """Whether the last STOP returned the legacy magic number, and nothing was left below it."""

    named: dict[tuple[str, str], tuple[str | None, bool]] = field(default_factory=dict)
    """Each global it imported: its reference when not allowlisted, and whether its name is a
    real dotted one. A memo repeats a name for a few bytes, so a repeat costs a lookup, never
    work or memory that grows with the name."""

    stack: list[_Value] = field(default_factory=list)
    marks: list[int] = field(default_factory=list)
    memo: dict[int, _Value] = field(default_factory=dict)

    def step(self, op: pickletools.OpcodeInfo, arg: object) -> None:
        """Apply one opcode; raise where an unpickler would, or where this cannot follow."""
        name = op.name
        if self.shape is not None:
            self.shape.note(name, arg)
        if name in _STRING_OPS:
            text = arg if isinstance(arg, str) else None
            byte_text = text is not None and name in _BYTE_TEXT_OPS
            self.stack.append(ByteText(text) if byte_text else text)
        elif name == "STACK_GLOBAL":
            module, qualname = self._stack_global()
            allowed = self._imports(module, qualname)
            self.stack.append(Global(module, qualname, allowed))
        elif not (self._step_tracked(name, arg) or self._step_marks_and_memo(name, arg)):
            if name in _IMPORTS_BY_ARG and isinstance(arg, str):
                module, _, qualname = arg.partition(" ")
                self._imports(module, qualname)
            self._before_effect(name)
            made = self._made(name, arg)
            self._apply_declared_effect(op)
            if made is not None:
                self.stack[-1] = made

    def _step_tracked(self, name: str, arg: object) -> bool:
        """Apply an opcode that pushes a `_Tracked` object; return False for any other."""
        if name in _EXTENSION_OPS:
            # An unpickler refuses a code of zero or below before it consults any registry.
            if not isinstance(arg, int) or arg <= 0:
                raise _RefusedError(f"{name} with code {arg!r}, which no registry holds")
            if not self.tentative:
                raise _ExtensionCodeError(f"{name} names a global through an unseen registry")
            self.passed = True
            self.stack.append(_Tracked.EXTENSION)
        elif name in _BINARY_INT_OPS | _TEXT_INT_OPS and arg == _LEGACY_MAGIC:
            self.stack.append(_Tracked.LEGACY_MAGIC)
        else:
            return False
        return True

    def _before_effect(self, name: str) -> None:
        """Note what a STOP returns; refuse a call of what an extension code named."""
        if name == "STOP":
            self.returns_legacy_magic = not self.marks and self.stack == [_Tracked.LEGACY_MAGIC]
            returned(self._notes())
        elif self._called(name) is _Tracked.EXTENSION:
            raise _ExtensionCodeError(f"{name} calls what an extension code named")

    def _called(self, name: str) -> _Value:
        """Return what the call opcode `name` would call, when it is on the stack."""
        if name == "OBJ":
            fence = self._fence()
            return self.stack[fence] if self.marks and len(self.stack) > fence else None
        depth = _CALLABLE_DEPTH.get(name)
        if depth is None or len(self.stack) - self._fence() < depth:
            return None
        return self.stack[-depth]

    def _imports(self, module: str, qualname: str) -> bool:
        """Keep an import of `module.qualname`; return whether it is allowlisted."""
        known = self.named.get((module, qualname))
        if known is None:
            name = f"{module}.{qualname}"
            known = (
                None if _is_allowed(module, qualname) else name,
                bool(_IDENTIFIER.fullmatch(name)),
            )
            self.named[module, qualname] = known
        ref, dotted = known
        if ref is not None:
            self.refs.append(ref)
        self.imported = self.imported or dotted
        if self.shape is not None:
            self.shape.named(module, qualname)
        return ref is None

    def _step_marks_and_memo(self, name: str, arg: object) -> bool:
        """Apply an opcode whose declared stack effect is not its whole effect.

        Returns False for any other opcode, which the declared effect describes.
        """
        if name == "MARK":
            self.marks.append(len(self.stack))
        elif name == "POP":
            self._pop_object_or_mark()
        elif name == "DUP":
            self.stack.append(self._top())
        elif name in _MEMO_GET:
            self.stack.append(self.memo.get(arg) if isinstance(arg, int) else None)
        elif name in _MEMO_PUT_INDEXED:
            self._memo_put(arg if isinstance(arg, int) else None)
        elif name == "MEMOIZE":
            self._memo_put(len(self.memo))
        else:
            return False
        return True

    def _fence(self) -> int:
        return self.marks[-1] if self.marks else 0

    def _pop(self) -> _Value:
        if len(self.stack) <= self._fence():
            raise _RefusedError(f"stack underflow at a {len(self.stack)}-deep stack")
        return self.stack.pop()

    def _top(self) -> _Value:
        if len(self.stack) <= self._fence():
            raise _RefusedError("no object above the newest MARK")
        return self.stack[-1]

    def _pop_mark(self) -> int:
        if not self.marks:
            raise _RefusedError("no MARK to pop to")
        return self.marks.pop()

    def _pop_object_or_mark(self) -> None:
        if self.marks and self.marks[-1] == len(self.stack):
            self.marks.pop()
        else:
            self._pop()

    def _memo_put(self, index: int | None) -> None:
        # Every put takes its slot even for an untracked object: MEMOIZE numbers the
        # next slot by how many are filled, so a skipped one shifts every later index.
        value = self._top()
        if index is not None:
            self.memo[index] = value

    def _stack_global(self) -> tuple[str, str]:
        # Fail closed: two operands that are not both tracked strings (a memo miss, a
        # constructed object) may well resolve to something dangerous.
        if len(self.stack) - self._fence() < _STACK_GLOBAL_ARGC:
            raise _ShortStackError("STACK_GLOBAL with fewer than two stack operands")
        qualname = self.stack.pop()
        module = self.stack.pop()
        if not isinstance(module, str) or not isinstance(qualname, str):
            raise UnparseableStreamError("STACK_GLOBAL operands are not both resolvable strings")
        return module, qualname

    def _apply_declared_effect(self, op: pickletools.OpcodeInfo) -> None:
        before = op.stack_before
        if op.name in _UNFENCED_OPS:
            self._reach_under(len(before) - 1)
        elif pickletools.markobject in before:
            at = before.index(pickletools.markobject)
            mark = self._pop_mark()
            # The slice after the MARK must hold what the opcode names past it (OBJ's class).
            if len(self.stack) - mark < len(before) - at - 2:
                raise _RefusedError(f"{op.name} with too few items after its MARK")
            del self.stack[mark:]
            if at:
                self._reach_under(0, below=at)
        else:
            for _ in before:
                self._pop()
        self.stack.extend(None for _ in op.stack_after)
        if self.marks and self.marks[-1] > len(self.stack):
            raise UnparseableStreamError(f"{op.name} left a MARK above the top of the stack")

    def _reach_under(self, items: int, *, below: int = 1) -> None:
        """Consume `items` objects and the `below` container under them, MARK or not."""
        keep = len(self.stack) - items - below
        if keep < 0:
            raise _RefusedError("no container under the items")
        del self.stack[keep:]

    def _above_fence(self, count: int) -> list[_Value] | None:
        """Return the top `count` objects, when the newest MARK leaves that many to pop."""
        if len(self.stack) - self._fence() < count:
            return None
        return self.stack[len(self.stack) - count :]

    def _marked(self) -> list[_Value] | None:
        """Return the objects above the newest MARK, when there is one."""
        return self.stack[self.marks[-1] :] if self.marks else None

    def _notes(self) -> Notes:
        return Notes(
            self.refs, self.unproven, self.setstates, self.allocations, self.blind, self.tensors
        )

    def _made(self, name: str, arg: object) -> _Value:  # noqa: PLR0911 — one return per opcode kind
        """Return what opcode `name` pushes, from its operands, when a state check needs it."""
        if name in _LITERAL_OPS:
            return self._literal(name, arg)
        if name == "GLOBAL":
            return self._global(arg)
        if name in _TUPLE_OPS:
            return self._tuple(name)
        if name in _LIST_OPS:
            return self._list(name)
        if name in _DICT_OPS:
            return self._dict(name)
        if name in _MAKING_CALLS:
            return self._call(name, arg)
        if name == "BINPERSID":
            persisted = _persisted(self.stack[-1] if self.stack else None)
            storage_loaded(persisted if isinstance(persisted, StorageRef) else None, self._notes())
            return persisted
        if name == "FROZENSET":
            placed(None, self._marked() or (), self._notes())
            return None
        if name == "NEXT_BUFFER":
            # The loader's caller supplies the bytes, so nothing in the file vouches for them.
            self._notes().cannot_prove(OUT_OF_BAND)
            return None
        return self._changed_in_place(name) if name in _IN_PLACE_OPS else None

    def _literal(self, name: str, arg: object) -> Tracked | None:
        """Return a byte string, or an integer, bool or None every unpickler reads alike."""
        if name in _BYTES_OPS:
            return Made.BYTES
        if name == "BYTEARRAY8":
            return Made.BYTEARRAY
        if name == "NONE":
            return _NONE
        if name in _BOOL_OPS:
            return _BOOLS[name]
        if isinstance(arg, int) and not isinstance(arg, SpelledInt):
            return Literal(arg) if arg.bit_length() <= _LITERAL_BITS else None
        return None

    def _global(self, arg: object) -> Tracked | None:
        if not isinstance(arg, str):
            return None
        module, _, qualname = arg.partition(" ")
        return Global(module, qualname, _is_allowed(module, qualname))

    def _tuple(self, name: str) -> Tracked | None:
        size = _TUPLE_SIZES.get(name)
        items = self._marked() if size is None else self._above_fence(size)
        return None if items is None else self._items_of(items)

    def _items_of(self, items: list[_Value]) -> Items | None:
        """Track a tuple of `items`; hand on what one too wide or too deep to track holds."""
        made = items_of(items)
        if made is None:
            placed(None, items, self._notes())
        return made

    def _list(self, name: str) -> Tracked | None:
        """Return a new list, or the list APPEND or APPENDS adds to, counting what they add.

        Any other object they add to stays what it was.
        """
        if name == "EMPTY_LIST":
            return ListOf()
        mark = self.marks[-1] if self.marks else None
        if name == "LIST":
            if mark is None:
                return None
            made = ListOf(len(self.stack) - mark)
            kept(made, self.stack[mark:], self._notes())
            return made
        if name == "APPEND":
            # The list under the item, reached past any MARK as for `_UNFENCED_OPS`.
            target, added = (self.stack[-2], 1) if len(self.stack) >= _BUILD_OPERANDS else (None, 0)
        else:
            target, added = (self.stack[mark - 1], len(self.stack) - mark) if mark else (None, 0)
        placed(target, self.stack[len(self.stack) - added :] if added else (), self._notes())
        if not isinstance(target, ListOf):
            return target if isinstance(target, Tracked) else None
        target.count += added
        return target

    def _dict(self, name: str) -> Tracked | None:
        """Return a new dict, holding the pairs above the newest MARK for DICT."""
        made = DictOf(born=self.blind.count)
        if name == "DICT":
            if not self.marks:
                return None
            made.put(self.stack, self.marks[-1], self._notes())
        return made

    def _changed_in_place(self, name: str) -> Tracked | None:
        """Return the object an `_IN_PLACE_OPS` opcode leaves on the stack, as what it was.

        A state applied to it later is judged as one applied to that object.
        """
        if name == "BUILD":
            return self._build()
        if name == "READONLY_BUFFER":
            operand = self._above_fence(1)
            if operand is None:
                # An unpickler refuses a view with no object above the newest MARK.
                return None
            target = operand[0]
            readonly_view(target, self._notes())
        elif name == "SETITEM":
            # The dict under its key and value, reached past any MARK as for `_UNFENCED_OPS`.
            target = self.stack[-_SETITEM_DEPTH] if len(self.stack) >= _SETITEM_DEPTH else None
            self._set_items(target, len(self.stack) - 2)
        else:
            mark = self.marks[-1] if self.marks else 0
            target = self.stack[mark - 1] if mark else None
            if name == "SETITEMS":
                self._set_items(target, mark)
            elif mark:
                placed(target, self.stack[mark:], self._notes())
        return target if isinstance(target, Tracked) else None

    def _set_items(self, target: _Value, start: int) -> None:
        """Put the pairs from `start` into `target`, or keep a change to an object it lost."""
        if isinstance(target, DictOf):
            target.put(self.stack, start, self._notes())
            return
        if target is None or target is Made.DERIVED or isinstance(target, TORCH_OBJECTS):
            # Another loader may hand back a dict for a persistent id torch reads as a storage.
            self._notes().write_blind()
        placed(target, self.stack[start:], self._notes())

    def _call(self, name: str, arg: object) -> Tracked | None:
        """Return what a call opcode makes, judging any state the call itself sets."""
        func, args = self._callee(name, arg)
        return call_result(func, args, self._notes(), keywords=name == "NEWOBJ_EX")

    def _callee(self, name: str, arg: object) -> tuple[_Value, _Value]:
        """Return what a call opcode calls and the tuple of arguments it passes, if tracked."""
        depth = _CALLABLE_DEPTH.get(name)
        if depth is not None:
            operands = self._above_fence(depth)
            if not operands:
                return None, None
            # NEWOBJ_EX also passes a dict of keyword arguments, which this reading loses.
            placed(None, operands[_BUILD_OPERANDS:], self._notes())
            return operands[0], operands[1]
        marked = self._marked()
        # INST and OBJ take their operands from the newest MARK, and OBJ its class too: an
        # unpickler refuses either without them before it calls anything.
        if marked is None or (name == "OBJ" and not marked):
            return None, None
        if name == "INST":
            return self._global(arg), self._items_of(marked)
        return marked[0], self._items_of(marked[1:])

    def _build(self) -> Tracked | None:
        """Judge the state BUILD applies, and keep the object it applies it to."""
        operands = self._above_fence(_BUILD_OPERANDS)
        if operands is None:
            return None
        target, state = operands
        build(target, state, self._notes())
        return target if isinstance(target, Tracked) else None


class _AsPickle(Enum):
    """Where an extension code in a byte stream is one an unpickler would resolve."""

    NAMED = "named"
    """From the first byte: the file or member is named as a pickle a loader unpickles."""

    SNIFFED = "sniffed"
    """Named by a suffix other formats share: the first stream counts one when it goes on to
    a clean STOP, which a few random bytes rarely reach."""

    DATA = "data"
    """Only where a stream opens with a PROTO opcode."""

    RAW = "raw"
    """Nowhere: bytes no loader unpickles, such as a tensor storage beside its `data.pkl`."""


_LEGACY_MAGIC = 0x1950A86A20F9469CFC6C
"""The first pickle of a legacy `torch.save` file."""
_LEGACY_PICKLES = 4
"""Pickles `torch.load` unpickles after the magic: the protocol version, the system info, the
object and its storage keys. The storage bytes after them are data, whatever the file is
named, since `torch.load` reads any file that opens with the magic as a legacy checkpoint."""


class ParseEnd(StrEnum):
    """How reading a byte stream as pickle opcodes ended.

    The distinctions exist because "I could not read this" has several meanings, and
    all but one are evidence of something unexamined. A member of a real
    checkpoint is raw tensor data and is `NOT_PICKLE` within its first few bytes —
    reporting that would put a finding on every tensor in every honest model, and so
    is a stream an unpickler would refuse part-way, since nothing after that runs. A
    stream that was still parsing when the buffer ended, or that ended exactly where a
    buffer cut from a longer one does (`RAN_OUT`), or one the
    pickle machine could not model an operand for (`UNRESOLVABLE`), is a pickle this
    rule did not finish proving clean, and so is one cut off by the archive's opcode
    budget (`OVER_BUDGET`), one with a read that crosses the end of a frame
    (`CROSSED_FRAME`), which unpicklers resume from different places, and one read as a
    pickle that names a callable by an extension-registry code (`EXTENSION`), which only
    the loading process can resolve.
    """

    COMPLETE = "complete"
    NOT_PICKLE = "not_pickle"
    RAN_OUT = "ran_out"
    UNRESOLVABLE = "unresolvable"
    OVER_BUDGET = "over_budget"
    CROSSED_FRAME = "crossed_frame"
    EXTENSION = "extension"


@dataclass(slots=True)
class _OpcodeBudget:
    """Opcodes allowed across every stream of one archive, and how many were read."""

    limit: int
    spent: int = 0
    inflated: int = 0
    """Bytes its compressed members decompressed to, bounded by `_MAX_PICKLE_BYTES`."""


_PICKLE_HEADERS = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
_PROTOCOL_HEADERS = (b"\x80\x00", b"\x80\x01", *_PICKLE_HEADERS)
"""A PROTO opcode an unpickler accepts, which only protocol 2 and later write."""
_IDENTIFIER = re.compile(r"[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+")
_BIN_PROBE_BYTES = 64 * 1024
"""How much of a `.bin` is read to decide whether it is a pickle at all."""


_UNFOLLOWED_ENDS = frozenset({ParseEnd.UNRESOLVABLE, ParseEnd.CROSSED_FRAME, ParseEnd.EXTENSION})


def _unproven_pickle(scan: "_OpcodeScan") -> bool:
    """Whether a pickle hides an operand, crosses a frame, uses a code or applies a state.

    The state is one this rule cannot prove safe.
    """
    return (
        bool(scan.unproven)
        or scan.end in {ParseEnd.CROSSED_FRAME, ParseEnd.EXTENSION}
        or (scan.end is ParseEnd.UNRESOLVABLE and not scan.short_stack)
    )


def _names_a_dotted_callable(refs: Iterable[str]) -> bool:
    """Whether any reference is an import with a real dotted name, each distinct one tested once.

    A memo repeats a reference for a few bytes, so testing every copy would cost its length
    for each repeat.
    """
    return any(_IDENTIFIER.fullmatch(ref) for ref in dict.fromkeys(refs))


def _bin_verdict(head: bytes, scan: "_OpcodeScan", *, cut: bool) -> bool | None:
    """Whether a file of no known format is a pickle: True, False, or None to read on.

    A pickle of protocol 2 to 5 says so in its first two bytes, and stays one when an
    unpickler would refuse it past a flagged import or a state this rule cannot prove,
    because a load runs those before it refuses. One without that header is taken for a
    pickle when it imports a callable with a real dotted name, hides the operands of an
    import, or applies such a state beside an import with a real dotted name, because a few
    random bytes in a thousand parse as some opcode stream, and those end on a short stack
    or apply a state without spelling an import.
    """
    if head.startswith(_PICKLE_HEADERS):
        return scan.end is not ParseEnd.NOT_PICKLE or bool(scan.refs or scan.unproven)
    if _names_a_dotted_callable(scan.refs) or _unproven_pickle(scan):
        return True
    if scan.end is ParseEnd.RAN_OUT and cut:
        return None
    return False


def _listed_as_pickle(head: bytes, *, cut: bool) -> bool:
    """Whether the inventory lists a file opening with `head` as a pickle with no PROTO opcode.

    Judged on the bytes the inventory judges, the first `HEAD_MAX_BYTES`.
    """
    within = head[:HEAD_MAX_BYTES]
    return raw_pickle_imports(within, cut=cut or len(head) > len(within)) is True


def _oversized_summary(oversized: bool) -> str | None:
    if not oversized:
        return None
    return f"raw pickle larger than {_MAX_PICKLE_BYTES} bytes; not scanned in full"


def _head_and_end(path: Path) -> tuple[bytes, bool, bool] | None:
    """Read a file's first `_BIN_PROBE_BYTES`, and whether its end holds a zip end record.

    One open, judged as `read_bytes_bounded` judges a file: None when it is no regular file
    or cannot be read. The flag after the head says the file goes on past it.
    """
    try:
        if not path.is_file():
            return None
        with path.open("rb") as handle:
            raw = handle.read(_BIN_PROBE_BYTES + 1)
            cut = len(raw) > _BIN_PROBE_BYTES
            ended = holds_end_record(handle if cut else io.BytesIO(raw))
    except OSError:
        return None
    return raw[:_BIN_PROBE_BYTES], cut, ended


def _is_zip(path: Path) -> bool:
    """Whether `zipfile` finds a zip in the regular file at `path`, opened without blocking."""
    try:
        with open_regular(path) as handle:
            return zipfile.is_zipfile(handle)
    except OSError:
        return False


def _opens_as_hdf5(path: Path) -> bool:
    """Whether the HDF5 library also opens `path`, behind a userblock of whatever comes first.

    That form is for the rule that reads HDF5; a file that cannot be read again may hold it.
    """
    try:
        with io.BufferedReader(open_regular(path)) as handle:
            return find_hdf5_signature(handle, os.fstat(handle.fileno()).st_size) is not None
    except OSError:
        return True


def _zip_view(
    report: "_FileReport", handle: IO[bytes], archive: zipfile.ZipFile, *, torch_refuses: bool
) -> list[zipfile.ZipInfo] | None:
    """Return the members to read from `archive`, or None when none is read.

    When torch's reader finds no directory, only the members loaders that open the file with
    `zipfile` unpickle are read. Otherwise a zip whose readers would disagree on its directory
    is refused unread. Every entry is returned, not every name: two members may share a name,
    and opening by name reads only the last of them.
    """
    if torch_refuses:
        return zipfile_loaded_members(archive) or None
    # `start_dir` is where `zipfile` found the central directory; it is public on `ZipFile`
    # in every supported Python, unlike the end record.
    declared = declared_directory_start(handle)
    if declared != archive.start_dir:
        report.unscanned(
            "zip readers would disagree on its members: its central directory "
            f"is read at byte {archive.start_dir}, while its end record declares "
            f"{'no readable offset' if declared is None else f'byte {declared}'}; "
            "not scanned"
        )
        return None
    return archive.infolist()


def _torch_finds_directory(path: Path) -> bool:
    """Whether torch's zip reader finds the central directory of the zip `zipfile` opens here."""
    try:
        with open_regular(path) as handle:
            return torch_finds_directory(handle)
    except OSError:
        return True


def _blank(path: Path) -> bool:
    """Whether the file at `path` is empty or a few zero blocks, from which nothing unpacks."""
    data = read_bytes_bounded(path, _BLANK_MAX_BYTES)
    return data is not None and not data[1] and data[0].count(0) == len(data[0])


def _left_unread(report: "_FileReport", *, by_content: bool) -> bool:
    """Report a file that could not be read, and return whether it may have been a model.

    It is no regular file (a FIFO named `model.pkl` blocks a plain read forever) or cannot be
    opened: unexamined either way, not clean. A name that says nothing of the format is
    reported only when it may be a file, since nothing else at that name holds a model.
    """
    maybe_a_model = not by_content or may_be_a_file(report.path)
    if maybe_a_model:
        report.unscanned(_UNREADABLE)
        report.unopened = True
    return maybe_a_model


def _left_a_pickle_unproven(end: ParseEnd, *, cut: bool) -> bool:
    """Whether this member is a pickle the rule stopped short of clearing.

    `UNRESOLVABLE` and `EXTENSION` always are: the pickle machine reached an operand or
    an extension code it cannot resolve, and an unpickler may well resolve it.

    `RAN_OUT` only counts when the read was actually cut. Any short stretch of
    non-pickle bytes ends where the buffer does — `archive/version` in a torch
    checkpoint is the single byte `3` — so without that guard every honest
    checkpoint would carry a finding for the file that records its format version.
    """
    return end in _UNFOLLOWED_ENDS or (cut and end is ParseEnd.RAN_OUT)


@dataclass(frozen=True, slots=True)
class _OpcodeScan:
    """What reading one byte stream as pickle opcodes established."""

    refs: list[str]
    end: ParseEnd
    short_stack: bool = False
    """Whether an `UNRESOLVABLE` end came from too few operands rather than hidden ones."""

    unproven: tuple[str, ...] = ()
    """Why a state a pickle in it applies could not be proven safe; see `Notes`."""

    @property
    def truncated(self) -> bool:
        """Whether the stream failed to end cleanly, for any reason."""
        return self.end is not ParseEnd.COMPLETE


def _scan_opcodes(
    data: bytes,
    budget: _OpcodeBudget | None = None,
    *,
    as_pickle: _AsPickle = _AsPickle.DATA,
    cut: bool = False,
    storages: StorageSource | None = None,
) -> _OpcodeScan:
    """Read `data` as one or more pickle opcode streams, keeping whatever they prove.

    Parses opcodes lazily and keeps what it found even if the stream breaks
    mid-way: pickle executes opcodes as encountered, so a dangerous global before
    a deliberately-broken tail (Exception-Oriented Programming) still runs and
    must still be reported — never masked by a LOW "unscanned".

    Reads on past a STOP: a legacy `torch.save` file is several pickles back to back
    before its raw tensor bytes, and the one that builds the model is the fourth.
    Bytes after a complete pickle that are not a pickle are data, not a parse failure,
    and so is a byte of that data that parses as STACK_GLOBAL with nothing to pop.

    With a `budget`, every opcode read spends one, and the read ends `OVER_BUDGET`
    before the opcode that would overspend it.

    An extension code ends a read as `EXTENSION` where `as_pickle` says the stream is read as
    a pickle, in the four pickles after a first pickle that returns the legacy `torch.save`
    magic number, and, but for
    `RAW` bytes and the storage bytes after those four, wherever a stream opens with a
    PROTO opcode. Elsewhere it is data.

    A state this rule cannot prove safe counts from a pickle a loader reads (the first of a
    stream named as one, and the four after the legacy magic number) and from one that opens
    with a PROTO opcode; elsewhere only beside an import with a real dotted name.

    `cut` says the bytes go on past `data`, so a pickle that ends exactly where `data` does
    ends `RAN_OUT`: what follows it was not read.

    `storages` holds the records the first pickle's persistent ids name, which a sparse
    tensor's indices are read from; that pickle is the only one `torch.load` reads.
    """
    refs: list[str] = []
    unproven: list[str] = []
    stream = io.BytesIO(data)
    fork_budget = budget or _OpcodeBudget(_ARCHIVE_OPCODE_FLOOR + len(data))
    starts = _Starts(len(data), cut=cut)
    legacy = 0
    while starts.pending:
        start, after_complete, forked, ordinal = starts.pending.popleft()
        stream.seek(start)
        storage_data = legacy > 0 and ordinal is not None and ordinal > legacy
        headed = (
            as_pickle is not _AsPickle.RAW
            and not storage_data
            and data.startswith(_PROTOCOL_HEADERS, start)
        )
        named = (ordinal == 0 and as_pickle is _AsPickle.NAMED) or (
            ordinal is not None and 0 < ordinal <= legacy
        )
        machine = _PickleMachine(
            refs,
            _Shape() if ordinal == 0 else None,
            tentative=ordinal == 0 and as_pickle is _AsPickle.SNIFFED and not headed,
            tensors=TensorReading(storages if ordinal == 0 else None),
        )
        one = _scan_one(stream, machine, fork_budget if forked else budget)
        if named or headed or machine.imported:
            # Tensor values and other data can parse as a view or a state, but not as an
            # import with a real dotted name.
            unproven.extend(reason for reason in machine.unproven if reason not in unproven)
        if one.end is ParseEnd.EXTENSION and not (named or headed or machine.passed):
            one.end = ParseEnd.NOT_PICKLE
        if (
            ordinal == 0
            and one.end is ParseEnd.COMPLETE
            and as_pickle is not _AsPickle.RAW
            and machine.returns_legacy_magic
        ):
            legacy = _LEGACY_PICKLES
        for stop in one.embedded:
            # Read from the end of the embedded pickle afresh too, as a loader that
            # restarts there would.
            starts.add(stop, forked=True)
        if one.end is not ParseEnd.COMPLETE:
            if not (after_complete and _ends_as_data(one)):
                starts.ended(one.end, short_stack=one.short_stack)
            continue
        after = stream.tell()
        if after > start:
            following = None if ordinal is None else ordinal + 1
            starts.add(after, forked=forked, first=True, ordinal=following)
        if one.frame_end > after:
            # A STOP inside a frame: an unpickler that read the whole frame from the file
            # resumes at its end, one that buffers ahead resumes after the STOP.
            starts.frame(one.frame_end)
    return _OpcodeScan(refs, starts.worst[0], short_stack=starts.worst[1], unproven=tuple(unproven))


@dataclass(slots=True)
class _Starts:
    """The offsets a byte stream is read from as a pickle, and the worst way one ended."""

    size: int
    cut: bool = False
    """Whether the stream goes on past `size`, beyond the bytes read."""

    pending: collections.deque[tuple[int, bool, bool, int | None]] = field(
        default_factory=lambda: collections.deque([(0, False, False, 0)])
    )
    """Each offset, whether a complete pickle precedes it, whether a frame or an embedded
    pickle led to it rather than the plain sequence of STOPs, and its place in that
    sequence, None when it is not in it."""

    seen: set[int] = field(default_factory=lambda: {0})
    frames: int = 0
    worst: tuple[ParseEnd, bool] = (ParseEnd.COMPLETE, False)

    def add(
        self, offset: int, *, forked: bool, first: bool = False, ordinal: int | None = None
    ) -> None:
        """Read from `offset` too, once, when bytes are left there; `first` reads it next.

        At or past the end of a cut stream nothing is left to read, so the read ran out.
        """
        if offset >= self.size:
            if self.cut:
                # A loader reading the whole stream goes on from here into bytes never read.
                self.ended(ParseEnd.RAN_OUT)
            return
        if offset in self.seen:
            return
        self.seen.add(offset)
        if first:
            self.pending.appendleft((offset, True, forked, ordinal))
        else:
            self.pending.append((offset, True, forked, ordinal))

    def frame(self, frame_end: int) -> None:
        """Read from where a frame ends past its STOP, within the bound on such reads."""
        if self.frames >= _MAX_FRAME_STARTS:
            self.ended(ParseEnd.OVER_BUDGET)
        elif frame_end > self.size:
            self.ended(ParseEnd.RAN_OUT)
        else:
            self.frames += 1
            self.add(frame_end, forked=True)

    def ended(self, end: ParseEnd, *, short_stack: bool = False) -> None:
        """Keep how one read ended, when it leaves more unproven than any before it."""
        self.worst = max(self.worst, (end, short_stack), key=_severity)


_SEVERITY = {
    ParseEnd.COMPLETE: 0,
    ParseEnd.NOT_PICKLE: 1,
    ParseEnd.RAN_OUT: 2,
    ParseEnd.UNRESOLVABLE: 3,
    ParseEnd.CROSSED_FRAME: 4,
    ParseEnd.EXTENSION: 4,
    ParseEnd.OVER_BUDGET: 5,
}


def _severity(outcome: tuple[ParseEnd, bool]) -> int:
    """Rank how a stream ended: an end that leaves more unproven outranks one that leaves less."""
    end, short_stack = outcome
    return _SEVERITY[end] + (end is ParseEnd.UNRESOLVABLE and not short_stack)


@dataclass(slots=True)
class _OneScan:
    """How reading one pickle ended."""

    end: ParseEnd = ParseEnd.COMPLETE
    short_stack: bool = False
    """Whether an `UNRESOLVABLE` end was for lack of operands."""

    frame_end: int = 0
    """Where the last frame it opened ends; 0 without one."""

    embedded: list[int] = field(default_factory=list)
    """Where each STOP that ended a pickle read in the middle of this one falls."""


def _ends_as_data(one: _OneScan) -> bool:
    """Whether a read ended as bytes that are no pickle end: refused, or short of operands."""
    return one.end is ParseEnd.NOT_PICKLE or (one.end is ParseEnd.UNRESOLVABLE and one.short_stack)


def _step(
    machine: _PickleMachine, op: pickletools.OpcodeInfo, arg: object, *, stops: int
) -> _OneScan | None:
    """Apply one opcode; return how the pickle ended when it cannot go on, else None.

    `stops` counts the embedded STOPs read so far, kept with the imports when this is the
    first extension code a tentative machine reads on past.
    """
    try:
        machine.step(op, arg)
        if machine.passed and machine.kept is None:
            machine.kept = (len(machine.refs), len(machine.unproven), stops)
    except _ExtensionCodeError:
        return _OneScan(ParseEnd.EXTENSION)
    except _RefusedError:
        return _OneScan(ParseEnd.NOT_PICKLE)
    except _ShortStackError:
        return _OneScan(ParseEnd.UNRESOLVABLE, short_stack=True)
    except UnparseableStreamError:
        return _OneScan(ParseEnd.UNRESOLVABLE)
    return None


def _scan_one(
    stream: io.BytesIO,
    machine: _PickleMachine,
    budget: _OpcodeBudget | None,
    *,
    embedded: bool = True,
) -> _OneScan:
    """Read one pickle from `stream`'s position to its STOP with `machine`, a fresh one.

    With `embedded`, a STOP that leaves objects below it ends a pickle a loader read in the
    middle of this one, as joblib reads an object array, and this one is read on past it.
    A `tentative` machine that read on past an extension code ends `EXTENSION` when the
    pickle reaches a clean STOP, calls what the code named, or after the code imports a
    callable with a real dotted name, or applies a state it cannot prove safe in a pickle
    that imports one. Otherwise it keeps nothing it read after the code, and ends where the
    code stood, as bytes that are no pickle, when the read was refused or ran short of
    operands as such bytes do; any other end stands.
    """
    one = _read_one(stream, machine, budget, embedded=embedded)
    if not machine.passed or machine.kept is None:
        return one
    if one.end in {ParseEnd.COMPLETE, ParseEnd.EXTENSION}:
        # A machine reading on past a code ends `EXTENSION` only where it calls what the
        # code named, which an unpickler does before whatever breaks the stream later.
        one.end = ParseEnd.EXTENSION
        return one
    refs, unproven, stops = machine.kept
    if (machine.imported and machine.unproven[unproven:]) or _names_a_dotted_callable(
        machine.refs[refs:]
    ):
        # An import with a real dotted name past the code, or a state it cannot prove safe in
        # a pickle that imports one, is no accident of random bytes, and an unpickler
        # reaches it before whatever breaks the stream.
        one.end = ParseEnd.EXTENSION
        return one
    del machine.refs[refs:]
    if not _ends_as_data(one):
        # A read that ran out, crossed a frame or met hidden operands may have stopped
        # short of what shows the code was real.
        return _OneScan(one.end, embedded=one.embedded[:stops])
    return _OneScan(ParseEnd.NOT_PICKLE, embedded=one.embedded[:stops])


def _read_one(
    stream: io.BytesIO, machine: _PickleMachine, budget: _OpcodeBudget | None, *, embedded: bool
) -> _OneScan:
    """Read one pickle as `_scan_one` does, without judging a code it read on past."""
    with stream.getbuffer() as view:
        size = len(view)
    ops = read_opcodes(stream)
    frame_end = 0
    stops: list[int] = []
    while True:
        if budget is not None:
            if budget.spent >= budget.limit:
                return _OneScan(ParseEnd.OVER_BUDGET, frame_end=frame_end, embedded=stops)
            budget.spent += 1
        at = stream.tell()
        try:
            op, arg = next(ops)
        except StopIteration:
            # Nothing after the STOP means no embedded pickle follows it, as `load_stop` ends there.
            if stream.tell() >= size or not (embedded and (machine.stack or machine.marks)):
                return _OneScan(frame_end=frame_end, embedded=stops)
            # The embedded pickle had its own memo, so what this one stored is unknown now.
            stops.append(stream.tell())
            machine.memo = dict.fromkeys(machine.memo)
            ops = read_opcodes(stream)
            continue
        except (ValueError, OSError):
            # The reader reads through the buffer as it goes, so a parse sitting at the
            # end of it wanted bytes the caller did not have; one that broke earlier
            # was reading something that is not an opcode stream at all.
            end = ParseEnd.RAN_OUT if stream.tell() >= size else ParseEnd.NOT_PICKLE
            return _OneScan(end, frame_end=frame_end, embedded=stops)
        if at < frame_end < stream.tell():
            # The C unpickler drops what is left of the frame and reads on from the file,
            # the Python one refuses the read: neither reads these bytes as they lie.
            return _OneScan(ParseEnd.CROSSED_FRAME, frame_end=frame_end, embedded=stops)
        if op.name == "FRAME" and isinstance(arg, int):
            frame_end = stream.tell() + arg
        stopped = _step(machine, op, arg, stops=len(stops))
        if stopped is not None:
            stopped.frame_end, stopped.embedded = frame_end, stops
            return stopped


_STORAGE_LENGTH_BYTES = 8
_TENSOR_HEADER_BYTES = 8
"""A legacy tensor's dimension count as four bytes, then four bytes torch skips."""
_TENSOR_DIMENSION_BYTES = 16
"""Per dimension, an eight-byte size and an eight-byte stride."""
_TENSOR_OFFSET_BYTES = 8


@dataclass(frozen=True, slots=True)
class _LegacyWalk:
    """What reading a legacy `storages` or `tensors` member as torch reads it established."""

    refs: list[str]
    end: ParseEnd = ParseEnd.COMPLETE
    """How the last pickle read ended; `COMPLETE` also where torch would stop with an error."""

    unfollowed: int | None = None
    """Where the layout stopped being one this can follow while bytes were left after it."""

    cut: bool = False
    """Whether a pickle or raw region torch reads runs past the bytes read, which were cut."""

    unproven: tuple[str, ...] = ()
    """Why a state one of its pickles applies could not be proven safe; see `Notes`."""


class _WalkEnd(Exception):  # noqa: N818 - ends a walk, carrying its result; not an error
    """Raised where the walk of a legacy member ends, with what it established."""

    def __init__(self, walk: _LegacyWalk) -> None:
        super().__init__("legacy walk ended")
        self.walk = walk


class _LegacyReader:
    """One legacy member read in torch's order: a count, then pickles each followed by raw bytes.

    `torch.load` reads a storage's arguments as a pickle, then an eight-byte element count and
    that many elements of the size its storage type has, and a tensor's arguments, then its
    dimensions, sizes, strides and storage offset; a short read raises and ends the load.
    """

    def __init__(self, data: bytes, budget: _OpcodeBudget, *, cut: bool) -> None:
        self.data = data
        self.stream = io.BytesIO(data)
        self.budget = budget
        self.cut = cut
        self.refs: list[str] = []
        self.unproven: list[str] = []

    def walk(self, *, storages: bool) -> None:
        """Read the member as torch does; raise `_WalkEnd` wherever that stops early."""
        total = self.pickle().count
        if self.at_end():
            if storages or total != 0:
                self.read_on()
            return
        if total is None:
            raise _WalkEnd(self.unfollowed())
        done = 0
        while done < total:
            self.expect_more()
            shape = self.pickle()
            self.expect_more()
            self.skip(self.raw_bytes(shape, storages=storages))
            done += 1
        if storages:
            if self.at_end():
                self.read_on()
            else:
                # The storage views torch reads after the last storage.
                self.pickle()

    def pickle(self) -> _Shape:
        """Read the next pickle and what it is; a pickle that does not end cleanly ends the walk."""
        shape = _Shape()
        machine = _PickleMachine(self.refs, shape, unproven=self.unproven)
        one = _scan_one(self.stream, machine, self.budget, embedded=False)
        end, frame_end = one.end, one.frame_end
        if end is not ParseEnd.COMPLETE:
            raise _WalkEnd(_LegacyWalk(self.refs, end, cut=self.cut and end is ParseEnd.RAN_OUT))
        if frame_end > self.stream.tell() and not self.at_end():
            # Torch resumes at the frame's end or after the STOP, by how its file reads.
            raise _WalkEnd(self.unfollowed())
        return shape

    def at_end(self) -> bool:
        """Tell whether every byte read has been consumed."""
        return self.stream.tell() >= len(self.data)

    def read_on(self) -> None:
        """End the walk as cut where torch reads on and the bytes were cut here.

        At the member's real end torch stops on the short read, so nothing is left unread.
        """
        if self.cut:
            raise _WalkEnd(_LegacyWalk(self.refs, cut=True))

    def expect_more(self) -> None:
        """End the walk when torch would read past the last byte here."""
        if self.at_end():
            raise _WalkEnd(_LegacyWalk(self.refs, cut=self.cut))

    def take(self, size: int) -> bytes:
        """Read `size` raw bytes, ending the walk when fewer are left."""
        raw = self.stream.read(size)
        if len(raw) < size:
            raise _WalkEnd(_LegacyWalk(self.refs, cut=self.cut))
        return raw

    def skip(self, size: int) -> None:
        """Move past `size` raw bytes, ending the walk when fewer are left."""
        at = self.stream.tell()
        if at + size > len(self.data):
            raise _WalkEnd(_LegacyWalk(self.refs, cut=self.cut))
        self.stream.seek(at + size)

    def unfollowed(self) -> _LegacyWalk:
        """Describe a layout that cannot be followed from the current position."""
        return _LegacyWalk(self.refs, unfollowed=self.stream.tell())

    def raw_bytes(self, shape: _Shape, *, storages: bool) -> int:
        """Count the raw bytes after the arguments pickle `shape` describes."""
        if storages:
            element = shape.element_bytes
            if element is None:
                raise _WalkEnd(self.unfollowed())
            count = int.from_bytes(self.take(_STORAGE_LENGTH_BYTES), "little", signed=True)
            if count < 0:
                raise _WalkEnd(self.unfollowed())
            return count * element
        dimensions = int.from_bytes(self.take(_TENSOR_HEADER_BYTES)[:4], "little", signed=True)
        if dimensions < 0:
            # Torch cannot unpack a negative count of sizes, so the load ends here.
            raise _WalkEnd(_LegacyWalk(self.refs))
        return dimensions * _TENSOR_DIMENSION_BYTES + _TENSOR_OFFSET_BYTES


def _walk_legacy(data: bytes, budget: _OpcodeBudget, *, storages: bool, cut: bool) -> _LegacyWalk:
    """Read a legacy `storages` (`storages=True`) or `tensors` member as `torch.load` does."""
    reader = _LegacyReader(data, budget, cut=cut)
    try:
        reader.walk(storages=storages)
    except _WalkEnd as end:
        walk = end.walk
    else:
        walk = _LegacyWalk(reader.refs)
    return dataclasses.replace(walk, unproven=tuple(reader.unproven))


def _member_suffix(member: str) -> str:
    return _suffix(_extracted_name(member))


def _suffix(base: str) -> str:
    """Return the suffix of a name `_extracted_name` already gave, without folding it again."""
    return base[base.rfind(".") :] if "." in base else ""


def _sparse_reason(name: str) -> str:
    return (
        "tar member is stored sparse, which tar readers can unpack to different bytes "
        f"({name}); scanned only as `tarfile` unpacks it"
    )


def _model_named(member: str) -> bool:
    """Whether an archive member is named as a model a loader would open from it.

    A plain `.zip` or `.tar` is opened by whoever extracts it, who loads a member by its
    name; a member named as text or source is not a model anyone unpickles.
    """
    base = _extracted_name(member)
    return (
        base in _LEGACY_TORCH_MEMBERS
        or base.endswith(_TORCH_TAR_NAMES)
        or base.endswith(_COMPRESSED_MODEL_ENDINGS)
        or _suffix(base) in _MODEL_MEMBER_SUFFIXES
    )


def _archive_named(member: str) -> bool:
    """Whether an archive member is named as an archive a person unpacks in turn."""
    return _extracted_name(member).endswith(_ARCHIVE_NAME_ENDINGS)


def _spelled_part(name: str) -> str:
    """Spell one member name for a path through nested archives; see `_NESTED_SEPARATOR`."""
    return name.replace("\\", "\\\\").replace(_NESTED_SEPARATOR.strip(), "\\u25b8")


def _pickle_named(member: str) -> bool:
    """Whether an archive member is named as a file a loader unpickles, not one it sniffs."""
    return _model_named(member) and _member_suffix(member) not in _SNIFFED_SUFFIXES


def _read_as_text(member: str) -> bool:
    """Whether a zip member is a record its loaders read as text and never unpickle.

    `PackageImporter` reads `.data/extern_modules` as module names and imports a `.py` record
    as source, which `_shipped` reports inside a package root; TorchScript compiles `code/*.py`.
    """
    return member.endswith(_SOURCE_SUFFIX) or holds_package((member,))


def _zstd_may_hold_a_model(name: str) -> bool:
    """Whether a zstd-named file is named as a model, an archive, a codec, or nothing else.

    zstd is not decompressed here, so the name is all there is: `clf.zst`, `model.pkl.zst` and
    `bundle.zip.zst`, which `tar` reads as the zip inside, are read by their first bytes, while
    `data.jsonl.zst` is left alone, as `data.jsonl` is.
    """
    inner = name[: name.rfind(".")]
    return _member_suffix(inner) in _ZSTD_INNER_SUFFIXES or _model_named(inner)


def _file_reading(*, by_content: bool) -> _AsPickle:
    """How a file's stream is read for an extension code; see `PickleOpcodeRule._scan`."""
    return _AsPickle.SNIFFED if by_content else _AsPickle.NAMED


def _member_reading(kind: "_Member", names: tuple[str, ...]) -> _AsPickle:
    """How a member's stream is read for an extension code, by its kind and every name."""
    if kind is _Member.STORAGE:
        return _AsPickle.RAW
    if kind is _Member.SNIFFED:
        return _AsPickle.SNIFFED
    return _AsPickle.NAMED if any(_pickle_named(each) for each in names) else _AsPickle.DATA


def _unread_model(member: str, *, plain: bool = False) -> bool:
    """Whether an archive member is named as a model format no reader here opens.

    In a `plain` archive, one a person extracts, an HDF5 file is taken for a dataset and the
    files of a Keras model directory for ordinary files. The name is judged as it is extracted.
    """
    base = _extracted_name(member)
    suffix = _suffix(base)
    if plain:
        return suffix not in _DATASET_SHARED_SUFFIXES and (
            base in _UNREAD_MODEL_NAMES or suffix in _UNREAD_MODEL_SUFFIXES
        )
    return (
        base in _UNREAD_MODEL_NAMES
        or base in _KERAS_DIRECTORY_FILES
        or suffix in _UNREAD_MODEL_SUFFIXES | _DATASET_SHARED_SUFFIXES
    )


def _legacy_layout(member: str) -> bool | None:
    """Return True for a legacy `storages` member, False for `tensors`, None for any other name."""
    base = posixpath.basename(member)
    return {_LEGACY_STORAGES: True, _LEGACY_TENSORS: False}.get(base)


def _has_ustar_magic(data: bytes) -> bool:
    return data[_TAR_MAGIC_OFFSET : _TAR_MAGIC_OFFSET + len(_TAR_MAGIC)] == _TAR_MAGIC


def _read_as_tar(report: "_FileReport", magic: bytes) -> bool:
    """Whether `_read` reads the file as a tar from its first block, as `tarfile` lists it."""
    if magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC)):
        return _opens_as_tar(magic)
    return _opens_as_tar(magic) or (report.tar_named and _has_ustar_magic(magic))


def _opens_as_tar(head: bytes) -> bool:
    """Whether `tarfile` reads the first block of `head` as a tar header.

    The same parse `tarfile.open` makes of its first header: a block that is not all
    zeros, with a valid checksum. A v7 header has no `ustar` magic and still opens.
    """
    try:
        tarfile.TarInfo.frombuf(head[: tarfile.BLOCKSIZE], tarfile.ENCODING, "surrogateescape")
    except tarfile.HeaderError:
        return False
    return True


def _may_hold_a_tar(head: bytes, *, cut: bool) -> bool:
    """Whether a compressed file whose first bytes are `head` may decompress to a tar.

    `cut` says the file goes on past the head. A head that decompresses to less than one
    tar header without failing, from a file that goes on, cannot tell, as when a long gzip
    header fills it.
    """
    inflated = inflate(io.BytesIO(head), head, limit=_MAGIC_SNIFF_BYTES, input_limit=len(head))
    if inflated is None or inflated.data is None:
        return False
    block = inflated.data
    if len(block) < _MAGIC_SNIFF_BYTES:
        return cut and inflated.shortfall is None
    return _opens_as_tar(block) or _has_ustar_magic(block)


def _may_be_a_pickle(head: bytes) -> bool:
    """Whether bytes that go on past `head` may be a pickle stream; see `_bin_verdict`."""
    scan = _scan_opcodes(head, as_pickle=_AsPickle.SNIFFED, cut=True)
    return _bin_verdict(head, scan, cut=True) is not False


def _nested_archive(data: bytes, kind: "_Member") -> bool:
    """Whether a member's bytes are an archive a loader would open instead of unpickling.

    `torch.load` never opens a tensor storage as a tar, and float values can sum to a valid
    header checksum, so a storage counts only by its magic.
    """
    if data.startswith(_NESTED_CONTAINER_MAGICS) or _has_ustar_magic(data):
        return True
    return kind is not _Member.STORAGE and _opens_as_tar(data)


class _Member(Enum):
    """How the bytes of one archive member are judged."""

    PICKLE = "pickle"
    """Read as a pickle stream."""

    STORAGE = "storage"
    """A tensor storage beside a `data.pkl`, reported only when its bytes hold a pickle."""

    SNIFFED = "sniffed"
    """Named by a suffix other formats share, read only when its bytes are a pickle."""


def _zip_names(info: zipfile.ZipInfo) -> tuple[str, ...]:
    """Return every name a zip reader may give a member.

    Its directory name, and an Info-ZIP Unicode Path, which `unzip` and newer `zipfile`
    releases show instead; read here so the choice is the same on every Python. Raises
    `zipfile.BadZipFile` for a Unicode Path the newer releases refuse.
    """
    return tuple(dict.fromkeys((info.orig_filename, info.filename, *_unicode_paths(info))))


def _utf8_names(info: zipfile.ZipInfo) -> tuple[str, ...]:
    """Return the names a member's stored bytes read as in UTF-8, whatever its flags say.

    `unzip` and `bsdtar` write the bytes up to a NUL as they are, which a UTF-8 file system
    reads as UTF-8; torch's zip reader lists no more than `_TORCH_NAME_BYTES` of them, then
    finds a record by that name in any case. A reading that is not UTF-8 is left out.
    """
    whole = _raw_name(info).partition(b"\0")[0]
    names: list[str] = []
    for raw in (whole, whole[:_TORCH_NAME_BYTES]):
        try:
            names.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return tuple(dict.fromkeys(names))


def _restored_names(info: zipfile.ZipInfo) -> tuple[str, ...]:
    """Return every name a member is listed or written under.

    As zip readers list it, and as `unzip` and `bsdtar` write its stored bytes, which a UTF-8
    file system reads as UTF-8 whatever the member's flags say.
    """
    return tuple(dict.fromkeys((*_zip_names(info), *_utf8_names(info))))


def _raw_name(info: zipfile.ZipInfo) -> bytes:
    """Return a member's name as the bytes its entry stores."""
    return info.orig_filename.encode("utf-8" if info.flag_bits & _UTF8_NAME_FLAG else "cp437")


def _unicode_paths(info: zipfile.ZipInfo) -> Iterator[str]:
    """Yield each Info-ZIP Unicode Path of a member, up to its first NUL.

    `unzip` reads the path as a C string and newer `zipfile` releases cut it there, so a
    path read on past a NUL would judge the member under a name no reader gives it.
    """
    extra = info.extra
    while len(extra) >= _EXTRA_HEADER.size:
        kind, size = _EXTRA_HEADER.unpack_from(extra)
        data = extra[_EXTRA_HEADER.size : _EXTRA_HEADER.size + size]
        extra = extra[_EXTRA_HEADER.size + size :]
        if kind != _UNICODE_PATH_EXTRA:
            continue
        if len(data) < _UNICODE_PATH_HEADER.size:
            raise zipfile.BadZipFile("corrupt Info-ZIP Unicode Path field")
        version, name_crc = _UNICODE_PATH_HEADER.unpack_from(data)
        try:
            yield data[_UNICODE_PATH_HEADER.size :].decode("utf-8").split("\0", 1)[0]
        except UnicodeDecodeError as error:
            if version == 1 and name_crc == zlib.crc32(_raw_name(info)):
                raise zipfile.BadZipFile("Info-ZIP Unicode Path is not UTF-8") from error


def _apart_from_shared_headers(
    report: "_FileReport", members: list[zipfile.ZipInfo]
) -> list[zipfile.ZipInfo]:
    """Report the entries that point to a local header another entry points to; return the rest.

    `zipfile` refuses to open such an entry on some Python versions and opens it with a warning
    on others, so the entries are reported unread on every version and never opened.
    """
    at_offset = collections.Counter(info.header_offset for info in members)
    shared = [info.orig_filename for info in members if at_offset[info.header_offset] > 1]
    if not shared:
        return members
    listed = ", ".join(dict.fromkeys(shared[:_UNREAD_MODELS_LISTED]))
    report.unscanned(
        f"zip lists {len(shared)} entries that point to a local header another entry points to "
        f"({listed}), which `zipfile` refuses on some Python versions and reads on others; "
        "not scanned"
    )
    return [info for info in members if at_offset[info.header_offset] == 1]


def _starts_as_array_or_pickle(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bool:
    """Whether a member's first bytes are an NPY array or a PROTO opcode of any protocol.

    `np.load` reads any key of a zip it opens as `.npz`, whatever the member is named.
    """
    head = _zip_member_head(archive, info, len(NPY_MAGIC))
    return head if isinstance(head, bool) else _starts_as_model(head)


def _peeks_as_model(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, budget: _OpcodeBudget | None
) -> bool:
    """Whether a member not named as a model is read, by its first block; see `_peeked_as_model`."""
    head = _zip_member_head(archive, info, _PEEK_HEAD_BYTES)
    names = _restored_names(info)
    if isinstance(head, bool):
        return head or any(_judged_by_content(name) for name in names)
    return _peeked_as_model(names, head, cut=info.file_size > len(head), budget=budget)


def _zip_link(info: zipfile.ZipInfo) -> bool:
    """Whether a member is stored as a symbolic link, which `unzip` restores as one."""
    return stat.S_ISLNK(info.external_attr >> 16)


def _unzipped_parts(name: str) -> list[str]:
    """Return the parts `unzip` writes a member name as, without a root, `.` or `..`."""
    return [part for part in name.split("/") if part not in ("", ".", "..")]


class _ZipEnd(Enum):
    """How following a zip link ends when it opens no member's file."""

    MISSING = "missing"
    """Nothing `unzip` restores is there."""

    DIRECTORY = "directory"
    """A directory `unzip` restores is there, which no loader opens as a file."""

    UNKNOWN = "unknown"
    """A cycle, a path or chain longer than this follows, a link that cannot be read, a name
    more than one restored path answers to on a file system that folds case and Unicode
    form, or a path that leaves the archive's root or reads differently where a backslash
    separates directories."""


_BACKSLASH_KEPT = 1
"""A path written where a backslash stays part of a name, as `unzip` writes it on Unix."""

_BACKSLASH_SPLIT = 2
"""A path written where a backslash separates directories, as on Windows."""

_EVERY_READING = _BACKSLASH_KEPT | _BACKSLASH_SPLIT


@dataclass(slots=True, eq=False)
class _ZipNode:
    """A path `unzip` restores a zip member to, and what walking into it as a directory finds."""

    parent: "_ZipNode | None"
    children: dict[str, "_ZipNode"] = field(default_factory=dict)
    member: zipfile.ZipInfo | None = None
    resolved: "_ZipNode | _ZipEnd | None" = None
    resolved_exact: "_ZipNode | _ZipEnd | None" = None
    """Where a walk that tells case and Unicode forms apart arrives, once resolved."""
    opened: "tuple[zipfile.ZipInfo, ...] | _ZipEnd | None" = None
    opened_exact: "tuple[zipfile.ZipInfo, ...] | _ZipEnd | None" = None
    """What opening this path finds where case and Unicode forms are told apart."""
    contested: bool = False
    """Whether more than one member is written here: `unzip` keeps the first unless told to
    overwrite, other extractors the last."""
    by_folded_name: "dict[str, list[_ZipNode]] | None" = None
    """The children by their names folded for case and Unicode, built on the first lookup."""
    views: int = 0
    """The readings of a backslash that write this path: `_BACKSLASH_KEPT`, `_BACKSLASH_SPLIT`
    or both."""

    def up(self) -> "_ZipNode":
        """Return the directory `..` leads to; the root's is the root."""
        return self.parent or self


class _ZipLinks:
    """Where `unzip` restores a zip's members, and the files its symbolic links open.

    A member's name is read with a backslash kept and read as a slash, as its flags and as
    UTF-8 say, and without a root or the `..` parts `unzip` drops. A link's path is walked
    part by part as a file system walks it, through the links it meets, each resolved once,
    and each part finds a path that differs only in case or Unicode normalization, as a file
    system that folds them finds it; a walk that tells names apart is kept beside it. A path
    that only one reading of a backslash writes, a target that is absolute, and one climbing
    past the root lead where the archive cannot show, so the link is unknown.
    """

    def __init__(self, archive: zipfile.ZipFile, members: Iterable[zipfile.ZipInfo]) -> None:
        self._archive = archive
        self._root = _ZipNode(None)
        self._targets: dict[int, str | _ZipEnd] = {}
        self._heads: dict[int, bytes | bool] = {}
        self._nodes: dict[int, list[_ZipNode]] = {}
        for info in members:
            for name in _restored_names(info):
                kept = _unzipped_parts(name)
                split = _unzipped_parts(name.replace("\\", "/"))
                shared = next((at for at, part in enumerate(kept) if "\\" in part), len(kept))
                readings = (
                    [(kept, _EVERY_READING)]
                    if kept == split
                    else [(kept, _BACKSLASH_KEPT), (split, _BACKSLASH_SPLIT)]
                )
                for parts, reading in readings:
                    node = self._root
                    for depth, part in enumerate(parts):
                        node = node.children.setdefault(part, _ZipNode(node))
                        node.views |= _EVERY_READING if depth < shared else reading
                    if not info.is_dir():
                        if node.member is not None and node.member is not info:
                            node.contested = True
                        node.member = info
                        self._nodes.setdefault(id(info), []).append(node)

    def reads_on(
        self, info: zipfile.ZipInfo, names: Iterable[str], budget: _OpcodeBudget | None
    ) -> bool:
        """Whether a loader reading the link `info`, once `unzip` restores it, reads on.

        It opens the file of another member, judged by its first block under the link's
        `names` as a member so named is: read whatever it holds under a pickle's name, read
        on under a name shared with other formats or judged by content when its first block
        is no plain data. One whose path cannot be followed counts, and so does one a file
        system telling names apart finds no member for, since the restored link may then open
        a file outside the archive; one reaching only directories opens no file.
        """
        exact, opened = self.opened(info, fold=False), self.opened(info)
        if isinstance(exact, _ZipEnd) or isinstance(opened, _ZipEnd):
            return True
        reached = {id(member): member for member in (*opened, *exact)}
        if not reached:
            return False
        names = tuple(names)
        modelled = [name for name in names if _model_named(name)]
        if any(_member_suffix(name) not in _SNIFFED_SUFFIXES for name in modelled):
            return True
        for member in reached.values():
            head = self._heads.get(id(member))
            if head is None:
                head = _zip_member_head(self._archive, member, _PEEK_HEAD_BYTES)
                self._heads[id(member)] = head
            if isinstance(head, bool):
                return True
            cut = member.file_size > len(head)
            if _peeked_as_model(names, head, cut=cut, budget=budget) or (
                modelled and _loose_head(head, cut=cut, budget=budget) is not _LooseHead.QUIET
            ):
                return True
        return False

    def opened(
        self, info: zipfile.ZipInfo, *, fold: bool = True
    ) -> "list[zipfile.ZipInfo] | _ZipEnd":
        """Return the members whose files the link `info` may open, or how following it ends.

        Names are folded for case and Unicode form when `fold`, and told apart otherwise.
        `_ZipEnd.MISSING` when no path the link is restored at reaches a member or a
        directory; a list without members when only directories are reached. A link whose own
        path only one reading of a backslash writes is unknown.
        """
        found: dict[int, zipfile.ZipInfo] = {}
        missing = True
        for node in self._nodes.get(id(info), []):
            if node.views != _EVERY_READING:
                return _ZipEnd.UNKNOWN
            end = self._file(node, 0, fold=fold)
            if end is _ZipEnd.UNKNOWN:
                return end
            missing = missing and end is _ZipEnd.MISSING
            if not isinstance(end, _ZipEnd):
                found.update((id(member), member) for member in end)
        return _ZipEnd.MISSING if missing else list(found.values())

    def _file(
        self, node: _ZipNode, hops: int, *, fold: bool
    ) -> "tuple[zipfile.ZipInfo, ...] | _ZipEnd":
        """Return the members whose files opening `node` may reach, once per node and walk.

        One met again while it resolves is a cycle; one past the hop bound stays unknown.
        """
        opened = node.opened if fold else node.opened_exact
        if opened is None:
            self._settle_file(node, _ZipEnd.UNKNOWN, fold=fold)
            opened = _ZipEnd.UNKNOWN if node.contested else self._follow(node, hops, fold=fold)
            self._settle_file(node, opened, fold=fold)
        return opened

    @staticmethod
    def _settle_file(
        node: _ZipNode, opened: "tuple[zipfile.ZipInfo, ...] | _ZipEnd", *, fold: bool
    ) -> None:
        """Record what opening `node` finds, for the walk that folds or the other."""
        if fold:
            node.opened = opened
        else:
            node.opened_exact = opened

    def _follow(
        self, node: _ZipNode, hops: int, *, fold: bool
    ) -> "tuple[zipfile.ZipInfo, ...] | _ZipEnd":
        """Return the members whose files opening `node` may reach, following its link."""
        member = node.member
        if member is None or not _zip_link(member):
            # Every path restored for no member of its own is a directory of the ones below.
            return _ZipEnd.DIRECTORY if member is None else (member,)
        target = self._target(member) if hops < MAX_LINK_HOPS else _ZipEnd.UNKNOWN
        if isinstance(target, _ZipEnd):
            return target
        return self._files_at(node.up(), target, hops + 1, fold=fold)

    def _files_at(
        self, base: _ZipNode, target: str, hops: int, *, fold: bool
    ) -> "tuple[zipfile.ZipInfo, ...] | _ZipEnd":
        """Return the members whose files a link's `target` may open, read from `base`.

        An absolute target, or one read differently where a backslash separates directories,
        may open a file the archive cannot show, so it leaves the link unknown.
        """
        if target.startswith("/") or "\\" in target:
            return _ZipEnd.UNKNOWN
        *parts, last = target.split("/")
        directory = self._directory_of(base, parts, hops, fold=fold)
        if isinstance(directory, _ZipEnd):
            return directory
        if last == "..":
            return _ZipEnd.UNKNOWN if directory.parent is None else _ZipEnd.DIRECTORY
        if last in ("", "."):
            return _ZipEnd.DIRECTORY
        child = self._child(directory, last, fold=fold)
        return child if isinstance(child, _ZipEnd) else self._file(child, hops, fold=fold)

    def _directory_of(
        self, start: _ZipNode, parts: Iterable[str], hops: int, *, fold: bool
    ) -> "_ZipNode | _ZipEnd":
        """Return the directory a file system walks to from `start` through `parts`.

        Climbing past the archive's root walks outside an unpacked copy, so it is unknown.
        """
        node = start
        for part in parts:
            if part in ("", "."):
                continue
            if part == "..":
                if node.parent is None:
                    return _ZipEnd.UNKNOWN
                node = node.up()
                continue
            child = self._child(node, part, fold=fold)
            if isinstance(child, _ZipEnd):
                return child
            found = self._directory(child, hops, fold=fold)
            if isinstance(found, _ZipEnd):
                return found
            node = found
        return node

    @staticmethod
    def _child(node: _ZipNode, part: str, *, fold: bool) -> "_ZipNode | _ZipEnd":
        """Return the path `part` names in `node`, folding case and Unicode form when `fold`.

        Paths that fold alike are written over one another where case is folded and are
        apart where it is not, so a name more than one of them answers to opens either. A path
        only one reading of a backslash writes is there for some extractors alone.
        """
        if fold:
            index = node.by_folded_name
            if index is None:
                index = node.by_folded_name = {}
                for name, child in node.children.items():
                    index.setdefault(folded(name), []).append(child)
            found = index.get(folded(part), [])
        else:
            exact = node.children.get(part)
            found = [] if exact is None else [exact]
        if not found:
            return _ZipEnd.MISSING
        if len(found) > 1 or found[0].views != _EVERY_READING:
            return _ZipEnd.UNKNOWN
        return found[0]

    def _directory(self, node: _ZipNode, hops: int, *, fold: bool) -> "_ZipNode | _ZipEnd":
        """Return where walking into `node` as a directory arrives, resolving it once per walk.

        One met again while it resolves is a cycle; one past the hop bound stays unknown
        for every walk, which errs towards not reading.
        """
        cached = node.resolved if fold else node.resolved_exact
        if cached is not None:
            return cached
        self._settle(node, _ZipEnd.UNKNOWN, fold=fold)
        member = node.member
        resolved: _ZipNode | _ZipEnd = node
        if node.contested:
            resolved = _ZipEnd.UNKNOWN
        elif member is not None and not _zip_link(member):
            resolved = _ZipEnd.UNKNOWN if node.children else _ZipEnd.MISSING
        elif member is not None:
            target = self._target(member)
            if isinstance(target, _ZipEnd):
                resolved = target
            elif hops >= MAX_LINK_HOPS:
                resolved = _ZipEnd.UNKNOWN
            else:
                resolved = self._directory_at(node.up(), target, hops + 1, fold=fold)
        self._settle(node, resolved, fold=fold)
        return resolved

    @staticmethod
    def _settle(node: _ZipNode, resolved: "_ZipNode | _ZipEnd", *, fold: bool) -> None:
        """Record where walking into `node` arrives, for the walk that folds or the other."""
        if fold:
            node.resolved = resolved
        else:
            node.resolved_exact = resolved

    def _directory_at(
        self, base: _ZipNode, target: str, hops: int, *, fold: bool
    ) -> "_ZipNode | _ZipEnd":
        """Return the directory a link's `target` leads to, read from `base`; see `_files_at`."""
        if target.startswith("/") or "\\" in target:
            return _ZipEnd.UNKNOWN
        return self._directory_of(base, target.split("/"), hops, fold=fold)

    def _target(self, member: zipfile.ZipInfo) -> "str | _ZipEnd":
        """Return the path a link member holds, up to a NUL, or how reading it ends."""
        cached = self._targets.get(id(member))
        if cached is not None:
            return cached
        head = _zip_member_head(self._archive, member, _PATH_MAX_BYTES + 1)
        target: str | _ZipEnd
        if isinstance(head, bool):
            target = _ZipEnd.UNKNOWN if head else _ZipEnd.MISSING
        else:
            path = head.split(b"\0", 1)[0]
            parts = path.replace(b"\\", b"/").count(b"/") + 1
            target = (
                _ZipEnd.UNKNOWN
                if len(path) > _PATH_MAX_BYTES or parts > _MAX_PATH_PARTS
                else path.decode("utf-8", "surrogateescape")
            )
        self._targets[id(member)] = target
        return target


def _zip_member_head(archive: zipfile.ZipFile, info: zipfile.ZipInfo, size: int) -> bytes | bool:
    """Return a member's first `size` bytes, or whether it counts as read when they cannot be had.

    A damaged member counts, so the failure to read it is reported; an encrypted one or one
    in a method `zipfile` lacks does not, since no loader that uses it can read it either.
    A zstd member counts unopened: `zipfile` decodes it on some Pythons and not others. So
    does a bzip2 or LZMA member, whose first read `zipfile` does not bound; only a stored or
    deflated member is ever opened.
    """
    if info.compress_type == ZSTD_METHOD or info.compress_type in _ZIP_UNBOUNDED_METHODS:
        return True
    if info.compress_type not in _ZIP_OPENED_METHODS:
        return False
    try:
        with archive.open(info) as member:
            return member.read(size)
    except (RuntimeError, NotImplementedError):
        return False
    except _ZIP_ERRORS:
        return True


def _openable_keras_members(
    report: "_FileReport", members: list[zipfile.ZipInfo]
) -> list[zipfile.ZipInfo]:
    """Return the members of a `.keras` this rule may open, reporting the others unopened."""
    foreign = [info for info in members if info.compress_type not in _SAVED_METHODS]
    if foreign:
        report.unscanned(
            f"{report.container} holds {len(foreign)} member(s) compressed in a form Keras "
            "never writes, which this scanner does not decompress "
            f"({foreign[0].orig_filename} first); not scanned"
        )
    return [info for info in members if info.compress_type in _SAVED_METHODS]


def _unbounded_members(report: "_FileReport", members: Iterable[zipfile.ZipInfo]) -> set[int]:
    """Report, in one result, the members compressed with bzip2 or LZMA; return their ids.

    `zipfile` decodes those methods with no bound on what one read inflates to, so a few
    hundred bytes could fill memory; such a member is never opened, whatever it is named.
    """
    unbounded = [info for info in members if info.compress_type in _ZIP_UNBOUNDED_METHODS]
    if unbounded:
        report.unscanned(
            f"zip holds {len(unbounded)} member(s) compressed with bzip2 or LZMA, which this "
            f"scanner does not decompress ({unbounded[0].orig_filename}"
            f"{', and others' if len(unbounded) > 1 else ''}); not scanned"
        )
    return {id(info) for info in unbounded}


def _report_gguf(report: "_FileReport", name: str, data: bytes) -> None:
    """Report a member that is a GGUF model, as one named `.gguf` is.

    llama.cpp opens a model by its header whatever its name, and no reader here opens GGUF
    inside an archive; the member is still read as a stream after, since its bytes may also
    be a pickle.
    """
    if data.startswith(_GGUF_MAGIC):
        report.unscanned(
            f"{report.container} member is a GGUF model, a format this scanner does not open "
            f"inside an archive ({name}); not scanned"
        )


def _starts_as_model(head: bytes) -> bool:
    """Whether `head` starts as an NPY array or a pickle stream a loader reads whatever its name."""
    return head.startswith((NPY_MAGIC, *_PROTOCOL_HEADERS))


def _decompresses_to_data(data: bytes, budget: _OpcodeBudget) -> bool:
    """Whether a compressed member's first decompressed block already shows it holds no model.

    Judged as a peeked member's first block is, so a large compressed data file is not
    decompressed whole, nor counted against the archive's decompression bound; its
    opcodes are paid from the archive's opcode `budget` instead.
    """
    probe = inflate(io.BytesIO(data), data, limit=_PEEK_HEAD_BYTES, input_limit=len(data))
    if probe is None or probe.data is None:
        return False
    if _starts_as_model(probe.data) or _nested_archive(probe.data, _Member.SNIFFED):
        return False
    return _loose_head(probe.data, cut=probe.cut, budget=budget) is _LooseHead.QUIET


def _starts_as_archive(data: bytes) -> bool:
    return data.startswith(_ZIP_MAGIC) or _has_ustar_magic(data) or _opens_as_tar(data)


class _LooseHead(Enum):
    """What a loose file of no known format is read as, by its first bytes."""

    QUIET = "quiet"
    """Left alone: no pickle stream, archive, GGUF model or undecoded compression."""

    STREAM = "stream"
    """A pickle stream, as it is or once joblib decompresses it."""

    OPAQUE = "opaque"
    """An archive, a GGUF model, or compression this scanner cannot decompress."""


def _loose_head(head: bytes, *, cut: bool, budget: _OpcodeBudget | None = None) -> _LooseHead:
    """Judge what a loose file of no known format that opens with `head` is read as.

    As `_read_head` reads one: a zip or a tar as an archive, zstd as unread, a stream joblib
    decompresses by what its first block decompresses to, and the rest as a pickle stream.
    `cut` says the file goes on past `head`; a stream still parsing as a pickle there counts.
    Its opcodes are paid from an archive's `budget`, since a decompressed block costs no
    input bytes; one that runs out leaves the stream to be read on, where that is reported.
    A GGUF model that is no pickle stream is opaque, since inside an archive nothing reads it.
    """
    if _starts_as_archive(head) or codec_first(head[:_MAGIC_SNIFF_BYTES]) == "zstd":
        # A tar's first header may also be a pickle stream `pickle.load` runs.
        scan = _scan_opcodes(head, budget, as_pickle=_AsPickle.SNIFFED, cut=cut)
        return _LooseHead.STREAM if _names_a_dotted_callable(scan.refs) else _LooseHead.OPAQUE
    stream, stream_cut = head, cut
    if compressed(head):
        inflated = inflate(io.BytesIO(head), head, limit=_PEEK_HEAD_BYTES, input_limit=len(head))
        if inflated is not None:
            if inflated.data is None or _starts_as_archive(inflated.data):
                return _LooseHead.OPAQUE
            stream, stream_cut = inflated.data, cut or inflated.cut
    scan = _scan_opcodes(stream, budget, as_pickle=_AsPickle.SNIFFED, cut=stream_cut)
    if scan.end is ParseEnd.OVER_BUDGET:
        return _LooseHead.STREAM
    if _bin_verdict(stream, scan, cut=stream_cut) is False:
        return _LooseHead.OPAQUE if stream.startswith(_GGUF_MAGIC) else _LooseHead.QUIET
    return _LooseHead.STREAM


def _judged_by_content(name: str) -> bool:
    """Whether a loose file named `name` is read by its first bytes, here or by the Keras rule."""
    base = _extracted_name(name)
    if base.endswith(_ZSTD_SUFFIXES):
        return _zstd_may_hold_a_model(base)
    return _suffix(base) in _HEAD_JUDGED_MEMBER_SUFFIXES


def _reads_on(names: Iterable[str], reading: _LooseHead) -> bool:
    """Whether a member known by `names`, whose head reads as `reading`, is read in full."""
    return reading is not _LooseHead.QUIET and any(_judged_by_content(name) for name in names)


def _peeked_as_model(
    names: Iterable[str], head: bytes, *, cut: bool, budget: _OpcodeBudget | None = None
) -> bool:
    """Whether a member not named as a model, known by `names`, is read for its first bytes.

    An NPY array, a `PROTO` stream or a zip or a tar, which a person unpacks in turn, is read
    whatever the name. A member named as a loose file judged by its content (no suffix, a
    codec or an HDF5 suffix) is read when such a file would be: once extracted, a loader opens
    it the same way.
    """
    if _starts_as_model(head) or _starts_as_archive(head):
        return True
    names = tuple(names)
    return any(_judged_by_content(name) for name in names) and _reads_on(
        names, _loose_head(head, cut=cut, budget=budget)
    )


def _tar_member_kind(name: str) -> "_Member":
    """How a chosen tar member's bytes are judged: as a pickle only when named as one."""
    if _model_named(name) and _member_suffix(name) not in _SNIFFED_SUFFIXES:
        return _Member.PICKLE
    return _Member.SNIFFED


def _report_unpeeked(report: "_FileReport", unpeeked: int, container: str) -> None:
    if unpeeked:
        report.unscanned(
            f"{container} holds {unpeeked} member(s) not named as models whose first "
            f"bytes were not read, past the {_PEEK_MAX_MEMBERS} members or {_PEEK_MAX_BYTES} "
            "bytes read to find arrays and pickles by their first bytes; not scanned"
        )


class _Peeks:
    """The members peeked at so far in one archive, against the count and byte bounds."""

    def __init__(self) -> None:
        self.count = self.read = self.past = 0

    def admit(self, cost: int) -> bool:
        """Whether a peek costing `cost` bytes fits; one that does not is counted as past."""
        if self.count >= _PEEK_MAX_MEMBERS or self.read + cost > _PEEK_MAX_BYTES:
            self.past += 1
            return False
        self.count += 1
        self.read += cost
        return True


class _StreamedHeads:
    """What the first bytes of a streamed tar's members showed, for the links read after them.

    A member named as a loose file judged by its content counts against `peeks`, shared with
    the archive the tar is nested in, if any, which the scan reports when exceeded. Any other
    member's first block is judged too, for a link that may name it, within its own byte
    bound; past it, the member is `unjudged`.
    """

    def __init__(self, peeks: _Peeks) -> None:
        self.peeks = peeks
        self.heads = _Peeks()
        self.loose: dict[int, _LooseHead] = {}
        self.unjudged: set[int] = set()

    def link_reads_on(self, name: str, target: tarfile.TarInfo) -> bool:
        """Whether a link named `name` opens `target` as a member read on that was not read."""
        if target.offset in self.unjudged:
            return True
        return _reads_on((name,), self.loose.get(target.offset, _LooseHead.QUIET))


def _report_streamed_links(
    report: "_FileReport", listing: TarListing, heads: _StreamedHeads
) -> None:
    """Name each link of a streamed tar that a loader would open as a model it cannot read back.

    The link is named so that its loose file would be judged by content, and a member it
    opens started as such a file is read on but was not read under its own name, readers
    open it as different members, or readers telling case apart find nothing for it.
    """
    for index, entry in enumerate(listing.members):
        if not (entry.islnk() or entry.issym()) or _model_named(entry.name):
            continue
        if not _judged_by_content(entry.name):
            continue
        opened = listing.opened(index)
        if (
            opened.unknown
            or opened.dangling
            or any(
                heads.link_reads_on(entry.name, target)
                for target in opened.members
                if holds_file_data(target)
            )
        ):
            report.unscanned(
                "tar member is a link a compressed tar is not read back for "
                f"({entry.name}); not scanned"
            )


@dataclass(frozen=True, slots=True)
class _TarPick:
    """A tar member to read, as the member whose bytes it opens as; None when not known."""

    index: int
    target: tarfile.TarInfo | None


def _peek_tar_members(
    archive: tarfile.TarFile, listing: TarListing, budget: _OpcodeBudget, peeks: _Peeks
) -> tuple[list[_TarPick], int]:
    """Pick the members of a seekable tar not named as models or archives read for their start.

    A link is judged under its own name by the bytes of each member a reader opens for it,
    and picked unopened when readers open it as different bytes or readers telling case apart
    find nothing for it. Only a member named as a loose file judged by its content counts
    against the peek bounds, `peeks`; any other is peeked for an NPY, `PROTO`, zip or tar
    start alone. Returns the picks and the members left unpeeked.
    """
    before = peeks.past
    picked: list[_TarPick] = []
    for index, entry in enumerate(listing.members):
        if not holds_file_data(entry) or _model_named(entry.name) or _archive_named(entry.name):
            continue
        judged = _judged_by_content(entry.name)
        opened = listing.opened(index)
        if (opened.unknown or opened.dangling) and judged:
            picked.append(_TarPick(index, None))
        picked.extend(
            _TarPick(index, target)
            for target in opened.members
            if holds_file_data(target) and _peeks_tar_member(archive, entry, target, peeks, budget)
        )
    return picked, peeks.past - before


def _peeks_tar_member(
    archive: tarfile.TarFile,
    entry: tarfile.TarInfo,
    target: tarfile.TarInfo,
    peeks: _Peeks,
    budget: _OpcodeBudget,
) -> bool:
    """Whether a member `entry`, opening as `target`, is read for its first bytes.

    A sparse member judged by its content is read whatever it starts with, since readers
    may unpack it to different bytes; one that cannot be read is read, so that is reported.
    """
    judged = _judged_by_content(entry.name)
    if judged and stored_sparse(target):
        return True
    size = _PEEK_HEAD_BYTES if judged else _MAGIC_SNIFF_BYTES
    if judged and not peeks.admit(min(target.size, size)):
        return False
    try:
        handle = archive.extractfile(target)
        head = b"" if handle is None else handle.read(size)
    except (KeyError, tarfile.TarError, OSError, EOFError):
        return True
    return _peeked_as_model((entry.name,), head, cut=target.size > len(head), budget=budget)


def _opened_picks(listing: TarListing, indices: Iterable[int]) -> Iterator[_TarPick]:
    """Pick each member a reader may open for each of `indices`, and it unopened if not known.

    One that readers telling case apart find nothing for is also picked unopened, since an
    unpacked copy may open a file outside the archive for it. A directory it opens holds no
    file a loader reads; its members are read under their own names.
    """
    for index in indices:
        opened = listing.opened(index)
        yield from (_TarPick(index, target) for target in opened.members if not target.isdir())
        if opened.unknown or opened.dangling:
            yield _TarPick(index, None)


def _zip_member_kind(
    info: zipfile.ZipInfo, names: frozenset[str], *, every_member: bool
) -> "_Member":
    """How a chosen zip member's bytes are judged, by every name it may be read under.

    A storage only when every reader sees one: a reader that shows the member as `data.pkl`
    unpickles it.
    """
    member_names = _restored_names(info)
    if all(_is_raw_storage(name, names) for name in member_names):
        return _Member.STORAGE
    modelled = [name for name in member_names if _model_named(name)]
    if not every_member and all(_member_suffix(name) in _SNIFFED_SUFFIXES for name in modelled):
        return _Member.SNIFFED
    return _Member.PICKLE


def _is_raw_storage(name: str, names: frozenset[str]) -> bool:
    """Whether `name` is a tensor storage beside the `data.pkl` that `torch.load` unpickles."""
    match = _TORCH_STORAGE.fullmatch(name)
    return match is not None and f"{match['prefix']}/data.pkl" in names


def _holds_a_pickle(head: bytes, scan: _OpcodeScan, *, cut: bool) -> bool:
    """Whether a tensor storage's bytes are a pickle rather than values that parse as opcodes.

    A pickle imports a callable with a real dotted name, or says it is one in its header
    and hides the operands of an import or was still parsing where the read was cut.
    Tensor values can parse as an import with hidden operands, but `torch.load` never
    unpickles a storage, so without a header that is not taken as evidence of a pickle.
    """
    if _names_a_dotted_callable(scan.refs):
        return True
    if not head.startswith(_PICKLE_HEADERS):
        return False
    return _unproven_pickle(scan) or (cut and scan.end is ParseEnd.RAN_OUT)


class _Pt2Member(Enum):
    """What `torch.export.load` does with a `.pt2` member, by one of its names."""

    READ = "read"
    """Unpickled, or not proven to be copied as raw bytes or read as text, so read as a pickle."""

    SKIPPED = "skipped"
    """Read as text or JSON, or copied into a tensor as raw bytes, and never unpickled."""

    FOREIGN = "foreign"
    """Code compiled for, or a program of, a runtime this scanner cannot judge."""


def _runs_elsewhere(name: str) -> bool:
    """Whether the zip member named `name` holds code for another runtime; see `_FOREIGN_CODE`."""
    _, slash, rel = name.partition("/")
    return bool(slash) and rel.startswith(_FOREIGN_CODE) and not rel.endswith("/")


@dataclass(slots=True, frozen=True)
class _Pt2Layout:
    """The archive roots of a `.pt2` and the payload records its configs name."""

    roots: frozenset[str]
    pickled: frozenset[str]
    """The folded record names of the payloads a config marks `use_pickle`."""
    raw: frozenset[str]
    """The exact record names of the payloads a config marks not `use_pickle`."""

    def judged(self, name: str) -> _Pt2Member:
        """Say what torch does with the member named `name`; see `_PT2_TEXT_RECORDS`."""
        if _runs_elsewhere(name):
            return _Pt2Member.FOREIGN
        root, slash, rel = name.partition("/")
        if slash and root in self.roots:
            return self._under_root(name, rel)
        # The older layout reads its version and graph as text and its extra files as text;
        # its state, constants and inputs are unpickled whether named `.pt` or `.json`.
        skipped = name in _PT2_LEGACY_TEXT or name.startswith(_PT2_LEGACY_EXTRA)
        return _Pt2Member.SKIPPED if skipped else _Pt2Member.READ

    def _under_root(self, name: str, rel: str) -> _Pt2Member:
        """Say what torch does with the member `name`, at `rel` under an archive root."""
        base = folded(rel.rpartition("/")[2])
        # A config may mark any record pickled, a text record or a `.json` one included.
        if folded(name) in self.pickled or base.startswith(_PT2_PICKLED_OBJECTS):
            return _Pt2Member.READ
        if rel.startswith(_PT2_PAYLOADS):
            if base.endswith(_PT2_PAYLOAD_CONFIG):
                return _Pt2Member.SKIPPED
            raw = name in self.raw and not base.endswith(_TORCH_LOADED_SUFFIX)
            return _Pt2Member.SKIPPED if raw else _Pt2Member.READ
        if rel in _PT2_TEXT_RECORDS or rel.endswith(_JSON_SUFFIX):
            return _Pt2Member.SKIPPED
        if rel.startswith(_PT2_EXTRA):
            loaded = folded(rel).endswith(_TORCH_LOADED_SUFFIX)
            return _Pt2Member.READ if loaded else _Pt2Member.SKIPPED
        return _Pt2Member.READ


def _pt2_roots(archive: zipfile.ZipFile, members: Iterable[zipfile.ZipInfo]) -> frozenset[str]:
    """Return each top-level directory whose `archive_format` record says it is a `.pt2` root."""
    roots: set[str] = set()
    for info in members:
        candidates = {
            root
            for root, slash, rel in (name.partition("/") for name in _restored_names(info))
            if slash and rel == _PT2_ARCHIVE_RECORD
        }
        if (
            candidates
            and _zip_member_head(archive, info, len(_PT2_ARCHIVE_MARK) + 1) == _PT2_ARCHIVE_MARK
        ):
            roots.update(candidates)
    return frozenset(roots)


def _may_be_torch_export(members: Iterable[zipfile.ZipInfo]) -> bool:
    """Whether a member has the name of the record or the graph a `torch.export` archive holds.

    The name alone decides, in any case and whatever the record says, for an archive whose own
    name does not say what it is.
    """
    return any(
        folded(name) == _PT2_LEGACY_GRAPH or folded(name).partition("/")[2] == _PT2_ARCHIVE_RECORD
        for info in members
        for name in _restored_names(info)
    )


def _payload_config_directory(name: str, roots: frozenset[str]) -> str | None:
    """Return the payload directory, with its root, a member named as a payload config is in.

    A config may sit at any depth, since a model name may hold slashes, while the path
    names it lists stay relative to the payload directory.
    """
    root, slash, rel = name.partition("/")
    if not slash or root not in roots or not folded(rel).endswith(_PT2_PAYLOAD_CONFIG):
        return None
    directory = next((each for each in _PT2_PAYLOADS if rel.startswith(each)), None)
    return None if directory is None else f"{root}/{directory}"


def _config_bytes(
    handle: IO[bytes], archive: zipfile.ZipFile, info: zipfile.ZipInfo
) -> bytes | None:
    """Return a payload config's bytes, or None when they cannot be read as every reader reads them.

    Only a stored or deflated member within the member bound, whose zip readers agree on it,
    is opened.
    """
    if info.compress_type not in _ZIP_OPENED_METHODS or info.file_size > _MEMBER_MAX_BYTES:
        return None
    if member_disagreement(handle, info) or decoded_disagreement(handle, info):
        return None
    try:
        with archive.open(info) as member:
            data = member.read(_MEMBER_MAX_BYTES + 1)
    except _ZIP_ERRORS:
        return None
    return data if len(data) <= _MEMBER_MAX_BYTES else None


_DATA_PICKLE = "data.pkl"
_DEFAULT_BYTEORDER = "little"
"""The order `torch.load` reads a checkpoint without a `byteorder` record in, by default."""
_BYTEORDERS = frozenset({b"little", b"big"})
_BYTEORDER_MAX_BYTES = 16


def _loads_as_checkpoint(
    report: "_FileReport", names: frozenset[str], *, torch_refuses: bool
) -> bool:
    """Whether `torch.load` opens the zip as a checkpoint, reading the records its pickle names.

    It does so for a file whose first bytes are a zip's, when its zip reader finds the
    directory; a `.pt2` and a `torch.package` have loaders of their own.
    """
    return (
        report.magic.startswith(_ZIP_MAGIC)
        and not report.plain_zip
        and not torch_refuses
        and file_suffix(report.path.name).lower() != _PT2_SUFFIX
        and not holds_package(names)
    )


@dataclass(slots=True)
class _ArchiveRecords:
    """The records of one torch zip checkpoint, found as torch's zip reader finds them.

    That reader matches a name without regard to case, so a record counts only when exactly
    one member answers to its name, under every name each member may be read under.
    """

    handle: IO[bytes]
    archive: zipfile.ZipFile
    members: list[zipfile.ZipInfo]
    opened: frozenset[int]
    """The ids of the members this rule opens: none whose local header another shares."""

    budget: _OpcodeBudget
    named: dict[str, list[zipfile.ZipInfo]] | None = None
    """Each folded name, with the members answering to it; listed on the first lookup."""

    def checkpoint(self, info: zipfile.ZipInfo) -> "_CheckpointRecords | None":
        """Return the records a `<root>/data.pkl` member reads, or None for any other member."""
        names = set(_restored_names(info))
        if len(names) != 1:
            return None
        root, _, rest = names.pop().partition("/")
        return _CheckpointRecords(self, root) if root and rest == _DATA_PICKLE else None

    def answering(self, name: str) -> list[zipfile.ZipInfo]:
        """Return every member answering to `name` under any reading of its own name."""
        if self.named is None:
            self.named = {}
            for info in self.members:
                for each in {folded(member) for member in _restored_names(info)}:
                    self.named.setdefault(each, []).append(info)
        return self.named.get(folded(name), [])

    def read(self, info: zipfile.ZipInfo) -> bytes | None:
        """Return a member's bytes when this rule opens it and every reader reads them alike."""
        if id(info) not in self.opened:
            return None
        return _config_bytes(self.handle, self.archive, info)


@dataclass(slots=True)
class _CheckpointRecords:
    """The records the `data.pkl` under one root names, read as `torch.load` reads them."""

    records: _ArchiveRecords
    root: str
    order: str | None = None
    ordered: bool = False
    found: dict[str, zipfile.ZipInfo | None] = field(default_factory=dict)
    """The one member answering to each storage key looked up, or None when not exactly one."""

    records_read: dict[tuple[str, int], bytes | None] = field(default_factory=dict)
    """Each storage record read, or refused, by its key and the length it was read at."""

    def byteorder(self) -> str | None:
        """Return the order the `byteorder` record names, little without one; None when unread."""
        if not self.ordered:
            self.ordered = True
            self.order = self._read_order()
        return self.order

    def _read_order(self) -> str | None:
        """Read the `byteorder` record, which `torch.load` requires to be `little` or `big`."""
        found = self.records.answering(f"{self.root}/byteorder")
        if not found:
            return _DEFAULT_BYTEORDER
        if len(found) > 1 or found[0].file_size > _BYTEORDER_MAX_BYTES:
            return None
        data = self.records.read(found[0])
        return data.decode() if data in _BYTEORDERS else None

    def record(self, key: str, nbytes: int) -> bytes | None:
        """Return the storage record `data/<key>`, when it is stored uncompressed and `nbytes` long.

        torch maps a stored record's bytes as they lie in the file, so a compressed one may be
        read as its compressed bytes.
        """
        if (key, nbytes) not in self.records_read:
            self.records_read[key, nbytes] = self._read_record(key, nbytes)
        return self.records_read[key, nbytes]

    def _read_record(self, key: str, nbytes: int) -> bytes | None:
        info = self._member(key)
        if info is None or info.compress_type != zipfile.ZIP_STORED or info.file_size != nbytes:
            return None
        data = self.records.read(info)
        return data if data is not None and len(data) == nbytes else None

    def start(self, key: str) -> int | None:
        """Return where the bytes of the record torch finds for `key` begin in the file.

        With `mmap=True` torch lays the storage over the file from there, whatever the record
        holds; None when not exactly one member answers or its local header is unread.
        """
        info = self._member(key)
        return None if info is None else data_start(self.records.handle, info)

    def _member(self, key: str) -> zipfile.ZipInfo | None:
        """Return the one member answering to `data/<key>`, or None when not exactly one does."""
        if key not in self.found:
            found = self.records.answering(f"{self.root}/data/{key}")
            self.found[key] = found[0] if len(found) == 1 else None
        return self.found[key]

    def spend(self, elements: int) -> bool:
        """Charge `elements` read numbers to the archive's opcode budget, when it covers them."""
        budget = self.records.budget
        if budget.spent + elements > budget.limit:
            return False
        budget.spent += elements
        return True


def _payload_entries(data: bytes) -> list[tuple[str, bool]] | None:
    """Return each path name a payload config lists, with its `use_pickle`; None if malformed."""
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    config = document.get("config") if isinstance(document, dict) else None
    if not isinstance(config, dict):
        return None
    entries: list[tuple[str, bool]] = []
    for entry in config.values():
        if not isinstance(entry, dict):
            return None
        path_name, use_pickle = entry.get("path_name"), entry.get("use_pickle")
        if not isinstance(path_name, str) or not isinstance(use_pickle, bool):
            return None
        entries.append((path_name, use_pickle))
    return entries


def _payload_record(directory: str, path_name: str) -> str:
    """Return the record torch reads for `path_name` in `directory`, a payload dir with its root.

    Joined as torch joins it, unnormalised: an absolute path name replaces the directory and
    keeps the root, and `..` stays in the name.
    """
    root, _, payloads = directory.partition("/")
    return f"{root}/{posixpath.join(payloads, path_name)}"


def _pt2_layout(
    report: "_FileReport",
    handle: IO[bytes],
    archive: zipfile.ZipFile,
    members: list[zipfile.ZipInfo],
) -> _Pt2Layout:
    """Read a `.pt2`'s roots and payload configs, reporting each config that cannot be read.

    A config that cannot be read proves no payload raw, so every payload it would list is read.
    """
    roots = _pt2_roots(archive, members)
    pickled: set[str] = set()
    raw: set[str] = set()
    for info in members:
        directories = {
            directory
            for name in _restored_names(info)
            if (directory := _payload_config_directory(name, roots)) is not None
        }
        if not directories:
            continue
        if not _paid_for(report, info, set()):
            continue
        data = _config_bytes(handle, archive, info)
        if data is None:
            report.charge(DECODE_OVERRUN_BYTES)
        entries = None if data is None else _payload_entries(data)
        if entries is None:
            report.unscanned(
                f"pt2 payload config cannot be read ({info.orig_filename}); not scanned"
            )
            continue
        for directory in directories:
            for path_name, use_pickle in entries:
                record = _payload_record(directory, path_name)
                # torch picks the loader of a custom or opaque object by its path name alone.
                if use_pickle or path_name.startswith(_PT2_PICKLED_OBJECTS):
                    pickled.add(folded(record))
                else:
                    raw.add(record)
    return _Pt2Layout(roots, frozenset(pickled), frozenset(raw))


def _torch_unpickled(  # noqa: PLR0913 — the archive, its members and what was paid
    report: "_FileReport",
    handle: IO[bytes],
    archive: zipfile.ZipFile,
    members: list[zipfile.ZipInfo],
    chosen: list[zipfile.ZipInfo],
    *,
    paid: set[int],
) -> list[zipfile.ZipInfo]:
    """Return the `chosen` members torch may unpickle under any of their names.

    Code for another runtime is reported once, in any zip, naming its first member, and is
    never read. A `.pt2` keeps only the members its layout does not prove raw or text.
    """
    foreign = next(
        (
            info.orig_filename
            for info in members
            if any(_runs_elsewhere(name) for name in _restored_names(info))
        ),
        None,
    )
    if foreign is not None:
        report.unscanned(
            f"pt2 archive holds code compiled for another runtime ({foreign}); not scanned"
        )
    if report.suffix != _PT2_SUFFIX:
        if _may_be_torch_export(members):
            _report_unchecked_graph(report, handle, archive, members, paid=paid)
        return [
            info
            for info in chosen
            if not all(_runs_elsewhere(name) for name in _restored_names(info))
        ]
    layout = _pt2_layout(report, handle, archive, members)
    _report_unchecked_graph(report, handle, archive, members, paid=paid, laid_out=layout.roots)
    return [
        info
        for info in chosen
        if any(layout.judged(name) is _Pt2Member.READ for name in _restored_names(info))
    ]


def _report_unchecked_graph(  # noqa: PLR0913 — the archive, its members and what was paid
    report: "_FileReport",
    handle: IO[bytes],
    archive: zipfile.ZipFile,
    members: list[zipfile.ZipInfo],
    *,
    paid: set[int],
    laid_out: frozenset[str] = frozenset(),
) -> None:
    """Report a `torch.export` archive whose JSON may hold a symbolic expression.

    Nothing here checks what such an expression says, so the file is not cleared. Every member
    named as JSON in any case is searched, with the NULs of a wider encoding dropped, up to a
    bound for the archive. `laid_out` holds the roots whose unreadable payload configs
    `_pt2_layout` reported.
    """
    left = _MAX_PICKLE_BYTES
    for info in members:
        names = _restored_names(info)
        if not any(folded(name).endswith(_JSON_SUFFIX) for name in names):
            continue
        left -= min(info.file_size, _MEMBER_MAX_BYTES + 1)
        if left < 0:
            report.unscanned(
                f"pt2 archive holds more than {_MAX_PICKLE_BYTES} bytes of JSON; "
                f"{info.orig_filename} and the JSON after it not scanned"
            )
            return
        if not _paid_for(report, info, paid):
            return
        data = _config_bytes(handle, archive, info)
        if data is None:
            report.charge(DECODE_OVERRUN_BYTES)
            if all(_payload_config_directory(name, laid_out) is None for name in names):
                report.unscanned(f"pt2 graph cannot be read ({info.orig_filename}); not scanned")
                return
        elif _PT2_EXPRESSION.search(data.replace(b"\x00", b"")):
            report.unscanned(
                f"pt2 graph holds symbolic expressions, which are not checked "
                f"({info.orig_filename}); not scanned"
            )
            return


def _paid_for(report: "_FileReport", info: zipfile.ZipInfo, paid: set[int]) -> bool:
    """Pay for a compressed zip member before its first decoding; False when it cannot be.

    A member whose offset is in `paid` is paid for already; any other costs its declared size,
    which no later decoding of it passes, and is added to `paid`.
    """
    if info.compress_type == zipfile.ZIP_STORED or info.header_offset in paid:
        return True
    cost = min(info.file_size, _MEMBER_MAX_BYTES + 1)
    if not report.afford(cost, f"{info.orig_filename} and the members after it"):
        return False
    paid.add(info.header_offset)
    return True


def _buffered(raw: BinaryIO) -> BinaryIO:
    """Buffer a file opened unbuffered; bytes already in memory are read as they are."""
    return io.BufferedReader(raw) if isinstance(raw, io.FileIO) else raw


@dataclass(slots=True)
class _Bounds:
    """The listing, member and peek bounds one archive shares with the archives nested in it."""

    entries: int = 0
    """Entries listed so far by the archive and the archives nested in it."""

    members: int = 0
    """Members they chose to read so far."""

    peeks: _Peeks = field(default_factory=_Peeks)


@dataclass(slots=True)
class _Allowance:
    """Decompressed bytes the archives nested in one file may still take, each counted once.

    Set when the file's first nested archive is opened, from its size on disk, as a
    compressed tar's own bound is; the reads of the file's own members are bounded per member.
    A zip member is paid for before its first decoding, by the bytes the walk inflated or
    else by its declared size, which its later decodings cannot pass; a compressed tar by
    its header walk, which the member pass repeats; a codec stream by what it inflates.
    """

    total: int = 0
    left: int | None = None
    reported: bool = False


@dataclass(slots=True)
class _FileReport:
    """What reading one file established, gathered before anything about it is reported.

    Gathered rather than yielded as found, so the file gets one finding naming every
    callable it imports, and a member that raises part-way cannot discard the callables
    the members before it already showed.

    An archive read from a member of the file's archive has a report of its own, which
    gathers into the file's and spends the bounds and the budget of the archive it is in;
    see `nested`.
    """

    path: Path
    ctx: RuleContext
    imports: set[tuple[str, tuple[str, ...]]] = field(default_factory=set)
    """Each non-allowlisted callable, with the path of archive members it was found in."""

    unread: list[Finding] = field(default_factory=list)

    container: str = "zip"
    """The kind of archive the members named in a reason belong to."""

    head_only: bool = False
    """Whether the file's name says nothing of its format, so it is read only for what its
    first bytes show, and an archive it turns out to be is read as a person's archive."""

    compressed_tar: bool = False
    """Whether the file is named as a compressed tar, which a person extracts with `tar`."""

    magic: bytes = b""
    """The first bytes of the file, as the read that judged it saw them."""

    listed: bool = False
    """Whether the file's head is a pickle with no PROTO opcode that imports a callable.

    The inventory lists such a file as a pickle, and this rule read it as one: one whose
    opcodes it judges as data is examined and found to hold nothing a load runs.
    """

    keras: bool = False
    """Whether the file is a `.keras` archive, whose members are read as a plain zip's are and
    whose `model.weights.npz` is opened."""

    member: str | None = None
    """The member of the outer archive this archive was read from; None for a file on disk."""

    outer: str = ""
    """The kind of archive `member` belongs to."""

    data: bytes | None = None
    """The bytes of an archive read from `member`."""

    outer_budget: _OpcodeBudget | None = None
    """The opcode budget of the archive `member` belongs to, which this archive spends."""

    opened: bool = False
    """Whether a reading listed this archive's members."""

    unopened: bool = False
    """Whether the file could not be opened and was reported so, all of it unread."""

    tar_listed: bool = False
    """Whether the file's first bytes are a tar, compressed or not, whose members were listed."""

    zip_behind: bool = False
    """Whether an end record was found behind bytes that are no zip, and what it ends was
    looked into."""

    bounds: _Bounds = field(default_factory=_Bounds)
    allowance: _Allowance = field(default_factory=_Allowance)

    @property
    def suffix(self) -> str:
        """The suffix of the file's name, or of the member's it was read from, lower-cased."""
        if self.member is None:
            return file_suffix(self.path.name).lower()
        return _member_suffix(self.member)

    @property
    def file_name(self) -> str:
        """The file's name, or the name the member it was read from is extracted as, folded."""
        return self.path.name.lower() if self.member is None else _extracted_name(self.member)

    @property
    def headed(self) -> bool:
        """Whether the file opens with the PROTO opcode of a pickle of protocol 2 to 5.

        The inventory counts such a file as a pickle, and this rule judges it as one: a file
        every unpickler refuses is examined and found to hold nothing a load runs.
        """
        return self.magic.startswith(_PICKLE_HEADERS)

    @property
    def counted(self) -> bool:
        """Whether the inventory lists the file as a pickle, whatever this rule's reading said."""
        return self.headed or self.listed

    @property
    def numpy(self) -> bool:
        """Whether the file is named as a NumPy array file, which `np.load` reads."""
        return self.suffix in _NUMPY_SUFFIXES

    @property
    def tar_named(self) -> bool:
        """Whether the file is named as a tar, which a legacy `torch.save` writes, or as nothing."""
        return self.head_only or self.compressed_tar or self.suffix == _TAR_SUFFIX

    @property
    def plain_zip(self) -> bool:
        """Whether the file is a zip whose members are loaded by their names or first bytes.

        A `.zip` or an unnamed file a person extracts, or a `.keras` archive, whose other
        members a by-content loader may be pointed at.
        """
        return self.keras or self.head_only or self.suffix == _PLAIN_ZIP_SUFFIX

    @property
    def unpacked(self) -> bool:
        """Whether the file is named as an archive, which a person unpacks with a `tar` command."""
        return not self.head_only and not self.keras and (self.tar_named or self.plain_zip)

    def found(self, refs: Iterable[str], member: str | None = None) -> None:
        """Keep the callables one stream imports, with the member it was read from."""
        where = tuple(name for name in (self.member, member) if name is not None)
        self.imports.update((ref, where) for ref in refs)

    def unproven(self, reasons: Iterable[str], member: str | None = None) -> None:
        """Keep each state a stream applies that could not be proven safe, as unscanned."""
        for reason in reasons:
            where = "pickle" if member is None else f"{self.container} member"
            named = "" if member is None else f" ({member})"
            self.unscanned(f"{where} {reason}{named}{_UNPROVEN_SUFFIX}", _UNPROVEN_RATIONALE)

    def unscanned(self, summary: str, rationale: str = _UNPARSED_RATIONALE) -> None:
        """Keep an inconclusive finding, and name the file as an unread component.

        A reason given inside a nested archive first names the member it was read from.
        """
        if self.member is not None:
            summary = (
                f"{self.outer} member {_spelled_part(self.member)}{_NESTED_SEPARATOR}{summary}"
            )
        self.ctx.shortfall(unread_component(_RULE_ID, self.path, summary))
        self.unread.append(
            Finding(
                rule_id=_RULE_ID,
                severity=Severity.LOW,
                title=_UNSCANNED_TITLE,
                taxonomy=(
                    OWASP_LLM03_2025,
                    OWASP_LLM04_2026,
                ),
                target_ref=str(self.path),
                evidence=Evidence(summary=summary, detail=f"file={self.path.name}"),
                verdict=unscanned_verdict(rationale),
            )
        )

    def raw(self) -> BinaryIO:
        """Open the file unbuffered, or the bytes of an archive read from a member."""
        return open_regular(self.path) if self.data is None else io.BytesIO(self.data)

    def size_of(self, handle: IO[bytes]) -> int:
        """Return the size of what `handle`, opened by `raw`, reads."""
        return os.fstat(handle.fileno()).st_size if self.data is None else len(self.data)

    def head(self, size: int) -> tuple[bytes, bool] | None:
        """Return the first `size` bytes and whether more follow, as `read_bytes_bounded` does."""
        if self.data is None:
            return read_bytes_bounded(self.path, size)
        return self.data[:size], len(self.data) > size

    def head_and_end(self) -> tuple[bytes, bool, bool] | None:
        """Return the first bytes, whether more follow and whether a zip end record ends them."""
        if self.data is None:
            return _head_and_end(self.path)
        head = self.data[:_BIN_PROBE_BYTES]
        return head, len(self.data) > len(head), holds_end_record(io.BytesIO(self.data))

    def is_zip(self) -> bool:
        """Whether `zipfile` finds a zip in the file, wherever its zip data starts."""
        if self.data is None:
            return _is_zip(self.path)
        return zipfile.is_zipfile(io.BytesIO(self.data))

    def torch_finds_directory(self) -> bool:
        """Whether torch's zip reader finds the central directory `zipfile` finds."""
        if self.data is None:
            return _torch_finds_directory(self.path)
        return torch_finds_directory(io.BytesIO(self.data))

    def blank(self) -> bool:
        """Whether the file is empty or a few zero blocks, from which nothing unpacks."""
        if self.data is None:
            return _blank(self.path)
        return len(self.data) <= _BLANK_MAX_BYTES and self.data.count(0) == len(self.data)

    def opcode_budget(self, size: int) -> _OpcodeBudget:
        """Return the budget an archive of `size` bytes is read with; the outer's, if nested."""
        if self.outer_budget is not None:
            return self.outer_budget
        return _OpcodeBudget(_ARCHIVE_OPCODE_FLOOR + size)

    def restart_bounds(self) -> None:
        """Start one reading's bounds afresh; a nested archive keeps those of its outer archive."""
        if self.member is None:
            self.bounds = _Bounds()

    def entries_left(self) -> int:
        """Return the entries an archive may still list, with those nested in it or around it."""
        return max(0, _ARCHIVE_MAX_ENTRIES - self.bounds.entries)

    def members_left(self) -> int:
        """Return the members an archive may still read, counted as `entries_left` counts."""
        return max(0, _ARCHIVE_MAX_MEMBERS - self.bounds.members)

    def room(self, wanted: int) -> int:
        """Return how many of `wanted` decompressed bytes a read may take; all, when not nested."""
        left = self.allowance.left
        return wanted if self.member is None or left is None else min(wanted, left)

    def charge(self, spent: int) -> None:
        """Spend decompressed bytes a read inside a nested archive took from the allowance."""
        if self.member is not None and self.allowance.left is not None:
            self.allowance.left = max(0, self.allowance.left - spent)

    def afford(self, cost: int, what: str) -> bool:
        """Spend `cost` bytes a read is about to decompress, or report `what` unread past them."""
        if self.room(cost) >= cost:
            self.charge(cost)
            return True
        self.overdrawn(what)
        return False

    def overdrawn(self, what: str) -> None:
        """Report, once per file, that `what` was not read, the nested archives' allowance spent."""
        self.allowance.left = 0
        if self.allowance.reported:
            return
        self.allowance.reported = True
        self.unscanned(
            f"archives nested in this file decompress to more than {self.allowance.total} "
            f"bytes, the bound for one file; {what} not scanned"
        )

    def nested(self, name: str, data: bytes, budget: _OpcodeBudget) -> "_FileReport":
        """Return the report of the archive the member `name` holds as `data`, read with `budget`.

        Its own name says how it is read, as a file so named is read; what it finds is the
        file's, and it spends the bounds of the archive it is in.
        """
        if self.allowance.left is None:
            try:
                size = self.path.stat().st_size
            except OSError:
                size = 0
            total = max(_NESTED_MIN_BYTES, _COMPRESSED_TAR_MAX_RATIO * size)
            self.allowance.total = self.allowance.left = total
        base = _extracted_name(name)
        keras = _suffix(base) == _KERAS_SUFFIX
        compressed_tar = base.endswith(_COMPRESSED_TAR_ENDINGS)
        named = (
            keras
            or compressed_tar
            or _suffix(base) in (*_SUFFIXES, *_CONTENT_SUFFIXES)
            or base.endswith(_COMPRESSED_MODEL_ENDINGS)
        )
        return dataclasses.replace(
            self,
            member=name,
            outer=self.container,
            data=data,
            outer_budget=budget,
            container="zip",
            magic=b"",
            listed=False,
            opened=False,
            head_only=not named,
            compressed_tar=compressed_tar,
            keras=keras,
        )


@dataclass(slots=True)
class _TarReading:
    """One open tar, its headers, its opcode budget and the members already judged."""

    archive: tarfile.TarFile
    listing: TarListing
    budget: _OpcodeBudget
    judged: set[tuple[int, _Member, bool | None, bool]] = field(default_factory=set)
    """The header offset of each member read, with how its bytes were judged, whether they
    were walked as a legacy `storages` or `tensors` member, and whether under a name judged
    by its content."""


class PickleOpcodeRule(ArtifactRule):
    """Flag a pickle that imports a non-allowlisted callable — code that runs on load.

    Reads opcodes statically, each argument at least as leniently as CPython's unpickler
    reads it; never unpickles anything. Unzips
    ZIP-based model archives (modern `torch.save`, a `.package`, NumPy `.npz`) and scans every
    member regardless of extension, so a payload hidden under a non-`.pkl` name cannot
    slip past; a `.py` or `.data/extern_modules` record, which loaders read as text, only
    when it starts with an NPY header or a pickle `PROTO` opcode. A zip whose readers would
    disagree on its members is not read. A plain
    `.zip`, and any file `tarfile` opens as a tar whatever it is named,
    as `torch.load` opens a legacy `torch.save` file, has the members a loader would
    unpickle read, by their names or their first bytes, without extracting anything to
    disk; a tar is also read as the one stream `pickle.load` would read from the same
    bytes, and its legacy `storages` and `tensors` members as torch reads them, pickles
    between raw bytes. A `.keras` archive has its members read as a plain zip's, and the
    arrays of its `model.weights.npz`, which Keras loads with `np.load`, judged as pickles. A
    compressed tar (`.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, or a `.tar` or a file named only
    by a codec whose bytes decompress to a tar) is decompressed in memory, up to a bound that
    grows with its size, and its members are read as `tar` extracts them. zstd is never
    decompressed: a file named as a zstd tar, or read by its first bytes, that holds zstd
    data is unverified on every Python. A
    NumPy array file is a pickle when its header declares a dtype that holds Python
    objects; its header is parsed as a literal, and a numeric array is not a pickle. A
    file or member joblib would decompress by its first bytes is decompressed first.
    A file whose name says nothing of its format (`model.dat`, `model`) is read only when
    one bounded read of its first bytes shows a pickle, a compressed one, an array or an
    archive, so the data files that share such names cost that one read and stay quiet.
    A raw tensor storage beside a `data.pkl`, which `torch.load` never
    unpickles, is reported only when it holds a pickle or a nested archive, so tensor
    values that parse as opcodes are not noise. One archive is read up to a member count
    and an opcode budget shared by its members, the members of a plain zip or a tar not
    named as models are peeked at up to a count and a byte bound, and one that declares
    more entries, a larger zip central directory or larger tar extended headers than its
    bounds is refused before it is opened.
    The rule opens a zip or tar nested one level inside an archive it reads and reads it as
    a file of that name on disk. All nested archives share one decompression allowance per
    file, and deeper nesting is a coverage shortfall.
    In a `torch.package`, a zip or a directory holding
    `.data/extern_modules`, every `.py` record below it is named as source a load may run,
    whether or not a pickle imports it. Checks state applied by `BUILD` and torch's
    `_rebuild_from_type_v2`, object-array item counts, and the dtype of an array
    `numpy.ndarray` lays over a buffer.
    Reports a state numpy applies unchecked but never writes, or one set on an allowlisted
    class, naming the call that applies it. A COO sparse tensor in a torch zip checkpoint has
    its indices read from the storage record they name, and an index outside the tensor's size
    is reported the same way. State it cannot
    judge, including dtype layouts with fields or subarrays and any other sparse tensor, becomes
    an unverified result and a coverage shortfall; reading continues to find later callables.
    A file gets one finding naming every callable it imports.
    Anything it cannot fully parse, or stops reading at a bound, becomes a visible
    unverified result and a coverage shortfall, never a silent clean.
    """

    meta = RuleMeta(
        id=_RULE_ID,
        title="Dangerous pickle opcode (arbitrary code on load)",
        severity=Severity.CRITICAL,
        target_kind=TargetKind.ARTIFACT,
        taxonomy=(
            OWASP_LLM03_2025,
            OWASP_LLM04_2026,
            OWASP_LLM05_2025,
            OWASP_LLM10_2026,
            ATLAS_T0018,
            NIST_SUPPLY_CHAIN,
            OWASP_ASI05_2026,
        ),
        required_capabilities=frozenset({Capability.READ_FILES}),
        detection=Detection.INVARIANT,
    )

    def fixtures(self) -> Iterable[RuleFixture]:
        """Sample pickles importing `os.system`, one holding plain data and a 7z archive."""
        system = b"cos\nsystem\n(Vid\ntR."
        object_array = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
        return materialise(
            (
                _samples.sample(
                    "a pickle whose GLOBAL opcode imports os.system",
                    FixtureOutcome.FINDING,
                    {"model.pkl": system},
                ),
                _samples.sample(
                    "a NumPy array of Python objects whose pickled data imports os.system",
                    FixtureOutcome.FINDING,
                    {
                        "weights.npy": NPY_MAGIC
                        + b"\x01\x00"
                        + len(object_array).to_bytes(2, "little")
                        + object_array
                        + system
                    },
                ),
                _samples.sample(
                    "a pickle holding only a dict of floats",
                    FixtureOutcome.CLEAN,
                    {"model.pkl": b"(dp0\nVweights\np1\n(lp2\nF0.0\naF1.0\nas."},
                ),
                _samples.sample(
                    "a checkpoint compressed as 7z, which this scanner cannot open",
                    FixtureOutcome.INCONCLUSIVE,
                    {"model.pkl": _7Z_MAGIC + bytes(26)},
                ),
            )
        )

    def run(self, target: Target, ctx: RuleContext) -> Iterable[Finding]:
        """Scan every pickle-shaped file under the target, and every other one that is one.

        A file named as a compressed pickle (`model.pkl.gz`) is read as joblib reads it, one
        named as a compressed tar (`weights.tar.gz`) as `tar` extracts it, and one whose name
        says nothing of its format, or only its codec (`clf.gz`), by its first bytes. A `.keras`
        archive has the members a loader would unpickle read; see `_scan_keras`.
        """
        if not isinstance(target, FileReader):
            return
        for path in target.iter_files(_SUFFIXES):
            yield from self._scan(_FileReport(path, ctx))
            ctx.examined(path)
        for path in target.iter_files(_CONTENT_SUFFIXES):
            if path.name.lower().endswith(_TORCH_TAR_NAMES):
                yield from self._scan(_FileReport(path, ctx))
                ctx.examined(path)
            else:
                report = _FileReport(path, ctx)
                read = yield from self._scan(report, by_content=True)
                self._mark(report, read=read)
        for path in target.iter_files(_COMPRESSED_SUFFIXES):
            yield from self._scan_compressed_name(path, ctx)
        for path in target.iter_files(_HEAD_READ_SUFFIXES):
            yield from self._scan_head_read(path, ctx)
        for path in target.iter_files((_KERAS_SUFFIX,)):
            if (yield from self._scan_keras(_FileReport(path, ctx, keras=True))):
                ctx.examined(path, KERAS_MEMBERS, unread=(KERAS,))
        yield from self._scan_unpacked_packages(target, ctx)

    def _scan_unpacked_packages(self, target: FileReader, ctx: RuleContext) -> Iterator[Finding]:
        """Name the Python source each unpacked `torch.package` directory ships.

        `PackageImporter` opens a directory as it opens an archive. Only files without a
        suffix and `.py` files are listed: the one names a package's root, the other its source.
        """
        listed = {
            path.as_posix(): path
            for suffixes in (("",), (".py",))
            for path in target.iter_files(suffixes)
        }
        for name, record in shipped_sources(listed):
            report = _FileReport(listed[name], ctx)
            report.found([_shipped_ref(record)])
            yield from self._report(report)
            ctx.examined(report.path)

    def _scan_compressed_name(self, path: Path, ctx: RuleContext) -> Iterator[Finding]:
        """Scan a file with a codec suffix by what the rest of its name says it compresses."""
        name = path.name.lower()
        if name.endswith(_COMPRESSED_MODEL_ENDINGS):
            yield from self._scan(_FileReport(path, ctx))
            ctx.examined(path)
        elif name.endswith(_COMPRESSED_TAR_ENDINGS):
            report = _FileReport(path, ctx, compressed_tar=True)
            if (yield from self._scan(report, by_content=True)):
                ctx.examined(path)
        elif not name.endswith(_ZSTD_SUFFIXES) or _zstd_may_hold_a_model(name):
            yield from self._scan_head_read(path, ctx)

    def _scan_head_read(self, path: Path, ctx: RuleContext) -> Iterator[Finding]:
        """Scan a file whose name says nothing of its format; count it when it held a model."""
        report = _FileReport(path, ctx, head_only=True)
        read = yield from self._scan(report, by_content=True)
        self._mark(report, read=read)

    @staticmethod
    def _mark(report: _FileReport, *, read: bool) -> None:
        """Mark what was read of a file judged by its content, and name what it also opens as.

        `read` says its first bytes were a model this rule read. A file that held none is marked
        only for the archive at its start or the zip behind it that was looked into; any other
        is left alone, so that a license or a data file is not listed as examined.
        """
        path, ctx = report.path, report.ctx
        read = read or report.counted
        if report.unopened:
            ctx.examined(path)
            return
        if report.suffix not in SHARED_SUFFIXES:
            if read and not _opens_as_hdf5(path):
                ctx.examined(path)
            return
        # A header can be crafted to open as a tar and as a compressed file at once, and a tar
        # inside the latter is looked for only under a name read by its head.
        tar = report.tar_listed and (report.head_only or not compressed(report.magic))
        zipped = report.opened and report.magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC))
        done = ((PICKLE, read or tar), (PYTORCH, read or zipped), (ZIP, report.zip_behind))
        formats = [name for name, was_read in done if was_read]
        if not formats:
            return
        # The run lists a file by its first format, so HDF5 needs looking for only behind
        # another model.
        gguf = report.magic.startswith(_GGUF_MAGIC)
        seen = ((KERAS_HDF5, (read or gguf) and _opens_as_hdf5(path)), (GGUF, gguf))
        others = tuple(name for name, opens in seen if opens)
        if read and not others:
            ctx.examined(path)
            return
        for name in formats:
            ctx.examined(path, name, unread=others)

    def _scan(
        self, report: _FileReport, *, by_content: bool = False
    ) -> Generator[Finding, None, bool]:
        """Scan one file, report it, and return whether it was a pickle or a zip this rule read.

        `by_content` is for a suffix that names no format: a file that is neither a zip
        nor a pickle stream is left alone, without a finding, and reported as unread. One
        that cannot be opened is reported as unscanned, since it may be either.
        """
        try:
            if report.head_only:
                read = self._read_head(report)
            else:
                read = self._read(report, by_content=by_content)
        except Exception:
            # What the members before the failure imported is as real as it would be
            # after a clean read, and the runner keeps what a rule yielded before raising.
            yield from self._report(report)
            raise
        yield from self._report(report)
        return read

    def _scan_keras(self, report: _FileReport) -> Generator[Finding, None, bool]:
        """Scan a `.keras` archive for what a load may unpickle and report it; see `_read_keras`."""
        try:
            read = self._read_keras(report)
        except Exception:
            # Kept for the same reason as in `_scan`: what was gathered is as real as ever.
            yield from self._report(report)
            raise
        yield from self._report(report)
        return read

    def _read_keras(self, report: _FileReport) -> bool:
        """Read a `.keras` archive's members as a plain zip's, its npz weights opened.

        A file that does not start as a zip is also read by its first bytes, as the stream
        `torch.load` or `pickle.load` would read, whether or not zip data is found from its
        end. Its config is for the Keras rule. Return whether the file could be read; one that
        could not is left to that rule to report.
        """
        sniffed = report.head(_MAGIC_SNIFF_BYTES)
        if sniffed is None:
            return False
        magic = report.magic = sniffed[0]
        if magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC)):
            self._scan_zip(report)
            return True
        if report.is_zip():
            self._scan_zip(report)
        self._read_unarchived(report, magic, by_content=True)
        return True

    def _report(self, report: _FileReport) -> Iterator[Finding]:
        critical = self._critical(report)
        if critical is not None:
            yield critical
        yield from report.unread

    def _read(self, report: _FileReport, *, by_content: bool) -> bool:
        sniffed = report.head(_MAGIC_SNIFF_BYTES)
        if sniffed is None:
            return _left_unread(report, by_content=by_content)
        magic = report.magic = sniffed[0]
        # A `.bin` or `.model` is named as a model although it is read by content; a plain
        # `.zip` or `.tar` names no model, so a pointer under that name is left alone.
        named_as_model = not by_content or report.suffix in _SNIFFED_SUFFIXES
        if not sniffed[1] and is_lfs_pointer(magic):
            if named_as_model:
                report.unscanned(LFS_POINTER_REASON)
            return named_as_model
        refused = report.unpacked and self._tar_reads_otherwise(report, magic)
        if magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC)):
            # A `tar` command reads a file whose first block is a tar header as a tar, zip
            # magic or not, so such a file is read both ways.
            as_zip = self._scan_zip(report)
            as_tar = _read_as_tar(report, magic) and self._scan_tar(report)
            return as_zip or as_tar or refused
        if report.plain_zip and report.is_zip():
            # Whoever opens a plain `.zip` finds its members from the end record, wherever
            # the zip data starts, while `np.load` and `torch.load` go by the first bytes,
            # which are not a zip's, and a `tar` command reads a tar there: each reading is
            # reported.
            as_zip = self._scan_zip(report)
            as_stream = self._read_unarchived(report, magic, by_content=True)
            as_tar = _read_as_tar(report, magic) and self._scan_tar(report)
            return as_zip or as_stream or as_tar or refused
        read = self._read_unzipped(report, magic, by_content=by_content, refused=refused)
        self._read_zip_by_its_end(report, None)
        return read

    def _read_zip_by_its_end(self, report: _FileReport, found: bool | None) -> None:
        """Read zip data a file that does not start as a zip holds, found by its end record.

        `torch.package` and `torch.jit.load` open a file by its end record whatever comes
        before it, and `torch.export.load` and `torch.hub` open it with `zipfile` when torch's
        reader refuses it, so its members are read and reported, or the file is reported
        unread when only torch's zip reader would find them. `found` says whether the end
        record was already found, None to look for it. This reads the zip and nothing else: what
        the bytes before it hold is for the rule that reads that form.
        """
        if found is None:
            try:
                with _buffered(report.raw()) as handle:
                    found = holds_end_record(handle)
            except OSError:
                report.unscanned(_UNREADABLE)
                return
        if not found:
            return
        report.zip_behind = True
        if report.is_zip():
            self._scan_zip(report, torch_refuses=not report.torch_finds_directory())
        else:
            report.unscanned(_END_RECORD_UNOPENED)

    def _read_unzipped(
        self, report: _FileReport, magic: bytes, *, by_content: bool, refused: bool
    ) -> bool:
        """Read a file that is no zip as a tar, a compressed tar and a stream; see `_read`.

        `refused` says the file was already reported as one a `tar` command reads otherwise.
        """
        # `tar` decompresses a file by its first bytes and `tarfile` tries it as a plain tar
        # first; a gzip header can be crafted to pass for both, so both readings are made.
        codec = tar_codec(magic) if report.unpacked else None
        as_compressed_tar = None if codec is None else self._scan_compressed_tar(report, codec)
        holds_no_tar = codec is not None and as_compressed_tar is None
        if holds_no_tar:
            report.unscanned(
                f"{codec}-compressed file holds no tar this scanner reads, "
                "which a tar command may still unpack; not scanned"
            )
        if not _read_as_tar(report, magic):
            if as_compressed_tar is not None:
                return as_compressed_tar
            read = self._read_unarchived(report, magic, by_content=by_content)
            if read or refused or holds_no_tar or not report.unpacked or report.blank():
                return read or refused or holds_no_tar
            report.unscanned(
                "file named as an archive is no zip, tar or pickle this scanner reads, "
                "which a tar command may still unpack; not scanned"
            )
            return True
        # `torch.load` opens any file that is not a zip as a tar first, whatever it is
        # named, while `pickle.load` reads the same bytes as one stream: both are read.
        # A tar that held a model is a checkpoint, whose header no loader unpickles, so
        # its stream is read only if its bytes are a pickle.
        as_tar = self._scan_tar(report)
        as_stream = self._read_unarchived(report, magic, by_content=by_content or as_tar)
        return bool(as_compressed_tar) or as_tar or as_stream or refused or holds_no_tar

    def _tar_reads_otherwise(self, report: _FileReport, magic: bytes) -> bool:
        """Refuse a file named as an archive that a `tar` command may unpack as something else.

        A `tar` command goes by the file's bytes, not its name; see `_unpacking`. A zip found
        by its end record may follow bytes that command reads as another archive. Return
        whether the file was refused.
        """
        at_start = magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC))
        if report.plain_zip and not at_start and report.is_zip():
            report.unscanned(
                "zip data does not start at the file's first byte, and a tar command may "
                "read the bytes before it as another archive; not scanned"
            )
            return True
        probe = report.head(UNPACKING_PROBE_BYTES)
        head = magic if probe is None else probe[0]
        codec = codec_first(head)
        read_plain = codec is None or gnu_reads_as_tar(head)
        if read_plain and not _read_as_tar(report, magic) and self._gnu_tar_reads_a_header(report):
            return True
        if codec is not None:
            decodes_no_tar = tar_codec(magic) is None
            if decodes_no_tar:
                report.unscanned(
                    f"file holds {codec} data that a tar command decodes before unpacking; "
                    "not scanned"
                )
            return decodes_no_tar
        bid = tar_bid(magic)
        # The stream reading reports a 7z archive under any name.
        if bid >= TAR_OUTRANKS_ALL or magic.startswith(_7Z_MAGIC):
            return False
        found = archive_first(head)
        if found is None and bid < TAR_OUTRANKS_ZIP and not at_start and report.is_zip():
            found = "zip"
        if found is None:
            return False
        report.unscanned(
            f"file holds {found} archive data, which a tar command may unpack in place of "
            "what this scanner reads; not scanned"
        )
        return True

    @staticmethod
    def _gnu_tar_reads_a_header(report: _FileReport) -> bool:
        """Refuse a file holding a block GNU tar reads as a tar header; return whether refused.

        GNU tar skips the blocks it cannot read as headers and unpacks from the next one it
        can, so a pickle, a zip or damaged bytes may hide a tar this scanner never lists.
        """
        try:
            with report.raw() as source:
                start = gnu_header_offset(source)
        except OSError:
            report.unscanned(_UNREADABLE)
            return True
        if start is None:
            return False
        report.unscanned(
            f"GNU `tar` reads a header at byte {start} and unpacks data this scanner does not "
            "read as a tar; not scanned"
        )
        return True

    def _read_head_compressed_tar(self, report: _FileReport, head: bytes, *, cut: bool) -> bool:
        """Scan a file whose `head` decompresses to a tar as one; `cut` says the file goes on.

        The head is decompressed in memory first, so a compressed file that holds no tar costs
        no further read. One that cannot be decompressed is left to the stream reading, which
        reports it.
        """
        codec = tar_codec(head)
        if codec is None or not _may_hold_a_tar(head, cut=cut):
            return False
        return bool(self._scan_compressed_tar(report, codec))

    def _scan_compressed_tar(self, report: _FileReport, codec: str) -> bool | None:
        """Scan a file `tar` decompresses with `codec`; None when it decompresses to no tar.

        The archive is decompressed in memory a piece at a time, never to disk, up to a bound
        that grows with its size. Its headers are walked first, as `_scan_tar` walks a tar's,
        and the members are read on a second pass, forward, as `tar` extracts them. The same
        bytes are also read as the stream joblib would unpickle when they start like a pickle,
        unless the file is read by its head, whose own stream reading covers that.
        """
        try:
            with report.raw() as raw:
                size = report.size_of(raw)
                limit = max(_COMPRESSED_TAR_MIN_BYTES, _COMPRESSED_TAR_MAX_RATIO * size)
                # The probe's bytes are the first the header walk inflates and pays for.
                probe = InflatingReader(raw, codec, limit=report.room(limit)).read(
                    UNPACKING_PROBE_BYTES if report.unpacked else _MAGIC_SNIFF_BYTES
                )
                head = probe[:_MAGIC_SNIFF_BYTES]
                if not (_opens_as_tar(head) or _has_ustar_magic(head)):
                    return None
                report.container = "tar"
                refused = report.unpacked and self._decompressed_otherwise(report, codec, probe)
                as_tar = self._scan_compressed_tar_members(report, raw, codec, limit) or refused
                raw.seek(0)
                magic = raw.read(_MAGIC_SNIFF_BYTES)
        except InflateError as error:
            report.unscanned(f"{codec}-compressed tar {error}; not scanned")
            return True
        except (
            tarfile.TarError,
            OSError,
            EOFError,
            ValueError,
            OverflowError,
            IndexError,
            RecursionError,
        ):
            report.unscanned(f"malformed {codec}-compressed tar archive; not scanned")
            return True
        if report.head_only or not _may_be_a_pickle(head):
            return as_tar
        return bool(self._scan_compressed(report, magic, by_content=True)) or as_tar

    @staticmethod
    def _decompressed_otherwise(report: _FileReport, codec: str, probe: bytes) -> bool:
        """Refuse a compressed tar whose decompressed `probe` a `tar` command reads otherwise.

        Return whether it was refused.
        """
        inner = codec_first(probe)
        if inner is not None:
            report.unscanned(
                f"{codec}-compressed tar holds {inner} data after decompression, which a tar "
                "command decodes in turn; not scanned"
            )
            return True
        found = None if tar_bid(probe) >= TAR_OUTRANKS_ALL else archive_first(probe)
        if found is None:
            return False
        report.unscanned(
            f"{codec}-compressed tar decompresses to {found} archive data, which a tar "
            "command may unpack in place of the tar; not scanned"
        )
        return True

    def _scan_compressed_tar_members(
        self, report: _FileReport, raw: IO[bytes], codec: str, limit: int
    ) -> bool:
        """Walk a compressed tar's headers, then read its members; see `_scan_compressed_tar`.

        Inside a nested archive the walk is paid for from the allowance, and the member pass,
        which inflates the same stream again, is held to what the walk was allowed.
        """
        report.restart_bounds()
        room = report.room(limit)
        walk = InflatingReader(raw, codec, limit=room)
        try:
            refusal, end = stream_listing(walk, max_entries=report.entries_left())
        except InflateError:
            if room == limit or walk.decoded <= room:
                raise
            refusal = ""
        finally:
            report.charge(walk.decoded)
        if room < limit and walk.decoded > room:
            report.overdrawn("its tar headers and members")
            return True
        if refusal is not None:
            report.unscanned(f"{codec}-compressed {refusal}; not scanned")
            return True
        budget = report.opcode_budget(walk.tell())
        with (
            io.BufferedReader(InflatingReader(raw, codec, limit=room)) as handle,
            tarfile.open(fileobj=handle, mode="r|") as archive,
        ):
            return self._scan_streamed_tar(report, archive, budget, end)

    def _scan_streamed_tar(  # noqa: C901 — one outcome per way a streamed member ends
        self, report: _FileReport, archive: tarfile.TarFile, budget: _OpcodeBudget, end: int
    ) -> bool:
        """Scan the members of a tar read once, forward, whose headers end at offset `end`.

        A member is read as its header is reached. A link is reported unscanned rather than
        followed, since the member it names may lie behind the point the stream has reached.
        Once the opcode budget runs out, the remaining headers are still listed, unread, so
        the checks over the whole listing see every member, as they do for a plain tar.
        """
        unread: list[str] = []
        listing = TarListing()
        entries = listing.members
        heads = _StreamedHeads(report.bounds.peeks)
        unpeeked = heads.peeks.past
        report.opened = report.tar_listed = True
        chosen = past = 0
        peeked = exhausted = False
        while (entry := self._next_listed(archive, exhausted=exhausted)) is not None:
            listing.add(entry)
            report.bounds.entries += 1
            if not holds_file_data(entry):
                continue
            if _unread_model(entry.name, plain=True):
                unread.append(entry.name)
            if not (_model_named(entry.name) or _archive_named(entry.name)):
                if not (exhausted or entry.islnk() or entry.issym()):
                    read, exhausted = self._peek_streamed_member(
                        report, archive, entry, budget, heads
                    )
                    peeked = peeked or read
                continue
            chosen += 1
            if exhausted:
                continue
            if report.members_left():
                report.bounds.members += 1
                exhausted = self._scan_streamed_member(report, archive, entry, budget, heads)
            else:
                past += 1
        self._report_unread_models(report, unread)
        _report_unpeeked(report, heads.peeks.past - unpeeked, "tar")
        _report_streamed_links(report, listing, heads)
        sources = _shipped(
            report,
            (entry.name for entry in entries if not entry.isdir()),
            (entry.name for entry in entries if entry.issym() or entry.islnk()),
            (entry.name for entry in entries if _tar_name_coded(entry)),
        )
        through = _through_link(
            report, (((entry.name,), entry.issym() or entry.islnk()) for entry in entries)
        )
        if archive.offset < end:
            # `tarfile` stops listing at a header it cannot parse, which `tar` warns about
            # and extracts past.
            report.unscanned(f"tar has a damaged header at byte {archive.offset}; not scanned")
        if exhausted:
            return True
        if past:
            report.unscanned(
                f"tar holds {chosen} members named as models; members past the "
                f"first {chosen - past} not scanned"
            )
        return bool(chosen or unread or peeked) or sources or through

    def _peek_streamed_member(
        self,
        report: _FileReport,
        archive: tarfile.TarFile,
        entry: tarfile.TarInfo,
        budget: _OpcodeBudget,
        heads: _StreamedHeads,
    ) -> tuple[bool, bool]:
        """Peek at a streamed member not named as a model; read it on if `_peeked_as_model` does.

        Returns whether it was read and whether the opcode budget ran out in it. A member whose
        start a loose file is read on for, but whose name leaves it unread, is remembered in
        `heads`, for a link that names it; see `_StreamedHeads` for the bounds.
        """
        name = entry.name
        judged = _judged_by_content(name)
        cost = min(entry.size, _PEEK_HEAD_BYTES)
        if judged and not heads.peeks.admit(cost):
            return False, False
        size = _PEEK_HEAD_BYTES if judged or heads.heads.admit(cost) else len(NPY_MAGIC)
        if size < _PEEK_HEAD_BYTES or stored_sparse(entry):
            heads.unjudged.add(entry.offset)
        try:
            handle = archive.extractfile(entry)
            if handle is None:
                return False, False
            with handle:
                head = handle.read(size)
                cut = entry.size > len(head)
                if not (
                    _starts_as_model(head)
                    or _starts_as_archive(head)
                    or (judged and stored_sparse(entry))
                ):
                    reading = (
                        _loose_head(head, cut=cut, budget=budget)
                        if size == _PEEK_HEAD_BYTES
                        else None
                    )
                    if reading is None or not (judged and _reads_on((name,), reading)):
                        if reading not in (None, _LooseHead.QUIET):
                            heads.loose[entry.offset] = reading
                        return False, False
                raw = head + handle.read(_MEMBER_MAX_BYTES + 1 - len(head))
        except (KeyError, tarfile.TarError, OSError, EOFError):
            report.unscanned(f"tar member could not be read ({name}); not scanned")
            return True, False
        if stored_sparse(entry):
            report.unscanned(_sparse_reason(name))
        return True, self._scan_member_data(report, (name,), raw, budget, kind=_Member.SNIFFED)

    @staticmethod
    def _next_listed(archive: tarfile.TarFile, *, exhausted: bool) -> tarfile.TarInfo | None:
        """Return a streamed tar's next header, or None where its listing ends.

        Past the opcode bound the file is already unscanned, so a header `tarfile` refuses
        there ends the listing rather than discarding what the members before it show.
        """
        try:
            return archive.next()
        except tarfile.TarError:
            if not exhausted:
                raise
            return None

    def _scan_streamed_member(
        self,
        report: _FileReport,
        archive: tarfile.TarFile,
        entry: tarfile.TarInfo,
        budget: _OpcodeBudget,
        heads: _StreamedHeads,
    ) -> bool:
        """Scan the member a streamed tar has reached; return whether the budget ran out in it.

        Zstd under a name not judged by its content is left alone, so a link judged by
        content that opens it later finds it in `heads`.
        """
        name = entry.name
        if entry.islnk() or entry.issym():
            report.unscanned(
                f"tar member is a link a compressed tar is not read back for ({name}); not scanned"
            )
            return False
        if stored_sparse(entry):
            report.unscanned(_sparse_reason(name))
        raw: bytes | None = None
        try:
            handle = archive.extractfile(entry)
            if handle is not None:
                with handle:
                    raw = handle.read(_MEMBER_MAX_BYTES + 1)
        except (KeyError, tarfile.TarError, OSError, EOFError):
            raw = None
        if raw is None:
            report.unscanned(f"tar member could not be read ({name}); not scanned")
            return False
        if codec_first(raw[:_MAGIC_SNIFF_BYTES]) == "zstd" and not _judged_by_content(name):
            heads.loose[entry.offset] = _LooseHead.OPAQUE
        return self._scan_member_data(report, (name,), raw, budget, kind=_tar_member_kind(name))

    def _read_head(self, report: _FileReport) -> bool:
        """Read a file whose name says nothing of its format, by its first bytes.

        One bounded read decides: a file that is no pickle, compressed pickle, NPY array,
        zip or tar is left alone, as is a Git LFS pointer or a 7z archive, which no loader
        opens. One that cannot be read is reported, since only that read tells it from a
        model. Its end is still searched for a zip end record, from the same open; see
        `_read_zip_by_its_end`. An archive is read as a plain one.
        """
        head = report.head_and_end()
        if head is None:
            return _left_unread(report, by_content=True)
        data, cut, ended = head
        magic = report.magic = data[:_MAGIC_SNIFF_BYTES]
        report.listed = _listed_as_pickle(data, cut=cut)
        if magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC)):
            as_zip = self._scan_zip(report)
            return (_opens_as_tar(magic) and self._scan_tar(report)) or as_zip
        read = self._read_head_unzipped(report, data, cut=cut)
        self._read_zip_by_its_end(report, ended)
        return read

    def _read_head_unzipped(self, report: _FileReport, data: bytes, *, cut: bool) -> bool:
        """Read a file that does not start as a zip by its first bytes `data`; see `_read_head`."""
        magic = report.magic
        if magic.startswith(NPY_MAGIC):
            self._scan_npy(report)
            return True
        # `tar` decompresses zstd by its bytes whatever the file is named, and so may a
        # loader's caller; the other readings still run, since `tarfile` tries a plain tar first.
        zstd = codec_first(magic) == "zstd"
        if zstd:
            report.unscanned(_ZSTD_UNREAD)
        as_tar = _opens_as_tar(magic) and self._scan_tar(report)
        as_tar = self._read_head_compressed_tar(report, data, cut=cut) or as_tar
        return self._read_head_stream(report, data, cut=cut) or as_tar or zstd

    def _read_head_stream(self, report: _FileReport, head: bytes, *, cut: bool) -> bool:
        """Judge a file's `head` as a pickle stream, compressed or not, and read on if it is one.

        `cut` says the file goes on past the head. A compressed head is decompressed in
        memory to judge it, so a compressed data file costs no read beyond the head.
        """
        stream, stream_cut = head, cut
        inflated = (
            inflate(io.BytesIO(head), head, limit=_BIN_PROBE_BYTES, input_limit=len(head))
            if compressed(head)
            else None
        )
        if inflated is not None:
            if inflated.data is None:
                report.unscanned(
                    f"{inflated.codec}-compressed file this scanner cannot decompress, "
                    "which joblib may load as a pickle; not scanned"
                )
                return True
            stream, stream_cut = inflated.data, cut or inflated.cut
        scan = _scan_opcodes(stream, as_pickle=_AsPickle.SNIFFED, cut=stream_cut)
        if _bin_verdict(stream, scan, cut=stream_cut) is False:
            return False
        if inflated is not None:
            read = self._scan_compressed(report, head, by_content=True)
            return read if read is not None else self._scan_stream(report, by_content=True)
        if cut:
            return self._scan_stream(report, by_content=True)
        self._report_stream(
            report,
            scan,
            cut_summary=None,
            unparsed="could not parse as a pickle stream (may be a zip-based container)",
        )
        return True

    def _read_unarchived(self, report: _FileReport, magic: bytes, *, by_content: bool) -> bool:
        """Read a file as an array file, a 7z archive or a raw pickle stream; see `_scan`."""
        if magic.startswith(NPY_MAGIC):
            # `np.load` reads an NPY array file whatever it is named.
            self._scan_npy(report)
            return True
        if magic.startswith(_7Z_MAGIC):
            report.unscanned(
                "7z-compressed archive; cannot decompress to scan — treat as suspicious"
            )
            return True
        if compressed(magic):
            read = self._scan_compressed(report, magic, by_content=by_content)
            if read is not None:
                return read
        return self._scan_stream(report, by_content=by_content)

    def _scan_compressed(  # noqa: PLR0911 — one outcome per way decompressing ends
        self, report: _FileReport, magic: bytes, *, by_content: bool
    ) -> bool | None:
        """Read a file joblib decompresses by its first bytes; None to read it as it is.

        See `_scan` for `by_content`; a file this scanner cannot decompress is unscanned.
        """
        path = report.path
        room = report.room(_MEMBER_MAX_BYTES)
        try:
            with path.open("rb") if report.data is None else report.raw() as handle:
                inflated = inflate(handle, magic, limit=room, input_limit=_MAX_PICKLE_BYTES)
        except OSError:
            report.unscanned(_UNREADABLE)
            return True
        if inflated is None:
            return None
        if inflated.data is None:
            report.unscanned(
                f"{inflated.codec}-compressed file this scanner cannot decompress; not scanned"
            )
            return True
        report.charge(len(inflated.data))
        if room < _MEMBER_MAX_BYTES and inflated.filled:
            report.overdrawn(f"its {inflated.codec}-compressed stream")
            return True
        cut_summary = (
            None
            if inflated.shortfall is None
            else f"{inflated.codec}-compressed file {inflated.shortfall}; "
            "not scanned past that point"
        )
        if not by_content and inflated.data.startswith(NPY_MAGIC):
            self._scan_npy_bytes(report, inflated.data, cut_summary=cut_summary)
            return True
        scan = _scan_opcodes(
            inflated.data, as_pickle=_file_reading(by_content=by_content), cut=inflated.cut
        )
        if by_content and _bin_verdict(inflated.data, scan, cut=inflated.cut) is False:
            return False
        self._report_stream(
            report,
            scan,
            cut_summary=cut_summary,
            unparsed=f"{inflated.codec}-compressed file that is not a pickle stream",
        )
        return True

    def _scan_npy_bytes(self, report: _FileReport, data: bytes, *, cut_summary: str | None) -> None:
        """Read an NPY array decompressed from a file; see `_scan_npy`."""
        try:
            header = read_npy_header(data)
        except NpyHeaderError as error:
            report.unscanned(f"malformed NPY header ({error}); not scanned")
            return
        if not header.holds_objects:
            return
        self._report_stream(
            report,
            _scan_opcodes(data[header.data_offset :], as_pickle=_AsPickle.NAMED),
            cut_summary=cut_summary,
            unparsed="array of Python objects whose data is not a pickle stream",
        )

    def _scan_stream(self, report: _FileReport, *, by_content: bool) -> bool:
        """Read the file as a raw pickle stream; see `_scan` for `by_content`."""
        if by_content:
            probe = report.head(_BIN_PROBE_BYTES)
            if probe is None:
                report.unscanned(_UNREADABLE)
                return True
            report.listed = _listed_as_pickle(probe[0], cut=probe[1])
            scan = _scan_opcodes(probe[0], as_pickle=_AsPickle.SNIFFED, cut=probe[1])
            verdict = _bin_verdict(probe[0], scan, cut=probe[1])
            if verdict is False:
                return False
        prefix = report.head(_MAX_PICKLE_BYTES)
        if prefix is None:
            report.unscanned(_UNREADABLE)
            return True
        data, oversized = prefix
        scan = _scan_opcodes(data, as_pickle=_file_reading(by_content=by_content), cut=oversized)
        if by_content and _bin_verdict(data, scan, cut=oversized) is False:
            return False
        self._report_stream(
            report,
            scan,
            cut_summary=_oversized_summary(oversized),
            unparsed="could not parse as a pickle stream (may be a zip-based container)",
        )
        return True

    def _report_stream(
        self, report: _FileReport, scan: _OpcodeScan, *, cut_summary: str | None, unparsed: str
    ) -> None:
        """Report what one pickle stream imports, and anything of it left unread.

        `cut_summary` describes the bound the stream was cut at, when it was.
        """
        report.found(scan.refs)
        report.unproven(scan.unproven)
        # Callables found first do not clear what comes after them: an unpickler runs
        # every opcode up to the one it refuses, and an unread tail is never refused.
        if cut_summary is not None:
            report.unscanned(cut_summary)
        elif scan.end is ParseEnd.OVER_BUDGET:
            report.unscanned(
                "pickles that frames start hold more opcodes than the bound for this file; "
                "not scanned in full"
            )
        elif scan.end is ParseEnd.UNRESOLVABLE:
            report.unscanned(
                "pickle imports a callable whose name this scanner cannot resolve; "
                "not scanned past it"
            )
        elif scan.end is ParseEnd.CROSSED_FRAME:
            report.unscanned(_CROSSED_FRAME_SUMMARY)
        elif scan.end is ParseEnd.EXTENSION:
            report.unscanned(
                "pickle names a callable by an extension-registry code this scanner cannot "
                "resolve; not scanned past it"
            )
        elif scan.truncated and not scan.refs:
            report.unscanned(f"{unparsed}; not scanned")

    def _scan_npy(self, report: _FileReport) -> None:
        """Read an NPY array file: its data is a pickle stream when its dtype holds objects.

        A numeric array's data is copied into memory as it is, never unpickled, so it is
        not read past the header.
        """
        prefix = report.head(NPY_PREFIX_BYTES)
        head = None
        try:
            if prefix is not None:
                _start, end = npy_header_span(prefix[0])
                head = report.head(end)
            header = None if head is None else read_npy_header(head[0])
        except NpyHeaderError as error:
            report.unscanned(f"malformed NPY header ({error}); not scanned")
            return
        if header is None:
            report.unscanned(_UNREADABLE)
            return
        if not header.holds_objects:
            return
        whole = report.head(header.data_offset + _MAX_PICKLE_BYTES)
        if whole is None:
            report.unscanned(_UNREADABLE)
            return
        data, oversized = whole
        self._report_stream(
            report,
            _scan_opcodes(data[header.data_offset :], as_pickle=_AsPickle.NAMED, cut=oversized),
            cut_summary=_oversized_summary(oversized),
            unparsed="array of Python objects whose data is not a pickle stream",
        )

    def _scan_zip(self, report: _FileReport, *, torch_refuses: bool = False) -> bool:
        """Scan a zip's members; return whether it was a model this rule read.

        A model archive has every member read. A plain `.zip` has only the members named
        as models read, and is a model only when it holds one. The member bound counts
        only the members read. A zip whose end records declare more entries, or a larger
        central directory, than one archive may list is refused before it is opened; one
        whose readers would disagree on its members is not read at all, unless torch's zip
        reader finds no directory in it (`torch_refuses`): then only the members loaders that
        open it with `zipfile` unpickle are read. A member named as a model no reader here
        opens is named unread.
        """
        report.container = "zip"
        report.restart_bounds()
        # Opened from the path, not from bytes in memory: a checkpoint for a 7B
        # model is a multi-GB zip, and holding it whole just to list its members
        # would make scanning a real model cost more RAM than serving it.
        try:
            with _buffered(report.raw()) as handle:
                refusal = zip_listing_refusal(
                    handle,
                    max_entries=report.entries_left(),
                    max_directory_bytes=_ZIP_DIRECTORY_MAX_BYTES,
                )
                if refusal is not None:
                    report.unscanned(f"{refusal}; not scanned")
                    return True
                return self._scan_zip_members(report, handle, torch_refuses=torch_refuses)
        except _ZIP_ERRORS as error:
            report.unscanned(f"malformed zip container ({type(error).__name__}); not scanned")
            return True

    def _scan_zip_members(  # noqa: C901 — one check per way a member is refused
        self, report: _FileReport, handle: IO[bytes], *, torch_refuses: bool = False
    ) -> bool:
        """Scan the members of the zip open on `handle`, whose listing bounds were checked."""
        every_member = not report.plain_zip
        size = report.size_of(handle)
        budget = report.opcode_budget(size)
        with zipfile.ZipFile(handle) as archive:
            members = _zip_view(report, handle, archive, torch_refuses=torch_refuses)
            if members is None:
                return not torch_refuses
            listed = archive.infolist()
            report.opened = True
            report.bounds.entries += len(listed)
            if report.keras:
                members = _openable_keras_members(report, members)
            names = frozenset(name for info in members for name in _zip_names(info))
            unread = [
                info.orig_filename
                for info in members
                if any(_unread_model(n, plain=not every_member) for n in _restored_names(info))
            ]
            self._report_unread_models(report, unread)
            sources = _shipped(
                report,
                (
                    name
                    for info in members
                    for name in _restored_names(info)
                    if not name.endswith("/")
                ),
                (
                    name
                    for info in members
                    if stat.S_ISLNK(info.external_attr >> 16)
                    for name in _restored_names(info)
                ),
                (info.orig_filename for info in members if _zip_name_coded(info)),
            )
            through = _through_link(
                report,
                (
                    (
                        _restored_names(info),
                        stat.S_ISLNK(info.external_attr >> 16),
                    )
                    for info in members
                ),
            )
            # Keras opens a `.keras` with `zipfile`, never by walking its local headers, and
            # that walk reads the whole file, which for real weights is gigabytes.
            walked = (report.plain_zip and not report.keras) or report.tar_named
            paid: set[int] = set()
            hidden = walked and self._unpacked_otherwise(
                report, handle, listed, archive, size, paid=paid
            )
            apart = _apart_from_shared_headers(report, members)
            records = (
                _ArchiveRecords(handle, archive, members, frozenset(map(id, apart)), budget)
                if _loads_as_checkpoint(report, names, torch_refuses=torch_refuses)
                else None
            )
            chosen, unpeeked, linked = self._choose_zip_members(
                archive,
                apart,
                budget,
                report.bounds.peeks,
                every_member=every_member,
                restored=walked,
            )
            chosen = _torch_unpickled(report, handle, archive, apart, chosen, paid=paid)
            _report_unpeeked(report, unpeeked, "zip")
            for name in linked:
                report.unscanned(
                    f"zip member is stored as a symbolic link, which `unzip` restores as a link "
                    f"and `zipfile` as a file ({name}); not scanned"
                )
            left = report.members_left()
            report.bounds.members += min(len(chosen), left)
            unbounded = _unbounded_members(report, chosen[:left])
            for info in chosen[:left]:
                if id(info) in unbounded:
                    continue
                disagreement = member_disagreement(handle, info)
                if disagreement is None and not _paid_for(report, info, paid):
                    return True
                if disagreement is None and info.file_size <= _MEMBER_MAX_BYTES:
                    # A member read whole is decoded once more to its stream's end, which is
                    # where an extracting tool stops writing it.
                    disagreement = decoded_disagreement(handle, info)
                    if disagreement is not None:
                        report.charge(DECODE_OVERRUN_BYTES)
                if disagreement is not None:
                    report.unscanned(
                        f"zip member {disagreement} ({info.orig_filename}), so zip readers "
                        "would read it differently; not scanned"
                    )
                    continue
                kind = _zip_member_kind(info, names, every_member=every_member)
                storages = None if records is None else records.checkpoint(info)
                if self._scan_member(report, archive, info, budget, kind, storages=storages):
                    return True
            # The listing bound refuses a zip of more entries first; this holds a member
            # bound set below it.
            if len(chosen) > left:
                named = "members" if every_member else "members named or shaped as models"
                report.unscanned(
                    f"zip holds {len(chosen)} {named}; members past the first {left} not scanned"
                )
        return (
            every_member
            or sources
            or through
            or hidden
            or len(apart) < len(members)
            or bool(chosen)
            or bool(unread)
            or bool(unpeeked)
        )

    def _unpacked_otherwise(  # noqa: PLR0913 — the zip, its listing and what was paid
        self,
        report: _FileReport,
        handle: IO[bytes],
        members: list[zipfile.ZipInfo],
        archive: zipfile.ZipFile,
        size: int,
        *,
        paid: set[int],
    ) -> bool:
        """Report a zip a person's unpacking tool may unpack otherwise than it lists; say if so.

        A tool reading the zip from a pipe walks its local headers, not its central directory.
        Inside a nested archive the walk inflates no more than the allowance has left and pays
        for what it inflates; each member it inflated to its end is added to `paid`.
        """
        bound = max(_COMPRESSED_TAR_MIN_BYTES, _COMPRESSED_TAR_MAX_RATIO * size)
        limit = report.room(bound)

        def inflated(info: zipfile.ZipInfo, count: int, passed: bool) -> None:
            report.charge(count)
            if passed:
                paid.add(info.header_offset)

        disagreement = unpacking_disagreement(
            handle, members, archive.start_dir, inflate_limit=limit, inflated=inflated
        )
        if disagreement is None:
            return False
        if limit < bound and report.allowance.left == 0:
            report.overdrawn("the zip as walked by an unpacking tool")
            return True
        report.unscanned(
            f"zip {disagreement}, so a tool that unpacks it by walking it may unpack members "
            "otherwise than listed; not scanned"
        )
        return True

    def _choose_zip_members(  # noqa: PLR0913 — the archive, its bounds and how it is read
        self,
        archive: zipfile.ZipFile,
        members: list[zipfile.ZipInfo],
        budget: _OpcodeBudget,
        peeks: _Peeks,
        *,
        every_member: bool,
        restored: bool,
    ) -> tuple[list[zipfile.ZipInfo], int, list[str]]:
        """Pick the members to read; count those left unpeeked and name the links not followed.

        A plain zip has its members named as models or archives read, and the others peeked at
        for a start `_peeked_as_model` reads; each peek reads a local header and a first block,
        so peeks are bounded by count and by those bytes, in `peeks`. Any other zip has every
        member read
        except a text record (`_read_as_text`) that does not start as an array or a pickle.
        A member stored as a symbolic link is read as `zipfile` reads it, as a file holding
        the link's path; in a zip a person unpacks with a tool that restores links
        (`restored`), one under a name read here is also named as not followed when the file
        it is restored to open would be read under its name (`_ZipLinks.reads_on`).
        """
        chosen: list[zipfile.ZipInfo] = []
        linked: list[str] = []
        links: _ZipLinks | None = None
        unpeeked = peeks.past
        for info in members:
            names = _restored_names(info)
            if (
                restored
                and _zip_link(info)
                and any(_model_named(name) or _judged_by_content(name) for name in names)
            ):
                if links is None:
                    links = _ZipLinks(archive, members)
                if links.reads_on(info, names, budget):
                    linked.append(info.orig_filename)
            if every_member:
                text = all(_read_as_text(name) for name in names)
                if not text or _starts_as_array_or_pickle(archive, info):
                    chosen.append(info)
                continue
            if any(_model_named(name) or _archive_named(name) for name in names):
                chosen.append(info)
                continue
            cost = (
                _LOCAL_HEADER_BYTES
                + len(info.orig_filename.encode("utf-8", "surrogateescape"))
                + len(info.extra)
                + min(info.compress_size, zipfile.ZipExtFile.MIN_READ_SIZE)
            )
            if peeks.admit(cost) and _peeks_as_model(archive, info, budget):
                chosen.append(info)
        return chosen, peeks.past - unpeeked, linked

    def _report_unread_models(self, report: _FileReport, members: list[str]) -> None:
        """Name, in one result, the archive members named as models no reader here opens."""
        if not members:
            return
        listed = ", ".join(members[:_UNREAD_MODELS_LISTED])
        more = len(members) - _UNREAD_MODELS_LISTED
        report.unscanned(
            f"{report.container} holds {len(members)} member(s) named as a model format this "
            f"scanner does not open inside an archive ({listed}"
            f"{f', and {more} more' if more > 0 else ''}); not scanned"
        )

    def _scan_tar(self, report: _FileReport) -> bool:
        """Scan the members of a tar named as models; return whether it held one.

        Every header is read first and the members after, each up to the member bound,
        into memory and never to disk. The member bound counts only the members read,
        and a member several links name is read once for each way it is judged. A tar
        whose headers declare more members, or larger extended headers, than one archive
        may list is refused before it is opened.
        """
        report.container = "tar"
        report.restart_bounds()
        try:
            # The walk reads each header block raw, so it never pulls a buffer's worth of
            # member data per header; `tarfile` then reads the same descriptor buffered.
            with report.raw() as raw:
                refusal = listing_refusal(raw, max_entries=report.entries_left())
                if refusal is not None:
                    report.unscanned(f"{refusal}; not scanned")
                    return True
                budget = report.opcode_budget(report.size_of(raw))
                raw.seek(0)
                with (
                    _buffered(raw) as handle,
                    tarfile.open(fileobj=handle, mode="r:") as archive,
                ):
                    return self._scan_tar_members(report, archive, budget)
        except TarListingError as error:
            report.unscanned(f"{error}; not scanned")
            return True
        except (
            tarfile.TarError,
            OSError,
            EOFError,
            ValueError,
            OverflowError,
            IndexError,
            RecursionError,
        ):
            report.unscanned("malformed tar archive; not scanned")
            return True

    def _scan_tar_members(
        self, report: _FileReport, archive: tarfile.TarFile, budget: _OpcodeBudget
    ) -> bool:
        """Scan the members of the open tar `archive`, whose listing bounds were checked."""
        torch_named = report.file_name.endswith(_TORCH_TAR_NAMES)
        listing = TarListing.read(archive)
        report.opened = report.tar_listed = True
        report.bounds.entries += len(listing.members)
        unread = [
            entry.name
            for entry in listing.members
            if holds_file_data(entry)
            and _unread_model(entry.name, plain=report.tar_named and not torch_named)
        ]
        self._report_unread_models(report, unread)
        sources = _shipped(
            report,
            (entry.name for entry in listing.members if not entry.isdir()),
            (entry.name for entry in listing.members if entry.issym() or entry.islnk()),
            (entry.name for entry in listing.members if _tar_name_coded(entry)),
        )
        through = _through_link(
            report,
            (((entry.name,), entry.issym() or entry.islnk()) for entry in listing.members),
        )
        chosen = [
            index
            for index, entry in enumerate(listing.members)
            if holds_file_data(entry) and (_model_named(entry.name) or _archive_named(entry.name))
        ]
        peeked, unpeeked = _peek_tar_members(archive, listing, budget, report.bounds.peeks)
        _report_unpeeked(report, unpeeked, "tar")
        reading = _TarReading(archive, listing, budget)
        left = report.members_left()
        report.bounds.members += min(len(chosen), left)
        picks = [*_opened_picks(listing, chosen[:left]), *peeked]
        for pick in picks:
            if self._scan_tar_member(report, reading, pick):
                return True
        if len(chosen) > left:
            report.unscanned(
                f"tar holds {len(chosen)} members named as models; members past the "
                f"first {left} not scanned"
            )
        return torch_named or sources or through or bool(chosen or peeked or unread)

    def _scan_tar_member(self, report: _FileReport, reading: _TarReading, pick: _TarPick) -> bool:
        """Scan one tar member and return whether the archive's opcode budget ran out in it.

        The member is read as the bytes `pick` says it opens as. A member already judged the
        same way is not read again, since what it holds is already counted for the file.
        """
        name = reading.listing.members[pick.index].name
        kind = _tar_member_kind(name)
        target = pick.target
        if target is None and reading.listing.opened(pick.index).unknown:
            report.unscanned(
                f"tar member is a link tar readers open as different members, outside the "
                f"archive, or past the "
                f"links they follow ({name}); not scanned"
            )
            return False
        if target is not None and stored_sparse(target):
            report.unscanned(_sparse_reason(name))
        raw: bytes | None = None
        if target is not None and holds_file_data(target):
            judged = (target.offset, kind, _legacy_layout(name), _judged_by_content(name))
            if judged in reading.judged:
                return False
            reading.judged.add(judged)
            try:
                handle = reading.archive.extractfile(target)
                if handle is not None:
                    with handle:
                        raw = handle.read(_MEMBER_MAX_BYTES + 1)
            except (KeyError, tarfile.TarError, OSError, EOFError):
                raw = None
        if raw is None:
            report.unscanned(f"tar member could not be read ({name}); not scanned")
            return False
        return self._scan_member_data(report, (name,), raw, reading.budget, kind=kind)

    def _scan_member(  # noqa: PLR0913 — a checkpoint's pickle also takes the records it names
        self,
        report: _FileReport,
        archive: zipfile.ZipFile,
        info: zipfile.ZipInfo,
        budget: _OpcodeBudget,
        kind: _Member,
        *,
        storages: StorageSource | None = None,
    ) -> bool:
        """Scan one member and return whether the archive's opcode budget ran out in it.

        Only a stored or deflated member is opened; see `_unbounded_members` for bzip2 and LZMA.
        `storages` holds the records a checkpoint's `data.pkl` names; see `_scan_opcodes`.
        """
        name = info.orig_filename
        if info.compress_type == ZSTD_METHOD:
            report.unscanned(
                f"zip member {name} is zstd-compressed, which this scanner does not "
                "decompress; not scanned"
            )
            return False
        if info.compress_type not in _ZIP_OPENED_METHODS:
            report.unscanned(f"zip member could not be read ({name}); not scanned")
            return False
        try:
            with archive.open(info) as member:
                raw = member.read(_MEMBER_MAX_BYTES + 1)  # +1 byte reveals a cut member
        except _ZIP_ERRORS:
            # RuntimeError is what zipfile raises for an encrypted member. Either
            # way, one crafted member must never abort the whole scan (a DoS) nor
            # pass as clean — the bytes we couldn't read become a visible finding.
            report.unscanned(f"zip member could not be read ({name}); not scanned")
            return False
        return self._scan_member_data(
            report, _restored_names(info), raw, budget, kind=kind, storages=storages
        )

    def _scan_member_data(  # noqa: C901, PLR0911, PLR0913 — one outcome per way a member is read
        self,
        report: _FileReport,
        names: tuple[str, ...],
        raw: bytes,
        budget: _OpcodeBudget,
        *,
        kind: _Member,
        storages: StorageSource | None = None,
    ) -> bool:
        """Scan the bytes read from one member, known by `names`, the first named in a reason.

        A member named as a pickle a loader unpickles is read as one from its first byte,
        whatever that byte is; see `_scan_opcodes`.

        A member joblib would decompress is decompressed first. A member that starts as an
        NPY array file is read as one, since `np.load` reads it whatever it is named. One
        that is itself an archive, or is named as one, is read one level down; see
        `_scan_nested`. A member `pickle.load` reads is still read as a stream, since its bytes
        may be both, unless they were read as a zip: every loader opens bytes that start as a
        zip's local header as a zip, and an unpickler refuses the opcode they start with. The
        npz weights of a `.keras` archive are opened instead; see `_scan_keras_weights`. A
        legacy `storages` or `tensors` member of a tar is also read as torch reads it, pickles
        between raw bytes.
        """
        name = names[0]
        as_pickle = _member_reading(kind, names)
        limit = _MEMBER_MAX_BYTES
        member_data, cut = raw[:limit], len(raw) > limit
        held, held_cut = member_data, cut
        if kind is not _Member.PICKLE and any(_archive_named(each) for each in names):
            # Read as a loose file of its name is, never cleared by a first block of data.
            shaped = _nested_archive(member_data, kind)
            self._scan_nested(report, names, held, budget, cut=held_cut, shaped=shaped)
            return False
        judged = kind is _Member.SNIFFED and any(_judged_by_content(each) for each in names)
        unpacked = self._inflate_member(report, name, member_data, budget, kind=kind, judged=judged)
        if isinstance(unpacked, bool):
            return unpacked
        member_data, inflated_cut, limit = unpacked
        cut = cut or inflated_cut
        if member_data.startswith(NPY_MAGIC):
            return self._scan_npy_member(report, name, member_data, budget, cut=cut)
        if (
            report.keras
            and _KERAS_NPZ_WEIGHTS in names
            and member_data.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC))
        ):
            return self._scan_keras_weights(report, name, member_data, budget, cut=cut)
        shaped = _nested_archive(member_data, kind)
        if shaped or any(_archive_named(each) for each in names):
            opened = self._scan_nested(report, names, held, budget, cut=held_cut, shaped=shaped)
            if kind is not _Member.PICKLE or (opened and held.startswith(_ZIP_MAGIC)):
                return False
        _report_gguf(report, name, member_data)
        scan = _scan_opcodes(member_data, budget, as_pickle=as_pickle, cut=cut, storages=storages)
        if scan.end is not ParseEnd.OVER_BUDGET and (
            (kind is _Member.STORAGE and not _holds_a_pickle(member_data, scan, cut=cut))
            or (kind is _Member.SNIFFED and _bin_verdict(member_data, scan, cut=cut) is False)
        ):
            return False
        layout = _legacy_layout(name) if report.container == "tar" else None
        if layout is not None:
            walk = _walk_legacy(member_data, budget, storages=layout, cut=cut)
            return self._report_legacy_member(report, name, scan, walk, budget)
        report.found(scan.refs, name)
        report.unproven(scan.unproven, name)
        if scan.end is ParseEnd.OVER_BUDGET:
            report.unscanned(self._over_budget(report, budget, name))
        elif (
            scan.end is ParseEnd.RAN_OUT
            and not cut
            and (as_pickle is _AsPickle.NAMED or member_data.startswith(_PICKLE_HEADERS))
        ):
            # Readers that disagree on a member's length show one a pickle cut short;
            # a loader reading the longer one goes on past where this read ended. A
            # member a loader unpickles by its name is a pickle whatever it opens with.
            report.unscanned(
                f"{report.container} member is a pickle that ends before its STOP ({name}); "
                "not scanned past its end"
            )
        elif _left_a_pickle_unproven(scan.end, cut=cut):
            # A member that was still a pickle where this rule stopped. Silence here
            # was a bypass twice over: `torch.save` writes a ZIP, so an unresolvable
            # `STACK_GLOBAL` that a raw `.pkl` reports LOW for was quiet inside one —
            # and deflate turns the padding needed to reach the cap into kilobytes,
            # so hiding a global behind it cost nothing. Only a stream that was
            # *reading as a pickle* qualifies: a real checkpoint's tensor storages are
            # bigger than the cap and are not pickles, so they stay quiet.
            report.unscanned(self._unfinished(report, scan.end, name, limit))
        return scan.end is ParseEnd.OVER_BUDGET

    def _scan_nested(  # noqa: PLR0913 — the member, as read and as judged
        self,
        report: _FileReport,
        names: tuple[str, ...],
        data: bytes,
        budget: _OpcodeBudget,
        *,
        cut: bool,
        shaped: bool,
    ) -> bool:
        """Read a member that is, or is named as, an archive as a file so named; say if opened.

        One level down only, with the outer archive's budget and bounds: an archive inside
        a nested one, one cut at the member bound, and one named only by a path without a
        suffix, as an image layout names its layer blobs, are reported unread. One `shaped`
        as an archive that no reading opened or reported is unread too.
        """
        name = names[0]
        unread = f"{report.container} member is a nested archive ({name}); not scanned"
        if report.member is not None or all(not _member_suffix(each) for each in names):
            report.unscanned(unread)
            return False
        if cut:
            report.unscanned(
                f"{report.container} member is a nested archive larger than "
                f"{_MEMBER_MAX_BYTES} bytes ({name}); not scanned"
            )
            return False
        if report.allowance.left == 0:
            report.overdrawn(name)
            return False
        nested = report.nested(name, data, budget)
        reported = len(report.unread)
        self._read_nested(nested)
        if shaped and not nested.opened and len(report.unread) == reported:
            report.unscanned(unread)
        return nested.opened

    def _read_nested(self, report: _FileReport) -> None:
        """Read an archive found in a member as `run` reads a file of the member's name."""
        if report.head_only:
            self._read_head(report)
        elif report.keras:
            self._read_keras(report)
        else:
            name = report.file_name
            by_name = (
                report.suffix in _SUFFIXES
                or name.endswith(_TORCH_TAR_NAMES)
                or name.endswith(_COMPRESSED_MODEL_ENDINGS)
            )
            self._read(report, by_content=not by_name)

    def _inflate_member(  # noqa: PLR0911, PLR0913 — one outcome per way decompressing ends
        self,
        report: _FileReport,
        name: str,
        data: bytes,
        budget: _OpcodeBudget,
        *,
        kind: _Member,
        judged: bool,
    ) -> tuple[bytes, bool, int] | bool:
        """Decompress a member joblib would decompress, within the archive's bounds.

        Returns the bytes to read, whether they were cut and the bound they were cut at,
        which for a member not decompressed are its own; or, when the member was reported
        unscanned or shown to hold no model, whether the archive's bound ran out in it. A
        tensor storage is never decompressed, since no loader opens it as a file. A member
        `judged` by its content that is zstd is unread, as a loose file so named is.
        """
        unchanged = data, False, _MEMBER_MAX_BYTES
        zstd = judged and codec_first(data[:_MAGIC_SNIFF_BYTES]) == "zstd"
        if kind is _Member.STORAGE or not (zstd or compressed(data)):
            return unchanged
        if kind is _Member.SNIFFED and not zstd and _decompresses_to_data(data, budget):
            return False
        bound = min(_MEMBER_MAX_BYTES, _MAX_PICKLE_BYTES - budget.inflated)
        if bound <= 0:
            report.unscanned(
                f"{report.container} members decompress to more than {_MAX_PICKLE_BYTES} "
                f"bytes, the bound for one archive; {name} and the members after it not scanned"
            )
            return True
        room = report.room(bound)
        inflated = (
            _ZSTD_UNDECODED
            if zstd
            else inflate(io.BytesIO(data), data, limit=room, input_limit=len(data))
        )
        if inflated is None:
            return unchanged
        if inflated.data is None:
            report.unscanned(
                f"{report.container} member is {inflated.codec}-compressed in a form this "
                f"scanner cannot decompress ({name}); not scanned"
            )
            return False
        budget.inflated += len(inflated.data)
        report.charge(len(inflated.data))
        if room < bound and inflated.filled:
            report.overdrawn(f"{name} and the members after it")
            return True
        reported = kind is _Member.PICKLE or inflated.data.startswith(_PICKLE_HEADERS)
        if inflated.shortfall is not None and not inflated.filled and (inflated.cut or reported):
            report.unscanned(
                f"{report.container} member is {inflated.codec}-compressed and "
                f"{inflated.shortfall} ({name}); not scanned past that point"
            )
            return inflated.data, False, room
        return inflated.data, inflated.cut, room

    def _report_legacy_member(
        self,
        report: _FileReport,
        name: str,
        scan: _OpcodeScan,
        walk: _LegacyWalk,
        budget: _OpcodeBudget,
    ) -> bool:
        """Report a legacy `storages` or `tensors` member, walked as `torch.load` reads it.

        What `scan` read of it as back-to-back pickles is reported too, since it may reach
        a pickle the walk does not. Returns whether the archive's opcode budget ran out.
        """
        report.found(scan.refs, name)
        report.found(walk.refs, name)
        report.unproven(dict.fromkeys((*scan.unproven, *walk.unproven)), name)
        if ParseEnd.OVER_BUDGET in (scan.end, walk.end):
            report.unscanned(self._over_budget(report, budget, name))
            return True
        if _left_a_pickle_unproven(walk.end, cut=walk.cut):
            report.unscanned(self._unfinished(report, walk.end, name, _MEMBER_MAX_BYTES))
        elif walk.cut:
            report.unscanned(
                f"tar member holds pickles past its first {_MEMBER_MAX_BYTES} bytes ({name}); "
                "not scanned past that point"
            )
        elif walk.unfollowed is not None:
            report.unscanned(
                "tar member interleaves pickles with raw bytes in a layout this scanner "
                f"cannot follow ({name}); not scanned past byte {walk.unfollowed}"
            )
        return False

    def _scan_npy_member(  # noqa: PLR0913 — a member cut below the member bound names its own
        self,
        report: _FileReport,
        name: str,
        data: bytes,
        budget: _OpcodeBudget,
        *,
        cut: bool,
        limit: int | None = None,
    ) -> bool:
        """Scan one NPY member of an archive; return whether the opcode budget ran out in it.

        Its data is declared a pickle when its dtype holds objects, so a stream that does
        not parse to its end is left unread, as a raw pickle file's would be. `limit` is
        the bound `data` was cut at, when `cut` says it was and it is not the member bound.
        """
        try:
            header_start, header_end = npy_header_span(data)
            # Parsing a header literal costs more than reading opcodes, so its bytes are
            # spent from the archive's budget before it is parsed.
            budget.spent += header_end - header_start
            header = None if budget.spent > budget.limit else read_npy_header(data)
        except NpyHeaderError as error:
            report.unscanned(
                f"{report.container} member has a malformed NPY header ({name}: {error})"
            )
            return False
        if header is None:
            report.unscanned(self._over_budget(report, budget, name))
            return True
        if not header.holds_objects:
            return False
        scan = _scan_opcodes(data[header.data_offset :], budget, as_pickle=_AsPickle.NAMED, cut=cut)
        report.found(scan.refs, name)
        report.unproven(scan.unproven, name)
        if scan.end is ParseEnd.OVER_BUDGET:
            report.unscanned(self._over_budget(report, budget, name))
            return True
        if cut or scan.end in _UNFOLLOWED_ENDS:
            end = ParseEnd.RAN_OUT if cut else scan.end
            bound = _MEMBER_MAX_BYTES if limit is None else limit
            report.unscanned(self._unfinished(report, end, name, bound))
        elif scan.truncated and not scan.refs:
            report.unscanned(
                f"{report.container} member is an array of Python objects whose data is "
                f"not a pickle stream ({name}); not scanned"
            )
        return False

    def _scan_keras_weights(
        self, report: _FileReport, name: str, data: bytes, budget: _OpcodeBudget, *, cut: bool
    ) -> bool:
        """Scan the arrays of a `.keras` archive's npz weights; return whether the budget ran out.

        Keras opens this member with `np.load(..., allow_pickle=True)`, which unpickles an
        array of Python objects whatever Keras' safe mode says, so the arrays' pickles are
        judged as any other's. An npz that cannot be listed or read is reported unscanned.
        """
        if cut:
            report.unscanned(
                f"{report.container} member is an .npz larger than {_MEMBER_MAX_BYTES} bytes "
                f"({name}); not scanned"
            )
            return False
        handle = io.BytesIO(data)
        try:
            refusal = zip_listing_refusal(
                handle,
                max_entries=_ARCHIVE_MAX_ENTRIES,
                max_directory_bytes=_ZIP_DIRECTORY_MAX_BYTES,
            )
            if refusal is not None:
                report.unscanned(
                    f"{report.container} member is an .npz this scanner refuses to list "
                    f"({name}: {refusal}); not scanned"
                )
                return False
            with zipfile.ZipFile(handle) as weights:
                declared = declared_directory_start(handle)
                if declared != weights.start_dir:
                    report.unscanned(
                        f"{report.container} member is an .npz zip readers would disagree on "
                        f"({name}): its central directory is read at byte {weights.start_dir}, "
                        "while its end record declares "
                        f"{'no readable offset' if declared is None else f'byte {declared}'}; "
                        "not scanned"
                    )
                    return False
                return self._scan_npz_arrays(report, name, weights, budget)
        except _ZIP_ERRORS as error:
            report.unscanned(
                f"{report.container} member is no .npz this scanner reads "
                f"({name}: {type(error).__name__}); not scanned"
            )
            return False

    def _scan_npz_arrays(
        self, report: _FileReport, name: str, weights: zipfile.ZipFile, budget: _OpcodeBudget
    ) -> bool:
        """Scan each NPY member of the npz open as `weights`; return whether the budget ran out.

        `np.load` returns a member that is no NPY file as its bytes, so only NPY members are
        read on. What the members decompress to is bounded in total, and spent from the
        archive's bound on decompressed bytes: an npz is a zip, so a small one may inflate
        without end. A member compressed otherwise than `np.savez` writes is never opened,
        since `zipfile` decompresses bzip2 and LZMA without bounding what a read returns.
        """
        members = weights.infolist()
        foreign = [info for info in members if info.compress_type not in _SAVED_METHODS]
        if foreign:
            report.unscanned(
                f"{report.container} member is an .npz holding {len(foreign)} member(s) "
                "compressed in a form `np.savez` never writes, which this scanner does not "
                f"decompress ({name}/{foreign[0].orig_filename} first); not scanned"
            )
        room = report.room(max(0, min(_MEMBER_MAX_BYTES, _MAX_PICKLE_BYTES - budget.inflated)))
        left = room
        for info in members:
            if info.compress_type not in _SAVED_METHODS:
                continue
            inner = f"{name}/{info.orig_filename}"
            # `zipfile` inflates up to one read block to serve even a short read of a
            # deflated member.
            if left < _PEEK_HEAD_BYTES:
                report.unscanned(self._npz_over_bound(report, name, inner, room))
                return False
            left -= _PEEK_HEAD_BYTES
            budget.inflated += _PEEK_HEAD_BYTES
            report.charge(_PEEK_HEAD_BYTES)
            try:
                with weights.open(info) as member:
                    head = member.read(len(NPY_MAGIC))
                    if head != NPY_MAGIC:
                        continue
                    rest = member.read(left + 1)  # +1 byte reveals a cut member
            except _ZIP_ERRORS:
                # One member `np.load` cannot read leaves every other one loadable.
                report.unscanned(
                    f"{report.container} member could not be read ({inner}); not scanned"
                )
                continue
            over = len(rest) > left
            rest = rest[:left]
            left -= len(rest)
            budget.inflated += len(rest)
            report.charge(len(rest))
            if self._scan_npy_member(report, inner, head + rest, budget, cut=over, limit=room):
                return True
            if over:
                report.unscanned(self._npz_over_bound(report, name, inner, room))
                return False
        return False

    def _npz_over_bound(self, report: _FileReport, name: str, inner: str, room: int) -> str:
        """Say why an npz's members from `inner` on were not read: they inflate past `room`."""
        return (
            f"{report.container} member is an .npz whose members decompress to more than "
            f"{room} bytes ({name}); {inner} and the members after it not scanned"
        )

    def _over_budget(self, report: _FileReport, budget: _OpcodeBudget, name: str) -> str:
        return (
            f"{report.container} members hold more than {budget.limit} pickle opcodes, the "
            f"bound for an archive of this size; {name} and the members after it not scanned"
        )

    def _unfinished(self, report: _FileReport, end: ParseEnd, name: str, limit: int) -> str:
        member = f"{report.container} member"
        if end is ParseEnd.RAN_OUT:
            return (
                f"{member} is a pickle larger than {limit} bytes ({name}); "
                f"not scanned past that point"
            )
        if end is ParseEnd.CROSSED_FRAME:
            return f"{member} holds a {_CROSSED_FRAME_SUMMARY} ({name})"
        if end is ParseEnd.EXTENSION:
            return (
                f"{member} is a pickle that names a callable by an extension-registry code "
                f"this scanner cannot resolve ({name})"
            )
        return f"{member} is a pickle with an operand this scanner cannot resolve ({name})"

    def _critical(self, report: _FileReport) -> Finding | None:
        """One finding naming every callable the file imports; None when it imports none.

        The summary opens with a digest of the whole callable set, so the fingerprint a
        waiver matches moves when one callable is swapped for another, even one past
        the evidence bound that cuts a long listing.
        """
        if not report.imports:
            return None
        callables = sorted({ref for ref, _members in report.imports})
        # A pickle string and a tar name may hold lone surrogates, which strict UTF-8 refuses.
        listed = "\n".join(callables).encode("utf-8", "surrogatepass")
        digest = hashlib.sha256(listed).hexdigest()[:_SET_DIGEST_HEX]
        file = report.path.name
        where = sorted(
            f"{ref} in {file}"
            + ("::" + _NESTED_SEPARATOR.join(map(_spelled_part, members)) if members else "")
            for ref, members in report.imports
        )
        return Finding(
            rule_id=_RULE_ID,
            severity=self.meta.severity,
            title=self.meta.title,
            taxonomy=self.meta.taxonomy,
            target_ref=str(report.path),
            evidence=Evidence(
                summary=(
                    f"unpickling imports {len(callables)} non-allowlisted callable(s) "
                    f"(set {digest}): {', '.join(callables)}"
                ),
                detail="; ".join(where),
            ),
        )
