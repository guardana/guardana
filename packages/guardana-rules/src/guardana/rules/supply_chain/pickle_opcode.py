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
from collections.abc import Generator, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path
from typing import IO, BinaryIO

from guardana.core.formats import find_hdf5_signature
from guardana.core.formats._stream import may_be_a_file
from guardana.core.formats.content import HEAD_MAX_BYTES, raw_pickle_imports
from guardana.core.formats.names import extracted_name as _extracted_name
from guardana.core.formats.names import file_suffix, folded
from guardana.core.formats.zip_end import FURTHEST_END_RECORD, holds_end_record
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
    UNSIGNED_CODECS,
    Inflated,
    InflateError,
    InflatingReader,
    compressed,
    decompress,
    inflate,
    may_decompress,
    named_after,
    tar_codec,
    unsigned_codec,
)
from guardana.rules.supply_chain._forms import (
    GGUF,
    KERAS,
    KERAS_HDF5,
    KERAS_MEMBERS,
    PACKED_LISTINGS,
    PICKLE,
    PYTORCH,
    SHARED_SUFFIXES,
    ZIP,
    opens_as_hdf5,
)
from guardana.rules.supply_chain._leads import unread_component, unscanned_verdict
from guardana.rules.supply_chain._npy import (
    NPY_MAGIC,
    NPY_MAX_HEADER_BYTES,
    NPY_PREFIX_BYTES,
    NpyHeaderError,
    npy_header_span,
    read_npy_header,
)
from guardana.rules.supply_chain._opcodes import (
    SkimLimitError,
    SpelledInt,
    names_a_module,
    read_opcode,
    read_opcodes,
    skim_argument,
)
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
    BoundedZipFile,
    LastBytes,
    ZipEnd,
    data_start,
    declared_directory_start,
    decoded_disagreement,
    is_zip,
    member_disagreement,
    member_end,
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
_LONE_CODEC_SUFFIXES = frozenset({*_CODEC_SUFFIXES, ".lz4", *_ZSTD_SUFFIXES})
"""Suffixes of one compressed file, which decompresses to the name before them."""
_MAX_CODECS = 2
"""Codecs a file is read through, one inside the other; data can decompress to itself."""
_TOO_MANY_CODECS = "file is compressed more than twice; not scanned"
_ONLY_UNCOMPRESSED = "holds a model this scanner opens only uncompressed; not scanned"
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
_PERSISTENT_OPS = frozenset({"PERSID", "BINPERSID"})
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
_SUFFIXES_READ_APART = frozenset({"", _KERAS_SUFFIX, _PLAIN_ZIP_SUFFIX, _TAR_SUFFIX, _PT2_SUFFIX})
"""Suffixes that each have a file read in a way no other name that says as much of it does."""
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
    "pickle with nested frames, an opcode crossing a frame boundary or a STOP before the "
    "frame ends, where unpicklers resume at different places; not scanned in full"
)
_TOO_MANY_OPCODES = "pickles started by frames exceed this file's opcode limit; not scanned in full"
_NO_OBJECT_STREAM = "array of Python objects whose data is not a pickle stream"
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
_CALLS_APART_FROM_IMPORTS = frozenset({*_CALLABLE_DEPTH, "OBJ"})
_MAKING_CALLS = _CALLS_APART_FROM_IMPORTS | {"INST"}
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

    calls: bool = False
    """Whether it made a call with an opcode that is no import too, as INST is."""

    stops: int = 0
    """How many STOPs it read, up to as many pickles as a load reads one after another."""

    imports_by_first_stop: bool = False
    """Whether it imports a module by its first STOP, where a load returns."""

    calls_by_a_stop: bool = False
    """Whether it imports a module and makes a call by one of those STOPs."""

    kept: tuple[int, int] | None = None
    """How many imports and unproven states it recorded before the first code it read on past."""

    outer_frame_end: int = 0
    """Where the first frame that another one opened inside ends; 0 without one. An unpickler
    that does not refuse the inner frame drops what is left of the outer one at a read that
    crosses its end."""

    returns_legacy_magic: bool = False
    """Whether the last STOP returned the legacy magic number, and nothing was left below it."""

    named: dict[tuple[str, str], tuple[str | None, bool]] = field(default_factory=dict)
    """Each global it imported: its reference when not allowlisted, and whether its name is a
    real dotted one. A memo repeats a name for a few bytes, so a repeat costs a lookup, never
    work or memory that grows with the name."""

    stack: list[_Value] = field(default_factory=list)
    marks: list[int] = field(default_factory=list)
    memo: dict[int, _Value] = field(default_factory=dict)
    lost_slots: set[int] = field(default_factory=set)
    """Memo slots that are filled with an object this reading no longer knows."""

    def lose_memo(self) -> None:
        """Forget what the memo holds, but not which slots are filled, since MEMOIZE counts them."""
        self.lost_slots.update(self.memo)
        self.memo.clear()

    def open_frame(self, at: int, size: int, *, outer_end: int) -> int:
        """Return where a frame of `size` bytes from `at` ends; note one inside another."""
        if at < outer_end:
            self.outer_frame_end = self.outer_frame_end or outer_end
        return at + size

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
            self.calls = self.calls or name in _CALLS_APART_FROM_IMPORTS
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
            if self.stops <= _LEGACY_PICKLES:
                imports = self.imports_a_module
                self.imports_by_first_stop = self.imports_by_first_stop or (
                    imports and self.stops == 0
                )
                self.calls_by_a_stop = self.calls_by_a_stop or (imports and self.calls)
                self.stops += 1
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

    @property
    def imports_a_module(self) -> bool:
        """Whether it imports what is not allowlisted by a name a module may have.

        Prose spells an import too, so until the pickle makes a call, a name that starts with a
        space, an unprintable character or an empty part does not count.
        """
        return any(
            ref is not None
            and "\0" not in module
            and (self.calls or _reads_as_a_name(ref[:_NAME_READ]))
            for (module, _), (ref, _) in self.named.items()
        )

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
            self.stack.append(self.top())
        elif name in _MEMO_GET:
            self.stack.append(self.memo.get(arg) if isinstance(arg, int) else None)
        elif name in _MEMO_PUT_INDEXED:
            if not isinstance(arg, int):
                raise UnparseableStreamError(f"{name} with an index too long to keep")
            self._memo_put(arg)
        elif name == "MEMOIZE":
            self._memo_put(len(self.memo) + len(self.lost_slots))
        else:
            return False
        return True

    def _fence(self) -> int:
        return self.marks[-1] if self.marks else 0

    def _pop(self) -> _Value:
        if len(self.stack) <= self._fence():
            raise _RefusedError(f"stack underflow at a {len(self.stack)}-deep stack")
        return self.stack.pop()

    def top(self) -> _Value:
        """Return the newest object; raise where an unpickler finds none above the last MARK."""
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

    def _memo_put(self, index: int) -> None:
        # Every put takes its slot even for an untracked object: MEMOIZE numbers the
        # next slot by how many are filled, so a skipped one shifts every later index.
        value = self.top()
        self.lost_slots.discard(index)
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
    budget (`OVER_BUDGET`), one with a read that crosses the end of a frame, a frame inside
    another or a STOP before the end of its frame (`CROSSED_FRAME`), which unpicklers resume
    from different places, and one read as a pickle that names a callable by an
    extension-registry code (`EXTENSION`), which only the loading process can resolve.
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
    inflatable: int = 0
    """Bytes its compressed members may decompress to."""
    inflated: int = 0
    """Bytes they decompressed to so far."""
    over: bool = False
    """Whether a read was refused, so that nothing after it in the archive can be read."""

    def spend(self, count: int = 1) -> bool:
        """Count `count` more opcodes, unless they pass the limit; say if they were counted."""
        if self.spent + count > self.limit:
            self.over = True
            return False
        self.spent += count
        return True


_PICKLE_HEADERS = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
_PROTOCOL_HEADERS = (b"\x80\x00", b"\x80\x01", *_PICKLE_HEADERS)
"""A PROTO opcode an unpickler accepts, which only protocol 2 and later write."""
_IDENTIFIER = re.compile(r"[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+")
_HYPHENATED_IMPORT = re.compile(r"[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*\.[A-Za-z_]\w*")
"""An import from a module file whose name has a hyphen, which only an import by name reaches."""
_NAME_READ = 512
"""How much of an import's name is judged, more than a file name may hold."""
_NO_TEXT = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f]")
"""A control byte other than white space and the escape that starts a colour code."""
_TEXT_READ = 4096
"""How much of a file is read to tell text from a pickle."""
_BIN_PROBE_BYTES = 64 * 1024
"""How much of a `.bin` is read to decide whether it is a pickle at all."""


_UNFOLLOWED_ENDS = frozenset({ParseEnd.UNRESOLVABLE, ParseEnd.CROSSED_FRAME, ParseEnd.EXTENSION})


def _unproven_pickle(scan: "_OpcodeScan") -> bool:
    """Whether a pickle hides an operand, crosses a frame, uses a code or applies a state.

    The state is one this rule cannot prove safe.
    """
    return (
        bool(scan.unproven)
        or scan.end in {ParseEnd.CROSSED_FRAME, ParseEnd.EXTENSION, ParseEnd.OVER_BUDGET}
        or (scan.end is ParseEnd.UNRESOLVABLE and not scan.short_stack)
    )


def _names_a_dotted_callable(refs: Iterable[str]) -> bool:
    """Whether any reference is an import with a real dotted name, each distinct one tested once.

    A memo repeats a reference for a few bytes, so testing every copy would cost its length
    for each repeat.
    """
    return any(_IDENTIFIER.fullmatch(ref) for ref in dict.fromkeys(refs))


def _reads_as_a_name(name: str) -> bool:
    """Whether `name` is printable, holds no space and has no empty part between its dots."""
    return (
        name.isprintable()
        and " " not in name
        and ".." not in name
        and not name.startswith(".")
        and not name.endswith(".")
    )


def _reads_as_text(data: bytes) -> bool:
    """Whether `data` is text in any encoding that keeps ASCII, with or without colour codes."""
    text = data.rstrip(b"\0\x1a")
    return bool(text) and _NO_TEXT.search(text) is None


def _imports_by_an_odd_name(head: bytes, scan: "_OpcodeScan") -> bool:
    """Whether a pickle imports a module whose name no `import` statement can spell.

    Any name counts once the pickle ends as one. In a stream that breaks off only a name with
    hyphens does, and not in lines of text or the header of a tar.
    """
    return scan.imported_to_a_stop or (
        (scan.called or not (_reads_as_text(head[:_TEXT_READ]) or _opens_as_tar(head)))
        and any(_HYPHENATED_IMPORT.fullmatch(ref) for ref in dict.fromkeys(scan.refs))
    )


def _bin_verdict(head: bytes, scan: "_OpcodeScan", *, cut: bool) -> bool | None:
    """Whether a file of no known format is a pickle: True, False, or None to read on.

    A pickle of protocol 2 to 5 says so in its first two bytes, and stays one when an
    unpickler would refuse it past a flagged import or a state this rule cannot prove,
    because a load runs those before it refuses. One without that header is taken for a
    pickle when it imports a callable with a real dotted name, imports by an odd name as a
    pickle and not as text, hides the operands of an import, is a tar whose header imports,
    or applies such a state beside an import with a real dotted name, because a few random
    bytes in a thousand parse as some opcode stream, and those end on a short stack or apply
    a state without spelling an import.
    """
    if head.startswith(_PICKLE_HEADERS):
        return scan.end is not ParseEnd.NOT_PICKLE or bool(scan.refs or scan.unproven)
    if (
        _names_a_dotted_callable(scan.refs)
        or _imports_by_an_odd_name(head, scan)
        or _unproven_pickle(scan)
        or _tar_header_imports(head, scan)
    ):
        return True
    if scan.end is ParseEnd.RAN_OUT and cut:
        return None
    return False


_TAR_TEXT_FIELDS = (slice(0, 100), slice(157, 257), slice(265, 297), slice(297, 329))
"""The name, link name, user and group of a tar header."""
_CONTROL_BYTE = re.compile(rb"[\x00-\x1f\x7f]")


def _tar_header_imports(head: bytes, scan: "_OpcodeScan") -> bool:
    """Whether `head` is a tar whose header was written to be read as a pickle that imports.

    A header starts with a member's name, so most start as some opcode, which then reads the
    member's own text as an import. An importing header needs a control byte in a text field.
    """
    return (
        bool(scan.refs)
        and any(_CONTROL_BYTE.search(head[field].rstrip(b"\0")) for field in _TAR_TEXT_FIELDS)
        and _opens_as_tar(head)
    )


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
            return is_zip(handle)
    except OSError:
        return False


_GGUF_UNREAD = (
    "file named as a pickle or array also starts as GGUF, which `llama.cpp` opens under any "
    "name; GGUF not scanned"
)
_HDF5_UNREAD = (
    "file named as a pickle or array may also open as HDF5, which Keras and `h5py` find "
    "behind other data; HDF5 not scanned"
)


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

    imported_to_a_stop: bool = False
    """Whether a pickle a load reads reaches its STOP and imports a module, and is not text."""

    called: bool = False
    """Whether any pickle in it made a call."""

    @property
    def truncated(self) -> bool:
        """Whether the stream failed to end cleanly, for any reason."""
        return self.end is not ParseEnd.COMPLETE


def _stops_after_an_import(machine: _PickleMachine, one: "_OneScan", data: bytes, at: int) -> bool:
    """Whether a pickle read up to `at` reaches a STOP after an import, and is not text."""
    if machine.calls_by_a_stop or (
        one.end is ParseEnd.COMPLETE and machine.calls and machine.imports_a_module
    ):
        return True
    if not machine.imports_by_first_stop or _opens_as_tar(data):
        return False
    # Text goes on past a full stop that reads as a STOP.
    stop = one.embedded[0][0] if one.embedded else at
    return not _reads_as_text(data[stop : stop + _TEXT_READ])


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
    imported_to_a_stop = called = False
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
            tentative=not (named or headed or storage_data)
            and (ordinal != 0 or as_pickle is _AsPickle.SNIFFED),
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
        called = called or machine.calls
        if ordinal is not None and ordinal <= legacy and not imported_to_a_stop:
            imported_to_a_stop = _stops_after_an_import(machine, one, data, stream.tell())
        starts.held_a_frame(machine.outer_frame_end)
        for stop, frame_end in one.embedded:
            # Read from the end of the embedded pickle afresh too, as a loader that
            # restarts there would.
            starts.add(stop, forked=True)
            starts.frame(frame_end, after=stop)
        if one.end is not ParseEnd.COMPLETE:
            if not (after_complete and _ends_as_data(one)):
                starts.ended(one.end, short_stack=one.short_stack)
            continue
        after = stream.tell()
        if after > start:
            following = None if ordinal is None else ordinal + 1
            starts.add(after, forked=forked, first=True, ordinal=following)
        starts.frame(one.frame_end, after=after)
    return _OpcodeScan(
        refs,
        starts.worst[0],
        short_stack=starts.worst[1],
        unproven=tuple(unproven),
        imported_to_a_stop=imported_to_a_stop,
        called=called,
    )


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

    def frame(self, frame_end: int, *, after: int) -> None:
        """Count a frame that ends past the STOP before `after`, and read from its end too.

        An unpickler that read the whole frame from the file resumes at its end, one that
        buffers ahead resumes after the STOP, and one asked for the next pickle reads on in the
        frame. No pickler ends a pickle inside a frame, so a bounded number is read.
        """
        if frame_end <= after:
            return
        if frame_end > self.size:
            self.ended(ParseEnd.RAN_OUT)
            return
        self.ended(ParseEnd.CROSSED_FRAME)
        if self.frames < _MAX_FRAME_STARTS:
            self.frames += 1
            self.add(frame_end, forked=True)

    def held_a_frame(self, outer_frame_end: int) -> None:
        """Count a frame another one opened inside, by where it ends; 0 stands for none."""
        if outer_frame_end:
            within = outer_frame_end <= self.size
            self.ended(ParseEnd.CROSSED_FRAME if within else ParseEnd.RAN_OUT)

    def ended(self, end: ParseEnd, *, short_stack: bool = False) -> None:
        """Keep how one read ended, when it leaves more unproven than any before it."""
        self.worst = max(self.worst, (end, short_stack), key=_severity)


_SEVERITY = {
    ParseEnd.COMPLETE: 0,
    ParseEnd.NOT_PICKLE: 1,
    ParseEnd.RAN_OUT: 2,
    ParseEnd.UNRESOLVABLE: 3,
    ParseEnd.CROSSED_FRAME: 4,
    ParseEnd.EXTENSION: 5,
    ParseEnd.OVER_BUDGET: 6,
}


def _severity(outcome: tuple[ParseEnd, bool]) -> int:
    """Rank how a stream ended: an end that leaves more unproven outranks one that leaves less.

    Data runs short of operands as it is refused, so neither hides a read that ran out.
    """
    end, short_stack = outcome
    return _SEVERITY[ParseEnd.NOT_PICKLE if short_stack else end]


@dataclass(slots=True)
class _OneScan:
    """How reading one pickle ended."""

    end: ParseEnd = ParseEnd.COMPLETE
    short_stack: bool = False
    """Whether an `UNRESOLVABLE` end was for lack of operands."""

    frame_end: int = 0
    """Where the last frame it opened ends; 0 without one."""

    embedded: list[tuple[int, int]] = field(default_factory=list)
    """Where each STOP that ended a pickle read in the middle of this one falls, and where the
    last frame opened before it ends."""


def _ends_as_data(one: _OneScan) -> bool:
    """Whether a read ended as bytes that are no pickle end: refused, or short of operands."""
    return one.end is ParseEnd.NOT_PICKLE or (one.end is ParseEnd.UNRESOLVABLE and one.short_stack)


def _step(machine: _PickleMachine, op: pickletools.OpcodeInfo, arg: object) -> _OneScan | None:
    """Apply one opcode; return how the pickle ended when it cannot go on, else None."""
    try:
        machine.step(op, arg)
        if machine.passed and machine.kept is None:
            machine.kept = (len(machine.refs), len(machine.unproven))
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
    that imports one. Otherwise it keeps no import or state it read after the code, and ends
    as bytes that are no pickle when the read was refused or ran short of operands as such
    bytes do; any other end stands.
    """
    one = _read_one(stream, machine, budget, embedded=embedded)
    if not machine.passed or machine.kept is None:
        return one
    if one.end in {ParseEnd.COMPLETE, ParseEnd.EXTENSION}:
        # A machine reading on past a code ends `EXTENSION` only where it calls what the
        # code named, which an unpickler does before whatever breaks the stream later.
        one.end = ParseEnd.EXTENSION
        return one
    refs, unproven = machine.kept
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
        return _OneScan(one.end, embedded=one.embedded)
    return _OneScan(ParseEnd.NOT_PICKLE, embedded=one.embedded)


def _broken_off(stream: io.BytesIO, size: int) -> ParseEnd:
    """Say how a failed read ended.

    The reader reads through the buffer as it goes, so a parse sitting at the end of it wanted
    bytes the caller did not have; one that broke earlier was reading something that is not an
    opcode stream at all.
    """
    return ParseEnd.RAN_OUT if stream.tell() >= size else ParseEnd.NOT_PICKLE


def _read_one(
    stream: io.BytesIO, machine: _PickleMachine, budget: _OpcodeBudget | None, *, embedded: bool
) -> _OneScan:
    """Read one pickle as `_scan_one` does, without judging a code it read on past."""
    with stream.getbuffer() as view:
        size = len(view)
    ops = read_opcodes(stream)
    frame_end = 0
    stops: list[tuple[int, int]] = []
    while True:
        if budget is not None and not budget.spend():
            return _OneScan(ParseEnd.OVER_BUDGET, frame_end=frame_end, embedded=stops)
        at = stream.tell()
        try:
            op, arg = next(ops)
        except StopIteration:
            # Nothing after the STOP means no embedded pickle follows it, as `load_stop` ends there.
            if stream.tell() >= size or not (embedded and (machine.stack or machine.marks)):
                return _OneScan(frame_end=frame_end, embedded=stops)
            # The embedded pickle had its own memo, so what this one stored is unknown now.
            stops.append((stream.tell(), frame_end))
            machine.lose_memo()
            ops = read_opcodes(stream)
            continue
        except (ValueError, OSError):
            op, arg = None, None
        if at < frame_end < stream.tell():
            # The C unpickler drops what is left of the frame and reads on from the file, or
            # refuses the read as the Python one does, so what comes next is not known here.
            return _OneScan(ParseEnd.CROSSED_FRAME, frame_end=frame_end, embedded=stops)
        if op is None:
            return _OneScan(_broken_off(stream, size), frame_end=frame_end, embedded=stops)
        if op.name == "FRAME" and isinstance(arg, int):
            frame_end = machine.open_frame(stream.tell(), arg, outer_end=frame_end)
        stopped = _step(machine, op, arg)
        if stopped is not None:
            stopped.frame_end, stopped.embedded = frame_end, stops
            return stopped


_FOLLOWED_MAX_OPCODES = 10_000
"""Opcodes followed in a file of another format, whose bytes stop reading as a pickle early."""


def unpickles_into_an_import(handle: BinaryIO, size: int, *, text: bool = False) -> bool:
    """Whether an unpickler given the open file of another format imports from it, or may.

    That format's own first bytes may spell an opcode, so only what an unpickler goes on to
    import tells a pickle hidden there from such a file. Its path is followed through the whole
    file to the first import, whatever that names, and one that cannot be followed so far
    counts as an import. The pickle after one that ends is followed too, as a legacy
    `torch.load` reads several.

    `text` says that format may start with free text, so an import spelled on lines of its own
    counts only when it names a dotted callable.
    """
    handle.seek(0)
    budget = _OpcodeBudget(_FOLLOWED_MAX_OPCODES)
    try:
        while handle.tell() < size:
            if _follow_to_an_import(handle, size, budget, text=text):
                return True
    except (_ExtensionCodeError, SkimLimitError):
        return True
    except UnparseableStreamError as end:
        return not isinstance(end, _ShortStackError)
    except (_RefusedError, ValueError):
        return False
    return False


def _follow_to_an_import(handle: BinaryIO, size: int, budget: _OpcodeBudget, *, text: bool) -> bool:
    """Read one pickle up to its STOP; return early, and `True`, at the first import it makes.

    Raises `UnparseableStreamError` where the read cannot go on as an unpickler would.
    """
    first = handle.tell() == 0
    machine = _PickleMachine([], tentative=True)
    frame_end = 0
    while True:
        op = read_opcode(handle)
        _refuse_without_argument(op, machine, first=first)
        arg = _skim_in_frame(handle, op, size, frame_end)
        if not budget.spend():
            raise UnparseableStreamError("more opcodes than are followed")
        if op.name in _IMPORTS_BY_ARG:
            # INST too: the pure-Python unpickler imports before it looks for the MARK.
            if text and _IDENTIFIER.fullmatch(str(arg).replace(" ", ".", 1)) is None:
                raise _RefusedError("lines of text, which name no callable")
            return True
        if op.name == "FRAME" and isinstance(arg, int):
            frame_end = _frame_after(handle.tell(), arg, outer_end=frame_end, size=size)
        machine.step(op, arg)
        if machine.named:
            ((module, _),) = machine.named
            if not names_a_module(module):
                raise _RefusedError("a name that no module has")
            return True
        if op.name == "STOP":
            if frame_end > handle.tell():
                raise UnparseableStreamError("a STOP inside a frame")
            return False


def _refuse_without_argument(
    op: pickletools.OpcodeInfo, machine: _PickleMachine, *, first: bool
) -> None:
    """Refuse an opcode every loader refuses whatever its argument, which may be a long one.

    That is a PUT with nothing to store, and a persistent id in the `first` pickle: a loader
    given no lookup for one takes none, and `torch.load` gives one only for the pickles that
    follow a legacy file's first.
    """
    if op.name == "PUT":
        machine.top()
    if first and op.name in _PERSISTENT_OPS:
        raise _RefusedError(f"{op.name} without a lookup for persistent ids")


def _skim_in_frame(
    handle: BinaryIO, op: pickletools.OpcodeInfo, size: int, frame_end: int
) -> object:
    """Read or pass over the argument of `op`, whose code was just read, within its frame.

    The C unpickler drops what is left of a frame at a read that crosses its end and reads on
    from the file. An argument refused inside a frame may be one it reads there instead, since
    a line is refused before its end is found.
    """
    framed = handle.tell() < frame_end < size
    try:
        arg = skim_argument(handle, op, size)
    except ValueError:
        if framed:
            raise UnparseableStreamError("an argument refused inside a frame") from None
        raise
    if framed and handle.tell() > frame_end:
        raise UnparseableStreamError("a read that crosses the end of a frame")
    return arg


def _frame_after(at: int, length: int, *, outer_end: int, size: int) -> int:
    """Return where the frame of `length` bytes from `at` ends.

    One inside another the pure-Python unpickler refuses. The C one reads on in it, unless the
    outer one runs past the `size` bytes of the file.
    """
    if at >= outer_end:
        return at + length
    if outer_end > size:
        raise _RefusedError("a frame inside one that runs past the end of the file")
    raise UnparseableStreamError("a frame inside another")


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
        self.nested_frames = False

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
        self.nested_frames = self.nested_frames or machine.outer_frame_end > 0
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
    if reader.nested_frames and _SEVERITY[walk.end] < _SEVERITY[ParseEnd.CROSSED_FRAME]:
        walk = dataclasses.replace(walk, end=ParseEnd.CROSSED_FRAME)
    return dataclasses.replace(walk, unproven=tuple(reader.unproven))


def _member_suffix(member: str) -> str:
    return _suffix(_extracted_name(member))


def _suffix(base: str) -> str:
    """Return the suffix of a name `_extracted_name` already gave, without folding it again."""
    return base[base.rfind(".") :] if "." in base else ""


def _decompressed_name(name: str) -> str:
    """Return the name one compressed file decompresses to; its own when no codec ends it.

    Both are folded names, as `_extracted_name` gives them.
    """
    suffix = _suffix(name)
    return name.removesuffix(suffix).rstrip(". ") if suffix in _LONE_CODEC_SUFFIXES else name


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
    return _names_a_model(_extracted_name(member))


def _names_a_model(base: str) -> bool:
    """Whether `base`, folded, is a name `_model_named` takes for a model's."""
    return (
        base in _LEGACY_TORCH_MEMBERS
        or base.endswith(_TORCH_TAR_NAMES)
        or base.endswith(_COMPRESSED_MODEL_ENDINGS)
        or _suffix(base) in _MODEL_MEMBER_SUFFIXES
    )


def _names_a_pickle(base: str) -> bool:
    """Whether `base`, folded, is the name of a file a loader unpickles, not one it sniffs."""
    return _names_a_model(base) and _suffix(base) not in _SNIFFED_SUFFIXES


def _held_name(member: str) -> str:
    """Return the name, folded, a member decompresses to through as many codecs as are read."""
    name = _extracted_name(member)
    for _ in range(_MAX_CODECS):
        name = _decompressed_name(name)
    return name


def _archive_named(member: str) -> bool:
    """Whether a member is named as an archive a person unpacks in turn, compressed or not."""
    return _held_name(member).endswith(_ARCHIVE_NAME_ENDINGS)


def _unpacked_as_a_model(member: str) -> bool:
    """Whether a file is named as one a loader unpickles, or as such a file compressed."""
    return _names_a_pickle(_held_name(member))


def _read_to_its_end(member: str) -> bool:
    """Whether a file so named is read to its end whatever it starts as, compressed or not.

    A file named `weights.npz.gz` is read as the `weights.npz` it holds, so a member so named
    is never judged by its first block alone.
    """
    held = _held_name(member)
    return (
        _names_a_pickle(held)
        or held.endswith(_ARCHIVE_NAME_ENDINGS)
        or _suffix(held) in _CONTENT_SUFFIXES
    )


def _opened_as_named(report: "_FileReport", member: str) -> bool:
    """Whether a member is read as the archive its name says it is, whatever its bytes are.

    No archive inside a nested one is opened, so there one named as a compressed archive is
    first read as what its bytes are.
    """
    if report.member is not None:
        return _extracted_name(member).endswith(_ARCHIVE_NAME_ENDINGS)
    return _archive_named(member)


def _names_a_format(base: str) -> bool:
    """Whether a file named `base`, folded, is read by its name, not only for its first bytes."""
    return _suffix(base) in (*_SUFFIXES, *_CONTENT_SUFFIXES, _KERAS_SUFFIX) or base.endswith(
        (*_COMPRESSED_TAR_ENDINGS, *_COMPRESSED_MODEL_ENDINGS)
    )


def _names_a_plain_tar(base: str) -> bool:
    """Whether a tar in a file named `base`, folded, is one a person extracts, no checkpoint."""
    if base.endswith(_TORCH_TAR_NAMES):
        return False
    tar_named = _suffix(base) == _TAR_SUFFIX or base.endswith(_COMPRESSED_TAR_ENDINGS)
    return tar_named or not _names_a_format(base)


def _spelled_part(name: str) -> str:
    """Spell one member name for a path through nested archives; see `_NESTED_SEPARATOR`."""
    return name.replace("\\", "\\\\").replace(_NESTED_SEPARATOR.strip(), "\\u25b8")


def _pickle_named(member: str) -> bool:
    """Whether an archive member is named as a file a loader unpickles, not one it sniffs."""
    return _names_a_pickle(_extracted_name(member))


def _read_as_text(member: str) -> bool:
    """Whether a zip member is a record its loaders read as text and never unpickle.

    `PackageImporter` reads `.data/extern_modules` as module names and imports a `.py` record
    as source, which `_shipped` reports inside a package root; TorchScript compiles `code/*.py`.
    """
    return member.endswith(_SOURCE_SUFFIX) or holds_package((member,))


def _zstd_may_hold_a_model(name: str) -> bool:
    """Whether a zstd-named file is named as a model, an archive, a codec, or nothing else.

    zstd is not decompressed here, so the name is all there is: `clf.zst`, `model.pkl.zst`,
    `model.onnx.zst` and `bundle.zip.zst`, which `tar` reads as the zip inside, are read by
    their first bytes, while `data.jsonl.zst` is left alone, as `data.jsonl` is.
    """
    inner = name[: name.rfind(".")]
    return (
        _member_suffix(inner) in _ZSTD_INNER_SUFFIXES
        or _model_named(inner)
        or _unread_model(inner, plain=True)
    )


def _file_reading(*, by_content: bool) -> _AsPickle:
    """How a file's stream is read for an extension code; see `PickleOpcodeRule._scan`."""
    return _AsPickle.SNIFFED if by_content else _AsPickle.NAMED


def _member_reading(kind: "_Member", name: str) -> _AsPickle:
    """How a member's stream is read for an extension code, by its kind and its name."""
    if kind is _Member.STORAGE:
        return _AsPickle.RAW
    if kind is _Member.SNIFFED:
        return _AsPickle.SNIFFED
    return _AsPickle.NAMED if _pickle_named(name) else _AsPickle.DATA


def _unread_model(member: str, *, plain: bool = False) -> bool:
    """Whether an archive member is named as a model format no reader here opens.

    In a `plain` archive, one a person extracts, an HDF5 file is taken for a dataset and the
    files of a Keras model directory for ordinary files. The name is judged as it is extracted,
    and as it is once decompressed.
    """
    base, held = _extracted_name(member), _held_name(member)
    named = {base, held}
    suffix = _suffix(held)
    if plain:
        return suffix not in _DATASET_SHARED_SUFFIXES and (
            not named.isdisjoint(_UNREAD_MODEL_NAMES) or suffix in _UNREAD_MODEL_SUFFIXES
        )
    return (
        not named.isdisjoint(_UNREAD_MODEL_NAMES | _KERAS_DIRECTORY_FILES)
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


def _tar_that_starts_compressed(head: bytes) -> bool:
    """Whether a tar's first header also starts as compressed data.

    `torch.load` opens such bytes as a tar, while `joblib.load` goes by their start.
    """
    return compressed(head) and _opens_as_tar(head)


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
    return any(_read_to_its_end(name) for name in names) or _peeked_as_model(
        names, head, cut=info.file_size > len(head), budget=budget
    )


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

    def followed(
        self, info: zipfile.ZipInfo, names: tuple[str, ...], budget: _OpcodeBudget | None
    ) -> list[zipfile.ZipInfo] | None:
        """Return the members to read under the `names` of the link `info`; None to report it.

        A loader reading the link, once `unzip` restores it, opens the file of another member.
        The link is reported when that loader reads on past the file's first block, or when its
        path cannot be followed; so is one a file system telling names apart finds no member
        for, since the restored link may then open a file outside the archive. One reaching only
        directories opens no file. A file that starts as plain data is read to its end where a
        name has it so read.
        """
        exact, opened = self.opened(info, fold=False), self.opened(info)
        if isinstance(exact, _ZipEnd) or isinstance(opened, _ZipEnd):
            return None
        reached = list({id(member): member for member in (*opened, *exact)}.values())
        if self._read_on(reached, names, budget):
            return None
        return reached if any(_read_to_its_end(name) for name in names) else []

    def _read_on(
        self,
        reached: Iterable[zipfile.ZipInfo],
        names: tuple[str, ...],
        budget: _OpcodeBudget | None,
    ) -> bool:
        """Whether a loader opening one of the members `reached` by a link's `names` reads on.

        Each is judged by its first block as a member so named is: read whatever it holds under
        a pickle's name, read on under a name shared with other formats or judged by content
        when its first block is no plain data.
        """
        modelled = any(_model_named(name) for name in names)
        named = any(_pickle_named(name) for name in names)
        for member in reached:
            if named:
                return True
            head = self._heads.get(id(member))
            if head is None:
                head = _zip_member_head(self._archive, member, _PEEK_HEAD_BYTES)
                self._heads[id(member)] = head
            if isinstance(head, bool):
                return True
            cut = member.file_size > len(head)
            if _peeked_as_model(names, head, cut=cut, budget=budget):
                return True
            reading = _loose_head(head, cut=cut, budget=budget) if modelled else _LooseHead.QUIET
            if reading not in (_LooseHead.QUIET, *_UNSIGNED_HEADS):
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


def _starts_as_gguf(data: bytes) -> bool:
    """Whether bytes start as a GGUF model.

    A tar starts with the name of a member, which may spell the same letters; what no name
    spells after them is a format version.
    """
    if not data.startswith(_GGUF_MAGIC):
        return False
    after = data[len(_GGUF_MAGIC) :][:4]
    version = min(int.from_bytes(after, "little"), int.from_bytes(after, "big"))
    return 0 < version < ord(" ") or not _opens_as_tar(data)


def _report_gguf(report: "_FileReport", name: str, data: bytes) -> None:
    """Report a member that is a GGUF model, as one named `.gguf` is.

    llama.cpp opens a model by its header whatever its name, and no reader here opens GGUF
    inside an archive; the member is still read as a stream after, since its bytes may also
    be a pickle.
    """
    if _starts_as_gguf(data):
        report.unscanned(
            f"{report.container} member is a GGUF model, a format this scanner does not open "
            f"inside an archive ({name}); not scanned"
        )


def _read_as_a_file(name: str) -> bool:
    """Whether a file on disk named `name`, folded, is read here, by it or by its first bytes."""
    return _names_a_model(name) or _judged_by_content(name) or _suffix(name) == _KERAS_SUFFIX


def _how_read(name: str, *, by_codec: bool = True) -> tuple[tuple[object, ...], ...]:
    """Everything `name` says of how an archive member is read: as it is, then once decompressed.

    Names that say the same have a member read alike, so one reading serves them all. Bytes
    that are not compressed are read by what the name says first. Which codec it says counts
    only `by_codec`, for bytes without the signature of any.
    """
    said = []
    layout = _legacy_layout(name)
    # Every ending that counts is ASCII once folded, so the rest is not folded over again.
    base = _extracted_name(name).encode("ascii", "replace").decode("ascii")
    for _ in range(_MAX_CODECS + 1):
        suffix = _suffix(base)
        said.append(
            (
                layout,
                name == _KERAS_NPZ_WEIGHTS,
                _model_named(base),
                _archive_named(base),
                _judged_by_content(base),
                suffix in _SNIFFED_SUFFIXES,
                base.endswith(_COMPRESSED_TAR_ENDINGS),
                suffix if suffix in _SUFFIXES_READ_APART else None,
                by_codec and (named_after(base, "lzma"), named_after(base, "zlib")),
            )
        )
        base = _decompressed_name(base)
    return tuple(said)


def _holds_another_format(report: "_FileReport", data: bytes) -> bool:
    """Whether a compressed file, whose content starts as `data`, holds a model read elsewhere.

    The rules that read those formats decompress nothing. GGUF is told by its first bytes under
    a name read by them, the other formats by the name the file decompresses to, which was said
    of the file around it.
    """
    name = report.held_name
    if _starts_as_gguf(data) and _read_as_a_file(name):
        return True
    return report.data is None and _unread_model(name, plain=True)


def _more_than_a_stream(report: "_FileReport", start: bytes) -> bool:
    """Whether what a compressed file holds, past its first bytes `start`, is no one stream.

    It is an archive, an array or compressed data, or its name is that of a pickle or an archive,
    whose zip may start behind other bytes. A tar was read already, which leaves the zip its
    bytes may open as too.
    """
    name = report.held_name
    if not _read_as_a_file(name):
        return False
    if report.tar_inside:
        return report.zip_left or start.startswith(_ZIP_MAGIC)
    return (
        _unpacked_as_a_model(name)
        or _archive_named(name)
        or start.startswith(NPY_MAGIC)
        or _nested_archive(start, _Member.SNIFFED)
        or _starts_as_zstd(start)
        or inflate(io.BytesIO(start), start, limit=1, input_limit=_BIN_PROBE_BYTES) is not None
    )


def _needs_more(report: "_FileReport", start: bytes, *, cut: bool) -> bool:
    """Whether a compressed file is judged by all it holds, not only by the first bytes `start`.

    `cut` says more follows. The start of a long one tells, unless it is shorter than a header,
    as when a long gzip header fills the bytes read, or a file so named is searched for a zip
    behind other bytes.
    """
    name = report.held_name
    if _codec_by_name(_decompressed_name(report.file_name), start) is not None:
        return True
    if not cut:
        return _read_as_a_file(name)
    return (
        len(start) < _MAGIC_SNIFF_BYTES
        or _suffix(name) in _CONTENT_SUFFIXES
        or _more_than_a_stream(report, start)
    )


def _codec_by_name(name: str, data: bytes) -> str | None:
    """Return the codec both the folded `name` and `data` say a file is compressed with.

    Only for `data` without a signature joblib knows, which another reader still decompresses.
    """
    codec = unsigned_codec(data[:_MAGIC_SNIFF_BYTES])
    return codec if codec is not None and named_after(name, codec) else None


def _report_unsigned(report: "_FileReport", magic: bytes) -> bool:
    """Report a file compressed as its name says and not as joblib tells; say if it is one."""
    codec = _codec_by_name(report.file_name, magic)
    if codec is not None:
        report.unscanned(f"{codec}-compressed file this scanner cannot decompress; not scanned")
    return codec is not None


def _starts_as_model(head: bytes) -> bool:
    """Whether `head` starts as an NPY array or a pickle stream a loader reads whatever its name."""
    return head.startswith((NPY_MAGIC, *_PROTOCOL_HEADERS))


def _decompresses_to_data(name: str, data: bytes, budget: _OpcodeBudget) -> bool:
    """Whether a compressed member's first decompressed block already shows it holds no model.

    Judged as a peeked member's first block is, so a large compressed data file is not
    decompressed whole, nor counted against the archive's decompression bound; its
    opcodes are paid from the archive's opcode `budget` instead.
    """
    probe = inflate(io.BytesIO(data), data, limit=_PEEK_HEAD_BYTES, input_limit=len(data))
    if probe is None or probe.data is None or probe.disputed:
        return False
    if _starts_as_model(probe.data) or _nested_archive(probe.data, _Member.SNIFFED):
        return False
    head = _loose_head(probe.data, cut=probe.cut, budget=budget, codecs=_MAX_CODECS - 1)
    return head is _LooseHead.QUIET or (head in _UNSIGNED_HEADS and not _reads_on((name,), head))


def _starts_as_zstd(data: bytes) -> bool:
    return codec_first(data[:_MAGIC_SNIFF_BYTES]) == "zstd"


def _starts_as_archive(data: bytes) -> bool:
    return data.startswith(_ZIP_MAGIC) or _has_ustar_magic(data) or _opens_as_tar(data)


class _LooseHead(Enum):
    """What a loose file of no known format is read as, by its first bytes."""

    QUIET = "quiet"
    """Left alone: no pickle stream, archive, GGUF model or undecoded compression."""

    STREAM = "stream"
    """A pickle stream, as it is or once joblib decompresses it."""

    PACKED = "packed"
    """Compressed around a zip behind other bytes, or around zstd or a 7z archive, which nothing
    here opens; it counts only under a name that decompresses to one this rule reads."""

    OPAQUE = "opaque"
    """An archive, a GGUF model, or compression this scanner cannot decompress."""

    UNSIGNED = "unsigned"
    UNSIGNED_INSIDE = "unsigned once decompressed"
    UNSIGNED_DEEPER = "unsigned once decompressed twice"
    """Data that may be compressed though no signature says so, as other data opens the same by
    chance; it counts only where the name says so, once it is decompressed as often."""


_UNSIGNED_HEADS = (
    _LooseHead.UNSIGNED,
    _LooseHead.UNSIGNED_INSIDE,
    _LooseHead.UNSIGNED_DEEPER,
)
"""By how many codecs lie around the data."""


def _loose_head(
    head: bytes, *, cut: bool, budget: _OpcodeBudget | None = None, codecs: int = _MAX_CODECS
) -> _LooseHead:
    """Judge what a loose file of no known format that opens with `head` is read as.

    `cut` says the file goes on past `head`. One that does not is also searched for a zip at its
    end, as `_read_zip_by_its_end` searches a file; see `_loose_start` for the rest.
    """
    reading = _loose_start(head, cut=cut, budget=budget, codecs=codecs)
    quiet = reading not in (_LooseHead.STREAM, _LooseHead.OPAQUE)
    if quiet and not cut and holds_end_record(io.BytesIO(head)):
        return _LooseHead.OPAQUE if codecs == _MAX_CODECS else _LooseHead.PACKED
    return reading


def _loose_start(
    head: bytes, *, cut: bool, budget: _OpcodeBudget | None, codecs: int
) -> _LooseHead:
    """Judge a loose file by what `head` starts as.

    As `_read_head` reads one: a zip or a tar as an archive, zstd as unread, a stream joblib
    decompresses by what its first block decompresses to, through at most `codecs` codecs, and
    the rest as a pickle stream; one still parsing as a pickle where it is cut counts.
    Its opcodes are paid from an archive's `budget`, since a decompressed block costs no
    input bytes; one that runs out leaves the stream to be read on, where that is reported.
    A GGUF model that is no pickle stream is opaque, since inside an archive nothing reads it.
    """
    if _starts_as_archive(head) or _starts_as_zstd(head):
        # A tar's first header may also be a pickle stream `pickle.load` runs.
        scan = _scan_opcodes(head, budget, as_pickle=_AsPickle.SNIFFED, cut=cut)
        return _LooseHead.STREAM if _names_a_dotted_callable(scan.refs) else _LooseHead.OPAQUE
    inflated = (
        inflate(io.BytesIO(head), head, limit=_PEEK_HEAD_BYTES, input_limit=len(head))
        if compressed(head)
        else None
    )
    if inflated is not None:
        held = inflated.data
        if (
            held is None
            or inflated.disputed
            or held.startswith(NPY_MAGIC)
            or _starts_as_archive(held)
            or (codecs == 1 and compressed(held))
        ):
            return _LooseHead.OPAQUE
        if held.startswith(_7Z_MAGIC) or _starts_as_zstd(held):
            return _LooseHead.PACKED
        return _loose_head(held, cut=cut or inflated.cut, budget=budget, codecs=codecs - 1)
    scan = _scan_opcodes(head, budget, as_pickle=_AsPickle.SNIFFED, cut=cut)
    spent = scan.end is ParseEnd.OVER_BUDGET
    if spent or _bin_verdict(head, scan, cut=cut) is not False:
        return _LooseHead.STREAM
    return _data_head(head, _MAX_CODECS - codecs)


def loads_once_decompressed(head: bytes, *, cut: bool) -> bool:
    """Whether `head` starts compressed data that a loader reads, or may, once decompressed.

    Judged as a compressed member of an archive is. `cut` says the file goes on past `head`.
    """
    return compressed(head) and _loose_head(head, cut=cut) not in (
        _LooseHead.QUIET,
        *_UNSIGNED_HEADS,
    )


def _data_head(head: bytes, depth: int) -> _LooseHead:
    """Judge what is no pickle stream, archive or signed compression, `depth` codecs deep."""
    if head.startswith(_GGUF_MAGIC):
        return _LooseHead.OPAQUE
    return _LooseHead.QUIET if unsigned_codec(head) is None else _UNSIGNED_HEADS[depth]


def _unsigned_head(head: bytes) -> _LooseHead:
    """Judge a member that is read for more than this by whether a codec's name counts for it."""
    for reading in _UNSIGNED_HEADS:
        if unsigned_codec(head) is not None:
            return reading
        inflated = inflate(io.BytesIO(head), head, limit=_PEEK_HEAD_BYTES, input_limit=len(head))
        head = b"" if inflated is None else inflated.data or b""
    return _LooseHead.QUIET


def _judged_by_content(name: str) -> bool:
    """Whether a loose file named `name` is read by its first bytes, here or by the Keras rule."""
    base = _extracted_name(name)
    if base.endswith(_ZSTD_SUFFIXES):
        return _zstd_may_hold_a_model(base)
    return _suffix(base) in _HEAD_JUDGED_MEMBER_SUFFIXES


def _reads_on(names: Iterable[str], reading: _LooseHead) -> bool:
    """Whether a member known by `names`, whose head reads as `reading`, is read in full."""
    if reading is _LooseHead.PACKED:
        return any(_read_as_a_file(_held_name(name)) for name in names)
    if reading in _UNSIGNED_HEADS:
        bases = [_extracted_name(name) for name in names]
        for _ in range(_UNSIGNED_HEADS.index(reading)):
            bases = [_decompressed_name(base) for base in bases]
        return any(named_after(base, codec) for base in bases for codec in UNSIGNED_CODECS)
    return reading is not _LooseHead.QUIET and any(_judged_by_content(name) for name in names)


def _read_through_a_link(name: str) -> bool:
    """Whether a loader given a symbolic link so named reads the file it opens as a model."""
    return _model_named(name) or _judged_by_content(name)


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
    return _Member.PICKLE if _pickle_named(name) else _Member.SNIFFED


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
    bound; past it, the member is `unjudged`. `read` holds what the name of a member read in
    full said of it, for the links whose names say the same. `ending` is the zip the tar ends in.
    """

    def __init__(self, peeks: _Peeks, ending: ZipEnd | None) -> None:
        self.peeks = peeks
        self.ending = ending
        self.heads = _Peeks()
        self.loose: dict[int, _LooseHead] = {}
        self.unjudged: set[int] = set()
        self.read: dict[int, tuple[tuple[object, ...], ...]] = {}

    def admit(self, entry: tarfile.TarInfo, *, judged: bool) -> int | None:
        """How many first bytes of a member, `judged` by them or not, are read; None for none."""
        cost = min(entry.size, _PEEK_HEAD_BYTES)
        if judged and not self.peeks.admit(cost):
            return None
        size = _PEEK_HEAD_BYTES if judged or self.heads.admit(cost) else len(NPY_MAGIC)
        if size < _PEEK_HEAD_BYTES or stored_sparse(entry):
            self.unjudged.add(entry.offset)
        return size

    def reads_on(
        self, entry: tarfile.TarInfo, head: bytes, budget: _OpcodeBudget, *, judged: bool
    ) -> bool:
        """Whether a member is read past its first bytes `head`, as `_peeked_as_model` says."""
        sparse = judged and stored_sparse(entry)
        if sparse or _starts_as_model(head) or _starts_as_archive(head):
            return True
        if entry.offset in self.unjudged:
            return False
        reading = _loose_head(head, cut=entry.size > len(head), budget=budget)
        if reading is not _LooseHead.QUIET:
            self.loose[entry.offset] = reading
        return _read_to_its_end(entry.name) or (judged and _reads_on((entry.name,), reading))

    def opened(self, entry: tarfile.TarInfo, raw: bytes) -> None:
        """Note a member read in full as `raw`, or to its bound, when it is a zip."""
        if self.ending is not None and raw.startswith(_ZIP_MAGIC):
            self.ending.read_apart(entry.offset_data, entry.size, raw)

    def note_unsigned(self, entry: tarfile.TarInfo, raw: bytes) -> None:
        """Note a member named as a model or an archive that a link may name after its codec."""
        reading = _unsigned_head(raw[:_PEEK_HEAD_BYTES])
        if reading is not _LooseHead.QUIET:
            self.loose[entry.offset] = reading

    def was_read(self, entry: tarfile.TarInfo, raw: bytes, *, judged: bool, behind: bool) -> None:
        """Keep what a member read in full as `raw` was not read for, under the name it has.

        A name not `judged` by content has no zip `behind` other bytes read, and one that
        decompresses to such a name leaves most of what the member decompresses to unread.
        """
        if not judged:
            if behind:
                self.loose[entry.offset] = _LooseHead.OPAQUE
        elif compressed(raw) and not _read_as_a_file(_held_name(entry.name)):
            self.read[entry.offset] = _how_read(entry.name, by_codec=False)
        elif self.loose.get(entry.offset) not in _UNSIGNED_HEADS:
            self.loose.pop(entry.offset, None)

    def link_reads_on(self, name: str, target: tarfile.TarInfo) -> bool:
        """Whether a link named `name` opens `target` as a member read on in a way it was not."""
        head = self.loose.get(target.offset, _LooseHead.QUIET)
        if target.offset in self.unjudged or (head in _UNSIGNED_HEADS and _reads_on((name,), head)):
            return True
        said = _how_read(name, by_codec=False)
        if self.read.get(target.offset) == said:
            return False
        if _read_to_its_end(name):
            return _how_read(target.name, by_codec=False) != said
        return _reads_on((name,), head)


def _report_streamed_links(
    report: "_FileReport", listing: TarListing, heads: _StreamedHeads
) -> None:
    """Name each link of a streamed tar that a loader would open as a model it cannot read back.

    The link is named so that its loose file would be judged by content, and a member it
    opens started as such a file is read on but was not read as one so named, readers open
    it as different members, or readers telling case apart find nothing for it.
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
    return _read_to_its_end(entry.name) or _peeked_as_model(
        (entry.name,), head, cut=target.size > len(head), budget=budget
    )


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


@dataclass(slots=True)
class _MemberRead:
    """What one reading of an archive member's first bytes made of them."""

    inflated: Inflated | None = None
    """What they decompress to, once the member was decompressed."""

    as_file: bool = False
    """Whether the member was read as a file so named, which is searched to its end."""

    as_stream: bool = False
    """Whether they were read as a pickle stream, whose file is searched whatever its name is."""


def _nested_unread(report: "_FileReport", name: str) -> str:
    return f"{report.container} member is a nested archive ({name}); not scanned"


def _nested_oversized(report: "_FileReport", name: str) -> str:
    return (
        f"{report.container} member is a nested archive larger than {_MEMBER_MAX_BYTES} bytes "
        f"({name}); not scanned"
    )


def _searched_to_its_end(report: "_FileReport", name: str, kind: _Member) -> bool:
    """Whether a member is searched for a zip behind other bytes, as a file so named is.

    A loader may open what a person unpacks by its end record. The records of an archive named
    as a model are read by the loader that opens the archive, never as files of their own.
    """
    return (
        kind is not _Member.STORAGE
        and report.suffix not in _SUFFIXES
        and _read_as_a_file(_extracted_name(name))
    )


def _tar_member_bytes(member: IO[bytes], size: int, *, searched: bool) -> tuple[bytes, bool]:
    """Read a member of a plain tar, `size` bytes long, from its start.

    Returns its first bytes, one past the member bound when it goes on, and whether one that
    goes on and is `searched` to its end holds a zip end record there.
    """
    raw = member.read(_MEMBER_MAX_BYTES + 1)
    if not searched or len(raw) <= _MEMBER_MAX_BYTES:
        return raw, False
    member.seek(max(size - FURTHEST_END_RECORD, 0))
    return raw, holds_end_record(io.BytesIO(member.read()))


def _read_out(stream: InflatingReader) -> bool:
    """Read `stream` to its end, keeping nothing; say if that gave all any reader gets from it."""
    try:
        while stream.read(FURTHEST_END_RECORD):
            pass
    except InflateError:
        return False
    return stream.whole


def _cut_short(inflated: Inflated) -> str:
    return f"{inflated.codec}-compressed file {inflated.shortfall}; not scanned past that point"


def _may_end_in_a_zip(source: IO[bytes], limit: int) -> tuple[bool, int]:
    """Decompress `source` to its end, keeping nothing, to tell whether a zip may lie there.

    One may in what is not decompressed to its end within `limit` bytes. Returns how many bytes
    came out too.
    """
    last = LastBytes()
    whole = decompress(source, source.read(_MAGIC_SNIFF_BYTES), limit=limit, seen=last.take)
    end = last.zip_end()
    return not whole or (end is not None and end.opens()), last.size


def _streamed_member_bytes(member: IO[bytes], head: bytes = b"") -> tuple[bytes, bool]:
    """Read a member of a tar read once, forward, whose first bytes `head` were read already.

    Returns what `_tar_member_bytes` does. The stream passes every byte of the member on its
    way to the next, so its end costs no more to read.
    """
    raw = head + member.read(_MEMBER_MAX_BYTES + 1 - len(head))
    if len(raw) <= _MEMBER_MAX_BYTES:
        return raw, False
    end = raw[-FURTHEST_END_RECORD:]
    while block := member.read(FURTHEST_END_RECORD):
        end = (end + block)[-FURTHEST_END_RECORD:]
    return raw, holds_end_record(io.BytesIO(end))


@dataclass(slots=True)
class _ZipPicks:
    """The members of a zip to read, and what choosing them left aside."""

    chosen: list[zipfile.ZipInfo]
    names: dict[int, list[str]]
    """The names each of them is read under, by the identity of its entry: its own when it was
    chosen by them, then those of the links that open its file."""

    unpeeked: int = 0
    unfollowed: list[str] = field(default_factory=list)


def _follow_zip_links(
    archive: zipfile.ZipFile,
    members: list[zipfile.ZipInfo],
    budget: _OpcodeBudget,
    picks: _ZipPicks,
) -> None:
    """Add to `picks` the files the links of a zip open, and the links to report.

    A tool that restores links gives a file each name of the links that open it, so it is read
    under those as well; see `_ZipLinks.followed`.
    """
    named = [
        info
        for info in members
        if _zip_link(info) and any(_read_through_a_link(name) for name in _restored_names(info))
    ]
    if not named:
        return
    links = _ZipLinks(archive, members)
    for info in named:
        names = _restored_names(info)
        followed = links.followed(info, names, budget)
        if followed is None:
            picks.unfollowed.append(info.orig_filename)
        for member in followed or ():
            if id(member) not in picks.names:
                picks.chosen.append(member)
            picks.names.setdefault(id(member), []).extend(names)


def _zip_member_readings(
    names: Sequence[str], listed: frozenset[str], *, every_member: bool
) -> tuple[tuple[str, _Member], ...]:
    """Return each of the `names` a chosen zip member is read under, with how it is judged.

    Readers that show a member under different names load different files, so it is read under
    each, once for the names that say the same. `listed` holds the names of all members.
    """
    readings: dict[tuple[object, ...], tuple[str, _Member]] = {}
    for name in names:
        if _is_raw_storage(name, listed):
            kind = _Member.STORAGE
        elif every_member or _pickle_named(name):
            kind = _Member.PICKLE
        else:
            kind = _Member.SNIFFED
        said = _how_read(name) if len(names) > 1 else ()
        readings.setdefault((kind, said), (name, kind))
    return tuple(readings.values())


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
        and report.suffix != _PT2_SUFFIX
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

    decompressed: str | None = None
    """The name of the file `data` is, folded, when it was decompressed from this one's."""

    codecs: tuple[str, ...] = ()
    """What `data` was decompressed from, one codec inside the other."""

    unpacked_outside: bool = False
    """Whether a `tar` command decompresses that file, named as an archive, by itself, so what it
    makes of `data` was judged with it."""

    outer: str = ""
    """The kind of archive `member` belongs to."""

    data: bytes | None = None
    """The bytes of an archive read from `member`, or of the file named `decompressed`."""

    outer_budget: _OpcodeBudget | None = None
    """The opcode budget of the file on disk, which an archive in `data` spends."""

    opened: bool = False
    """Whether a reading listed this archive's members."""

    unopened: bool = False
    """Whether the file could not be opened and was reported so, all of it unread."""

    tar_listed: bool = False
    """Whether the file's first bytes are a tar, compressed or not, whose members were listed."""

    tar_inside: bool = False
    """Whether the file decompresses to a tar, which was read as one."""

    tar_held: bool = False
    """Whether the tar at the file's first byte held a model, so its header is no pickle's start."""

    zip_left: bool = False
    """Whether that tar ends in a zip, which a loader may open the decompressed file as, that no
    member read holds, or in bytes that cannot be decompressed to tell."""

    zip_behind: bool = False
    """Whether an end record was found behind bytes that are no zip, and what it ends was
    looked into."""

    bounds: _Bounds = field(default_factory=_Bounds)
    allowance: _Allowance = field(default_factory=_Allowance)

    @property
    def suffix(self) -> str:
        """The suffix of the file's name, or of the member's it was read from, lower-cased."""
        return (file_suffix if self.member is None else _suffix)(self.file_name)

    @property
    def file_name(self) -> str:
        """The file's name, or the name the member it was read from is extracted as, folded."""
        if self.decompressed is not None:
            return self.decompressed
        return self.path.name.lower() if self.member is None else _extracted_name(self.member)

    @property
    def held_name(self) -> str:
        """The name of the file this one decompresses to; its own when no codec ends it."""
        return _decompressed_name(self.file_name)

    @property
    def no_pickle(self) -> str:
        """What is said of a stream named as a pickle that is none."""
        if self.codecs:
            return f"{self.codecs[-1]}-compressed file that is not a pickle stream"
        return "could not parse as a pickle stream (may be a zip-based container)"

    @property
    def headed(self) -> bool:
        """Whether the file opens with the PROTO opcode of a pickle of protocol 2 to 5.

        The inventory counts such a file as a pickle, and this rule judges it as one: a file
        every unpickler refuses is examined and found to hold nothing a load runs.
        """
        return self.magic.startswith(_PICKLE_HEADERS)

    def judge_listing(self, head: bytes, *, cut: bool) -> None:
        """Note whether the inventory lists the file as a pickle; it lists no archive member."""
        self.listed = self.member is None and _listed_as_pickle(head, cut=cut)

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
        if self.head_only or self.keras or self.unpacked_outside:
            return False
        return self.tar_named or self.plain_zip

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
        return is_zip(io.BytesIO(self.data))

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

    @property
    def stream_budget(self) -> _OpcodeBudget | None:
        """What the opcodes of a stream read as a file are paid from; None for one on disk.

        A stream on disk or compressed once costs what its size allows, while one compressed
        twice, or once per member of an archive, may come from next to nothing.
        """
        free = self.member is None and len(self.codecs) < _MAX_CODECS
        return None if free else self.outer_budget

    def opcode_budget(self, size: int) -> _OpcodeBudget:
        """Return the budget an archive of `size` bytes is read with; the outer's, if nested."""
        if self.outer_budget is not None:
            return self.outer_budget
        inflatable = max(_MAX_PICKLE_BYTES, _COMPRESSED_TAR_MAX_RATIO * self.size_on_disk())
        return _OpcodeBudget(_ARCHIVE_OPCODE_FLOOR + size, inflatable=inflatable)

    def size_on_disk(self) -> int:
        """Return the size of the file read, 0 where it is gone."""
        try:
            return self.path.stat().st_size
        except OSError:
            return 0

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
        """Return how many of `wanted` decompressed bytes a read may take; all, from a file."""
        left = self.allowance.left
        return wanted if self.data is None or left is None else min(wanted, left)

    def charge(self, spent: int) -> None:
        """Spend decompressed bytes a read inside `data` took from the allowance."""
        if self.data is not None and self.allowance.left is not None:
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
        nested = self._holding(_extracted_name(name), data, budget)
        nested.member, nested.outer = name, self.container
        return nested

    def inflated(self, codec: str, data: bytes, size: int) -> "_FileReport":
        """Return the report of the file this compressed one, of `size` bytes, decompresses to.

        It is read as a file on disk of that name is, within the bounds the compressed one sets.
        """
        name = self.held_name
        held = self._holding(name, data, self.opcode_budget(size))
        held.decompressed, held.codecs = name, (*self.codecs, codec)
        held.unpacked_outside = self.unpacked and tar_codec(self.magic) is not None
        return held

    def _holding(self, base: str, data: bytes, budget: _OpcodeBudget) -> "_FileReport":
        """Return the report of `data`, held in this file, read as a file named `base` is."""
        if self.allowance.left is None:
            total = max(_NESTED_MIN_BYTES, _COMPRESSED_TAR_MAX_RATIO * self.size_on_disk())
            self.allowance.total = self.allowance.left = total
        return dataclasses.replace(
            self,
            data=data,
            outer_budget=budget,
            container="zip",
            magic=b"",
            listed=False,
            opened=False,
            decompressed=None,
            codecs=(),
            unpacked_outside=False,
            tar_inside=False,
            zip_left=False,
            head_only=not _names_a_format(base),
            compressed_tar=base.endswith(_COMPRESSED_TAR_ENDINGS),
            keras=_suffix(base) == _KERAS_SUFFIX,
        )


@dataclass(slots=True)
class _TarReading:
    """One open tar, its headers, its opcode budget and the members already judged."""

    archive: tarfile.TarFile
    listing: TarListing
    budget: _OpcodeBudget
    judged: set[tuple[int, tuple[object, ...]]] = field(default_factory=set)
    """The header offset of each member read, with what the name it was read under said."""

    def first(self, target: tarfile.TarInfo, said: tuple[object, ...]) -> bool:
        """Whether `target` was not yet read under a name that `said` the same; note that it is."""
        judged = target.offset, said
        if judged in self.judged:
            return False
        self.judged.add(judged)
        return True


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
            read = yield from self._scan(report, by_content=True)
            self._mark(report, read=read)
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
        # A header can be crafted to open as a tar and as a compressed file at once, and only
        # under a name read by its head do the tar's members speak for the latter too.
        tar = report.tar_listed and (report.head_only or not may_decompress(report.magic))
        zipped = report.opened and report.magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC))
        done = ((PICKLE, read or tar), (PYTORCH, read or zipped), (ZIP, report.zip_behind))
        formats = [name for name, was_read in done if was_read]
        if not formats:
            return
        packed = report.suffix not in SHARED_SUFFIXES
        if packed and not opens_as_hdf5(path):
            if read:
                ctx.examined(path)
            return
        # The run lists a file by its first format, so HDF5 needs looking for only behind
        # another model.
        gguf = report.magic.startswith(_GGUF_MAGIC)
        seen = ((KERAS_HDF5, (read or gguf) and opens_as_hdf5(path)), (GGUF, gguf))
        others = tuple(name for name, opens in seen if opens)
        if read and not others:
            ctx.examined(path)
            return
        if packed and read:
            formats.extend(PACKED_LISTINGS)
        for name in formats:
            ctx.examined(path, name, unread=others)

    @staticmethod
    def _name_other_forms(report: _FileReport) -> None:
        """Report what a file named as a pickle also opens as and no rule reads under that name."""
        if report.magic.startswith(_GGUF_MAGIC):
            report.unscanned(_GGUF_UNREAD)
        if opens_as_hdf5(report.path):
            report.unscanned(_HDF5_UNREAD)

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
                if not by_content and not report.unopened:
                    self._name_other_forms(report)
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
        as_tar = report.tar_held = self._scan_tar(report)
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
        and as a zip when they start as one or go on into one, unless the file is read by its
        head, whose own stream reading covers that.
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
                report.tar_inside = True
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
        only_a_tar = not (report.zip_left or head.startswith(_ZIP_MAGIC) or _may_be_a_pickle(head))
        if report.head_only or only_a_tar:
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

        The end of the stream is searched for a zip, which the member pass then looks for where
        its end record leads. Inside a nested archive the walk is paid for from the allowance,
        and the member pass, which inflates the same stream again, is held to what the walk was
        allowed.
        """
        report.restart_bounds()
        room = report.room(limit)
        last = LastBytes()
        walk = InflatingReader(raw, codec, limit=room, seen=last.take)
        try:
            refusal, end = stream_listing(walk, max_entries=report.entries_left())
        except InflateError:
            if room == limit or walk.decoded <= room:
                raise
            refusal, end = "", 0
        finally:
            report.charge(walk.decoded)
        if room < limit and walk.decoded > room:
            report.overdrawn("its tar headers and members")
            return True
        if refusal is not None:
            report.unscanned(f"{codec}-compressed {refusal}; not scanned")
            return True
        budget, listed = report.opcode_budget(walk.tell()), walk.decoded
        whole = _read_out(walk)
        report.charge(walk.decoded - listed)
        ending = last.zip_end()
        seen = None if ending is None else ending.look
        with (
            io.BufferedReader(InflatingReader(raw, codec, limit=room, seen=seen)) as handle,
            tarfile.open(fileobj=handle, mode="r|") as archive,
        ):
            read = self._scan_streamed_tar(report, archive, budget, end, ending)
        report.zip_left = not whole or (ending is not None and ending.opens())
        if ending is not None and ending.member is not None:
            # A loader that opens the whole file with `zipfile` is led to this member, and
            # unpickles from it what its own name does not have read.
            held = report.inflated(codec, ending.member, report.size_of(raw))
            self._scan_zip(held, torch_refuses=True)
        return read

    def _scan_streamed_tar(  # noqa: C901 — one outcome per way a streamed member ends
        self,
        report: _FileReport,
        archive: tarfile.TarFile,
        budget: _OpcodeBudget,
        end: int,
        ending: ZipEnd | None,
    ) -> bool:
        """Scan the members of a tar read once, forward, whose headers end at offset `end`.

        A member read as a zip of its own is noted in `ending`, the zip the stream ends in.

        A member is read as its header is reached. A link is reported unscanned rather than
        followed, since the member it names may lie behind the point the stream has reached.
        Once the opcode budget runs out, the remaining headers are still listed, unread, so
        the checks over the whole listing see every member, as they do for a plain tar.
        """
        unread: list[str] = []
        plain = _names_a_plain_tar(report.held_name)
        listing = TarListing()
        entries = listing.members
        heads = _StreamedHeads(report.bounds.peeks, ending)
        unpeeked = heads.peeks.past
        report.opened = report.tar_listed = True
        chosen = past = 0
        peeked = exhausted = False
        while (entry := self._next_listed(archive, exhausted=exhausted)) is not None:
            listing.add(entry)
            report.bounds.entries += 1
            if not holds_file_data(entry):
                continue
            if _unread_model(entry.name, plain=plain):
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

        Returns whether it was read and whether the opcode budget ran out in it. What a link
        that names it would have it read for is kept in `heads`.
        """
        name = entry.name
        judged = _judged_by_content(name)
        size = heads.admit(entry, judged=judged)
        if size is None:
            return False, False
        try:
            handle = archive.extractfile(entry)
            if handle is None:
                return False, False
            with handle:
                head = handle.read(size)
                if not heads.reads_on(entry, head, budget, judged=judged):
                    return False, False
                raw, ended = _streamed_member_bytes(handle, head)
                heads.opened(entry, raw)
        except (KeyError, tarfile.TarError, OSError, EOFError):
            report.unscanned(f"tar member could not be read ({name}); not scanned")
            return True, False
        if stored_sparse(entry):
            report.unscanned(_sparse_reason(name))
        behind = not _starts_as_archive(raw) and (ended or holds_end_record(io.BytesIO(raw)))
        heads.was_read(entry, raw, judged=judged, behind=behind)
        return True, self._scan_member_data(
            report, name, raw, budget, kind=_Member.SNIFFED, ended=ended
        )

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

        Zstd is left alone unless the name is judged by content, so a link judged by content
        that opens it later finds it in `heads`.
        """
        name = entry.name
        if entry.islnk() or entry.issym():
            report.unscanned(
                f"tar member is a link a compressed tar is not read back for ({name}); not scanned"
            )
            return False
        if stored_sparse(entry):
            report.unscanned(_sparse_reason(name))
        kind = _tar_member_kind(name)
        raw: bytes | None = None
        ended = False
        try:
            handle = archive.extractfile(entry)
            if handle is not None:
                with handle:
                    raw, ended = _streamed_member_bytes(handle)
                heads.opened(entry, raw)
        except (KeyError, tarfile.TarError, OSError, EOFError):
            raw = None
        if raw is None:
            report.unscanned(f"tar member could not be read ({name}); not scanned")
            return False
        if _starts_as_zstd(raw) and (kind is _Member.PICKLE or not _judged_by_content(name)):
            heads.loose[entry.offset] = _LooseHead.OPAQUE
        else:
            heads.note_unsigned(entry, raw)
        return self._scan_member_data(report, name, raw, budget, kind=kind, ended=ended)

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
        report.judge_listing(data, cut=cut)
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
            if _opens_as_tar(magic):
                self._scan_tar(report)
            return True
        # `tar` decompresses zstd by its bytes whatever the file is named, and so may a
        # loader's caller; the other readings still run, since `tarfile` tries a plain tar first.
        packed = _report_unsigned(report, magic)
        if _starts_as_zstd(magic):
            packed = True
            report.unscanned(_ZSTD_UNREAD)
        as_tar = _opens_as_tar(magic) and self._scan_tar(report)
        as_tar = self._read_head_compressed_tar(report, data, cut=cut) or as_tar
        return self._read_head_stream(report, data, cut=cut) or as_tar or packed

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
            if inflated.disputed or _needs_more(report, stream, cut=stream_cut):
                return bool(self._scan_compressed(report, head, by_content=True))
        scan = _scan_opcodes(
            stream, report.stream_budget, as_pickle=_AsPickle.SNIFFED, cut=stream_cut
        )
        if _bin_verdict(stream, scan, cut=stream_cut) is False:
            if inflated is not None and _holds_another_format(report, stream):
                report.unscanned(f"{inflated.codec}-compressed file {_ONLY_UNCOMPRESSED}")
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
            unparsed=report.no_pickle,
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
        unsigned = _report_unsigned(report, magic)
        return self._scan_stream(report, by_content=by_content) or unsigned

    def _scan_compressed(
        self, report: _FileReport, magic: bytes, *, by_content: bool
    ) -> bool | None:
        """Read a file joblib decompresses by its first bytes; None to read it as it is.

        See `_scan` for `by_content`; a file this scanner cannot decompress is unscanned.
        """
        path = report.path
        room = report.room(_MEMBER_MAX_BYTES)
        try:
            with path.open("rb") if report.data is None else report.raw() as handle:
                size = report.size_of(handle)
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
        return self._read_inflated(report, inflated, inflated.data, size, by_content=by_content)

    def _read_inflated(
        self, report: _FileReport, inflated: Inflated, data: bytes, size: int, *, by_content: bool
    ) -> bool:
        """Read `data`, what a file of `size` bytes decompresses to; say if a model was read.

        All of it is read as a file on disk of its name is, and the start of it as a stream. What
        comes before a stream some readers leave out is all of the file to them, so a zip is
        looked for there too. HDF5 is as often a dataset, so it is reported only behind something
        this rule read.
        """
        for agreed in inflated.readings[1:]:
            self._read_zip_inside(report.inflated(inflated.codec, agreed, size))
        held = report.inflated(inflated.codec, data, size)
        if inflated.filled:
            return self._scan_inflated_stream(report, held, inflated, by_content=by_content)
        if len(report.codecs) == _MAX_CODECS:
            report.unscanned(_TOO_MANY_CODECS)
            return True
        disputed = inflated.agreed is not None
        if report.tar_inside or (inflated.shortfall is not None and not disputed):
            # A tar was read already, and a damaged file gives a start: each leaves the stream
            # its bytes are, and the zip that may be whole in them.
            if held.unpacked:
                self._tar_reads_otherwise(held, data[:_MAGIC_SNIFF_BYTES])
            self._read_zip_inside(held)
            as_stream = self._scan_inflated_stream(report, held, inflated, by_content=by_content)
            return as_stream or held.zip_behind
        read = self._read_nested(held) or held.zip_behind
        report.opened = report.opened or held.opened
        if _holds_another_format(report, data) or (
            read and find_hdf5_signature(io.BytesIO(data), len(data)) is not None
        ):
            report.unscanned(f"{inflated.codec}-compressed file {_ONLY_UNCOMPRESSED}")
        if disputed:
            report.unscanned(_cut_short(inflated))
        return read or disputed

    def _read_zip_inside(self, held: _FileReport) -> None:
        """Read the zip that `held`, decompressed from a file, starts as or holds at its end."""
        if held.data is not None and held.data.startswith(_ZIP_MAGIC):
            self._scan_zip(held)
        else:
            self._read_zip_by_its_end(held, None)

    def _scan_inflated_stream(
        self, report: _FileReport, held: _FileReport, inflated: Inflated, *, by_content: bool
    ) -> bool:
        """Read `held`, all or the start of what a file decompresses to, as one pickle stream.

        One cut short that may be more than a stream is reported, whatever its start reads as,
        unless the rest of it shows it is not; see `_ends_unread`.
        """
        codec, data = inflated.codec, held.data or b""
        cut_summary = None if inflated.shortfall is None else _cut_short(inflated)
        if _holds_another_format(report, data):
            report.unscanned(f"{codec}-compressed file {_ONLY_UNCOMPRESSED}")
        if data.startswith(NPY_MAGIC):
            reported = len(report.unread)
            self._scan_npy_bytes(report, held, cut_summary=cut_summary)
            if (
                cut_summary is not None
                and len(report.unread) == reported
                and self._ends_unread(report, inflated)
            ):
                report.unscanned(cut_summary)
            return True
        scan = _scan_opcodes(
            data,
            held.stream_budget,
            as_pickle=_file_reading(by_content=by_content),
            cut=inflated.cut,
        )
        if by_content and _bin_verdict(data, scan, cut=inflated.cut) is False:
            if cut_summary is None or not (
                _more_than_a_stream(report, data) or self._ends_unread(report, inflated)
            ):
                return False
            report.unscanned(cut_summary)
            return True
        self._report_stream(
            report,
            scan,
            cut_summary=cut_summary,
            unparsed=f"{codec}-compressed file that is not a pickle stream",
        )
        return True

    @staticmethod
    def _ends_unread(report: _FileReport, inflated: Inflated) -> bool:
        """Whether a compressed file, read up to a bound, may hold a zip past it.

        Only a file read to its end under its name is decompressed on to tell. What follows
        damage no reader decompresses.
        """
        if inflated.disputed:
            return True
        if not inflated.cut or report.tar_inside or not _read_to_its_end(report.file_name):
            return False
        try:
            with report.raw() as raw:
                limit = max(_MAX_PICKLE_BYTES, _COMPRESSED_TAR_MAX_RATIO * report.size_of(raw))
                unread, spent = _may_end_in_a_zip(raw, report.room(limit))
        except OSError:
            return True
        report.charge(spent)
        return unread

    def _scan_npy_bytes(
        self, report: _FileReport, held: _FileReport, *, cut_summary: str | None
    ) -> None:
        """Read the NPY array `held`, decompressed from a file; see `_scan_npy`."""
        data, budget = held.data or b"", held.stream_budget
        start = self._objects_start(report, data, budget)
        if start is not None:
            self._report_stream(
                report,
                _scan_opcodes(data[start:], budget, as_pickle=_AsPickle.NAMED),
                cut_summary=cut_summary,
                unparsed=_NO_OBJECT_STREAM,
            )

    def _objects_start(
        self, report: _FileReport, head: bytes, budget: _OpcodeBudget | None
    ) -> int | None:
        """Where the data of an NPY array of Python objects starts, which is a pickle stream.

        None for an array of plain values, and for one reported unread. Parsing a header
        costs more than reading opcodes, so an archive pays for the bytes of its members'
        from its `budget`.
        """
        try:
            start, end = npy_header_span(head)
            if budget is not None and not budget.spend(end - start):
                report.unscanned(_TOO_MANY_OPCODES)
                return None
            header = read_npy_header(head)
        except NpyHeaderError as error:
            report.unscanned(f"malformed NPY header ({error}); not scanned")
            return None
        return header.data_offset if header.holds_objects else None

    def _scan_stream(self, report: _FileReport, *, by_content: bool) -> bool:
        """Read the file as a raw pickle stream; see `_scan` for `by_content`."""
        if by_content:
            probe = report.head(_BIN_PROBE_BYTES)
            if probe is None:
                report.unscanned(_UNREADABLE)
                return True
            report.judge_listing(probe[0], cut=probe[1])
            scan = _scan_opcodes(
                probe[0], report.stream_budget, as_pickle=_AsPickle.SNIFFED, cut=probe[1]
            )
            if _bin_verdict(probe[0], scan, cut=probe[1]) is False:
                return False
        prefix = report.head(_MAX_PICKLE_BYTES)
        if prefix is None:
            report.unscanned(_UNREADABLE)
            return True
        data, oversized = prefix
        scan = _scan_opcodes(
            data,
            report.stream_budget,
            as_pickle=_file_reading(by_content=by_content),
            cut=oversized,
        )
        if by_content and _bin_verdict(data, scan, cut=oversized) is False:
            return False
        self._report_stream(
            report,
            scan,
            cut_summary=_oversized_summary(oversized),
            unparsed=report.no_pickle,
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
            report.unscanned(_TOO_MANY_OPCODES)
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
        head = report.head(NPY_PREFIX_BYTES + NPY_MAX_HEADER_BYTES)
        if head is None:
            report.unscanned(_UNREADABLE)
            return
        start = self._objects_start(report, head[0], report.stream_budget)
        if start is None:
            return
        whole = report.head(start + _MAX_PICKLE_BYTES)
        if whole is None:
            report.unscanned(_UNREADABLE)
            return
        data, oversized = whole
        self._report_stream(
            report,
            _scan_opcodes(
                data[start:], report.stream_budget, as_pickle=_AsPickle.NAMED, cut=oversized
            ),
            cut_summary=_oversized_summary(oversized),
            unparsed=_NO_OBJECT_STREAM,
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
        with BoundedZipFile(handle) as archive:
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
            picks = self._choose_zip_members(
                archive,
                apart,
                budget,
                report.bounds.peeks,
                every_member=every_member,
                restored=walked,
            )
            chosen = _torch_unpickled(report, handle, archive, apart, picks.chosen, paid=paid)
            _report_unpeeked(report, picks.unpeeked, "zip")
            for name in picks.unfollowed:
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
                readings = _zip_member_readings(
                    picks.names[id(info)], names, every_member=every_member
                )
                storages = None if records is None else records.checkpoint(info)
                if self._scan_member(
                    report, handle, archive, info, budget, readings=readings, storages=storages
                ):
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
            or bool(picks.unpeeked)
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
    ) -> _ZipPicks:
        """Pick the members to read; count those left unpeeked and name the links not followed.

        A plain zip has its members named as models or archives read, and the others peeked at
        for a start `_peeked_as_model` reads; each peek reads a local header and a first block,
        so peeks are bounded by count and by those bytes, in `peeks`. Any other zip has every
        member read
        except a text record (`_read_as_text`) that does not start as an array or a pickle.
        A member stored as a symbolic link is read as `zipfile` reads it, as a file holding
        the link's path. In a zip a person unpacks with a tool that restores links
        (`restored`), the file a link under a name read here opens is read under that name as
        well, or the link is named as not followed; see `_ZipLinks.followed`.
        """
        chosen: list[zipfile.ZipInfo] = []
        unpeeked = peeks.past
        for info in members:
            names = _restored_names(info)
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
        picks = _ZipPicks(chosen, {id(info): [*_restored_names(info)] for info in chosen})
        picks.unpeeked = peeks.past - unpeeked
        if restored:
            _follow_zip_links(archive, members, budget, picks)
        return picks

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
        ended, searched = False, _searched_to_its_end(report, name, kind)
        if target is not None and holds_file_data(target):
            said = _how_read(name)
            if not reading.first(target, said):
                return False
            try:
                handle = reading.archive.extractfile(target)
                if handle is not None:
                    with handle:
                        raw, ended = _tar_member_bytes(handle, target.size, searched=searched)
            except (KeyError, tarfile.TarError, OSError, EOFError):
                raw = None
            if raw is not None and not compressed(raw) and not reading.first(target, said[:1]):
                return False
        if raw is None:
            report.unscanned(f"tar member could not be read ({name}); not scanned")
            return False
        return self._scan_member_data(report, name, raw, reading.budget, kind=kind, ended=ended)

    def _scan_member(  # noqa: PLR0913 — a checkpoint's pickle also takes the records it names
        self,
        report: _FileReport,
        handle: IO[bytes],
        archive: zipfile.ZipFile,
        info: zipfile.ZipInfo,
        budget: _OpcodeBudget,
        *,
        readings: tuple[tuple[str, _Member], ...],
        storages: StorageSource | None = None,
    ) -> bool:
        """Scan one member and return whether the archive's opcode budget ran out in it.

        Only a stored or deflated member is opened; see `_unbounded_members` for bzip2 and LZMA.
        It is read under each name in `readings`; see `_zip_member_readings`. `storages` holds
        the records a checkpoint's `data.pkl` names; see `_scan_opcodes`.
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
        ended = False
        if (
            len(raw) > _MEMBER_MAX_BYTES
            and not _starts_as_archive(raw)
            and any(_searched_to_its_end(report, each, kind) for each, kind in readings)
        ):
            rest = 0 if info.compress_type == zipfile.ZIP_STORED else info.file_size - len(raw)
            if not report.afford(rest, f"{name} and the members after it"):
                return True
            disagreement, end = member_end(handle, info)
            if disagreement is not None:
                report.unscanned(
                    f"zip member {disagreement} ({name}), so zip readers would read it "
                    "differently; not scanned past that point"
                )
            ended = holds_end_record(io.BytesIO(end))
        return any(
            self._scan_member_data(
                report, each, raw, budget, kind=kind, ended=ended, storages=storages
            )
            for each, kind in readings
        )

    def _scan_member_data(  # noqa: PLR0913 — the member, as named, read and judged
        self,
        report: _FileReport,
        name: str,
        raw: bytes,
        budget: _OpcodeBudget,
        *,
        kind: _Member,
        ended: bool = False,
        storages: StorageSource | None = None,
    ) -> bool:
        """Scan the bytes `raw` read from one member as those of a member called `name`.

        They are read from the first on, then searched for a zip at their end. `ended` says one
        lies past them, in a member larger than the bound it was read to. A compressed member the
        archive's bound cut short of its own is unread whatever its name is. Returns whether the
        archive's opcode budget ran out in it.
        """
        read, reported = _MemberRead(), len(report.unread)
        if self._scan_member_start(report, name, raw, budget, read, kind=kind, storages=storages):
            return True
        if read.as_file:
            return False
        searched, inflated = _searched_to_its_end(report, name, kind), read.inflated
        if inflated is not None and inflated.filled and len(report.unread) == reported:
            start = inflated.data or b""
            if (
                inflated.disputed
                or len(start) < _MEMBER_MAX_BYTES
                or (searched and self._member_ends_unread(report, name, raw, start, budget))
            ):
                report.unscanned(
                    f"{report.container} member is {inflated.codec}-compressed and "
                    f"{inflated.shortfall} ({name}); not scanned past that point"
                )
        return searched and self._scan_member_end(report, name, raw, budget, read, ended=ended)

    @staticmethod
    def _member_ends_unread(
        report: _FileReport, name: str, raw: bytes, start: bytes, budget: _OpcodeBudget
    ) -> bool:
        """Whether a member that decompresses to more than `start`, the bound, is left unread.

        One named as a model or an archive is, and any other its name has read to its end may
        hold a zip past the bound, as may an array; see `_ends_unread`. What that takes to tell
        is spent from the archive's bound.
        """
        if not _read_to_its_end(name):
            return False
        named = _unpacked_as_a_model(name) or _archive_named(name)
        if len(raw) > _MEMBER_MAX_BYTES or (named and not start.startswith(NPY_MAGIC)):
            return True
        left = report.room(budget.inflatable - budget.inflated)
        unread, spent = _may_end_in_a_zip(io.BytesIO(raw), len(start) + left)
        rest = max(spent - len(start), 0)
        budget.inflated += rest
        report.charge(rest)
        return unread

    def _scan_member_end(  # noqa: PLR0913 — the member, as named, read and judged
        self,
        report: _FileReport,
        name: str,
        raw: bytes,
        budget: _OpcodeBudget,
        read: _MemberRead,
        *,
        ended: bool,
    ) -> bool:
        """Read the zip a member holds behind other bytes, as a loose file so named has it read.

        See `_read_zip_by_its_end`. What the member decompresses to is searched too, as any reader
        decompresses it, when it was `read` as a stream or by the name it decompresses to.
        Returns whether the archive's opcode budget ran out in it.
        """
        if ended:
            report.unscanned(_nested_oversized(report, name))
            return False
        inflated = read.inflated
        behind: list[bytes | None] = [None] if len(raw) <= _MEMBER_MAX_BYTES else []
        if inflated is not None and (
            read.as_stream or _read_as_a_file(_decompressed_name(_extracted_name(name)))
        ):
            behind.extend(inflated.readings)
        for unpacked in behind:
            if not holds_end_record(io.BytesIO(raw if unpacked is None else unpacked)):
                continue
            nested = self._open_nested(report, name, raw, budget)
            if nested is None:
                return False
            if inflated is not None and unpacked is not None:
                nested = nested.inflated(inflated.codec, unpacked, len(raw))
            self._read_zip_by_its_end(nested, True)
            if self._ended_inside(report, budget, name):
                return True
        return False

    def _scan_member_start(  # noqa: C901, PLR0911, PLR0913 — one outcome per way a member is read
        self,
        report: _FileReport,
        name: str,
        raw: bytes,
        budget: _OpcodeBudget,
        read: _MemberRead,
        *,
        kind: _Member,
        storages: StorageSource | None = None,
    ) -> bool:
        """Scan the bytes read from one member as those of a member called `name`.

        A member named as a pickle a loader unpickles is read as one from its first byte,
        whatever that byte is; see `_scan_opcodes`.

        A member joblib would decompress is decompressed first. A member that starts as an
        NPY array file is read as one, since `np.load` reads it whatever it is named. One
        that is itself an archive, is named as one or is compressed twice is read one level
        down; see `_scan_nested`. A member `pickle.load` reads is still read as a stream, since
        its bytes may be both, unless they were read as a zip: every loader opens bytes that
        start as a zip's local header as a zip, and an unpickler refuses the opcode they start
        with. The npz weights of a `.keras` archive are opened instead; see
        `_scan_keras_weights`. A legacy `storages` or `tensors` member of a tar is also read as
        torch reads it, pickles between raw bytes.
        """
        as_pickle = _member_reading(kind, name)
        limit = _MEMBER_MAX_BYTES
        member_data, cut = raw[:limit], len(raw) > limit
        held, held_cut = member_data, cut
        named = _opened_as_named(report, name)
        either = kind is not _Member.STORAGE and _tar_that_starts_compressed(member_data)
        if either or (kind is not _Member.PICKLE and named):
            # Read as a loose file of its name is, never cleared by a first block of data.
            shaped = _nested_archive(member_data, kind)
            read.as_file = True
            self._scan_nested(report, name, held, budget, cut=held_cut, shaped=shaped)
            return self._ended_inside(report, budget, name)
        judged = kind is _Member.SNIFFED and _judged_by_content(name)
        unpacked = self._inflate_member(report, name, raw, budget, read, kind=kind, judged=judged)
        if isinstance(unpacked, bool):
            return unpacked
        member_data, inflated_cut, limit = unpacked
        cut = cut or inflated_cut
        base = _extracted_name(name)
        codec = _codec_by_name(_decompressed_name(base) if read.inflated else base, member_data)
        if codec is not None:
            report.unscanned(
                f"{report.container} member is {codec}-compressed in a form this scanner cannot "
                f"decompress ({name}); not scanned"
            )
        array = member_data.startswith(NPY_MAGIC)
        if array and not (kind is not _Member.STORAGE and (named or _opens_as_tar(member_data))):
            return self._scan_npy_member(report, name, member_data, budget, cut=cut)
        if (
            report.keras
            and name == _KERAS_NPZ_WEIGHTS
            and member_data.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC))
        ):
            read.as_file = True
            return self._scan_keras_weights(report, name, member_data, budget, cut=cut)
        twice = member_data is not held and (
            compressed(member_data) or _starts_as_zstd(member_data)
        )
        # What xz compresses again is decompressed, not opened as an archive.
        inner = twice and member_data.startswith(_XZ_MAGIC)
        shaped = _opens_as_tar(member_data) if inner else _nested_archive(member_data, kind)
        nested = None
        if shaped or twice or named:
            read.as_file = True
            nested = self._scan_nested(
                report, name, held, budget, cut=held_cut, shaped=shaped, twice=twice
            )
            zipped = nested is not None and member_data.startswith(_ZIP_MAGIC)
            if kind is not _Member.PICKLE or zipped or (array and named):
                return self._ended_inside(report, budget, name)
        _report_gguf(report, name, member_data)
        scan = _scan_opcodes(member_data, budget, as_pickle=as_pickle, cut=cut, storages=storages)
        by_content = kind is _Member.SNIFFED or (nested is not None and nested.tar_held)
        if scan.end is not ParseEnd.OVER_BUDGET and (
            (kind is _Member.STORAGE and not _holds_a_pickle(member_data, scan, cut=cut))
            or (by_content and _bin_verdict(member_data, scan, cut=cut) is False)
        ):
            return False
        read.as_stream = True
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
        name: str,
        data: bytes,
        budget: _OpcodeBudget,
        *,
        cut: bool,
        shaped: bool,
        twice: bool = False,
    ) -> _FileReport | None:
        """Read a member that is, or is named as, an archive as a file so named; None unless opened.

        One level down only, with the outer archive's budget and bounds: an archive inside
        a nested one, one cut at the member bound, and one named only by a path without a
        suffix, as an image layout names its layer blobs, are reported unread. One `shaped`
        as an archive that no reading opened or reported is unread too, as is an archive
        compressed `twice` whose name says it is a compressed model.
        """
        if not _member_suffix(name):
            report.unscanned(_nested_unread(report, name))
            return None
        nested = self._open_nested(report, name, data, budget, cut=cut)
        if nested is None:
            return None
        reported = len(report.unread)
        read = self._read_nested(nested)
        promised = twice and _read_as_a_file(_decompressed_name(_extracted_name(name)))
        if len(report.unread) == reported:
            if promised and not read:
                head = _loose_head(data, cut=False, budget=budget)
                shaped = shaped or head in (_LooseHead.OPAQUE, _LooseHead.PACKED)
            if shaped and not nested.opened:
                report.unscanned(_nested_unread(report, name))
            else:
                _report_gguf(report, name, data)
        return nested if nested.opened else None

    @staticmethod
    def _open_nested(
        report: _FileReport, name: str, data: bytes, budget: _OpcodeBudget, *, cut: bool = False
    ) -> _FileReport | None:
        """Return the report of a member read as a file; None when it was reported unread.

        A file inside a nested archive, one `cut` at the member bound and one past the
        decompression allowance are.
        """
        if report.member is not None:
            report.unscanned(_nested_unread(report, name))
            return None
        if cut:
            report.unscanned(_nested_oversized(report, name))
            return None
        if report.allowance.left == 0:
            report.overdrawn(name)
            return None
        return report.nested(name, data, budget)

    def _read_nested(self, report: _FileReport) -> bool:
        """Read an archive found in a member as `run` reads a file of the member's name."""
        if report.head_only:
            return self._read_head(report)
        if report.keras:
            return self._read_keras(report)
        name = report.file_name
        by_name = (
            report.suffix in _SUFFIXES
            or name.endswith(_TORCH_TAR_NAMES)
            or name.endswith(_COMPRESSED_MODEL_ENDINGS)
        )
        return self._read(report, by_content=not by_name)

    def _inflate_member(  # noqa: PLR0911, PLR0913 — one outcome per way decompressing ends
        self,
        report: _FileReport,
        name: str,
        raw: bytes,
        budget: _OpcodeBudget,
        read: _MemberRead,
        *,
        kind: _Member,
        judged: bool,
    ) -> tuple[bytes, bool, int] | bool:
        """Decompress a member joblib would decompress, within the archive's bounds.

        `raw` holds one byte past the member bound when the member goes on.

        Returns the bytes to read, whether they were cut and the bound they were cut at,
        which for a member not decompressed are its own; or, when the member was reported
        unscanned or shown to hold no model, whether the archive's bound ran out in it. A
        tensor storage is never decompressed, since no loader opens it as a file. A member
        `judged` by its content that is zstd is unread, as a loose file so named is.
        """
        data = raw[:_MEMBER_MAX_BYTES]
        unchanged = data, False, _MEMBER_MAX_BYTES
        zstd = judged and _starts_as_zstd(data)
        if kind is _Member.STORAGE or not (zstd or compressed(data)):
            return unchanged
        judged_first = kind is _Member.SNIFFED and not (zstd or _read_to_its_end(name))
        if judged_first and _decompresses_to_data(name, data, budget):
            return False
        bound = min(_MEMBER_MAX_BYTES, budget.inflatable - budget.inflated)
        if bound <= 0:
            report.unscanned(
                f"{report.container} members decompress to more than {budget.inflatable} "
                f"bytes, the bound for one archive; {name} and the members after it not scanned"
            )
            return True
        room = report.room(bound)
        inflated = (
            _ZSTD_UNDECODED
            if zstd
            else inflate(io.BytesIO(raw), data, limit=room, input_limit=_MEMBER_MAX_BYTES)
        )
        if inflated is None:
            return unchanged
        if inflated.data is None:
            report.unscanned(
                f"{report.container} member is {inflated.codec}-compressed in a form this "
                f"scanner cannot decompress ({name}); not scanned"
            )
            return False
        read.inflated = inflated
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
            paid = budget.spend(header_end - header_start)
            header = read_npy_header(data) if paid else None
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
            with BoundedZipFile(handle) as weights:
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
        room = report.room(max(0, min(_MEMBER_MAX_BYTES, budget.inflatable - budget.inflated)))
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

    def _ended_inside(self, report: _FileReport, budget: _OpcodeBudget, name: str) -> bool:
        """Report the members after a nested file that spent the opcodes left; say if it did."""
        if budget.over:
            report.unscanned(self._over_budget(report, budget, name))
        return budget.over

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
