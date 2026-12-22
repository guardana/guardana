"""The objects a static pickle reading tracks, and the states it judges before they are applied.

An allowlisted callable rebuilds an array, a dtype or a tensor, but numpy applies the state a
pickle gives a dtype or an array with few checks and lays a new array over a buffer whatever
its dtype, torch applies one inside `_rebuild_from_type_v2`, and a BUILD on a class sets its
attributes. Each such state is held against what numpy itself writes: one it applies
unchecked and never writes is memory a load corrupts, and one this reading cannot see whole is
left unproven, never passed. A sparse tensor torch rebuilds without checking its indices is held
against the index records of the checkpoint it comes from, as torch's own checks would hold it.
"""

import array
import math
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

TUPLE_ITEMS_KEPT = 64
"""Items a tuple may hold and still be tracked: as many as a numpy array has dimensions."""
ENTRIES_KEPT = 2 * TUPLE_ITEMS_KEPT
"""Keys a dict may hold and still be tracked: the names of a dtype's fields and their titles."""
NESTING_KEPT = 4
"""Tuples within tuples a tuple may hold and still be tracked, itself included. The deepest
judged here, a `_rebuild_from_type_v2` call that gives a datetime dtype its state, nests four;
a deeper chain is never held whole."""


@dataclass(frozen=True, slots=True)
class Global:
    """A module attribute GLOBAL or STACK_GLOBAL pushed: a class, a function or another object."""

    module: str
    qualname: str
    allowed: bool
    """Whether the allowlist admits it; one it does not is already reported as an import."""


@dataclass(frozen=True, slots=True)
class Literal:
    """An integer, a bool or None, with the value every unpickler reads for it."""

    value: int | None


@dataclass(frozen=True, slots=True)
class Items:
    """A tuple of at most `TUPLE_ITEMS_KEPT` objects, each tracked or None."""

    items: tuple[object, ...]
    depth: int = 1
    """How many tuples deep it nests, itself included."""

    tensors: bool = field(default=False, compare=False)
    """Whether it holds, at any depth, a storage or a tensor this reading follows, or a list or
    a dict that may come to hold one."""


_NO_ITEMS = Items(())


def items_of(values: Sequence[object]) -> Items | None:
    """Track a tuple of `values`, unless it is wider or deeper than any state judged here."""
    if not values:
        return _NO_ITEMS
    if len(values) > TUPLE_ITEMS_KEPT:
        return None
    depth = 1 + max((value.depth for value in values if isinstance(value, Items)), default=0)
    if depth > NESTING_KEPT:
        return None
    return Items(tuple(values), depth, any(map(_follows, values)))


@dataclass(slots=True, eq=False)
class ListOf:
    """A list an opcode made, with how many items opcodes have put in it so far."""

    count: int = 0
    held: list[object] = field(default_factory=list)
    """The torch objects, and the lists, dicts and tuples that may hold one, put in it."""

    handed: bool = False
    """Whether it was handed on, so what is put in it from then on is handed on at once."""


@dataclass(slots=True, eq=False)
class Dtype:
    """A dtype a call of `numpy.dtype` made, with the type string it named when that is literal."""

    spec: str | None
    holds_objects: bool | None = None
    """Whether its items hold object pointers, or None when this reading cannot tell: known
    from its kind until a state lays out fields or a subarray in it."""

    nested: bool = False
    """Whether another dtype's layout holds it, so a state applied to it changes that layout."""

    @property
    def size(self) -> int | None:
        """The bytes one item takes, from its type string.

        numpy sizes every kind but the flexible ones itself, and a state that gives a flexible
        dtype another size is judged where it is applied.
        """
        match = _SPEC.fullmatch(self.spec) if self.spec is not None else None
        if match is None:
            return None
        size = int(match["size"])
        return size * _UNICODE_UNIT if match["kind"] == _UNICODE_KIND else size


class ByteText(str):
    """Text a byte-string opcode pushed, which an unpickler decodes by its own encoding.

    `torch.load` decodes it as UTF-8 and `encoding="bytes"` keeps the bytes, so the key or
    name an unpickler holds may differ from this text.
    """

    __slots__ = ()


@dataclass(slots=True)
class BlindWrites:
    """The changes to dicts a reading could not follow, against the dicts dtype states took."""

    count: int = 0
    """SETITEM and SETITEMS applied to an object this reading lost, which may be a tracked
    dict reached by a route it does not follow, such as what a call or a persistent id hands
    back."""

    taken: bool = False
    """Whether a dtype state took a dict, which such a change may reach."""


@dataclass(slots=True, eq=False)
class FieldsRead:
    """What the entries of a dict lay out as dtype fields, read once while they stay unchanged.

    A pickle may apply one wide layout any number of times, so each BUILD reads it in constant
    time rather than once per entry.
    """

    proven: bool
    """Whether every entry is `(dtype, offset[, title])` of a sized dtype that holds no object."""

    start: int
    """The lowest offset a sized entry starts at, or 0."""

    end: int
    """The furthest byte a sized entry reaches, or 0."""

    parts: frozenset[int]
    """The ids of the dtypes the entries name, which the entries keep alive."""

    names: dict[int, tuple["Items", bool]] = field(default_factory=dict)
    """For each names tuple judged against these entries, by id: the tuple and its verdict."""


@dataclass(slots=True, eq=False)
class DictOf:
    """A dict an opcode made, with what each key holds while every key is tracked text."""

    entries: dict[str, object] | None = field(default_factory=dict)
    """None once it holds a key that is not text a unicode opcode pushed, or more than
    `ENTRIES_KEPT` keys."""

    born: int = 0
    """How many blind writes came before it; one after it may have changed it unseen."""

    taken: bool = False
    """Whether a dtype state gave it to numpy, which keeps this dict itself as the fields."""

    read: FieldsRead | None = None
    """Its entries read as dtype fields, until they change."""

    held: list[object] = field(default_factory=list)
    """The torch objects, and the lists, dicts and tuples that may hold one, put in it as keys
    or values, whether or not its entries are tracked."""

    handed: bool = False
    """Whether it was handed on, so what is put in it from then on is handed on at once."""

    def put(self, stack: Sequence[object], start: int, notes: "Notes") -> None:
        """Add the keys and values that alternate in `stack` from `start`, as SETITEM(S) does."""
        self.change(notes)
        self.read = None
        kept(self, stack[start:], notes)
        for at in range(start, len(stack) - 1, 2):
            if self.entries is None:
                return
            key = stack[at]
            if type(key) is not str or (
                key not in self.entries and len(self.entries) >= ENTRIES_KEPT
            ):
                self.entries = None
            else:
                self.entries[key] = stack[at + 1]

    def change(self, notes: "Notes") -> None:
        """Judge a change this reading may not see whole, such as a call given this dict.

        Once numpy holds it, the reading stops following it: the fields are unproven anyway.
        """
        if self.taken:
            notes.cannot_prove(FIELDS_CHANGED)
            self.entries = None


@dataclass(slots=True, eq=False)
class Array:
    """An ndarray `_reconstruct`, `_frombuffer` or `ndarray` made, followed as one object."""

    holds_memory: bool
    """Whether it may hold memory a view could read: anything but an empty array no state has
    filled yet. numpy's `__setstate__` frees that memory even while a view still reads it."""

    unset: bool = False
    """Whether numpy allocated its items without setting them, as `numpy.empty` does, and no
    state has set them since."""


class Made(Enum):
    """An object whose maker matters to a state applied to it later."""

    BYTES = "bytes"
    """A byte string, which no array state reads as a list."""

    BYTEARRAY = "bytearray"
    """A byte array: numpy holds no export of one it lays an array over, so a resize frees
    the memory that array reads."""

    DERIVED = "derived"
    """What `scalar` or `builtins.type` returned, or what a loader's `persistent_load` handed
    back for an id this reading lost: one of its arguments, a class, or any object."""


@dataclass(frozen=True, slots=True)
class StorageRef:
    """A storage a zip checkpoint's persistent id names: its record key, its class, its length."""

    key: str
    kind: str
    """The torch storage class, which gives its element type."""

    numel: int


@dataclass(slots=True, eq=False)
class TensorView:
    """A tensor `_rebuild_tensor_v2` lays over a storage, followed as one object.

    Each part is None when the pickle does not give it as a literal.
    """

    storage: StorageRef | None
    offset: int | None
    size: tuple[int, ...] | None
    stride: tuple[int, ...] | None
    changed: bool = False
    """Whether a state or an item was set on it, or a call may have kept it."""

    used: bool = False
    """Whether a sparse tensor was judged from it."""


@dataclass(slots=True, eq=False)
class SparseTensor:
    """A COO sparse tensor `_rebuild_sparse_tensor` made."""

    judged: bool
    """Whether its indices were proven or reported, so a later change to it leaves that unproven."""


TORCH_OBJECTS = (StorageRef, TensorView, SparseTensor)
"""The torch objects this reading follows. To every other check each may be any object, as a
loader other than `torch.load` may hand back anything for a persistent id."""

Tracked = (
    Global
    | Literal
    | Items
    | ListOf
    | DictOf
    | Dtype
    | Array
    | Made
    | StorageRef
    | TensorView
    | SparseTensor
)


class StorageSource(Protocol):
    """The raw storage records a torch zip checkpoint's pickle names by key."""

    def byteorder(self) -> str | None:
        """Return `little` or `big`, the order the records hold numbers in; None when unread."""

    def record(self, key: str, nbytes: int) -> bytes | None:
        """Return the record of storage `key` as torch reads it, when it is exactly `nbytes`."""

    def start(self, key: str) -> int | None:
        """Return where the bytes of the record torch finds for `key` begin in the file."""

    def spend(self, elements: int) -> bool:
        """Charge reading `elements` numbers to the archive's budget; False when it cannot."""


@dataclass(frozen=True, slots=True)
class _Verdict:
    """What reading a sparse tensor's indices established, when it is not that they are proven."""

    text: str
    flagged: bool = False
    """Whether torch applies the indices unchecked, rather than this reading left them unproven."""


@dataclass(slots=True)
class TensorReading:
    """The storages, views and sparse tensors one pickle builds, and what spoils their reading."""

    source: StorageSource | None = None
    """Where the storages' records are read; None outside a torch zip checkpoint's `data.pkl`."""

    named: dict[str, StorageRef] = field(default_factory=dict)
    """The first persistent id of each key: torch loads that storage for every later one."""

    spoiled: dict[str, str] = field(default_factory=dict)
    """Keys whose storage a load may change or load otherwise than read here, and why."""

    used: set[str] = field(default_factory=set)
    """Keys a sparse tensor was judged from."""

    handed: dict[int, Items] = field(default_factory=dict)
    """The tuples a call was given that hold torch objects, each handed on once."""

    verdicts: dict[tuple[object, ...], _Verdict | None] = field(default_factory=dict)
    """Each walk of indices, by what it read, so a view rebuilt again is not read again."""

    lost_id: bool = False
    """Whether a persistent id named a storage this reading cannot read."""


@dataclass(slots=True)
class Notes:
    """Where a reading keeps each state applied unchecked, and each it cannot prove safe."""

    refs: list[str]
    """The callable each unchecked state is applied through, beside the imports."""

    unproven: list[str]
    """Why a state could not be proven safe, each reason once."""

    setstates: dict[Global, str] = field(default_factory=dict)
    """The `__setstate__` of each class a state was applied to, named once for the reading."""

    allocations: list[Array] = field(default_factory=list)
    """The arrays allocated with unset items since the pickle began, judged when it returns."""

    blind: BlindWrites = field(default_factory=BlindWrites)
    """The changes to dicts this reading could not follow."""

    tensors: TensorReading = field(default_factory=TensorReading)
    """The torch storages and tensors this reading follows."""

    def write_blind(self) -> None:
        """Keep a SETITEM or SETITEMS applied to an object this reading lost."""
        self.blind.count += 1
        if self.blind.taken:
            self.cannot_prove(FIELDS_CHANGED)

    def flag(self, ref: str) -> None:
        """Keep a state numpy, torch or the unpickler applies unchecked, by its callable."""
        self.refs.append(ref)

    def flag_setstate(self, cls: Global) -> None:
        """Keep a state applied to the allowlisted class `cls` itself, by its `__setstate__`."""
        # One string per class: a pickle may apply many states to a class with a long name.
        ref = self.setstates.get(cls)
        if ref is None:
            ref = self.setstates[cls] = f"{cls.module}.{cls.qualname}.__setstate__"
        self.refs.append(ref)

    def cannot_prove(self, reason: str) -> None:
        """Keep a state this reading cannot judge."""
        if reason not in self.unproven:
            self.unproven.append(reason)


DTYPE_LAYOUT = (
    "rebuilds a numpy dtype with fields or a subarray in a layout this scanner cannot read"
)
FIELDS_CHANGED = "may change the fields of a numpy dtype after numpy took them"
DTYPE_UNREAD = "rebuilds a numpy dtype from state this scanner cannot read"
ARRAY_UNREAD = "rebuilds a numpy array whose items this scanner cannot count"
DERIVED_STATE = "sets state on what a call returns"
DERIVED_CALL = "calls what a call returns"
SPARSE_TENSOR = "rebuilds a sparse tensor whose indices torch checks only with weights_only=True"
REBUILD_UNREAD = "calls torch's _rebuild_from_type_v2 with arguments this scanner cannot read"
NDARRAY_UNREAD = "calls numpy.ndarray with arguments this scanner cannot read"
VIEW_UNREAD = "views memory this scanner cannot prove stays allocated"
OUT_OF_BAND = "reads a buffer passed outside the pickle, whose contents this scanner cannot see"
UNSET_MEMORY = "allocates an array or a storage whose contents nothing in the pickle sets"
STORAGE_UNREAD = "calls a torch storage class with arguments this scanner cannot read"
SPARSE_UNREAD = (
    "rebuilds a sparse tensor whose indices the scanner cannot reliably read from the "
    "checkpoint's storage records"
)
SPARSE_SHAPE = "rebuilds a sparse tensor whose indices, values and size do not fit together"
SPARSE_STATE = "changes the indices, values or storage used to rebuild a sparse tensor"
SPARSE_BUDGET = "rebuilds a sparse tensor with more indices than the archive's read budget covers"
SPARSE_UNSORTED = (
    "rebuilds a sparse tensor marked coalesced whose indices are out of order or duplicated"
)
SPARSE_OUT_OF_RANGE = (
    "torch._utils._rebuild_sparse_tensor "
    "(sparse tensor indices outside the bounds of their dimensions)"
)
"""Reported as a state torch applies unchecked: kernels index memory by these indices."""

_ELEMENT_BYTES = {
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
    "QUInt8Storage": 1,
    "QInt8Storage": 1,
    "QInt32Storage": 4,
    "QUInt4x2Storage": 1,
    "QUInt2x4Storage": 1,
    "UntypedStorage": 1,
}
"""The bytes `torch.load` reads per element of each storage class's records."""
TORCH_STORAGES = frozenset(_ELEMENT_BYTES)
"""The storage classes `torch` exports, which a pickle names and may call."""

_NUMPY_DTYPE = ("numpy", "dtype")
_NUMPY_NDARRAY = ("numpy", "ndarray")
_NDARRAY_DTYPE_AT = 1
_NDARRAY_BUFFER_AT = 2
_NDARRAY_OFFSET_AT = 3
_NDARRAY_STRIDES_AT = 4
_RECONSTRUCT_DTYPE_AT = 2
_NONE = Literal(None)
_DEFAULT_KIND = "f"
"""The kind of the dtype numpy gives an array when none is named."""
_NUMPY_DTYPE_CLASSES = "numpy.dtypes"
_FROMBUFFERS = frozenset(
    (module, "_frombuffer") for module in ("numpy.core.numeric", "numpy._core.numeric")
)
_MULTIARRAYS = ("numpy.core.multiarray", "numpy._core.multiarray")
_SHAPE_AT: dict[tuple[str, str], int] = {
    _NUMPY_NDARRAY: 0,
    **dict.fromkeys(_FROMBUFFERS, 2),
    **{(module, "_reconstruct"): 1 for module in _MULTIARRAYS},
}
"""Where each allowlisted array maker takes the shape of the array it makes."""
_MADE_BY: dict[tuple[str, str], Made] = {
    # For an object dtype, `scalar` may return its second argument itself.
    **{(module, "scalar"): Made.DERIVED for module in _MULTIARRAYS},
    **{
        (module, name): made
        for module in ("builtins", "__builtin__")
        for name, made in (
            ("type", Made.DERIVED),
            ("bytes", Made.BYTES),
            ("bytearray", Made.BYTEARRAY),
        )
    },
    # How protocols 0 to 2 write a byte string that is not empty.
    ("_codecs", "encode"): Made.BYTES,
}
"""What each allowlisted callable a later state depends on returns, arrays aside."""
_TORCH = "torch"
_REBUILD_FROM_TYPE = ("torch._tensor", "_rebuild_from_type_v2")
_REBUILD_FROM_TYPE_ARGS = 4
_SPARSE_REBUILD = ("torch._utils", "_rebuild_sparse_tensor")
_TENSOR_REBUILD = ("torch._utils", "_rebuild_tensor_v2")
_TENSOR_REBUILD_ARGS = frozenset({6, 7})
"""`(storage, offset, size, stride, requires_grad, backward_hooks[, metadata])`."""
_TENSOR_METADATA_AT = 6
_TORCH_SIZE = (_TORCH, "Size")
_GET_LAYOUT = ("torch.serialization", "_get_layout")
_COO_LAYOUT = (_TORCH, "sparse_coo")
_COO_LAYOUT_NAME = "torch.sparse_coo"
"""What `_get_layout` is given for the COO layout: `str(torch.sparse_coo)`."""
_SPARSE_REBUILD_ARGS = 2
_COO_DATA_LENGTHS = frozenset({3, 4})
"""`(indices, values, size[, is_coalesced])`."""
_STORAGE_ID = "storage"
_STORAGE_ID_LENGTH = 5
"""`('storage', storage class, key, location, numel)`, as `torch.save` writes it in a zip."""
_INDEX_STORAGE = "LongStorage"
_INDEX_BYTES = 8
_INDICES_DIMS = 2
_INT64_LIMIT = 1 << 63
_KEEPS_NO_VIEW = frozenset(
    {
        *(
            (module, name)
            for module in ("builtins", "__builtin__")
            for name in ("bytes", "bytearray", "str", "int", "float", "bool", "complex", "type")
        ),
        *((module, "object") for module in ("builtins", "__builtin__")),
        *(("__builtin__", name) for name in ("long", "unicode")),
        *((module, "scalar") for module in _MULTIARRAYS),
        _NUMPY_DTYPE,
        _NUMPY_NDARRAY,
        _REBUILD_FROM_TYPE,
    }
)
"""Allowlisted callables that keep no view of an array given to them: each copies, converts or
refuses it, or is judged by its own rule. `scalar` views an array only as a structured scalar,
and a state that later frees that array's memory is judged where it is applied."""

_DICT_MAKERS = frozenset(
    {
        *(("collections", name) for name in ("OrderedDict", "defaultdict", "Counter")),
        *((module, "dict") for module in ("builtins", "__builtin__")),
    }
)
"""Allowlisted callables that return a new dict, never one given to them, with unread items."""
_TYPE_NAMES = frozenset({(module, "type") for module in ("builtins", "__builtin__")})
_NONE_TYPE_NAMES = frozenset({(module, "NoneType") for module in ("builtins", "__builtin__")})

_SPEC = re.compile(r"(?P<kind>[biufcOSUVMm])(?P<size>[0-9]{1,9})")
"""The type strings `numpy.dtype.__reduce__` writes: a kind and an item size."""
_TYPE_STRING = re.compile(r"[<>=|]?(?P<kind>[biufcOSUVMm])[0-9]{0,9}")
"""A type string whose kind numpy reads from its first letter: a byte order, a kind, a size."""
_OBJECT_KIND = "O"
_DATETIME_KINDS = frozenset("Mm")
_DATETIME_STATE_LENGTH = 9
_BYTE_KINDS = frozenset("SV")
_UNICODE_KIND = "U"
_UNICODE_UNIT = 4
_STATE_VERSIONS = frozenset({3, 4})
"""Versions whose flags numpy takes from the state; it recomputes them for older ones."""
_STATE_LENGTHS = frozenset({8, 9})
_VOID_KIND = "V"
_ALIGNMENTS = frozenset({1, 2, 4, 8, 16})
"""The alignments numpy gives a dtype: a power of two up to a long double's."""
_LAYOUT = slice(2, 5)
"""Where a dtype state holds its subarray, its names and its fields."""
_FIELDS_AT = 2
_FIELD_LENGTHS = frozenset({2, 3})
_TITLE_AT = 2
_SUBARRAY_LENGTH = 2
_OBJECT_FLAGS = 0x3F
"""What numpy writes for an object dtype: refcounted, pickled as a list, a pointer, and so on."""
_POINTER_FLAGS = 0x07
"""Flags that make numpy treat item bytes as object pointers or read them as a list."""
_FLAG_BITS = 0xFF
_SIGNED_FLAGS = 128
"""numpy adds this to flags from -128 to -1, which old pickles wrote as a signed char."""
_ARRAY_STATE_LENGTHS = {5: (1, 4), 4: (0, 3)}
"""Where the shape and the data sit in each ndarray state numpy reads."""


def _none_type_result(func: Global, name: tuple[str, str], args: object) -> Tracked | None:
    if (
        name in _TYPE_NAMES
        and isinstance(args, Items)
        and len(args.items) == 1
        and args.items[0] == _NONE
    ):
        return Global(func.module, "NoneType", allowed=True)
    if name in _NONE_TYPE_NAMES:
        return _NONE
    return None


def call_result(
    func: object, args: object, notes: Notes, *, keywords: bool = False
) -> Tracked | None:
    """Return what calling `func` with the arguments tuple `args` makes, judging any state set.

    `keywords` says the call also passes keyword arguments, which this reading does not track.
    """
    if func is Made.DERIVED:
        # What `type` or `scalar` returns may be any class, `numpy.ndarray` or a subclass included.
        notes.cannot_prove(DERIVED_CALL)
        _hand_on(args, notes)
        return Made.DERIVED
    if not isinstance(func, Global):
        _hand_on(args, notes)
        return None
    name = (func.module, func.qualname)
    none_type = _none_type_result(func, name, args)
    if none_type is not None:
        return none_type
    if func.allowed and name not in _KEEPS_NO_VIEW and _may_pass_an_array(args):
        # Iterating a 2-D array yields rows that view its memory, which a later state frees.
        notes.cannot_prove(VIEW_UNREAD)
    _lose_dicts(args, notes)
    torch_made = _torch_made(name, args, keywords, notes)
    if torch_made is not None:
        return torch_made
    made = _dict_or_dtype_made(func, args, notes)
    if made is not None:
        return made
    if func.module == _TORCH and func.qualname in TORCH_STORAGES:
        _storage_call(args, keywords, notes)
    return _array_made(name, args, keywords, notes) or _MADE_BY.get(name)


def _dict_or_dtype_made(func: Global, args: object, notes: Notes) -> DictOf | Dtype | None:
    """Return the new dict or dtype a call of `func` makes, or None for any other call."""
    name = (func.module, func.qualname)
    if name in _DICT_MAKERS:
        return DictOf(entries=None, born=notes.blind.count)
    if name == _NUMPY_DTYPE or func.module == _NUMPY_DTYPE_CLASSES:
        spec = _spec(args) if name == _NUMPY_DTYPE else None
        match = _SPEC.fullmatch(spec) if spec is not None else None
        return Dtype(spec, None if match is None else match["kind"] == _OBJECT_KIND)
    return None


def _lose_dicts(args: object, notes: Notes) -> None:
    """Stop tracking each dict a call is given: it may change one, or hand it back unseen."""
    for item in args.items if isinstance(args, Items) else ():
        if isinstance(item, DictOf):
            item.change(notes)
            item.entries = None


def _array_made(name: tuple[str, str], args: object, keywords: bool, notes: Notes) -> Array | None:
    """Return the array a call of `name` makes, judging the call, or None for any other call."""
    if name == _NUMPY_NDARRAY:
        _ndarray_call(args, keywords, notes)
    elif name in _FROMBUFFERS:
        _frombuffer_call(args, notes)
    shape_at = _SHAPE_AT.get(name)
    if shape_at is None:
        return None
    array = Array(holds_memory=not _empty(_given(args, shape_at)))
    if array.holds_memory and _allocates(name, args, keywords):
        array.unset = True
        notes.allocations.append(array)
    return array


def _allocates(name: tuple[str, str], args: object, keywords: bool) -> bool:
    """Whether a call of the array maker `name` leaves the items of the array it makes unset.

    `_reconstruct` and `numpy.ndarray` without a buffer allocate them as `numpy.empty` does,
    except that numpy sets each object item to None; `_frombuffer` reads them from its buffer.
    A `numpy.ndarray` call whose arguments are unread is judged by `_ndarray_call` alone.
    """
    if name == _NUMPY_NDARRAY:
        if keywords or not isinstance(args, Items):
            return False
        given = args.items
        dtype = given[_NDARRAY_DTYPE_AT] if len(given) > _NDARRAY_DTYPE_AT else _NONE
        buffer = given[_NDARRAY_BUFFER_AT] if len(given) > _NDARRAY_BUFFER_AT else _NONE
        return buffer == _NONE and _dtype_kind(dtype) != _OBJECT_KIND
    if name in _FROMBUFFERS:
        return False
    return _dtype_kind(_given(args, _RECONSTRUCT_DTYPE_AT)) != _OBJECT_KIND


def _storage_call(args: object, keywords: bool, notes: Notes) -> None:
    """Judge a call of a torch storage class, which no pickle torch writes makes.

    Given a size, torch allocates that many elements without setting them; given a sequence,
    it copies the sequence.
    """
    if keywords or not isinstance(args, Items):
        notes.cannot_prove(STORAGE_UNREAD)
        return
    if not args.items or isinstance(args.items[0], ListOf | Items):
        return
    size = _known_int(args.items[0])
    if size is None:
        notes.cannot_prove(STORAGE_UNREAD)
    elif size > 0:
        notes.cannot_prove(UNSET_MEMORY)


def returned(notes: Notes) -> None:
    """Judge, when a pickle returns, what it left behind that no single opcode shows.

    That is the arrays it allocated whose items no state has set, and the storages it loaded
    over the records sparse tensors were read from.
    """
    if any(array.unset for array in notes.allocations):
        notes.cannot_prove(UNSET_MEMORY)
    notes.allocations.clear()
    _shared_records(notes)


def build(target: object, state: object, notes: Notes) -> None:
    """Judge the state a BUILD, or torch's `_rebuild_from_type_v2`, applies to `target`."""
    _hand_on(state, notes)
    if isinstance(target, TORCH_OBJECTS):
        _hand_on(target, notes)
    elif isinstance(target, Global):
        if target.allowed:
            notes.flag_setstate(target)
    elif isinstance(target, Dtype):
        if target.nested:
            notes.cannot_prove(FIELDS_CHANGED)
        _dtype_state(target, state, notes)
    elif isinstance(target, Array):
        if _applied(state):
            if target.holds_memory:
                # numpy frees that memory even while a view of it, made by any route, reads it.
                notes.cannot_prove(VIEW_UNREAD)
            target.holds_memory = True
            target.unset = False
        _array_state(state, notes)
    elif target is Made.DERIVED:
        notes.cannot_prove(DERIVED_STATE)


def _spec(args: object) -> str | None:
    if isinstance(args, Items) and args.items and isinstance(args.items[0], str):
        return args.items[0]
    return None


def _ndarray_call(args: object, keywords: bool, notes: Notes) -> None:
    """Judge `numpy.ndarray(shape, dtype, buffer, offset, strides)`, which no numpy pickle calls.

    Over a buffer, numpy's size check holds only from an offset of 0 without strides: a
    negative offset starts before the buffer, and a positive one with a large enough shape
    overflows the check. numpy then reads the bytes as items as they are, so an object dtype
    reads them as pointers.
    """
    if not isinstance(args, Items):
        notes.cannot_prove(NDARRAY_UNREAD)
        return
    given = args.items
    buffer = given[_NDARRAY_BUFFER_AT] if len(given) > _NDARRAY_BUFFER_AT else _NONE
    if buffer != _NONE:
        kind = _dtype_kind(given[_NDARRAY_DTYPE_AT])
        offset = _known_int(given[_NDARRAY_OFFSET_AT]) if len(given) > _NDARRAY_OFFSET_AT else 0
        strides = given[_NDARRAY_STRIDES_AT] if len(given) > _NDARRAY_STRIDES_AT else _NONE
        if kind == _OBJECT_KIND or (offset is not None and offset < 0):
            notes.flag("numpy.ndarray.__new__")
            return
        if kind is None or offset != 0 or strides != _NONE or buffer is not Made.BYTES:
            notes.cannot_prove(NDARRAY_UNREAD)
            return
    if keywords:
        # A keyword argument may name a buffer, an offset or strides the others leave out.
        notes.cannot_prove(NDARRAY_UNREAD)


def _frombuffer_call(args: object, notes: Notes) -> None:
    """Judge `_frombuffer(buffer, dtype, shape, order)`, an array that views its buffer's memory.

    numpy writes it over a byte string or a byte array. Over another array, a state applied to
    that array later frees the memory while the view still reads it.
    """
    buffer = args.items[0] if isinstance(args, Items) and args.items else None
    if buffer is not Made.BYTES and buffer is not Made.BYTEARRAY:
        notes.cannot_prove(VIEW_UNREAD)


def _dtype_kind(dtype: object) -> str | None:
    """Return the kind of the dtype an argument names, when a literal type string names it."""
    if dtype == Literal(None):
        return _DEFAULT_KIND
    spec = dtype.spec if isinstance(dtype, Dtype) else dtype
    match = _TYPE_STRING.fullmatch(spec) if isinstance(spec, str) else None
    return None if match is None else match["kind"]


def _rebuild_from_type(args: object, notes: Notes) -> Tracked | None:
    """Model `_rebuild_from_type_v2(func, new_type, args, state)`: a call, then its state.

    One that calls itself is not followed, so the model never nests as deep as the pickle.
    """
    if not (isinstance(args, Items) and len(args.items) == _REBUILD_FROM_TYPE_ARGS):
        notes.cannot_prove(REBUILD_UNREAD)
        _hand_on(args, notes)
        return None
    func, new_type, inner_args, state = args.items
    if func is None or (
        isinstance(func, Global) and (func.module, func.qualname) == _REBUILD_FROM_TYPE
    ):
        notes.cannot_prove(REBUILD_UNREAD)
        _hand_on(args, notes)
        return None
    _hand_on(new_type, notes)
    made = call_result(func, inner_args, notes)
    build(made, state, notes)
    return made


def readonly_view(target: object, notes: Notes) -> None:
    """Judge the read-only view READONLY_BUFFER takes of `target`.

    A state applied to an array later frees the memory the view still reads, and what a call
    returned, or an object this reading lost, may be such an array.
    """
    if isinstance(target, Array) or _unseen(target):
        notes.cannot_prove(VIEW_UNREAD)


def _may_pass_an_array(args: object) -> bool:
    """Whether a call's arguments may hold an array itself: one does, may, or goes unread."""
    return not isinstance(args, Items) or any(
        isinstance(item, Array) or item is Made.DERIVED for item in args.items
    )


def _given(args: object, at: int) -> object:
    """Return the argument at position `at` of a tracked arguments tuple, else None."""
    return args.items[at] if isinstance(args, Items) and len(args.items) > at else None


def _empty(shape: object) -> bool:
    """Whether `shape` makes an array of no elements: one of its dimensions is a literal 0."""
    dims = shape.items if isinstance(shape, Items) else (shape,)
    return any(_known_int(dim) == 0 for dim in dims)


def _unseen(value: object) -> bool:
    """Whether a value may be any object: one this reading lost, a call returned or torch made.

    Only the sparse tensor checks follow what torch makes.
    """
    return value is None or value is Made.DERIVED or isinstance(value, TORCH_OBJECTS)


def _known_int(value: object) -> int | None:
    if isinstance(value, Literal) and isinstance(value.value, int):
        return value.value
    return None


def _dtype_state(dtype: Dtype, state: object, notes: Notes) -> None:
    """Judge a dtype state: version, byte order, subarray, names, fields, sizes, flags."""
    if not isinstance(state, Items):
        if _unseen(state):
            notes.cannot_prove(DTYPE_UNREAD)
            dtype.holds_objects = None
        return  # numpy refuses a state that is not a tuple
    match = _SPEC.fullmatch(dtype.spec) if dtype.spec is not None else None
    if match is None or len(state.items) not in _STATE_LENGTHS:
        notes.cannot_prove(DTYPE_UNREAD)
        dtype.holds_objects = None
        return
    if match["kind"] in _DATETIME_KINDS and len(state.items) != _DATETIME_STATE_LENGTH:
        # numpy writes a datetime unit as the ninth item and crashes on a state without one.
        notes.flag("numpy.dtype.__setstate__")
        return
    layout = state.items[_LAYOUT]
    numbers = _numbers(state.items)
    if any(item != Literal(None) for item in layout):
        fields = layout[_FIELDS_AT]
        if isinstance(fields, DictOf):
            fields.taken = notes.blind.taken = True
            if fields.born < notes.blind.count:
                fields.entries = None
        dtype.holds_objects = _laid_out(dtype, match, layout, numbers, notes)
    elif numbers is None:
        notes.cannot_prove(DTYPE_UNREAD)
    elif not _canonical_dtype(match, *numbers):
        notes.flag("numpy.dtype.__setstate__")


def _numbers(items: Sequence[object]) -> tuple[str, int, int, int] | None:
    """Return a dtype state's byte order, item size, alignment and flags, when all are read."""
    version, endian, *_layout, elsize, alignment, flags = items[:8]
    size, align, bits = (_known_int(item) for item in (elsize, alignment, flags))
    if size is None or align is None or bits is None or not isinstance(endian, str):
        return None
    if _known_int(version) not in _STATE_VERSIONS:
        return None
    return endian, size, align, bits


class _Laid(Enum):
    """Where the fields or the subarray a dtype state lays out lie."""

    WITHIN = "within"
    """Each lies within the item, as numpy reads it, and holds no object."""

    UNPROVEN = "unproven"
    """One holds objects, or is a part this reading cannot read."""

    OUTSIDE = "outside"
    """One reaches outside the item, so reading it reads another item's memory or beyond."""


def _laid_out(
    dtype: Dtype,
    spec: re.Match[str],
    layout: Sequence[object],
    numbers: tuple[str, int, int, int] | None,
    notes: Notes,
) -> bool | None:
    """Judge a state that lays out fields or a subarray; return whether its items hold objects.

    numpy applies the layout as given: an offset past the item, a field or a subarray wider
    than it and object flags on bytes all reach the item's neighbours or read bytes as pointers.
    """
    if numbers is None:
        notes.cannot_prove(DTYPE_UNREAD)
        return None
    _endian, elsize, alignment, flags = numbers
    subarray, names, fields = layout
    if spec["kind"] != _VOID_KIND:
        notes.cannot_prove(DTYPE_LAYOUT)
        return None
    if subarray == _NONE:
        laid = _fields_laid(dtype, names, fields, elsize)
    elif names == _NONE and fields == _NONE:
        laid = _subarray_laid(dtype, subarray, elsize)
    else:
        laid = _Laid.UNPROVEN
    if -_SIGNED_FLAGS <= flags < 0:
        flags += _SIGNED_FLAGS
    if (
        laid is _Laid.OUTSIDE
        or elsize != int(spec["size"])
        or not 0 <= flags <= _FLAG_BITS
        or (laid is _Laid.WITHIN and flags & _POINTER_FLAGS)
    ):
        notes.flag("numpy.dtype.__setstate__")
        return None
    if laid is _Laid.UNPROVEN or alignment not in _ALIGNMENTS:
        notes.cannot_prove(DTYPE_LAYOUT)
        return None
    return False


def _fields_laid(whole: Dtype, names: object, fields: object, elsize: int) -> _Laid:
    """Judge the fields a state lays out: names that each name an entry, entries within the item.

    numpy writes a tuple of distinct names and a dict holding each name, and each title under
    its own key, with `(dtype, offset)` or `(dtype, offset, title)`. numpy reads any entry by
    its key, so one that reaches outside the item is judged whatever the names say.
    """
    if not (isinstance(names, Items) and isinstance(fields, DictOf) and fields.entries is not None):
        return _Laid.UNPROVEN
    if fields.read is None:
        fields.read = _read_fields(fields.entries)
    read = fields.read
    if read.start < 0 or read.end > elsize:
        return _Laid.OUTSIDE
    if not read.proven or id(whole) in read.parts:
        return _Laid.UNPROVEN
    known = read.names.get(id(names))
    if known is None:
        known = read.names[id(names)] = (names, _named(names, fields.entries))
    return _Laid.WITHIN if known[1] else _Laid.UNPROVEN


def _read_fields(entries: dict[str, object]) -> FieldsRead:
    """Read where the entries of a fields dict lie, and mark each dtype they name as nested.

    A dtype that holds itself sends numpy into unbounded recursion; any other cycle runs
    through a dtype given a state after another took it, which `build` judges.
    """
    proven, start, end, parts = True, 0, 0, set[int]()
    for value in entries.values():
        part = _field_part(value)
        if part is None:
            proven = False
            continue
        dtype, offset = part
        dtype.nested = True
        parts.add(id(dtype))
        if dtype.size is None:
            proven = False
            continue
        start, end = min(start, offset), max(end, offset + dtype.size)
        proven = proven and dtype.holds_objects is False
    return FieldsRead(proven, start, end, frozenset(parts))


def _field_part(value: object) -> tuple[Dtype, int] | None:
    """Return the dtype and offset of an entry numpy writes, else None."""
    if not isinstance(value, Items) or len(value.items) not in _FIELD_LENGTHS:
        return None
    dtype, offset = value.items[0], _known_int(value.items[1])
    if not isinstance(dtype, Dtype) or offset is None:
        return None
    if len(value.items) > _TITLE_AT and type(value.items[_TITLE_AT]) is not str:
        return None
    return dtype, offset


def _named(names: Items, entries: dict[str, object]) -> bool:
    """Whether `names` are distinct text keys of `entries`, and every other key is a title."""
    named = {name for name in names.items if type(name) is str and name in entries}
    if len(named) != len(names.items):
        return False
    titles = {
        value.items[_TITLE_AT]
        for value in (entries[name] for name in named)
        if isinstance(value, Items) and len(value.items) > _TITLE_AT
    }
    return all(key in named or key in titles for key in entries)


def _subarray_laid(whole: Dtype, subarray: object, elsize: int) -> _Laid:
    """Judge a subarray `(base, shape)`: numpy reads that many base items as one item.

    numpy writes an item exactly as wide as the subarray; a narrower one is not read past.
    """
    if not isinstance(subarray, Items) or len(subarray.items) != _SUBARRAY_LENGTH:
        return _Laid.UNPROVEN
    base, shape = subarray.items
    dims = [_known_int(dim) for dim in (shape.items if isinstance(shape, Items) else (shape,))]
    known = [dim for dim in dims if dim is not None and dim >= 0]
    if not isinstance(base, Dtype) or len(known) != len(dims):
        return _Laid.UNPROVEN
    base.nested = True
    if base.size is None or base is whole:
        return _Laid.UNPROVEN
    wide = base.size * math.prod(known)
    if wide > elsize:
        return _Laid.OUTSIDE
    return _Laid.WITHIN if wide == elsize and base.holds_objects is False else _Laid.UNPROVEN


def _canonical_dtype(
    spec: re.Match[str], endian: str, elsize: int, alignment: int, flags: int
) -> bool:
    """Whether what numpy applies from this state is what numpy writes for a dtype of `spec`."""
    kind, size = spec["kind"], int(spec["size"])
    if -_SIGNED_FLAGS <= flags < 0:
        flags += _SIGNED_FLAGS
    if not 0 <= flags <= _FLAG_BITS:
        return False
    if kind == _OBJECT_KIND:
        # A byte order other than `|` makes numpy cast the pointers as numbers.
        return flags == _OBJECT_FLAGS and endian == "|"
    if flags & _POINTER_FLAGS:
        return False
    if kind in _BYTE_KINDS:
        return (elsize, alignment) == (size, 1)
    if kind == _UNICODE_KIND:
        return (elsize, alignment) == (size * _UNICODE_UNIT, _UNICODE_UNIT)
    # numpy keeps its own item size and alignment for every other kind.
    return True


def _applied(state: object) -> bool:
    """Whether numpy may apply `state` to an array, freeing the memory the array held.

    It reads a sequence of four or five items, and refuses anything else first.
    """
    if isinstance(state, Items):
        return len(state.items) in _ARRAY_STATE_LENGTHS
    return _unseen(state) or isinstance(state, ListOf | Array)


def _array_state(state: object, notes: Notes) -> None:
    """Judge an ndarray state: a list of items must cover every element of its shape.

    numpy reads one item per element from the list without checking its length, so a
    shorter list reads past its end. It takes the state as any sequence, an array or a list
    included, and the items as any list.
    """
    if not isinstance(state, Items):
        if _unseen(state) or isinstance(state, ListOf | Array):
            notes.cannot_prove(ARRAY_UNREAD)
        return  # numpy refuses anything else as a state
    if len(state.items) not in _ARRAY_STATE_LENGTHS:
        return  # numpy refuses a state of any other length
    shape_at, data_at = _ARRAY_STATE_LENGTHS[len(state.items)]
    shape, data = state.items[shape_at], state.items[data_at]
    if _unseen(data):
        notes.cannot_prove(ARRAY_UNREAD)
        return
    if not isinstance(data, ListOf):
        return  # bytes and text are checked against the size; anything else is refused
    sizes = [_known_int(dim) for dim in shape.items] if isinstance(shape, Items) else [None]
    known = [size for size in sizes if size is not None]
    if len(known) < len(sizes):
        notes.cannot_prove(ARRAY_UNREAD)
    elif all(size >= 0 for size in known) and data.count < math.prod(known):
        # numpy refuses a negative dimension before it reads the list.
        notes.flag("numpy.ndarray.__setstate__")


_OUT_OF_RANGE = _Verdict(SPARSE_OUT_OF_RANGE, flagged=True)
_UNSORTED = _Verdict(SPARSE_UNSORTED)


def storage_named(saved_id: Sequence[object]) -> StorageRef | None:
    """Return the storage a zip checkpoint's persistent id names, when every part is literal.

    `torch.load` reads a zip's ids as `('storage', storage class, key, location, numel)`.
    """
    if len(saved_id) != _STORAGE_ID_LENGTH or saved_id[0] != _STORAGE_ID:
        return None
    _kind, cls, key, _location, numel = saved_id
    count = _known_int(numel)
    if (
        not isinstance(cls, Global)
        or cls.module != _TORCH
        or cls.qualname not in TORCH_STORAGES
        or type(key) is not str
        or count is None
        or count < 0
    ):
        return None
    return StorageRef(key, cls.qualname, count)


def storage_loaded(storage: StorageRef | None, notes: Notes) -> None:
    """Keep the storage a persistent id names, or that one named a storage this reading lost.

    torch loads a key's record once, for its first id, and hands that storage to every later
    one, so a later id that differs is not what torch loads. Its zip loader accepts only storage
    ids, so an id this reading cannot read may load any record as any type.
    """
    tensors = notes.tensors
    if storage is None:
        tensors.lost_id = True
        if tensors.used:
            notes.cannot_prove(SPARSE_UNREAD)
        return
    first = tensors.named.setdefault(storage.key, storage)
    if first != storage:
        _spoil(storage.key, SPARSE_UNREAD, notes)


def kept(holder: ListOf | DictOf, values: Iterable[object], notes: Notes) -> None:
    """Keep the torch objects put in a list or a dict, to hand on with it; once it was, at once."""
    for value in values:
        if not _follows(value):
            continue
        if holder.handed:
            _hand_on(value, notes)
        else:
            holder.held.append(value)


def placed(target: object, values: Iterable[object], notes: Notes) -> None:
    """Judge objects an opcode puts in `target`, which is None when this reading lost it.

    A list or a dict holds them until it is handed on. Any other object may keep or change
    them, and items set on a storage or a tensor change it.
    """
    if isinstance(target, ListOf | DictOf):
        kept(target, values, notes)
        return
    _hand_on(target, notes)
    for value in values:
        _hand_on(value, notes)


def _follows(value: object) -> bool:
    """Whether `value` is a torch object this reading follows, or may hold one."""
    return isinstance(value, (*TORCH_OBJECTS, ListOf, DictOf)) or (
        isinstance(value, Items) and value.tensors
    )


def _hand_on(value: object, notes: Notes) -> None:
    """Stop following a torch object a call or a state may keep or change, or what holds one.

    What a sparse tensor read from it is unproven from then on. Each tuple, list and dict is
    walked once, without recursion, since lists may nest as deep as the pickle is long.
    """
    pending = [value]
    while pending:
        pending.extend(_handed(pending.pop(), notes))


def _handed(value: object, notes: Notes) -> Sequence[object]:
    """Stop following one object; return what it holds that was not handed on yet."""
    if isinstance(value, StorageRef):
        _spoil(value.key, SPARSE_STATE, notes)
    elif isinstance(value, TensorView):
        value.changed = True
        if value.used:
            notes.cannot_prove(SPARSE_STATE)
        if value.storage is not None:
            _spoil(value.storage.key, SPARSE_STATE, notes)
    elif isinstance(value, SparseTensor):
        if value.judged:
            notes.cannot_prove(SPARSE_STATE)
    elif isinstance(value, ListOf | DictOf):
        if not value.handed:
            value.handed = True
            held, value.held = value.held, []
            return held
    elif isinstance(value, Items) and value.tensors and id(value) not in notes.tensors.handed:
        notes.tensors.handed[id(value)] = value
        return value.items
    return ()


def _spoil(key: str, reason: str, notes: Notes) -> None:
    """Keep why the storage `key` cannot be read as a load reads it; unprove what it proved."""
    notes.tensors.spoiled.setdefault(key, reason)
    if key in notes.tensors.used:
        notes.cannot_prove(reason)


def _torch_made(
    name: tuple[str, str], args: object, keywords: bool, notes: Notes
) -> Tracked | None:
    """Return the torch object a call of `name` makes, handing on every torch object it is given.

    A tensor view, a sparse tensor, a `torch.Size` and a layout are followed, and what
    `_rebuild_from_type_v2` makes is modelled; any other call may keep what it is given.
    """
    if name == _REBUILD_FROM_TYPE:
        return _rebuild_from_type(args, notes)
    if name == _TENSOR_REBUILD:
        return _tensor_view(args, keywords, notes)
    if name == _SPARSE_REBUILD:
        return _sparse_rebuilt(args, keywords, notes)
    _hand_on(args, notes)
    given = args.items if isinstance(args, Items) and not keywords else None
    if given is not None and name == _TORCH_SIZE:
        return _size(given)
    if given is not None and name == _GET_LAYOUT and given == (_COO_LAYOUT_NAME,):
        # A byte string decodes to this name only by the loader's encoding.
        return Global(*_COO_LAYOUT, allowed=True) if type(given[0]) is str else None
    return None


def _size(given: tuple[object, ...]) -> Items | None:
    """Return the tuple `torch.Size(dims)` holds, when its dimensions are literal integers."""
    if not given:
        return _NO_ITEMS
    if len(given) == 1 and isinstance(given[0], Items) and _ints(given[0]) is not None:
        return given[0]
    return None


def _ints(value: object) -> tuple[int, ...] | None:
    """Return a tuple of literal integers as they are, else None."""
    if not isinstance(value, Items):
        return None
    ints: list[int] = []
    for item in value.items:
        known = _known_int(item)
        if known is None:
            return None
        ints.append(known)
    return tuple(ints)


def _tensor_view(args: object, keywords: bool, notes: Notes) -> TensorView:
    """Model `_rebuild_tensor_v2(storage, offset, size, stride, ...)`: a view of the storage.

    A part the pickle does not give as a literal is unknown; torch sets metadata only when given.
    """
    given = args.items if isinstance(args, Items) and not keywords else ()
    if len(given) not in _TENSOR_REBUILD_ARGS or (
        len(given) > _TENSOR_METADATA_AT and given[_TENSOR_METADATA_AT] != _NONE
    ):
        _hand_on(args, notes)
        return TensorView(None, None, None, None)
    storage, offset, size, stride = given[:4]
    for item in given[1:]:
        _hand_on(item, notes)
    if not isinstance(storage, StorageRef):
        _hand_on(storage, notes)
        storage = None
    dims, steps = _ints(size), _ints(stride)
    if dims is None or steps is None or len(dims) != len(steps):
        dims = steps = None
    return TensorView(storage, _known_int(offset), dims, steps)


def _sparse_rebuilt(args: object, keywords: bool, notes: Notes) -> SparseTensor | None:
    """Judge `_rebuild_sparse_tensor(layout, data)`, which torch builds without checking it.

    A COO tensor is held against its index record as torch's own checks would hold it: an index
    outside its dimension is reported, and anything this reading cannot read whole is unproven.
    """
    given = args.items if isinstance(args, Items) and not keywords else ()
    layout, data = given if len(given) == _SPARSE_REBUILD_ARGS else (None, None)
    parts = data.items if isinstance(data, Items) else ()
    coo = isinstance(layout, Global) and (layout.module, layout.qualname) == _COO_LAYOUT
    if not coo or len(parts) not in _COO_DATA_LENGTHS:
        _hand_on(args, notes)
        notes.cannot_prove(SPARSE_TENSOR)
        return None
    for item in parts:
        if not isinstance(item, TensorView):
            _hand_on(item, notes)
    indices, values, size, *claim = parts
    verdict = _coo_verdict(indices, values, size, claim, notes.tensors)
    if verdict is None:
        judged = True
    else:
        judged = verdict.flagged
        if verdict.flagged:
            notes.flag(verdict.text)
        else:
            notes.cannot_prove(verdict.text)
    if judged and isinstance(indices, TensorView) and isinstance(values, TensorView):
        indices.used = values.used = True
        if indices.storage is not None:
            notes.tensors.used.add(indices.storage.key)
    return SparseTensor(judged)


def _coo_verdict(  # noqa: PLR0911 — one return per way the parts fail to be read
    indices: object, values: object, size: object, claim: Sequence[object], tensors: TensorReading
) -> _Verdict | None:
    """Judge the parts of a COO tensor; None when every index is proven within the size."""
    if tensors.source is None:
        return _Verdict(SPARSE_TENSOR)
    coalesced = _coalesced(claim)
    bounds = _ints(size)
    if (
        tensors.lost_id
        or not isinstance(indices, TensorView)
        or not isinstance(values, TensorView)
        or coalesced is None
        or bounds is None
    ):
        return _Verdict(SPARSE_UNREAD)
    if indices.changed or values.changed:
        return _Verdict(SPARSE_STATE)
    storage, offset, dims, strides = indices.storage, indices.offset, indices.size, indices.stride
    if storage is None or offset is None or dims is None or strides is None or values.size is None:
        return _Verdict(SPARSE_UNREAD)
    spoiled = tensors.spoiled.get(storage.key)
    if spoiled is not None:
        return _Verdict(spoiled)
    if storage.kind != _INDEX_STORAGE or offset < 0 or any(step < 0 for step in strides):
        return _Verdict(SPARSE_UNREAD)
    if not _fits(dims, values.size, bounds):
        return _Verdict(SPARSE_SHAPE)
    sparse_dim, nnz = dims
    if (
        sparse_dim
        and nnz
        and offset + (sparse_dim - 1) * strides[0] + (nnz - 1) * strides[1] >= storage.numel
    ):
        return _Verdict(SPARSE_UNREAD)
    order = tensors.source.byteorder()
    key = (storage.key, offset, dims, strides, bounds[:sparse_dim], order, coalesced)
    if key not in tensors.verdicts:
        tensors.verdicts[key] = _read_indices(
            tensors.source, storage, (offset, dims, strides), bounds[:sparse_dim], coalesced
        )
    return tensors.verdicts[key]


def _coalesced(claim: Sequence[object]) -> bool | None:
    """Whether the data marks the tensor coalesced; None when the mark is not a literal."""
    if not claim:
        return False
    mark = claim[0]
    if mark == _NONE:
        return False
    known = _known_int(mark)
    return bool(known) if known in {0, 1} else None


def _fits(dims: tuple[int, ...], values: tuple[int, ...], bounds: tuple[int, ...]) -> bool:
    """Whether indices, values and size fit as torch requires before it builds the tensor.

    Indices are `sparse_dim x nnz`, values `nnz` items of the dense dimensions the size ends
    with, and the size has an element count an int64 holds.
    """
    if len(dims) != _INDICES_DIMS or not values:
        return False
    sparse_dim, nnz = dims
    dense = values[1:]
    return (
        min(dims) >= 0
        and min(values) >= 0
        and values[0] == nnz
        and len(bounds) == sparse_dim + len(dense)
        and bounds[sparse_dim:] == dense
        and min(bounds, default=0) >= 0
        and math.prod(bounds) < _INT64_LIMIT
    )


def _read_indices(
    source: StorageSource,
    storage: StorageRef,
    view: tuple[int, tuple[int, ...], tuple[int, ...]],
    bounds: tuple[int, ...],
    coalesced: bool,
) -> _Verdict | None:
    """Read a view's indices from its record, charging the record and the walk to the budget."""
    _offset, (sparse_dim, nnz), _strides = view
    order = source.byteorder()
    if order is None:
        return _Verdict(SPARSE_UNREAD)
    if not source.spend(storage.numel + sparse_dim * nnz):
        return _Verdict(SPARSE_BUDGET)
    record = source.record(storage.key, storage.numel * _INDEX_BYTES)
    if record is None:
        return _Verdict(SPARSE_UNREAD)
    return _walk_indices(record, order, view, bounds, coalesced)


def _walk_indices(
    record: bytes,
    order: str,
    view: tuple[int, tuple[int, ...], tuple[int, ...]],
    bounds: tuple[int, ...],
    coalesced: bool,
) -> _Verdict | None:
    """Read each index of a `sparse_dim x nnz` view once, as torch's own checks read it.

    Every index must lie within its dimension of the size, and the columns of a tensor marked
    coalesced must rise strictly, which is sorted and unique.
    """
    offset, (sparse_dim, nnz), (row_step, column_step) = view
    if not nnz:
        return None
    numbers = array.array("q")
    numbers.frombytes(record)
    if order != sys.byteorder:
        numbers.byteswap()
    span = (nnz - 1) * column_step + 1
    starts = [offset + dim * row_step for dim in range(sparse_dim)]
    rows = [numbers[start : start + span : column_step or 1] for start in starts]
    for row, bound in zip(rows, bounds, strict=True):
        if min(row) < 0 or max(row) >= bound:
            return _OUT_OF_RANGE
    if coalesced and nnz > 1 and not _rising(rows, column_step):
        return _UNSORTED
    return None


def _rising(rows: Sequence[Sequence[int]], column_step: int) -> bool:
    """Whether the columns of `rows` rise strictly; columns that all read one element never do."""
    if not rows or column_step == 0:
        return False
    columns = zip(*rows, strict=True)
    previous = next(columns)
    for column in columns:
        if column <= previous:
            return False
        previous = column
    return True


def _shared_records(notes: Notes) -> None:
    """Unprove indices read from a record whose bytes another storage of the pickle also loads.

    With `mmap=True` torch lays each storage over the file from where its record's bytes begin,
    for as many bytes as its persistent id names, so a storage whose bytes meet the index
    record's may change them, or swap their byte order once more.
    """
    tensors = notes.tensors
    source = tensors.source
    if source is None or not tensors.used:
        return
    if not source.spend(len(tensors.named)):
        _spoil_used(SPARSE_BUDGET, notes)
        return
    spans: list[tuple[int, int, str]] = []
    for storage in tensors.named.values():
        size = storage.numel * _ELEMENT_BYTES[storage.kind]
        if not size:
            continue
        start = source.start(storage.key)
        if start is None:
            _spoil_used(SPARSE_UNREAD, notes)
            return
        spans.append((start, start + size, storage.key))
    spans.sort()
    reach = -1
    for at, (start, end, key) in enumerate(spans):
        later = spans[at + 1][0] if at + 1 < len(spans) else end
        if start < reach or later < end:
            _spoil(key, SPARSE_UNREAD, notes)
        reach = max(reach, end)


def _spoil_used(reason: str, notes: Notes) -> None:
    """Unprove every sparse tensor read so far, for `reason`."""
    for key in notes.tensors.used:
        _spoil(key, reason, notes)
