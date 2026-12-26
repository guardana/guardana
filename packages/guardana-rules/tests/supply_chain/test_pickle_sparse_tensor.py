"""A COO sparse tensor in a torch zip checkpoint is held against the index record it names.

torch rebuilds such a tensor without checking its indices unless `weights_only=True`, so an
index outside the size reaches kernels that read memory by it. Every checkpoint here is built
in code, opcode for opcode as torch 2.15 writes one; neither torch nor numpy is imported.
"""

import gzip
import hashlib
import io
import struct
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

import pytest
from guardana.core.report import ShortfallKind
from guardana.core.rule import RuleContext
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import _pickle_state, pickle_opcode
from guardana.rules.supply_chain._pickle_state import (
    SPARSE_BUDGET,
    SPARSE_OUT_OF_RANGE,
    SPARSE_SHAPE,
    SPARSE_STATE,
    SPARSE_TENSOR,
    SPARSE_UNREAD,
    SPARSE_UNSORTED,
)
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_RULE = "guardana.supply_chain.pickle_opcode"
_ROOT = "archive"
_PICKLE = f"{_ROOT}/data.pkl"
_Outcome = list[tuple[Severity, str]]


def _int(value: int) -> bytes:
    """An integer as protocol 2 writes it: the shortest of BININT1, BININT2, BININT and LONG1."""
    if 0 <= value < 1 << 8:
        return b"K" + bytes([value])
    if 0 <= value < 1 << 16:
        return b"M" + value.to_bytes(2, "little")
    if -(1 << 31) <= value < 1 << 31:
        return b"J" + value.to_bytes(4, "little", signed=True)
    raw = value.to_bytes(value.bit_length() // 8 + 1, "little", signed=True)
    return b"\x8a" + bytes([len(raw)]) + raw


def _memo_index(opcode: bytes, wide: bytes, index: int) -> bytes:
    return opcode + bytes([index]) if index < 1 << 8 else wide + index.to_bytes(4, "little")


@dataclass
class _View:
    """What `_rebuild_tensor_v2` is given: a storage by its persistent id, and a view of it."""

    key: str
    numel: int
    size: tuple[int, ...]
    stride: tuple[int, ...]
    offset: int = 0
    kind: str = "LongStorage"


@dataclass
class _Writer:
    """A protocol-2 pickler's output: each object put in the memo, a repeated one fetched."""

    out: bytearray = field(default_factory=lambda: bytearray(b"\x80\x02"))
    memo: dict[tuple[str, ...], int] = field(default_factory=dict)
    puts: int = 0
    views: list[int] = field(default_factory=list)
    """The memo slot of each tensor view written, in order."""

    storages: list[int] = field(default_factory=list)
    """The memo slot of each storage put in the memo, which torch itself never does."""

    def put(self, key: tuple[str, ...] | None = None) -> int:
        if key is not None:
            self.memo[key] = self.puts
        self.out += _memo_index(b"q", b"r", self.puts)
        self.puts += 1
        return self.puts - 1

    def get(self, index: int) -> None:
        self.out += _memo_index(b"h", b"j", index)

    def shared(self, key: tuple[str, ...], opcodes: bytes) -> None:
        """An object the pickler memoises by identity: written once, then fetched."""
        if key in self.memo:
            self.get(self.memo[key])
        else:
            self.out += opcodes
            self.put(key)

    def global_(self, module: str, name: str) -> None:
        self.shared(("global", module, name), f"c{module}\n{name}\n".encode())

    def text(self, value: str) -> None:
        raw = value.encode()
        self.shared(("text", value), b"X" + len(raw).to_bytes(4, "little") + raw)

    def tuple_(self, values: tuple[int, ...]) -> None:
        body = b"".join(map(_int, values))
        if not values:
            self.out += b")"
            return
        if len(values) <= 3:
            self.out += body + b"\x85\x86\x87"[len(values) - 1 : len(values)]
        else:
            self.out += b"(" + body + b"t"
        self.put()

    def tensor(self, view: _View, *, memoise_storage: bool = False) -> int:
        """`_rebuild_tensor_v2(storage, offset, size, stride, False, OrderedDict())`."""
        self.global_("torch._utils", "_rebuild_tensor_v2")
        self.out += b"(("
        self.text("storage")
        self.global_("torch", view.kind)
        self.text(view.key)
        self.text("cpu")
        self.out += _int(view.numel) + b"t"
        self.put()
        self.out += b"Q"
        if memoise_storage:
            self.storages.append(self.put())
        self.out += _int(view.offset)
        self.tuple_(view.size)
        self.tuple_(view.stride)
        self.out += b"\x89"
        self.global_("collections", "OrderedDict")
        self.out += b")R"
        self.put()
        self.out += b"t"
        self.put()
        self.out += b"R"
        self.views.append(self.put())
        return self.views[-1]

    def layout(self, name: str = "torch.sparse_coo", *, form: str = "get_layout") -> None:
        if form == "global":
            module, _, qualname = name.rpartition(".")
            self.global_(module, qualname)
            return
        self.global_("torch.serialization", "_get_layout")
        self.text(name)
        self.out += b"\x85"
        self.put()
        self.out += b"R"
        self.put()

    def size(self, dims: tuple[int, ...], *, form: str = "reduce") -> None:
        if form == "tuple":
            self.tuple_(dims)
            return
        self.global_("torch", "Size")
        self.tuple_(dims)
        self.out += b"\x85"
        self.put()
        self.out += b"R" if form == "reduce" else b"\x81"
        self.put()

    def sparse(  # noqa: PLR0913 — one argument per part torch writes
        self,
        indices: _View | int,
        values: _View | int,
        size: tuple[int, ...],
        coalesced: bool | None = True,
        *,
        layout: str = "get_layout",
        size_form: str = "reduce",
    ) -> int:
        """`_rebuild_sparse_tensor(layout, (indices, values, size, is_coalesced))`.

        A view given as an int is fetched from that memo index, as a repeated tensor is.
        """
        self.global_("torch._utils", "_rebuild_sparse_tensor")
        self.layout(form=layout)
        self.out += b"("
        for part in (indices, values):
            if isinstance(part, int):
                self.get(part)
            else:
                self.tensor(part)
        self.size(size, form=size_form)
        if coalesced is not None:
            self.out += b"\x88" if coalesced else b"\x89"
        self.out += b"t"
        self.put()
        self.out += b"\x86"
        self.put()
        self.out += b"R"
        return self.put()

    def done(self) -> bytes:
        return bytes(self.out + b".")


def _longs(*rows: list[int], order: str = "<") -> bytes:
    return b"".join(struct.pack(f"{order}q", value) for row in rows for value in row)


def _coo_views(rows: list[list[int]]) -> tuple[_View, _View]:
    """The views torch writes for contiguous `sparse_dim x nnz` indices and `nnz` float values."""
    sparse_dim, nnz = len(rows), len(rows[0])
    indices = _View("0", sparse_dim * nnz, (sparse_dim, nnz), (nnz, 1))
    return indices, _View("1", nnz, (nnz,), (1,), kind="FloatStorage")


def _pickled(
    rows: list[list[int]],
    size: tuple[int, ...],
    coalesced: bool | None = True,
    *,
    layout: str = "get_layout",
    size_form: str = "reduce",
) -> bytes:
    writer = _Writer()
    writer.sparse(*_coo_views(rows), size, coalesced, layout=layout, size_form=size_form)
    return writer.done()


@dataclass
class _Checkpoint:
    """The members of a torch zip checkpoint, in the order `torch.save` writes them."""

    pickle: bytes
    records: dict[str, bytes]
    byteorder: bytes | None = b"little"
    deflated: frozenset[str] = frozenset()
    extra: dict[str, bytes] = field(default_factory=dict)

    def zipped(self) -> bytes:
        members = {
            _PICKLE: self.pickle,
            f"{_ROOT}/.format_version": b"1",
            f"{_ROOT}/.storage_alignment": b"64",
            **({} if self.byteorder is None else {f"{_ROOT}/byteorder": self.byteorder}),
            **{f"{_ROOT}/data/{key}": data for key, data in self.records.items()},
            f"{_ROOT}/version": b"3\n",
            **self.extra,
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in members.items():
                info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                info.external_attr = 0o600 << 16
                info.compress_type = (
                    zipfile.ZIP_DEFLATED if name in self.deflated else zipfile.ZIP_STORED
                )
                archive.writestr(info, data)
        return buffer.getvalue()


def _records(
    rows: list[list[int]], values: int | None = None, order: str = "<"
) -> dict[str, bytes]:
    nnz = len(rows[0]) if rows else 0
    return {"0": _longs(*rows, order=order), "1": bytes(4 * (nnz if values is None else values))}


def _scan(tmp_path: Path, content: bytes, name: str = "model.pt") -> tuple[_Outcome, list[str]]:
    (tmp_path / name).write_bytes(content)
    ctx = RuleContext()
    findings = list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx))
    unread = [
        gap.name
        for gap in ctx.shortfalls()
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
        and gap.detail.startswith(f"{_RULE} could not read it: ")
    ]
    return [(f.severity, f.evidence.summary) for f in findings], unread


def _critical(ref: str) -> tuple[Severity, str]:
    digest = hashlib.sha256(ref.encode()).hexdigest()[:12]
    return (
        Severity.CRITICAL,
        f"unpickling imports 1 non-allowlisted callable(s) (set {digest}): {ref}",
    )


def _unproven(reason: str, member: str | None = _PICKLE) -> tuple[Severity, str]:
    if member is None:
        return Severity.LOW, f"pickle {reason}; not proven safe to load"
    return Severity.LOW, f"zip member {reason} ({member}); not proven safe to load"


_ROWS = [[0, 1, 2], [2, 0, 1]]
"""The indices torch writes for the coalesced 3 x 3 tensor of the stream below."""

_TORCH_STREAM_SHA256 = "f865b1fd1c8f8ff47a889df1c8262bb1617934ed134bf48458970f7c520f796c"
"""The digest of the `data.pkl` torch 2.15's `torch.save` writes for that tensor."""

_TORCH_DICT_SHA256 = "1a1d7fac0546f5fc0bfeff31c9d9c1e8ae01ed66d1eef2faa1366e05f2c52786"
"""The digest of the `data.pkl` it writes for `{"s": tensor}` of indices [[0, 2], [1, 0]]."""


def _in_a_dict(rows: list[list[int]], size: tuple[int, ...], coalesced: bool) -> bytes:
    writer = _Writer()
    writer.out += b"}"
    writer.put()
    writer.text("s")
    writer.sparse(*_coo_views(rows), size, coalesced)
    writer.out += b"s"
    return writer.done()


def test_the_fixture_is_the_stream_torch_writes() -> None:
    assert hashlib.sha256(_pickled(_ROWS, (3, 3))).hexdigest() == _TORCH_STREAM_SHA256
    dict_stream = _in_a_dict([[0, 2], [1, 0]], (3, 3), coalesced=False)
    assert hashlib.sha256(dict_stream).hexdigest() == _TORCH_DICT_SHA256


def test_a_checkpoint_whose_sparse_indices_lie_within_its_size_is_clean(tmp_path: Path) -> None:
    archive = _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS)).zipped()

    findings, unread = _scan(tmp_path, archive)

    assert findings == []
    assert unread == []


def test_a_compressed_checkpoint_has_its_sparse_indices_read(tmp_path: Path) -> None:
    clean, harmful = tmp_path / "clean", tmp_path / "harmful"
    clean.mkdir()
    harmful.mkdir()
    within = _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS)).zipped()
    outside = _Checkpoint(_pickled(_ROWS, (2, 2)), _records(_ROWS)).zipped()

    assert _scan(clean, gzip.compress(within), "model.bin") == ([], [])
    findings, unread = _scan(harmful, gzip.compress(outside), "model.bin")
    assert [severity for severity, _ in findings] == [Severity.CRITICAL]
    assert unread == []


def _in_an_archive(name: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.parametrize("size", [(3, 3), (2, 2)], ids=["within", "outside"])
@pytest.mark.parametrize("name", ["model.pt", "model.pt2"])
def test_a_checkpoint_is_judged_by_its_own_name_wherever_it_lies(
    tmp_path: Path, name: str, size: tuple[int, ...]
) -> None:
    """`torch.load` writes the records the indices are read from, `torch.export` writes others."""
    checkpoint = _Checkpoint(_pickled(_ROWS, size), _records(_ROWS)).zipped()
    judged = {}
    for label, file_name, content in (
        ("loose", name, checkpoint),
        ("compressed", name, gzip.compress(checkpoint)),
        ("in an archive", "bundle.zip", _in_an_archive(name, checkpoint)),
        ("compressed there", "bundle.zip", _in_an_archive(name, gzip.compress(checkpoint))),
        ("named .gz there", "bundle.zip", _in_an_archive(f"{name}.gz", gzip.compress(checkpoint))),
    ):
        folder = tmp_path / label
        folder.mkdir()
        findings, _unread = _scan(folder, content, file_name)
        judged[label] = [severity for severity, _ in findings]

    expected = {
        "model.pt": [] if size == (3, 3) else [Severity.CRITICAL],
        "model.pt2": [Severity.LOW],
    }[name]
    assert judged == dict.fromkeys(judged, expected)


def test_a_state_dict_holding_a_sparse_tensor_is_clean(tmp_path: Path) -> None:
    rows = [[0, 2], [1, 0]]
    archive = _Checkpoint(_in_a_dict(rows, (3, 3), coalesced=False), _records(rows)).zipped()

    assert _scan(tmp_path, archive) == ([], [])


_OUT_OF_RANGE = {
    "index-equal-to-its-dimension": ([[0, 3], [0, 0]], (3, 3)),
    "index-past-the-second-dimension": ([[0, 1], [0, 7]], (3, 3)),
    "negative-index": ([[0, -1], [0, 0]], (3, 3)),
    "index-past-a-one-dimensional-size": ([[5]], (5,)),
}


@pytest.mark.parametrize(("rows", "size"), _OUT_OF_RANGE.values(), ids=_OUT_OF_RANGE)
def test_an_index_outside_the_size_is_critical(
    tmp_path: Path, rows: list[list[int]], size: tuple[int, ...]
) -> None:
    archive = _Checkpoint(_pickled(rows, size, coalesced=False), _records(rows)).zipped()

    findings, _unread = _scan(tmp_path, archive)

    assert findings == [_critical(SPARSE_OUT_OF_RANGE)]


def _custom(
    indices: _View, values: _View, size: tuple[int, ...], *, coalesced: bool = True
) -> bytes:
    writer = _Writer()
    writer.sparse(indices, values, size, coalesced=coalesced)
    return writer.done()


_FLOATS = _View("1", 2, (2,), (1,), kind="FloatStorage")
_SHAPES = {
    "fewer-index-rows-than-sparse-dimensions": (_View("0", 2, (1, 2), (2, 1)), _FLOATS, (3, 3)),
    "values-of-another-count": (
        _View("0", 4, (2, 2), (2, 1)),
        _View("1", 3, (3,), (1,), kind="FloatStorage"),
        (3, 3),
    ),
    "dense-values-of-another-shape": (
        _View("0", 2, (1, 2), (2, 1)),
        _View("1", 8, (2, 4), (4, 1), kind="FloatStorage"),
        (3, 3),
    ),
    "three-dimensional-indices": (_View("0", 4, (2, 2, 1), (2, 1, 1)), _FLOATS, (3, 3)),
    "negative-size": (_View("0", 0, (2, 0), (0, 1)), _View("1", 0, (0,), (1,)), (-1, 3)),
    "size-past-an-int64": (_View("0", 4, (2, 2), (2, 1)), _FLOATS, (1 << 32, 1 << 32)),
}
"""Each a shape torch refuses at load even with its invariant checks off."""


@pytest.mark.parametrize(("indices", "values", "size"), _SHAPES.values(), ids=_SHAPES)
def test_parts_that_do_not_fit_together_are_unproven(
    tmp_path: Path, indices: _View, values: _View, size: tuple[int, ...]
) -> None:
    records = {"0": bytes(8 * indices.numel), "1": bytes(4 * values.numel)}
    archive = _Checkpoint(_custom(indices, values, size, coalesced=False), records).zipped()

    findings, unread = _scan(tmp_path, archive)

    assert findings == [_unproven(SPARSE_SHAPE)]
    assert unread == [str(tmp_path / "model.pt")]


def test_a_compressed_sparse_layout_stays_unproven(tmp_path: Path) -> None:
    writer = _Writer()
    writer.global_("torch._utils", "_rebuild_sparse_tensor")
    writer.layout("torch.sparse_csr")
    writer.out += b"("
    indices, values = _coo_views(_ROWS)
    writer.tensor(indices)
    writer.tensor(indices)
    writer.tensor(values)
    writer.size((3, 3))
    writer.out += b"t\x86R"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_TENSOR)]


@pytest.mark.parametrize(
    ("layout", "size_form"),
    [("global", "reduce"), ("get_layout", "newobj"), ("get_layout", "tuple")],
    ids=["layout-as-a-global", "size-by-newobj", "size-as-a-plain-tuple"],
)
def test_each_form_torch_writes_a_layout_and_a_size_in_is_read(
    tmp_path: Path, layout: str, size_form: str
) -> None:
    clean = _pickled(_ROWS, (3, 3), layout=layout, size_form=size_form)
    past = _pickled([[0, 3], [0, 0]], (3, 3), layout=layout, size_form=size_form)
    (tmp_path / "clean").mkdir()
    (tmp_path / "past").mkdir()

    assert _scan(tmp_path / "clean", _Checkpoint(clean, _records(_ROWS)).zipped()) == ([], [])
    past_findings, _ = _scan(
        tmp_path / "past", _Checkpoint(past, _records([[0, 3], [0, 0]])).zipped()
    )
    assert past_findings == [_critical(SPARSE_OUT_OF_RANGE)]


def test_data_without_a_coalesced_mark_is_read(tmp_path: Path) -> None:
    archive = _Checkpoint(_pickled([[0, 3], [0, 0]], (3, 3), None), _records([[0, 3], [0, 0]]))

    assert _scan(tmp_path, archive.zipped())[0] == [_critical(SPARSE_OUT_OF_RANGE)]


_UNREAD_RECORDS = {
    "missing": _Checkpoint(_pickled(_ROWS, (3, 3)), {"1": bytes(12)}),
    "shorter-than-its-storage": _Checkpoint(
        _pickled(_ROWS, (3, 3)), {"0": _longs(*_ROWS)[:40], "1": bytes(12)}
    ),
    "longer-than-its-storage": _Checkpoint(
        _pickled(_ROWS, (3, 3)), {"0": _longs(*_ROWS) + bytes(8), "1": bytes(12)}
    ),
    "deflated": _Checkpoint(
        _pickled(_ROWS, (3, 3)), _records(_ROWS), deflated=frozenset({f"{_ROOT}/data/0"})
    ),
    "named-twice-without-regard-to-case": _Checkpoint(
        _pickled(_ROWS, (3, 3)), _records(_ROWS), extra={f"{_ROOT}/DATA/0": _longs(*_ROWS)}
    ),
    "byteorder-neither-little-nor-big": _Checkpoint(
        _pickled(_ROWS, (3, 3)), _records(_ROWS), byteorder=b"middle"
    ),
    "byteorder-named-twice": _Checkpoint(
        _pickled(_ROWS, (3, 3)), _records(_ROWS), extra={f"{_ROOT}/BYTEORDER": b"big"}
    ),
}


@pytest.mark.parametrize("checkpoint", _UNREAD_RECORDS.values(), ids=_UNREAD_RECORDS)
def test_an_index_record_torch_may_read_otherwise_is_unproven(
    tmp_path: Path, checkpoint: _Checkpoint
) -> None:
    findings, unread = _scan(tmp_path, checkpoint.zipped())

    assert _unproven(SPARSE_UNREAD) in findings
    assert all(severity is Severity.LOW for severity, _ in findings)
    assert unread == [str(tmp_path / "model.pt")]


def test_an_index_record_past_the_member_bound_is_unproven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [list(range(40)), list(range(40))]
    archive = _Checkpoint(_pickled(rows, (40, 40)), _records(rows)).zipped()
    monkeypatch.setattr(pickle_opcode, "_MEMBER_MAX_BYTES", 512)

    findings, _unread = _scan(tmp_path, archive)

    assert findings == [_unproven(SPARSE_UNREAD)]


def test_the_byteorder_record_decides_how_indices_are_read(tmp_path: Path) -> None:
    big = _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS, order=">"), byteorder=b"big")
    absent = _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS), byteorder=None)
    misread = _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS), byteorder=b"big")
    for name in ("big", "absent", "misread"):
        (tmp_path / name).mkdir()

    assert _scan(tmp_path / "big", big.zipped()) == ([], [])
    assert _scan(tmp_path / "absent", absent.zipped()) == ([], [])
    assert _scan(tmp_path / "misread", misread.zipped())[0] == [_critical(SPARSE_OUT_OF_RANGE)]


def test_a_strided_view_reads_only_the_indices_it_addresses(tmp_path: Path) -> None:
    # Indices [[0, 1], [2, 0]] laid out column by column after one unused number: only a
    # reading that honours the offset and the strides finds every one within the size.
    indices = _View("0", 5, (2, 2), (1, 2), offset=1)
    values = _View("1", 2, (2,), (1,), kind="FloatStorage")
    within = {"0": _longs([99, 0, 2, 1, 0]), "1": bytes(8)}
    outside = {"0": _longs([0, 0, 2, 9, 0]), "1": bytes(8)}
    pickled = _custom(indices, values, (3, 3), coalesced=True)
    (tmp_path / "within").mkdir()
    (tmp_path / "outside").mkdir()

    assert _scan(tmp_path / "within", _Checkpoint(pickled, within).zipped()) == ([], [])
    findings, _ = _scan(tmp_path / "outside", _Checkpoint(pickled, outside).zipped())
    assert findings == [_critical(SPARSE_OUT_OF_RANGE)]


_UNREAD_VIEWS = {
    "past-the-end-of-its-storage": _View("0", 6, (2, 3), (3, 1), offset=1),
    "negative-stride": _View("0", 6, (2, 3), (-3, 1), offset=3),
    "of-an-int-storage": _View("0", 6, (2, 3), (3, 1), kind="IntStorage"),
}


@pytest.mark.parametrize("indices", _UNREAD_VIEWS.values(), ids=_UNREAD_VIEWS)
def test_a_view_this_scanner_does_not_read_as_torch_does_is_unproven(
    tmp_path: Path, indices: _View
) -> None:
    values = _View("1", 3, (3,), (1,), kind="FloatStorage")
    archive = _Checkpoint(_custom(indices, values, (3, 3)), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNREAD)]


def test_a_size_that_is_not_literal_is_unproven(tmp_path: Path) -> None:
    writer = _Writer()
    writer.global_("torch._utils", "_rebuild_sparse_tensor")
    writer.layout()
    writer.out += b"("
    indices, values = _coo_views(_ROWS)
    writer.tensor(indices)
    writer.tensor(values)
    writer.global_("torch", "Size")
    writer.out += b"h\xc8\x85R\x88t\x86R"  # the size from a memo slot never filled
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNREAD)]


def test_a_coalesced_mark_on_indices_out_of_order_is_unproven(tmp_path: Path) -> None:
    unsorted = [[1, 0], [0, 0]]
    repeated = [[1, 1], [0, 0]]
    (tmp_path / "unsorted").mkdir()
    (tmp_path / "repeated").mkdir()
    (tmp_path / "unmarked").mkdir()

    for name, rows, coalesced in (
        ("unsorted", unsorted, True),
        ("repeated", repeated, True),
        ("unmarked", unsorted, False),
    ):
        archive = _Checkpoint(_pickled(rows, (3, 3), coalesced), _records(rows)).zipped()
        findings, _ = _scan(tmp_path / name, archive)
        assert findings == ([] if name == "unmarked" else [_unproven(SPARSE_UNSORTED)]), name


_SET_STATE = b"(K\x00K\x00K\x00K\x00t"
"""A four-item state, which `Tensor.__setstate__` applies by `set_`."""


@pytest.mark.parametrize("before", [True, False], ids=["before", "after"])
@pytest.mark.parametrize("part", [0, 1], ids=["indices", "values"])
def test_a_state_applied_to_a_part_before_or_after_the_rebuild_is_unproven(
    tmp_path: Path, part: int, *, before: bool
) -> None:
    writer = _Writer()
    views = _coo_views(_ROWS)
    writer.out += b"("
    slots = [writer.tensor(view) for view in views]
    applied = _memo_index(b"h", b"j", slots[part]) + _SET_STATE + b"b0"
    if before:
        writer.out += applied
    writer.sparse(slots[0], slots[1], (3, 3))
    if not before:
        writer.out += applied
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


@pytest.mark.parametrize("target", ["storage", "view"])
def test_an_item_set_on_the_indices_after_the_rebuild_is_unproven(
    tmp_path: Path, target: str
) -> None:
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.tensor(indices, memoise_storage=True)
    writer.sparse(writer.views[0], values, (3, 3))
    slot = writer.storages[0] if target == "storage" else writer.views[0]
    writer.out += _memo_index(b"h", b"j", slot) + b"K\x00K\x09st"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


def test_another_tensor_set_over_the_index_storage_is_unproven(tmp_path: Path) -> None:
    # `set_` lays the other tensor over the index storage, through which a later item set writes.
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    other = writer.tensor(_View("2", 6, (6,), (1,), kind="FloatStorage"))
    writer.tensor(indices, memoise_storage=True)
    writer.sparse(writer.views[1], values, (3, 3))
    writer.get(other)
    writer.out += b"("
    writer.get(writer.storages[0])
    writer.out += b"K\x00(K\x06t(K\x01ttb"
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS) | {"2": bytes(24)}).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


def test_indices_handed_to_another_call_are_unproven(tmp_path: Path) -> None:
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.sparse(indices, values, (3, 3))
    writer.global_("torch._utils", "_rebuild_parameter")
    writer.out += _memo_index(b"h", b"j", writer.views[0]) + b"\x89}\x87Rt"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


def test_indices_handed_to_a_call_inside_a_tuple_are_unproven(tmp_path: Path) -> None:
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.sparse(indices, values, (3, 3))
    writer.global_("collections", "OrderedDict")
    writer.text("k")
    writer.get(writer.views[0])
    writer.out += b"\x86\x85\x85Rt"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


def _storage_id(writer: _Writer, key: str, numel: int, kind: str = "LongStorage") -> None:
    """A storage's persistent id, loaded by BINPERSID."""
    writer.out += b"("
    writer.text("storage")
    writer.global_("torch", kind)
    writer.text(key)
    writer.text("cpu")
    writer.out += _int(numel) + b"t"
    writer.put()
    writer.out += b"Q"


_HOLDERS = {
    "list": (b"](", b"e"),
    "dict": (b"}(", b"u"),
    "set": (b"\x8f(", b"\x90"),
    "frozenset": (b"(", b"\x91"),
}
"""The opcodes that open and close each container a state may be given in."""


def _set_state(writer: _Writer, holder: str) -> None:
    """`Tensor.__setstate__` state for `set_(index storage, 0, (1,), (2,))`, held as `holder`."""
    opening, closing = _HOLDERS[holder]
    writer.out += opening
    _storage_id(writer, "0", 6)
    parts = [_int(0), b"K\x01\x85", b"K\x02\x85"]
    if holder == "dict":
        # `set_(*state)` unpacks a dict's keys.
        writer.out += b"N" + b"".join(part + b"N" for part in parts)
    else:
        writer.out += b"".join(parts)
    writer.out += closing


@pytest.mark.parametrize("before", [True, False], ids=["before", "after"])
@pytest.mark.parametrize("holder", _HOLDERS)
def test_a_state_that_sets_a_tensor_over_the_indices_from_a_container_is_unproven(
    tmp_path: Path, holder: str, *, before: bool
) -> None:
    # The other tensor then views the index storage, and an item set on it writes the indices.
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("

    def overlay() -> None:
        writer.tensor(_View("2", 1, (1,), (1,)))
        _set_state(writer, holder)
        writer.out += b"b" + _int(0) + _int(99) + b"s"

    if before:
        overlay()
    writer.sparse(indices, values, (3, 3))
    if not before:
        overlay()
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS) | {"2": bytes(8)}).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


def _a_list_handed_on_first(writer: _Writer) -> None:
    writer.out += b"]"
    held = writer.put()
    writer.global_("collections", "OrderedDict")
    writer.get(held)
    writer.out += b"\x85R0"
    writer.get(held)
    _storage_id(writer, "0", 6)
    writer.out += b"a0"


def _a_wide_tuple(writer: _Writer) -> None:
    writer.out += b"("
    _storage_id(writer, "0", 6)
    writer.out += _int(0) * 64 + b"t0"


def _keyword_arguments(writer: _Writer) -> None:
    writer.global_("collections", "OrderedDict")
    writer.out += b")}"
    writer.text("k")
    _storage_id(writer, "0", 6)
    writer.out += b"s\x920"


def _an_item_of_a_lost_object(writer: _Writer) -> None:
    writer.global_("torch._utils", "_rebuild_parameter")
    writer.out += b")R" + _int(0)
    _storage_id(writer, "0", 6)
    writer.out += b"s0"


def _lists_nested_deeper_than_python_recurses(writer: _Writer) -> None:
    writer.global_("collections", "OrderedDict")
    writer.out += b"(" * 3000
    _storage_id(writer, "0", 6)
    writer.out += b"l" * 3000 + b"\x85R0"


_LOST = {
    "a-list-handed-on-before-it-holds-the-storage": _a_list_handed_on_first,
    "a-tuple-too-wide-to-track": _a_wide_tuple,
    "keyword-arguments": _keyword_arguments,
    "an-item-of-an-object-this-reading-lost": _an_item_of_a_lost_object,
    "lists-nested-deeper-than-python-recurses": _lists_nested_deeper_than_python_recurses,
}
"""Each puts the index storage where this reading stops following it."""


@pytest.mark.parametrize("lose", _LOST.values(), ids=_LOST)
def test_the_index_storage_put_where_this_reading_loses_it_is_unproven(
    tmp_path: Path, lose: Callable[[_Writer], None]
) -> None:
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.sparse(indices, values, (3, 3))
    lose(writer)
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_STATE)]


def _a_key_that_is_not_text(writer: _Writer) -> None:
    # torch names the record `data/0` for the integer key 0 too, and loads it apart from "0".
    writer.out += b"("
    writer.text("storage")
    writer.global_("torch", "IntStorage")
    writer.out += _int(0)
    writer.text("cpu")
    writer.out += _int(12) + b"tQ0"


_UNREAD_IDS = {
    "a-key-that-is-not-text": _a_key_that_is_not_text,
    "a-length-that-is-not-literal": lambda writer: _storage_id(writer, "0", 1 << 70),
}


@pytest.mark.parametrize("before", [True, False], ids=["before", "after"])
@pytest.mark.parametrize("named", _UNREAD_IDS.values(), ids=_UNREAD_IDS)
def test_a_storage_id_this_scanner_cannot_read_is_unproven(
    tmp_path: Path, named: Callable[[_Writer], None], *, before: bool
) -> None:
    # torch loads a key once, for its first id, whatever type that id gives it.
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    if before:
        named(writer)
    writer.sparse(indices, values, (3, 3))
    if not before:
        named(writer)
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNREAD)]


@pytest.mark.parametrize(("index", "other"), [("a", "A"), ("A", "a")])
@pytest.mark.parametrize("write", [True, False], ids=["written", "loaded"])
def test_a_key_differing_from_the_index_key_only_in_case_is_unproven(
    tmp_path: Path, index: str, other: str, *, write: bool
) -> None:
    # torch's zip reader folds case, so with mmap=True both storages map the one record.
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    indices.key = index
    writer.out += b"("
    writer.tensor(_View(other, 6, (6,), (1,)))
    if write:
        writer.out += _int(0) + _int(99) + b"s"
    writer.sparse(indices, values, (3, 3))
    writer.out += b"t"
    records = _records(_ROWS)
    records[index] = records.pop("0")
    archive = _Checkpoint(writer.done(), records).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNREAD)]


def test_a_storage_whose_record_two_members_answer_to_is_unproven(tmp_path: Path) -> None:
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.tensor(_View("b", 1, (1,), (1,)))
    writer.sparse(indices, values, (3, 3))
    writer.out += b"t"
    records = _records(_ROWS) | {"b": bytes(8), "B": bytes(8)}
    archive = _Checkpoint(writer.done(), records).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNREAD)]


def test_storages_beyond_the_archive_budget_left_to_compare_are_unproven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    charged: list[int] = []

    def refusing_after_the_walk(self: pickle_opcode._CheckpointRecords, elements: int) -> bool:
        charged.append(elements)
        return len(charged) == 1

    monkeypatch.setattr(pickle_opcode._CheckpointRecords, "spend", refusing_after_the_walk)
    archive = _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_BUDGET)]


@pytest.mark.parametrize(("numel", "shared"), [(1, False), (10, True)], ids=["fits", "overruns"])
def test_a_storage_reaching_past_its_record_into_the_indices_is_unproven(
    tmp_path: Path, numel: int, *, shared: bool
) -> None:
    # With mmap=True torch maps as many bytes as the id names, past the record's end.
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.tensor(_View("2", numel, (1,), (1,)))
    writer.sparse(indices, values, (3, 3))
    writer.out += b"t"
    records = {"2": bytes(8), **_records(_ROWS)}
    archive = _Checkpoint(writer.done(), records).zipped()

    assert _scan(tmp_path, archive)[0] == ([_unproven(SPARSE_UNREAD)] if shared else [])


def test_an_index_record_holding_another_member_is_unproven(tmp_path: Path) -> None:
    # A member whose data runs into the next local header is not read, named or not.
    rows_bytes = len(_longs(*_ROWS))
    name = f"{_ROOT}/data/2"
    data = bytes(8)
    local = struct.pack(
        "<4s5H3L2H",
        b"PK\x03\x04",
        20,
        0,
        0,
        0,
        0x5021,
        zlib.crc32(data),
        len(data),
        len(data),
        len(name),
        0,
    )
    tail = local + name.encode() + data
    index = _longs(*_ROWS) + tail + bytes(-len(tail) % 8)
    numel = len(index) // 8
    for named in (False, True):
        writer = _Writer()
        indices, values = _coo_views(_ROWS)
        indices.numel = numel
        writer.out += b"("
        if named:
            writer.tensor(_View("2", 1, (1,), (1,)))
        writer.sparse(indices, values, (3, 3))
        writer.out += b"t"
        records = _records(_ROWS)
        records["0"] = index
        buffer = io.BytesIO()
        buffer.write(_Checkpoint(writer.done(), records).zipped())
        with zipfile.ZipFile(buffer, "a") as archive:
            header = archive.getinfo(f"{_ROOT}/data/0").header_offset
            inner = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            inner.external_attr = 0o600 << 16
            inner.header_offset = header + 30 + len(f"{_ROOT}/data/0") + rows_bytes
            inner.CRC = zlib.crc32(data)
            inner.compress_size = inner.file_size = len(data)
            archive.filelist.append(inner)
            archive.NameToInfo[name] = inner
            archive.comment = b""  # marks the archive changed, so its directory is rewritten
        directory = tmp_path / str(named)
        directory.mkdir()

        findings, _ = _scan(directory, buffer.getvalue())

        assert _unproven(SPARSE_UNREAD) in findings, named


def test_a_key_named_by_two_different_ids_is_unproven(tmp_path: Path) -> None:
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.tensor(_View("0", 7, (7,), (1,)))
    writer.sparse(indices, values, (3, 3))
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNREAD)]


def test_the_same_indices_rebuilt_again_and_again_are_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    walks: list[int] = []
    original = _pickle_state._walk_indices
    spent: list[int] = []
    spend = pickle_opcode._CheckpointRecords.spend

    def counting(
        record: bytes,
        order: str,
        view: tuple[int, tuple[int, ...], tuple[int, ...]],
        bounds: tuple[int, ...],
        coalesced: bool,
    ) -> object:
        walks.append(1)
        return original(record, order, view, bounds, coalesced)

    def charging(self: pickle_opcode._CheckpointRecords, elements: int) -> bool:
        spent.append(elements)
        return spend(self, elements)

    monkeypatch.setattr(_pickle_state, "_walk_indices", counting)
    monkeypatch.setattr(pickle_opcode._CheckpointRecords, "spend", charging)
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.sparse(indices, values, (3, 3))
    for _ in range(50):
        writer.sparse(writer.views[0], writer.views[1], (3, 3))
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive) == ([], [])
    assert walks == [1]
    assert spent == [6 + 2 * 3, 2]


def test_an_index_record_read_for_several_views_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads: list[str] = []
    config_bytes = pickle_opcode._config_bytes

    def counting(
        handle: IO[bytes], archive: zipfile.ZipFile, info: zipfile.ZipInfo
    ) -> bytes | None:
        reads.append(info.filename)
        return config_bytes(handle, archive, info)

    monkeypatch.setattr(pickle_opcode, "_config_bytes", counting)
    writer = _Writer()
    indices, values = _coo_views(_ROWS)
    writer.out += b"("
    writer.sparse(indices, values, (3, 3))
    for bound in range(4, 8):
        writer.sparse(writer.views[0], writer.views[1], (bound, bound))
    writer.out += b"t"
    archive = _Checkpoint(writer.done(), _records(_ROWS)).zipped()

    assert _scan(tmp_path, archive) == ([], [])
    assert reads.count(f"{_ROOT}/data/0") == 1


@pytest.mark.parametrize("nnz", [1, 10, 100])
def test_reading_indices_costs_their_record_and_one_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nnz: int
) -> None:
    spent: list[int] = []
    spend = pickle_opcode._CheckpointRecords.spend

    def charging(self: pickle_opcode._CheckpointRecords, elements: int) -> bool:
        spent.append(elements)
        return spend(self, elements)

    monkeypatch.setattr(pickle_opcode._CheckpointRecords, "spend", charging)
    rows = [list(range(nnz)), list(range(nnz))]
    archive = _Checkpoint(_pickled(rows, (nnz, nnz)), _records(rows)).zipped()

    assert _scan(tmp_path, archive) == ([], [])
    # The record and one pass over it, then one lookup per storage the pickle names.
    assert spent == [2 * nnz + 2 * nnz, 2]


def test_indices_beyond_the_archive_budget_are_unproven(tmp_path: Path) -> None:
    # A view that reads one number again and again declares more indices than the archive holds.
    nnz = 1 << 40
    indices = _View("0", 2, (2, nnz), (1, 0))
    values = _View("1", 1, (nnz,), (0,), kind="FloatStorage")
    records = {"0": _longs([0, 0]), "1": bytes(4)}
    archive = _Checkpoint(_custom(indices, values, (3, 3), coalesced=False), records).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_BUDGET)]


def test_a_view_that_reads_one_column_again_is_not_coalesced(tmp_path: Path) -> None:
    indices = _View("0", 2, (2, 3), (1, 0))
    values = _View("1", 3, (3,), (1,), kind="FloatStorage")
    records = {"0": _longs([1, 2]), "1": bytes(12)}
    archive = _Checkpoint(_custom(indices, values, (3, 3), coalesced=True), records).zipped()

    assert _scan(tmp_path, archive)[0] == [_unproven(SPARSE_UNSORTED)]


_NO_RECORDS = {
    "a-plain-pickle": ("model.pkl", lambda: _pickled(_ROWS, (3, 3)), None),
    "a-plain-zip": (
        "bundle.zip",
        lambda: _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS)).zipped(),
        _PICKLE,
    ),
    "a-torch-package": (
        "model.pt",
        lambda: _Checkpoint(
            _pickled(_ROWS, (3, 3)),
            _records(_ROWS),
            extra={f"{_ROOT}/.data/extern_modules": b""},
        ).zipped(),
        _PICKLE,
    ),
    "a-pt2-archive": (
        "model.pt2",
        lambda: _Checkpoint(_pickled(_ROWS, (3, 3)), _records(_ROWS)).zipped(),
        _PICKLE,
    ),
}
"""Files `torch.load` does not read as a zip checkpoint, or that another loader reads."""


@pytest.mark.parametrize(("name", "content", "member"), _NO_RECORDS.values(), ids=_NO_RECORDS)
def test_a_sparse_tensor_read_without_a_checkpoints_records_stays_unproven(
    tmp_path: Path, name: str, content: Callable[[], bytes], member: str | None
) -> None:
    findings, _unread = _scan(tmp_path, content(), name)

    assert _unproven(SPARSE_TENSOR, member) in findings
