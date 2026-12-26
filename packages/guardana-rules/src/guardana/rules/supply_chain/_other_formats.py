"""What a model file opens as beside the format a rule read it as.

A name that fixes the format binds a scanner, not a loader: `torch`, `h5py` and `pickle` open a
file by its bytes, so a second format is looked for under such a name as well.
"""

import io
from pathlib import Path
from typing import BinaryIO

from guardana.core.formats import find_hdf5_signature
from guardana.core.formats.content import HEAD_MAX_BYTES, loader_reads, starts_as_tar
from guardana.core.rule import RuleContext
from guardana.rules.supply_chain._compressed import compressed
from guardana.rules.supply_chain._forms import (
    GGUF,
    GGUF_MAGIC,
    KERAS,
    KERAS_HDF5,
    PICKLE,
    PICKLE_PROTO_HEADS,
    PYTORCH,
    SAFETENSORS,
    ZIP,
    ZIP_HEADS,
)
from guardana.rules.supply_chain._reading import open_regular
from guardana.rules.supply_chain._zip import opens_by_its_end
from guardana.rules.supply_chain.pickle_opcode import (
    loads_once_decompressed,
    unpickles_into_an_import,
)

_GZIP_MAGIC = b"\x1f\x8b"
_GZIP_DEFLATE = b"\x1f\x8b\x08"
"""How gzip data starts: every reader refuses a method other than deflate."""


def mark_read(ctx: RuleContext, path: Path, own: str, others: tuple[str, ...]) -> None:
    """Mark `path` as read whole, or only as `own` when it also opens as `others`."""
    ctx.examined(path, own if others else None, unread=others)


def other_formats(path: Path, own: str) -> tuple[str, ...]:
    """Name what a file read as `own` also opens as; every format when it cannot be read again."""
    try:
        with io.BufferedReader(open_regular(path)) as handle:
            return formats_beside(handle, own)
    except OSError:
        return any_format_but(own)


def any_format_but(own: str) -> tuple[str, ...]:
    """Name what a file read as `own` may also open as, for one that cannot be read again."""
    return tuple(name for name in (PICKLE, GGUF, KERAS_HDF5, ZIP) if name != own)


def formats_beside(handle: BinaryIO, own: str) -> tuple[str, ...]:
    """Name what the open file read as `own` also opens as, or may.

    That is a pickle, a tar, an array or a zip in its first bytes, also when compressed, a GGUF,
    HDF5 there or behind a userblock, and a zip found by its end record.
    """
    head = _head(handle)
    size = handle.seek(0, io.SEEK_END)
    zipped = head.startswith(ZIP_HEADS)
    seen = (
        (PYTORCH, zipped),
        (PICKLE, not zipped and _loads(handle, size, head, own)),
        (GGUF, head.startswith(GGUF_MAGIC)),
        (KERAS_HDF5, own != KERAS_HDF5 and find_hdf5_signature(handle, size) is not None),
        (ZIP, not zipped and opens_by_its_end(handle)),
    )
    return tuple(name for name, opens in seen if opens and name != own)


def loads_from_its_first_byte(handle: BinaryIO, size: int) -> bool:
    """Whether a loader reads the open `.keras` file, or may, from its first byte instead."""
    return _loads(handle, size, _head(handle), KERAS)


def _loads(handle: BinaryIO, size: int, head: bytes, own: str) -> bool:
    """Whether a loader that opens files by content reads, or may read, one that opens as `own`.

    The length a safetensors file starts with often spells a pickle opcode, so of its `head`
    only a tar or a compressed file counts, and a pickle only by what an unpickler imports.
    The block an HDF5 file may start with is free text, which spells an import wherever a line
    starts with a `c`.
    """
    judged = own != SAFETENSORS or _starts_packed(head)
    return (judged and _judged_by_its_head(head)) or unpickles_into_an_import(
        handle, size, text=own == KERAS_HDF5
    )


def _head(handle: BinaryIO) -> bytes:
    """Read the first bytes a file is judged by, and one more that tells whether it goes on."""
    handle.seek(0)
    return handle.read(HEAD_MAX_BYTES + 1)


def _judged_by_its_head(head: bytes) -> bool:
    """Whether a loader reads these first bytes, or may, as they are or once decompressed.

    One that still reads as a pickle where they end counts, since only more of it could tell.
    """
    within, cut = head[:HEAD_MAX_BYTES], len(head) > HEAD_MAX_BYTES
    return (
        within.startswith(PICKLE_PROTO_HEADS)
        or loader_reads(within, cut=cut) is not False
        or loads_once_decompressed(within, cut=cut)
    )


def _starts_packed(head: bytes) -> bool:
    """Whether these first bytes are a tar's, or a compressed file's that a loader opens."""
    if head.startswith(_GZIP_MAGIC) and not head.startswith(_GZIP_DEFLATE):
        return False
    return compressed(head) or starts_as_tar(head)
