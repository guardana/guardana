"""Find a zip end record where zip readers look for one, without opening the archive."""

import os
from typing import IO

__all__ = ["FURTHEST_END_RECORD", "holds_end_record"]

_END_SIGNATURE = b"PK\x05\x06"
_END_RECORD_BYTES = 22
_MAX_COMMENT = 0xFFFF
# miniz, the zip reader inside `torch`, looks for the end record in 4 KiB reads back from the
# end and stops only after the read that passes 64 KiB plus the record.
FURTHEST_END_RECORD = _MAX_COMMENT + 1 + _END_RECORD_BYTES + 4096
"""How far from the end of a file a zip reader still finds an end record; `zipfile` stops sooner."""


def holds_end_record(handle: IO[bytes]) -> bool:
    """Whether `handle` holds a zip end record signature where `zipfile` or miniz looks for one.

    A record either would then refuse still counts: this tells whether a file may open as a
    zip, not whether it does. One read of at most `FURTHEST_END_RECORD` bytes.
    """
    file_size = handle.seek(0, os.SEEK_END)
    if file_size < _END_RECORD_BYTES:
        return False
    window_start = max(file_size - FURTHEST_END_RECORD, 0)
    handle.seek(window_start)
    window = handle.read(file_size - window_start)
    last_start = len(window) - _END_RECORD_BYTES + len(_END_SIGNATURE)
    return window.find(_END_SIGNATURE, 0, last_start) >= 0
