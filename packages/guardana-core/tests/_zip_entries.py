"""Zip entries written at a fixed time, for tests whose zips a scan may read as a pickle stream."""

import zipfile

__all__ = ["write_entry"]


def write_entry(archive: zipfile.ZipFile, name: str, data: bytes | str) -> None:
    """Write `data` as `archive.writestr(name, data)` would, but at a fixed entry time.

    A zip read back as a pickle stream parses its entry times as opcodes, so the clock would
    make the verdict depend on the minute the test runs.
    """
    info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
    info.compress_type = archive.compression
    info.external_attr = (0o40775 << 16 | 0x10) if info.filename.endswith("/") else 0o600 << 16
    archive.writestr(info, data, compresslevel=archive.compresslevel)
