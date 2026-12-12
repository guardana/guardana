import io
import zipfile

import pytest
from guardana.core.formats.zip_end import FURTHEST_END_RECORD, holds_end_record


def _zip_then(trailing: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo("a", date_time=(2020, 1, 1, 0, 0, 0)), b"x")
    return buffer.getvalue() + b" " * trailing


@pytest.mark.parametrize(
    ("trailing", "found"),
    [(0, True), (65_536, True), (69_562, True), (69_633, False)],
    ids=["at the end", "where zipfile looks last", "where miniz looks last", "past the search"],
)
def test_an_end_record_counts_as_far_from_the_end_as_a_zip_reader_looks(
    trailing: int, found: bool
) -> None:
    assert holds_end_record(io.BytesIO(_zip_then(trailing))) is found


@pytest.mark.parametrize(
    "data",
    [b"", b"PK\x05\x06", b"PK\x05\x06" + bytes(17), b"x" * 100],
    ids=["empty", "a bare signature", "a record cut short", "no signature"],
)
def test_a_file_without_room_for_a_record_holds_none(data: bytes) -> None:
    assert holds_end_record(io.BytesIO(data)) is False


class _CountingReader(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.read_sizes: list[int] = []

    def read(self, size: int | None = -1, /) -> bytes:
        data = super().read(size)
        self.read_sizes.append(len(data))
        return data


def test_the_search_costs_one_read_of_the_tail_however_large_the_file() -> None:
    reader = _CountingReader(bytes(10 * FURTHEST_END_RECORD))

    assert holds_end_record(reader) is False
    assert reader.read_sizes == [FURTHEST_END_RECORD]
