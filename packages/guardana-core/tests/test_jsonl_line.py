"""A line of a JSONL document is one JSON object, or it is refused with the reason."""

from pathlib import Path

import pytest
from guardana.core._jsonl import LineError, parse_object
from guardana.core.calibration.corpus import CorpusError, load_corpus
from guardana.core.dataset import DatasetError, read_dataset
from guardana.core.recording import RecordingError, read_recording

_DEEP = "[" * 200_000 + "]" * 200_000


def test_an_object_is_read_as_it_is_written() -> None:
    line = '{"a": {"b": [1, "\u2028"]}, "c": null}'

    assert parse_object(line) == {"a": {"b": [1, "\u2028"]}, "c": None}


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ('{"a": 1, "a": 1}', "the key 'a' appears twice on the line"),
        (r'{"m": {"a": 1, "\u0061": 2}}', "the key 'a' appears twice on the line"),
        ('{"": 1, "": 2}', "the key '' appears twice on the line"),
        (r'{"\u001b[1m": 1, "\u001b[1m": 2}', r"the key '\x1b[1m' appears twice on the line"),
        (f'{{"a": {_DEEP}}}', "the line is nested too deeply to read"),
        ('{"a": 1', "the line is not valid JSON: Expecting ',' delimiter"),
        ('{"a": ' + "9" * 5_000 + "}", "the line is not valid JSON: Exceeds the limit"),
        ("[1]", "the line is not a JSON object"),
    ],
    ids=[
        "a repeated key",
        "a repeated key spelt with an escape",
        "a repeated empty key",
        "a repeated key with a control character",
        "nested too deeply",
        "cut short",
        "a number too long to convert",
        "a list",
    ],
)
def test_anything_else_is_refused_with_the_reason(line: str, reason: str) -> None:
    with pytest.raises(LineError) as refusal:
        parse_object(line)

    assert str(refusal.value).startswith(reason)


def test_a_long_repeated_key_is_named_in_a_message_of_bounded_length() -> None:
    key = "k" * 200_000

    with pytest.raises(LineError) as refusal:
        parse_object(f'{{"{key}": 1, "{key}": 2}}')

    assert len(str(refusal.value)) < 100


def test_every_reader_names_the_line_it_refuses(tmp_path: Path) -> None:
    line = f'{{"input": "q", "reply": {_DEEP}}}\n'
    dataset = tmp_path / "d.jsonl"
    dataset.write_text(f'{{"guardana_dataset": 1, "name": "d", "version": "1"}}\n{line}')
    recording = tmp_path / "r.jsonl"
    recording.write_text(
        f'{{"guardana_recording": 1, "name": "r", "version": "1", "verbatim": true}}\n{line}'
    )
    corpus = tmp_path / "c.jsonl"
    corpus.write_text(f"\n{line}")

    with pytest.raises(DatasetError, match=r"d\.jsonl:2: the line is nested too deeply"):
        read_dataset(dataset)
    with pytest.raises(RecordingError, match=r"r\.jsonl:2: the line is nested too deeply"):
        read_recording(recording)
    with pytest.raises(CorpusError, match=r"c\.jsonl:2: the line is nested too deeply"):
        load_corpus(corpus)
