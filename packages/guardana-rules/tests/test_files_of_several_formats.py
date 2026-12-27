"""One file that opens as several formats passes only when a rule that ran read each of them.

A loader opens a file by its content whatever its name, so a file may be a pickle, an HDF5
model, a GGUF and a zip at once. Every case runs the built-in rules through the runner over a
file built in code; nothing is unpickled.
"""

import gzip
import io
import json
import os
import struct
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import IO

import pytest
from _zip_entries import write_entry
from guardana.core import inventory
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import ScanResult, ShortfallKind
from guardana.core.report.baseline import apply_baseline
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.core.testing import build_gguf
from guardana.rules.supply_chain import _forms, keras_lambda, pickle_opcode
from guardana.rules.supply_chain._forms import SHARED_SUFFIXES
from guardana.rules.supply_chain.chat_template import ChatTemplateRule
from guardana.rules.supply_chain.keras_lambda import KerasLambdaRule
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_PICKLES = "guardana.supply_chain.pickle_opcode"
_KERAS = "guardana.supply_chain.keras_lambda"
_TEMPLATES = "guardana.supply_chain.chat_template"
_READERS = {_PICKLES, _KERAS, _TEMPLATES}

needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)

_CLEAN = b"\x80\x02}q\x00X\x01\x00\x00\x00wq\x01G?\xf0\x00\x00\x00\x00\x00\x00s."
_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_HDF5_SIGNATURE = b"\x89HDF\r\n\x1a\n"


def _gguf(template: str = "{{ messages }}") -> bytes:
    return build_gguf({"tokenizer.chat_template": template})


def _gguf_and_pickle(call: bytes) -> bytes:
    """A GGUF whose bytes are also a protocol 0 pickle, which `call` ends.

    Its tensor count starts a pickle string that runs up to the first newline in the template.
    """
    key, text = b"tokenizer.chat_template", b"{{ messages }}\n" + call
    return b"".join(
        (
            b"GGUF" + struct.pack("<I", 3) + b"\0V" + bytes(6) + struct.pack("<Q", 1),
            struct.pack("<Q", len(key)) + key + struct.pack("<I", 8),
            struct.pack("<Q", len(text)) + text,
        )
    )


def _hdf5(front: bytes = b"", layer: str = "Dense") -> bytes:
    """An HDF5 file declaring one `layer`, with `front` as its userblock."""
    offset = 512 if front else 0
    while offset < len(front):
        offset *= 2
    config = json.dumps({"class_name": layer, "config": {"function": ["4wEAAAAA", None, None]}})
    return front.ljust(offset, b"\0") + _HDF5_SIGNATURE + bytes(64) + config.encode()


def _zip(payload: bytes = _CLEAN, front: bytes = b"") -> bytes:
    """`front`, then a torch zip whose pickle is `payload`, found by its end record."""
    buffer = io.BytesIO(front)
    buffer.seek(0, io.SEEK_END)
    with zipfile.ZipFile(buffer, "w") as archive:
        write_entry(archive, "archive/data.pkl", payload)
        write_entry(archive, "archive/version", "3")
    return buffer.getvalue()


def _zip_of_text() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        write_entry(archive, "README", "hello\n")
    return buffer.getvalue()


_HARMLESS = {
    "a pickle and HDF5": (_hdf5(_CLEAN), {_PICKLES: "pickle", _KERAS: "keras-hdf5"}),
    "a torch zip and HDF5": (_hdf5(_zip()), {_PICKLES: "pytorch", _KERAS: "keras-hdf5"}),
    "a zip that holds no model and HDF5": (
        _hdf5(_zip_of_text()),
        {_PICKLES: "pytorch", _KERAS: "keras-hdf5"},
    ),
    "a GGUF and a pickle": (
        _gguf_and_pickle(b"ccollections\nOrderedDict\n(tR."),
        {_TEMPLATES: "gguf", _PICKLES: "pickle"},
    ),
    "a GGUF and HDF5": (_hdf5(_gguf()), {_TEMPLATES: "gguf", _KERAS: "keras-hdf5"}),
    "a GGUF and a zip": (_zip(front=_gguf()), {_TEMPLATES: "gguf", _PICKLES: "zip"}),
    "HDF5 and a zip": (_zip(front=_hdf5()), {_KERAS: "keras-hdf5", _PICKLES: "zip"}),
    "a GGUF, HDF5 and a zip": (
        _zip(front=_hdf5(_gguf())),
        {_TEMPLATES: "gguf", _KERAS: "keras-hdf5", _PICKLES: "zip"},
    ),
}
"""Each file with the rules that read a format it opens as, and the format each reads."""

_HARMFUL = {
    "a pickle": (_hdf5(_SYSTEM), _PICKLES),
    "a torch zip": (_hdf5(_zip(_SYSTEM)), _PICKLES),
    "a pickle that is also a GGUF": (
        _gguf_and_pickle(b"cshutil\nrmtree\n(S'x'\ntR."),
        _PICKLES,
    ),
    "HDF5 behind a pickle": (_hdf5(_CLEAN, "Lambda"), _KERAS),
    "HDF5 behind a GGUF": (_hdf5(_gguf(), "Lambda"), _KERAS),
    "a zip behind HDF5": (_zip(_SYSTEM, _hdf5()), _PICKLES),
    "a zip behind a GGUF": (_zip(_SYSTEM, _gguf()), _PICKLES),
    "a zip behind both": (_zip(_SYSTEM, _hdf5(_gguf())), _PICKLES),
}
"""Each file with the rule that finds the harm in the one format that holds it."""

_NAMES = ["pytorch_model.bin", "model.sav", "weights.p", "word2vec.model", "x.dat", "blob"]
names = pytest.mark.parametrize("name", _NAMES)


def _scan(root: Path, *without: str) -> ScanResult:
    return Runner(
        Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        Profile(name="t", policy=Policy(exclude=without)),
    ).run(ArtifactTarget(root))


def _gaps(result: ScanResult) -> dict[str, str]:
    return {
        gap.name: gap.detail
        for gap in result.coverage_shortfall
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
    }


def test_the_names_here_are_every_name_the_three_rules_share() -> None:
    assert sorted(Path(name).suffix for name in _NAMES) == sorted(SHARED_SUFFIXES)
    assert set(SHARED_SUFFIXES) < set(keras_lambda._HDF5_SNIFFED_SUFFIXES)
    assert set(SHARED_SUFFIXES) < pickle_opcode._SNIFFED_SUFFIXES | {""}
    assert set(SHARED_SUFFIXES) == {
        suffix for suffix, signatures in inventory._SNIFFED_SUFFIXES.items() if signatures
    }


@names
@pytest.mark.parametrize("case", _HARMLESS)
def test_a_harmless_file_passes_when_every_rule_ran(tmp_path: Path, name: str, case: str) -> None:
    (tmp_path / name).write_bytes(_HARMLESS[case][0])

    result = _scan(tmp_path)

    assert (result.findings, result.unverified, _gaps(result)) == ((), (), {})
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


@names
@pytest.mark.parametrize("case", _HARMLESS)
def test_a_format_whose_rule_is_left_out_is_named_unread(
    tmp_path: Path, name: str, case: str
) -> None:
    data, readers = _HARMLESS[case]
    (tmp_path / name).write_bytes(data)

    for rule, form in readers.items():
        result = _scan(tmp_path, rule)
        assert list(_gaps(result)) == [form]
        assert str(tmp_path / name) in _gaps(result)[form]
        assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE
    for rule in _READERS - readers.keys():
        assert gate_outcome(_scan(tmp_path, rule), Policy()) is GateOutcome.PASS


@names
@pytest.mark.parametrize("case", _HARMFUL)
def test_harm_in_one_format_is_found_or_that_format_is_named_unread(
    tmp_path: Path, name: str, case: str
) -> None:
    data, finder = _HARMFUL[case]
    (tmp_path / name).write_bytes(data)

    everything = _scan(tmp_path)
    without = _scan(tmp_path, finder)

    assert {finding.rule_id for finding in everything.findings} == {finder}
    assert gate_outcome(everything, Policy()) is GateOutcome.FAIL
    assert without.findings == ()
    assert _gaps(without)
    assert gate_outcome(without, Policy()) is GateOutcome.INDETERMINATE


def _accepting_every_finding(result: ScanResult) -> ScanResult:
    return apply_baseline(result, frozenset(finding.fingerprint for finding in result.findings))


@names
def test_accepting_a_finding_in_one_format_accepts_nothing_about_the_others(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(_zip(_SYSTEM, _hdf5()))

    everything = _accepting_every_finding(_scan(tmp_path))
    without_keras = _accepting_every_finding(_scan(tmp_path, _KERAS))

    assert everything.waived
    assert gate_outcome(everything, Policy()) is GateOutcome.PASS
    assert without_keras.waived
    assert list(_gaps(without_keras)) == ["keras-hdf5"]
    assert gate_outcome(without_keras, Policy()) is GateOutcome.INDETERMINATE


@names
def test_accepting_what_the_hdf5_holds_leaves_the_gguf_in_front_of_it_unread(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(_hdf5(_gguf(), "Lambda"))

    result = _accepting_every_finding(_scan(tmp_path, _TEMPLATES, _PICKLES))

    assert result.waived
    assert list(_gaps(result)) == ["gguf"]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("name", ["x.dat", "blob"])
def test_hdf5_in_the_header_of_a_compressed_tar_passes_once_the_tar_was_looked_into(
    tmp_path: Path, name: str
) -> None:
    held = io.BytesIO()
    with tarfile.open(fileobj=held, mode="w") as archive:
        info = tarfile.TarInfo("README")
        info.size = 6
        archive.addfile(info, io.BytesIO(b"hello\n"))
    packed = gzip.compress(held.getvalue(), mtime=0)
    extra = _HDF5_SIGNATURE.rjust(508, b"\0").ljust(1000, b"\0")
    header = b"\x1f\x8b\x08\x04" + packed[4:10] + struct.pack("<H", len(extra)) + extra
    (tmp_path / name).write_bytes(header + packed[10:])

    result = _scan(tmp_path)

    assert [seen.attributes["format"] for seen in result.observations] == ["keras-hdf5"]
    assert _gaps(result) == {}
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


@pytest.mark.parametrize("name", ["model.zip", "model.tar"])
def test_hdf5_behind_an_archive_needs_the_rule_that_reads_it(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_hdf5(_zip()))

    whole = _scan(tmp_path)
    without = _scan(tmp_path, "guardana.supply_chain.keras_lambda")

    assert _gaps(whole) == {}
    assert gate_outcome(whole, Policy()) is GateOutcome.PASS
    assert list(_gaps(without)) == ["keras-hdf5"]
    assert gate_outcome(without, Policy()) is GateOutcome.INDETERMINATE


@needs_unix_modes
@names
def test_a_file_that_cannot_be_opened_is_reported_once_and_by_its_name(
    tmp_path: Path, name: str
) -> None:
    path = tmp_path / name
    path.write_bytes(_CLEAN)
    path.chmod(0)
    try:
        result = _scan(tmp_path)
    finally:
        path.chmod(0o600)

    assert [Path(gap).name for gap in _gaps(result)] == [name]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("name", [*_NAMES, ".npz"])
def test_each_rule_says_which_format_it_read_and_which_others_it_saw(
    tmp_path: Path, name: str
) -> None:
    path = tmp_path / name
    path.write_bytes(_zip(front=_hdf5(_gguf())))

    for rule, read, left in (
        (KerasLambdaRule(), "keras-hdf5", {"gguf", "zip"}),
        (PickleOpcodeRule(), "zip", {"gguf", "keras-hdf5"}),
        (ChatTemplateRule(), "gguf", {"keras-hdf5", "zip"}),
    ):
        ctx = RuleContext()
        assert list(rule.run(ArtifactTarget(tmp_path), ctx)) == []
        assert ctx.examined_formats() == {(str(path), read)}
        assert ctx.unread_formats() == {(str(path), form) for form in left}


@names
def test_a_file_of_one_format_is_marked_whole(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    path.write_bytes(_CLEAN)
    ctx = RuleContext()

    assert list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx)) == []

    assert ctx.examined_formats() == {(str(path), None)}
    assert ctx.unread_formats() == frozenset()


def test_a_file_that_cannot_be_read_again_may_hold_hdf5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(handle: IO[bytes], size: int) -> int | None:
        raise OSError("read failed")

    monkeypatch.setattr(_forms, "find_hdf5_signature", fail)
    path = tmp_path / "model.bin"
    path.write_bytes(_CLEAN)
    ctx = RuleContext()

    assert list(PickleOpcodeRule().run(ArtifactTarget(tmp_path), ctx)) == []

    assert ctx.examined_formats() == {(str(path), "pickle"), (str(path), "pytorch")}
    assert ctx.unread_formats() == {(str(path), "keras-hdf5")}


def test_hdf5_behind_a_harmless_pickle_leaves_the_pickle_to_the_rule_that_reads_it(
    tmp_path: Path,
) -> None:
    (tmp_path / "model.bin").write_bytes(_hdf5(_CLEAN))
    ctx = RuleContext()

    assert list(KerasLambdaRule().run(ArtifactTarget(tmp_path), ctx)) == []

    assert ctx.unread_formats() == {(str(tmp_path / "model.bin"), "pickle")}


def test_a_gguf_that_is_also_a_pickle_is_reported_under_a_name_of_a_pickle(tmp_path: Path) -> None:
    (tmp_path / "model.pkl").write_bytes(_gguf_and_pickle(b"ccollections\nOrderedDict\n(tR."))

    result = _scan(tmp_path)

    summaries = [finding.evidence.summary for finding in result.unverified if finding.evidence]
    assert summaries == [pickle_opcode._GGUF_UNREAD]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def test_a_ggml_bin_with_hdf5_behind_its_header_is_not_cleared_by_the_hdf5(tmp_path: Path) -> None:
    (tmp_path / "ggml-model.bin").write_bytes(_hdf5(b"lmgg" + bytes(60)))

    result = _scan(tmp_path)

    assert list(_gaps(result)) == ["ggml"]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def _keras(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        write_entry(archive, "config.json", json.dumps({"class_name": "Sequential", "config": {}}))
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


@pytest.mark.parametrize("payload", [_CLEAN, _SYSTEM], ids=["clean", "harmful"])
def test_a_keras_archive_needs_the_rule_for_its_config_and_the_one_for_its_members(
    tmp_path: Path, payload: bytes
) -> None:
    (tmp_path / "model.keras").write_bytes(_keras({"weights.pkl": payload}))

    everything = _scan(tmp_path)
    config_only = _scan(tmp_path, _PICKLES)
    members_only = _scan(tmp_path, _KERAS)

    harmful = payload is _SYSTEM
    expected = GateOutcome.FAIL if harmful else GateOutcome.PASS
    assert gate_outcome(everything, Policy()) is expected
    assert _gaps(everything) == {}
    assert list(_gaps(config_only)) == ["keras-members"]
    assert gate_outcome(config_only, Policy()) is GateOutcome.INDETERMINATE
    assert list(_gaps(members_only)) == ["keras"]
    assert gate_outcome(members_only, Policy()) is (
        GateOutcome.FAIL if harmful else GateOutcome.INDETERMINATE
    )
