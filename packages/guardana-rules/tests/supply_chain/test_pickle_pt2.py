"""A `.pt2` archive `torch.export.save` writes is listed as a model and read as torch reads it.

`torch.export.load` unpickles a weight or constant its payload config marks `use_pickle`, a
legacy `.pt` payload, a sample input and the older layout's pickled members; it copies other
payloads into tensors as raw bytes and reads its records and extra files as text. Everything
here is built in code; nothing is unpickled.
"""

import io
import json
import random
import struct
import zipfile
from pathlib import Path

import pytest
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.inventory import observe
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.rule import RuleContext
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget
from guardana.rules.supply_chain import pickle_opcode
from guardana.rules.supply_chain.pickle_opcode import PickleOpcodeRule

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00."
_IMPORT_SHAPED = b"cos\nsystem\n" + bytes(64)
"""Raw bytes that open as a protocol-0 GLOBAL of `os.system`."""
_WEIGHTS = "model/data/weights/"
_CONSTANTS = "model/data/constants/"


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def _config(payloads: dict[str, bool]) -> bytes:
    """A payload config listing each path name with whether torch unpickles it."""
    return json.dumps(
        {
            "config": {
                f"layer{index}.weight": {
                    "path_name": path_name,
                    "is_param": True,
                    "use_pickle": use_pickle,
                    "tensor_meta": {"dtype": "float32", "sizes": [1024]},
                }
                for index, (path_name, use_pickle) in enumerate(payloads.items())
            }
        }
    ).encode()


def _archive(members: dict[str, bytes] | None = None) -> bytes:
    """A `.pt2` in the current layout: its records, the graph, one raw weight and `members`."""
    return _zip(
        {
            "model/archive_format": b"pt2",
            "model/archive_version": b"0",
            "model/byteorder": b"little",
            "model/.data/version": b"1",
            "model/models/model.json": b'{"graph_module": {}}',
            f"{_WEIGHTS}model_weights_config.json": _config({"weight_0": False}),
            f"{_WEIGHTS}weight_0": b"\x80\x02\x11\x22" * 8,
            **(members or {}),
        }
    )


def _scan(root: Path) -> tuple[list[tuple[str, str]], RuleContext]:
    ctx = RuleContext()
    findings = [
        (f.severity.name, f.evidence.summary)
        for f in PickleOpcodeRule().run(ArtifactTarget(root), ctx)
    ]
    return findings, ctx


def _gate(root: Path) -> GateOutcome:
    registry = Registry()
    registry.register_rule(PickleOpcodeRule())
    result = Runner(registry=registry, profile=Profile(name="t", policy=Policy())).run(
        ArtifactTarget(root)
    )
    return gate_outcome(result, Policy())


def _criticals(findings: list[tuple[str, str]]) -> list[str]:
    return [summary for severity, summary in findings if severity == "CRITICAL"]


@pytest.mark.parametrize(
    "content",
    [
        _archive(
            {
                f"{_CONSTANTS}model_constants_config.json": _config({"constant_0": True}),
                f"{_CONSTANTS}constant_0": _SYSTEM,
            }
        ),
        _archive(
            {
                f"{_WEIGHTS}model_param_config.json": _config({"weight_1": True}),
                f"{_WEIGHTS}weight_1": _SYSTEM,
            }
        ),
        _archive(
            {
                f"{_CONSTANTS}model_constants_config.json": _config({"custom_obj_0": True}),
                f"{_CONSTANTS}custom_obj_0": _SYSTEM,
            }
        ),
        _archive({f"{_WEIGHTS}model.pt": _SYSTEM}),
        _archive({f"{_CONSTANTS}model.pt": _SYSTEM}),
        _archive({"model/extra/m.forward.sample_input.pt": _SYSTEM}),
        _zip({"version": b"8.0.0", "serialized_state_dict.pt": _SYSTEM}),
    ],
    ids=[
        "a pickled constant",
        "a pickled weight",
        "a pickled custom object",
        "a legacy weights payload",
        "a legacy constants payload",
        "a pickled extra sample input",
        "the older layout",
    ],
)
def test_a_pickle_torch_loads_from_a_pt2_archive_is_reported(
    tmp_path: Path, content: bytes
) -> None:
    (tmp_path / "model.pt2").write_bytes(content)

    findings, ctx = _scan(tmp_path)

    assert [severity for severity, _ in findings] == ["CRITICAL"]
    assert "os.system" in findings[0][1]
    assert ctx.examined_paths() == {str(tmp_path / "model.pt2")}


def test_a_pt2_archive_of_raw_weights_passes(tmp_path: Path) -> None:
    (tmp_path / "model.pt2").write_bytes(_archive({f"{_CONSTANTS}constant_0": _CLEAN}))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert ctx.examined_paths() == {str(tmp_path / "model.pt2")}


def _random_weights(seed: int) -> dict[str, bytes]:
    rng = random.Random(seed)  # noqa: S311 — seeded tensor values, not a secret
    weights = {
        f"weight_{index}": struct.pack("<1024f", *(rng.uniform(-4.0, 4.0) for _ in range(1024)))
        for index in range(50)
    }
    weights["weight_48"] = (_IMPORT_SHAPED + weights["weight_48"])[:4096]
    weights["weight_49"] = (b"\x80\x02" + weights["weight_49"])[:4096]
    return weights


def test_raw_float_weights_marked_unpickled_are_not_read_as_opcodes(tmp_path: Path) -> None:
    for seed in range(40):
        weights = _random_weights(seed)
        config = _config(dict.fromkeys(weights, False))
        (tmp_path / f"model_{seed}.pt2").write_bytes(
            _archive(
                {
                    f"{_WEIGHTS}model_weights_config.json": config,
                    **{f"{_WEIGHTS}{name}": data for name, data in weights.items()},
                }
            )
        )

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert len(ctx.examined_paths()) == 40
    assert _gate(tmp_path) is GateOutcome.PASS


def test_a_pickle_in_a_weight_marked_unpickled_is_raw_storage(tmp_path: Path) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                f"{_WEIGHTS}model_param_config.json": _config({"weight_1": False}),
                f"{_WEIGHTS}weight_1": _SYSTEM,
            }
        )
    )

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert ctx.examined_paths() == {str(tmp_path / "model.pt2")}


@pytest.mark.parametrize(
    "member",
    [
        "model/archive_version",
        "model/byteorder",
        "model/.data/version",
        "model/.data/serialization_id",
        "model/models/model.json",
        "model/extra/info.txt",
    ],
)
def test_a_member_torch_never_unpickles_is_not_read(tmp_path: Path, member: str) -> None:
    (tmp_path / "model.pt2").write_bytes(_archive({member: _IMPORT_SHAPED}))

    findings, ctx = _scan(tmp_path)

    assert findings == []
    assert ctx.examined_paths() == {str(tmp_path / "model.pt2")}


def test_an_extra_text_file_is_not_read_as_a_pickle(tmp_path: Path) -> None:
    text = b"classes: cat, dog\ninput: 224x224\n"
    (tmp_path / "model.pt2").write_bytes(_archive({"model/extra/info.txt": text}))

    findings, _ = _scan(tmp_path)

    assert findings == []
    assert _gate(tmp_path) is GateOutcome.PASS


def test_a_pt2_archive_of_code_for_another_runtime_is_a_coverage_shortfall(
    tmp_path: Path,
) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                "model/data/aotinductor/model/model.so": b"\x7fELF" + bytes(64),
                "model/data/aotinductor/model/model.cpp": b"int main() { return 0; }\n",
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert len(findings) == 1, findings
    assert findings[0][0] == "LOW"
    assert "model/data/aotinductor/model/model.so" in findings[0][1]
    assert "compiled for another runtime" in findings[0][1]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize(
    "config",
    [
        b"cos\nsystem\n",
        b"[]",
        b'{"config": []}',
        b'{"config": {"w": {"path_name": "weight_7"}}}',
        b'{"config": {"w": {"path_name": "weight_7", "use_pickle": "yes"}}}',
        b'{"config": {"w": {"path_name": 7, "use_pickle": true}}}',
        b'{"config": {"w": "weight_7"}}',
    ],
    ids=[
        "not JSON",
        "not an object",
        "a config that is not an object",
        "no use_pickle",
        "a use_pickle that is not a boolean",
        "a path name that is not a string",
        "an entry that is not an object",
    ],
)
def test_an_unreadable_payload_config_is_unscanned_and_its_payloads_read(
    tmp_path: Path, config: bytes
) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                f"{_WEIGHTS}model_param_config.json": config,
                f"{_WEIGHTS}weight_7": _CLEAN,
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert [summary for _, summary in findings] == [
        f"pt2 payload config cannot be read ({_WEIGHTS}model_param_config.json); not scanned"
    ]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_a_payload_beside_an_unreadable_config_is_read_as_a_pickle(tmp_path: Path) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                f"{_WEIGHTS}model_param_config.json": b'{"config": []}',
                f"{_WEIGHTS}weight_7": _SYSTEM,
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
    assert (
        "LOW",
        f"pt2 payload config cannot be read ({_WEIGHTS}model_param_config.json); not scanned",
    ) in findings


_FIXED = b'{"sizes": [{"as_int": 4}, {"as_int": 16}]}'
_SYMBOLIC = b'{"sizes": [{"as_expr": {"expr_str": "batch"}}, {"as_int": 16}]}'
"""A size `torch.export` writes for a dimension declared dynamic."""


@pytest.mark.parametrize(
    ("content", "member"),
    [
        (_archive({"model/models/model.json": _SYMBOLIC}), "model/models/model.json"),
        (_archive({"model/models/MODEL.JSON": _SYMBOLIC}), "model/models/MODEL.JSON"),
        (
            _archive(
                {f"{_CONSTANTS}model_constants_config.json": _SYMBOLIC[:-1] + b', "config": {}}'}
            ),
            f"{_CONSTANTS}model_constants_config.json",
        ),
        (
            _archive(
                {"model/models/model.json": _SYMBOLIC.replace(b"expr_str", b"\\u0065xpr_str")}
            ),
            "model/models/model.json",
        ),
        (
            _archive({"model/models/model.json": _SYMBOLIC.decode().encode("utf-16")}),
            "model/models/model.json",
        ),
        (
            _zip({"version": b"8.0.0", "serialized_exported_program.json": _SYMBOLIC}),
            "serialized_exported_program.json",
        ),
        (
            _zip({"model/ARCHIVE_FORMAT": b"pt2", "model/models/model.json": _SYMBOLIC}),
            "model/models/model.json",
        ),
        (
            _zip({"model/archive_format": b"pt2\n", "model/models/model.json": _SYMBOLIC}),
            "model/models/model.json",
        ),
    ],
    ids=[
        "the graph",
        "a graph named in capitals",
        "a payload config",
        "an escaped key",
        "a graph in UTF-16",
        "the older layout",
        "a record named in capitals",
        "a record with a line ending",
    ],
)
@pytest.mark.parametrize("name", ["model.pt2", "model.zip", "model.bin", "model"])
def test_a_graph_holding_symbolic_expressions_is_a_coverage_shortfall(
    tmp_path: Path, content: bytes, member: str, name: str
) -> None:
    """Nothing checks what such an expression says, whatever name the archive has."""
    (tmp_path / name).write_bytes(content)

    findings, _ = _scan(tmp_path)

    assert findings == [
        (
            "LOW",
            f"pt2 graph holds symbolic expressions, which are not checked ({member}); not scanned",
        )
    ]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize(
    "content",
    [
        _archive({"model/models/model.json": _FIXED}),
        _zip(
            {
                "version": b"8.0.0",
                "serialized_exported_program.json": _FIXED,
                "serialized_state_dict.pt": _CLEAN,
            }
        ),
    ],
    ids=["the current layout", "the older layout"],
)
def test_a_graph_whose_sizes_are_all_fixed_passes(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "model.pt2").write_bytes(content)

    findings, _ = _scan(tmp_path)

    assert findings == []
    assert _gate(tmp_path) is GateOutcome.PASS


@pytest.mark.parametrize("name", ["model.pt2", "model.zip", "model.bin", "model"])
def test_a_control_character_escaped_in_another_json_member_passes(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(
        _archive({"model/models/model.json": _FIXED, "model/extra/vocab.json": b'{"\\u007f": 1}'})
    )

    findings, _ = _scan(tmp_path)

    assert findings == []


def test_a_zip_that_is_no_torch_export_archive_may_hold_such_a_key(tmp_path: Path) -> None:
    (tmp_path / "model.zip").write_bytes(_zip({"notes/sizes.json": _SYMBOLIC}))

    findings, _ = _scan(tmp_path)

    assert findings == []


def test_a_graph_that_cannot_be_read_is_unscanned(tmp_path: Path) -> None:
    buffer = io.BytesIO(_archive())
    with zipfile.ZipFile(buffer, "a") as archive:
        archive.writestr("model/models/other.json", _FIXED, compress_type=zipfile.ZIP_LZMA)
    (tmp_path / "model.pt2").write_bytes(buffer.getvalue())

    findings, _ = _scan(tmp_path)

    assert findings == [("LOW", "pt2 graph cannot be read (model/models/other.json); not scanned")]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("model.pt2", "pt2 payload config"),
        ("model.zip", "pt2 graph"),
        ("model.bin", "pt2 graph"),
        ("model", "pt2 graph"),
    ],
)
def test_a_payload_config_past_the_member_bound_is_unscanned_once_under_any_name(
    tmp_path: Path, name: str, reason: str
) -> None:
    config = f"{_CONSTANTS}model_constants_config.json"
    padding = b" " * (pickle_opcode._MEMBER_MAX_BYTES + 1)
    buffer = io.BytesIO(_archive({"model/models/model.json": _FIXED}))
    with zipfile.ZipFile(buffer, "a") as archive:
        archive.writestr(config, _SYMBOLIC + padding, compress_type=zipfile.ZIP_DEFLATED)
    (tmp_path / name).write_bytes(buffer.getvalue())

    findings, _ = _scan(tmp_path)

    assert findings == [("LOW", f"{reason} cannot be read ({config}); not scanned")]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_the_json_of_one_archive_is_searched_up_to_a_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pickle_opcode, "_MAX_PICKLE_BYTES", len(_FIXED) + 1)
    graphs = {"model/models/a.json": _FIXED, "model/models/b.json": _FIXED}
    (tmp_path / "model.bin").write_bytes(_zip({"model/archive_format": b"pt2", **graphs}))

    findings, _ = _scan(tmp_path)

    assert findings == [
        (
            "LOW",
            f"pt2 archive holds more than {len(_FIXED) + 1} bytes of JSON; model/models/b.json "
            "and the JSON after it not scanned",
        )
    ]


def test_a_nested_archive_pays_once_for_the_json_searched_and_then_read(tmp_path: Path) -> None:
    padding = b" " * (pickle_opcode._NESTED_MIN_BYTES * 5 // 8)
    inner = io.BytesIO(_zip({"model/archive_format": b"pt2"}))
    with zipfile.ZipFile(inner, "a") as archive:
        archive.writestr(
            "model/models/model.json", _FIXED + padding, compress_type=zipfile.ZIP_DEFLATED
        )
    (tmp_path / "outer.zip").write_bytes(_zip({"model.bin": inner.getvalue()}))

    findings, _ = _scan(tmp_path)

    assert findings == []
    assert _gate(tmp_path) is GateOutcome.PASS


@pytest.mark.parametrize(("state_dict", "expected"), [(_SYSTEM, 1), (_CLEAN, 0)])
def test_the_older_layout_reads_its_pickles_and_not_its_records(
    tmp_path: Path, state_dict: bytes, expected: int
) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _zip(
            {
                "version": _IMPORT_SHAPED,
                "serialized_exported_program.json": _IMPORT_SHAPED,
                "serialized_state_dict.pt": state_dict,
                "serialized_constants.pt": _CLEAN,
            }
        )
    )

    findings, ctx = _scan(tmp_path)

    assert len(findings) == expected
    assert len(_criticals(findings)) == expected
    assert ctx.examined_paths() == {str(tmp_path / "model.pt2")}


@pytest.mark.parametrize(
    ("data_pkl", "expected"), [(_SYSTEM, GateOutcome.FAIL), (_CLEAN, GateOutcome.PASS)]
)
def test_a_pt2_archive_holding_a_torch_save_zip_reads_it_one_level_down(
    tmp_path: Path, data_pkl: bytes, expected: GateOutcome
) -> None:
    nested = _zip({"model/data.pkl": data_pkl, "model/version": b"3"})
    (tmp_path / "model.pt2").write_bytes(_archive({"model/data/sample_inputs/model.pt": nested}))

    findings, ctx = _scan(tmp_path)

    assert len(_criticals(findings)) == (expected is GateOutcome.FAIL)
    assert [summary for severity, summary in findings if severity != "CRITICAL"] == []
    assert ctx.examined_paths() == {str(tmp_path / "model.pt2")}
    assert _gate(tmp_path) is expected


def test_a_directory_whose_format_record_is_not_pt2_is_read_member_by_member(
    tmp_path: Path,
) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive({"model/archive_format": b"pt3", f"{_WEIGHTS}unlisted_0": _IMPORT_SHAPED})
    )

    findings, _ = _scan(tmp_path)

    assert [severity for severity, _ in findings] == ["CRITICAL"]


def test_a_payload_config_compressed_in_an_unbounded_method_is_unscanned(tmp_path: Path) -> None:
    buffer = io.BytesIO(_archive({f"{_WEIGHTS}weight_7": _CLEAN}))
    with zipfile.ZipFile(buffer, "a") as archive:
        archive.writestr(
            f"{_WEIGHTS}model_param_config.json",
            _config({"weight_7": True}),
            compress_type=zipfile.ZIP_BZIP2,
        )
    (tmp_path / "model.pt2").write_bytes(buffer.getvalue())

    findings, _ = _scan(tmp_path)

    assert [summary for _, summary in findings] == [
        f"pt2 payload config cannot be read ({_WEIGHTS}model_param_config.json); not scanned"
    ]


def test_a_zip_not_named_pt2_reads_every_member(tmp_path: Path) -> None:
    (tmp_path / "model.pt").write_bytes(_archive({f"{_WEIGHTS}unlisted_0": _IMPORT_SHAPED}))

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1


def test_a_pt2_archive_is_listed_as_a_pytorch_model(tmp_path: Path) -> None:
    (tmp_path / "model.pt2").write_bytes(_archive())

    observed = observe(ArtifactTarget(tmp_path))

    assert [(item.name, item.attributes["format"]) for item in observed] == [
        ("model.pt2", "pytorch")
    ]


@pytest.mark.parametrize(
    "members",
    [
        {"version": b"8.0.0", "serialized_state_dict.json": _SYSTEM},
        {"version": b"8.0.0", "serialized_constants.json": _SYSTEM},
        {
            "model/archive_format": b"pt2",
            f"{_WEIGHTS}model_weights_config.json": _config({"evil.json": True}),
            f"{_WEIGHTS}evil.json": _SYSTEM,
        },
    ],
    ids=["an older state dict named .json", "older constants named .json", "a payload named .json"],
)
def test_a_pickle_torch_loads_under_a_json_name_is_reported(
    tmp_path: Path, members: dict[str, bytes]
) -> None:
    (tmp_path / "model.pt2").write_bytes(_zip(members))

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
    assert "os.system" in _criticals(findings)[0]


def test_the_older_layout_s_graph_and_extra_files_are_not_read(tmp_path: Path) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _zip(
            {
                "version": b"8.0.0",
                "serialized_exported_program.json": _IMPORT_SHAPED,
                "extra_files/info.txt": _IMPORT_SHAPED,
                "serialized_state_dict.pt": _CLEAN,
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert findings == []


@pytest.mark.parametrize("name", ["opaque_obj_0", "custom_obj_0"])
def test_an_object_torch_unpickles_whatever_its_config_says_is_read(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                f"{_CONSTANTS}model_constants_config.json": _config({name: False}),
                f"{_CONSTANTS}{name}": _SYSTEM,
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
    assert "os.system" in _criticals(findings)[0]


_SHARED_OBJECT = "model/data/aotinductor/model/model.so"


@pytest.mark.parametrize("file_name", ["model.pt2", "model.pt", "model.bin"])
@pytest.mark.parametrize("archive_format", [None, b"PT2", b"pt2\n"])
def test_compiled_code_in_any_zip_torch_reads_is_a_coverage_shortfall(
    tmp_path: Path, file_name: str, archive_format: bytes | None
) -> None:
    members = {_SHARED_OBJECT: b"\x7fELF" + bytes(64)}
    if archive_format is not None:
        members["model/archive_format"] = archive_format
    (tmp_path / file_name).write_bytes(_zip(members))

    findings, _ = _scan(tmp_path)

    assert findings == [
        (
            "LOW",
            f"pt2 archive holds code compiled for another runtime ({_SHARED_OBJECT}); not scanned",
        )
    ]
    assert _gate(tmp_path) is GateOutcome.INDETERMINATE


def test_a_payload_config_of_a_model_named_below_models_is_read(tmp_path: Path) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                "model/models/sub/m.json": b'{"graph_module": {}}',
                f"{_WEIGHTS}sub/m_weights_config.json": _config({"weight_1": True}),
                f"{_WEIGHTS}weight_1": _SYSTEM,
                f"{_WEIGHTS}model_weights_config.json": _config(
                    {"weight_0": False, "weight_1": False}
                ),
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
    assert "os.system" in _criticals(findings)[0]


def test_a_payload_named_by_an_absolute_path_is_read_where_torch_reads_it(
    tmp_path: Path,
) -> None:
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                f"{_WEIGHTS}model_weights_config.json": _config(
                    {"weight_0": False, "/w.json": True}
                ),
                "model//w.json": _SYSTEM,
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
    assert "os.system" in _criticals(findings)[0]


@pytest.mark.parametrize("member", [f"{_WEIGHTS}unlisted_0", f"{_CONSTANTS}tensor_0"])
def test_a_payload_no_config_lists_is_read(tmp_path: Path, member: str) -> None:
    (tmp_path / "model.pt2").write_bytes(_archive({member: _SYSTEM}))

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
    assert "os.system" in _criticals(findings)[0]


@pytest.mark.parametrize("file_name", ["model.pt2", "model.pt"])
def test_code_for_another_runtime_is_never_read_as_a_pickle(tmp_path: Path, file_name: str) -> None:
    (tmp_path / file_name).write_bytes(
        _archive({_SHARED_OBJECT: _SYSTEM, "model/data/executorch/model.pte": _SYSTEM})
    )

    findings, _ = _scan(tmp_path)

    assert findings == [
        (
            "LOW",
            f"pt2 archive holds code compiled for another runtime ({_SHARED_OBJECT}); not scanned",
        )
    ]


@pytest.mark.parametrize("prefix", ["opaque_obj_", "custom_obj_"])
@pytest.mark.parametrize("path_name", ["{}x/w", "{}0/w", "{}/w"])
def test_an_object_torch_loads_by_its_path_name_is_read_behind_a_slash(
    tmp_path: Path, prefix: str, path_name: str
) -> None:
    name = path_name.format(prefix)
    (tmp_path / "model.pt2").write_bytes(
        _archive(
            {
                f"{_CONSTANTS}model_constants_config.json": _config({name: False}),
                f"{_CONSTANTS}{name}": _SYSTEM,
            }
        )
    )

    findings, _ = _scan(tmp_path)

    assert len(_criticals(findings)) == 1
