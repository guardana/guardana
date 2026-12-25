"""A model component the run observed and no rule read is a coverage shortfall, never clean.

Every case runs the built-in rules over a real tree through the runner, because the
question is what the run concludes, not what one rule returns.
"""

import io
import json
import os
import pickle
import struct
import sys
import zipfile
from collections.abc import Iterable
from pathlib import Path

import pytest
from _zip_entries import write_entry
from guardana.cli.main import app
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import Evidence, Finding, ScanResult, ShortfallKind
from guardana.core.rule import Rule, RuleContext, RuleMeta
from guardana.core.runner import Runner
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget, Capability, FileReader, Target, TargetKind
from guardana.core.taxonomy import OWASP_LLM03_2025
from guardana.core.testing import build_gguf, build_onnx
from guardana.rules import provide_rules
from typer.testing import CliRunner


class _Evil:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (os.system, ("echo pwned",))


def _torch_zip(payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        write_entry(archive, "archive/data.pkl", payload)
        write_entry(archive, "archive/version", "3")
    return buffer.getvalue()


def _keras(config: dict[str, object]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        write_entry(archive, "config.json", json.dumps(config))
    return buffer.getvalue()


def _scan(root: Path, profile: Profile | None = None) -> ScanResult:
    return Runner(
        Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile or Profile(name="t", policy=Policy()),
    ).run(ArtifactTarget(root))


def _unexamined(result: ScanResult) -> dict[str, str]:
    return {
        gap.name: gap.detail
        for gap in result.coverage_shortfall
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
    }


def test_a_tflite_model_beside_every_built_in_rule_is_a_shortfall(tmp_path: Path) -> None:
    """Whole-tree rules read every file for secrets; none of them reads TFLite."""
    (tmp_path / "model.tflite").write_bytes(b"\x1c\x00\x00\x00TFL3" + b"\x00" * 64)

    result = _scan(tmp_path)

    assert set(_unexamined(result)) == {"tflite"}
    assert "model.tflite" in _unexamined(result)["tflite"]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def test_a_malicious_pytorch_model_bin_is_found(tmp_path: Path) -> None:
    (tmp_path / "pytorch_model.bin").write_bytes(_torch_zip(pickle.dumps(_Evil())))

    result = _scan(tmp_path)

    assert [f.rule_id for f in result.findings] == ["guardana.supply_chain.pickle_opcode"]
    assert _unexamined(result) == {}


def test_a_clean_pytorch_model_bin_is_read_and_passes(tmp_path: Path) -> None:
    (tmp_path / "pytorch_model.bin").write_bytes(_torch_zip(pickle.dumps({"w": [1, 2]})))

    result = _scan(tmp_path)

    assert result.findings == ()
    assert _unexamined(result) == {}
    assert [o.attributes["format"] for o in result.observations] == ["pytorch"]


def test_a_protocol_zero_pickle_renamed_to_bin_is_found_without_a_signature(
    tmp_path: Path,
) -> None:
    (tmp_path / "weights.bin").write_bytes(pickle.dumps(_Evil(), protocol=0))

    result = _scan(tmp_path)

    assert [f.rule_id for f in result.findings] == ["guardana.supply_chain.pickle_opcode"]


def test_a_ggml_bin_no_rule_reads_is_a_shortfall(tmp_path: Path) -> None:
    (tmp_path / "ggml-model-q4_0.bin").write_bytes(b"tjgg" + b"\x00" * 64)

    assert set(_unexamined(_scan(tmp_path))) == {"ggml"}


def test_a_bin_that_is_no_model_is_neither_a_component_nor_a_finding(tmp_path: Path) -> None:
    (tmp_path / "firmware.bin").write_bytes(b"\x7fELF" + bytes(range(256)))

    result = _scan(tmp_path)

    assert result.observations == ()
    assert result.findings == ()
    assert result.coverage_shortfall == ()


_CONTENT_NAMES = [
    "model.bin",
    "sha256-0123abcd",
    "model.dat",
    "llm.model",
    "weights.sav",
    "weights.p",
]


@pytest.mark.parametrize(
    ("template", "gate"),
    [
        ("{{ messages }}", GateOutcome.PASS),
        ("{{ lipsum.__globals__['os'].popen('id') }}", GateOutcome.FAIL),
    ],
    ids=["clean", "gadget"],
)
@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_gguf_under_a_name_judged_by_content_is_read_and_judged(
    tmp_path: Path, name: str, template: str, gate: GateOutcome
) -> None:
    (tmp_path / name).write_bytes(build_gguf({"tokenizer.chat_template": template}))

    result = _scan(tmp_path)

    assert _unexamined(result) == {}
    assert gate_outcome(result, Policy()) is gate


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_template_stored_as_an_array_leaves_the_scan_undecided(tmp_path: Path, name: str) -> None:
    gadget = ("{{ lipsum.__globals__['os'].popen('id') }}",)
    (tmp_path / name).write_bytes(build_gguf({"tokenizer.chat_template": gadget}))

    result = _scan(tmp_path)

    assert list(_unexamined(result)) == [str(tmp_path / name)]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def _gguf_that_is_a_pickle(padding: int = 0) -> bytes:
    """A GGUF with a clean template whose bytes also unpickle into a call.

    `GGUF` opens a BINFLOAT and the `V` in the tensor count a UNICODE line that runs to the
    newline in the template, after which the pickle imports and calls a function; `padding`
    pushes that newline further in.
    """
    key = b"tokenizer.chat_template"
    template = b"{{ messages }}" + b" " * padding + b"\ncposix\nspawnv\n(S'x'\ntR."
    return (
        b"GGUF"
        + struct.pack("<I", 3)
        + bytes([0, ord("V"), 0, 0, 0, 0, 0, 0])
        + struct.pack("<Q", 1)
        + struct.pack("<Q", len(key))
        + key
        + struct.pack("<I", 8)
        + struct.pack("<Q", len(template))
        + template
    )


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_gguf_whose_bytes_are_also_a_pickle_still_fails(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(_gguf_that_is_a_pickle())

    result = _scan(tmp_path)

    assert gate_outcome(result, Policy()) is GateOutcome.FAIL
    assert {f.rule_id for f in result.findings} == {"guardana.supply_chain.pickle_opcode"}


_WITHOUT_THE_PICKLE_RULE = Profile(
    name="t", policy=Policy(exclude=("guardana.supply_chain.pickle_opcode",))
)


@pytest.mark.parametrize("padding", [0, 70_000], ids=["in its head", "past its head"])
@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_profile_without_the_pickle_rule_does_not_pass_a_gguf_that_is_also_a_pickle(
    tmp_path: Path, name: str, padding: int
) -> None:
    (tmp_path / name).write_bytes(_gguf_that_is_a_pickle(padding))

    result = _scan(tmp_path, _WITHOUT_THE_PICKLE_RULE)

    unexamined = _unexamined(result)
    assert list(unexamined) == ["pickle"]
    assert str(tmp_path / name) in unexamined["pickle"]
    assert gate_outcome(result, _WITHOUT_THE_PICKLE_RULE.policy) is GateOutcome.INDETERMINATE


_HDF5_SIGNATURE = b"\x89HDF\r\n\x1a\n"
_LAMBDA_LAYER = b'{"class_name": "Lambda", "config": {"function": ["4wEAAAAAAAAA", null, null]}}'
_NAMES_KERAS_READS_AS_HDF5 = ["model.bin", "llm.model", "sha256-0123abcd"]


def _gguf_that_is_also_hdf5(template: str, body: bytes) -> bytes:
    """A GGUF the HDF5 library also opens: its signature and `body` follow a userblock."""
    gguf = build_gguf({"tokenizer.chat_template": template})
    return gguf.ljust(512, b"\x00") + _HDF5_SIGNATURE + bytes(64) + body


@pytest.mark.parametrize(
    ("body", "rules"),
    [
        (b'{"class_name": "Dense"}', {"guardana.supply_chain.chat_template"}),
        (
            _LAMBDA_LAYER,
            {"guardana.supply_chain.chat_template", "guardana.supply_chain.keras_lambda"},
        ),
    ],
    ids=["clean HDF5", "HDF5 with a Lambda"],
)
@pytest.mark.parametrize("name", _NAMES_KERAS_READS_AS_HDF5)
def test_a_gguf_that_is_also_hdf5_is_judged_as_both(
    tmp_path: Path, name: str, body: bytes, rules: set[str]
) -> None:
    gadget = "{{ lipsum.__globals__['os'].popen('id') }}"
    (tmp_path / name).write_bytes(_gguf_that_is_also_hdf5(gadget, body))

    result = _scan(tmp_path)

    assert {f.rule_id for f in result.findings} == rules
    assert gate_outcome(result, Policy()) is GateOutcome.FAIL


_WITHOUT_THE_KERAS_RULE = Profile(
    name="t", policy=Policy(exclude=("guardana.supply_chain.keras_lambda",))
)


@pytest.mark.parametrize("name", _NAMES_KERAS_READS_AS_HDF5)
def test_a_profile_without_the_keras_rule_does_not_pass_a_gguf_that_is_also_hdf5(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(_gguf_that_is_also_hdf5("{{ messages }}", _LAMBDA_LAYER))

    result = _scan(tmp_path, _WITHOUT_THE_KERAS_RULE)

    unexamined = _unexamined(result)
    assert list(unexamined) == ["keras-hdf5"]
    assert str(tmp_path / name) in unexamined["keras-hdf5"]
    assert gate_outcome(result, _WITHOUT_THE_KERAS_RULE.policy) is GateOutcome.INDETERMINATE


def test_a_profile_that_leaves_out_the_pickle_rule_does_not_pass_over_a_pickle(
    tmp_path: Path,
) -> None:
    (tmp_path / "model.pkl").write_bytes(pickle.dumps({"w": 1}))
    narrowed = Profile(
        name="narrowed", policy=Policy(exclude=("guardana.supply_chain.pickle_opcode",))
    )

    result = _scan(tmp_path, narrowed)

    assert set(_unexamined(result)) == {"pickle"}
    assert gate_outcome(result, narrowed.policy) is GateOutcome.INDETERMINATE


def test_every_model_suffix_a_built_in_rule_reads_leaves_no_shortfall(tmp_path: Path) -> None:
    """The negative: a component some rule read is not reported as unread."""
    (tmp_path / "model.pkl").write_bytes(pickle.dumps({"w": 1}))
    (tmp_path / "model.dill").write_bytes(pickle.dumps({"w": 1}))
    (tmp_path / "model.keras").write_bytes(_keras({"class_name": "Sequential", "config": {}}))
    (tmp_path / "model.onnx").write_bytes(build_onnx(nodes=(("Conv", ""),)))
    (tmp_path / "weights.bin").write_bytes(b"\x89HDF\r\n\x1a\n" + bytes(64))
    model = tmp_path / "my_model"
    model.mkdir()
    (model / "config.json").write_text('{"class_name": "Sequential"}', encoding="utf-8")
    (model / "metadata.json").write_text("{}", encoding="utf-8")

    result = _scan(tmp_path)

    assert _unexamined(result) == {}
    assert {"keras-hdf5", "keras-directory"} <= {
        o.attributes["format"] for o in result.observations
    }


def test_a_model_a_rule_could_not_read_is_named_by_its_file(tmp_path: Path) -> None:
    """Named once, by the rule that tried: the format-level pass does not repeat it."""
    (tmp_path / "model.keras").write_bytes(b"not a zip")
    (tmp_path / "model.onnx").write_bytes(b"\xff" * 11)
    (tmp_path / "model.pkl").write_bytes(pickle.dumps({"w": 1}))

    result = _scan(tmp_path)

    unread = _unexamined(result)
    assert set(unread) == {str(tmp_path / "model.keras"), str(tmp_path / "model.onnx")}
    assert unread[str(tmp_path / "model.keras")].startswith(
        "guardana.supply_chain.keras_lambda could not read it: "
    )
    assert unread[str(tmp_path / "model.onnx")].startswith(
        "guardana.supply_chain.onnx_graph could not read it: "
    )
    assert sorted(f.target_ref for f in result.unverified) == sorted(unread)
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def test_a_scan_under_the_ci_preset_of_an_unreadable_model_is_indeterminate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "model.safetensors").write_bytes(b"\x01\x00")
    monkeypatch.chdir(tmp_path)

    outcome = CliRunner().invoke(
        app,
        ["scan", str(tmp_path), "--preset", "ci", "--format", "json", "--output", "run.json"],
    )

    assert outcome.exit_code == 2, outcome.output
    saved = json.loads((tmp_path / "run.json").read_text())
    assert saved["run"]["coverage"]["shortfall"] == [
        {
            "kind": "unexamined_component",
            "name": "models/model.safetensors",
            "detail": (
                f"{rule_id} could not read it: "
                "file is shorter than the safetensors header length prefix"
            ),
        }
        for rule_id in ("guardana.supply_chain.model_format", "guardana.prompt.hidden_instructions")
    ]


def test_a_scan_under_the_ci_preset_of_a_readable_model_passes(tmp_path: Path) -> None:
    header = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    (tmp_path / "model.safetensors").write_bytes(
        len(header).to_bytes(8, "little") + header + b"\x00" * 4
    )

    outcome = CliRunner().invoke(app, ["scan", str(tmp_path), "--preset", "ci"])

    assert outcome.exit_code == 0, outcome.output


class _TfliteChecker(Rule):
    """A third party's rule that reads TFLite and never calls `ctx.examined`."""

    meta = RuleMeta(
        id="acme.tflite_check",
        title="TFLite custom op",
        severity=Severity.HIGH,
        target_kind=TargetKind.ARTIFACT,
        taxonomy=(OWASP_LLM03_2025,),
        required_capabilities=frozenset({Capability.READ_FILES}),
    )

    def run(self, target: Target, ctx: RuleContext) -> Iterable[Finding]:
        if not isinstance(target, FileReader):
            return
        for path in target.iter_files((".tflite",)):
            yield Finding(
                self.meta.id,
                Severity.HIGH,
                "custom op",
                self.meta.taxonomy,
                str(path),
                Evidence(summary="declares a custom op"),
            )


def test_a_file_a_rule_reported_on_counts_as_examined_without_the_call(tmp_path: Path) -> None:
    (tmp_path / "model.tflite").write_bytes(b"TFL3")
    registry = Registry()
    for rule in (*provide_rules(), _TfliteChecker()):
        registry.register_rule(rule)

    result = Runner(registry, Profile(name="t", policy=Policy())).run(ArtifactTarget(tmp_path))

    assert _unexamined(result) == {}
    assert [f.rule_id for f in result.findings] == ["acme.tflite_check"]


_ARTIFACT_RULES = sorted(
    rule.meta.id for rule in provide_rules() if rule.meta.target_kind is TargetKind.ARTIFACT
)
_SECRETS = "guardana.supply_chain.hardcoded_secret"
_MAY_HOLD_A_MODEL = (
    *(".env", ".env.bin", ".env.p", ".env.sav", ".env.weights", ".env.zip"),
    *("weights", "weights.bin", "clf.dat", "spm.model", "net.hdf", "net.tf", "export.tar.gz"),
)


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)
@pytest.mark.parametrize("beside", [(), (_SECRETS,)], ids=["alone", "beside the secret scan"])
@pytest.mark.parametrize("rule_id", _ARTIFACT_RULES)
def test_a_file_nobody_could_open_is_a_shortfall_whichever_rule_reports_on_it(
    tmp_path: Path, rule_id: str, beside: tuple[str, ...]
) -> None:
    """The secret scan reports a file it could not open and counts it as no gap of its own."""
    for name in _MAY_HOLD_A_MODEL:
        (tmp_path / name).write_text("Nothing to report.\n", encoding="utf-8")
        (tmp_path / name).chmod(0)

    chosen = Policy(include=(rule_id, *beside))

    gaps = _unexamined(_scan(tmp_path, Profile(name="t", policy=chosen)))

    by_the_rule = {Path(name).name for name in gaps if name != "unknown"}
    left = len(_MAY_HOLD_A_MODEL) - len(by_the_rule)
    assert by_the_rule <= set(_MAY_HOLD_A_MODEL)
    assert gaps.get("unknown", "0 file(s)").startswith(f"{left} file(s)")


def _legacy_torch(payload: object) -> bytes:
    """The legacy `torch.save` layout: magic, protocol, sys info, the object, then data."""
    return (
        pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2)
        + pickle.dumps(1001, protocol=2)
        + pickle.dumps({"little_endian": True}, protocol=2)
        + pickle.dumps(payload, protocol=2)
        + pickle.dumps(["0"], protocol=2)
        + (16).to_bytes(8, "little")
        + b"\x00" * 64
    )


def test_a_payload_in_the_fourth_pickle_of_a_legacy_torch_file_is_found(tmp_path: Path) -> None:
    for name in ("model.pt", "pytorch_model.bin"):
        root = tmp_path / name.replace(".", "_")
        root.mkdir()
        (root / name).write_bytes(_legacy_torch(_Evil()))

        result = _scan(root)

        assert [f.rule_id for f in result.findings] == ["guardana.supply_chain.pickle_opcode"]


def test_a_clean_legacy_torch_file_passes_with_its_trailing_data(tmp_path: Path) -> None:
    (tmp_path / "model.pt").write_bytes(_legacy_torch({"w": [1.0, 2.0]}))

    result = _scan(tmp_path)

    assert result.findings == ()
    assert result.unverified == ()


def test_random_bytes_in_a_bin_raise_nothing(tmp_path: Path) -> None:
    """A few random blobs in a thousand parse as an opcode stream; none may be reported."""
    import random  # noqa: PLC0415

    rng = random.Random(1)  # noqa: S311 — test data, not a secret
    for index in range(300):
        (tmp_path / f"blob{index}.bin").write_bytes(rng.randbytes(4096))

    result = _scan(tmp_path)

    assert result.findings == ()
    assert result.unverified == ()


def test_a_pmml_that_is_no_xml_is_not_read_and_not_clean(tmp_path: Path) -> None:
    (tmp_path / "model.pmml").write_bytes(pickle.dumps(_Evil()))

    result = _scan(tmp_path)

    assert set(_unexamined(result)) == {"pmml"}


def test_a_fifo_named_like_a_model_does_not_hang_the_scan(tmp_path: Path) -> None:
    import threading  # noqa: PLC0415

    os.mkfifo(tmp_path / "weights.bin")
    os.mkfifo(tmp_path / "model.pkl")
    done = threading.Event()

    def scan() -> None:
        _scan(tmp_path)
        done.set()

    threading.Thread(target=scan, daemon=True).start()

    assert done.wait(timeout=60), "the scan blocked on a FIFO"


def test_a_header_less_bin_with_one_junk_import_is_still_found(tmp_path: Path) -> None:
    """An unpickler runs `os.system` before it reaches the import it cannot resolve."""
    (tmp_path / "weights.bin").write_bytes(b"cos\nsystem\n(S'id'\ntR" + b"cx-y\nz\n.")

    result = _scan(tmp_path)

    assert "guardana.supply_chain.pickle_opcode" in {f.rule_id for f in result.findings}


def test_a_header_less_bin_that_hides_its_import_operands_is_not_silent(tmp_path: Path) -> None:
    payload = b"}\x94\x8c\x02os\x94\x8c\x06system\x94h\x01h\x02\x93(S'id'\ntR."
    (tmp_path / "weights.bin").write_bytes(payload)

    result = _scan(tmp_path)

    assert {f.rule_id for f in (*result.findings, *result.unverified)} == {
        "guardana.supply_chain.pickle_opcode"
    }


def test_a_7z_archive_named_bin_is_unscanned_rather_than_ignored(tmp_path: Path) -> None:
    (tmp_path / "weights.bin").write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64)

    result = _scan(tmp_path)

    assert [f.rule_id for f in result.unverified] == ["guardana.supply_chain.pickle_opcode"]


def test_a_legacy_storage_size_that_parses_as_an_opcode_is_data(tmp_path: Path) -> None:
    """A 403-element storage writes 0x93 first, which reads as STACK_GLOBAL with no operands."""
    honest = _legacy_torch({"w": [1.0]}).replace(
        (16).to_bytes(8, "little"), (403).to_bytes(8, "little")
    )
    (tmp_path / "model.pt").write_bytes(honest)

    result = _scan(tmp_path)

    assert result.findings == ()
    assert result.unverified == ()
