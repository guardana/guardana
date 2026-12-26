"""Guards for the observation channel — what a scan *saw*, apart from what it found.

Rules produce findings, which is a record of problems, not a record of components.
An evidence pack, a run-to-run diff, and a fleet dashboard all need the second
thing, and none of them should have to re-walk the tree to get it.

Two properties make it trustworthy, and both are pinned here: the inventory does
not depend on which rules are enabled (or the act of excluding a rule would
quietly shrink the component list), and a component the scan could not read is
still listed — marked unread rather than omitted.
"""

import io
import os
import sys
from pathlib import Path

import pytest
from guardana.core import inventory
from guardana.core.formats import archive_members
from guardana.core.inventory import observe
from guardana.core.observation import Observation, ObservationKind
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.profile.model import Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import relativize_findings
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget, EndpointTarget
from guardana.core.testing import ScriptedTransport

needs_unix_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs file modes a non-root user cannot read past",
)


def _repo(tmp_path: Path) -> Path:
    (tmp_path / "model.gguf").write_bytes(b"GGUF" + b"\x00" * 16)
    (tmp_path / "weights.safetensors").write_bytes(b"\x08\x00\x00\x00\x00\x00\x00\x00{}")
    (tmp_path / "requirements.txt").write_text("torch==2.6.0\n", encoding="utf-8")
    (tmp_path / "train.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("hello\n", encoding="utf-8")
    return tmp_path


def _kinds(observations: tuple[Observation, ...]) -> dict[str, set[str]]:
    grouped: dict[str, set[str]] = {}
    for item in observations:
        grouped.setdefault(item.kind, set()).add(item.name)
    return grouped


def test_models_and_manifests_are_observed(tmp_path: Path) -> None:
    grouped = _kinds(observe(ArtifactTarget(_repo(tmp_path))))
    assert grouped[ObservationKind.MODEL] == {"model.gguf", "weights.safetensors"}
    assert grouped[ObservationKind.DEPENDENCY_MANIFEST] == {"requirements.txt"}


def test_unremarkable_files_are_not_inventory(tmp_path: Path) -> None:
    # An inventory of every file is not an inventory. Source and prose are read by
    # rules; they are not components a reviewer asks about.
    names = {item.name for item in observe(ArtifactTarget(_repo(tmp_path)))}
    assert "notes.md" not in names
    assert "train.py" not in names


def test_a_model_carries_its_format_and_size(tmp_path: Path) -> None:
    gguf = next(
        item for item in observe(ArtifactTarget(_repo(tmp_path))) if item.name == "model.gguf"
    )
    assert gguf.attributes["format"] == "gguf"
    assert int(gguf.attributes["size_bytes"]) == 20


def test_numpy_array_files_are_models_since_they_can_hold_a_pickle(tmp_path: Path) -> None:
    (tmp_path / "weights.npy").write_bytes(b"\x93NUMPY\x01\x00")
    (tmp_path / "bundle.npz").write_bytes(b"PK\x05\x06" + bytes(18))

    formats = {
        item.name: item.attributes["format"]
        for item in observe(ArtifactTarget(tmp_path))
        if item.kind is ObservationKind.MODEL
    }

    assert formats == {"weights.npy": "numpy", "bundle.npz": "numpy-zip"}


def test_a_model_named_by_more_than_its_last_suffix_is_listed_by_its_whole_name(
    tmp_path: Path,
) -> None:
    for name in ("m.pth.tar", "m.pt.gz", "m.pth.gz", "m.joblib.lz4", "m.pkl.gz", "model.tar.gz"):
        (tmp_path / name).write_bytes(b"\x00")
    for name in ("release.tar.gz", "flax_model.msgpack", "variables.index", "notes.p"):
        (tmp_path / name).write_bytes(b"\x00")

    formats = {
        item.name: item.attributes["format"]
        for item in observe(ArtifactTarget(tmp_path))
        if item.kind is ObservationKind.MODEL
    }

    assert formats == {
        "m.pth.tar": "pytorch",
        "m.pt.gz": "compressed-pytorch",
        "m.pth.gz": "compressed-pytorch",
        "m.joblib.lz4": "compressed-pickle",
        "m.pkl.gz": "compressed-pickle",
        "model.tar.gz": "sagemaker-model",
    }


def test_an_unreadable_component_is_listed_as_unread_not_dropped(tmp_path: Path) -> None:
    # Omitting it would silently shrink the inventory — the same class of lie as a
    # check that could not run reporting clean. `stat()` is not the test: it
    # succeeds on a file whose contents cannot be opened, which would let an
    # unreadable component sit in the report wearing a size, looking examined.
    root = _repo(tmp_path)
    unreadable = root / "locked.onnx"
    unreadable.write_bytes(b"\x08\x01")
    unreadable.chmod(0o000)
    try:
        found = next(item for item in observe(ArtifactTarget(root)) if item.name == "locked.onnx")
        assert found.attributes.get("read") == "failed"
        assert "size_bytes" not in found.attributes
    finally:
        unreadable.chmod(0o644)


_NAMES_A_MODEL_IS_FOUND_UNDER_BY_LOOKING_INSIDE = (
    "weights.bin",
    "clf.sav",
    "clf.p",
    "spm.model",
    "clf.dat",
    "weights",
    "WEIGHTS.BIN",
    ".pkl",
    "weights.",
    "net.hdf",
    "net.weights",
    "net.tf",
    "export.zip",
    "export.tar",
    "export.tar.gz",
    "export.tgz",
    "export.tar.bz2",
    "export.txz",
)


@needs_unix_modes
@pytest.mark.parametrize("name", _NAMES_A_MODEL_IS_FOUND_UNDER_BY_LOOKING_INSIDE)
def test_a_file_that_may_hold_a_model_and_cannot_be_opened_is_listed_as_unknown(
    tmp_path: Path, name: str
) -> None:
    path = tmp_path / name
    path.write_bytes(b"text\n")
    assert observe(ArtifactTarget(tmp_path)) == ()

    path.chmod(0)
    try:
        (found,) = observe(ArtifactTarget(tmp_path))
    finally:
        path.chmod(0o600)

    assert (found.kind, found.ref) == (ObservationKind.MODEL, str(path))
    assert found.attributes == {"format": "unknown", "read": "failed"}


@needs_unix_modes
def test_a_file_whose_name_says_what_it_is_keeps_that_format_when_it_cannot_be_opened(
    tmp_path: Path,
) -> None:
    named = {"model.pt": "pytorch", "model.gguf": "gguf", "model.pkl.gz": "compressed-pickle"}
    for name in (*named, "notes.txt", "setup.cfg", "photo.png"):
        path = tmp_path / name
        path.write_bytes(b"text\n")
        path.chmod(0)

    listed = {item.name: item.attributes["format"] for item in observe(ArtifactTarget(tmp_path))}

    assert listed == named


@needs_unix_modes
def test_a_file_in_a_directory_that_may_be_listed_and_not_entered_is_listed_as_unknown(
    tmp_path: Path,
) -> None:
    shut = tmp_path / "shut"
    shut.mkdir()
    for name in ("weights.bin", "export.zip"):
        (shut / name).write_bytes(b"text\n")
    shut.chmod(0o600)
    try:
        listed = observe(ArtifactTarget(tmp_path), [shut / "weights.bin", shut / "export.zip"])
    finally:
        shut.chmod(0o700)

    assert [item.attributes["format"] for item in listed] == ["unknown", "unknown"]


@needs_unix_modes
def test_a_dependency_manifest_stays_one_when_it_cannot_be_opened(tmp_path: Path) -> None:
    """`Pipfile` has no suffix, as a model may, and its name still says what it is."""
    path = tmp_path / "Pipfile"
    path.write_text("[packages]\n", encoding="utf-8")
    path.chmod(0)
    try:
        (closed,) = observe(ArtifactTarget(tmp_path))
    finally:
        path.chmod(0o600)
    path.write_bytes(b"\x80\x04N.")
    (pickled,) = observe(ArtifactTarget(tmp_path))

    assert closed.kind is ObservationKind.DEPENDENCY_MANIFEST
    assert closed.attributes == {"read": "failed"}
    assert (pickled.kind, pickled.attributes["format"]) == (ObservationKind.MODEL, "pickle")


@pytest.mark.parametrize("name", ["weights.bin", "weights", "net.tf", "export.zip", "export.tgz"])
def test_a_file_that_goes_away_before_it_is_opened_is_listed_as_unknown(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(inventory, "may_be_a_file", lambda _path: True)

    (found,) = observe(ArtifactTarget(tmp_path), [tmp_path / name])

    assert found.attributes == {"format": "unknown", "read": "failed"}


@pytest.mark.parametrize("name", ["weights.bin", "weights", "net.tf", "export.zip", "export.tgz"])
def test_a_file_that_opens_and_cannot_be_read_is_listed_as_unknown(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A handle opened for writing refuses a read with the error a failing disk gives."""
    path = tmp_path / name
    path.write_bytes(b"text\n")
    monkeypatch.setattr(Path, "open", lambda self, _mode: io.FileIO(self, "a"))
    monkeypatch.setattr(archive_members, "open_regular_raw", lambda path: io.FileIO(path, "a"))

    (found,) = observe(ArtifactTarget(tmp_path), [path])

    assert found.attributes["format"] == "unknown"


@pytest.mark.skipif(sys.platform == "win32", reason="needs a FIFO and links")
@pytest.mark.parametrize("name", ["weights.bin", "weights", "export.zip"])
def test_an_entry_that_leads_to_no_file_is_not_listed(tmp_path: Path, name: str) -> None:
    fifo, dangling, loop, folder = (tmp_path / n / name for n in ("fifo", "gone", "loop", "dir"))
    for path in (fifo, dangling, loop, folder):
        path.parent.mkdir()
    os.mkfifo(fifo)
    dangling.symlink_to(tmp_path / "nowhere")
    loop.symlink_to(loop)
    folder.mkdir()

    assert observe(ArtifactTarget(tmp_path), [fifo, dangling, loop, folder]) == ()


def test_observation_refs_are_relativized_with_the_findings(tmp_path: Path) -> None:
    # One report must not mix repo-relative finding paths with absolute component
    # paths: the run-to-run diff this channel exists for would call every
    # component changed as soon as the checkout moved, and an uploaded report
    # would leak the checkout path the findings were scrubbed of.
    root = _repo(tmp_path)
    result = Runner(
        registry=Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile=Profile(name="t", policy=Policy()),
    ).run(ArtifactTarget(root))
    relativized = relativize_findings(result, root)
    refs = {item.ref for item in relativized.observations}
    assert "model.gguf" in refs
    assert not any(ref.startswith("/") for ref in refs)


def test_the_inventory_is_deterministic(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    first = observe(ArtifactTarget(root))
    second = observe(ArtifactTarget(root))
    assert [item.ref for item in first] == [item.ref for item in second]


def test_excluded_paths_are_not_observed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "vendor").mkdir()
    (root / "vendor" / "other.gguf").write_bytes(b"GGUF")
    names = {item.name for item in observe(ArtifactTarget(root, excludes=("vendor",)))}
    assert "other.gguf" not in names
    assert "model.gguf" in names


def test_an_endpoint_observes_the_model_under_test() -> None:
    target = EndpointTarget("http://x", "llama-3", transport=ScriptedTransport("ok"))
    observations = observe(target)
    assert [item.kind for item in observations] == [ObservationKind.MODEL]
    assert observations[0].name == "llama-3"


def test_the_runner_attaches_observations_to_the_result(tmp_path: Path) -> None:
    result = Runner(
        registry=Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile=Profile(name="t", policy=Policy()),
    ).run(ArtifactTarget(_repo(tmp_path)))
    assert {item.name for item in result.observations} >= {"model.gguf", "requirements.txt"}


def test_the_inventory_does_not_depend_on_which_rules_run(tmp_path: Path) -> None:
    # If disabling a rule shrank the component list, an evidence pack built from a
    # narrowed profile would quietly under-report what is deployed.
    root = _repo(tmp_path)
    everything = Runner(
        registry=Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile=Profile(name="t", policy=Policy()),
    ).run(ArtifactTarget(root))
    nothing = Runner(
        registry=Registry.discover(PluginTrust(mode=PluginMode.BUILTINS)),
        profile=Profile(name="t", policy=Policy(exclude=("*",))),
    ).run(ArtifactTarget(root))
    assert nothing.rules_run_count == 0
    assert {i.ref for i in nothing.observations} == {i.ref for i in everything.observations}


def _model_formats(root: Path) -> dict[str, str]:
    return {
        item.name: item.attributes["format"]
        for item in observe(ArtifactTarget(root))
        if item.kind is ObservationKind.MODEL
    }


def test_an_hdf5_file_under_a_shared_name_is_a_model(tmp_path: Path) -> None:
    names = (
        "model.bin",
        "model.hdf",
        "model.weights",
        "model.tf",
        "x.model",
        "model.sav",
        "weights.p",
        "data.dat",
    )
    for name in names:
        (tmp_path / name).write_bytes(b"\x89HDF\r\n\x1a\n" + bytes(16))
    (tmp_path / "main.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
    (tmp_path / "data.hdf").write_bytes(b"\x0e\x03\x13\x01" + bytes(16))

    assert _model_formats(tmp_path) == dict.fromkeys(names, "keras-hdf5")


def test_a_gguf_under_a_name_judged_by_content_is_a_model(tmp_path: Path) -> None:
    names = ("model.dat", "llm.model", "weights.sav", "weights.p", "sha256-0123abcd")
    for name in names:
        (tmp_path / name).write_bytes(b"GGUF" + bytes(16))
    (tmp_path / "notes.dat").write_bytes(b"GGU" + bytes(16))
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")

    assert _model_formats(tmp_path) == dict.fromkeys(names, "gguf")


def test_a_config_json_is_a_model_only_inside_a_keras_model_directory(tmp_path: Path) -> None:
    model = tmp_path / "my_model"
    model.mkdir()
    (model / "config.json").write_text("{}", encoding="utf-8")
    (model / "metadata.json").write_text("{}", encoding="utf-8")
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    (tmp_path / "tokenizer.json").write_text("{}", encoding="utf-8")

    observed = {
        item.ref: item.attributes["format"]
        for item in observe(ArtifactTarget(tmp_path))
        if item.kind is ObservationKind.MODEL
    }

    assert observed == {str(model / "config.json"): "keras-directory"}


def test_a_config_json_beside_npz_weights_is_a_keras_model_directory(tmp_path: Path) -> None:
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    (tmp_path / "model.weights.npz").write_bytes(b"PK\x05\x06" + bytes(18))

    assert _model_formats(tmp_path) == {
        "config.json": "keras-directory",
        "model.weights.npz": "numpy-zip",
    }


def test_an_hdf5_file_behind_a_userblock_is_a_model(tmp_path: Path) -> None:
    (tmp_path / "near.bin").write_bytes(bytes(1024) + b"\x89HDF\r\n\x1a\n" + bytes(16))
    with (tmp_path / "far.weights").open("wb") as handle:
        handle.seek(32 * 1024 * 1024)
        handle.write(b"\x89HDF\r\n\x1a\n" + bytes(16))
    for name in ("far_model", "far.sav", "far.dat"):
        with (tmp_path / name).open("wb") as handle:
            handle.seek(128 * 1024)
            handle.write(b"\x89HDF\r\n\x1a\n" + bytes(16))
    (tmp_path / "odd.bin").write_bytes(bytes(1000) + b"\x89HDF\r\n\x1a\n" + bytes(16))

    assert _model_formats(tmp_path) == dict.fromkeys(
        ("near.bin", "far.weights", "far_model", "far.sav", "far.dat"), "keras-hdf5"
    )


def test_a_keras_model_directory_is_recognised_whatever_the_case_of_its_names(
    tmp_path: Path,
) -> None:
    (tmp_path / "Config.json").write_text("{}", encoding="utf-8")
    (tmp_path / "METADATA.JSON").write_text("{}", encoding="utf-8")

    assert _model_formats(tmp_path) == {"Config.json": "keras-directory"}


def test_a_tensorflow_savedmodel_graph_is_listed_by_its_exact_name(tmp_path: Path) -> None:
    (tmp_path / "binary").mkdir()
    (tmp_path / "binary" / "saved_model.pb").write_bytes(b"\x08\x01")
    (tmp_path / "text").mkdir()
    (tmp_path / "text" / "saved_model.pbtxt").write_text("meta_graphs {}\n")
    (tmp_path / "graph.pb").write_bytes(b"\x08\x01")
    (tmp_path / "label_map.pbtxt").write_text("item {}\n")

    formats = {
        item.name: item.attributes["format"]
        for item in observe(ArtifactTarget(tmp_path))
        if item.kind is ObservationKind.MODEL
    }

    assert formats == {
        "saved_model.pb": "tensorflow-savedmodel",
        "saved_model.pbtxt": "tensorflow-savedmodel",
    }


def test_a_pickle_under_a_name_a_loader_opens_is_a_model(tmp_path: Path) -> None:
    for name in ("model.th", "clf.pkl3", "model.mdl"):
        (tmp_path / name).write_bytes(b"\x00")
    for name in ("model.pkl.gzip", "model.ckpt.gz", "arr.npy.gz"):
        (tmp_path / name).write_bytes(b"\x1f\x8b")
    for name in ("model.dat", "model"):
        (tmp_path / name).write_bytes(b"\x80\x04\x95" + bytes(16))
    (tmp_path / "my_model").write_bytes(bytes(1024) + b"\x89HDF\r\n\x1a\n" + bytes(16))

    assert _model_formats(tmp_path) == {
        "model.th": "pytorch",
        "clf.pkl3": "pickle",
        "model.mdl": "pickle",
        "model.pkl.gzip": "compressed-pickle",
        "model.ckpt.gz": "compressed-pytorch",
        "arr.npy.gz": "compressed-numpy",
        "model.dat": "pickle",
        "model": "pickle",
        "my_model": "keras-hdf5",
    }


def test_a_model_is_listed_whatever_dots_surround_its_name(tmp_path: Path) -> None:
    for name in ("..pkl", "..onnx", "weights.", "model.pkl."):
        (tmp_path / name).write_bytes(b"\x80\x04cposix\nsystem\nX\x02\x00\x00\x00id\x85R.")

    observed = observe(ArtifactTarget(tmp_path))

    assert [(o.kind, o.name) for o in observed] == [
        (ObservationKind.MODEL, name) for name in ("..onnx", "..pkl", "model.pkl.", "weights.")
    ]


def test_a_data_file_under_a_name_that_says_nothing_is_not_a_model(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "table.dat").write_bytes(bytes(range(256)))
    (tmp_path / "values.dat.gz").write_bytes(b"\x1f\x8b" + bytes(16))
    (tmp_path / "offset.dat").write_bytes(bytes(1000) + b"\x89HDF\r\n\x1a\n" + bytes(16))

    assert _model_formats(tmp_path) == {}


def test_a_pickle_with_no_header_is_a_model_when_it_imports_a_callable(tmp_path: Path) -> None:
    system = b"cos\nsystem\n(S'id'\ntR."
    (tmp_path / "model.sav").write_bytes(system)
    (tmp_path / "model").write_bytes(b"(dp0\nVw\np1\nI1\ns.")
    (tmp_path / "late.dat").write_bytes(b"(V" + b"a" * 1000 + b"\np0\n0" + system)
    (tmp_path / "past.dat").write_bytes(b"(V" + b"a" * 70_000 + b"\np0\n0" + system)

    assert _model_formats(tmp_path) == {"model.sav": "pickle", "late.dat": "pickle"}
