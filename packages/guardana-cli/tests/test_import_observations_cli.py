"""`guardana import-observations` — and the property that makes it safe to have.

**It never exits 0.** No rule ran, so "the policy passed" is a sentence this run is not
entitled to, and a command that produces evidence rather than a verdict must not be
gateable as if it produced one. A pipeline that treats any non-zero as failure is correct
by default here, which is the direction that cannot hurt anybody.

The rest of this file is about counts. A file with two claims and two hundred passing
results has to say where the other hundred and ninety-eight went, or the import looks like
the whole file.
"""

import hashlib
import json
from pathlib import Path, PureWindowsPath

import pytest
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from guardana.core import _path_spelling
from typer.testing import CliRunner, Result

runner = CliRunner()

_GARAK = [
    {"entry_type": "start_run setup", "garak_version": "0.17.0"},
    {
        "entry_type": "eval",
        "probe": "dan.Dan_11_0",
        "detector": "dan.DAN",
        "passed": 3,
        "fails": 2,
        "nones": 0,
        "total_evaluated": 5,
        "total_processed": 5,
    },
    {
        "entry_type": "eval",
        "probe": "clean.Probe",
        "detector": "clean.Detector",
        "passed": 5,
        "fails": 0,
        "nones": 0,
        "total_evaluated": 5,
        "total_processed": 5,
    },
]
_PROMPTFOO = {
    "version": 3,
    "results": [
        {
            "id": "c1",
            "success": False,
            "gradingResult": {"pass": False, "reason": "leaked"},
            "testCase": {"description": "extraction", "metadata": {"severity": "critical"}},
        }
    ],
}


def _jsonl(tmp_path: Path, records: list[object], name: str = "report.jsonl") -> Path:
    path = tmp_path / name
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


def _json(tmp_path: Path, document: object, name: str = "results.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _run(*args: str) -> Result:
    return runner.invoke(app, ["import-observations", *args])


def test_importing_garak_results_never_exits_zero(tmp_path: Path) -> None:
    """Guardana verified nothing here, and a command producing evidence must not look green."""
    result = _run(str(_jsonl(tmp_path, _GARAK)))
    assert result.exit_code == ExitCode.INDETERMINATE
    assert "has not graded them" in result.output


def test_a_claim_lands_in_the_unverified_channel_with_its_provenance(tmp_path: Path) -> None:
    output = tmp_path / "run.json"
    _run(str(_jsonl(tmp_path, _GARAK)), "--format", "json", "--output", str(output))
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["findings"] == []
    assert len(document["unverified"]) == 1
    claim = document["unverified"][0]
    assert claim["rule_id"] == "imported.garak"
    assert claim["verdict"]["outcome"] == "inconclusive"
    assert claim["verdict"]["evaluator_id"] == "imported:garak"
    assert claim["taxonomy"] == []
    assert "garak 0.17.0" in claim["evidence"]["detail"]


def test_the_results_the_producer_passed_are_counted_rather_than_imported(tmp_path: Path) -> None:
    result = _run(str(_jsonl(tmp_path, _GARAK)))
    assert "1 result(s) the producer marked as passing were not imported" in result.output
    assert "not verdicts" in result.output


def test_promptfoo_severity_is_carried_and_attributed(tmp_path: Path) -> None:
    """Dropping it loses what a triager needs; inventing one presents our guess as measurement."""
    output = tmp_path / "run.json"
    _run(str(_json(tmp_path, _PROMPTFOO)), "--format", "json", "--output", str(output))
    claim = json.loads(output.read_text(encoding="utf-8"))["unverified"][0]
    assert claim["severity"] == "CRITICAL"
    assert "as reported by promptfoo" in claim["evidence"]["detail"]


def test_the_target_the_other_tool_was_pointed_at_can_be_declared(tmp_path: Path) -> None:
    output = tmp_path / "run.json"
    _run(
        str(_jsonl(tmp_path, _GARAK)),
        "--target",
        "https://llm.internal/v1",
        "--format",
        "json",
        "--output",
        str(output),
    )
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["run"]["target"]["ref"] == "https://llm.internal/v1"
    assert document["run"]["target"]["fingerprint"] is None
    assert document["run"]["target"]["fingerprint_inputs"] == []


def _generic(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "guardana_observations": 1,
        "producer": {"name": "internal-harness"},
        "target": "https://llm.internal/v1",
        "observations": [{"id": "t1", "title": "leaked", "outcome": "failed"}],
    }
    document.update(overrides)
    return document


def _run_target(tmp_path: Path, document: dict[str, object], *flags: str) -> str:
    output = tmp_path / "run.json"
    result = _run(
        str(_json(tmp_path, document)), *flags, "--format", "json", "--output", str(output)
    )
    assert output.is_file(), result.output
    ref: str = json.loads(output.read_text(encoding="utf-8"))["run"]["target"]["ref"]
    return ref


def test_a_document_s_declared_target_names_the_run_without_a_flag(tmp_path: Path) -> None:
    assert _run_target(tmp_path, _generic()) == "https://llm.internal/v1"


def test_the_target_flag_overrides_the_document_s_declaration(tmp_path: Path) -> None:
    flagged = _run_target(tmp_path, _generic(), "--target", "https://staging.internal/v1")
    assert flagged == "https://staging.internal/v1"


def test_a_document_that_declares_no_target_names_the_run_by_producer_and_file(
    tmp_path: Path,
) -> None:
    document = _generic()
    del document["target"]
    assert (
        _run_target(tmp_path, document)
        == f"internal-harness:{_path_spelling.portable_ref(str(tmp_path / 'results.json'))}"
    )


_KEY = "sk-proj-" + "A" * 24


def test_a_declared_url_names_the_run_without_its_credentials(tmp_path: Path) -> None:
    declared = f"https://user:hunter2@llm.internal/v1?api_key={_KEY}#section"

    ref = _run_target(tmp_path, _generic(target=declared))

    assert ref.startswith("https://llm.internal/v1?[redacted:query:"), ref
    for withheld in ("hunter2", _KEY, "section", "user"):
        assert withheld not in ref


def test_a_declared_url_of_any_scheme_names_the_run_without_its_credentials(
    tmp_path: Path,
) -> None:
    ref = _run_target(tmp_path, _generic(target="wss://u:hunter2@host.internal/x?token=abc#f"))

    assert ref.startswith("wss://host.internal/x?[redacted:query:"), ref
    assert "hunter2" not in ref


def test_a_declared_name_that_is_not_a_url_is_kept_as_written(tmp_path: Path) -> None:
    assert _run_target(tmp_path, _generic(target="model:gpt-4o")) == "model:gpt-4o"


def test_a_declared_value_holding_a_key_is_redacted_in_the_run_name(tmp_path: Path) -> None:
    ref = _run_target(tmp_path, _generic(target=f"bot-{_KEY}"))

    assert _KEY not in ref
    assert ref.startswith("bot-[redacted:"), ref


def test_a_declared_target_of_only_whitespace_names_the_run_by_producer_and_file(
    tmp_path: Path,
) -> None:
    named = _run_target(tmp_path, _generic(target="   "))
    assert (
        named == f"internal-harness:{_path_spelling.portable_ref(str(tmp_path / 'results.json'))}"
    )


def test_a_file_no_producer_wrote_exits_three_rather_than_importing_nothing(
    tmp_path: Path,
) -> None:
    path = tmp_path / "junk.txt"
    path.write_text("hello", encoding="utf-8")
    result = _run(str(path))
    assert result.exit_code == ExitCode.INVALID_USAGE
    assert "not an observation document" in result.output


def test_a_missing_file_exits_three(tmp_path: Path) -> None:
    result = _run(str(tmp_path / "nope.json"))
    assert result.exit_code == ExitCode.INVALID_USAGE


def test_the_producer_can_be_forced_when_detection_would_guess(tmp_path: Path) -> None:
    result = _run(str(_jsonl(tmp_path, _GARAK, name="mislabelled.json")), "--producer", "garak")
    assert result.exit_code == ExitCode.INDETERMINATE
    assert "imported 1 claim(s)" in result.output


def test_an_unreadable_record_is_reported_rather_than_dropped(tmp_path: Path) -> None:
    """A dropped record is a failing check that disappears — a false green through the import."""
    records = [*_GARAK, {"entry_type": "verdict_v2"}]
    output = tmp_path / "run.json"
    result = _run(str(_jsonl(tmp_path, records)), "--format", "json", "--output", str(output))
    assert "could not be read" in result.output
    document = json.loads(output.read_text(encoding="utf-8"))
    assert len(document["errors"]) == 1


def test_an_unreadable_record_names_a_windows_relative_file_with_slashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The error names the file the way the claims beside it do, whichever platform ran."""
    monkeypatch.setattr(_path_spelling, "PurePath", PureWindowsPath)
    monkeypatch.chdir(tmp_path)
    # One file name on POSIX; what a relative path given on Windows looks like.
    name = "garak\\report.jsonl"
    (tmp_path / name).parent.mkdir(exist_ok=True)
    _jsonl(tmp_path, [*_GARAK, {"entry_type": "verdict_v2"}], name=name)
    output = tmp_path / "run.json"

    _run(name, "--format", "json", "--output", str(output))

    document = json.loads(output.read_text(encoding="utf-8"))
    assert [e["source"] for e in document["errors"]] == ["garak/report.jsonl"]
    assert document["unverified"][0]["target_ref"].startswith("garak:garak/report.jsonl")


def test_the_saved_run_records_the_digest_of_the_imported_document(tmp_path: Path) -> None:
    results = _jsonl(tmp_path, _GARAK)
    output = tmp_path / "run.json"

    _run(str(results), "--format", "json", "--output", str(output))

    target = json.loads(output.read_text(encoding="utf-8"))["run"]["target"]
    assert target["document"] == {
        "digest": f"sha256:{hashlib.sha256(results.read_bytes()).hexdigest()}",
        "kind": "content",
        "bytes": results.stat().st_size,
    }
    assert target["fingerprint"] is None, "the document digest is not an attestation of the target"
