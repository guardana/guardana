import json
from dataclasses import replace
from urllib.parse import unquote, urlsplit

import pytest
from guardana.core.report import Evidence, Finding, ScanResult, split_ref
from guardana.core.severity import Severity
from guardana.core.target.scope import FileScope
from guardana.report import get_renderer


def _result(target_ref: str = "src/deser.py:2") -> ScanResult:
    finding = Finding(
        "guardana.sc.pickle",
        Severity.HIGH,
        "Dangerous opcode",
        (),
        target_ref,
        Evidence(summary="REDUCE"),
    )
    return ScanResult((finding,), ("r0",), ())


def test_sarif_is_valid_2_1_0_shape() -> None:
    doc = json.loads(get_renderer("sarif").render(_result()))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Guardana"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["ruleId"] == "guardana.sc.pickle"


def test_sarif_location_has_relative_uri_and_region_start_line() -> None:
    # F-A: GitHub code scanning attaches an alert via a repo-relative uri (no line
    # glued on) and an integer region.startLine — not "src/deser.py:2" in the uri.
    result = json.loads(get_renderer("sarif").render(_result()))["runs"][0]["results"][0]
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "src/deser.py"
    assert physical["region"]["startLine"] == 2


def test_sarif_emits_partial_fingerprints_and_rule_index() -> None:
    result = json.loads(get_renderer("sarif").render(_result()))["runs"][0]["results"][0]
    assert result["partialFingerprints"]  # non-empty — lets code scanning track alerts
    assert result["ruleIndex"] == 0


def test_sarif_driver_lists_the_rules() -> None:
    # An empty driver.rules[] makes code scanning drop every result.
    run = json.loads(get_renderer("sarif").render(_result()))["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert rules[0]["id"] == "guardana.sc.pickle"
    assert rules[0]["defaultConfiguration"]["level"] == "error"
    assert rules[0]["helpUri"]


def _uri(target_ref: str, *, listed: bool) -> str:
    result = _result(target_ref)
    if listed:
        result = replace(result, scope=FileScope(files=(split_ref(target_ref)[0],)))
    doc = json.loads(get_renderer("sarif").render(result))
    uri: str = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    return uri


@pytest.mark.parametrize(
    ("target_ref", "uri"),
    [
        ("src/a b.py:3", "src/a%20b.py"),
        ("src/a#b.py:7", "src/a%23b.py"),
        ("models/100%.pkl", "models/100%25.pkl"),
        ("models/a%20b.pkl", "models/a%2520b.pkl"),
        ("src/what?.py:1", "src/what%3F.py"),
        ("modèle/ünïcode.pkl", "mod%C3%A8le/%C3%BCn%C3%AFcode.pkl"),
        ("weights:v2.pkl", "weights%3Av2.pkl"),
        ("/abs/dir with space/model.pkl", "/abs/dir%20with%20space/model.pkl"),
    ],
    ids=["space", "hash", "percent", "escape", "question mark", "non-ascii", "colon", "absolute"],
)
def test_sarif_percent_encodes_a_listed_file_path_segment_by_segment(
    target_ref: str, uri: str
) -> None:
    written = urlsplit(_uri(target_ref, listed=True))
    assert _uri(target_ref, listed=True) == uri
    assert (written.scheme, written.query, written.fragment) == ("", "", "")
    assert unquote(written.path) == split_ref(target_ref)[0]


@pytest.mark.parametrize(
    "target_ref",
    [
        "http://127.0.0.1:8000/v1#llama 3",
        "mcp+stdio://python#argv-0123456789ab",
        "recording:bot",
        "garak:results/run.jsonl",
    ],
)
def test_sarif_leaves_a_ref_that_is_already_a_uri_as_it_is(target_ref: str) -> None:
    assert _uri(target_ref, listed=False) == target_ref


def test_sarif_leaves_a_url_as_it_is_even_where_the_run_listed_files() -> None:
    assert _uri("https://agent.example/card.json", listed=True) == "https://agent.example/card.json"


def test_sarif_keeps_a_trace_ref_on_its_file_with_the_trace_and_span_as_the_fragment() -> None:
    written = urlsplit(_uri("traces/run 1.json#t1/s 2", listed=False))
    assert _uri("traces/run 1.json#t1/s 2", listed=False) == "traces/run%201.json#t1/s%202"
    assert (unquote(written.path), unquote(written.fragment)) == ("traces/run 1.json", "t1/s 2")


def test_sarif_ref_without_line_has_no_region() -> None:
    result = json.loads(get_renderer("sarif").render(_result("model.pkl")))["runs"][0]["results"][0]
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "model.pkl"
    assert "region" not in physical
