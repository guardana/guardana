"""A SARIF or JUnit report carries a digest of its content, which any change to it breaks.

`scan --output` replaces an earlier report found in the scanned tree only when it matches, so a
report that a person or another tool wrote to since is never lost.
"""

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import replace
from typing import Any

import defusedxml.ElementTree
import pytest
from guardana.core.gate import GateOutcome
from guardana.core.report import (
    CheckError,
    CoverageShortfall,
    Evidence,
    Finding,
    ScanResult,
    ShortfallKind,
    StopReason,
)
from guardana.core.report.skipped import SkippedRule, SkipReason
from guardana.core.severity import Severity
from guardana.core.testing import manifest_for
from guardana.report import get_renderer
from guardana.report._digest import is_unchanged_report
from guardana.report.junit import unfinished_document

_NAME = "guardanaContentDigest/v1"


def _finding(summary: str) -> Finding:
    return Finding("acme.check", Severity.HIGH, "found", (), "a.py:2", Evidence(summary=summary))


_FOUND = ScanResult(
    (_finding("REDUCE"), _finding("ünïcode\r\nover two lines")), ("acme.check",), ()
)
_RESULTS = {
    "clean": ScanResult((), ("acme.check",), ()),
    "nothing ran": ScanResult((), (), ()),
    "findings": _FOUND,
    "markup in a finding": ScanResult((_finding("</testsuite>\n<!-- -->"),), ("acme.check",), ()),
    "waived and unverified": replace(
        _FOUND, findings=(), waived=(_finding("REDUCE"),), unverified=(_finding("INST"),)
    ),
    "stopped with gaps": ScanResult(
        (),
        ("acme.check",),
        (
            SkippedRule(
                rule_id="acme.tools",
                reason=SkipReason.MISSING_CAPABILITY,
                missing=("list_tools",),
                detail="the target exposes no tool surface",
            ),
        ),
        errors=(CheckError(source="acme.broken", stage="run", reason="ValueError: typo"),),
        stopped_by=StopReason.BUDGET_EXHAUSTED,
        coverage_shortfall=(
            CoverageShortfall(
                kind=ShortfallKind.EMPTY_TARGET, name="tree", detail="tree holds no file"
            ),
        ),
    ),
}


def _rendered(format_name: str, result: ScanResult, *, recorded: bool = True) -> bytes:
    run = manifest_for(result, gate=GateOutcome.INDETERMINATE) if recorded else None
    return get_renderer(format_name, run=run).render(result).encode("utf-8")


@pytest.mark.parametrize("recorded", [True, False], ids=["with a manifest", "without one"])
@pytest.mark.parametrize("format_name", ["sarif", "junit"])
@pytest.mark.parametrize("result", _RESULTS.values(), ids=_RESULTS)
def test_every_report_matches_its_digest_as_any_platform_writes_it(
    result: ScanResult, format_name: str, recorded: bool
) -> None:
    report = _rendered(format_name, result, recorded=recorded)

    assert is_unchanged_report(report)
    assert is_unchanged_report(report + b"\n")
    assert is_unchanged_report(report.replace(b"\n", b"\r\n") + b"\r\n")


def test_the_report_of_a_run_that_never_finished_matches_its_digest() -> None:
    report = unfinished_document("guardana.recipe", "the run did not start", "no <recipe> & more")

    assert is_unchanged_report(report.encode("utf-8"))


def test_the_digest_of_a_log_is_that_of_its_canonical_json() -> None:
    log = json.loads(_rendered("sarif", _FOUND))

    stated = log.pop("properties")

    text = json.dumps(log, sort_keys=True, separators=(",", ":"))
    assert stated == {_NAME: f"sha256:{hashlib.sha256(text.encode()).hexdigest()}"}


def test_the_digest_of_a_document_is_that_of_the_text_before_it() -> None:
    report = _rendered("junit", _RESULTS["clean"])

    document, _, last = report.rpartition(b"\n")

    assert last.decode() == f"<!-- {_NAME} sha256:{hashlib.sha256(document).hexdigest()} -->"
    assert defusedxml.ElementTree.fromstring(report).tag == "testsuite"


_KEPT_LOG = b"""\
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "Guardana"}},
      "results": [{"ruleId": "acme.check", "message": {"text": "na\\u00efve \\"quote\\""}}]
    }
  ],
  "properties": {
    "guardanaContentDigest/v1": \
"sha256:5634bcfe2ffffc7859c412cc933f0585326fe5d7b3486b02b6a31c6e347bf7c0"
  }
}
"""
_KEPT_DOCUMENT = b"""\
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="guardana" tests="1" failures="0" skipped="0" errors="0">

</testsuite>
<!-- guardanaContentDigest/v1 \
sha256:23d3ba62d50498c5660ae4908db06bbe27029733450d8b458aafea017f9fb26e -->
"""


@pytest.mark.parametrize("report", [_KEPT_LOG, _KEPT_DOCUMENT], ids=["sarif", "junit"])
def test_a_report_an_earlier_version_wrote_still_matches(report: bytes) -> None:
    """What the digest covers may only change under another name than `v1`."""
    assert is_unchanged_report(report)


def test_a_log_a_formatter_wrote_again_still_matches() -> None:
    log = json.loads(_rendered("sarif", _FOUND))

    assert is_unchanged_report(json.dumps(log).encode())
    assert is_unchanged_report(json.dumps(log, sort_keys=True, indent=4).encode())
    assert is_unchanged_report(json.dumps(log, ensure_ascii=False).encode("utf-8"))


def _objects(value: object) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for held in value.values():
            yield from _objects(held)
    elif isinstance(value, list):
        for held in value:
            yield from _objects(held)


def _with_a_key(held: dict[str, Any], _key: str) -> None:
    held["triage"] = "accepted by Dana"


def _without_a_key(held: dict[str, Any], key: str) -> None:
    del held[key]


def _with_another_value(held: dict[str, Any], key: str) -> None:
    held[key] = [held[key]]


@pytest.mark.parametrize("change", [_with_a_key, _without_a_key, _with_another_value])
def test_a_log_changed_anywhere_no_longer_matches(
    change: Callable[[dict[str, Any], str], None],
) -> None:
    report = _rendered("sarif", _RESULTS["waived and unverified"])
    places = [
        (index, key) for index, held in enumerate(_objects(json.loads(report))) for key in held
    ]
    assert len(places) > 50

    unnoticed = []
    for index, key in places:
        log = json.loads(report)
        change(list(_objects(log))[index], key)
        if is_unchanged_report(json.dumps(log).encode()):
            unnoticed.append((index, key))

    assert unnoticed == []


def test_a_run_added_to_a_log_or_put_in_place_of_ours_no_longer_matches() -> None:
    log = json.loads(_rendered("sarif", _FOUND))
    theirs = {"tool": {"driver": {"name": "acme-scan"}}, "results": []}

    assert not is_unchanged_report(json.dumps({**log, "runs": [*log["runs"], theirs]}).encode())
    assert not is_unchanged_report(json.dumps({**log, "runs": [theirs]}).encode())


def test_a_log_that_gives_a_key_twice_does_not_match() -> None:
    """A parser shows the last value alone, so the digest would vouch for the other one too."""
    report = _rendered("sarif", _FOUND)
    first = report.replace(b'"version"', b'"runs": ["ours to lose"],\n  "version"', 1)

    assert json.loads(first) == json.loads(report)
    assert not is_unchanged_report(first)


@pytest.mark.parametrize("result", [_FOUND, _RESULTS["markup in a finding"]])
def test_a_document_with_any_byte_changed_added_or_lost_no_longer_matches(
    result: ScanResult,
) -> None:
    report = _rendered("junit", result).replace(b"\r", b"")

    unnoticed = [
        at
        for at in range(len(report))
        if is_unchanged_report(report[:at] + b"~" + report[at + 1 :])
        or is_unchanged_report(report[:at] + b"~" + report[at:])
        or is_unchanged_report(report[:at] + report[at + 1 :])
        or is_unchanged_report(report[:at])
    ]

    assert unnoticed == []


@pytest.mark.parametrize("format_name", ["sarif", "junit"])
def test_text_behind_a_report_no_longer_matches(format_name: str) -> None:
    report = _rendered(format_name, _FOUND)

    assert not is_unchanged_report(report + b"\nreviewed by Dana\n")
    assert not is_unchanged_report(report + b"\n" + report)


def _without_a_digest(format_name: str) -> bytes:
    report = _rendered(format_name, _FOUND)
    if format_name == "junit":
        return report.rpartition(b"\n")[0]
    log = json.loads(report)
    del log["properties"]
    return json.dumps(log, indent=2).encode()


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(_without_a_digest("sarif"), id="a log without one"),
        pytest.param(_without_a_digest("junit"), id="a document without one"),
        pytest.param(b"", id="empty"),
        pytest.param(b"\n", id="a blank line"),
        pytest.param(b"3 finding(s); 19 rule(s) run\n", id="a text report"),
        pytest.param(b"[]", id="a list"),
        pytest.param(b"{}", id="an empty object"),
        pytest.param(b'{"properties": null}', id="no property bag"),
        pytest.param(b"[" * 200_000, id="nested past the parser"),
        pytest.param(b'{"a":' * 200_000, id="objects nested past the parser"),
        pytest.param(b"\xff\xfe\x00", id="not text"),
    ],
)
def test_a_file_without_a_digest_of_ours_does_not_match(data: bytes) -> None:
    assert not is_unchanged_report(data)
