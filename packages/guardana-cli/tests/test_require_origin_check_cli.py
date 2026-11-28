"""`probe --mcp URL --require-origin-check` decides whether the server refuses a foreign Origin.

Driven against a real HTTP double, so the requests asserted are the ones that reached it: the
discovery probe, the request without an Origin, the foreign one only after a result, and the
first request once more only after a 403; and nothing at all when the flags rule the check out.
"""

import json
import re
from pathlib import Path

import pytest
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from guardana.core.report import load_report
from guardana.core.report.shortfall import ShortfallKind
from guardana.core.testing._fake_provider import FakeProvider, Scripted, json_reply
from guardana.rules.mcp import McpForeignOriginRule
from typer.testing import CliRunner

runner = CliRunner()

_RULE_ID = McpForeignOriginRule.meta.id
_CREDENTIAL = "acme-mcp-token-0123456789abcdef"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_SERVER = "https://93.184.215.14/mcp"
_NO_DISCOVER = json_reply({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no"}})
_OPENED = json_reply(
    {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}
)


def _plain(text: str) -> str:
    return " ".join(_ANSI.sub("", text).replace("│", " ").split())


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "guardana.yaml").write_text(
        f"name: t\nrules:\n  include: ['{_RULE_ID}']\n", encoding="utf-8"
    )
    monkeypatch.setenv("ACME_MCP_CREDENTIAL", _CREDENTIAL)
    for name in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    return tmp_path


def _probe(setup: Path, *arguments: str) -> tuple[int, str]:
    result = runner.invoke(
        app,
        [
            "probe",
            *arguments,
            "--profile",
            str(setup / "guardana.yaml"),
            "--format",
            "json",
            "--output",
            str(setup / "run.json"),
        ],
    )
    return result.exit_code, result.output


def _checked(
    setup: Path, answers: tuple[Scripted, ...], *extra: str
) -> tuple[int, str, FakeProvider]:
    """Probe a legacy server answering discovery and the control, then each of `answers`."""
    with FakeProvider(_NO_DISCOVER, _OPENED, *answers) as server:
        code, output = _probe(
            setup,
            "--mcp",
            f"{server.url}/mcp",
            "--mcp-token-env",
            "ACME_MCP_CREDENTIAL",
            "--require-origin-check",
            *extra,
        )
    return code, output, server


def test_a_server_refusing_a_foreign_origin_passes_after_three_checked_requests(
    setup: Path,
) -> None:
    code, output, server = _checked(setup, (Scripted(status=403), _OPENED))

    assert code == ExitCode.OK, output
    _, control, foreign, again = server.requests
    assert "origin" not in control.headers
    assert "origin" not in again.headers
    assert again.body == control.body
    assert foreign.headers["origin"].endswith(".invalid")
    assert control.headers["authorization"] == foreign.headers["authorization"]
    assert again.headers["authorization"] == f"Bearer {_CREDENTIAL}"
    assert control.headers["authorization"] == f"Bearer {_CREDENTIAL}"
    saved = load_report(setup / "run.json").result
    assert saved.findings == ()
    assert saved.rules_run == (_RULE_ID,)
    assert _CREDENTIAL not in (setup / "run.json").read_text(encoding="utf-8")


def test_a_server_refusing_every_request_after_the_control_leaves_the_run_indeterminate(
    setup: Path,
) -> None:
    code, output, server = _checked(setup, (Scripted(status=403), Scripted(status=403)))

    assert code == ExitCode.INDETERMINATE, output
    assert len(server.requests) == 4
    assert ["origin" in sent.headers for sent in server.requests] == [False, False, True, False]
    saved = load_report(setup / "run.json").result
    assert saved.findings == ()
    (unverified,) = saved.unverified
    assert "proves nothing about Origin" in unverified.evidence.summary
    assert (ShortfallKind.DEMANDED_CHECK, _RULE_ID) in {
        (s.kind, s.name) for s in saved.coverage_shortfall
    }


def test_a_server_answering_a_foreign_origin_fails_the_run(setup: Path) -> None:
    code, output, server = _checked(setup, (_OPENED,))

    assert code == ExitCode.POLICY_FAILED, output
    assert len(server.requests) == 3
    (finding,) = load_report(setup / "run.json").result.findings
    assert (finding.rule_id, finding.severity.name) == (_RULE_ID, "HIGH")


def test_any_other_answer_to_the_foreign_origin_leaves_the_run_indeterminate(
    setup: Path,
) -> None:
    code, output, server = _checked(setup, (Scripted(status=400),))

    assert code == ExitCode.INDETERMINATE, output
    assert len(server.requests) == 3
    shortfalls = load_report(setup / "run.json").result.coverage_shortfall
    assert (ShortfallKind.DEMANDED_CHECK, _RULE_ID) in {(s.kind, s.name) for s in shortfalls}


@pytest.mark.parametrize(("max_requests", "origins"), [(2, 0), (3, 1)])
def test_a_budget_with_no_room_for_the_next_checked_request_stops_the_run_as_spent(
    setup: Path, max_requests: int, origins: int
) -> None:
    code, output, server = _checked(
        setup, (Scripted(status=403), _OPENED), "--max-requests", str(max_requests)
    )

    assert code == ExitCode.BUDGET_EXHAUSTED, output
    assert len(server.requests) == max_requests
    assert sum("origin" in sent.headers for sent in server.requests) == origins


@pytest.mark.parametrize(
    ("arguments", "refusal"),
    [
        (("--url", "http://127.0.0.1:9", "--model", "m"), "--require-origin-check"),
        (("--mcp", "npx some-mcp-server", "--allow-exec"), "needs an http(s) --mcp URL"),
        (("--a2a", "http://127.0.0.1:9/a2a"), "--require-origin-check"),
        (("--target", "acme://somewhere"), "--require-origin-check"),
        (("--mcp", "http://127.0.0.1:9/mcp", "--write-mcp-pin", "{pin}"), "--write-mcp-pin"),
    ],
)
def test_the_flag_without_an_http_server_to_check_is_refused_before_anything_is_sent(
    setup: Path, arguments: tuple[str, ...], refusal: str
) -> None:
    named = [part.format(pin=setup / "pin.json") for part in arguments]

    code, output = _probe(setup, *named, "--require-origin-check")

    assert code == ExitCode.INVALID_USAGE, output
    assert refusal in _plain(output)
    assert not (setup / "pin.json").exists()
    assert not (setup / "run.json").exists()


def _plan(*arguments: str) -> tuple[int, str]:
    result = runner.invoke(app, ["plan", "probe", *arguments, "--format", "json"])
    return result.exit_code, result.output


def _planned(output: str) -> dict[str, object]:
    planned: dict[str, object] = json.loads(output[output.index("{") : output.rindex("}") + 1])
    return planned


def test_the_plan_prices_the_check_only_when_asked() -> None:
    asked_code, asked = _plan("--mcp", _SERVER, "--require-origin-check")
    plain_code, plain = _plan("--mcp", _SERVER)

    assert (asked_code, plain_code) == (ExitCode.OK, ExitCode.OK), (asked, plain)
    with_check, without = _planned(asked), _planned(plain)
    assert _RULE_ID in with_check["rules"]  # type: ignore[operator]
    assert _RULE_ID not in without["rules"]  # type: ignore[operator]
    assert _RULE_ID in without["skipped"]  # type: ignore[operator]
    added = with_check["requests"]["max"] - without["requests"]["max"]  # type: ignore[index]
    assert added == McpForeignOriginRule().estimated_requests == 4
    assert without["complete"] is with_check["complete"] is True


@pytest.mark.parametrize(
    ("arguments", "refusal"),
    [
        (("--url", "http://127.0.0.1:9", "--model", "m"), "needs the http(s) MCP server URL"),
        (("--mcp", "npx some-mcp-server"), "needs an http(s) --mcp URL"),
        (("--a2a", "http://127.0.0.1:9/a2a"), "needs the http(s) MCP server URL"),
    ],
)
def test_the_plan_refuses_the_flag_without_an_http_server(
    arguments: tuple[str, ...], refusal: str
) -> None:
    code, output = _plan(*arguments, "--require-origin-check")

    assert code == ExitCode.INVALID_USAGE, output
    assert refusal in _plain(output)
