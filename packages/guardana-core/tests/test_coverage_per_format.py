"""A model file is covered format by format: what one rule read never clears what it left.

The rules here say what they read and nothing else, so every case is about what the run
concludes from it, not about any real format.
"""

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest
from _documents import counted, run_manifest
from guardana.core.gate import GateOutcome, gate_outcome
from guardana.core.profile import FailOn, Policy, Profile
from guardana.core.registry import Registry
from guardana.core.report import Evidence, Finding, ScanResult, ShortfallKind
from guardana.core.report.load import load_report
from guardana.core.report.serialize import run_to_dict
from guardana.core.rule import NotApplicable, Rule, RuleContext, RuleMeta
from guardana.core.runner import Runner
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget, Capability, FileReader, Target, TargetKind
from guardana.core.taxonomy import OWASP_LLM03_2025
from jsonschema import Draft202012Validator

_SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"

Say = Callable[[RuleContext, Path], None]


def _meta(rule_id: str, *, kind: TargetKind = TargetKind.ARTIFACT) -> RuleMeta:
    return RuleMeta(
        id=rule_id,
        title=rule_id,
        severity=Severity.LOW,
        target_kind=kind,
        taxonomy=(OWASP_LLM03_2025,),
        required_capabilities=frozenset({Capability.READ_FILES}),
    )


@dataclass
class _Says(Rule):
    """A rule that tells the run `say` about every file, then ends as `after` says."""

    name: str
    say: Say
    after: Exception | None = None
    reports: bool = False
    meta: RuleMeta = field(init=False)

    def __post_init__(self) -> None:
        self.meta = _meta(f"acme.{self.name}")

    def run(self, target: Target, ctx: RuleContext) -> Iterable[Finding]:
        assert isinstance(target, FileReader)
        for path in target.iter_files():
            self.say(ctx, path)
            if self.reports:
                yield Finding(
                    self.meta.id, Severity.LOW, "seen", self.meta.taxonomy, str(path), Evidence("x")
                )
        if self.after is not None:
            raise self.after


def _nothing(_ctx: RuleContext, _path: Path) -> None:
    return None


def _whole(ctx: RuleContext, path: Path) -> None:
    ctx.examined(path)


def _read(form: str, *unread: str) -> Say:
    return lambda ctx, path: ctx.examined(path, form, unread=unread)


def _scan(root: Path, *rules: Rule, policy: Policy | None = None) -> ScanResult:
    registry = Registry()
    for rule in rules:
        registry.register_rule(rule)
    return Runner(registry, Profile(name="t", policy=policy or Policy())).run(ArtifactTarget(root))


def _gaps(result: ScanResult) -> dict[str, str]:
    return {
        gap.name: gap.detail
        for gap in result.coverage_shortfall
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
    }


@pytest.fixture
def model(tmp_path: Path) -> Path:
    """A file the inventory lists as `tflite`, by its name alone."""
    path = tmp_path / "m.tflite"
    path.write_bytes(b"TFL3")
    return path


@pytest.mark.parametrize("say", [_whole, _read("tflite")], ids=["whole", "its listed format"])
def test_a_rule_that_read_the_listed_format_covers_the_file(model: Path, say: Say) -> None:
    result = _scan(model.parent, _Says("reader", say))

    assert _gaps(result) == {}
    assert gate_outcome(result, Policy()) is GateOutcome.PASS


def test_a_rule_that_read_another_format_leaves_the_listed_one_open(model: Path) -> None:
    result = _scan(model.parent, _Says("reader", _read("pickle")))

    assert list(_gaps(result)) == ["tflite"]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


def test_a_format_a_rule_left_unread_is_a_shortfall_named_by_it(model: Path) -> None:
    result = _scan(model.parent, _Says("reader", _read("tflite", "zip")))

    assert list(_gaps(result)) == ["zip"]
    assert str(model) in _gaps(result)["zip"]
    assert gate_outcome(result, Policy()) is GateOutcome.INDETERMINATE


@pytest.mark.parametrize("say", [_whole, _read("zip")], ids=["whole", "that format"])
def test_another_rule_that_read_it_clears_a_format_left_unread(model: Path, say: Say) -> None:
    first = _Says("first", _read("tflite", "zip"))

    for order in ((first, _Says("second", say)), (_Says("second", say), first)):
        assert _gaps(_scan(model.parent, *order)) == {}


def test_two_rules_that_each_read_what_the_other_left_cover_the_file(model: Path) -> None:
    result = _scan(
        model.parent,
        _Says("first", _read("tflite", "zip")),
        _Says("second", _read("zip", "tflite", "pickle")),
        _Says("third", _read("pickle")),
    )

    assert _gaps(result) == {}


def test_a_report_on_the_file_covers_its_listed_format_and_no_format_left_unread(
    model: Path,
) -> None:
    reporter = _Says("reporter", _nothing, reports=True)

    assert _gaps(_scan(model.parent, reporter)) == {}
    left = _scan(model.parent, reporter, _Says("reader", _read("pickle", "zip", "tflite")))
    assert list(_gaps(left)) == ["tflite", "zip"]


def test_a_report_by_a_rule_that_named_what_it_read_stands_for_no_other_format(
    model: Path,
) -> None:
    named = _Says("named", _read("pickle"), reports=True)
    unnamed = _Says("unnamed", _nothing, reports=True)

    alone = _scan(model.parent, named)

    assert alone.findings
    assert list(_gaps(alone)) == ["tflite"]
    assert _gaps(_scan(model.parent, named, unnamed)) == {}


@pytest.mark.parametrize(
    "ending", [RuntimeError("broke"), NotApplicable("nothing here")], ids=["raised", "declined"]
)
def test_a_rule_that_did_not_finish_covers_nothing_and_still_left_what_it_left(
    model: Path, ending: Exception
) -> None:
    lenient = Policy(fail_on=FailOn(fail_on_error=False))
    failed = _Says("failed", _read("tflite", "zip"), after=ending)

    alone = _scan(model.parent, failed, policy=lenient)
    beside_a_reader = _scan(model.parent, failed, _Says("r", _read("tflite")), policy=lenient)

    assert list(_gaps(alone)) == ["tflite", "zip"]
    assert list(_gaps(beside_a_reader)) == ["zip"]
    assert [error.source for error in alone.errors] == ["acme.failed"]
    assert alone.rules_skipped == ()
    assert gate_outcome(beside_a_reader, lenient) is GateOutcome.INDETERMINATE


def test_a_rule_that_only_read_something_may_still_decline_the_target(model: Path) -> None:
    result = _scan(model.parent, _Says("declined", _whole, after=NotApplicable("nothing here")))

    assert [skip.rule_id for skip in result.rules_skipped] == ["acme.declined"]
    assert list(_gaps(result)) == ["tflite"]


@pytest.mark.parametrize("whole_first", [True, False])
def test_a_rule_cannot_clear_what_it_left_by_also_claiming_the_whole_file(
    model: Path, whole_first: bool
) -> None:
    def say(ctx: RuleContext, path: Path) -> None:
        if whole_first:
            ctx.examined(path)
        ctx.examined(path, "tflite", unread=("zip",))
        if not whole_first:
            ctx.examined(path)

    assert list(_gaps(_scan(model.parent, _Says("both", say)))) == ["zip"]


def test_a_format_left_unread_counts_for_a_file_the_run_does_not_list(tmp_path: Path) -> None:
    (tmp_path / "notes.xyz").write_bytes(b"xyz")

    result = _scan(tmp_path, _Says("reader", _read("xyz", "pickle")))

    assert result.observations == ()
    assert list(_gaps(result)) == ["pickle"]


def test_one_shortfall_per_format_names_three_files_and_says_there_are_more(
    tmp_path: Path,
) -> None:
    for name in "abcd":
        (tmp_path / f"{name}.tflite").write_bytes(b"TFL3")
    (tmp_path / "e.pkl").write_bytes(b"N.")

    def say(ctx: RuleContext, path: Path) -> None:
        ctx.examined(path, "other", unread=("zip",) if path.suffix == ".pkl" else ("tflite",))

    gaps = _gaps(_scan(tmp_path, _Says("reader", say)))

    assert sorted(gaps) == ["pickle", "tflite", "zip"]
    assert gaps["tflite"].startswith("4 tflite "), "a file both listed and left is named once"
    assert [f"{name}.tflite" in gaps["tflite"] for name in "abcd"] == [True, True, True, False]
    assert "and more" in gaps["tflite"]
    assert gaps["zip"].startswith("1 zip ")
    assert "and more" not in gaps["zip"]


def test_the_files_a_format_was_left_unread_in_are_named_in_order(tmp_path: Path) -> None:
    for name in "fbdaec":
        (tmp_path / f"{name}.xyz").write_bytes(b"xyz")

    gaps = _gaps(_scan(tmp_path, _Says("reader", _read("xyz", "zip"))))

    assert [f"{name}.xyz" in gaps["zip"] for name in "abcdef"] == [True] * 3 + [False] * 3


@pytest.mark.parametrize(
    ("form", "unread"),
    [(None, ("zip",)), ("zip", ("zip",)), ("", ()), ("zip", (" ",)), ("tflite", "zip")],
    ids=["nothing read", "read and unread", "no name", "blank name", "one string"],
)
def test_a_reading_that_says_nothing_certain_is_the_rules_error(
    model: Path, form: str | None, unread: Iterable[str]
) -> None:
    ctx = RuleContext()
    with pytest.raises((TypeError, ValueError)):
        ctx.examined(model, form, unread=unread)
    assert ctx.examined_formats() == ctx.unread_formats() == frozenset()

    rule = _Says("careless", lambda c, path: c.examined(path, form, unread=unread))
    result = _scan(model.parent, rule)
    assert [error.source for error in result.errors] == ["acme.careless"]
    assert gate_outcome(result, Policy()) is not GateOutcome.PASS


def test_a_context_answers_for_what_it_was_told_and_starts_afresh() -> None:
    ctx = RuleContext()
    ctx.examined(Path("a"))
    ctx.examined("b", "pickle", unread=iter(("zip", "gguf")))

    assert ctx.examined_paths() == {"a", "b"}
    assert ctx.examined_formats() == {("a", None), ("b", "pickle")}
    assert ctx.unread_formats() == {("b", "zip"), ("b", "gguf")}
    fresh = ctx.fresh()
    assert fresh.examined_paths() == frozenset()
    assert fresh.unread_formats() == frozenset()


def test_a_format_left_unread_is_saved_and_read_back_in_the_same_run_schema(
    model: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    result = _scan(model.parent, _Says("reader", _read("tflite", "keras-members", "zip")))
    manifest = run_manifest()
    manifest = replace(
        manifest, coverage=replace(manifest.coverage, shortfall=result.coverage_shortfall)
    )

    document = run_to_dict(result, counted(manifest, result))

    schema = json.loads((_SCHEMAS / "run-v19.schema.json").read_text(encoding="utf-8"))
    assert [error.message for error in Draft202012Validator(schema).iter_errors(document)] == []
    saved = tmp_path_factory.mktemp("saved") / "run.json"
    saved.write_text(json.dumps(document), encoding="utf-8")
    read_back = load_report(saved).manifest.coverage.shortfall
    assert [(gap.kind, gap.name) for gap in read_back] == [
        (ShortfallKind.UNEXAMINED_COMPONENT, "keras-members"),
        (ShortfallKind.UNEXAMINED_COMPONENT, "zip"),
    ]
