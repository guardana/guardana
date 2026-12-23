import math
import re
from pathlib import Path

import pytest
from guardana.core.profile import FailOn, Policy, ProfileError, default_profile, load_profile
from guardana.core.severity import Severity

EXPECTED_CONFIDENCE = 0.7


def test_policy_matches_include_minus_exclude() -> None:
    policy = Policy(include=("guardana.supply_chain.*",), exclude=("*.experimental",))
    assert policy.matches("guardana.supply_chain.pickle_opcode")
    assert not policy.matches("guardana.prompt.injection")
    assert not policy.matches("guardana.supply_chain.experimental")


def test_default_profile_fails_on_high() -> None:
    prof = default_profile()
    assert prof.policy.fail_on.severity is Severity.HIGH


def test_load_profile_parses_paths_exclude(tmp_path: Path) -> None:
    (tmp_path / "guardana.yaml").write_text(
        "rules:\n  paths_exclude: ['data/*', 'archive']\n", encoding="utf-8"
    )
    prof = load_profile(tmp_path / "guardana.yaml")
    assert prof.path_excludes == ("data/*", "archive")


def test_load_profile_from_yaml(tmp_path: Path) -> None:
    (tmp_path / "guardana.yaml").write_text(
        "name: ci-fast\n"
        "rules:\n"
        "  include: ['guardana.supply_chain.*', 'acme.*']\n"
        "fail_on:\n"
        "  severity: medium\n"
        f"  min_confidence: {EXPECTED_CONFIDENCE}\n"
    )
    prof = load_profile(tmp_path / "guardana.yaml")
    assert prof.name == "ci-fast"
    assert prof.policy.include == ("guardana.supply_chain.*", "acme.*")
    assert prof.policy.fail_on.severity is Severity.MEDIUM
    assert prof.policy.fail_on.min_confidence == EXPECTED_CONFIDENCE
    assert prof.policy.fail_on.fail_on_inconclusive is False


def test_fail_on_inconclusive_opts_in(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("fail_on:\n  fail_on_inconclusive: true\n", encoding="utf-8")
    prof = load_profile(tmp_path / "p.yaml")
    assert prof.policy.fail_on.fail_on_inconclusive is True


def test_non_bool_fail_on_inconclusive_raises(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text(
        "fail_on:\n  fail_on_inconclusive: sometimes\n", encoding="utf-8"
    )
    with pytest.raises(ProfileError, match="fail_on_inconclusive"):
        load_profile(tmp_path / "p.yaml")


def test_malformed_yaml_syntax_raises_profileerror(tmp_path: Path) -> None:
    (tmp_path / "broken.yaml").write_text("fail_on: [unclosed\n", encoding="utf-8")
    with pytest.raises(ProfileError):
        load_profile(tmp_path / "broken.yaml")


def test_non_utf8_profile_names_its_file_in_profileerror(tmp_path: Path) -> None:
    path = tmp_path / "guardana.yaml"
    path.write_bytes(b"name: valid\n# \xff\n")

    with pytest.raises(ProfileError, match=re.escape(f"invalid profile {path}: not UTF-8")):
        load_profile(path)


def test_non_mapping_profile_raises(tmp_path: Path) -> None:
    (tmp_path / "list.yaml").write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ProfileError):
        load_profile(tmp_path / "list.yaml")


def test_rules_section_must_be_mapping(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("rules:\n  - 'guardana.*'\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="rules"):
        load_profile(tmp_path / "p.yaml")


def test_unknown_top_level_key_raises(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("name: x\nfail_On:\n  severity: high\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="fail_On"):
        load_profile(tmp_path / "p.yaml")


def test_unknown_rules_key_raises(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("rules:\n  includes: ['*']\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="includes"):
        load_profile(tmp_path / "p.yaml")


def test_unknown_severity_raises_profileerror(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("fail_on:\n  severity: severe\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="severe"):
        load_profile(tmp_path / "p.yaml")


def test_missing_profile_file_raises_profileerror(tmp_path: Path) -> None:
    with pytest.raises(ProfileError):
        load_profile(tmp_path / "nope.yaml")


@pytest.mark.parametrize("key", ["include", "exclude", "paths"])
def test_a_bare_string_where_a_list_belongs_is_rejected(tmp_path: Path, key: str) -> None:
    # The dangerous typo: YAML happily accepts a string, and `tuple("guardana.*")`
    # explodes it into single-character globs. `include: "guardana.pickle_opcode"`
    # would then match NO rule — a scan that runs zero rules and exits 0 on a
    # malicious repo. Silence is the worst possible failure for a security gate.
    (tmp_path / "p.yaml").write_text(
        f'rules:\n  {key}: "guardana.supply_chain.pickle_opcode"\n', encoding="utf-8"
    )
    with pytest.raises(ProfileError, match="list of strings"):
        load_profile(tmp_path / "p.yaml")


def test_a_non_string_glob_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("rules:\n  include:\n    - 42\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="string"):
        load_profile(tmp_path / "p.yaml")


@pytest.mark.parametrize("body", ["rules:\n  include:\n", "rules:\n  include: []\n"])
def test_empty_or_null_include_is_rejected(tmp_path: Path, body: str) -> None:
    # `include:` left blank or empty matches NO rule id, so the scan runs zero
    # rules and exits 0 on a malicious repo. A gate that silences itself must fail.
    (tmp_path / "p.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(ProfileError, match="include"):
        load_profile(tmp_path / "p.yaml")


@pytest.mark.parametrize("bad", ["1.5", "-0.1", ".nan", ".inf"])
def test_out_of_range_min_confidence_is_rejected(tmp_path: Path, bad: str) -> None:
    # `min_confidence` is the number CI actually gates on. A value outside [0, 1]
    # (or NaN) silently switches the dynamic gate off — findings still print, but
    # the build can never fail. That is the most dangerous kind of "working".
    (tmp_path / "p.yaml").write_text(f"fail_on:\n  min_confidence: {bad}\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="min_confidence"):
        load_profile(tmp_path / "p.yaml")


@pytest.mark.parametrize("bad", ["true", "false", "[0.5]", "'abc'", "'nan'", "'inf'"])
def test_a_min_confidence_that_is_not_a_number_is_rejected(tmp_path: Path, bad: str) -> None:
    # YAML `true` loads as a bool, which float() reads as 1.0 and which then hides every
    # finding below full confidence from the gate.
    (tmp_path / "p.yaml").write_text(f"fail_on:\n  min_confidence: {bad}\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="min_confidence must be a number"):
        load_profile(tmp_path / "p.yaml")


@pytest.mark.parametrize(("quoted", "expected"), [("'0.5'", 0.5), ("'1'", 1.0)])
def test_a_quoted_min_confidence_still_loads_as_the_number_it_spells(
    tmp_path: Path, quoted: str, expected: float
) -> None:
    (tmp_path / "p.yaml").write_text(f"fail_on:\n  min_confidence: {quoted}\n", encoding="utf-8")

    assert load_profile(tmp_path / "p.yaml").policy.fail_on.min_confidence == expected


def test_a_proper_list_still_loads(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text(
        "rules:\n"
        "  include: ['guardana.*']\n"
        "  exclude: ['*.experimental']\n"
        "  paths: ['./my-rules']\n",
        encoding="utf-8",
    )

    prof = load_profile(tmp_path / "p.yaml")

    assert prof.policy.include == ("guardana.*",)
    assert prof.policy.exclude == ("*.experimental",)
    assert prof.rule_paths == (str(tmp_path / "my-rules"),)


def test_fail_on_error_can_be_turned_off(tmp_path: Path) -> None:
    path = tmp_path / "guardana.yaml"
    path.write_text("name: t\nfail_on:\n  fail_on_error: false\n", encoding="utf-8")
    assert load_profile(path).policy.fail_on.fail_on_error is False


def test_fail_on_error_defaults_to_true(tmp_path: Path) -> None:
    # The opposite default to fail_on_inconclusive, on purpose: a check that never
    # ran is a defect, not an honest "I cannot tell".
    path = tmp_path / "guardana.yaml"
    path.write_text("name: t\n", encoding="utf-8")
    assert load_profile(path).policy.fail_on.fail_on_error is True


def test_a_misspelled_fail_on_error_is_refused(tmp_path: Path) -> None:
    # A gate you think you configured but did not is worse than no gate.
    path = tmp_path / "guardana.yaml"
    path.write_text("name: t\nfail_on:\n  fail_on_erorr: false\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="fail_on_erorr"):
        load_profile(path)


def test_a_non_boolean_fail_on_error_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "guardana.yaml"
    path.write_text("name: t\nfail_on:\n  fail_on_error: maybe\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="fail_on_error"):
        load_profile(path)


@pytest.mark.parametrize("bad", [math.nan, math.inf, -0.1, 1.1])
def test_a_confidence_bar_built_in_code_is_held_to_the_profiles_bounds(bad: float) -> None:
    with pytest.raises(ValueError, match="min_confidence"):
        FailOn(min_confidence=bad)


@pytest.mark.parametrize("bad", [math.nan, 0.0, 1.5])
def test_a_graded_share_built_in_code_is_held_to_the_profiles_bounds(bad: float) -> None:
    with pytest.raises(ValueError, match="min_graded_share"):
        FailOn(min_graded_share=bad)


def test_a_severity_bar_built_in_code_must_be_a_severity() -> None:
    with pytest.raises(TypeError, match="severity"):
        FailOn(severity="high")  # type: ignore[arg-type]


@pytest.mark.parametrize("edge", [0.0, 1.0, 1])
def test_the_bounds_of_a_confidence_bar_built_in_code_are_accepted(edge: float) -> None:
    assert FailOn(min_confidence=edge, min_graded_share=1.0).min_confidence == edge
