"""A catalogue this build cannot read exactly is an error, never a partial load.

Framework data is a file now, which moves a class of mistake from Python into YAML —
a mistyped key, an unquoted edition, a relation nobody defined. Every one of them has
to fail at import with the file named, because the alternative is a registry missing
entries and one load-time error per rule that maps to them, a directory away from the
cause. Mapping is mandatory for a rule; a half-loaded catalogue breaks all of them.
"""

from pathlib import Path

import pytest
from guardana.core.taxonomy import Relation, TaxonomyError, TaxonomyRef, UpstreamFile
from guardana.core.taxonomy._catalog import Correspondence, load_catalog, load_catalogs

_MINIMAL = """\
scheme: ACME
edition: "1"
title: Acme Controls
entries:
  - id: ACME-1
    rank: 1
    title: Change control
"""


def _write(tmp_path: Path, text: str, name: str = "acme.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_a_catalogue_loads_into_references_with_a_digest(tmp_path: Path) -> None:
    catalog = load_catalog(_write(tmp_path, _MINIMAL))

    assert catalog.framework == "ACME-1"
    assert catalog.digest.startswith("sha256:")
    (ref,) = catalog.refs
    assert ref == TaxonomyRef(
        scheme="ACME", id="ACME-1", title="Change control", edition="1", rank=1
    )


def test_the_digest_follows_the_content_and_not_the_formatting(tmp_path: Path) -> None:
    # Hashing bytes would make the digest depend on which line endings a checkout
    # produced, and would call a new comment a changed catalogue.
    reformatted = _MINIMAL.replace("entries:", "# a comment\nentries:") + "\n"
    reworded = _MINIMAL.replace("Change control", "Change management")

    same = load_catalog(_write(tmp_path, reformatted, "a.yaml"))
    different = load_catalog(_write(tmp_path, reworded, "b.yaml"))

    assert same.digest == load_catalog(_write(tmp_path, _MINIMAL, "c.yaml")).digest
    assert different.digest != same.digest


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (_MINIMAL.replace("title: Acme Controls", "titel: Acme Controls"), "unknown catalogue"),
        (_MINIMAL.replace("    rank: 1", "    rnak: 1"), "unknown entry"),
        (_MINIMAL.replace('edition: "1"', "edition: 1"), "quote it"),
        (_MINIMAL.replace("    rank: 1", "    rank: one"), "'rank' must be an integer"),
        ('scheme: ACME\nedition: "1"\ntitle: Acme\nentries: []\n', "non-empty list"),
        ("- not a mapping\n", "must be a mapping"),
        (_MINIMAL + "  - id: ACME-1\n    title: Twice\n", "declared twice"),
    ],
)
def test_a_catalogue_this_build_cannot_read_exactly_is_refused(
    tmp_path: Path, text: str, message: str
) -> None:
    with pytest.raises(TaxonomyError, match=message):
        load_catalog(_write(tmp_path, text))


def test_an_unquoted_edition_is_refused_rather_than_stringified(tmp_path: Path) -> None:
    # `edition: 2026` is an integer in YAML. Coercing it here would let one catalogue
    # say "2026" and another 2026 for the same edition — two identities for one
    # control, which is the entire failure this module exists to prevent.
    with pytest.raises(TaxonomyError, match='edition: "2026"'):
        load_catalog(_write(tmp_path, _MINIMAL.replace('edition: "1"', "edition: 2026")))


def test_a_relation_nobody_defined_is_refused(tmp_path: Path) -> None:
    text = _MINIMAL + "    supersedes:\n      - ref: ACME-0:0\n        relation: sortof\n"

    with pytest.raises(TaxonomyError, match="unknown relation 'sortof'"):
        load_catalog(_write(tmp_path, text))


def test_an_empty_supersedes_block_is_refused(tmp_path: Path) -> None:
    with pytest.raises(TaxonomyError, match="'supersedes' must be a non-empty list"):
        load_catalog(_write(tmp_path, _MINIMAL + "    supersedes: []\n"))


def test_a_crosswalk_entry_is_parsed_with_its_note(tmp_path: Path) -> None:
    text = _MINIMAL + (
        "    supersedes:\n      - ref: ACME-9:0\n        relation: broader\n        note: widened\n"
    )

    catalog = load_catalog(_write(tmp_path, text))

    assert catalog.correspondences == (
        Correspondence(
            subject="ACME-1:1", other="ACME-9:0", relation=Relation.BROADER, note="widened"
        ),
    )


def test_a_directory_with_no_catalogue_is_an_error_not_an_empty_registry(tmp_path: Path) -> None:
    # A build that shipped without its catalogues can resolve no reference at all, so
    # every rule's mapping fails to load. It has to say that once, here.
    with pytest.raises(TaxonomyError, match="cannot resolve any framework reference"):
        load_catalogs(tmp_path)


def test_an_unreadable_file_is_refused_with_its_name(tmp_path: Path) -> None:
    path = _write(tmp_path, "scheme: [unclosed\n")

    with pytest.raises(TaxonomyError, match="cannot read taxonomy catalogue"):
        load_catalog(path)


_SHA256 = "e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce"
_UPSTREAM = (
    "upstream:\n"
    "  file: https://example.invalid/acme-1.yaml\n"
    f'  sha256: "{_SHA256}"\n'
    '  format: "2.0"\n'
)


def test_a_catalogue_records_the_file_it_was_transcribed_from(tmp_path: Path) -> None:
    catalog = load_catalog(_write(tmp_path, _UPSTREAM + _MINIMAL))

    assert catalog.upstream == UpstreamFile(
        file="https://example.invalid/acme-1.yaml", sha256=_SHA256, format="2.0"
    )
    assert load_catalog(_write(tmp_path, _MINIMAL, "plain.yaml")).upstream is None


def test_the_upstream_file_is_part_of_the_digest(tmp_path: Path) -> None:
    # The digest is what a run pins, so a catalogue re-transcribed from another file
    # must not pass for the one a saved run was mapped against.
    other = _UPSTREAM.replace(_SHA256, "a" * 64)

    first = load_catalog(_write(tmp_path, _UPSTREAM + _MINIMAL, "a.yaml"))
    second = load_catalog(_write(tmp_path, other + _MINIMAL, "b.yaml"))

    assert first.digest != second.digest


@pytest.mark.parametrize(
    ("upstream", "message"),
    [
        pytest.param(_UPSTREAM.replace(_SHA256, _SHA256.upper()), "64 lowercase", id="uppercase"),
        pytest.param(_UPSTREAM.replace(_SHA256, _SHA256[:63]), "64 lowercase", id="short"),
        pytest.param(_UPSTREAM.replace(_SHA256, "z" * 64), "64 lowercase", id="not hex"),
        pytest.param(_UPSTREAM + "  url: x\n", "unknown upstream", id="unknown key"),
        pytest.param('upstream: "a file"\n', "'upstream' must be a mapping", id="not a mapping"),
        pytest.param(_UPSTREAM.replace('"2.0"', "2.0"), "quote it|non-empty string", id="unquoted"),
        pytest.param(
            _UPSTREAM.replace("  file: https://example.invalid/acme-1.yaml\n", ""),
            "'file'",
            id="no file",
        ),
        pytest.param(_UPSTREAM.replace(f'  sha256: "{_SHA256}"\n', ""), "'sha256'", id="no sha256"),
        pytest.param(_UPSTREAM.replace(f'"{_SHA256}"', "1" * 64), "quoted", id="digits only"),
        pytest.param(_UPSTREAM.replace('  format: "2.0"\n', ""), "'format'", id="no format"),
    ],
)
def test_provenance_this_build_cannot_read_exactly_is_refused(
    tmp_path: Path, upstream: str, message: str
) -> None:
    with pytest.raises(TaxonomyError, match=message):
        load_catalog(_write(tmp_path, upstream + _MINIMAL))


def test_a_withdrawn_entry_stays_a_reference_and_says_when(tmp_path: Path) -> None:
    text = _MINIMAL + '    withdrawn: "2026.10"\n'

    catalog = load_catalog(_write(tmp_path, text))

    assert [ref.reference for ref in catalog.refs] == ["ACME-1:1"]
    assert catalog.withdrawn == {"ACME-1:1": "2026.10"}
    assert load_catalog(_write(tmp_path, _MINIMAL, "plain.yaml")).withdrawn == {}


def test_an_unquoted_withdrawal_release_is_refused(tmp_path: Path) -> None:
    # `2026.10` unquoted is the float 2026.1 in YAML, which names a different release.
    with pytest.raises(TaxonomyError, match=r"read it as the number 2026\.1, so quote it exactly"):
        load_catalog(_write(tmp_path, _MINIMAL + "    withdrawn: 2026.10\n"))


def test_a_relation_reads_the_same_from_both_sides() -> None:
    assert Relation.BROADER.inverse is Relation.NARROWER
    assert Relation.NARROWER.inverse is Relation.BROADER
    assert Relation.EXACT.inverse is Relation.EXACT
    assert Relation.RELATED.inverse is Relation.RELATED
