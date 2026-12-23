"""The ATLAS pin check never reads a check it could not make as current."""

import dataclasses
import hashlib
from collections.abc import Sequence

import pytest
from guardana.core.taxonomy import TaxonomyCatalog, catalogs

import check_atlas_pin
from check_atlas_pin import CheckError, Outcome, check_bytes, check_release

_PINNED = b"atlas file bytes"
_FILE = "https://raw.githubusercontent.com/example/atlas-data/v2026.11/dist/ATLAS.yaml"


def _catalog(*, file: str = _FILE, version: str | None = "2026.11") -> TaxonomyCatalog:
    (atlas,) = [c for c in catalogs() if c.scheme == check_atlas_pin.SCHEME]
    assert atlas.upstream is not None
    upstream = dataclasses.replace(
        atlas.upstream, file=file, sha256=hashlib.sha256(_PINNED).hexdigest()
    )
    return dataclasses.replace(atlas, upstream=upstream, version=version)


def _serving(data: bytes) -> check_atlas_pin.Fetch:
    return lambda url: data


def _tagged(*tags: str) -> check_atlas_pin.ListTags:
    return lambda repository: tags


def _unreachable(_: str) -> Sequence[str]:
    raise CheckError("could not reach the publisher")


def test_the_pinned_bytes_are_current() -> None:
    assert check_bytes(_catalog(), _serving(_PINNED)).outcome is Outcome.CURRENT


def test_changed_bytes_are_stale_and_name_both_digests() -> None:
    check = check_bytes(_catalog(), _serving(b"other bytes"))

    assert check.outcome is Outcome.STALE
    assert hashlib.sha256(b"other bytes").hexdigest() in check.line


def test_a_file_that_cannot_be_fetched_is_unchecked() -> None:
    def failing(url: str) -> bytes:
        raise CheckError(f"could not fetch {url}")

    assert check_bytes(_catalog(), failing).outcome is Outcome.UNCHECKED


def test_no_newer_release_is_current_and_other_tags_are_ignored() -> None:
    tags = _tagged("v2026.10", "v2026.11", "v5.4.0", "latest", "v2027")

    assert check_release(_catalog(), tags).outcome is Outcome.CURRENT


@pytest.mark.parametrize("newer", ["v2026.12", "v2027.01", "v2026.11.1"])
def test_a_newer_release_tag_is_stale(newer: str) -> None:
    check = check_release(_catalog(), _tagged("v2026.11", newer))

    assert check.outcome is Outcome.STALE
    assert newer.removeprefix("v") in check.line


def test_tags_that_cannot_be_listed_are_unchecked() -> None:
    assert check_release(_catalog(), _unreachable).outcome is Outcome.UNCHECKED


def test_a_repository_with_no_release_tag_is_unchecked() -> None:
    assert check_release(_catalog(), _tagged("latest")).outcome is Outcome.UNCHECKED


def test_a_file_outside_github_is_unchecked() -> None:
    catalog = _catalog(file="https://example.test/ATLAS.yaml")

    assert check_release(catalog, _tagged("v2027.01")).outcome is Outcome.UNCHECKED


def test_a_catalogue_without_a_release_version_is_unchecked() -> None:
    assert check_release(_catalog(version=None), _tagged("v2027.01")).outcome is Outcome.UNCHECKED


def test_the_exit_code_is_the_worst_outcome(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(check_atlas_pin, "catalogs", lambda: (_catalog(),))

    current = check_atlas_pin.main((), _serving(_PINNED), _tagged("v2026.11"))
    stale = check_atlas_pin.main((), _serving(_PINNED), _tagged("v2026.12"))
    unchecked = check_atlas_pin.main((), _serving(b"other"), _unreachable)

    assert (current, stale, unchecked) == (0, 1, 2)
    assert "UNCHECKED: could not reach the publisher" in capsys.readouterr().out


def test_no_atlas_catalogue_is_unchecked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check_atlas_pin, "catalogs", tuple)

    assert check_atlas_pin.main((), _serving(_PINNED), _tagged("v2026.11")) == Outcome.UNCHECKED
