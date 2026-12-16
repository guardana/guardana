#!/usr/bin/env python3
"""Tell a maintainer when the pinned MITRE ATLAS file is out of date or no longer matches.

The built-in ATLAS catalogue records the publisher's file it was transcribed from
(`upstream`: URL, SHA-256, data format). This script fetches that file and compares its
SHA-256, and lists the publisher's release tags for a release newer than the catalogue's
`version`. No scan runs it; it is the only Guardana code that asks the ATLAS publisher
anything.

    python scripts/check_atlas_pin.py

It reads the network (the file's host, and the publisher's git repository through
`git ls-remote`) and writes nothing. `scripts/release.py` runs it before a release and
prints anything but a match as a warning.

Exit codes: 0 the file matches and no newer release is tagged, 1 the file differs or a newer
release is tagged, 2 a check could not be made — never a pass.
"""

import hashlib
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import IntEnum

from guardana.core.taxonomy import TaxonomyCatalog, catalogs

SCHEME = "MITRE-ATLAS"
MAX_FILE_BYTES = 64 * 1024 * 1024
"""The most bytes read from the pinned file; a longer answer is not the file that was pinned."""

_RAW_GITHUB = re.compile(
    r"https://raw\.githubusercontent\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+)/"
)
_RELEASE_TAG = re.compile(r"v(?P<release>\d{4}\.\d{1,2}(?:\.\d+)?)")
_TAG_REF = "refs/tags/"

Fetch = Callable[[str], bytes]
ListTags = Callable[[str], Sequence[str]]


class Outcome(IntEnum):
    """What one check found; the worst outcome is the script's exit code."""

    CURRENT = 0
    STALE = 1
    UNCHECKED = 2


@dataclass(frozen=True)
class Check:
    """One check's outcome and the line that explains it."""

    outcome: Outcome
    line: str


class CheckError(Exception):
    """A check could not be made: the network, the publisher or the pin itself."""


def _fetch(url: str) -> bytes:
    """Return the bytes at `url`, refusing an answer longer than `MAX_FILE_BYTES`."""
    try:
        with urllib.request.urlopen(url, timeout=60) as reply:  # noqa: S310 — the pinned https URL
            data: bytes = reply.read(MAX_FILE_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise CheckError(f"could not fetch {url}: {error}") from error
    if len(data) > MAX_FILE_BYTES:
        raise CheckError(f"{url} is longer than {MAX_FILE_BYTES} bytes")
    return data


def _list_tags(repository: str) -> list[str]:
    """Return the tag names `repository` publishes, through `git ls-remote`."""
    try:
        listed = subprocess.run(  # noqa: S603 — git with a repository URL derived from the pin
            ["git", "ls-remote", "--tags", "--refs", repository],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise CheckError(f"could not list the tags of {repository}: {error}") from error
    return [
        ref.removeprefix(_TAG_REF)
        for line in listed.stdout.splitlines()
        if (ref := line.partition("\t")[2]).startswith(_TAG_REF)
    ]


def _release(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def check_bytes(catalog: TaxonomyCatalog, fetch: Fetch) -> Check:
    """Compare the SHA-256 of the pinned file with the one the catalogue records."""
    upstream = catalog.upstream
    if upstream is None:
        return Check(Outcome.UNCHECKED, f"{catalog.scheme} pins no upstream file")
    try:
        data = fetch(upstream.file)
    except CheckError as error:
        return Check(Outcome.UNCHECKED, str(error))
    digest = hashlib.sha256(data).hexdigest()
    if digest != upstream.sha256:
        return Check(
            Outcome.STALE,
            f"{upstream.file} now has SHA-256 {digest}, not the pinned {upstream.sha256}",
        )
    return Check(Outcome.CURRENT, f"{upstream.file} matches its pinned SHA-256")


def check_release(catalog: TaxonomyCatalog, list_tags: ListTags) -> Check:
    """Look for a release tag newer than the catalogue's `version`."""
    upstream, version = catalog.upstream, catalog.version
    if upstream is None or version is None or _RELEASE_TAG.fullmatch(f"v{version}") is None:
        return Check(Outcome.UNCHECKED, f"{catalog.scheme} records no release to compare")
    match = _RAW_GITHUB.match(upstream.file)
    if match is None:
        return Check(Outcome.UNCHECKED, f"cannot tell where {upstream.file} publishes releases")
    repository = f"https://github.com/{match['owner']}/{match['repo']}.git"
    try:
        tags = list_tags(repository)
    except CheckError as error:
        return Check(Outcome.UNCHECKED, str(error))
    releases = [m["release"] for tag in tags if (m := _RELEASE_TAG.fullmatch(tag))]
    if not releases:
        return Check(Outcome.UNCHECKED, f"{repository} lists no release tag")
    newest = max(releases, key=_release)
    if _release(newest) > _release(version):
        return Check(
            Outcome.STALE, f"{repository} tags release {newest}; the catalogue pins {version}"
        )
    return Check(Outcome.CURRENT, f"no release newer than {version} is tagged in {repository}")


def main(argv: Sequence[str] = (), fetch: Fetch = _fetch, list_tags: ListTags = _list_tags) -> int:
    """Run both checks on the built-in ATLAS catalogue and return the worst outcome."""
    if argv:
        print("usage: check_atlas_pin.py (no arguments)", file=sys.stderr)
        return Outcome.UNCHECKED
    found = [catalog for catalog in catalogs() if catalog.scheme == SCHEME]
    if len(found) != 1:
        print(f"UNCHECKED: {len(found)} built-in {SCHEME} catalogues, expected one")
        return Outcome.UNCHECKED
    checks = (check_bytes(found[0], fetch), check_release(found[0], list_tags))
    for check in checks:
        print(f"{check.outcome.name}: {check.line}")
    return max(check.outcome for check in checks)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
