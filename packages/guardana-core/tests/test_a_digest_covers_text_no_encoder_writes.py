"""A digest is defined for a lone surrogate too, and other text keeps the value it always had."""

import hashlib
from collections.abc import Callable

import pytest
from guardana.core.fingerprint import digest_of
from guardana.core.report.finding import fingerprint_of
from guardana.core.rule._digest import digest_parts

_DIGESTS: list[Callable[[str], str]] = [
    digest_of,
    lambda text: digest_parts([text]),
    lambda text: fingerprint_of("acme.rule", "a.py", text),
]


@pytest.mark.parametrize("digest", _DIGESTS, ids=["document", "rule", "finding"])
def test_a_lone_surrogate_has_a_digest_of_its_own(digest: Callable[[str], str]) -> None:
    seen = {digest(text) for text in ("a", "a\ud800", "a\udc00", "a\\ud800", "a\ufffd")}

    assert len(seen) == 5


def test_text_an_encoder_writes_keeps_its_digest() -> None:
    text = "naïve 名前 😀"
    expected = hashlib.sha256(text.encode("utf-8")).hexdigest()

    assert digest_of(text) == f"sha256:{expected}"
    assert digest_parts([text]) == expected[:16]
