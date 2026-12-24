"""Documentation metadata, navigation and links refuse broken temporary docs trees."""

import re
from pathlib import Path

import pytest
import yaml

from sitegen import nav
from sitegen.errors import SiteBuildError
from sitegen.links import LinkResolver
from sitegen.page import Page, read_pages

_METADATA: dict[str, object] = {
    "title": "Guide",
    "nav_order": 10,
    "summary": "A small guide.",
    "status": "stable",
}


def _write(docs: Path, name: str, text: str) -> None:
    path = docs / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _document(body: str = "# Guide\n", /, **metadata: object) -> str:
    return "---\n" + yaml.safe_dump(_METADATA | metadata) + "---\n" + body


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("# Guide\n", "no YAML frontmatter"),
        ("---\ntitle: [\n---\n", "frontmatter is not valid YAML"),
        ("---\n- title\n---\n", "frontmatter must be a mapping"),
    ],
)
def test_page_refuses_invalid_frontmatter(tmp_path: Path, text: str, message: str) -> None:
    _write(tmp_path, "guide.md", text)
    with pytest.raises(SiteBuildError, match=re.escape(f"guide.md: {message}")):
        read_pages(tmp_path)


@pytest.mark.parametrize("field", _METADATA)
@pytest.mark.parametrize("value", [None, ""])
def test_page_refuses_missing_or_empty_fields(tmp_path: Path, field: str, value: object) -> None:
    metadata = dict(_METADATA)
    if value is None:
        del metadata[field]
    else:
        metadata[field] = value
    _write(tmp_path, "guide.md", "---\n" + yaml.safe_dump(metadata) + "---\n# Guide\n")
    with pytest.raises(
        SiteBuildError, match=re.escape(f"guide.md: frontmatter is missing {field}")
    ):
        read_pages(tmp_path)


@pytest.mark.parametrize("field", ["title", "summary", "status"])
@pytest.mark.parametrize("value", ["   ", 42])
def test_page_refuses_nontext_or_blank_text_fields(
    tmp_path: Path, field: str, value: object
) -> None:
    _write(tmp_path, "guide.md", _document(**{field: value}))
    with pytest.raises(
        SiteBuildError,
        match=re.escape(f"guide.md: frontmatter '{field}' must be a non-empty string"),
    ):
        read_pages(tmp_path)


@pytest.mark.parametrize("value", [True, 1.5, "10"])
def test_page_refuses_noninteger_order_including_boolean(tmp_path: Path, value: object) -> None:
    _write(tmp_path, "guide.md", _document(nav_order=value))
    with pytest.raises(
        SiteBuildError, match=r"guide\.md: frontmatter 'nav_order' must be an integer"
    ):
        read_pages(tmp_path)


def test_page_refuses_unknown_status(tmp_path: Path) -> None:
    _write(tmp_path, "guide.md", _document(status="published"))
    with pytest.raises(
        SiteBuildError, match=r"guide\.md: frontmatter status 'published' is not one of"
    ):
        read_pages(tmp_path)


def test_pages_refuse_duplicate_orders_in_the_same_directory(tmp_path: Path) -> None:
    _write(tmp_path, "guides/first.md", _document())
    _write(tmp_path, "guides/second.md", _document())
    with pytest.raises(
        SiteBuildError,
        match=(
            r"guides/second\.md and guides/first\.md "
            "both claim nav_order 10 in the same directory"
        ),
    ):
        read_pages(tmp_path)


@pytest.mark.parametrize("status", ["stable", "beta", "draft"])
def test_pages_accept_metadata_and_equal_orders_in_different_directories(
    tmp_path: Path, status: str
) -> None:
    _write(tmp_path, "guide.md", _document(title="  Guide  ", summary="  Summary  ", status=status))
    _write(tmp_path, "nested/guide.md", _document(status=status))
    pages = read_pages(tmp_path)
    assert pages == [
        Page(Path("guide.md"), "Guide", 10, "Summary", status, "# Guide\n"),
        Page(Path("nested/guide.md"), "Guide", 10, "A small guide.", status, "# Guide\n"),
    ]
    assert pages[1].output == Path("nested/guide.html")
    assert pages[1].url == "/docs/nested/guide"


def test_navigation_refuses_an_extra_under_a_missing_heading(tmp_path: Path) -> None:
    _write(tmp_path, "index.md", _document("## Guides\n"))
    with pytest.raises(
        SiteBuildError, match=re.escape("docs/index.md has no heading(s) ['Reference']")
    ):
        nav.build(
            tmp_path / "index.md",
            read_pages(tmp_path),
            {"Reference": (nav.NavEntry("Explorer", "rules.html", "stable"),)},
        )


def test_navigation_refuses_an_index_without_sections(tmp_path: Path) -> None:
    _write(tmp_path, "index.md", _document("# Documentation\n- [Guide](guide.md)\n"))
    with pytest.raises(SiteBuildError, match=r"docs/index\.md yielded no sections"):
        nav.build(tmp_path / "index.md", read_pages(tmp_path), {})


def test_navigation_places_wrapped_bullets_extras_and_unlisted_pages(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "index.md",
        _document(
            "## Guides\n- [A wrapped\n  guide label](guide.md#guide)\n## Reference\n", nav_order=1
        ),
    )
    _write(tmp_path, "guide.md", _document(nav_order=20, status="beta"))
    _write(tmp_path, "a.md", _document(title="Later", nav_order=40, status="draft"))
    _write(tmp_path, "z.md", _document(title="Earlier", nav_order=30))
    explorer = nav.NavEntry("Explorer", "rules.html", "stable")
    assert nav.build(tmp_path / "index.md", read_pages(tmp_path), {"Reference": (explorer,)}) == [
        nav.NavSection("Guides", (nav.NavEntry("Guide", "guide.html", "beta"),)),
        nav.NavSection("Reference", (explorer,)),
        nav.NavSection(
            "Also here",
            (
                nav.NavEntry("Earlier", "z.html", "stable"),
                nav.NavEntry("Later", "a.html", "draft"),
            ),
        ),
    ]


def _links(tmp_path: Path) -> tuple[LinkResolver, Page]:
    repo = (tmp_path / "repo").resolve()
    docs = repo / "docs"
    _write(docs, "nested/source.md", _document(nav_order=20))
    _write(docs, "target.md", _document())
    pages = read_pages(docs)
    source = next(page for page in pages if page.relative == Path("nested/source.md"))
    return LinkResolver(
        repo,
        docs,
        {
            Path("nested/source.md"): frozenset({"source"}),
            Path("target.md"): frozenset({"known"}),
        },
    ), source


@pytest.mark.parametrize(
    ("href", "rewritten", "message"),
    [
        ("", "", "is empty"),
        ("  ", "  ", "is empty"),
        ("missing.md", "missing.md", "points at a file that does not exist"),
        ("../../missing.md", "../../missing.md", "points at a file that does not exist"),
        ("../../../outside.md", "../../../outside.md", "points outside the repository"),
        ("../target.md#absent", "../target.html#absent", "names an anchor target.md does not have"),
        ("#absent", "#absent", "names an anchor nested/source.md does not have"),
    ],
)
def test_links_collect_problems(tmp_path: Path, href: str, rewritten: str, message: str) -> None:
    resolver, source = _links(tmp_path)
    (tmp_path / "outside.md").write_text("Outside.\n", encoding="utf-8")
    assert resolver.for_page(source)(href) == rewritten
    assert len(resolver.problems) == 1
    assert resolver.problems[0].startswith(f"nested/source.md → {href!r} ")
    assert message in resolver.problems[0]


def test_links_accept_rendered_repository_and_external_targets(tmp_path: Path) -> None:
    resolver, source = _links(tmp_path)
    _write(resolver.repo, "README.md", "# Readme\n")
    _write(resolver.docs, "generated/rules.json", "{}\n")
    rewrite = resolver.for_page(source)
    for href, expected in [
        ("../target.md#known", "../target.html#known"),
        ("../target.md", "../target.html"),
        ("#source", "#source"),
        ("../../README.md", "https://github.com/guardana/guardana/blob/main/README.md"),
        (
            "../generated/rules.json",
            "https://github.com/guardana/guardana/blob/main/docs/generated/rules.json",
        ),
        ("../generated", "https://github.com/guardana/guardana/tree/main/docs/generated"),
        ("https://example.org/guide#external", "https://example.org/guide#external"),
        ("http://example.org/", "http://example.org/"),
        ("mailto:reader@example.org", "mailto:reader@example.org"),
    ]:
        assert rewrite(href) == expected
    assert resolver.problems == []
