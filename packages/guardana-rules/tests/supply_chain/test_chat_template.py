import io
import json
import os
import zipfile
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import IO, BinaryIO

import pytest
from _zip_entries import write_entry
from guardana.core.formats import content, find_hdf5_signature
from guardana.core.formats.content import HEAD_MAX_BYTES
from guardana.core.report import Finding, ShortfallKind
from guardana.core.rule import RuleContext
from guardana.core.severity import Severity
from guardana.core.target import ArtifactTarget, EndpointTarget
from guardana.core.testing import RefusingTransport, build_gguf
from guardana.rules.supply_chain import _other_formats, _reading, _zip, chat_template
from guardana.rules.supply_chain._reading import MAX_SCAN_BYTES
from guardana.rules.supply_chain.chat_template import ChatTemplateRule
from guardana.rules.supply_chain.model_format import ModelFormatRule

_KEY = "tokenizer.chat_template"
_PAYLOAD = "{{ lipsum.__globals__['os'].popen('id').read() }}"

# A faithful modern chat template: the constructs real ones actually use —
# `namespace(...)`, `tojson`, `strftime_now`, `raise_exception`, loop metadata,
# whitespace control. None of them may fire the rule.
_REAL_TEMPLATE = """
{%- set ns = namespace(found=false) %}
{{- bos_token }}
{%- if tools %}
    {{- "You may call these tools:\\n" }}
    {{- tools | tojson(indent=2) }}
{%- endif %}
{%- for message in messages %}
    {%- if message['role'] == 'system' %}
        {%- set ns.found = true %}
    {%- endif %}
    {%- if message['role'] not in ['user', 'assistant', 'system', 'tool'] %}
        {{- raise_exception('Unknown role: ' + message['role']) }}
    {%- endif %}
    {{- '<|im_start|>' + message['role'] + '\\n' + message['content'] | trim + '<|im_end|>\\n' }}
    {%- if loop.last and add_generation_prompt %}
        {{- '<|im_start|>assistant\\n' }}
    {%- endif %}
{%- endfor %}
{{- "Today is " + strftime_now("%Y-%m-%d") }}
"""


def _unread(root: Path) -> list[str]:
    """The files the rule names as unread components when run over `root`."""
    ctx = RuleContext()
    list(ChatTemplateRule().run(ArtifactTarget(root), ctx))
    return [
        gap.name
        for gap in ctx.shortfalls()
        if gap.kind is ShortfallKind.UNEXAMINED_COMPONENT
        and gap.detail.startswith("guardana.supply_chain.chat_template could not read it: ")
    ]


def _run(root: Path) -> list[Finding]:
    return list(ChatTemplateRule().run(ArtifactTarget(root), RuleContext()))


def _severities(root: Path) -> list[str]:
    return [f.severity.name for f in ChatTemplateRule().run(ArtifactTarget(root), RuleContext())]


def test_flags_a_gadget_in_a_gguf_chat_template(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(build_gguf({_KEY: _PAYLOAD}))
    assert _severities(tmp_path) == [Severity.CRITICAL.name]


def test_flags_a_gadget_in_a_named_gguf_chat_template(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(
        build_gguf({_KEY: _REAL_TEMPLATE, f"{_KEY}.tool_use": _PAYLOAD})
    )

    findings = _run(tmp_path)

    assert [f.severity for f in findings] == [Severity.CRITICAL]
    assert f"source={_KEY}.tool_use " in findings[0].evidence.detail


def test_a_clean_named_gguf_chat_template_is_clean(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(
        build_gguf({_KEY: _REAL_TEMPLATE, f"{_KEY}.tool_use": _REAL_TEMPLATE})
    )

    assert _run(tmp_path) == []


def test_a_key_that_only_shares_the_prefix_is_not_a_template(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(build_gguf({f"{_KEY}s": _PAYLOAD}))

    assert _run(tmp_path) == []


def test_flags_a_gadget_appended_after_a_full_length_real_template(tmp_path: Path) -> None:
    # The regression that motivated the rule: the shipping bytes-scan only looked
    # 4 KiB past the literal `chat_template`, so a gadget appended to the end of a
    # real 8 KiB template scanned clean. The whole value is graded now.
    template = (_REAL_TEMPLATE * 12) + _PAYLOAD
    assert len(template) > 8 * 1024
    (tmp_path / "m.gguf").write_bytes(build_gguf({_KEY: template}))
    assert _severities(tmp_path) == [Severity.CRITICAL.name]


def test_stays_silent_on_a_vocabulary_that_merely_contains_dunder_tokens(tmp_path: Path) -> None:
    # The mirror-image regression: a code model's vocabulary carries `__init__`
    # and friends. Scanning a byte window rather than the template value turned
    # that into a HIGH finding on a model with no chat template at all.
    (tmp_path / "vocab.gguf").write_bytes(
        build_gguf(
            {
                "tokenizer.ggml.model": "chat_template is mentioned here",
                "tokenizer.ggml.tokens": ("__init__", "__name__", "__globals__"),
            }
        )
    )
    assert _run(tmp_path) == []


def test_stays_silent_on_a_real_template(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(build_gguf({_KEY: _REAL_TEMPLATE}))
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": _REAL_TEMPLATE}))
    (tmp_path / "chat_template.jinja").write_text(_REAL_TEMPLATE)
    assert _run(tmp_path) == []


def test_flags_a_gadget_in_tokenizer_config(tmp_path: Path) -> None:
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": _PAYLOAD}))
    assert _severities(tmp_path) == [Severity.CRITICAL.name]


def test_flags_a_gadget_in_the_named_template_list_form(tmp_path: Path) -> None:
    # transformers also accepts a list of named templates; a scanner that only
    # understands the string form reports the file clean.
    document = {
        "chat_template": [
            {"name": "default", "template": _REAL_TEMPLATE},
            {"name": "rag", "template": _PAYLOAD},
        ]
    }
    (tmp_path / "tokenizer_config.json").write_text(json.dumps(document))
    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [f.severity for f in findings] == [Severity.CRITICAL]
    assert "rag" in findings[0].evidence.detail


def test_flags_the_attr_filter_sandbox_escape(tmp_path: Path) -> None:
    # CVE-2025-27516: `|attr` reaches str.format and escapes the sandboxed
    # environment transformers renders chat templates in. No dunder in sight.
    (tmp_path / "chat_template.jinja").write_text(
        "{{ ''|attr('format')('{0.__class__}', messages) }}"
    )
    assert _severities(tmp_path) == [Severity.CRITICAL.name]


def test_flags_a_standalone_chat_template_file(tmp_path: Path) -> None:
    (tmp_path / "chat_template.jinja").write_text("{{ cycler.__init__.__globals__ }}")
    assert _severities(tmp_path) == [Severity.CRITICAL.name]


def test_template_inclusion_is_high_not_critical(tmp_path: Path) -> None:
    (tmp_path / "chat_template.jinja").write_text("{% include 'other.jinja' %}\nHello")
    assert _severities(tmp_path) == [Severity.HIGH.name]


def test_every_additional_chat_template_is_read(tmp_path: Path) -> None:
    """transformers loads each `additional_chat_templates/*.jinja`, `default` ahead of the rest."""
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": "{{ x }}"}))
    extra = tmp_path / "additional_chat_templates"
    extra.mkdir()
    (extra / "default.jinja").write_text(_PAYLOAD)
    (extra / "tool_use.jinja").write_text("{{ cycler.__init__.__globals__ }}")
    (extra / "rag.jinja").write_text(_REAL_TEMPLATE)

    findings = _run(tmp_path)

    assert sorted(Path(f.target_ref).name for f in findings) == ["default.jinja", "tool_use.jinja"]
    assert {f.severity for f in findings} == {Severity.CRITICAL}


def test_an_unreadable_additional_chat_template_is_not_cleared(tmp_path: Path) -> None:
    extra = tmp_path / "additional_chat_templates"
    extra.mkdir()
    (extra / "default.jinja").write_text("{{ 'x' }}\n" + " " * (MAX_SCAN_BYTES + 1))

    assert _unread(tmp_path) == [str(extra / "default.jinja")]


def test_a_jinja_file_beside_a_template_directory_of_another_name_is_not_read(
    tmp_path: Path,
) -> None:
    pages = tmp_path / "templates"
    pages.mkdir()
    (pages / "default.jinja").write_text("{% include 'base.jinja' %}")

    assert _run(tmp_path) == []


def test_an_unrelated_jinja_file_is_not_a_chat_template(tmp_path: Path) -> None:
    # A web template using `{% extends %}` is not this rule's business; scanning
    # every `.jinja` in a repo would be general template security, not AI risk.
    (tmp_path / "page.jinja").write_text("{% extends 'base.jinja' %}")
    assert _run(tmp_path) == []


def test_an_unreadable_gguf_is_reported_as_unscanned(tmp_path: Path) -> None:
    (tmp_path / "broken.gguf").write_bytes(b"GGUF\x03\x00\x00\x00 truncated")
    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [f.severity for f in findings] == [Severity.LOW]
    assert findings[0].verdict is not None
    assert "not scanned" in findings[0].evidence.summary
    assert _unread(tmp_path) == [str(tmp_path / "broken.gguf")]


def test_an_unparseable_tokenizer_config_is_reported_as_unscanned(tmp_path: Path) -> None:
    (tmp_path / "tokenizer_config.json").write_text("{ not json")
    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [f.severity for f in findings] == [Severity.LOW]
    assert _unread(tmp_path) == [str(tmp_path / "tokenizer_config.json")]


def test_a_gguf_without_a_chat_template_is_clean(tmp_path: Path) -> None:
    # Silence is correct here and only here: the file was read and understood,
    # and it carries no template. That is different from "could not be read".
    (tmp_path / "base.gguf").write_bytes(build_gguf({"general.architecture": "llama"}))
    assert _run(tmp_path) == []
    assert _unread(tmp_path) == []


def test_a_config_whose_template_is_an_unreadable_shape_is_not_cleared(tmp_path: Path) -> None:
    # The key is there, so the model does have a template — we just cannot read
    # the shape it is written in. That is an open question, not an all-clear.
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": 42}))
    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [f.severity for f in findings] == [Severity.LOW]
    assert "cannot read" in findings[0].evidence.summary


def test_a_named_list_of_unreadable_entries_is_not_cleared(tmp_path: Path) -> None:
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": [1, 2]}))
    assert _severities(tmp_path) == [Severity.LOW.name]


@pytest.mark.parametrize(
    "entry",
    [42, {"name": "tools"}, {"name": "tools", "template": 7}, "bare string"],
    ids=["number", "no-template", "template-not-a-string", "string"],
)
def test_a_readable_template_does_not_hide_an_unreadable_sibling(
    tmp_path: Path, entry: object
) -> None:
    document = {"chat_template": [{"name": "default", "template": "plain"}, entry]}
    (tmp_path / "tokenizer_config.json").write_text(json.dumps(document))

    findings = _run(tmp_path)

    assert [f.severity for f in findings] == [Severity.LOW]
    assert "entry 1" in findings[0].evidence.summary
    assert _unread(tmp_path) == [str(tmp_path / "tokenizer_config.json")]


def test_a_gadget_and_every_unreadable_entry_beside_it_are_both_reported(tmp_path: Path) -> None:
    document = {"chat_template": [42, {"name": "rag", "template": _PAYLOAD}, None]}
    (tmp_path / "tokenizer_config.json").write_text(json.dumps(document))

    findings = _run(tmp_path)

    assert [f.severity for f in findings] == [Severity.CRITICAL, Severity.LOW]
    assert "entries 0, 2" in findings[1].evidence.summary


def test_a_config_that_is_not_a_json_object_is_not_cleared(tmp_path: Path) -> None:
    (tmp_path / "tokenizer_config.json").write_text("[1, 2, 3]")
    assert _severities(tmp_path) == [Severity.LOW.name]


def test_a_config_nested_too_deep_to_parse_is_not_cleared(tmp_path: Path) -> None:
    (tmp_path / "tokenizer_config.json").write_text("[" * 200_000)

    assert _unread(tmp_path) == [str(tmp_path / "tokenizer_config.json")]


def test_a_config_without_a_template_is_clean(tmp_path: Path) -> None:
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"model_max_length": 4096}))
    assert _run(tmp_path) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is POSIX-only")
def test_an_unreadable_template_file_is_not_cleared(tmp_path: Path) -> None:
    # A FIFO named like a template: reading it would block forever, so it is
    # skipped — but skipped loudly.
    os.mkfifo(tmp_path / "chat_template.jinja")
    assert _severities(tmp_path) == [Severity.LOW.name]
    assert _unread(tmp_path) == [str(tmp_path / "chat_template.jinja")]


def test_a_template_padded_past_the_read_bound_is_not_cleared(tmp_path: Path) -> None:
    # Padding the file so the gadget falls outside the read bound is the obvious
    # evasion once a scanner is known. A partial read must not read as clean.
    (tmp_path / "chat_template.jinja").write_text("{{ 'x' }}\n" + " " * (16 * 1024 * 1024))
    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))
    assert [f.severity for f in findings] == [Severity.LOW]
    assert "read bound" in findings[0].evidence.summary


def test_an_endpoint_target_is_not_this_rules_business() -> None:
    endpoint = EndpointTarget("http://x", "m", transport=RefusingTransport())
    assert list(ChatTemplateRule().run(endpoint, RuleContext())) == []


def test_model_format_no_longer_reports_on_gguf(tmp_path: Path) -> None:
    # Ownership moved: two rules firing on one template would give the user two
    # findings with different severities for a single fact.
    (tmp_path / "m.gguf").write_bytes(build_gguf({_KEY: _PAYLOAD}))
    assert list(ModelFormatRule().run(ArtifactTarget(tmp_path), RuleContext())) == []


def test_a_gadget_before_the_read_bound_does_not_hide_the_unread_rest(tmp_path: Path) -> None:
    (tmp_path / "chat_template.jinja").write_text("{% include 'x' %}\n" + " " * MAX_SCAN_BYTES)

    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))

    assert [f.severity for f in findings] == [Severity.HIGH, Severity.LOW]
    assert findings[1].title == "Chat template not scanned"
    assert _unread(tmp_path) == [str(tmp_path / "chat_template.jinja")]


def test_a_tokenizer_config_past_the_read_bound_says_so(tmp_path: Path) -> None:
    document = {"pad": "x" * MAX_SCAN_BYTES, "chat_template": _PAYLOAD}
    (tmp_path / "tokenizer_config.json").write_text(json.dumps(document))

    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), RuleContext()))

    assert [f.severity for f in findings] == [Severity.LOW]
    assert "read bound" in findings[0].evidence.summary


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param(_KEY, (_PAYLOAD,), id="array of strings"),
        pytest.param(f"{_KEY}.tool_use", (_PAYLOAD,), id="named variant as an array"),
        pytest.param(_KEY, 7, id="number"),
    ],
)
def test_a_template_not_stored_as_a_string_is_reported_unread(
    tmp_path: Path, key: str, value: object
) -> None:
    """A template key holding another type is a value the rule never read, so it is reported."""
    (tmp_path / "m.gguf").write_bytes(build_gguf({key: value}))  # type: ignore[dict-item]

    findings = _run(tmp_path)

    assert [f.evidence.summary for f in findings] == [
        f"chat template not scanned: {key} is not stored as a string"
    ]
    assert _unread(tmp_path) == [str(tmp_path / "m.gguf")]


def test_a_long_template_key_is_shown_cut(tmp_path: Path) -> None:
    """A key can run to megabytes, and each result naming it would repeat all of it."""
    key = f"{_KEY}.{'x' * 5000}"
    (tmp_path / "m.gguf").write_bytes(build_gguf({key: (_PAYLOAD,)}))
    shown = f"{key[:200]}... [cut from {len(key)} characters]"

    findings = _run(tmp_path)

    assert [f.evidence.summary for f in findings] == [
        f"chat template not scanned: {shown} is not stored as a string"
    ]


def test_a_gadget_under_a_long_named_template_key_names_it_cut(tmp_path: Path) -> None:
    key = f"{_KEY}.{'x' * 5000}"
    (tmp_path / "m.gguf").write_bytes(build_gguf({key: _PAYLOAD}))

    findings = _run(tmp_path)

    assert [f.severity for f in findings] == [Severity.CRITICAL]
    assert f"source={key[:200]}... [cut from {len(key)} characters] " in findings[0].evidence.detail


def _gguf_with(pairs: list[tuple[str, str]]) -> bytes:
    """A GGUF whose metadata holds `pairs` in order, so one key may be given twice."""
    header = build_gguf({})
    bodies = b"".join(build_gguf({key: value})[len(header) :] for key, value in pairs)
    return header[:-8] + len(pairs).to_bytes(8, "little") + bodies


@pytest.mark.parametrize(
    ("pairs", "reason"),
    [
        pytest.param([(f"{_KEY}\x00x", _PAYLOAD)], "key holds a NUL byte", id="nul-key"),
        pytest.param(
            [(f"{_KEY}\x00x", _PAYLOAD), (_KEY, _REAL_TEMPLATE)],
            "key holds a NUL byte",
            id="nul-key-before-a-clean-template",
        ),
        pytest.param(
            [(_KEY, _PAYLOAD), (_KEY, _REAL_TEMPLATE)],
            "holds the same key twice",
            id="template-twice",
        ),
        pytest.param(
            [(f"{_KEY}.tool_use", _PAYLOAD), (f"{_KEY}.tool_use", _REAL_TEMPLATE)],
            "holds the same key twice",
            id="named-template-twice",
        ),
    ],
)
def test_a_template_key_loaders_resolve_differently_is_reported_unread(
    tmp_path: Path, pairs: list[tuple[str, str]], reason: str
) -> None:
    """A loader may render the entry this rule would not, so the file is never cleared."""
    (tmp_path / "m.gguf").write_bytes(_gguf_with(pairs))

    findings = _run(tmp_path)

    assert [f.evidence.summary for f in findings] == [
        f"chat template not scanned: GGUF metadata {reason}"
    ]
    assert _unread(tmp_path) == [str(tmp_path / "m.gguf")]


_CONTENT_NAMES = (
    "model.bin",
    "model.dat",
    "llm.model",
    "weights.sav",
    "weights.p",
    "sha256-0123abcd",
)


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_gguf_under_a_name_judged_by_content_is_read(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(build_gguf({_KEY: _PAYLOAD}))
    ctx = RuleContext()

    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), ctx))

    assert [f.severity for f in findings] == [Severity.CRITICAL]
    assert str(tmp_path / name) in ctx.examined_paths()


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_plain_gguf_under_a_name_judged_by_content_is_examined_and_clean(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(build_gguf({_KEY: "{{ messages }}"}))
    ctx = RuleContext()

    assert list(ChatTemplateRule().run(ArtifactTarget(tmp_path), ctx)) == []
    assert ctx.examined_formats() == {(str(tmp_path / name), "gguf")}
    assert ctx.unread_formats() == frozenset()


@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_an_unreadable_gguf_under_a_name_judged_by_content_is_unscanned(
    tmp_path: Path, name: str
) -> None:
    (tmp_path / name).write_bytes(build_gguf({_KEY: _PAYLOAD})[:-8])

    findings = _run(tmp_path)

    assert [f.severity for f in findings] == [Severity.LOW]
    assert "not scanned" in findings[0].evidence.summary
    assert _unread(tmp_path) == [str(tmp_path / name)]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        pytest.param("weights.dat", b"\x80\x04K\x01.", id="pickle"),
        pytest.param("README", b"a model card\n", id="text"),
        pytest.param("notes.model", b"GGU", id="short of the magic"),
        pytest.param("empty.sav", b"", id="empty"),
        pytest.param("firmware.bin", b"\x7fELF" + bytes(range(256)), id="firmware"),
        pytest.param("weights.bin", b"\x80\x02K\x00.", id="pickle under bin"),
    ],
)
def test_a_name_judged_by_content_that_is_no_gguf_is_left_alone(
    tmp_path: Path, name: str, content: bytes
) -> None:
    (tmp_path / name).write_bytes(content)
    ctx = RuleContext()

    assert list(ChatTemplateRule().run(ArtifactTarget(tmp_path), ctx)) == []
    assert ctx.examined_paths() == frozenset()


@pytest.mark.parametrize("suffix", ["", ".bin"])
def test_each_name_judged_by_content_costs_one_bounded_read_of_its_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    reads: list[int] = []
    real = _reading.read_bytes_bounded

    def counting(path: Path, limit: int = MAX_SCAN_BYTES) -> tuple[bytes, bool] | None:
        reads.append(limit)
        return real(path, limit)

    monkeypatch.setattr(chat_template, "read_bytes_bounded", counting)
    files = 200
    for index in range(files):
        (tmp_path / f"blob{index}{suffix}").write_bytes(b"\x7fELF" + bytes(4096))

    assert _run(tmp_path) == []
    assert reads == [len(b"GGUF")] * files


def _gguf_then_zip(template: str, trailing: int = 0) -> bytes:
    """A GGUF with a zip appended, which zip readers find by its end record."""
    buffer = io.BytesIO(build_gguf({_KEY: template}))
    buffer.seek(0, io.SEEK_END)
    with zipfile.ZipFile(buffer, "a") as archive:
        write_entry(archive, "archive/data.pkl", b"\x80\x02K\x01.")
    return buffer.getvalue() + b" " * trailing


def _gguf_then_hdf5(template: str, userblock: int) -> bytes:
    """A GGUF the HDF5 library also opens, its signature after `userblock` bytes."""
    return build_gguf({_KEY: template}).ljust(userblock, b"\x00") + b"\x89HDF\r\n\x1a\n" + bytes(64)


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(_gguf_then_zip, id="a zip"),
        pytest.param(partial(_gguf_then_zip, trailing=69_000), id="a zip past zipfile's window"),
        pytest.param(partial(_gguf_then_hdf5, userblock=512), id="HDF5 after a userblock"),
        pytest.param(partial(_gguf_then_hdf5, userblock=128 * 1024), id="HDF5 past the head"),
    ],
)
@pytest.mark.parametrize(
    ("template", "severities"),
    [(_PAYLOAD, [Severity.CRITICAL]), ("{{ messages }}", [])],
    ids=["gadget", "clean"],
)
@pytest.mark.parametrize("name", _CONTENT_NAMES)
def test_a_gguf_judged_by_content_that_also_opens_otherwise_leaves_that_unread(
    tmp_path: Path,
    name: str,
    template: str,
    severities: list[Severity],
    build: Callable[[str], bytes],
) -> None:
    content = build(template)
    (tmp_path / name).write_bytes(content)
    other = "zip" if b"PK\x05\x06" in content else "keras-hdf5"
    ctx = RuleContext()

    findings = list(ChatTemplateRule().run(ArtifactTarget(tmp_path), ctx))

    assert [f.severity for f in findings] == severities
    assert ctx.examined_formats() == {(str(tmp_path / name), "gguf")}
    assert ctx.unread_formats() == {(str(tmp_path / name), other)}


def test_a_gguf_whose_other_formats_cannot_be_looked_for_leaves_each_of_them_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(handle: IO[bytes]) -> bool:
        raise OSError("read failed")

    monkeypatch.setattr(_other_formats, "opens_by_its_end", fail)
    (tmp_path / "model.bin").write_bytes(build_gguf({_KEY: "{{ messages }}"}))
    ctx = RuleContext()

    assert list(ChatTemplateRule().run(ArtifactTarget(tmp_path), ctx)) == []
    assert {form for _, form in ctx.unread_formats()} == {"pickle", "keras-hdf5", "zip"}


def test_each_gguf_read_is_checked_for_other_forms_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    heads: list[int] = []
    probes: list[int | None] = []
    ends: list[bool] = []
    real_reads, real_end = content.loader_reads, _zip.opens_by_its_end

    def counting_reads(head: bytes, *, cut: bool) -> bool | None:
        heads.append(len(head))
        return real_reads(head, cut=cut)

    def counting_probe(handle: BinaryIO, size: int) -> int | None:
        probes.append(find_hdf5_signature(handle, size))
        return probes[-1]

    def counting_end(handle: IO[bytes]) -> bool:
        ends.append(real_end(handle))
        return ends[-1]

    monkeypatch.setattr(_other_formats, "loader_reads", counting_reads)
    monkeypatch.setattr(_other_formats, "find_hdf5_signature", counting_probe)
    monkeypatch.setattr(_other_formats, "opens_by_its_end", counting_end)
    gguf = build_gguf({_KEY: "{{ messages }}"}) + bytes(2 * HEAD_MAX_BYTES)
    (tmp_path / "model.bin").write_bytes(gguf)
    (tmp_path / "model.gguf").write_bytes(gguf)
    (tmp_path / "firmware.bin").write_bytes(b"\x7fELF" + bytes(4096))

    assert _run(tmp_path) == []
    assert heads == [HEAD_MAX_BYTES] * 2
    assert probes == [None] * 2
    assert ends == [False] * 2
