"""A member's name is folded as the coarsest file system it is unpacked to compares names."""

import string
import unicodedata

import pytest
from guardana.core.formats.names import extracted_name, file_suffix, folded

_DEFAULT_IGNORABLE = (
    0x00AD,
    0x034F,
    0x061C,
    0x115F,
    0x1160,
    0x17B4,
    0x17B5,
    *range(0x180B, 0x1810),
    *range(0x200B, 0x2010),
    *range(0x202A, 0x202F),
    *range(0x2060, 0x2070),
    0x3164,
    *range(0xFE00, 0xFE10),
    0xFEFF,
    0xFFA0,
    *range(0xFFF0, 0xFFF9),
    *range(0x1BCA0, 0x1BCA4),
    *range(0x1D173, 0x1D17B),
    *range(0xE0000, 0xE1000),
)
_HFS_IGNORED = (*range(0x200C, 0x2010), *range(0x202A, 0x202F), *range(0x206A, 0x2070), 0xFEFF)


@pytest.mark.parametrize(
    ("name", "suffix"),
    [
        ("model.pkl", ".pkl"),
        ("model.PKL", ".PKL"),
        ("model.tar.gz", ".gz"),
        ("weights", ""),
        ("weights.", ""),
        ("model.pkl.", ""),
        ("model.pkl..", ""),
        (".env", ""),
        ("..pkl", ".pkl"),
        ("...pkl", ".pkl"),
        (".env.local", ".local"),
        ("..", ""),
        ("", ""),
    ],
)
def test_a_suffix_is_read_the_same_whatever_python_runs(name: str, suffix: str) -> None:
    assert file_suffix(name) == suffix


def test_every_default_ignorable_code_point_folds_away() -> None:
    kept = [f"U+{c:04X}" for c in _DEFAULT_IGNORABLE if folded(f"model.p{chr(c)}kl") != "model.pkl"]

    assert len(_DEFAULT_IGNORABLE) > 4000
    assert not kept


@pytest.mark.parametrize("code_point", _HFS_IGNORED, ids=[f"U+{c:04X}" for c in _HFS_IGNORED])
def test_every_code_point_hfs_plus_ignores_folds_away(code_point: int) -> None:
    assert folded(f"Model.P{chr(code_point)}KL") == "model.pkl"


def test_a_dotless_i_folds_with_i_as_ntfs_upper_cases_it() -> None:
    assert folded("p\u0131ckle.bin") == folded("PICKLE.bin") == "pickle.bin"


def test_an_ascii_name_folds_to_its_lower_case() -> None:
    assert folded(string.printable) == string.printable.lower()
    assert folded("".join(map(chr, range(128)))) == "".join(map(chr, range(128))).lower()


@pytest.mark.parametrize(
    "text", ["\u00a0", "\u200a", "\u2028", "\uff4b", "\u3000"], ids=lambda t: f"U+{ord(t):04X}"
)
def test_a_code_point_no_file_system_ignores_is_kept(text: str) -> None:
    assert folded(f"model.p{text}kl") != "model.pkl"


def test_a_fold_keeps_canonical_order_once_an_ignored_code_point_is_dropped() -> None:
    assert folded("a\u0301\u00ad\u0323.pkl") == unicodedata.normalize("NFD", "a\u0323\u0301.pkl")


@pytest.mark.parametrize(
    ("name", "written"),
    [
        ("dir\\Model.PKL.", "model.pkl"),
        ("a/b/c.Bin ", "c.bin"),
        ("w/\u017fave\u200d.SAV. .", "save.sav"),
        ("export\\\u00c9t\u00e9.pkl", unicodedata.normalize("NFD", "\u00e9t\u00e9.pkl")),
        ("weights.pkl/", ""),
    ],
)
def test_a_member_is_named_as_the_file_an_extracting_tool_writes(name: str, written: str) -> None:
    assert extracted_name(name) == written
