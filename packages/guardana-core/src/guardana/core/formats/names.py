"""Compare an archive member's name as the file system it is unpacked to compares it.

A person extracts an archive and opens a member by the name the file system gives it, so a
member is judged under that name: the one an extracting tool writes, folded as the coarsest
file system it may land on folds it.
"""

import re
import unicodedata

_IGNORED = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)
"""Every Default_Ignorable_Code_Point of Unicode, which Linux casefolding drops from a name;
the code points HFS+ ignores are among them."""
_DOTLESS_I = "\u0131"


def file_suffix(name: str) -> str:
    """Return the last suffix of a file name, or "" for a dotfile and a name ending in a dot.

    The suffix keeps its dot and its case, so lower it before comparing it.
    `PurePath.suffix` answers by the Python that runs it for `weights.` and `..pkl`, and a
    file whose suffix nothing asks for is read by no rule.
    """
    dot = name.rfind(".")
    return name[dot:] if 0 < dot < len(name) - 1 else ""


def folded(text: str) -> str:
    """Fold `text` as coarsely as any file system an archive is unpacked to compares names.

    Case and Unicode normalization are folded, as HFS+, APFS, NTFS and Linux casefolding fold
    them; the default-ignorable code points, which HFS+ and Linux casefolding drop, are
    dropped; and a dotless i, which NTFS upper-cases to `I`, is taken for an `i`.
    """
    caseless = unicodedata.normalize("NFD", text).casefold()
    return unicodedata.normalize("NFD", _IGNORED.sub("", caseless).replace(_DOTLESS_I, "i"))


def extracted_name(name: str) -> str:
    """Return the file name an extracting tool writes the member `name` as, folded.

    A backslash separates directories, as `unzip` and `bsdtar` take it; only the last part
    counts; trailing dots and spaces are dropped, as Windows drops them; and the rest is
    folded as `folded` folds it.
    """
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    # An ASCII name folds to its lower case, so only another pays for the full fold.
    return (base.lower() if base.isascii() else folded(base)).rstrip(". ")
