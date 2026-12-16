"""`guardana scan` exits by what an archive one level inside another holds.

A pickle that runs code one level down fails the run; a benign nested archive passes it;
one nested deeper, or one that cannot be read, leaves the run indeterminate.
"""

import io
import zipfile
from pathlib import Path

import pytest
from _zip_entries import write_entry
from guardana.cli.exit_codes import ExitCode
from guardana.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()

_SYSTEM = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
_CLEAN = b"\x80\x02}q\x00."


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            write_entry(archive, name, data)
    return buffer.getvalue()


_CASES = {
    "malicious-one-level-down": (
        _zip({"inner.zip": _zip({"evil.pkl": _SYSTEM})}),
        ExitCode.POLICY_FAILED,
    ),
    "benign-one-level-down": (_zip({"inner.zip": _zip({"w.pkl": _CLEAN})}), ExitCode.OK),
    "two-levels-down": (
        _zip({"a.zip": _zip({"b.zip": _zip({"evil.pkl": _SYSTEM})})}),
        ExitCode.INDETERMINATE,
    ),
    "unreadable-one-level-down": (
        _zip({"inner.zip": b"PK\x03\x04" + bytes(64)}),
        ExitCode.INDETERMINATE,
    ),
}


@pytest.mark.parametrize("case", _CASES)
def test_scan_exits_by_what_a_nested_archive_holds(tmp_path: Path, case: str) -> None:
    content, expected = _CASES[case]
    (tmp_path / "release.zip").write_bytes(content)

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == expected, result.output
