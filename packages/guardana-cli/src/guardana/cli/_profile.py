from pathlib import Path

import typer
from guardana.cli._stderr import say
from guardana.cli.exit_codes import ExitCode
from guardana.core.profile import (
    PRESET_NAMES,
    Profile,
    ProfileError,
    default_profile,
    load_profile,
    preset,
)

PRESET_HELP = "Named policy preset: " + "|".join(PRESET_NAMES)
"""The `--preset` help every command shows, built from the presets that exist."""


def resolve_profile(profile_path: Path | None, preset_name: str | None) -> Profile:
    """Choose the active profile: a named preset, a `guardana.yaml`, or the default.

    `--profile` and `--preset` are mutually exclusive — passing both is a usage
    error, not a silent precedence rule.

    A profile that cannot be parsed exits `INVALID_USAGE`, never the gate's code:
    a typo in `guardana.yaml` must not read as a security finding.
    """
    if profile_path is not None and preset_name is not None:
        raise typer.BadParameter("pass either --profile or --preset, not both")
    try:
        if preset_name is not None:
            return preset(preset_name)
        if profile_path is not None:
            return load_profile(profile_path)
    except (ProfileError, ValueError) as exc:
        say(f"error: {exc}")
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc
    return default_profile()
