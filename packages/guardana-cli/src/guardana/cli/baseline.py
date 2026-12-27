"""`guardana baseline create|verify|update` — accepted risk with an owner and an end date."""

import stat
from collections.abc import Iterable, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from guardana.cli._atomic import write_whole
from guardana.cli._exit import refuse_invalid_profile
from guardana.cli._paths import (
    inspect_or_exit,
    is_directory,
    is_file,
    refuse_an_uninspectable_destination,
)
from guardana.cli._plugins import (
    AllowPluginOption,
    PluginsOption,
    ResolvedTrust,
    hint_refused_plugins,
    resolve_trust,
)
from guardana.cli._profile import PRESET_HELP, resolve_profile
from guardana.cli._profile_files import profile_file_inputs
from guardana.cli._rules_loading import load_custom_rules
from guardana.cli._sidecar import kept_by_a_run, same_file
from guardana.cli._target_locator import resolve_target
from guardana.cli.exit_codes import ExitCode, code_for
from guardana.core.formats._stream import read_regular
from guardana.core.gate import GateOutcome, open_questions, refused_by
from guardana.core.profile import Policy, Profile, ProfileError
from guardana.core.redaction import EvidenceRedactor
from guardana.core.registry import Registry
from guardana.core.report import (
    BaselineError,
    ScanResult,
    relativize_findings,
    serialize_baseline,
    split_ref,
)
from guardana.core.report.baseline import (
    BASELINE_VERSION,
    Baseline,
    Waiver,
    apply_baseline,
    read_baseline,
    windows_fingerprint,
)
from guardana.core.report.load import MAX_REPORT_BYTES, ReportLoadError, load_report
from guardana.core.runner import Runner
from guardana.core.target import ArtifactTarget, TargetKind
from guardana.core.target.scope import IGNORE_FILE, FileScope
from guardana.core.verify import exchanges_path
from guardana.report._digest import is_unchanged_report

baseline_app = typer.Typer(
    help="Create, check and refresh the findings a project has accepted.",
    no_args_is_help=True,
)

_DEFAULT = Path("guardana-baseline.yaml")

_LARGEST_BASELINE_READ = 16 * 1024 * 1024
"""A listed file larger than this is never read to learn whether it is a baseline.

A baseline is a list of waivers a person reviews; a file this size is a model or a dataset.
"""


def _scan(
    path: Path | None,
    prof: Profile,
    resolved: ResolvedTrust,
    locator: str | None,
    options: Sequence[str],
) -> ScanResult:
    registry = Registry.discover(resolved.trust)
    hint_refused_plugins(registry, resolved)
    load_custom_rules(registry, prof, [])
    target = resolve_target(
        registry,
        locator=locator,
        options=options,
        kind=TargetKind.ARTIFACT,
        fallback=lambda: _path_target(path, prof.path_excludes),
    )
    try:
        result = Runner(registry=registry, profile=prof).run(target)
    except ProfileError as exc:
        raise refuse_invalid_profile(exc) from exc
    result = relativize_findings(result, Path.cwd())
    return EvidenceRedactor(prof.privacy).redact_result(result)


def _path_target(path: Path | None, excludes: tuple[str, ...]) -> ArtifactTarget:
    """Build a baseline's legacy path target without accepting a missing tree."""
    if path is None:
        raise typer.BadParameter("pass a path to scan, or --target scheme://locator")
    if inspect_or_exit(path, "nothing was scanned") is None:
        raise typer.BadParameter(f"{path} does not exist, so there is nothing to scan")
    return ArtifactTarget(path, excludes=excludes)


def ignore_file_of(path: Path | None) -> Path | None:
    """Return the `.guardanaignore` a scan of `path` reads, or None for a file or no path."""
    return path / IGNORE_FILE if path is not None and is_directory(path) else None


def refuse_a_baseline_over_an_input(
    flag: str, written: Path | None, inputs: Iterable[tuple[str | None, Path | None]]
) -> None:
    """Exit `3` when the baseline `flag` names would replace a file this command reads.

    Each input carries the flag or profile key that names it, or None for a file the
    command reads of its own accord. A directory is not an input here.
    """
    if written is None:
        return
    for name, given in inputs:
        if given is None or is_directory(given) or not same_file(written, given):
            continue
        described = "which this command reads" if name is None else f"which {name} names"
        typer.echo(
            f"error: {flag} {written} is {given}, {described}, and the baseline would "
            f"replace it — choose another {flag}",
            err=True,
        )
        raise typer.Exit(code=ExitCode.INVALID_USAGE)


def refuse_a_baseline_over_a_scanned_file(
    flag: str, written: Path, scope: FileScope | None
) -> None:
    """Exit `3` when the baseline would replace a file the scan listed, unless that is a baseline.

    Snapshotting a tree into a baseline inside it, and re-running that over the baseline it
    wrote before, is the documented way to refresh one; any other listed file is part of
    what was scanned.
    """
    if scope is None or not written.is_file():
        return
    listed = next((Path(file) for file in scope.files if same_file(written, Path(file))), None)
    if listed is None or _reads_as_a_baseline(written):
        return
    typer.echo(
        f"error: {flag} {written} is {listed}, which this scan read, and the baseline would "
        f"replace it — choose another {flag}",
        err=True,
    )
    raise typer.Exit(code=ExitCode.INVALID_USAGE)


def _reads_as_a_baseline(path: Path) -> bool:
    """Whether `path` holds a baseline document this version reads, waivers and all."""
    try:
        if path.stat().st_size > _LARGEST_BASELINE_READ:
            return False
        read_baseline(path)
    except (OSError, BaselineError):
        return False
    return True


def refuse_a_report_over_a_scanned_file(
    flag: str, written: Path | None, scope: FileScope | None
) -> None:
    """Exit `3` when the report or its sidecar would replace a file the scan read.

    An earlier report is the exception: `guardana scan . --output run.json` run again
    replaces the run it wrote before, and the exchanges a run beside it records, which the
    scan also lists. Whether a file is such a report is read from its content, never its
    name; a SARIF or JUnit report has to match the digest it carries, so that nothing added
    to it since is lost. A text report carries none, so it is a scanned file like the rest,
    and the message says what to do when an earlier scan left it there.
    """
    if written is None or scope is None:
        return
    for target, earlier in (
        (written, _reads_as_a_report),
        (exchanges_path(written), kept_by_a_run),
    ):
        if not is_file(target):
            continue
        listed = next((Path(file) for file in scope.files if same_file(target, Path(file))), None)
        if listed is None or earlier(target):
            continue
        advice = (
            f"if an earlier scan wrote it, remove it before scanning again; otherwise "
            f"choose another {flag}"
            if target is written
            else f"choose another {flag}"
        )
        typer.echo(
            f"error: {flag} {written} would replace {listed}, which this scan read — {advice}",
            err=True,
        )
        raise typer.Exit(code=ExitCode.INVALID_USAGE)


def _reads_as_a_report(path: Path) -> bool:
    """Whether `path` holds a saved run, or a SARIF or JUnit report nobody changed since."""
    try:
        load_report(path)
    except (OSError, ReportLoadError):
        return _holds_an_unchanged_report(path)
    return True


def _holds_an_unchanged_report(path: Path) -> bool:
    try:
        data = read_regular(path, MAX_REPORT_BYTES)
    except OSError:
        return False
    return len(data) <= MAX_REPORT_BYTES and is_unchanged_report(data)


def refuse_an_incomplete_baseline(result: ScanResult, policy: Policy, destination: Path) -> None:
    """End the command without writing `destination` when the run is not entitled to a baseline.

    The gate's own open questions decide, with `fail_on_error` held on: a baseline reads
    a check's silence as its answer, so a check that did not run leaves a gap whatever
    the profile tolerates in a scan. Exits as the run itself would, `2` unless it stopped.
    """
    refused = refused_by(open_questions(result), replace(policy.fail_on, fail_on_error=True))
    if not refused:
        return
    for error in result.errors:
        typer.echo(f"error: {error.source} did not run ({error.stage}): {error.reason}", err=True)
    typer.echo(
        f"error: nothing was written to {destination} — a baseline is a snapshot of what a "
        f"complete run saw, and this run left open: {', '.join(refused)}",
        err=True,
    )
    raise typer.Exit(code=code_for(GateOutcome.INDETERMINATE, result.stopped_by))


def _report_health(baseline: Baseline) -> int:
    """Print what is wrong with a baseline and return how many problems there were.

    Both conditions are things a team wants to hear about before a gate goes red
    on their behalf: a waiver that lapsed, and one nobody ever wrote a reason for.
    """
    problems = 0
    today = datetime.now(UTC).date()
    for waiver in baseline.expired(today):
        typer.echo(
            f"expired: {waiver.fingerprint} ({waiver.rule or 'unknown rule'}) lapsed on "
            f"{waiver.expires} — it no longer waives anything"
        )
        problems += 1
    for waiver in baseline.unreviewed:
        typer.echo(
            f"unreviewed: {waiver.fingerprint} ({waiver.rule or 'unknown rule'}) has no "
            f"reason or approver written, or still the generated placeholder — an accepted "
            f"risk needs a reason and an owner"
        )
        problems += 1
    return problems


def create(  # noqa: PLR0913, PLR0917 — one typer.Option per CLI flag; this is the command's surface
    path: Annotated[Path | None, typer.Argument(help="Directory to scan")] = None,
    output: Annotated[Path, typer.Option("--output", help="Where to write it")] = _DEFAULT,
    profile: Annotated[Path | None, typer.Option(help="guardana.yaml path")] = None,
    preset: Annotated[str | None, typer.Option(help=PRESET_HELP)] = None,
    plugins: PluginsOption = None,
    allow_plugin: AllowPluginOption = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Installed artifact target as scheme://locator."),
    ] = None,
    target_option: Annotated[
        list[str],
        typer.Option("--target-option", help="Non-secret key=value for --target; repeatable."),
    ] = [],  # noqa: B006 — typer builds the option from a literal default
) -> None:
    """Write a baseline waiving every finding a scan produces right now.

    The file it writes is deliberately not usable as-is: every waiver carries
    placeholder text for the reason and the approver. A baseline nobody edited is
    a list of findings somebody silenced, and it should look like one.
    """
    if target is not None and path is not None:
        raise typer.BadParameter("pass either a path or --target, not both")
    refuse_a_baseline_over_an_input(
        "--output", output, [(None, path), (None, profile), (None, ignore_file_of(path))]
    )
    refuse_an_uninspectable_destination(output, "the baseline")
    prof = resolve_profile(profile, preset)
    refuse_a_baseline_over_an_input("--output", output, profile_file_inputs(prof))
    resolved = resolve_trust(plugins, allow_plugin, prof)
    result = _scan(path, prof, resolved, target, target_option)
    refuse_a_baseline_over_a_scanned_file("--output", output, result.scope)
    refuse_an_incomplete_baseline(result, prof.policy, output)
    _write_whole_or_exit(output, serialize_baseline(result))
    count = len(result.findings)
    typer.echo(
        f"wrote {count} waiver(s) to {output}\n"
        f"Edit every 'reason' and 'approved_by', and set an 'expires' date so each "
        f"acceptance is revisited rather than forgotten."
    )


def verify(
    file: Annotated[Path, typer.Argument(help="Baseline file to check")] = _DEFAULT,
) -> None:
    """Report expired and unreviewed waivers without running a scan.

    Exits `1` when the file has problems: they are things a person accepted and
    must revisit, which is a policy failure rather than an unanswerable question.
    """
    try:
        baseline = read_baseline(file)
    except BaselineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc
    problems = _report_health(baseline)
    active = len(baseline.active())
    typer.echo(f"{len(baseline.waivers)} waiver(s), {active} still active.")
    if problems:
        raise typer.Exit(code=ExitCode.POLICY_FAILED)


def update(  # noqa: PLR0913, PLR0917 — one typer.Option per CLI flag; this is the command's surface
    path: Annotated[Path | None, typer.Argument(help="Directory to scan")] = None,
    file: Annotated[Path, typer.Option("--file", help="Baseline to refresh")] = _DEFAULT,
    profile: Annotated[Path | None, typer.Option(help="guardana.yaml path")] = None,
    preset: Annotated[str | None, typer.Option(help=PRESET_HELP)] = None,
    plugins: PluginsOption = None,
    allow_plugin: AllowPluginOption = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Installed artifact target as scheme://locator."),
    ] = None,
    target_option: Annotated[
        list[str],
        typer.Option("--target-option", help="Non-secret key=value for --target; repeatable."),
    ] = [],  # noqa: B006 — typer builds the option from a literal default
) -> None:
    """Drop waivers for findings that no longer occur, keeping the rest untouched.

    Deliberately one-directional: it removes waivers that are no longer needed and
    never adds new ones. Adding is what `create` does, and it should be a decision
    somebody makes rather than something an update does on their behalf.

    A waiver is removed only when this run could have reported its finding: its rule
    ran without reporting its file as unverified and, for a file run, its file was
    listed or, when a path was scanned, no longer exists under that path. A waiver that
    names no location stays while its rule reports any file as unverified. Any other
    waiver is kept and named, because a check that did not look cannot say the finding
    is gone.
    """
    if target is not None and path is not None:
        raise typer.BadParameter("pass either a path or --target, not both")
    prof = resolve_profile(profile, preset)
    resolved = resolve_trust(plugins, allow_plugin, prof)
    try:
        baseline = read_baseline(file)
    except BaselineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc
    result = _scan(path, prof, resolved, target, target_option)
    # This command decides a finding is fixed by not seeing it, and a check that did
    # not run produces exactly that absence, so an incomplete run would delete a
    # waiver together with the reason and the approver a person wrote.
    refuse_an_incomplete_baseline(result, prof.policy, file)
    current = {f.fingerprint for f in result.findings}
    waivers, merged = _one_per_finding(baseline.waivers, result, current)
    unexamined = {
        w.fingerprint: why
        for w in waivers
        if w.fingerprint not in current and (why := _not_examined(w, result, path)) is not None
    }
    kept = [w for w in waivers if w.fingerprint in current or w.fingerprint in unexamined]
    dropped = [w for w in waivers if w not in kept]
    _write_waivers(
        file,
        kept,
        baseline.version if any(w.legacy_path for w in kept) else BASELINE_VERSION,
    )
    for waiver in kept:
        if waiver.fingerprint in unexamined:
            typer.echo(
                f"kept: {waiver.fingerprint} ({waiver.rule or 'unknown rule'}) — "
                f"{unexamined[waiver.fingerprint]}, so whether it is fixed is unknown"
            )
    for waiver in merged:
        typer.echo(
            f"removed: {waiver.fingerprint} ({waiver.rule or 'unknown rule'}) waives a finding "
            f"another waiver in this file already waives"
        )
    for waiver in dropped:
        gone = _deleted_from(waiver, path)
        typer.echo(
            f"removed: {waiver.fingerprint} ({waiver.rule or 'unknown rule'}) — "
            f"{gone} is no longer in the scanned tree"
            if gone is not None
            else f"removed: {waiver.fingerprint} ({waiver.rule or 'unknown rule'}) is fixed"
        )
    remaining = replace(baseline, waivers=tuple(kept))
    unwaived = apply_baseline(result, remaining.active(), remaining.active_legacy()).findings
    typer.echo(
        f"{len(kept)} waiver(s) kept, {len(dropped) + len(merged)} removed, "
        f"{len(unexamined)} of the kept "
        f"not re-examined. {len(unwaived)} finding(s) are not waived by this file."
    )


def _one_per_finding(
    waivers: Sequence[Waiver], result: ScanResult, current: set[str]
) -> tuple[list[Waiver], list[Waiver]]:
    """Rewrite each Windows waiver, and set aside one that lands on a finding already waived.

    A file used on two platforms can hold a waiver for one finding from each. Only a
    rewritten waiver can be set aside, and only for one still active, so a merge never
    starts failing a waived finding and never touches what was written for that finding.
    """
    today = datetime.now(UTC).date()
    pairs = [(waiver, _respelled(waiver, result, current)) for waiver in waivers]
    active: set[str] = set()
    landed: dict[str, tuple[Waiver, Waiver]] = {}
    for pair in pairs:
        waiver, rewritten = pair
        if rewritten.fingerprint == waiver.fingerprint:
            if not rewritten.is_expired(today):
                active.add(rewritten.fingerprint)
            continue
        held = landed.get(rewritten.fingerprint)
        if held is None or (held[1].is_expired(today) and not rewritten.is_expired(today)):
            landed[rewritten.fingerprint] = pair
    kept: list[Waiver] = []
    merged: list[Waiver] = []
    for pair in pairs:
        waiver, rewritten = pair
        fingerprint = rewritten.fingerprint
        if fingerprint == waiver.fingerprint or (
            landed[fingerprint] is pair and fingerprint not in active
        ):
            kept.append(rewritten)
        else:
            merged.append(waiver)
    return kept, merged


def _respelled(waiver: Waiver, result: ScanResult, current: set[str]) -> Waiver:
    r"""Rewrite a Windows waiver an older version wrote with the finding it still waives.

    The finding's own fingerprint and location replace the ones hashed over `\`, so the
    file can be written as the current version; the reason, approver and expiry stay. A
    finding carrying the waiver's own fingerprint means no rewrite is needed: its `\` is
    part of a file name on Linux or macOS.
    """
    if not waiver.legacy_path:
        return waiver
    if waiver.fingerprint in current:
        return replace(waiver, legacy_path=False)
    match = next((f for f in result.findings if windows_fingerprint(f) == waiver.fingerprint), None)
    if match is None:
        return waiver
    return replace(
        waiver, fingerprint=match.fingerprint, location=match.target_ref, legacy_path=False
    )


def _locations(waiver: Waiver) -> list[str]:
    r"""Return where `waiver` may point: as written, and with `/` when Windows may have written it.

    The spelling with `/` comes first, the one a report names. On Linux or macOS a `\` can
    be part of the file's name, so the location as written is still a candidate.
    """
    if not waiver.legacy_path:
        return [waiver.location]
    return [waiver.location.replace("\\", "/"), waiver.location]


def _not_examined(waiver: Waiver, result: ScanResult, root: Path | None) -> str | None:
    """Say why `result` could not have reported `waiver`'s finding, or None when it could.

    `root` is the path a path run scanned, and None for a `--target` run.
    """
    why = _rule_could_not_say(waiver, result)
    if why is not None:
        return why
    if result.scope is None or not waiver.location:
        return None
    heads = [split_ref(location)[0].split("#", 1)[0] for location in _locations(waiver)]
    listed = set(result.scope.files)
    if any(head in listed or head.rsplit(":", 1)[0] in listed for head in heads):
        return None
    if _deleted_from(waiver, root) is not None:
        return None
    return f"this run did not list {heads[0]}"


def _rule_could_not_say(waiver: Waiver, result: ScanResult) -> str | None:
    """Say why `waiver`'s rule could not have shown its finding gone, or None when it could."""
    if not waiver.rule:
        return "it names no rule, so no run can show its finding is gone"
    if waiver.rule not in result.rules_run:
        return f"{waiver.rule} did not run"
    unread = _left_unverified(waiver, result)
    return None if unread is None else f"{waiver.rule} reported {unread} as unverified"


def _left_unverified(waiver: Waiver, result: ScanResult) -> str | None:
    """Return a ref `waiver`'s rule reported as unverified where its finding may be, else None.

    A waiver that names no location may be about any of them, and one inside a reported
    file, such as an archive member, is as unread as the file.
    """
    unread = [
        split_ref(f.target_ref)[0].split("#", 1)[0]
        for f in result.unverified
        if f.rule_id == waiver.rule
    ]
    if not waiver.location:
        return unread[0] if unread else None
    heads = [split_ref(location)[0].split("#", 1)[0] for location in _locations(waiver)]
    return next(
        (ref for ref in unread for head in heads if head == ref or head.startswith(f"{ref}:")),
        None,
    )


def _deleted_from(waiver: Waiver, root: Path | None) -> str | None:
    """Return the file `waiver` names when it is gone from the scanned `root`, else None.

    The location is read as `create` wrote it, relative to the working directory. Only
    a path under `root` that the filesystem reports missing, in a directory that still
    exists under `root`, counts: a file that exists but was not listed, a broken symlink,
    one that cannot be checked, or one whose whole directory is gone stays in doubt.
    """
    if root is None or not waiver.location or "#" in waiver.location:
        return None
    # Only the first spelling can prove a file gone: where `\\` is no separator, the name a
    # Windows build wrote is missing whether or not the file it means is there.
    path, _line = split_ref(_locations(waiver)[0])
    try:
        base = Path.cwd().resolve()
        top = root.resolve()
    except (OSError, RuntimeError):
        return None
    # An archive member is spelled `archive:member`, so the archive must be gone too.
    outer = path.rsplit(":", 1)[0]
    if not _directory_under((base / outer).parent, top):
        # Without the directory the location may be spelled from another working
        # directory than `create` ran in, so a missing candidate proves nothing.
        return None
    if all(_missing_under(base / spelled, top) for spelled in {path, outer}):
        return path
    return None


def _directory_under(candidate: Path, top: Path) -> bool:
    """Whether `candidate` is `top` or lies under it and is a directory, not a link to one."""
    if candidate != top and top not in candidate.parents:
        return False
    try:
        return stat.S_ISDIR(candidate.lstat().st_mode)
    except OSError:
        return False


def _missing_under(candidate: Path, top: Path) -> bool:
    """Whether `candidate` lies under `top` and does not exist there, not even as a link."""
    if candidate != top and top not in candidate.parents:
        return False
    try:
        if not candidate.resolve().is_relative_to(top):
            return False
    except (OSError, RuntimeError):
        return False
    try:
        candidate.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _write_waivers(file: Path, waivers: Sequence[Waiver], version: int) -> None:
    r"""Write `waivers` as a baseline of `version`.

    A waiver Windows wrote with `\` that could not be rewritten keeps its file's own
    version, since only a version before 3 reads its fingerprint the Windows way.
    """
    import yaml  # noqa: PLC0415

    body = [
        {
            "fingerprint": w.fingerprint,
            "rule": w.rule,
            "location": w.location,
            "reason": w.reason,
            "approved_by": w.approved_by,
            "expires": w.expires.isoformat() if w.expires else None,
        }
        for w in waivers
    ]
    _write_whole_or_exit(
        file, yaml.safe_dump({"version": version, "waivers": body}, sort_keys=False)
    )


def _write_whole_or_exit(destination: Path, text: str) -> None:
    """Replace `destination` with `text` whole, or exit `3` with the file as it was."""
    try:
        write_whole(destination, text.encode("utf-8"))
    except OSError as exc:
        typer.echo(f"error: could not write the baseline to {destination}: {exc}", err=True)
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc


baseline_app.command(name="create")(create)
baseline_app.command(name="verify")(verify)
baseline_app.command(name="update")(update)
