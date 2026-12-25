"""`guardana import-observations` — carry somebody else's results in as claims, not verdicts.

This command **never exits 0, by design.** It produces evidence, not a verdict:
Guardana did not send the prompt, did not see the reply, and cannot grade what it did
not observe, so every claim lands in `unverified` and the gate is `indeterminate`
because no rule ran. Do not gate a build on it — gate on `probe`, `scan` or
`analyze-trace`, and use this to put another tool's findings beside those.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from guardana.cli._formats import OutputFormat
from guardana.cli._outputs import (
    IMPORT_REFUSAL,
    emit_report,
    print_verdict,
    refuse_installed_reporter,
    warn_without_a_reporter,
)
from guardana.cli._paths import inspect_or_exit, refuse_an_uninspectable_destination
from guardana.cli._profile import PRESET_HELP, resolve_profile
from guardana.cli._profile_files import profile_file_inputs
from guardana.cli._reporting import check_reporter_url, submit_safely
from guardana.cli._run_meta import build_manifest, detect_deployment
from guardana.cli._sidecar import (
    refuse_writing_over_an_input,
    refuse_writing_over_named_inputs,
)
from guardana.cli.exit_codes import ExitCode
from guardana.core._path_spelling import portable_ref
from guardana.core.gate import gate_outcome
from guardana.core.manifest import SourceKind, TargetIdentity
from guardana.core.plugins import PluginMode, PluginTrust
from guardana.core.redaction import EvidenceRedactor, RedactionPolicy, at_redacted_mode
from guardana.core.registry import Registry
from guardana.core.report import CheckError, ScanResult
from guardana.core.target import TargetKind, display_url
from guardana.core.trace import (
    ObservationDialect,
    ObservationRead,
    TraceLoadError,
    read_observations,
)
from guardana.core.trace.claims import claims_of
from guardana.report import get_renderer


def import_observations(  # noqa: PLR0913, PLR0917 — one typer.Option per CLI flag
    results: Annotated[
        Path, typer.Argument(help="Results file from garak, promptfoo or a harness")
    ],
    producer: Annotated[
        ObservationDialect | None,
        typer.Option(
            "--producer",
            help="garak|promptfoo|generic. Detected from the file's structure when not given.",
        ),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option(
            "--target",
            help="What the other tool was pointed at; overrides the document's top-level target.",
        ),
    ] = None,
    profile: Annotated[Path | None, typer.Option(help="guardana.yaml path")] = None,
    preset: Annotated[str | None, typer.Option(help=PRESET_HELP)] = None,
    format: Annotated[
        OutputFormat, typer.Option(help="human|json|sarif|junit")
    ] = OutputFormat.human,
    reporter: Annotated[
        str | None, typer.Option(help="Collector URL to forward the claims to, e.g. server://URL")
    ] = None,
    ai_system: Annotated[
        str | None,
        typer.Option("--ai-system", help="Which AI system these results are about. Never guessed."),
    ] = None,
    environment: Annotated[
        str | None,
        typer.Option("--environment", help="Where it runs, e.g. production. Never guessed."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Write the report to this file (needed by `guardana diff`)."),
    ] = None,
) -> None:
    """Import another tool's results as unverified claims, with their provenance intact.

    The registry built here runs no rule at all — it exists only so `build_manifest`
    can record that nothing ran. `PluginTrust(mode=DISABLED)` is hard-coded rather than
    exposed as `--plugins`, on purpose: there is no third-party code for this command to
    trust or refuse, so a flag implying otherwise would be decoration. Every command that
    actually evaluates a rule takes `--plugins`/`--allow-plugin` instead — see
    `guardana.cli._plugins.resolve_trust`.
    """
    refuse_installed_reporter(reporter, IMPORT_REFUSAL)
    refuse_writing_over_an_input(output, [results, profile])
    refuse_an_uninspectable_destination(output, "the report")
    check_reporter_url(reporter)
    prof = resolve_profile(profile, preset)
    refuse_writing_over_named_inputs(output, profile_file_inputs(prof))
    warn_without_a_reporter(prof.delivery_required, reporter)
    read = _read_or_exit(results, producer)
    started_at = datetime.now(UTC)
    reference = (
        target
        or _declared_target(read, prof.privacy)
        or f"{read.provenance.producer}:{portable_ref(str(results))}"
    )
    result = ScanResult(
        findings=(),
        rules_run=(),
        rules_skipped=(),
        unverified=claims_of(read, reference),
        errors=tuple(
            CheckError(source=portable_ref(str(results)), stage="load", reason=reason)
            for reason in read.unreadable
        ),
    )
    result = EvidenceRedactor(prof.privacy).redact_result(result)
    for line in _describe(read):
        typer.echo(line, err=True)

    outcome = gate_outcome(result, prof.policy)
    deployment = detect_deployment(ai_system, environment, None)
    run = build_manifest(
        Registry.discover(PluginTrust(mode=PluginMode.DISABLED)),
        prof,
        result,
        target_kind=TargetKind.ENDPOINT,
        target_ref=reference,
        gate=outcome,
        started_at=started_at,
        # The identity carries no fingerprint on purpose: Guardana never saw this
        # target, and a digest of a string somebody typed would look like an
        # attestation of what was verified. `fingerprint_inputs=()` says so.
        identity=TargetIdentity(
            kind=TargetKind.ENDPOINT,
            ref=reference,
            fingerprint_inputs=(),
            document=read.provenance.document,
        ),
        deployment=deployment,
        source_kind=SourceKind.IMPORTED_TRACE,
    )
    emit_report(get_renderer(format.value, run=run).render(result), output, format.value)
    if reporter:
        acknowledged = submit_safely(
            reporter,
            result,
            source=str(results),
            deployment=deployment,
            run=run,
            required=prof.delivery_required,
        )
        if prof.delivery_required and not acknowledged:
            print_verdict(outcome, ExitCode.INDETERMINATE)
            raise typer.Exit(code=ExitCode.OUTPUT_FAILED)
    # Always non-zero, and always this code. No rule ran, so "the policy passed" is a
    # sentence this run is not entitled to — see the module docstring.
    raise typer.Exit(code=ExitCode.INDETERMINATE)


def _declared_target(read: ObservationRead, privacy: RedactionPolicy) -> str | None:
    """Spell the target the document declares as a probe records a URL, without its secrets.

    The document is a third party's and no plugin owns its scheme, so any `scheme://` value
    is read as a URL and loses its userinfo, fragment and query as `display_url` drops them
    from http(s). Any other span a pattern recognises is redacted.
    """
    if read.target is None:
        return None
    named = read.target
    scheme, separator, rest = named.partition("://")
    if separator:
        shown = display_url(f"https://{rest}")
        named = (
            f"{scheme}://{shown.removeprefix('https://')}"
            if shown.startswith("https://")
            else shown
        )
    return at_redacted_mode(privacy).redact_spans(named)


def _read_or_exit(path: Path, dialect: ObservationDialect | None) -> ObservationRead:
    """Read the results file, or exit `3` naming what was wrong with it."""
    if inspect_or_exit(path, "nothing was imported") is None:
        typer.echo(f"error: {path} does not exist, so there is nothing to import", err=True)
        raise typer.Exit(code=ExitCode.INVALID_USAGE)
    try:
        return read_observations(path, dialect)
    except TraceLoadError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc


def _describe(read: ObservationRead) -> list[str]:
    """Say what was imported, what was not, and why none of it is a Guardana verdict.

    The counts are the honest part. A file with four claims and two hundred passing
    results has to be able to say where the other hundred and ninety-six went, or the
    import looks like the whole file.
    """
    lines = [
        f"imported {len(read.observations)} claim(s) from {read.provenance.describe()} into the "
        f"unverified channel — Guardana did not send these prompts and has not graded them"
    ]
    if read.passed:
        lines.append(
            f"note: {read.passed} result(s) the producer marked as passing were not imported — "
            f"a pass is not a finding"
        )
    if read.skipped_metadata:
        lines.append(
            f"note: {read.skipped_metadata} record(s) were setup or raw-attempt records, not "
            f"verdicts, and were not imported"
        )
    if read.unreadable:
        lines.append(
            f"warning: {len(read.unreadable)} record(s) could not be read and are in the errors "
            f"channel; a dropped record is a failing check that disappears"
        )
    return lines
