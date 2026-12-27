"""Load security contracts for a command, and wire what they demand into the run.

A contract that cannot be read stops the command that grades contracts with exit `3`,
like a profile that cannot be read: a document nobody could parse means the run's
invariants are unknown, and nothing ran. There it is never downgraded to a warning — the
whole value of writing an invariant down is that something fails when it is not checked.
A command that grades no contract checks no invariant either way, so it warns and goes on.

What a contract demands is *implied by* an assertion, unlike `trace.require:`, which
an operator states outright. That difference decides what happens when a policy
excludes the compiled rule: the implication goes with it, the stated demand does not.
"""

import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

import typer
from guardana.cli._stderr import say
from guardana.cli.exit_codes import ExitCode
from guardana.core.contract import ContractError, SecurityContract, load_contract
from guardana.core.formats.names import file_suffix
from guardana.core.profile import Profile
from guardana.core.registry import Registry, name_rule_ids
from guardana.core.rule import Rule
from guardana.core.runner import refused_by_this_run
from guardana.core.target import dimensions_of
from guardana.core.trace import Dimension
from guardana.rules.contract import ContractCompilation, compile_contract, compile_contracts

_SUFFIXES = (".yaml", ".yml")


@dataclass(frozen=True, slots=True)
class WiredContracts:
    """What the loaded contracts became once this run's policy had its say.

    Kept apart from `ContractCompilation`, which is the compiler's answer and knows
    nothing about a policy. Two questions, two owners: the compiler decides which
    assertions are about this execution, and this decides which of those the operator
    left switched on.
    """

    compilation: ContractCompilation
    excluded: tuple[str, ...]
    """Rule ids this run's policy or safety ceiling will not execute.

    Reported rather than merely subtracted. "1 assertion(s) apply to this execution"
    over a green report reads as "your invariant held", and said about a rule nothing
    ran it is false in the one direction this project cannot afford.
    """


def contract_paths(profile: Profile, extra: list[Path]) -> list[Path]:
    """Every contract file this run should load, from the profile and the flags.

    The profile's list first, so a `--contract` on the command line reads as an
    addition to the team's configuration rather than a replacement of it.
    """
    return [*(Path(p) for p in profile.contract_paths), *extra]


@dataclass(frozen=True, slots=True)
class ReadContracts:
    """Every contract that loaded, and a sentence for each file or path that did not."""

    contracts: tuple[SecurityContract, ...]
    problems: tuple[str, ...]


def read_contracts(paths: list[Path]) -> ReadContracts:
    """Read every contract, expanding directories, and collect what could not be read.

    A path, an entry, a subdirectory or a link that cannot be read is a problem naming it,
    and the rest is still read, so one run reports them all. A link to a directory is
    judged once every path is listed: a directory some path reads is no problem.

    The runs and the profile checks share this, so `config validate` cannot call a
    profile valid whose contracts a run then refuses.
    """
    listings = [_listing(path) for path in paths]
    walked = frozenset[tuple[int, int]]().union(*(listing.walked for listing in listings))
    contracts: list[SecurityContract] = []
    problems: list[str] = []
    for listing in listings:
        problems.extend(listing.problems)
        problems.extend(_link_problems(listing.links, walked))
        to_load = [(file, False) for file in listing.named]
        to_load += [(file, True) for file in listing.entries]
        for file, regular_only in to_load:
            try:
                contracts.append(load_contract(file, regular_only=regular_only))
            except ContractError as exc:
                problems.append(str(exc))
    return ReadContracts(tuple(contracts), tuple(problems))


def load_contracts_or_exit(paths: list[Path]) -> list[SecurityContract]:
    """Read every contract, or exit `3` naming each bad file."""
    read = read_contracts(paths)
    for problem in read.problems:
        say(f"error: {problem}")
    if read.problems:
        raise typer.Exit(code=ExitCode.INVALID_USAGE)
    return list(read.contracts)


def contract_conflicts(contracts: Sequence[SecurityContract]) -> tuple[str, ...]:
    """Return the refusal a run gives when two of `contracts` produce one rule id.

    Contracts about different AI systems never meet in one run, so each system a contract
    names is compiled for on its own, as the run about it does.
    """
    systems = dict.fromkeys(
        contract.applies_to.ai_system
        for contract in contracts
        if contract.applies_to.ai_system is not None
    )
    problems: list[str] = []
    for ai_system in systems or (None,):
        try:
            compile_contracts(contracts, ai_system)
        except ContractError as exc:
            problems.append(str(exc))
    return tuple(dict.fromkeys(problems))


def contract_files(path: Path) -> list[Path]:
    """Return the contract files a run reads for one configured path; none for a missing one.

    An entry the loader would refuse is listed too; what could not be listed is left out.
    """
    listing = _listing(path)
    return [*listing.named, *listing.entries]


@dataclass(frozen=True, slots=True)
class _Listing:
    """What one configured path holds, before anything is loaded."""

    named: tuple[Path, ...] = ()
    """The path itself when it is no directory, read as the operator gave it."""

    entries: tuple[Path, ...] = ()
    """Every entry named as a contract below a directory, whatever it turns out to be."""

    links: tuple[Path, ...] = ()
    """Links not named as contracts, which may lead to a directory nothing reads."""

    walked: frozenset[tuple[int, int]] = frozenset()
    """The device and inode of every directory that was listed."""

    problems: tuple[str, ...] = ()


def _listing(path: Path) -> _Listing:
    """Expand a directory of contracts, with a sentence for each path nothing can be read from.

    A missing path is a problem rather than contributing nothing. `--contract
    ./contracts/checkout.yaml` with a typo would otherwise run every built-in rule,
    grade none of the team's invariants, and exit `0` — the exact shape of gate the
    whole feature exists to make impossible. An entry that is no readable file is listed
    for the loader to refuse by name, and a directory that cannot be listed is a problem.
    """
    try:
        mode = path.stat().st_mode
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return _Listing(
            problems=(f"{path} does not exist, so the contract it names cannot be checked",)
        )
    except OSError as exc:
        uninspected = (
            f"{path} cannot be inspected ({exc.strerror or exc}), "
            f"so the contract it names cannot be checked"
        )
        return _Listing(problems=(uninspected,))
    if not stat.S_ISDIR(mode):
        return _Listing(named=(path,))
    listing = _walk(path)
    if listing.entries or listing.problems:
        return listing
    empty = f"{path} contains no .yaml or .yml contract, so nothing was loaded from it"
    return replace(listing, problems=(empty,))


def _walk(directory: Path) -> _Listing:
    """List every entry below `directory` named as a contract, and what the walk left out.

    A real subdirectory is walked whatever its name. A link never is: one named as a
    contract is an entry whatever it leads to, and any other is kept to be judged.
    """
    entries: list[Path] = []
    links: list[Path] = []
    problems: list[str] = []
    walked: set[tuple[int, int]] = set()
    pending = [directory]
    while pending:
        current = pending.pop()
        try:
            identity = _identity(current.stat())
            with os.scandir(current) as listed:
                found = list(listed)
        except OSError as exc:
            problems.append(
                f"{current} cannot be listed ({exc.strerror or exc}), "
                f"so the contracts in it cannot be checked"
            )
            continue
        if identity is not None:
            walked.add(identity)
        for entry in found:
            path = Path(entry.path)
            try:
                link = entry.is_symlink()
                subdirectory = not link and entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                problems.append(
                    f"{path} cannot be inspected ({exc.strerror or exc}), "
                    f"so the contracts it may hold cannot be checked"
                )
                continue
            if subdirectory:
                pending.append(path)
            elif file_suffix(entry.name).lower() in _SUFFIXES:
                entries.append(path)
            elif link:
                links.append(path)
    return _Listing(
        entries=tuple(sorted(entries)),
        links=tuple(sorted(links)),
        walked=frozenset(walked),
        problems=tuple(sorted(problems)),
    )


def _identity(status: os.stat_result) -> tuple[int, int] | None:
    """Return what tells one directory from every other, or None when nothing does.

    A file system that numbers no inodes reports `0` for each file, which is no identity.
    """
    return (status.st_dev, status.st_ino) if status.st_ino else None


def _link_problems(links: Sequence[Path], walked: frozenset[tuple[int, int]]) -> list[str]:
    """Name each link that may hide contracts: one nothing can follow, one to an unread directory.

    A link to a file is like any other file that is not named as a contract. A link to a
    directory that a configured path lists is read through that path.
    """
    problems: list[str] = []
    for link in links:
        try:
            target = link.stat()
        except OSError as exc:
            problems.append(
                f"{link} is a link that cannot be followed ({exc.strerror or exc}), "
                f"so Guardana cannot tell whether there are contracts behind it"
            )
            continue
        if stat.S_ISDIR(target.st_mode) and _identity(target) not in walked:
            problems.append(
                f"{link} is a link to a directory and is not followed, so the contracts "
                f"behind it cannot be checked — if it holds contracts, also name it as a "
                f"contract path; otherwise remove the link"
            )
    return problems


def wire_contracts(
    registry: Registry, profile: Profile, paths: list[Path], ai_system: str | None
) -> tuple[Profile, WiredContracts]:
    """Load, compile and register contracts; return the profile with what they demand.

    The profile comes back demanding every dimension an assertion needs that this run
    will actually check, which is how a contract's implicit requirement joins the
    operator's explicit `trace.require` without either side knowing about the other.
    """
    contracts = load_contracts_or_exit(paths)
    name_contract_rules(registry, contracts)
    try:
        compiled = compile_contracts(contracts, ai_system)
    except ContractError as exc:
        say(f"error: {exc}")
        raise typer.Exit(code=ExitCode.INVALID_USAGE) from exc
    for rule in compiled.rules:
        registry.register_rule(rule)
    refused = {rule.meta.id for rule in compiled.rules if refused_by_this_run(profile, rule)}
    running = [rule for rule in compiled.rules if rule.meta.id not in refused]
    excluded = tuple(rule.meta.id for rule in compiled.rules if rule.meta.id in refused)
    return profile.demanding(_dimensions_needed_by(running)), WiredContracts(compiled, excluded)


def name_contract_rules(registry: Registry, contracts: Sequence[SecurityContract]) -> None:
    """Name on `registry` every rule id the contracts compile to, whatever system each is about.

    An include pattern naming an assertion then matches on every run of the profile, the
    run about another AI system and a run that grades no trace included, while only the
    run about the contract's own system registers and executes the rule. A contract that
    does not compile names nothing; the command that reads it refuses it.
    """
    for contract in contracts:
        try:
            compiled = compile_contract(contract, contract.applies_to.ai_system)
        except ContractError:
            continue
        name_rule_ids(registry, (rule.meta.id for rule in compiled.rules))
        name_rule_ids(registry, (skip.rule_id for skip in compiled.skipped))


def name_profile_contract_rules(registry: Registry, profile: Profile, *, warn: bool) -> None:
    """Name on `registry` the rule ids of every contract the profile names that reads.

    With `warn`, each contract that does not read, and each refusal a run gives two that
    produce one rule id, is named on stderr, once and in one line.
    """
    read = read_contracts(contract_paths(profile, []))
    if warn:
        for problem in dict.fromkeys((*read.problems, *contract_conflicts(read.contracts))):
            say(f"warning: {problem}")
    name_contract_rules(registry, read.contracts)


def _dimensions_needed_by(rules: list[Rule]) -> tuple[Dimension, ...]:
    """Every dimension these rules need recorded, de-duplicated, in table order.

    Read back off the compiled rule rather than off the assertion, because the rule's
    capabilities are what the runner skips on. Deriving the demand from one and the
    skip from the other is how a run comes to require evidence for a check that was
    never going to consume it.
    """
    return tuple(
        dict.fromkeys(d for rule in rules for d in dimensions_of(rule.meta.required_capabilities))
    )


def describe_contracts(contracts: WiredContracts) -> list[str]:
    """Say what the contracts contributed, so a green report is never silent about them.

    Printed even when everything applied. A report that mentions contracts only when
    they fail leaves an operator unable to tell "my invariants held" from "my
    invariants were never loaded", which are the two readings of the same green tick.
    """
    compiled = contracts.compilation
    lines: list[str] = []
    if compiled.rules:
        lines.append(f"contracts: {len(compiled.rules)} assertion(s) apply to this execution")
    lines.extend(
        f"note: {rule_id} was excluded by this run's policy — not checked, and not a pass"
        for rule_id in contracts.excluded
    )
    lines.extend(
        f"note: {skip.detail} — not applicable, and not a pass" for skip in compiled.skipped
    )
    # The shortfall is deliberately not printed here. It reaches the result and is
    # printed from there with every other shortfall, so a reader never has to work
    # out whether two similar sentences describe one problem or two.
    return lines
