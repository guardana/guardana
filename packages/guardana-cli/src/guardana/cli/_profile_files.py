"""Read the files a profile names, through the loaders the runs use.

`config validate`, `config explain` and `doctor --profile` share this, so none of them
can call a profile valid whose contracts, calibrations or rules a run then refuses.
"""

import io
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml
from guardana.cli._contracts import (
    ReadContracts,
    contract_conflicts,
    contract_files,
    contract_paths,
    name_contract_rules,
    read_contracts,
)
from guardana.cli._paths import is_directory
from guardana.cli._rules_loading import rule_path_problems
from guardana.core._yaml import load_yaml
from guardana.core.dataset import DatasetError, resolve_dataset_path
from guardana.core.formats._stream import open_regular_raw
from guardana.core.manifest.build import ProfileCalibrations, read_profile_calibrations
from guardana.core.profile import Profile, ProfileError
from guardana.core.registry import Registry, yaml_rule_files
from guardana.core.runner import refuse_unmatched_includes

NamedFile = tuple[str, Path]
"""A file a command reads, and the flag or profile key that names it, for a message."""


@dataclass(frozen=True, slots=True)
class ProfileFiles:
    """What the files a profile names contain, and every reason a run would refuse them."""

    contracts: ReadContracts
    calibrations: ProfileCalibrations
    rule_paths: tuple[str, ...]
    """One sentence per `rules.paths` entry a run would load nothing from, and per rule file
    or rule in them that would fail to load."""
    includes: tuple[str, ...] = ()
    """The refusal a run gives an include pattern that matches none of the loaded rules."""
    conflicts: tuple[str, ...] = ()
    """The refusal a run gives contracts that load and produce one rule id between them."""

    @property
    def problems(self) -> tuple[str, ...]:
        """Every problem: contracts, conflicts, calibrations, rule paths, then include patterns."""
        return (
            *self.contracts.problems,
            *self.conflicts,
            *self.calibrations.problems,
            *self.rule_paths,
            *self.includes,
        )

    def loaded_contracts(self) -> list[dict[str, object]]:
        """Describe each contract that loaded: its name, file, size and system."""
        return [
            {
                "name": contract.name,
                "source": contract.source,
                "assertions": len(contract.assertions),
                "ai_system": contract.applies_to.ai_system,
            }
            for contract in self.contracts.contracts
        ]

    def calibrated_evaluators(self) -> dict[str, str]:
        """Name the file each calibrated evaluator's measurement came from."""
        return {
            evaluator: str(path) for evaluator, path in sorted(self.calibrations.sources.items())
        }


def read_profile_files(profile: Profile, registry: Registry) -> ProfileFiles:
    """Load every contract, calibration and rule the profile names, collecting problems.

    The rules are loaded into `registry`, which discovery built under the run's trust;
    the include patterns are then checked against every rule it holds and every rule the
    contracts compile to, as a run checks them. A rule a run loads only from `--rules`
    is not among them.
    """
    contracts = read_contracts(contract_paths(profile, []))
    return ProfileFiles(
        contracts=contracts,
        calibrations=read_profile_calibrations(profile),
        rule_paths=tuple(rule_path_problems(profile, registry)),
        includes=_unmatched_includes(profile, registry, contracts),
        conflicts=contract_conflicts(contracts.contracts),
    )


def _unmatched_includes(
    profile: Profile, registry: Registry, contracts: ReadContracts
) -> tuple[str, ...]:
    """Return the refusal a run gives `profile`'s unmatched include patterns, if any."""
    name_contract_rules(registry, contracts.contracts)
    try:
        refuse_unmatched_includes(profile, registry)
    except ProfileError as exc:
        return (str(exc),)
    return ()


def profile_file_inputs(profile: Profile) -> tuple[NamedFile, ...]:
    """Name every file `profile` points a run at, each with the key that names it.

    A directory stands for the files a run reads from it, expanded as its loader expands
    it; an adapter written relative to the profile is read beside it, as the judges read it.
    """
    named: list[NamedFile] = []
    for entry in profile.rule_paths:
        for file in _rule_files(Path(entry)):
            named.append(("the profile's rules.paths", file))
            named.extend(
                ("a dataset a rule in rules.paths reads", data) for data in _datasets(file)
            )
    for entry in profile.contract_paths:
        named.extend(("the profile's contracts", file) for file in contract_files(Path(entry)))
    named.extend(("the profile's calibrations", Path(entry)) for entry in profile.calibration_paths)
    for block, config in sorted(profile.evaluator_config.items()):
        written = config.get("adapter")
        if isinstance(written, str) and written:
            adapter = Path(written)
            if profile.source is not None and not adapter.is_absolute():
                adapter = profile.source.parent / adapter
            named.append((f"the profile's evaluators.{block}.adapter", adapter))
    return tuple(named)


def rule_flag_inputs(rules: Iterable[Path]) -> tuple[NamedFile, ...]:
    """Name every rule file the `--rules` flags make a run read, and the datasets they read."""
    named: list[NamedFile] = []
    for path in rules:
        flag = "--rules" if not is_directory(path) else f"--rules {path}"
        for file in _rule_files(path):
            named.append((flag, file))
            named.extend((f"a dataset a rule under {flag} reads", data) for data in _datasets(file))
    return tuple(named)


def _rule_files(path: Path) -> list[Path]:
    """List the rule files at `path`; a path that cannot be read stands for itself.

    Loading the rules refuses such a path, so nothing is written over what it may hold.
    """
    try:
        return yaml_rule_files(path)
    except OSError:
        return [path]


def _datasets(rule_file: Path) -> tuple[Path, ...]:
    """Return the dataset files a YAML rule file names, its fixtures' included.

    Resolved as the loader resolves them; a value the loader would refuse names no file
    here, because the load refuses it before anything is read or written.
    """
    try:
        # A FIFO or device named as a rule file would block or never end a plain read; the
        # loader refuses it and records the error.
        with io.BufferedReader(open_regular_raw(rule_file)) as handle:
            raw = load_yaml(handle.read().decode("utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        return ()
    declared = raw if isinstance(raw, list) else [raw]
    values: list[object] = []
    for rule in declared:
        if not isinstance(rule, dict):
            continue
        fixtures = rule.get("fixtures")
        values.append(rule.get("dataset"))
        values.extend(
            fixture.get("dataset")
            for fixture in (fixtures if isinstance(fixtures, list) else [])
            if isinstance(fixture, dict)
        )
    found: list[Path] = []
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            found.append(resolve_dataset_path(value, rule_file))
        except DatasetError:
            continue
    return tuple(found)
