"""A third-party `Target`: the extension point with an entry-point group and no example.

`guardana.targets` has been in the contract table since 0.1 and nothing in this
repository ever registered one — which meant `Registry.targets()` came back empty in
every install, and the path a third party would use was never exercised end to end.
It surfaced as a false red: `pack validate` built its "what is registered" set from
rules and evaluators only, so any pack shipping a target was accused of not
registering it. Nothing caught that, because no pack shipped one.

This is the smallest honest target: Acme keeps its approved prompts in a directory,
and a rule wants to read them the way it reads any other artifact. It performs no
network I/O and invents no capability — a target that cannot answer a question
declares it cannot, and the runner skips the rules that need it.
"""

from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Self

from guardana.core.source import PythonSource, UnreadSource, read_source
from guardana.core.target import Capability, LocatorError, Target, TargetKind


def _suffix(path: Path) -> str:
    """Return the lower-case suffix of a file, or "" for a dotfile and a name ending in a dot.

    `path.suffix` answers by the Python that runs it for `weights.` and `..txt`.
    """
    dot = path.name.rfind(".")
    return path.name[dot:].lower() if 0 < dot < len(path.name) - 1 else ""


class AcmePromptLibraryTarget(Target):
    """A directory of Acme's approved prompt templates, read as artifacts.

    Declares `READ_FILES` and implements `FileReader` — both halves, because a
    declaration the runner selects rules by must have a surface behind it, and
    `guardana.testing.assert_target_conforms` refuses one that does not.
    """

    kind = TargetKind.ARTIFACT
    scheme = "acme-prompts"

    def __init__(self, root: Path | str) -> None:
        """Point the target at a directory of prompt templates."""
        self._root = Path(root)
        self._sources: dict[Path, PythonSource | None] = {}
        self._unread: list[UnreadSource] = []

    @classmethod
    def from_locator(cls, locator: str, *, options: Mapping[str, str]) -> Self:
        """Build a library selected as ``acme-prompts://path`` from the CLI."""
        if options:
            raise LocatorError(
                f"acme-prompts accepts no target options; unknown: {', '.join(sorted(options))}"
            )
        root = Path(locator)
        if not root.exists():
            raise LocatorError(f"{root} does not exist")
        if not root.is_dir():
            raise LocatorError(f"{root} is not a directory")
        return cls(root)

    def capabilities(self) -> set[Capability]:
        """Files, and only files."""
        return {Capability.READ_FILES}

    @property
    def ref(self) -> str:
        """How this target appears in a finding and in a run manifest."""
        return f"acme-prompts://{self._root}"

    def iter_files(self, suffixes: tuple[str, ...] | None = None) -> Iterator[Path]:
        """Walk the library in a stable order, optionally by suffix; nothing when absent."""
        if not self._root.is_dir():
            return
        # Suffixes compare in any case: a loader opens `model.PKL` like `model.pkl`.
        wanted = None if suffixes is None else {suffix.lower() for suffix in suffixes}
        for path in sorted(p for p in self._root.rglob("*") if p.is_file()):
            if wanted is None or _suffix(path) in wanted:
                yield path

    def python_source(self, path: Path) -> PythonSource | None:
        """Read and index a Python file once; every rule asks through here."""
        if _suffix(path) != ".py":
            return None
        if path not in self._sources:
            result = read_source(path)
            if isinstance(result, UnreadSource):
                self._unread.append(result)
                self._sources[path] = None
            else:
                self._sources[path] = result
        return self._sources[path]

    def unread_sources(self) -> tuple[UnreadSource, ...]:
        """Every file this target could not read — a check that did not run."""
        return tuple(self._unread)

    def templates(self) -> list[Path]:
        """Every template in the library, sorted, or nothing when the directory is absent."""
        return list(self.iter_files((".txt",)))
