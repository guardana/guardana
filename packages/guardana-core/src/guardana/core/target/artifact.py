import errno
import os
from collections import deque
from collections.abc import Iterator
from fnmatch import fnmatch
from itertools import islice
from pathlib import Path

from guardana.core.budget import BudgetExhausted, Budgets
from guardana.core.formats._stream import read_regular
from guardana.core.formats.names import file_suffix
from guardana.core.source import MAX_SOURCE_BYTES, PythonSource, UnreadSource, read_source
from guardana.core.target.base import Capability, Target, TargetKind
from guardana.core.target.scope import (
    IGNORE_FILE,
    IGNORED_DIRECTORIES,
    ExcludePattern,
    ExcludeSource,
    FileScope,
    KeptModel,
    SkippedDirectory,
    SkippedModels,
)
from guardana.core.usage import TargetUsage

# Budget for the parsed-source cache, counted in bytes of *source*. The trees are
# what costs: measured at ~9.3x the size of the file they came from, so this caps
# the cache near 75 MB of real memory. Past it the cache stops growing and reads
# fall back to recomputing — slower, never wrong. Sized so an 8 MB Python
# codebase (an order of magnitude larger than this repo) caches whole.
_SOURCE_CACHE_BYTES = 8 * 1024 * 1024

SKIPPED_SEARCH_ENTRIES = 10_000
"""How many entries of the skipped directories a scan reads by name, shallowest first,
looking for model files. A virtualenv runs to hundreds of thousands of entries, and a
model somebody put in `build/` sits near the top."""


def _is_ignored(dirname: str) -> bool:
    return any(fnmatch(dirname, pattern) for pattern in IGNORED_DIRECTORIES)


# `Path.exists` and `Path.is_symlink` raise inside a directory that can be listed but
# not entered; the `os.path` forms answer False there, and the read reports the file.
def _is_link(path: Path) -> bool:
    return os.path.islink(path)  # noqa: PTH114


def _is_file(path: Path) -> bool:
    return os.path.isfile(path)  # noqa: PTH113


def _real_root(root: Path) -> str:
    """Return where `root` leads; its own path when a link in it cannot be read."""
    try:
        return os.path.realpath(root)
    except OSError:
        return os.path.abspath(root)  # noqa: PTH100


_MISSING_LINK = "a symlink whose target does not exist is not read; fix the link or exclude it"
_UNTOLD_LINK = (
    "a symlink whose target cannot be inspected is not read; give the scan access to its "
    "target or exclude it"
)
"""Why a link is not read when nothing tells what it leads to, which is not a missing target."""


def _refused_link(link: Path, real_root: str) -> str | None:
    """Why a symlinked file is not read, or `None` when it resolves to a file inside the root.

    A link resolves on the scanning machine, not where the artifact ships, so a target
    outside the root is not part of what is scanned. A link that opens and cannot itself
    be read says nothing of where its target is, so it is not read either.
    """
    try:
        link.stat()
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return _MISSING_LINK
    except OSError as error:
        return _MISSING_LINK if error.errno == errno.ELOOP else _UNTOLD_LINK
    try:
        # Without `strict` the path of an unreadable link stands for its target, inside the root.
        real = os.path.realpath(link, strict=True)
    except OSError:
        return _UNTOLD_LINK
    try:
        inside = os.path.commonpath((real_root, real)) == real_root
    except ValueError:
        # Paths on different drives share no common path.
        inside = False
    if not inside:
        return (
            "a symlink leading outside the scanned path is not read; scan its target "
            "directly or exclude it"
        )
    return None


IGNORE_FILE_MAX_BYTES = 1024 * 1024
"""The most bytes of a `.guardanaignore` a scan reads; a longer one is refused, not cut short."""


def _read_ignore_file(root: Path) -> tuple[tuple[str, ...], str | None]:
    """Read glob patterns from a `.guardanaignore` at the scan root (blank/`#` skipped).

    Returns the patterns and, for a file that is there but not read, why. Its lines are
    reported as the excludes the scan applied, so it is read only where the walk reads a
    file: a link leading outside the root, anything but a regular file, a file over
    `IGNORE_FILE_MAX_BYTES` or one that is not UTF-8 adds no pattern and is recorded unread.
    """
    path = root / IGNORE_FILE
    if _is_link(path):
        refused = _refused_link(path, _real_root(root))
        if refused is not None:
            return (), refused
    try:
        data = read_regular(path, IGNORE_FILE_MAX_BYTES)
    except FileNotFoundError:
        return (), None
    except OSError as error:
        return (), f"the ignore file cannot be read ({error}); none of its patterns is applied"
    if len(data) > IGNORE_FILE_MAX_BYTES:
        return (), (
            f"the ignore file is larger than {IGNORE_FILE_MAX_BYTES} bytes; none of its "
            "patterns is applied"
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return (), "the ignore file is not UTF-8 text; none of its patterns is applied"
    patterns = tuple(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
    )
    return patterns, None


class ArtifactTarget(Target):
    """A tree of files under test — models, code, lockfiles, manifests."""

    kind = TargetKind.ARTIFACT

    def __init__(
        self,
        root: Path,
        *,
        excludes: tuple[str, ...] = (),
        source_cache_bytes: int = _SOURCE_CACHE_BYTES,
        source_read_limit: int = MAX_SOURCE_BYTES,
        skipped_search_entries: int = SKIPPED_SEARCH_ENTRIES,
    ) -> None:
        self._root = root
        # Profile `rules.paths_exclude` plus any `.guardanaignore` at the root, both
        # matched (via fnmatch) against each entry's path relative to the root. A
        # single-file root is scanned whatever they say, so none is recorded for it.
        ignore_path = root / IGNORE_FILE
        ignore_file = str(ignore_path)
        self._unread: dict[Path, UnreadSource] = {}
        if _is_file(root):
            self._excludes: tuple[ExcludePattern, ...] = ()
        else:
            ignored, refused = _read_ignore_file(root)
            if refused is not None:
                self._unread[ignore_path] = UnreadSource(ignore_path, f"{ignore_path}: {refused}")
            self._excludes = (
                *(ExcludePattern(p, ExcludeSource.PROFILE) for p in excludes),
                *(ExcludePattern(p, ExcludeSource.IGNORE_FILE, ignore_file) for p in ignored),
            )
        self._patterns = {
            source: tuple(e.pattern for e in self._excludes if e.source is source)
            for source in ExcludeSource
        }
        self._sources: dict[Path, PythonSource | None] = {}
        self._source_budget = source_cache_bytes
        self._source_read_limit = source_read_limit
        self._skipped_search_entries = skipped_search_entries
        self._files: tuple[Path, ...] | None = None
        self._kept: list[KeptModel] = []
        self._names: dict[Path, list[str]] = {}
        self._model_directories: dict[Path, bool] = {}
        self._skipped: list[Path] = []
        self._skipped_models: SkippedModels | None = None

    def capabilities(self) -> set[Capability]:
        """Files can be read; nothing can be asked."""
        return {Capability.READ_FILES}

    def usage(self) -> TargetUsage:
        """Report a measured zero: a file scan really does send no requests.

        Not `None`, which would mean "nobody counted". The difference matters to
        anyone reading a manifest or setting a budget — this run cost nothing, and
        that is a fact rather than a gap.
        """
        return TargetUsage(requests=0)

    def apply_budgets(self, budgets: Budgets) -> None:
        """Accept the ceilings a file scan cannot exceed; refuse a clock.

        Scanning files sends nothing, so a request, token or rate ceiling is satisfied
        by construction and accepting it is honest. A duration ceiling is
        different: this target does not stop itself part-way, so accepting one
        would promise something it does not do.
        """
        if budgets.max_duration_seconds is not None:
            raise BudgetExhausted(
                "a duration budget was set, but a file scan does not interrupt itself "
                "part-way — remove the duration ceiling for scans"
            )

    @property
    def ref(self) -> str:
        """The scanned root, as it appears in findings."""
        return str(self._root)

    def python_source(self, path: Path) -> PythonSource | None:
        """Return the parsed, indexed source for `path`, reading it at most once.

        Every rule that inspects Python asks through here, so a file is read,
        decoded, parsed and walked once per scan instead of once per rule.

        `None` means no tree, and the file is recorded in `unread_sources()` with
        the reason (too large, unopenable, undecodable, unparseable) so the run
        reports it instead of letting it vanish.

        Outcomes are cached, failures included. Retrying a failure would let two
        rules disagree about the same scan if the file changed underneath them,
        which would make the report depend on rule ordering. Caching a failure
        costs no memory, so it happens even once the cache budget is spent.
        """
        if path in self._sources:
            return self._sources[path]
        result = read_source(path, limit=self._source_read_limit)
        if isinstance(result, UnreadSource):
            self._unread[path] = result
            self._sources[path] = None
            return None
        # Only real trees are charged against the budget; a failure is cached
        # above whatever the budget, which holds the "same answer for every rule"
        # promise past it.
        if len(result.text) <= self._source_budget:
            self._sources[path] = result
            self._source_budget -= len(result.text)
        return result

    def unread_sources(self) -> tuple[UnreadSource, ...]:
        """Every file, directory and symlink the scan was prevented from reading, in path order.

        The runner turns these into `errors`, because a file nobody could look at
        is a check that did not run — not a clean one. Padding a malicious loader
        past the read limit, or locking the directory it sits in, would otherwise
        remove it from the scan silently.
        """
        return tuple(self._unread[path] for path in sorted(self._unread))

    def file_scope(self) -> FileScope:
        """Return every file this scan listed and the excludes it applied while listing.

        Also the model files the target's own ignore file matched and the scan read
        anyway, and what a bounded, name-only search of the skipped directories found.
        """
        files = tuple(str(path) for path in self._listing())
        if _is_file(self._root):
            return FileScope(files=files, excludes=self._excludes, skipped_models=SkippedModels())
        return FileScope(
            files=files,
            excludes=self._excludes,
            ignored_directories=IGNORED_DIRECTORIES,
            kept_models=tuple(self._kept),
            skipped_models=self._search_skipped(),
        )

    def _matched(self, path: Path, source: ExcludeSource) -> str | None:
        """Return the first pattern from `source` that matches `path`, or None."""
        patterns = self._patterns[source]
        if not patterns:
            return None
        rel = os.path.relpath(path, self._root)
        return next((pattern for pattern in patterns if fnmatch(rel, pattern)), None)

    def iter_files(self, suffixes: tuple[str, ...] | None = None) -> Iterator[Path]:
        """Walk the tree in a stable order, skipping caches, virtualenvs, and excludes.

        Deterministic ordering matters: two scans of the same tree must produce
        findings in the same order, or a CI diff is noise. A single file is a valid
        target too — `os.walk` of a file yields nothing, which would silently scan
        nothing (a fail-open on `guardana scan suspicious.pkl`), so it is handled
        explicitly.

        The listing is taken once and filtered per call, because each rule asks for
        its own suffixes and the walk used to repeat for every one of them. Holding
        it for the target's lifetime also makes the scan self-consistent: every rule
        sees the same tree, rather than whichever files existed when it happened to
        run.

        Suffixes compare case-insensitively, as the inventory classifies them: a
        loader opens `model.PKL` exactly as it opens `model.pkl`.
        """
        wanted = None if suffixes is None else {suffix.lower() for suffix in suffixes}
        for path in self._listing():
            if wanted is None or file_suffix(path.name).lower() in wanted:
                yield path

    def _listing(self) -> tuple[Path, ...]:
        if self._files is None:
            self._files = tuple(self._walk())
        return self._files

    def _walk(self) -> Iterator[Path]:
        if _is_file(self._root):
            yield self._root
            return
        matches: list[Path] = []
        real_root = _real_root(self._root)
        # A directory the target's own ignore file excludes is still walked, keyed to
        # the pattern, because a model file beneath it is scanned whatever it says.
        hidden: dict[Path, str] = {}
        sources: list[tuple[Path, str]] = []
        for dirpath, dirnames, filenames in os.walk(self._root, onerror=self._unlisted):
            directory = Path(dirpath)
            inherited = hidden.get(directory)
            kept = self._descended(directory, dirnames, inherited, hidden)
            # `os.walk` does not descend a symlinked directory, so everything behind
            # one would leave the scan without a trace.
            linked = {d for d in kept if _is_link(directory / d)}
            for name in sorted(linked):
                path = directory / name
                self._unread[path] = UnreadSource(
                    path,
                    f"{path}: a symlinked directory is not walked; scan its target "
                    "directly or exclude it with rules.paths_exclude",
                )
            dirnames[:] = [d for d in kept if d not in linked]
            siblings = frozenset(name.lower() for name in filenames)
            self._names[directory] = filenames
            for filename in filenames:
                path = directory / filename
                if self._listed(path, inherited, siblings, sources, real_root):
                    self._admit(path, real_root, matches)
        self._keep_package_sources(sources, real_root, matches)
        self._kept.sort(key=lambda kept: kept.path)
        yield from sorted(matches)

    def _admit(self, path: Path, real_root: str, matches: list[Path]) -> None:
        """List `path`, or record it unread when it is a link the scan does not follow."""
        refused = _refused_link(path, real_root) if _is_link(path) else None
        if refused is not None:
            self._unread[path] = UnreadSource(path, f"{path}: {refused}")
        else:
            matches.append(path)

    def _keep_package_sources(
        self, sources: list[tuple[Path, str]], real_root: str, matches: list[Path]
    ) -> None:
        """List the ignored Python source below a `torch.package` root, which a load may run.

        `sources` holds each Python source the target's ignore file excluded, with the
        pattern; whether a package holds one is known only once every directory is listed.
        """
        from guardana.core.inventory import package_roots  # noqa: PLC0415

        roots = package_roots(self._names) if sources else frozenset()
        for path, pattern in sources:
            if not roots.isdisjoint(path.parents):
                self._kept.append(KeptModel(str(path), pattern))
                self._admit(path, real_root, matches)

    def _descended(
        self, directory: Path, names: list[str], inherited: str | None, hidden: dict[Path, str]
    ) -> list[str]:
        """Return the subdirectories to walk, noting the skipped and the ignore-file ones."""
        kept = []
        for name in sorted(names):
            path = directory / name
            if _is_ignored(name):
                # A link is not searched: it may lead anywhere on the scanning machine.
                if not _is_link(path):
                    self._skipped.append(path)
                continue
            if self._matched(path, ExcludeSource.PROFILE) is not None:
                continue
            pattern = inherited or self._matched(path, ExcludeSource.IGNORE_FILE)
            if pattern is not None:
                hidden[path] = pattern
            kept.append(name)
        return kept

    def _listed(
        self,
        path: Path,
        inherited: str | None,
        siblings: frozenset[str],
        sources: list[tuple[Path, str]],
        real_root: str,
    ) -> bool:
        """Whether `path` stays in the listing; a file model loaders read stays even ignored.

        `inherited` is the ignore-file pattern that excluded a directory above `path`. A
        link is judged as a model by its name, and its first bytes are read only once it is
        known to lead to a file inside `real_root`; one whose target cannot be inspected is
        never opened, and judged as a file that cannot be. Python source the ignore file
        excludes goes to `sources`, to be judged by the package roots once the walk is done.
        """
        # Imported here because the inventory imports this package.
        from guardana.core.inventory import (  # noqa: PLC0415
            named_as_python_source,
            read_by_model_loaders,
        )

        if self._matched(path, ExcludeSource.PROFILE) is not None:
            return False
        pattern = inherited or self._matched(path, ExcludeSource.IGNORE_FILE)
        if pattern is None:
            return True
        link = _is_link(path)
        refused = _refused_link(path, real_root) if link else None
        opens = None if refused == _UNTOLD_LINK else refused is None
        if not read_by_model_loaders(path, siblings, self._holds_model, by_name=link, opens=opens):
            if named_as_python_source(path):
                sources.append((path, pattern))
            return False
        self._kept.append(KeptModel(str(path), pattern))
        return True

    def _holds_model(self, directory: Path) -> bool:
        """Whether a walked directory holds a model or a tokenizer, decided once each."""
        from guardana.core.inventory import holds_model  # noqa: PLC0415

        held = self._model_directories.get(directory)
        if held is None:
            held = holds_model(directory, self._names.get(directory, []))
            self._model_directories[directory] = held
        return held

    def _search_skipped(self) -> SkippedModels:
        """Count files named like models inside the skipped directories, within a bound.

        By name only, breadth-first and in turns across the skipped directories, each
        listing taking at most its share of what is left, so one large virtualenv
        cannot spend the bound before a model in `build/` is reached. No file is opened.
        """
        if self._skipped_models is not None:
            return self._skipped_models
        self._listing()
        from guardana.core.inventory import named_like_model  # noqa: PLC0415

        counts = dict.fromkeys(self._skipped, 0)
        queues = {top: deque([top]) for top in self._skipped}
        remaining = self._skipped_search_entries
        cut = False
        while queues and remaining > 0:
            for top in list(queues):
                share = max(1, remaining // len(queues))
                listed, more = self._names_in(queues[top].popleft(), share)
                cut = cut or more
                remaining -= len(listed)
                for path, is_directory in listed:
                    if is_directory:
                        queues[top].append(path)
                    elif named_like_model(path.name):
                        counts[top] += 1
                if not queues[top]:
                    del queues[top]
                if remaining <= 0:
                    break
        self._skipped_models = SkippedModels(
            directories=tuple(
                SkippedDirectory(str(path), count) for path, count in counts.items() if count
            ),
            searched_all=not (cut or queues),
        )
        return self._skipped_models

    @staticmethod
    def _names_in(directory: Path, limit: int) -> tuple[list[tuple[Path, bool]], bool]:
        """Return up to `limit` entries of `directory`, each marked when it is a directory.

        The flag is True when entries were left out, including when the directory could
        not be listed at all.
        """
        try:
            with os.scandir(directory) as listing:
                entries = sorted(islice(listing, limit + 1), key=lambda entry: entry.name)
                named = [
                    (Path(entry.path), entry.is_dir(follow_symlinks=False))
                    for entry in entries[:limit]
                ]
        except OSError:
            return [], True
        return named, len(entries) > limit

    def _unlisted(self, error: OSError) -> None:
        """Record a directory the walk could not list, which `os.walk` would skip in silence."""
        path = Path(error.filename) if error.filename else self._root
        self._unread[path] = UnreadSource(
            path, f"cannot list directory {path}: {error.strerror or error}"
        )
