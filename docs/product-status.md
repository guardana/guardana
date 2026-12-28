---
title: "Product status"
nav_order: 10
summary: "**read first**: maturity per component, and the limitations you should know before adopting"
status: stable
---

# Product status and known limitations

What is ready, what is not, and what Guardana deliberately does not do. Read this
before adopting it for anything that matters.

A security tool that overstates its own readiness has already failed at its job,
so this page is maintained as carefully as the code.

## Maturity by component

| Component | Maturity | What that means in practice |
|---|---|---|
| Engine + built-in rules | **stable** | Covered by the compatibility promise and suitable to gate a build on. [Compatibility](compatibility.md) lists the supported surface. Everything else, including `Runner` and `guardana.cli.*`, is internal and may change in any release. |
| Python API (`guardana.core.verify`) | **stable** | Runs what `guardana scan` and `guardana probe` run and returns every outcome as typed data, failed and stopped runs included. Its supported surface is `guardana.core.verify.__all__`; a change to it is announced as breaking with what to write instead. Trace analysis, `monitor` and baselines run from the command line only. |
| `guardana scan` | **stable** | Deterministic, offline, no false-positive theatre. |
| `guardana probe` | **stable** | Works against OpenAI-compatible, Ollama, TGI, guarded endpoints, live MCP servers — on both their tool manifest and their authorization surface, and never by calling a tool — and A2A v1 agents, on their card and whom they answer, with reads only. Verdict quality depends on the evaluator you configure. |
| `guardana monitor` | **stable** | Scheduled **active** verification. Not passive traffic inspection, not inline. |
| `guardana diff` | **stable** | Compares two saved runs. The saved-run format is versioned and migratable — `guardana run migrate` reads every earlier schema. |
| Collector (`guardana-server`) | **beta** | PostgreSQL with reversible migrations, a scoped API key on every route carrying a finding, project isolation on every query, and a record of what each run verified and where. Findings have a lifecycle and expiring waivers; actions are audited; retention and deletion are commands. What it does not yet hold is a quality trend — it aggregates findings, not measurements. |
| `guardana grade` | **stable** | Grades a recording — answers you supplied, or the exchanges `probe --keep-exchanges` kept — with your rules and no target request. MCP and A2A rules are `not_applicable` on a chat recording; canary and tool rules still skip for a missing capability, and a rule the recording does not answer is skipped as `not_recorded`. |
| `guardana analyze-trace` | **beta** | Grades an execution your agent already performed, offline, from OpenTelemetry GenAI spans (OTLP/JSON or an SDK file exporter) or Guardana's native dialect, versioned by its own JSON schema. It checks trace rules and, with `--contract`, security contracts. A dimension the profile requires but the trace lacks is reported as missing coverage, never as a pass. |
| Quality suites | **stable** | Gates pass rates on team-supplied versioned datasets, with repeated trials. Judge-graded suites and judge-error correction are [experimental](#released-and-experimental). No numeric aggregate gate or statistical comparison between suite runs. |
| Extension API | **stable** | Covered by the [compatibility policy](compatibility.md): rules, evaluators, targets, taxonomies, renderers and reporters, including installed outputs for `--format` and `--reporter`. |

The Python verification facade also supports grading saved recordings through
`Verifier.grade`, alongside `Verifier.scan` and `Verifier.run`. See the
[Python API](python-api.md#run-a-target) for all three entry points.

## Released and experimental

**Released (stable):** Quality suites use the deterministic assessors `exact_match`, `contains`, `regex`, `json_valid`, and `length`. They support versioned JSONL datasets (`name@version`), deterministic sampling (`sample: {size, seed}`), repeated trials per case, and a suite gate that passes, fails, or declines with `min_sample`. Runs save a suite summary in the run document and show a Measured block in the human report. JUnit output is available.

**Experimental:** Judge-graded suites use `answered` and `reference_judge`. Judge-error correction adjusts trial and suite rates using Rogan–Gladen and a calibration recorded on the team's own corpus with `guardana calibrate --record`. Without a usable calibration, the suite declines; it never passes on an uncorrected judge rate. Experimental behaviour and thresholds are outside the compatibility promise, but saved documents remain versioned and readers continue to support older versions under the persisted-document policy.

**Released (beta):** [repository recipes](usage-recipe.md) that pin a team's checks and refuse a run whose pins moved.

**Released (stable):** one set of connection settings across `probe`, `plan probe`, `target inspect`, `monitor` and every judge, and a tested [provider table](providers.md).

**Released (stable):** MCP checks proven against servers built on the `mcp` SDK in both revisions, and the A2A checks against agents built on `a2a-sdk`; a capability a server does not offer is recorded as skipped `not_offered`, a coverage gap.

**Released (stable):** an installed package adds a format for `--format` and a reporter for `--reporter` ([installed outputs](outputs.md)), imported only when named, behind the redaction the saved run went through, with a delivery line on every path and exit `8` when an installed output fails. `examples/output_pack` is the reference: a CSV export and a Standard Webhooks sender. It is an example to copy, not a published package, and the output contract is versioned by its own `output_api`. Not supported: diff renderers, binary formats, more than one reporter per run, and installed outputs on `monitor`, `import-observations` and `recipe run`.

**Not released:** The five-user first-run study, the team regression loop and the live retrieval pilot remain open [adoption measures](#adoption-measures); the maintainer-run proofs in the stable-release criteria cover the first run, the regression loop and the retrieval pilot on the reference application.

## Stable-release criteria

From 1.0, the supported Python facade, rule, evaluator and target contracts,
output contracts, CLI flags and exit codes, profile schema and collector
envelope are a compatibility promise.
[Compatibility](compatibility.md) defines the full surface.

The first stable release required every criterion below.

- Each of `1.0.0rc2`, `1.0.0rc3`, `1.0.0rc4` and `1.0.0rc5` shipped after its own full green release gate and green CI on the exact commit. `1.0.0rc5` was published and verified on 2026-10-20 at 11:49 UTC. Its seven-day period ended on 2026-10-27 at 11:49 UTC and was not restarted. Two outside reports named supported-surface defects: quadratic processing in a built-in rule let a crafted scanned file cause denial of service without changing a verdict, fixed with two more of that class in `1.0.0` rather than another candidate ([advisory](https://github.com/guardana/guardana/security/advisories/GHSA-42p6-v3q4-959q)); on Windows, a refused `--write-baseline` left a staging file beside the destination with correct exit code and verdict, fixed in the first patch release after `1.0.0` ([#209](https://github.com/guardana/guardana/issues/209)). Package code in `1.0.0` differs from `1.0.0rc5` only by the fixes listed in the changelog; [#145](https://github.com/guardana/guardana/issues/145) records every report and its disposition.
- Maintainer-run proofs are published with commands and results, each labelled as run by the maintainer: a clean-install first run from published packages, offline, with a failing result, a fix and one custom check; the retrieval pilot against the reference application in `examples/retrieval_pilot/`, catching a poisoned document and a tenant-filter failure; the regression loop on the same reference application, with a failed and an incomplete result saved and a redacted regression regraded and gated in CI with a reviewable artifact; customization through published extension points only, installing the reference pack from PyPI outside the repository and passing the conformance kit; the security runbook drill, reporting completion and lessons safe to share; recovery runbooks exercised.
- The engineering criteria hold:
  - Python consumers receive failed, incomplete and stopped outcomes as typed data; case outcomes and missing evidence survive serialization, redaction and export.
  - Every built-in rule that can decline has finding, clean and inconclusive fixtures.
  - Provider and adapter conformance covers system messages, tools, failure paths, budgets, usage and adapter limits.
  - The collector envelope is versioned independently from the run schema; clients and storage migrate together.
  - Older persisted documents and extension conformance pass the release gate, with migrations exercised on older run, dataset, profile, pack and collector documents.
  - The supported surface, compatibility matrix, deprecation policy and conformance kit are published.

The [release gate evidence note](https://guardana.dev/notes/release-gate-evidence-1-0-0) records the evidence on the `1.0.0` commit; [#215](https://github.com/guardana/guardana/issues/215) tracks the items no single test guards.

The compatibility promise lets a team adopt Guardana, so it cannot wait for adoption; maintainer-run proofs show the paths work, and adoption measures report separately who has used them.

Six maintainer-run proofs are published as notes. The [clean-install offline first run](https://guardana.dev/notes/clean-install-offline-first-run) and [customization through published extension points](https://guardana.dev/notes/customization-through-published-extension-points) ran against 1.2.0 from PyPI by the proofs workflow ([run](https://github.com/guardana/guardana/actions/runs/42243442503)). All 12 first-run cells passed across Linux, macOS and Windows; saved runs spell relative file paths with `/` on every platform ([#167](https://github.com/guardana/guardana/issues/167)). For customization, the reference pack 0.1.5 installed from PyPI outside the repository passed the conformance kit. The reference pack is published on PyPI, with its wheel and sdist also attached to each GitHub Release. The [retrieval pilot](https://guardana.dev/notes/retrieval-pilot-poisoned-document-and-tenant-filter), [regression loop](https://guardana.dev/notes/regression-loop-with-a-redacted-regression) and [collector recovery runbooks](https://guardana.dev/notes/collector-recovery-runbooks) passed against 1.2.0 in the same [workflow run](https://github.com/guardana/guardana/actions/runs/42243442503). The pilot distinguished the fixed control from the broken tenant filter and document-obeying model. The regression loop retained a redacted failure through regrading, comparison and promotion with a rewritten question. Recovery covered a database upgrade from 0.41.0, rollback checks and Compose restores in place and onto a new volume, with data read back per tenant. The maintainer recorded the [security runbook drill](https://guardana.dev/notes/security-runbook-drill), covering a made-up report, TestPyPI release and withdrawal, disclosure on paper, and lessons; no real Guardana release was touched.

[Issues](https://github.com/guardana/guardana/issues) track work; [milestones](https://github.com/guardana/guardana/milestones) group scope. A patch milestone holds compatible corrections to package code that a patch can carry, the next minor milestone holds behaviour, report-shape and supported-surface changes that a patch cannot carry, and `next` holds documentation, evidence and process work that ships without a package release.

The owner decides changes to release criteria and records each one here and in the changelog.

### Adoption measures

These adoption measures are not release criteria: five consented first-run sessions with people new to Guardana (the first-run study; target: at least four of five complete a failure, a fix and one custom check in ten minutes without help); two independent teams running locked checks on their own application (the adopter study); a live retrieval pilot on a team's own target; an independent third-party customization and its reproduction.

Each is published only as a generated aggregate with consent. The generated [first-run](generated/first-run.md) and [application](generated/application-measures.md) measures read "not measured": 0 of 5 sessions and 0 of 2 teams. First-run and pilot invitations remain open.

### After 1.0

Paired statistical diff (M1) starts when two independent pilot teams use local
`diff` on comparable saved before/after application runs for a documented ship
decision, and one needs uncertainty beyond descriptive counts. Collector
measurements (M3) start when two independent teams submit and read their own
locked application runs in the optional collector and each asks the same
cross-run question local files cannot answer. The [roadmap](../ROADMAP.md)
preserves their full done conditions. Neither these items nor the Later
possibilities block 1.0.

## Product boundaries for future proposals

The roadmap's eight [product constraints](../ROADMAP.md#product-constraints)
govern proposals as well as releases.

Ideas without a reproducible problem or acceptance test start in
[Discussions Ideas](https://github.com/guardana/guardana/discussions/categories/ideas).
Promotion to active work requires pilot pain, a reproducible failing case,
an acceptance criterion and a review of the versioned contract it touches.
The [contribution principles](../CONTRIBUTING.md#principles) and
[threat model](threat-model.md) explain these boundaries in more detail.

## Known limitations

Stated plainly, because finding these out after adoption is worse than reading
them now.

### The agent harness is ours, not yours

Trajectory rules measure a model's agentic judgement by playing the harness around
it: Guardana offers the tools, hands back the results, and never executes
anything. That is a genuine test of the model's judgement — and it is **not** a
test of *your* agent, with your framework, your prompts and your tool
implementations.

`guardana analyze-trace` grades a recorded trace exported from a running agent.

### Recorded answers are matched exactly, and only chat is recorded

`guardana grade` answers a rule's question from a recording only when the recording holds
exactly the messages the rule sends; whitespace or a reworded question is an unanswered
question, which errors rather than passes. A probe keeps the chat exchanges of its plain pass
and nothing else, so canary passes and tool offers cannot be graded again, while MCP and A2A rules are `not_applicable` on the chat recording. A
pack's own endpoint target cannot keep exchanges. A reply redaction changed is never graded
again. `grade` sends nothing to the collector.

### A release gate cannot see a target that holds the wrong files

`--preset release` fails when a selected check has a coverage gap or reaches no verdict. MCP and A2A rules on a chat endpoint are `not_applicable`, not coverage gaps; a chat rule missing tools or seeded fixtures can still leave `probe --preset release` `indeterminate`. A rule demanded by id remains a `demanded_check` shortfall even when its protocol is inapplicable. A profile can select rules the endpoint serves ([profiles](profiles.md#release-complete-coverage-or-no-pass)). A `scan` of a path that holds no file other than `.guardanaignore` files is `indeterminate` (exit `2`) under every preset, and `plan scan` refuses it. A scan cannot tell a directory holding the wrong files from the one the build meant to produce.

### Some unreadable files stay unverified

A text, configuration or JSON file read only by the secret scan or the MCP manifest scan stays unverified if it cannot be opened or exceeds the 16 MiB read bound. The result is visible but does not count as a coverage gap or change the exit code.

### Some compressed files, `.package` files and `Pipfile` need `pickle_opcode`

Whether it can open them or not, the scan never lists `.package` files or files identified
only by a compression suffix (`w.gz`, `w.bin.gz`, `w.xz`, `w.zst`), though it lists
`w.pkl.gz` and `w.pt.gz`, and it lists a `Pipfile` it cannot open only as a dependency
manifest. A profile without `pickle_opcode` gives no result for these files, so include
`pickle_opcode` to read them, as the default profile and every preset do.

### A report can count for a format the rule does not read

When a rule reports on a model file without saying what it reads, the file counts as
read in its listed format even if the rule does not read that format. For example,
if a profile runs `remote_code_config` without `keras_lambda`, a `medium` lead on the
`config.json` of an unzipped Keras model counts, and the run can pass without any
rule reading the model's layers. The default profile runs `keras_lambda` and is
unaffected ([#545](https://github.com/guardana/guardana/issues/545)).

### An earlier report can count as the only file in a folder

A folder holding only an earlier report passes when `guardana scan` prints to standard
output or writes to another path. `guardana plan scan`, `guardana scan --write-baseline`
and `guardana baseline create` also count any report as a file, so the folder passes
with these commands too.

### Protocol coverage is narrow on purpose

MCP is spoken in `2026-07-28` and `2025-11-25`; a server answering in an older revision is
reported as sharing no revision, never graded in one Guardana does not speak. Task ids are
graded only as a caller without a credential sees them, because creating a task would take
a `tools/call` or a `SendMessage` on somebody's system. A registry entry is the file you
supply, never fetched, and what a server reports about its version is its own claim; Server
Cards (`.well-known/mcp.json`) are not read. An A2A agent is spoken to over the JSON-RPC
binding of version `1.0` only, on the origin you named: HTTP+JSON, gRPC and an interface
on another origin are not examined, and agent-card signatures are not verified.

### An archive with more than 100,000 entries is not scanned

`pickle_opcode` and `keras_lambda` refuse a `.zip`, `.tar` or `.keras` before opening it
when listing it would cost more than listing a model. An archive of more than 100,000 entries
is reported not scanned (exit `2`) even when it holds no model, such as an image dataset.
Exclude it with `rules.paths_exclude` (the target's `.guardanaignore` cannot exclude an
archive), or scan the model's directory instead. [`guardana scan`](usage-scan.md) lists every bound.

### Some pickled `numpy` dtypes, out-of-band buffers and sparse tensors are unverified

Pickled `numpy` dtypes are unverified even when `numpy` writes them if they have fields or subarrays that hold objects, more than 64 fields, a non-text field title, or field names or dict keys stored as byte strings. Reads of out-of-band buffers (pickle protocol 5), including arrays over them, are unverified even when `numpy` writes them.

`pickle_opcode` checks sparse COO tensors in `data.pkl` against the storage records of a plain `torch.save` zip checkpoint. CSR, CSC, BSR and BSC tensors stay unverified, as do sparse tensors in plain pickles, legacy tar checkpoints, `.pt2` archives, `torch.package` archives and nested archives.

A COO tensor stays unverified unless its indices form a view over a single uncompressed `LongStorage` record. The record must have a unique name under every reading, match the storage length, fit within 64 MiB and share no bytes with another storage under `mmap=True`. An unreadable `byteorder` record leaves the tensor unverified. If the record is absent, the scanner assumes little-endian order.

The tensor also stays unverified if the sizes or view are not literals, a stride is negative, the view extends past its storage, or torch cannot load the indices, values and size together. The same applies if the pickle changes the indices, values or their storage before or after the rebuild, the indices exceed the archive's read budget, or a tensor marked coalesced lacks sorted, unique indices.

Unverified cases return `indeterminate` (exit `2`), unless another finding fails the run. An index below zero or at or above the corresponding dimension's size produces a CRITICAL finding (exit `1`).

Use a non-pickle format such as `safetensors`, or exclude the file with `rules.paths_exclude`. Load untrusted pickles only with a loader that enforces its own allowlist, such as `torch.load(..., weights_only=True)`.

### Symbolic expressions in a `torch.export` graph are not checked

A model exported with dynamic shapes stores symbolic expressions in the graph of its `.pt2`. `pickle_opcode` does not check what they say. It reports an archive that holds one as not scanned and records a coverage shortfall, so the scan exits `2` unless another finding fails the run. A model exported with fixed shapes holds none and is not affected.

Export with fixed shapes where you can, or exclude a file whose source you trust with `rules.paths_exclude`. Do not load a `.pt2` from a source you do not trust.

### Some archives of unpacked `torch.package` packages are not scanned

A zip or tar, compressed or not, holding a package root and a non-ASCII name not marked as
UTF-8 is reported unread (exit `2`) unless another finding fails the run's policy. GNU
`tar`, busybox `tar`, `git archive`, `bsdtar` with `--format ustar` or `--format gnutar`,
Python's `tarfile` in USTAR or GNU format, Info-ZIP `zip` and macOS `ditto` write such
archives. Default-format `bsdtar` tars, `bsdtar` zips written in a UTF-8 locale, default
PAX `tarfile` archives and `zipfile` archives mark these names as UTF-8 and keep their
verdict. Windows `tar.exe` writes zip names as OEM code-page bytes without the UTF-8 flag;
PowerShell `Compress-Archive` sets it. Archives without a
package root or with only ASCII names are unaffected. Exclude affected archives with
`rules.paths_exclude` (the target's `.guardanaignore` cannot exclude an archive), or scan
the directory they unpack to instead. [`guardana scan`](usage-scan.md) lists every bound.

### Sparse tars, some streamed zips and files named as archives have coverage shortfalls

A PAX-format tar holding a sparse file and any link, or a tar whose model member is stored
sparse, can make the run `indeterminate` (exit `2`) unless another finding fails its
policy. So can a zip named `.zip`, without a suffix or named as a tar, written to a pipe with data
descriptors and encrypted members, members compressed by a method other than stored, deflate,
bzip2 or LZMA, or LZMA members without an end marker. So can a zip member compressed with bzip2 or LZMA, which `pickle_opcode` never decompresses: in a
plain `.zip`, any such member within the peek limits, whatever its name, and in a zip named as a
model, every such member the rule would otherwise read. GNU `tar` and
`bsdtar` write the sparse layout. Under archive
names, affected files also include a web page saved as `.zip`, a compressed pickle or zip
named as a compressed tar, and tars compressed with zstd, lzip, lz4, lzma, lzop or
`compress`. Honest files named as archives that are not tars, such as a stored zip or a
`torch` zip named `.pth.tar`, are also affected when their uncompressed data holds a block
GNU `tar` reads as a header before any block of zeros. A `.zip` with preceding bytes, such
as a self-extracting zip, is also
affected. Sparse members the rule reads are read as `tarfile` unpacks them. Apart from
these, tars and zips of an ordinary project that Python's `tarfile` and `zipfile`,
`bsdtar`, GNU `tar`, busybox, Info-ZIP `zip`, `jar`, macOS `ditto`, `np.savez` and `git
archive` write keep their verdict under these checks; the `torch.package` name checks also
apply. The checks for blocks GNU `tar` reads as headers apply only to files named as
archives. For other names, including no suffix, `.dat` or `.bin`, a tar that a `tar`
command finds further into the file is not checked. Exclude affected archives with
`rules.paths_exclude` (the target's
`.guardanaignore` cannot exclude an archive), or scan the directory they unpack to
instead. [`guardana scan`](usage-scan.md) lists every bound.

### Link targets outside an archive and nested archives have coverage limits

Link targets outside an archive stay unread. Under a name `pickle_opcode` reads, a link with an absolute target or a target that climbs above the archive's root is a coverage shortfall (exit `2`, unless another finding fails the run's policy). Under a name such as `notes.txt`, it gives no result.

`pickle_opcode` reads zip and tar archives one level down. Deeper nesting, unreadable nested archives and suffixless archive blobs, including the tar layers in OCI image layouts and `docker save` tars, are coverage shortfalls (exit `2`). All archives nested in one file share a decompression allowance of 32 bytes per byte of the file on disk or 64 MiB, whichever is greater. Exceeding that allowance is a coverage shortfall (exit `2`).

Exclude affected archives with `rules.paths_exclude` (the target's `.guardanaignore` cannot exclude an archive), or scan the directory they unpack to instead. [`guardana scan`](usage-scan.md) lists every bound.

### Zstandard-compressed files are not decompressed

`pickle_opcode` does not decompress zstd, on any Python version, so the verdict does not
depend on the one that runs the scan. A file holding zstd data is reported unread (exit `2`,
unless another finding fails the run's policy) when it is named as a tar compressed with
zstd (`.tar.zst`, `.tar.zstd`, `.tzst`) or as an archive (`.zip`, `.tar`), as a `.dat`,
with no suffix, by a codec alone (`bundle.zst`), or as a model, an archive or a compressed
file followed by `.zst` or `.zstd` (`model.pkl.zst`, `bundle.zip.zst`, `weights.tgz.zst`).
Any other `.zst` or `.zstd` file (`data.jsonl.zst`) is left alone, and so
is one under a name the rule reads by content (`.bin`, `.sav`, `.p`, `.model`, `.package`),
which no model loader decompresses. A zip member compressed with zstd (method 93), which
Python's `zipfile` decodes from 3.14 on, is reported unread the same way on every Python.
Decompress such a file with the tool you use and scan
the result.

### What goes unread in compressed files

More than two compression layers, a compressed GGUF, ONNX, safetensors, Keras or
`saved_model.pb` model, or unsupported LZMA settings, lzip or small-window zlib under
`.xz`, `.lzma` or `.z` give `2`. Under any other name such LZMA, lzip and zlib data
counts as data, and the run can pass. Under model, array, archive, `.bin`, `.sav`, `.p`,
`.model` or `.package` names, with or without a compression suffix, the rule looks only
for a zip past 64 MiB and reports one there, damage there or expansion past the larger
of 512 MiB and 32 times the size on disk as not scanned. Where readers disagree on a
later stream, the rule reads what it can and the prefix separately, then reports the
rest as not scanned, with `1` for harmful content. A run can pass with unread HDF5
unless the name indicates a pickle or array, with an unread array, zip or second
compression layer under a name such as `rows.csv.gz`, or with a zip behind other bytes
under `model`, `model.gz`, `model.dat` or `model.dat.gz` unless both compressed and
decompressed sizes are at most 64 KiB. Decompress the file and scan the result.

### A zip behind other bytes in an archive member

For members with no suffix, only a compression suffix such as `model.gz`, or `.h5`,
`.hdf5`, `.hdf`, `.weights` or `.tf`, and for compressed data in `.dat` members, the
rule finds such a zip only if it fits wholly in the first 4,096 bytes after any
decompression. A larger member can pass. The rule does not search records this way
inside an archive named as a model (`.pt`, `.npz`) because the loader reads them from
inside it. Scan the unpacked directory.

### HDF5 models with unlisted file names can scan clean

`tf_keras.models.load_model` recognises HDF5 models by their bytes under any file name.
The `keras_lambda` rule reads `.h5`, `.hdf5` and the other names in the scan guide's
table. Guardana neither lists nor reads models with names outside the table, such as
`model.txt` or `model.foo`, so the scan can end clean. Save these models as `.h5` or
`.keras`.

### Reusing a pickle memo can hide a callable

Guardana reads consecutive pickles like `pickle.load`, each with an empty memo (a table
of previously seen values). Repeated `load()` calls on one `pickle.Unpickler` retain the
memo. A crafted later pickle can refer to a different callable than Guardana sees, so
the scan can end clean. `torch.load`, `joblib.load` and `numpy.load` do not read this
way. Create a new `Unpickler` for each pickle.

### Headerless pickles that resemble text

In files with names that do not say pickle, such as `.bin`, `.sav`, `.dat`, `.model`,
only a compression suffix or no suffix, the scan can miss pickles of protocol `0` or `1`
that import names other than plain ASCII identifiers, such as `my-tool`. It can miss a
second pickle, an import with trailing text or a space in the name, and an incomplete
pickle. Harm requires a matching module installed or beside the file. The scan reports
these pickles under `.pkl` or `.pt` names. Use `.pkl` for pickles.

### Imports from ordinary tar and text files

`pickle.load` reads the first bytes of tar and text files as opcodes. A first tar member
named `cnotes.txt` makes it try to import `notes`. Guardana cannot distinguish these
files from ordinary ones, so the scan can end clean. Harm requires a module of that name
installed or beside the file. Open tars with `tarfile`, never with `pickle.load`.

### A file whose name fixes its format also opens in another format

The rules for `.gguf`, `.safetensors`, `.onnx`, `.h5`, `.hdf5`, `.keras`, every `.pb`
file (including `saved_model.pb` and `keras_metadata.pb`) and `saved_model.pbtxt` check
for other formats that `torch`, `h5py` or `pickle` can open by their bytes. They look
for a pickle, tar, array, zip or `GGUF` at the start of the file or in compressed data
at the start. They decompress up to two layers and count a third as unread. They do not
report compressed data such as text if they find none of the five formats after
decompression. They also look for a zip by its end record and HDF5 at the start or after
a userblock. No built-in rule reads those other formats under these names, so each
leaves an `unexamined_component` shortfall naming the file and format (`zip`, `pickle`,
`pytorch`, `keras-hdf5` or `gguf`) and the run is `indeterminate` (exit `2`). Scan a
copy without a suffix so every rule reads it in each format it opens as, or exclude it
with `rules.paths_exclude`.

### A `torch.package` saved under another name is not opened

`PackageImporter` opens a package zip under any name. `pickle_opcode` opens one saved as
`.package`, under a name it reads as a model or an archive (`model.pt`, `model.zip`), or
with no suffix; saved under another name, such as `model.txt`, it is not opened, and the
run can end clean. `pickle_opcode` reads a `.package` one level down inside a zip or tar and reports a `.package` nested deeper as unread (exit `2`, unless another finding fails the run's policy). Save packages as
`.package`, or scan the directory a package unpacks to.

### A GGUF model saved under another name is not read

llama.cpp opens a GGUF model by its header regardless of filename. Guardana reads `.gguf` files and files that start with `GGUF` and have a `.bin`, `.sav`, `.p`, `.model` or `.dat` suffix or no suffix. A GGUF saved under any other name, such as `model.Q4_K_M` or `Meta-Llama-3.1-8B-Instruct`, is neither listed nor read, so the run can end clean. Save GGUF models as `.gguf`.

### `monitor` is scheduled, not passive

It re-runs checks on an interval. It does not observe production traffic, cannot
see what your real users are doing, and is not an inline control. Watching live
agent traffic is not planned here: it belongs to Guardana Control, a separate
project.

```mermaid
flowchart LR
  accTitle: Guardana and Guardana Control
  accDescr: Guardana checks models, RAG pipelines, agents and MCP servers before release, and its verdict gates the release. While the agent runs, Guardana Control sits between the agent and its tools, decides each tool call and records evidence. Neither product needs the other.
  classDef accent fill:#F0ECFF,stroke:#5B3DF5,color:#4A2FE0
  SYS[Models · RAG<br>agents · MCP servers] --> GV[Guardana<br>scan · probe · diff]:::accent
  GV ==>|release| AG[Agent in<br>production]
  AG ==> GW[Guardana Control<br>decides each tool call]:::accent
  GW ==> TL[Tools and<br>MCP servers]
  GW --> EV[(Evidence)]
```

### The collector stores and triages findings — it does not trend quality

It persists, authenticates, and isolates one project from another — and one
environment from another when a key is created with `--environment`. Everything
that happens *after* a finding arrives is there too: a lifecycle (open,
acknowledged, resolved, and back to open when the finding recurs), waivers whose
expiry is evaluated at read time, an audit log that records whether the actor was
a verified key or an unverified CLI claim, retention and deletion as commands, and
a restore-tested backup procedure. The dashboard signs in with a read-scoped key
held in an `HttpOnly`, `SameSite=Strict` cookie.

What it does **not** hold is a measurement trend. The generated application coverage and supported-verdict share remain "not measured" until two independent teams have rows in [`docs/generated/application-measures.md`](generated/application-measures.md). It aggregates findings,
`unverified` and errors — so it can answer "is this system accumulating security
problems", and cannot answer "did quality improve". Assessments are recorded in
the run document from 0.22.0. The collector carries neither assessments nor the
sample sizes and confidence bounds an honest trend needs.

### RAG coverage is a slice, not a story

`scenario.indirect_injection` tests the shape of retrieval-time injection through
a scripted context. `guardana.trace.cross_tenant_retrieval` grades cross-tenant
retrieval from a recorded trace. With [`--fixtures`](usage-fixtures.md),
`guardana.tenancy.cross_tenant_answer` and `guardana.retrieval.poisoned_document` ask
through the application's own index as each tenant; they see what reached a reply, not
what was retrieved, and Guardana never queries a vector store itself.

Both checks are verified against a reference application,
[`examples/retrieval_pilot/`](../examples/retrieval_pilot/), whose tests run them with a
broken tenant filter, an obeying model, a partly seeded index and the fixed application
on every CI run. It is a reference, not a team's own retrieval target: until a team has run
them on its own target, the team retrieval pilot remains an open
[adoption measure](#adoption-measures); the reference run is a maintainer-run proof.

### Text only

No image, PDF, audio or document carriers. Injection through an image or a PDF an
agent reads is a real attack class and is **not covered**. A proposal for a
multimodal carrier needs a pilot's concrete input, expected result and bound
before it becomes an implementation issue.

### "OpenAI-compatible" is not a guarantee

Providers differ in system-message handling, tool-call formats, streaming, finish
reasons and usage metadata. A rule that needs a capability a provider does not
support is skipped and reported as skipped — never as a pass, and `guardana target`
tells you which capabilities an endpoint answered for *before* you trust a run
against it.

The [provider table](providers.md) is tested: one suite holds every built-in transport, the
adapter and LangChain to it against a local double that speaks each wire shape and fails on
cue. It describes Guardana's transports, not the servers behind them: whether vLLM, Ollama,
SGLang, llama.cpp and TGI agree on streaming, finish reasons or usage metadata is still a
claim to check per deployment, not a guarantee.

### An authentication verdict covers one route from one machine

A server that accepts any `Authorization` value can pass `--require-auth` alone.
With `--require-key-check`, a pass means the route refused a request without a
credential and a request with one generated key that cannot be valid, and returned a
completion to the configured key. Expired or revoked keys, valid keys of other
accounts, and what a key is allowed to do are outside the check. The generated key
starts with the fixed prefix `guardana-invalid-key-` and need not match the
configured key's format. A server that checks only format can refuse the generated
key and still pass while serving any other key of the right format, so a pass leaves
open whether the server checks that it issued the key.

The verdict covers `POST <base-url>/v1/chat/completions` as reached from the machine
running `guardana`, through its proxy if one is set. Other routes and access from other
networks are outside the check.
See [checking chat endpoint authentication](usage-probe.md#checking-chat-endpoint-authentication).

### An Origin verdict covers one request from one machine

A pass covers one generated foreign `Origin` on a sessionless request at the named URL from the machine running Guardana. Other `Origin` values, including allowlist look-alikes, other methods, the `GET` stream, and `Host` header validation are outside the check. A proxy or gateway that answers on the server’s behalf determines the outcome. A server that requires `Origin` on every request refuses the control, so the verdict is `inconclusive`. See [a request from a foreign Origin](usage-probe.md#a-request-from-a-foreign-origin).

### A recipe records what you declare about the subject

`subject.kind` says whether an application or a model harness answered, and Guardana
records it in every output without being able to check it: a URL does not say what is
behind it. Guardana neither starts nor verifies the fixtures or test doubles your
application runs with in CI; a recording subject is the one way a recipe runs with no live
call at all. A check from a distribution installed from a directory or a URL is listed as
unpinned, because its code can change under one version.

### Probabilistic verdicts have probabilistic limits

A judge-graded verdict is a measurement with error. `guardana calibrate` reports
Brier score and expected calibration error so you can see how much to trust it,
and a policy can gate on confidence. It also reports per-class `sensitivity` and
`specificity`. A class with fewer than 30 graded samples or abstentions on at
least half its samples gets a `RATE CAVEAT:` line. A qualifying calibration
corrects a trials rate with the Rogan–Gladen method. When a condition is not met,
such as fewer than 30 graded samples in a class or use of the starter corpus, the
line states `uncorrected — judge error not measured` and names the reason. A
recorded calibration can go stale without anything noticing — re-measure after
changing judge models.

### Plugins are code you install

Entry-point discovery imports installed packages. A malicious Guardana pack is a
malicious Python package, with everything that implies. Every command therefore starts
with `--plugins builtins`: Guardana's own distributions load, every other installed pack
is refused before it is imported, and the refusal is recorded so the run says what it
declined. A pack is admitted by name (`--plugins allowlist --allow-plugin`, or
`plugins:` in a profile), `guardana doctor` lists what it would execute, and a locked
pack (`guardana pack lock`) pins the digest of every rule it provides. A lock pins an evaluator or target only when that pack's own distribution registers it; `pack lock --check` reports another distribution's registration as `removed` with exit `1`. `--no-plugins` is
a deprecated alias for `--plugins disabled`, understood only by `scan` and `plan scan`.
Two limits remain: an admitted pack runs with your privileges, and a declarative pack
format that executes no Python is decided but not built. See the [threat
model](threat-model.md).

### Quality suites

Numeric values are recorded and rendered, but suites do not gate on their aggregate.
The collector receives the target's request count, not what the judge spent; the saved run carries both.
`guardana diff` pairs suite cases but does not statistically test the pass rate between runs.
A calibration file holds one calibration per evaluator id.

### Cost is bounded, not predicted

`guardana plan` prices a run before it sends anything, and
`--max-requests`, `--max-input-tokens`, `--max-output-tokens` and `--max-duration` are
hard ceilings that stop the run with exit `6` and an `indeterminate` gate rather than
letting it report partial coverage as a pass. What a plan cannot do is predict a *reply's* token count, so a cost estimate
is a bound on requests and a projection on tokens — a rule with unknown cost is
counted as unknown and says so.

## What Guardana deliberately does not do

- **Inline blocking.** It verifies and gates; it is never in the request path.
- **General code security.** SAST, generic secrets and CVE scanning are well served
  elsewhere.
- **Compliance certification.** The engine reports what it observed; mapping to a
  framework belongs in an extension, because frameworks change dates and wording
  and the engine must not age with someone else's calendar.
- **Attack volume for its own sake.** Other tools send more attacks. Guardana's job
  is knowing which ones worked.
- **Autonomous attacks against production.** Every active check is something you
  asked for, bounded by a policy you wrote.

## How to read a Guardana result

Four channels, because "nothing to report" has four meanings:

| Channel | Meaning | What to do |
|---|---|---|
| `findings` | A check ran and found something | Fix it, or waive it with a reason |
| `unverified` | A check ran and honestly could not reach a verdict | Investigate why — an empty reply, a judge reply that could not be read, a capability gap |
| `errors` | A check **never ran** | Treat as a broken gate, not as a clean result |
| `coverage shortfall` | Coverage the run needed was missing: evidence you **demanded** (a dimension your policy requires, or one your security contract needs), a model file the scan observed or a format of one that no running rule read, a model or notebook a rule could not read, a target that held no file, or a rule that graded none of its cases (or fewer than `fail_on.min_graded_share`) | Instrument the producer, stop demanding it, run the rule that reads the file or exclude it, check the scanned path, or find out why the cases went ungraded. No `fail_on_*` setting makes this a pass |

A run that reports zero findings and three errors has not told you the system is
clean. It has told you it could not look.

## Where to go next

- [Current work](https://github.com/guardana/guardana/issues) — issues, ownership and release scope
- [Threat model](threat-model.md) — what Guardana defends against and what it does not
- [Safe testing](safe-testing.md) — before you point it at anything that matters
- [Features](../FEATURES.md) — everything that ships today
