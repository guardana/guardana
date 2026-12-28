---
title: "guardana scan"
nav_order: 60
summary: "`guardana scan`: static, offline, CI-friendly"
status: stable
---

# `guardana scan` — static, offline, CI-friendly

`guardana scan` checks a directory of model files, dependency manifests, and source when you need an offline check on a commit. It calls no live model and opens no network connection unless you pass `--reporter`.

```bash
guardana scan [PATH] [OPTIONS]
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `PATH` (positional) | — | Directory to scan; required unless `--target` is used |
| `--target SCHEME://LOCATOR` | none | Build a trusted installed artifact target instead of the built-in path target |
| `--target-option KEY=VALUE` | none | Repeatable, non-secret configuration passed to that target |
| `--profile PATH` | none (built-in default profile) | Path to a `guardana.yaml` policy file — see [`profiles.md`](profiles.md) |
| `--preset [ci\|pre-training\|monitor\|release]` | none | Named policy preset (mutually exclusive with `--profile`) — see [`profiles.md`](profiles.md#named-presets---preset) |
| `--format TEXT` | `human` | Output format: `human`, `json`, `sarif`, `junit`, or an [installed format](outputs.md) |
| `--plugins [all\|builtins\|allowlist\|disabled]` | `builtins`, or the profile's `plugins:` | Which installed plugins (entry-point rules/evaluators/targets) to load — the primary plugin-trust control. `builtins` keeps Guardana's own reviewed rules while refusing third-party ones; `disabled` is YAML-only safe mode. See [`SECURITY.md`](../SECURITY.md). |
| `--allow-plugin TEXT` | none | Distribution to trust; repeatable. Only valid together with `--plugins allowlist`. |
| `--no-plugins` | off | **Deprecated** alias for `--plugins disabled`, kept for pipelines that already set it. Prefer `--plugins`. |
| `--rules PATH` | none | Directory or file of custom YAML rules; repeatable. Combined with the profile's `rules.paths` — see [`writing-rules.md`](writing-rules.md). A malformed rule file is a warning, never an abort. A path that cannot be inspected or a directory that cannot be listed is refused with exit `3`. |
| `--baseline PATH` | none | Baseline file: findings it lists are **waived** — still reported (as `WAIVED`), but they no longer fail the gate. A *new* finding elsewhere still does. See [Baselining](#baselining-existing-findings). |
| `--write-baseline PATH` | none | Write a baseline waiving every current finding to `PATH`, then exit 0. Add a reason to each entry before committing it. Over an incomplete run it writes nothing and exits `2` — see [Baselining](#baselining-existing-findings). It produces no report, so `--output` or any `--reporter` beside it is refused with exit `3` before anything is sent. A `PATH` naming the scanned file, `--profile`, a `--rules` file or a rule file in a `--rules` directory or under the profile's `rules.paths`, `.guardanaignore`, or any file the scan read that is not an earlier baseline is also refused with exit `3`; writing the baseline again over itself works. The file is written whole through a temporary file and a rename, and a `PATH` that cannot be written exits `3`. |
| `--reporter TEXT` | none | Forward findings to a collector, e.g. `server://https://collector.example.com/findings`, or to an [installed reporter](outputs.md) as `<name>://<locator>` |
| `--ai-system TEXT` | none | Which AI system this run verifies, e.g. `support-agent`. Never guessed. |
| `--environment TEXT` | none | Where it runs, e.g. `production`. Never guessed from a branch name. |
| `--deployment-id TEXT` | none | Which version of it, if you have an identifier. |
| `--output PATH` | stdout | Write the report to a file instead of stdout — needed by `guardana diff`. See [Saving a run for comparison](#saving-a-run-for-comparison). |

`PATH` and `--target` are mutually exclusive. A custom target is installed
Python, so the plugin trust flags still decide whether its scheme exists;
`guardana doctor` lists loaded schemes. The command accepts only artifact
targets and refuses a mismatched kind before any rule runs.

## What runs

Only rules whose `target_kind` is `artifact` and whose declared
`required_capabilities` are satisfied by an artifact target (i.e.
`read_files`) execute. Built-in endpoint rules (prompt injection, jailbreak,
system-prompt leak, output-secrets) are not selected by `scan` — they need a
live model, so use `guardana probe` for those. A local endpoint rule loaded
with `--rules` or `rules.paths` does not run either, and `scan` prints a note
naming it.

## What the scan leaves out

Three things keep a file out of a directory scan:

- **`rules.paths_exclude`** in the profile ([`profiles.md`](profiles.md)): glob patterns
  matched against each path relative to the scanned directory. A matching directory is not
  walked. This is the policy you chose, and it may exclude any file, a model file included.
- **`.guardanaignore`** at the root of the scanned directory: one glob pattern per line,
  blank lines and `#` comments skipped, matched the same way. The file ships with the
  target, so whoever controls the target writes it. The scan reads `.guardanaignore` as UTF-8 text only if it is a regular file of at most 1 MiB (1,048,576 bytes) inside the scanned directory. A missing `.guardanaignore` means an empty policy. A symbolic link that resolves outside the directory, has no target or cannot itself be read, a FIFO, a device, a directory, or a file that exceeds the limit, contains invalid UTF-8 or cannot be opened supplies no exclude patterns and is reported as a source the scan cannot read (exit `2` under the default `fail_on_error`). It excludes ordinary files, but never a
  file a model loader reads: a file the scan observes as a model (every row of the table
  under [model files no rule reads](#model-files-no-rule-reads), an unzipped Keras model's
  `config.json` and `metadata.json` included), an archive or compressed file (`.zip`,
  `.tar`, `.tgz`, `.tbz2`, `.tbz`, `.txz`, `.tzst`, the `.package` zip `torch.package`
  writes, or a name ending in `.gz`, `.gzip`, `.z`, `.xz`, `.bz2`, `.lzma`, `.lz4`, `.zst`
  or `.zstd`) whatever it is named, a `torch.package`'s
  `.data/extern_modules` record (matched in any case) and every `.py` file below the
  directory holding it, and, in a directory
  that holds a model or a tokenizer (`tokenizer_config.json` or `tokenizer.json`), every
  `*config.json`, `chat_template.json`, `chat_template*.jinja`, `chat_template*.j2` and
  `keras_metadata.pb`, with the templates in its `additional_chat_templates/`. Nor does it
  exclude a file ending in `.bin`, `.sav`, `.p`, `.model` or `.dat`, or with no suffix, whose
  first bytes show an archive, a compressed file, an NPY array or a pickle stream that
  imports a callable. The same applies if the file holds the HDF5 signature at its start or
  after a userblock, or a zip end record within 69,654 bytes of its end. The same applies when the scan cannot open such a file or a `.hdf`, `.weights` or `.tf` file, so use `rules.paths_exclude` in the profile to exclude it. Loaders open these files
  by content. A symbolic link to a file is judged by its
  name, and also by the bytes of the file it leads to when that file is inside the scanned
  directory. An ordinary directory it matches is still walked for such files. A symbolic link to a directory is not followed and is recorded as a
  source the scan cannot read even when `.guardanaignore` matches it; only
  `rules.paths_exclude` or a name of a directory every scan skips suppresses that record.
  A file it matches that a model loader reads is scanned anyway and named in the output: `Scope`
  in the terminal (the first ten, then a count), `scope.kept_models` in the saved run with
  the pattern that matched it.
  Every pattern it applied is named there too, with the file it came from
  (`scope.excludes[].file`). It still excludes a notebook, source code other than a package's
  `.py` files and a configuration with no model or tokenizer beside it. To leave a model file
  out, use `rules.paths_exclude`.
- **Directories every scan skips**, wherever they occur: `.git`, `.venv`, `venv`, `env`,
  `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.pytest_cache`, `node_modules`, `.tox`,
  `.eggs`, `dist`, `build`, `.idea`, `.vscode` and `*.egg-info`. They stay skipped, and the
  gate does not change, but the scan searches them by file name for model files, without
  opening a file and within a bound of 10,000 entries shared across them, shallowest first.
  A `.bin`, `.model` or `.sav` counts by its name there; a file with no suffix is not
  counted.
  A skipped directory holding model files is named in the terminal with their count, and in
  the saved run as `scope.skipped_models`; `searched_all` is `false` there when the search
  stopped at its bound. To scan such a model, scan its directory directly.

## A path with no file to scan

A scan whose path holds no file other than `.guardanaignore` files is a coverage
shortfall named `empty_target`, naming the scanned path: the directory is empty, or
`rules.paths_exclude`, `.guardanaignore` and the directories every scan skips removed
every file. The run is `indeterminate` (exit `2`) under every preset, and
`guardana plan scan` refuses the same path with exit `3`. Any other file counts, a
`.DS_Store` included, because the scan listed it, not because a rule read it; a
single-file path is never empty. A third-party file target (`--target scheme://locator`)
that lists no file is the same shortfall. A JSON, SARIF or JUnit report the scan is
about to replace and its adjacent `<stem>.exchanges.jsonl` do not count. If nothing else
remains, even when `rules.paths_exclude` and `.guardanaignore` exclude every other file,
the scan reports `empty_target` and exits `2`.

A scan does not follow a symlinked directory, and does not list a symlink whose target does
not exist. It also does not list or read a symlinked file whose target, after every link is
followed, lies outside the scanned directory, because a link resolves on the machine that
scans, not where the artifact ships. The scan also skips a link it cannot itself read
because it cannot tell where the link leads. Each one it meets is recorded as a source it
could not read, naming the link, so the run records an error (exit `2` under the default
`fail_on_error`). Scan the link's target directly, or exclude the link with
`rules.paths_exclude`. A link the profile's `rules.paths_exclude` removes, or a directory
link named like a directory every scan skips, is not reported. A file link is judged by its
name alone: `.guardanaignore` excludes it unless it is named as a file a model loader reads.
`.guardanaignore` cannot suppress a directory link's error. A symlinked file whose target
lies inside the scanned directory is listed and read, the scanned directory itself may be
reached through a symlink, and a single file named on the command line is read even when it
is a symlink.

## Python files the scan cannot read

A `.py` file is decoded the way Python decodes a module it runs, so a UTF-8 byte order
mark or a PEP 263 coding line (`# -*- coding: latin-1 -*-`) is honoured. A file that is
too large, cannot be opened, cannot be decoded, or does not parse under the Python
running the scan (syntax from a newer Python, a Python 2 file, a null byte) is not
skipped: it is recorded as a source the scan could not read, so the run records an
error, and every rule that reads Python reports it as an inconclusive "not scanned"
result with an `unexamined_component` shortfall. The run is `indeterminate` (exit `2`)
whenever such a rule runs, even with `fail_on_error: false`. Scan with a Python that parses the file, or exclude it
with `.guardanaignore` or `rules.paths_exclude`.

## Chat templates and model configs

`chat_template` reads chat templates from every location a loader uses: GGUF metadata
(`tokenizer.chat_template` and its named variants); the `chat_template` key of
`tokenizer_config.json`, `chat_template.json` or `processor_config.json` (a string or a list
of named templates); a `.jinja` or `.j2` file whose name starts with `chat_template`; and
every `.jinja` or `.j2` file in an `additional_chat_templates/` directory. Transformers 5
loads these directory files as named templates and uses `default` ahead of the rest.
`chat_template` reads GGUF metadata from `.gguf` files and from files that start with `GGUF` and have a `.bin`, `.sav`, `.p`, `.model` or `.dat` suffix or no suffix. For one of the latter files, the rule counts only the GGUF metadata as read and names `pickle` as unread if the first 64 KiB cannot rule out a pickle stream that imports a callable or a tar archive, `keras-hdf5` if the file has an HDF5 signature at an offset the HDF5 library checks, and `zip` if it has a zip end record signature within the search range of `zipfile` or `miniz` (`torch`'s zip reader). It still reports any gadget it finds. The run needs a rule that reads each named format. See [files that open as several formats](#files-that-open-as-several-formats). The rule reports a file as not scanned if a metadata key contains a NUL byte ("GGUF metadata key holds a NUL byte") or a key appears twice ("GGUF metadata holds the same key twice"), which loaders resolve differently, or if `tokenizer.chat_template` or `tokenizer.chat_template.<name>` holds a value other than a string ("<key> is not stored as a string"). A GGUF saved under a name the table below does not list, such as `model.Q4_K_M`, is neither listed nor read, so the run can end clean even if llama.cpp opens the file.

`remote_code_config` reads every `*config.json`. A Hub kernel repository named in
`_attn_implementation_internal` or `_attn_implementation` is `critical`. Transformers sets
either field from the config without consulting `trust_remote_code`, then downloads and
imports the kernel. The rule reads every accepted form: `org/repo`, with a `@revision`,
a `:function` or a prefix such as `paged|`; a dict keyed by sub-config name
(`{"": "org/repo"}`); and a nested sub-config such as `text_config` or `decoder`.
A kernel named in the documented `attn_implementation` field is a `medium` lead.

## Model files no rule reads

Every model file the scan observes must be read by a rule that ran. One that no rule
read is a coverage shortfall named `unexamined_component`, one per format, so the run
is `indeterminate` (exit `2`) and never clean. The same holds for each format of a
[file that opens as several formats](#files-that-open-as-several-formats). There is no
switch: exclude the file with `rules.paths_exclude`, which the saved run then records, or
install a rule that reads the format. `.guardanaignore` does not exclude a model file.

The scan looks inside files with no suffix, files ending in `.bin`, `.sav`, `.p`,
`.model`, `.dat`, `.hdf`, `.weights` or `.tf`, and plain archives ending in `.zip`,
`.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz` or `.txz`.
If it cannot open or read one, it lists the format as `unknown` and exits `2` with a
shortfall named after the file if a rule that reads that name ran, or `unknown` otherwise.

A model or notebook a rule tried to read and could not is a shortfall of the same kind,
named by its file: a pickle, archive or graph that does not parse, an archive member named
as a pickle (`data.pkl`, `*.pkl`, a legacy tar's `pickle`) that ends before its STOP, an
NPY header whose `descr`, `shape` or `fortran_order` numpy would refuse, a pickle import whose
name the scanner cannot resolve, a pickle of any protocol naming a callable by an
extension-registry code (`EXT1`, `EXT2`, `EXT4`), a `numpy` dtype with fields or a
subarray in a layout the scanner cannot read, a change that may reach a `numpy` dtype's fields
after `numpy` took them, a dtype state the scanner cannot read, an array or storage allocation whose
contents the pickle leaves unset, a call to a `torch` storage class with arguments the
scanner cannot read, an array whose state or items it cannot read (state given as a list, as an array, or as what a call returns, and items made by a
call), state applied to what a call returns or to what a persistent id hands back when its kind
is neither text nor what an import made (`torch` decodes a byte string, and a one-item
text array equals its text) or it names a `torch.package` call, a call of what a call returns, a read of an
out-of-band buffer with `NEXT_BUFFER` (pickle protocol 5, whose bytes are not in the file), a non-COO sparse tensor or a COO tensor whose storage, shape, state or index order the scanner cannot verify within its read budget (a supported COO tensor in a plain `torch.save` zip is checked against its storage records instead),
a `torch._tensor._rebuild_from_type_v2` call whose arguments it cannot read, a
`numpy.ndarray` call with unread arguments, an unread dtype, an offset other than 0 or
strides over a buffer, or a buffer other than a byte string or `None`, a `_frombuffer` call
over anything but a byte string or byte array (an out-of-band buffer included), a read-only
view of an array, of what a call returned or of an object the scanner lost track of (an
out-of-band buffer included), an allowlisted call
that may keep views of an array (such as `list` or `collections.deque`, which iterate it)
given an array, what a call returned or arguments it cannot read, state applied to an
array that may already hold memory, which `numpy` frees while a view made any other way
may still read it (the one state `numpy` writes for an empty array is read as clean), a
model file
that cannot be opened (a `.bin` included,
since it may be a model), a safetensors file with a malformed header (including a tensor entry
with a missing or mistyped `dtype`, `shape` or `data_offsets`, and tensors that do not
describe the payload exactly), a GGUF file declaring an unsupported version, an ONNX
file without a graph (including an empty file), a `.keras` archive or Keras model directory
whose `config.json` is not a JSON object and declares no Lambda layer, a `chat_template`
list entry that holds no template (each one, beside whatever its siblings hold), a file cut
by a read bound, an archive refused
before it is opened (below), a PMML document past the bound, a notebook that is not JSON
or has a cell that is not an object or a code cell whose source is not text, a notebook whose
`cells` or `worksheets` is not a list or has a worksheet that holds no list of cells, a
notebook whose `kernelspec.language` or `language_info.name` is not Python.
A Git LFS pointer (`version https://git-lfs.github.com/spec/v1`, what a clone without the
LFS objects holds; the whole file, not a model that merely opens with one) named as a model a rule reads, a `.pb`, `.bin`, `.sav`, `.p` or `.model`
included, is reported with the reason `a Git LFS pointer, not the model; fetch the LFS
object`. It is reported as not scanned, never as a checked model. A pointer named as a
format no rule reads is the per-format shortfall above. A plain `.zip` or `.tar` names no
model: it is read by content, and a pointer under that name is not reported. In CI, fetch
the LFS objects before the scan (`lfs: true` on `actions/checkout`, or `git lfs pull`), or
exclude the file.
The rule reports
two things for it: an inconclusive "not scanned" result on the unverified channel, and an
`unexamined_component` shortfall whose name is the file's path and whose detail reads
`<rule id> could not read it: <reason>`. The file is not named a second time by format.
With no switch over it, a scan holding one such file is `indeterminate` (exit `2`) under
every preset, `ci` included, unless a finding fails it. The dependency, model-config and
model-card rules likewise report a file they could not read whole, including at the
16 MiB read bound, as an `unexamined_component` shortfall (`indeterminate`, exit `2`).
The hidden-instruction rule reports the same shortfall when it cannot open an agent rule file or Markdown file or when the 16 MiB read bound cuts the file short.
The secret scan and MCP tool-manifest scan read every text/JSON file, data files included,
and report one they could not read whole at that bound as unverified; that result leaves
the run `indeterminate` (exit `2`) only under `fail_on_inconclusive: true`. Every cell a notebook reader runs is
read: the top-level `cells` by their `source`; the `code` of a v1 code cell, which nbformat
runs from a notebook that declares no version; and the cells of each `worksheets` entry by
their `input`, which nbformat runs instead of the top-level cells when it upgrades a v2 or v3
notebook. Each of these readings is scanned on its own, so a name bound in one does not
change how another is read. A notebook cell that does not
parse as Python is not one: the notebook was read, and the cell is reported as an
unverified result only. A cell too complex for the Python parser to hold is inconclusive
and a shortfall. The IPython line magics `%time`, `%timeit`, `%prun` and `%debug`,
and the first line of the `%%timeit`, `%%prun` and `%%debug` cell magics, are read as
Python after their options are removed; the bodies of `%%time`, `%%capture`, `%%writefile`
and `%%script python` cells are read as Python. `%system` and `%sx` lines are read as shell
escapes, like `!`, and so is the command an `%alias` defines, wherever the alias is called.
`%%bash`, `%%sh`, `%%sx`, `%%system`, `%%!` and `%%script` with a shell are shell cells,
whose magic is found on the first non-blank line. A shell cell is read as the shell joins
it: a line ending in a backslash, `|`, `&&` or `||` continues on the next, and a `!` or
`%` line ending in a backslash continues as IPython joins it. Magics that only change
interpreter state (`%matplotlib`, `%config`, `%env`, `%cd`, `%autoreload`, `%load_ext`
of IPython's own `autoreload` or `storemagic`, and the like) are skipped. Any other magic
is not skipped: `%run`, `%load_ext`, `%pip`, `%conda`, a magic the rule does not know,
and a cell magic that runs another language (`%%perl`, `%%R`, `%%html`, `%%script perl`)
make the cell inconclusive and add an `unexamined_component` shortfall naming the notebook
and the magic, and a foreign cell's body is never read as Python. A magic whose statement
does not parse makes the cell inconclusive. Each `{…}` expression IPython evaluates
inside a `!` line or a magic's arguments (`{{` and `}}` are literal braces) is scanned as
Python with the rest of the cell; one that is not Python syntax, such as an `awk`
program, evaluates nothing, since IPython then runs the command unexpanded.
`target = !cmd` and `target = %magic` are read as the bare form. A cell that is a single
line starting with a line magic's name (`run x.py`, `pip install x`, `ls -la`) is read as
that magic, as IPython's automagic runs it, unless the rest starts with `=` or `,` or an
earlier cell, a builtin or a keyword binds the name; after `%rehashx`, such a line
starting with any other unbound word is inconclusive, since it may name an executable.
A magic defined with `%alias_magic` is read as its target. Calls on the IPython object,
under any name `get_ipython` is imported or assigned as, are read as the escape, magic
or cell they spell (`system`, `getoutput`, `run_line_magic`, `run_cell_magic`,
`run_cell`, `run_cell_async`, a magic returned by `find_line_magic` and called, the same
methods reached through `getattr`). Its namespaces, history and display data are inert.
Any other method, an argument that is not a literal, or a method taken without being
called is reported unscanned: inconclusive and a shortfall. The same applies to a call
that receives the IPython object, or `get_ipython` itself, as an argument
(`helper(get_ipython())`), because the rule does not follow what the callee does with it.
A builtin that only inspects or prints it (`print`, `isinstance`, `hasattr`, `type` and
the like) is exempt unless the notebook rebinds its name.

A cell running a local script gets one `low` finding naming each script as written:
a file passed to `sh`, `bash` or another shell, or to `python`, as an argument or
standard input (`sh < setup.sh`); a file passed to `source` or `.`; or a path run as
the command (`./run`, `tools/stage2.sh`, or a bare or absolute name ending in `.sh` or
`.py`). This applies wherever the shell command comes from: a `!` line, `%system`,
a shell cell magic, a magic defined with `%alias_magic`, an automagic `system` line
or a call on the IPython object. The rule does not read what the script runs.
`python -m`, `sh -c` with its command (which the rule reads for scripts in turn) and
a tool run by name are not scripts. A download piped to a shell remains a `high` finding.
A shell line longer than `32,768` characters, a line `shlex` refuses for a reason other than an
unclosed quote but a shell still runs (such as one ending in a backslash), or a `-c`
program nested more than four levels deep makes the cell inconclusive with an
`unexamined_component` coverage shortfall naming the notebook. Scripts found by
splitting such a line on whitespace are still named. `%alias_magic` arguments longer
than `32,768` characters also make the cell inconclusive.

An archive is refused before it is opened when listing it would cost more than listing a
model does. A zip, a `.keras` included, is refused when its end records declare more than
100,000 entries or a central directory over 25,600,000 bytes, or when that directory holds
more than 100,000 entries. A tar is refused when it holds more than 100,000 members or
more than 400,000 headers, a compressed tar's headers included; more than 8 extended headers, or more than 1 MiB of them, in
front of one member; more than 1,000,000 global PAX records applied, counting the records
in force once for every member and PAX header after them; sparse maps listing more than
100,000 regions in all, or one stored in a member's data over 1 MiB; or a header the
scanner cannot follow. When the rule reads a sparse member within those bounds, it reads it as
`tarfile` unpacks it and also reports a `LOW` "Unscanned model file" finding and an
`unexamined_component` coverage shortfall naming it: other tar readers can unpack different
bytes. An
archive that holds no model but exceeds the entry bound, such as an image dataset,
is reported not scanned like any other refused archive. Exclude it from the scan
with `rules.paths_exclude` (the target's `.guardanaignore` cannot exclude an archive), or
scan the model's directory instead.

Shortfall names are relative to the working directory, as finding locations are, and the
scan root is removed from their detail, so a saved run names the same file on a laptop
and in CI. A format name (`tflite`) is not a path and stays as it is.

| Observed as a model | Read by |
|---|---|
| `.pkl`, `.pkl3`, `.pickle`, `.dill`, `.joblib`, `.pt`, `.pth`, `.th`, `.ckpt`, `.ptl`, `.pdparams`, `.mdl`, `.pth.tar`, `.pt.tar` | `guardana.supply_chain.pickle_opcode` |
| `.pt2` archives from `torch.export` are scanned for pickles under the archive root, including sample inputs, `.pt` members under `extra/` and unrecognised members. With a top-level `version` record, the rule reads `serialized_state_dict.pt`, `serialized_state_dict.json`, `serialized_constants.pt`, `serialized_constants.json` and `serialized_example_inputs.pt`. It skips a member under `data/weights/` or `data/constants/` as raw only if a `*_config.json` at any depth under those directories marks it `use_pickle: false` and its name neither starts with `custom_obj_` or `opaque_obj_` nor ends in `.pt`. It resolves `path_name` using `os.path.join` with the payload directory, as torch does. It reads payloads marked `use_pickle: true`, unlisted payloads, legacy `.pt` weights and constants, and `custom_obj_*` and `opaque_obj_*` members. Payload configs, text records, other JSON members and text files under `extra/` are excluded from pickle scanning. Every JSON member is searched for symbolic expressions, which the rule does not check. An archive that holds one, as an export with dynamic shapes does, is reported as not scanned and leaves a coverage shortfall. So does an archive with JSON the rule cannot read or with more than 512 MiB of it. A zip under another name is treated the same way when it holds an `archive_format` record or a `serialized_exported_program.json`. Nested sample-input zips and unreadable payload configs leave coverage shortfalls. The rule reads any payloads that an unreadable config would have proven raw as pickles. In any zip the rule reads, it skips members whose path after the first directory starts with `data/aotinductor/`, `data/executorch/` or `data/mtia` and reports a coverage shortfall | `guardana.supply_chain.pickle_opcode` |
| `.npy`, and each `.npy` inside a `.npz`, or a `.bin`, `.sav`, `.p` or `.model` that starts with the NPY magic: an object array holds a pickle stream, a numeric one cannot | `guardana.supply_chain.pickle_opcode` |
| `.bin` whose first bytes are a zip or a pickle stream (`pytorch_model.bin`), and `.sav`, `.p` or `.model` whose first bytes are a pickle stream. The pickle stream must open with a protocol 2 to 5 `PROTO` header or have no `PROTO` header and import a callable with `GLOBAL` or `INST` within the first 64 KiB. | `guardana.supply_chain.pickle_opcode` |
| a compressed pickle, checkpoint or array (`.pkl`, `.pickle` or `.joblib` followed by `.gz`, `.gzip`, `.z`, `.xz`, `.bz2` or `.lzma`; `.joblib.lz4`; `.pt.gz`; `.pth.gz`; `.ckpt.gz`; `.npy.gz`, read as an NPY array when it decompresses to one) | `guardana.supply_chain.pickle_opcode` |
| a `.dat`, or a file with no suffix, whose first bytes are a pickle stream (listed as a model if it opens with a protocol 2 to 5 `PROTO` header or has no `PROTO` header and imports a callable with `GLOBAL` or `INST` within the first 64 KiB. Other pickles without `PROTO` are read without being listed); a `.dat.gz` or `.dat` with another codec above, or a file named only by a codec (`clf.gz`, as `joblib.dump` writes it, or `.gzip`, `.z`, `.xz`, `.bz2`, `.lzma`, `.lz4`), read when it decompresses to a pickle, an array, a zip, a tar or another compressed file. A name such as `rows.csv.gz` also counts as named only by a codec, but only a pickle or tar in it is read | `guardana.supply_chain.pickle_opcode` |
| `.onnx` | `guardana.supply_chain.onnx_graph` |
| `.keras`, `.h5`, `.hdf5`; a `.bin`, `.sav`, `.p`, `.model`, `.dat`, `.hdf`, `.weights` or `.tf`, or a file with no suffix, that holds the HDF5 signature at its start or after a userblock; a `config.json` beside `metadata.json`, `model.weights.h5` or `model.weights.npz` (an unzipped Keras model directory); a tf_keras SavedModel's `keras_metadata.pb` | `guardana.supply_chain.keras_lambda`, and `guardana.supply_chain.pickle_opcode` for the members of a `.keras` |
| `.gguf`; a `.bin`, `.sav`, `.p`, `.model` or `.dat`, or a file with no suffix, that starts with `GGUF` | `guardana.supply_chain.chat_template` |
| `.safetensors`, `.pmml` | `guardana.supply_chain.model_format` |
| `saved_model.pb`, `saved_model.pbtxt` (the text form TensorFlow loads when there is no `.pb`; its `op` values are decoded as protobuf decodes them, and one that cannot be decoded is a shortfall) | `guardana.supply_chain.saved_model_ops` |
| `model.tar.gz` (a SageMaker model), read for its members like any compressed tar (below); one holding no member named as a model is still a shortfall | `guardana.supply_chain.pickle_opcode` |
| a plain `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz` or `.txz` holding a file member named as a model (a model suffix from the table, `.bin`, `.sav`, `.p`, `.model`, `.package`, `.dat`, `.pkl.gz`, `saved_model.pb`, `pickle`, `storages` or `tensors`), or whose member listing cannot finish within the bounds below. The archive's bytes determine its format, `zip-archive` or `tar-archive`. | `guardana.supply_chain.pickle_opcode` |
| `.tflite`, `.mar`, `.nemo`, `.llamafile`, a `.bin` that starts like GGML | no built-in rule |

A plain archive is listed by the last part of its file members' paths, ignoring case.
Directories and `.h5` or `.hdf5` members are excluded. An archive counts as holding a model
if listing cannot finish due to damage or truncation, over 100,000 declared zip entries,
a global PAX header that names, sizes or lays out later tar members, a tar member given
more than one name or PAX header, an extended header exceeding 1 MiB, over 1,000,000 header
blocks, over 1,024 compressed streams, or compressed tar expansion past the larger of 64 MiB
and 32 times its compressed size. A `.bin`, `.sav`, `.p`, `.model` or `.dat`, or a file with no suffix, is listed as a model
if its first bytes match a format above or it holds the HDF5 signature after a userblock.
A zip found by its end record behind other bytes does not change the inventory entry.
A protocol 2 to 5 `PROTO` header is enough to list it as a pickle model component. For
protocols 0 and 1 without `PROTO`, only streams that import a callable with `GLOBAL` or
`INST` within the first 64 KiB are listed. `pickle_opcode` also reads streams without such
imports. `pickle_opcode` counts the `pickle` in the file as read once it reads the file,
even if every unpickler rejects the byte immediately after the header as an invalid
opcode.
A `.dat`, a file with no suffix or a file named only by a codec costs `pickle_opcode` one
read of its first 64 KiB.
The rule reads on for a pickle, an NPY array, an archive or compressed data holding one
of them. It decompresses a file with a model, array or archive name or a `.bin`, `.sav`,
`.p`, `.model` or `.package` suffix, with or without a compression suffix, to its end
within the limits below.
If `pickle_opcode` cannot open the file, it reports it as "not scanned" and records an `unexamined_component` shortfall. Files with no suffix include `Dockerfile`, `LICENSE`, a name that ends in a dot (`weights.`) and dotfiles without an extension (`.pkl`). Other readable files, including Git LFS pointers and 7z archives, get no result from this check. Neither do FIFOs, devices, directories or links that lead to no file. Each file `pickle_opcode` reads
that does not start as a zip costs one more read of up to its last 69,654 bytes. For a
`.dat`, a file with no suffix or a file named only by a codec, both reads use the same
open file. `zipfile` probes only files that hold a zip end record. The `keras_lambda`
HDF5 signature check costs one read of up to 8 bytes at each signature offset. A `.bin`, `.sav`, `.p`, `.model` or `.dat` file or a file with no suffix also costs `chat_template` one read of its first four bytes. If the file starts with `GGUF`, the rule reads its metadata and makes one read of up to its first 64 KiB, one read of up to 8 KiB at each HDF5 signature offset (0, then 512 and each doubling up to the file's size), and one read of up to its last 69,654 bytes.
A zip or tar under such a name is read like a plain
`.zip` or `.tar`. The inventory reads each plain archive once per scan without extracting members, using a zip's end records and central directory or a tar's headers and decompressing compressed tars up to the first member named as a model, the end or the bound. `pickle_opcode` reads the archive separately.

Zstandard (zstd) data is never decompressed, on any Python version: such a
file whose first bytes are a zstd frame or a zstd skippable frame is a coverage shortfall.
Named only by a codec includes `bundle.zst`, `x.dat.zst` and a `.zst` or `.zstd` named as a
model, an archive or another codec (`model.pkl.zst`, `bundle.zip.zst`, `weights.tgz.zst`, which
`tar` reads as the archive inside); any other `.zst` or `.zstd` (`data.jsonl.zst`) is left alone, as the
name without the codec is. The HDF5 signature is looked for where the HDF5 library looks: at the start and after a
userblock of 512, 1024, 2048 bytes and so on, up to the end of the file. The
model config is read from the first 16 MiB, so a file whose signature or config lies past
that, or a `.keras` whose `config.json` is longer, is reported as not scanned rather than
clean, also when a Lambda layer was found in the part read. For an `.h5` or `.hdf5` file that fits in the first 16 MiB and holds the signature at none of those positions, a Lambda marker is reported as a `high` finding instead of the missing-signature reason, a Git LFS pointer is reported as not scanned with its LFS reason, and other files are reported as not scanned.
An unreadable `.keras` archive, a Keras directory's `config.json` that does not parse, or a config nested too deeply to walk is reported as not scanned beside any `high` finding for a Lambda marker in its raw bytes, so a waiver of that finding does not hide the coverage shortfall.
A `.hdf`, `.weights` or `.tf` file that cannot be opened is reported as not scanned with the reason "file could not be read", as an `.h5` file is. A `.h5`, `.hdf5`, `.hdf`, `.weights` or
`.tf` file whose first bytes are a pickle `PROTO` opcode (`0x80` followed by a protocol byte
from `0` to `5`) is also reported as not scanned, with the reason "begins with a pickle stream,
which a pickle loader reads whatever follows it", even when an HDF5 signature follows in a
userblock: `pickle.load` stops at the end of the pickle stream without reaching the HDF5 data.
For the same suffixes, a file whose first 64 KiB read as a pickle stream without `PROTO` that
imports a callable, an NPY array, a zip, 7z, lz4, zstd or tar archive, a gzip, bzip2, xz,
LZMA or zlib stream holding a tar or such a pickle, or a gzip, bzip2 or xz stream that does
not decompress, or that still read as a pickle where they end, is reported as not scanned with
the reason "begins with bytes a loader that opens files by content reads as a pickle stream,
an array or an archive, whatever follows them". If it opens as a zip by its end record or
starts as GGUF, the reason is "opens as a zip or a GGUF model, which no rule reads under this
name". Any of these reasons is reported beside a `high`
finding for a Lambda marker in the file, and beside the missing-signature reason, so a waiver
of the other finding does not hide it.
A `.keras` file that starts with neither a zip local file header nor the end record of an empty zip archive is checked the same way and reported as not scanned with the same two reasons where applicable. `zipfile` finds the archive from its end, so Keras can read the config while a loader that opens files by content reads the leading bytes. An
HDF5 file holding a fractal heap stored compressed, where an attribute such as the model
config is kept as bytes no search can read, is reported as not scanned.
An HDF5 file holding a value stored as a NumPy type (an opaque value tagged `NUMPY:`)
other than a date or a time span is reported as not scanned because `model_config` may
be stored as such a value. A `TFOpLambda` or
`SlicingOpLambda` layer, which tf_keras rebuilds by calling the TensorFlow function its
config names, is a `high` finding, like a Lambda layer, when that function is more than
tensor arithmetic (anything outside `math`, `nn`, `linalg`, `__operators__` and the other
arithmetic namespaces, or array functions such as `reshape` and `concat`), such as
`io.write_file`; so is a `ClassMethod` layer, which calls the method its config names on
the class it names, unless it builds a tensor (`RaggedTensor.from_row_splits` and the other
`RaggedTensor` constructors, `SparseTensor.from_value`). A layer of either kind that names
nothing it calls, or whose config cannot be decoded, is reported as not scanned. A
marshalled function (`"class_name": "__lambda__"`) anywhere in a config, which Keras 3 runs
on load without a Lambda layer around it, is a `high` finding, and so is an object naming a
callable in `os`, `subprocess`, `builtins` or another module a model has no use for (`sys`,
`socket`, `shutil`, `pty`, `importlib`, `posix`, `nt`, `runpy`, `ctypes`, `pickle`,
`marshal`, `code`), which Keras before 3.9 imports on load; a callable in any other module
outside Keras, such as a project's own, is not reported. A `TFSMLayer` is a `high` finding
naming the SavedModel it loads, which `load_model` in Keras through 3.11 loads whatever
`safe_mode` says; one
naming no path, or whose config cannot be decoded, is reported as not scanned. A layer counts
as a Lambda or a `TFSMLayer` when its `class_name` or its `registered_name` names one, since
Keras 3.8 builds the class `registered_name` names when `class_name` names nothing in the
layer's module. A `StringLookup`, `IntegerLookup` or `TextVectorization` layer reads a
string `vocabulary` as a file while Keras builds it, `safe_mode` or not; one naming an absolute path, a `..` path or a URL (`gs://` too) is a `medium` lead, the
same judgement `saved_model_ops` makes of a table's file below, and a list or a relative path
stays quiet. A tf_keras SavedModel's `keras_metadata.pb` is searched like an HDF5 model. Keras metadata that an
older SavedModel keeps inside `saved_model.pb` is not read, and neither is a `config.json`
with none of Keras' own files beside it, although `keras.saving.load_model` loads such a
directory. `saved_model_ops` reports `ReadFile` and `WriteFile` as `medium` leads wherever
they sit. `MatchingFiles`, `InitializeTableFromTextFile` and `InitializeTableFromTextFileV2`
are `medium` leads only when the graph also holds a string constant naming a file outside
the model: an absolute path, a `..` path or a URL (`file://`, `gs://`, `s3://`, which
TensorFlow opens alike) whose file name is not one the model ships under its own `assets/`,
so a vocabulary read from `assets/vocab.txt` stays quiet. `Save`, `SaveV2` and
`MergeV2Checkpoints` are not reported: every SavedModel's saver writes its checkpoint with
them. `PrintV2` is a `medium` lead only when the graph also holds a `file://` string (in
the text form, a `file://` string attribute), the output stream it writes to. The operator and
the string are not tied through the graph: a constant naming a file elsewhere beside an op
that reads another file is reported, and a path the graph builds from pieces none of which
looks like one, or a constant of fewer than five characters, is not.

`pickle_opcode` reads members named like a model in a `.tar` or `.zip` (`pickle`, `data.pkl`,
`*.pt`, `*.pth.tar`, `*.pkl.gz`, plus `*.bin`, `*.sav`, `*.p`, `*.model` and `*.dat` when their
bytes are a pickle) and checks every member of a `.tar` that is in fact a zip. It treats
backslashes as directory separators and drops trailing dots and spaces. It compares names as the
least distinguishing file systems do when unpacking them. It normalizes Unicode to NFD, folds
case, and matches dotless i (U+0131) to `i` as NTFS does. It drops every Unicode default-ignorable
code point, including U+00AD, U+034F, U+200B to U+200F, U+2060, U+FE0F, U+FEFF and U+E0000 to
U+E0FFF, as case-insensitive directories on Linux ext4 and f2fs do. HFS+ ignores some of them:
U+200C to U+200F, U+202A to U+202E, U+206A to U+206F and U+FEFF. When a zip member's UTF-8 flag is
clear, the rule judges both the CP437 name that `zipfile` reads and the UTF-8 name that a UTF-8
file system shows when `unzip` or `bsdtar` writes the stored bytes. The `guardana-core` listing
that detects model names in a plain `.zip` or tar uses the same name handling. When several member
names fold to the same unpacked file name, the rule reads each member within the archive's read
limits. In a plain `.zip`, it checks the first 4,096 bytes of up to 10,000 other members, within
64 MiB including local headers. In plain and compressed tars, an NPY or pickle `PROTO` start
triggers a read under any name. Tar's 4,096-byte, 10,000-member and 64 MiB limits apply to names
judged by content, including names with no suffix, `.dat`, HDF5 suffixes (`.h5`, `.hdf5`, `.hdf`,
`.weights`, `.tf`), codec suffixes and archive names. Other names stay outside that budget.
Passing either archive-wide limit produces a coverage shortfall. For `.tar.gz`, `.tgz`,
`.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz` and `.txz`, the rule decompresses the archive as `tar`
does, choosing gzip, bz2 or xz by the first bytes and reading streams written back to back. It
decompresses entirely in memory and reads members under the same bounds as in a plain `.tar`.

`pickle_opcode` lists `.keras` members from the zip central directory and applies the same
bounds as for a plain `.zip`. It also walks local headers for a `.zip`, a file with no suffix or
a zip named as a tar. For a `.keras`, it uses only the central directory to list members. The
rule reads any bytes before the zip data as the stream `torch.load` or `pickle.load` would read.
If a `.keras` does not start as a zip, the rule reads it from the start by content, as it does
for a file with no suffix, whether or not zip data follows. A raw pickle saved as `model.keras`
produces a finding. The rule excludes `config.json`, `model.weights.h5` and `model.weights.npz`
from reports of unread models. Keras 3 releases earlier than 3.9 use `np.load(...,
allow_pickle=True)` on the root `model.weights.npz` when `model.weights.h5` is absent,
regardless of `safe_mode`. When that root member starts as a zip, the rule decompresses each NPY
member and checks each object array for its pickle stream. Numeric arrays cannot hold a pickle,
but their decompressed bytes count toward the bounds. The rule skips members that are not NPY
files because `np.load` returns them as raw bytes. If `model.weights.npz` is itself an NPY array
or a pickle stream, the rule reads it as one. The rule reports an npz as not scanned if it
exceeds 64 MiB, if the rule cannot list or read it, or if its end records disagree on where the
central directory starts and zip readers would resolve the disagreement differently. The rule
reports unreadable members and continues reading the others. It leaves unopened any `.keras` or
npz member that uses a compression method other than stored or deflate; Keras and `np.savez`
write stored members and `np.savez_compressed` writes deflate. It reports those members as not
scanned in one result per archive with their count and the first member's name. These methods
include bzip2 and LZMA, which `zipfile` can decompress without bounding the bytes returned by a
single read, and Zstandard. The rule reports arrays as not scanned starting with the array that
takes total decompressed npz bytes past 64 MiB or past the remaining portion of the archive's
512 MiB bound, whichever is lower. `keras_lambda` reads the config of a `.keras` archive and
`pickle_opcode` reads the other members, including the root `model.weights.npz`. A profile that
omits either rule ends `indeterminate` with a shortfall that names `keras` for the config or
`keras-members` for the other members. Keep both rules in a profile that scans Keras models.

Under names judged by content, the rule reads on for a pickle of any protocol, a stream still
parsing as a pickle at the end of the block, an array or an archive.
Under archive names (`.zip`, `.tar`, `.tar.gz`), it reads on for pickles and also
searches the member's end for a zip. It decompresses supported streams and clears those
whose first 4,096 decompressed bytes are plainly data without spending the decompression
budget. It does not clear members this way under model, array or archive names or
`.bin`, `.sav`, `.p`, `.model` or `.package`, with or without a compression suffix.
Every member read as a pickle stream spends the archive's opcode budget of one million
opcodes plus one per byte of the file. Exhausting it reports the archive as not scanned
past that member (exit `2`).
Under names judged by content other than archive names, zstd streams are coverage
shortfalls (exit `2`). So are unreadable judged `zip` members, sparse `tar` members the
rule tries to read and `.keras` or `.gguf` members, which it does not open as those models.
Exclude such an archive with `rules.paths_exclude` (the target's
`.guardanaignore` cannot exclude an archive) or scan the directory it unpacks to. `pickle_opcode` opens a zip or tar one level down under archive names (`.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz`, `.txz`, `.tar.zst`, `.tar.zstd` and `.tzst`) or when the member's first bytes identify a zip or tar, and reads it as it reads a file of that name on disk. Deeper nesting, suffixless archive blobs, compressed or not, and unreadable nested archives are coverage shortfalls (exit `2`).

The rule checks the targets that archive readers and extraction tools open under the link's name.
It resolves tar links and linked directories once per walk per archive. It reads compressed tars
once forward, so a link can have a coverage shortfall if it needs an earlier target that started as
a file a loader reads. For model names and names judged by content, the rule reports a coverage
shortfall for a symbolic link that leads to no member or directory, has an absolute target, or
climbs above the archive's root with `..`. This applies in plain and compressed tars and in zips a
person unpacks with a tool that restores links: a `.zip`, a zip with no suffix, and a zip named as
a tar, which `bsdtar` extracts as a zip. The rule reports missing targets and links that lead
outside the archive as a directory scan does. A directory scan reports those links under any name.
A tar link leads to nothing if it opens no member or directory when unpacked at `/`, even if
`tarfile` resolves it. The rule also reports a tar link as leading outside the archive if it does
so only after case and Unicode form are folded. In a plain tar, the rule also reads any member the
link reaches when unpacked at `/` as a root file system, so a pickle finding can appear beside the
shortfall. Tar hard links with absolute targets or targets that climb above the root follow the
same rule unless a member's name matches the target exactly. The rule also reports a coverage
shortfall under those names for a tar hard link whose target climbs with `..` out of a directory it
names. A zip link is unresolved, and under those names a coverage shortfall, if its target contains
a backslash or if it reaches a member only under one interpretation of backslashes in member names,
since extraction tools differ on whether a backslash separates directories. A link to a listed or
implied directory gives no result of its own. The rule reads that directory's members under their
own names. A link to nothing under a name such as `notes.txt` gives no result. Paths over 4,096
bytes or 128 parts exceed the bounds, as do chains of 32 or more links in tar and more than 32
links in zip. For symbolic links in zip and tar archives, the rule checks for an exact target name
first, then matches each part of the target path, including directories, using the same name
folding as for archive members. If it finds a single match only after folding, it follows the link
and also reports it as a link to nothing. Several folded matches leave the link unresolved even if
one matches exactly, which produces a coverage shortfall for model names and names judged by
content.

If the pickle opcode bound is reached inside a member, the rule keeps listing the remaining
headers for checks that use the full member list. It skips the remaining member data.
All archives nested in one file share a decompression allowance of 32 bytes per byte of the file on disk or 64 MiB, whichever is greater. Each decompressed byte counts once, and the outer archive and all nested archives share the member limit (100,000), entry count and first-byte peeks.
At most 32 bytes
are decompressed for each byte of the file, and at least 64 MiB.
A compressed tar past that bound, damaged or cut before its end, or with a header
`tarfile` stops listing at before the end of the archive, is a coverage shortfall. The
rule reads a compressed tar once, forwards, so it does not follow links. A link named as
a model, array or archive, including `latest.pt.gz` or `latest.zip.gz`, or ending in
`.bin`, `.sav`, `.p`, `.model`, `.package` or `.dat` is a shortfall whatever its target.
For those six suffixes followed by a compression suffix (`latest.bin.gz`), and for
`.npz.gz` or `.pt2.gz`, the link is a shortfall unless the target name indicates the
same contents (`v1.bin.gz`). Under any other name a link is a shortfall only if the rule
would read further under the link's name than under the target's own name.
One that is a plain tar under that name is read as a `.tar`. If it holds no tar after
decompression, the rule reads it by its first bytes as `joblib.load` does, including a
pickle, an array, a zip or a tar compressed twice. A finding stands. If nothing harmful
is found, the file is reported as not scanned whatever it holds, because a `tar` command
may still unpack it.
`tar` detects the compression
from the content, so a `.tar` whose bytes are gzip, bz2 or xz, a file named only by a codec
(`bundle.gz`, `.gzip`, `.z`, `.xz`, `.bz2`, `.lzma`, `.lz4`) and a `.dat` or a file with no
suffix are read as a compressed tar when they decompress to one, found in the same first
read that looks for a pickle. A compressed tar whose decompressed bytes start like a pickle
is also read as the stream `joblib.load` would unpickle from them. A `.tar.zst`, `.tar.zstd` or `.tzst` is read the same
way by its bytes; one holding zstd data is a coverage shortfall, since zstd is not
decompressed.
A member named as a model that starts as a zip or tar is opened one level down and read
as a file of that name on disk, and one `pickle.load` would read is still read as a
stream.
Using the same name folding, the rule reports a coverage shortfall that names a member in a model
format the scanner leaves unopened inside archives (`*.safetensors`, `*.gguf`, `*.onnx`,
`*.keras`, a nested `model.tar.gz` and the rest of the last row above, plus HDF5 files (`*.h5`,
`*.hdf5`, `*.hdf`, `*.weights`, `*.tf`) and a Keras directory's `config.json`, `model.weights.h5`
or `model.weights.npz` inside a model archive only, since HDF5 is as often a dataset in a plain
`.zip` or `.tar`). The rule and the `guardana-core` listing check a zip member under its central
directory name, also interpreted as UTF-8 when the flag is clear, and under its Info-ZIP Unicode
Path up to the first NUL, as `zipfile` reads that field from Python 3.12 on.
If a zip member's Info-ZIP Unicode Path differs from its other name, the rule reads
it under each name as if that were its only name.
The rule reports a
coverage shortfall that names any member it reads in a zip, tar or compressed tar that starts with
`GGUF`, including members read through links. This applies to model names such as `model.pt`,
`weights.pkl` and `model.joblib` as well as names the rule reads by their first bytes, such as
`*.bin`, `*.sav`, `*.p`, `*.model`, `*.package`, `*.dat` or no suffix. The rule reads on within
the existing per-member bound for names judged by content and still checks the member for a
pickle.

The rule decompresses a file or member it reads whose first bytes are a zlib, gzip, bz2,
lzma, xz or lz4 header or `joblib`'s own legacy header, as `joblib.load` does whatever
the name. It reads the result just as it reads a file with the compression suffix
removed. A gzip-compressed zip in `weights.bin` is read as a zip, for example, and a
compressed tar in a `.bin` as a tar. These limits apply to members too, except that a
member named as a model or array that holds plain data is not reported, as when it is
uncompressed.

- The rule decompresses up to two layers. A third layer, lz4 or another form it cannot
  decompress is a coverage shortfall. Under `.xz`, `.lzma` or `.z`, this includes LZMA
  settings `joblib` does not recognise, lzip and zlib with a small window, even in text
  such as `data.csv.lzma`. Under other names these count as data.
- Compressed GGUF, ONNX, safetensors, Keras and `saved_model.pb` models are coverage
  shortfalls. Their rules open only uncompressed files. A harmful pickle in one is still
  found. Decompress the file and scan the result. A name that promises a pickle, array
  or archive when the contents are none of these is also a shortfall, as for an
  uncompressed file. This includes `.npz.gz`, `.dill.gz`, `.pt2.gz`, `.th.gz`,
  `.mdl.gz`, `.pt.xz`, `.zip.gz`, `.tar.xz.gz` and `.tar.lzma`, even for a Thai text
  corpus named `corpus.th.gz`.
- The rule reads the first 64 MiB per file or member. Under a model or archive name,
  going past 64 MiB is a shortfall unless the contents are an array or a pickle that
  ends within the limit. Under a model, array or archive name or `.bin`, `.sav`, `.p`,
  `.model` or `.package`, with or without a compression suffix, the rule decompresses to
  the end because `torch.load` and `zipfile` find a zip there. Past 64 MiB it looks only
  for a zip. Finding one there, damage or truncation there, or going past the larger of
  512 MiB and 32 times the size on disk is a shortfall. For `mask.bin.gz`, 400 MiB of
  zeros give `0` and 600 MiB give `2`.
- Compressed members together may expand to the larger of 512 MiB and 32 times the
  archive's size. A member cut short by this limit and every member after it are
  reported as not scanned, whatever their names.
- The rule reads consecutive streams, including files written in blocks by `bgzip`. More
  than 1,024 streams plus one per 8 KiB of decompressed data is a shortfall. A log with
  thousands of lines appended as separate gzip streams can exceed it.
- Readers differ on whether to continue after zero bytes, accept a later stream's header
  or memory requirements, or read a second zlib stream. Python's `gzip` and the `xz`
  command continue after zeros, while `gzip -d` stops. `joblib` reads a second zlib
  stream and `zlib.decompress` stops. `bz2.decompress` and `lzma.decompress` can omit a
  damaged later stream where most readers fail. The rule reads the streams it can
  decompress and separately reads the prefix up to the first disputed stream, where a
  zip may end. It reports the rest as not scanned (`2`). Harmful content gives `1`
  alongside that report.
- Damage is a shortfall. The rule still reads what it decompresses before the damage.
  Plain data up to the damage is exempt unless the name indicates a model, array or
  archive. Trailing zeros alone are padding. Other trailing bytes, such as a signature,
  count as damage behind a pickle or a zip, and behind a tar in a file named `.bin`,
  `.model` or as a pickle or array. Behind other contents they change nothing.
- The run can pass without reading HDF5 in compressed data unless the name indicates a
  pickle or array. If the name without the compression suffix is one the rule skips, as
  in `rows.csv.gz`, it reads a pickle or tar but skips an array, a zip or a second layer
  of compression. Decompress the file and scan the result.

Under any name `pickle_opcode` reads other than `.zip`, if a file starts with other bytes and holds a zip
end record within 69,654 bytes of its end, the rule checks the zip. When `zipfile` opens
it and torch's reader finds the central directory where the end record declares it, the
rule reads the members as it does for any zip. If `zipfile` opens it but torch's reader
finds no central directory at that offset, the rule reads only what loaders that use
`zipfile` unpickle. These are the sole file in a single-file zip, as loaded by `torch.hub`,
and `serialized_state_dict.pt`, `serialized_state_dict.json`, `serialized_constants.pt`,
`serialized_constants.json` and `serialized_example_inputs.pt` in a zip with a `version`
record, as loaded by `torch.export.load` for its older format. If the two readers would
read different central directories, the file is reported as not scanned because "zip
readers would disagree on its members". If `zipfile` cannot open the zip, the reason is
"a zip end record lies where torch's zip reader finds one, but the zip does not open;
not scanned". Reading a zip behind other bytes counts only for the `zip` in the file, not
for the bytes in front of it.

In a zip, tar or compressed tar, `pickle_opcode` also looks for a zip by its end record
in members named as models, arrays or archives (`weights.pt`, `arrays.npz`, `inner.zip`)
or ending in `.bin`, `.sav`, `.p`, `.model` or `.package`, even when compressed
(`weights.pt.gz`, `model.bin.gz`), and in uncompressed `.dat` members. Past 64 MiB it
only searches the end. A zip found there or behind other bytes in a member of a nested
archive is reported as not scanned. The rule also searches the end of a compressed tar
as it does a plain tar, including its last member. If that member is a single-file zip,
the rule also reads it as `torch.hub` does, whatever the file in it is named. It does
not search records inside an archive named as a model (`.pt`, `.npz`) this way because
the loader reads them from inside the archive.

For other members the rule reads (no suffix, only a compression suffix as in `model.gz`,
or `.h5`, `.hdf5`, `.hdf`, `.weights`, `.tf`) and compressed data in `.dat` members, a
zip behind other bytes must fit wholly in the first 4,096 bytes after any decompression.
A larger member can pass. Scan the unpacked directory. On disk, under names such as
`model`, `model.gz`, `model.dat` or `model.dat.gz`, a zip behind other bytes in
compressed data can go unread unless both the file and its decompressed contents are at
most 64 KiB. Decompress it and scan the result.

A member stored with two different sizes or whose local header disagrees with its
directory entry is a coverage shortfall. In pickle protocols 4 and 5, `FRAME` says how
many bytes to read ahead. A frame opened inside another, an opcode crossing the end of a
frame or a `STOP` before its end is a coverage shortfall because unpicklers resume at
different places. The rule still lists what the pickle names, so a finding can accompany
the report that the file or member is not scanned in full (exit `2`).
A `.zip` is found by its end record wherever the zip data starts, and is refused as not
scanned when its central directory is not where its end record declares it, as with
bytes before the zip or two directories; it is also read as a stream when its first
bytes are not a zip's. A file that starts with an end record
is opened as a zip, as `np.load` does. In a
legacy tar, the `storages` and `tensors` members are read as `torch.load` reads them, a
pickle before each run of raw tensor bytes; a layout it cannot follow is a coverage
shortfall. A file that starts as a zip and whose first 512-byte block is a tar header is also
read as a tar, because the `tar` commands read it that way; findings from both readings are
reported. Any file `pickle_opcode` reads that does not start as a zip and whose first 512-byte
block is a tar header (`ustar`, or the older v7 form without `ustar` magic) is read as a tar,
whatever it is named, because `torch.load` opens a legacy `torch.save` file that way.
This includes files on disk and archive members whose first bytes also start an NPY
array or a gzip or zlib stream.
The same
file is also read as the
single pickle stream `pickle.load` would read from those bytes, and findings from both
readings are reported; when the file is named `*.pth.tar` or `*.pt.tar`, or the tar holds a
member named as a model, the stream counts only if its bytes are a pickle. When nothing in the file follows a standalone pickle's `STOP` that leaves objects beneath its result, the pickle ends there, as `pickle.load` returns the top object. When bytes follow that `STOP`, they are read as before. Inside a tar, a
member that several links name is read once for each way it is judged, not once per link. A
tar, compressed or not, whose headers `tarfile` and the `tar` commands read as different names,
sizes or layouts is a coverage shortfall. This covers size or checksum fields; missing GNU
sparse magic, sparse extension blocks and sparse fields on other types; PAX sparse names
`busybox` ignores, unless the header gives the same name or the name GNU tar and bsdtar write
for a sparse file, one `GNUSparseFile.<n>` directory below the file's own; that directory
alongside any link; global PAX names, sizes or layouts; PAX size parsing, sizes smaller than
the header's or sizes readers ignore; data on types `tarfile` treats as empty or on
directories; empty or NUL-containing names or link targets; prefixes; and multiple names or
extended headers. A zip or tar listing a member at or below a symbolic or hard link's path is a
coverage shortfall too: an unpacking tool follows or replaces the link. Names are compared as
for `torch.package`, with every reading of zip names. A `.zip`, a file without a suffix or a
zip named as a tar is also checked as a reader walking local headers reads it. Member
boundaries include descriptors, with 8-byte sizes whenever the local header holds a ZIP64
field. A local-header disagreement, overlapping members, data reaching the central directory,
an unlisted local header, data ending differently at a descriptor or a deflate, bzip2 or LZMA
stream, a described member's stream decoding to other bytes than its entry declares (`zipfile`
stops at the declared size, a streaming reader writes every byte), a decoding failure, or encryption, another compression method or an LZMA stream without
an end marker, which the scanner cannot decode to find an end, is a coverage shortfall. So is exceeding the decompression bound (32 bytes for each byte of the file, and at
least 64 MiB) or matching more than 100,000 data descriptor signatures while finding the ends.
The rule reads zips named as models by their central directory and opens only stored or deflate
members in any zip. It reports one coverage shortfall per zip for the bzip2 or LZMA members it
would read, giving their count and the first member's name and adding ", and others" when there is
more than one. In a plain `.zip`, this includes any such member within the peek limits, even
`notes.txt`, because the rule checks the first bytes of members regardless of their names. In a
zip named as a model, it includes every such member the rule would read. Zstandard has its own
result. A deflate member read whole is a coverage shortfall if its stream decodes to more or
different bytes than its entry declares. `zipfile` stops at the declared size, while `unzip` and
other unpacking tools write every decoded byte. The local-header walk that finds where streams end
in a `.zip`, a zip with no suffix or a zip named as a tar still decodes bzip2 and LZMA within its
own bound. By default, `zipfile`, Info-ZIP `zip`, `jar`, macOS `ditto`, `np.savez` and
`torch.save` write stored or deflated members. Info-ZIP `unzip -v` lists each member's method,
including `BZip2` and `LZMA`. A zip member compressed with zstd
(method 93), which `zipfile` decodes from Python 3.14 on, is a coverage shortfall on every Python
version, so the verdict is the same on every version. `keras_lambda` reports `config.json` as not
scanned and leaves it unopened if it uses any compression method other than stored or deflate;
Keras writes stored members.
When central-directory entries of a zip share a local header, `pickle_opcode` reports them as
unread without opening them and reads the other entries. This coverage shortfall does not depend
on the Python version.
In a zip read by its central directory, including `.pt`, `.npz` and `.keras`, a member
whose data overlaps the next entry or the central directory is also a coverage shortfall
on every Python version.
The Keras rule skips opening such a `config.json` and reports a `LOW` "Keras model not scanned"
finding and an `unexamined_component` coverage shortfall because "its config.json shares a local
header with another zip entry, which `zipfile` refuses on some Python versions and reads on
others". The rule still searches the file's first bytes for the Lambda marker.
For `.zip`, `.tar`, `.tar.gz`,
`.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz`, `.txz`, `.tar.zst`, `.tar.zstd` and `.tzst`, in
any case, another codec or
archive format a `tar` command reads, zip data that does not start at the first byte, gzip,
bzip2 or xz data holding no tar, or a compressed tar also indicating another codec or format
after decompression is a coverage shortfall. So is a file holding nothing the rule reads,
except empty files or at most 1 MiB of zeros. Git LFS pointers and 7z archives retain their
handling. A gzip, bzip2 or xz tar named `.zip` is read as a compressed tar. For these archive
names, a block GNU `tar` reads as a header before the first block of zeros is a coverage
shortfall if the rule does not read a tar from the first block, or compressed data's first
block is also a plain-tar header GNU `tar` accepts. A checksum field GNU `tar` reads as
another number than `tarfile` is also a coverage shortfall in listed tars, compressed or not.
The rule follows GNU `tar`'s default stopping at zeros; `--ignore-zeros` (`-i`) is not
modelled. For other names, a tar found further into the file is not checked; unpack such a
file into an empty directory with the tool you use and scan that directory. These shortfalls
produce a `LOW` "Unscanned model file" finding and an `unexamined_component` coverage shortfall
naming the file. The summary names the header's byte offset or the member, or says what the
file holds instead. A model with no built-in rule is a coverage shortfall
too, so a scan holding one ends `indeterminate` (exit `2`) rather than clean. A rule left
out by the profile reads nothing, so a profile that excludes
`guardana.supply_chain.pickle_opcode` leaves every pickle unread. A third-party rule
counts a file as read by reporting on it or by calling `ctx.examined(path)`. It can also
name the one format it reads with `ctx.examined(path, "gguf")`
([writing rules](writing-rules.md)).

Guardana dogfoods itself in CI by scanning its own source, which must stay
clean:

```console
$ guardana scan packages --profile scripts/dogfood.yaml
✓ No findings.

0 finding(s); 19 rule(s) run, 0 skipped. 8 component(s) observed.
```

Note the path: in this repository, `guardana scan .` exits `1` by design —
[`examples/vulnerable-model/`](../examples/vulnerable-model/) is deliberately
malicious so the quickstart has something real to find. CI therefore scans
`packages`, not `.`.

### Files that open as several formats

A file with a `.bin`, `.sav`, `.p`, `.model` or `.dat` suffix or no suffix can open
as several formats at once, for example as HDF5 data behind a pickle or a zip behind a
GGUF model. Each built-in rule reads its own formats and names any other format it
sees or cannot rule out. A file with one format counts as read in full once the rule
for that format reads it. If rules read every format and find nothing, the run passes.

The format rule for `.gguf`, `.safetensors`, `.onnx`, `.h5`, `.hdf5`, `.keras`, any
`.pb` file (including `saved_model.pb` and `keras_metadata.pb`) or `saved_model.pbtxt`
also checks for other formats that loaders such as `torch`, `h5py` and `pickle` open by
their bytes. It checks for a pickle, tar, array, zip or `GGUF` at the start of the file
or in compressed data at the start. It decompresses up to two layers and counts a third
as unread. It does not report compressed data such as text if it finds none of the five
formats after decompression. It also checks for a zip by its end record and HDF5 at the
start or after a userblock. No built-in rule reads those other formats under these
names. Each unread format leaves the run `indeterminate` (exit `2`) with an
`unexamined_component` shortfall naming the file and format (`zip`, `pickle`, `pytorch`,
`keras-hdf5` or `gguf`). Conversely, `pickle_opcode` reports GGUF at the start or HDF5
behind the first bytes of a file named as a pickle or array (`.pt`, `.pth`, `.pkl`,
`.joblib`, `.npy` and similar names) as not scanned in that form. Scan a copy without a
suffix so every rule reads it in each format it opens as, or exclude it with
`rules.paths_exclude`.

| Format | What it is | Built-in rule that reads it |
| --- | --- | --- |
| `pickle` | Anything a loader reads from the first byte that is not a zip, including a pickle, a tar, an NPY array or a compressed file | `pickle_opcode` |
| `pytorch` | A zip that starts at the first byte | `pickle_opcode` |
| `zip` | A zip behind other bytes, found by its end record | `pickle_opcode` |
| `keras-hdf5` | HDF5 data, at the first byte or behind other bytes | `keras_lambda` |
| `gguf` | A GGUF model, of which the rule reads the metadata | `chat_template` |
| `keras` | The config of a `.keras` archive | `keras_lambda` |
| `keras-members` | The other members of a `.keras` archive, including the root `model.weights.npz` | `pickle_opcode` |
| `ggml` | A GGML model | None |

If the profile omits the rule for one of the file's formats, the run is
`indeterminate` (exit `2`). The `unexamined_component` shortfall names the unread
format. A finding on the file does not count as reading its other formats. A `.zip` or `.tar` archive that is also HDF5 counts as read when `pickle_opcode` and
`keras_lambda` both read it. If the profile omits either rule, the run is
`indeterminate`.

For files ending in `.zip`, `.tar`, `.package`, `.tgz`, `.tbz2`, `.tbz`, `.txz`,
`.tzst`, `.gz`, `.gzip`, `.z`, `.xz`, `.bz2`, `.lzma`, `.lz4`, `.zst` or `.zstd`,
`keras_lambda` searches for a Lambda layer if the file contains the HDF5 signature and
either the name `model_config` or a compressed HDF5 heap. `tf_keras` opens HDF5 files by
their bytes regardless of the file name.

## Example output with findings (`--format human`, the default)

```console
$ guardana scan ./some-model-repo
✖ [CRITICAL] guardana.supply_chain.pickle_opcode — Dangerous pickle opcode (arbitrary code on load)
    unpickling imports 1 non-allowlisted callable(s) (set b04a8341e816): os.system  (./some-model-repo)
▲ [MEDIUM] guardana.supply_chain.hallucinated_package — Import of unknown package (possible slopsquat lead)
    import 'torchutilz' isn't a known package or a declared dependency — declare it in requirements/pyproject, or verify it exists on PyPI  (./some-model-repo)

2 finding(s); 19 rule(s) run, 0 skipped. 3 component(s) observed.
```

`hallucinated_package` scans `import`/`from` statements in `.py` source
files via `ast.parse`; it also reads every `requirements*.txt` and
`pyproject.toml` in the scanned tree (`[project].dependencies`,
`[project].optional-dependencies`, `[tool.poetry].dependencies`). It does not
flag an import whose normalized name is declared there. It does not read
lockfiles, `setup.py`, `setup.cfg` or `Pipfile`.

`malicious_dependency` matches exact pins (`==`, `===` and lockfile versions)
against its advisories. It reads every `.txt`, `.in` and `.lock` file whole,
as well as `Pipfile`, `environment.yml`, `environment.yaml`, `conda.yml` and
`conda.yaml`. In a `.toml` or `.cfg` file it reads every value the file sets,
inline tables and commands such as `pip install` included, except the text
values of prose keys: `comment`, `comments`, `description`, `details`,
`explanation`, `help`, `hint`, `justification`, `long_description`,
`message`, `note`, `notes`, `rationale`, `reason`, `summary`, `text`, `title`
and `why`. A prose key is still read when its value is a table or a list, or
when a table on its path names a command, dependency, environment, extra,
feature, group, override, package, requirement, script or task, since an
extra or a task may carry such a name. Comments in those files are not read.
A `.toml` or `.cfg` file that does not parse is read whole. It also reads `setup.py` for install-time
network fetches.

`pickle_opcode` reports one finding per file. Its summary names every non-allowlisted
callable the file imports, sorted and each once, after a digest of that set
(`unpickling imports 2 non-allowlisted callable(s) (set 9a0cd5b778d9): builtins.eval,
os.system`). Its detail names the archive member each was found in
(`os.system in model.pt::archive/data.pkl`). For Python source shipped in a `torch.package`,
the finding names every record ending in lower-case `.py` below a directory holding
`.data/extern_modules`, matched in any case, whether or not a load names its module. It gives
the source's path below the innermost package root, as
`pkg/__init__.py (shipped Python source a torch.package load may run)`. A package saved as
`.package`, or under a name `pickle_opcode` reads as a model or an archive (`model.pt`,
`model.zip`, no suffix), is opened; one saved under any other name (`model.txt`) is not, although
`PackageImporter` opens it. A `.package` inside another zip or tar is a nested archive, a
coverage shortfall. In a zip read as a model, a `.data/extern_modules` record and a record
ending in `.py` are not read as pickle data: `PackageImporter` reads the one as module names and
imports the other as source, and TorchScript compiles its `code/*.py`. Such a record that starts
with an NPY header or a pickle `PROTO` opcode (protocol 2 or later) is still read; a protocol 0
or 1 pickle there starts as text does and is not. Zip entries ending in
`/`, regardless of attributes, and tar directory entries count as neither Python source nor
`.data/extern_modules`. Records still count when an Info-ZIP Unicode Path gives a name without
the trailing `/`, a zip name ends in `/.`, or a non-directory tar entry's name ends in `/`. In
a scanned directory
holding an unpacked package, each `.py` file gets its own `CRITICAL` finding. A `.py` file
inside a directory every scan skips is not read; archive members are unaffected. Name
comparisons drop `.` and empty steps (from leading or doubled separators), resolve `..`, treat
backslashes as separators and ignore case and Unicode normalization. Zip names are also read
from the directory entry as its UTF-8 flag says, from its Info-ZIP Unicode Path, and from
stored bytes as UTF-8 regardless of the flag, up to any NUL, both whole as `unzip` and `bsdtar`
write them on UTF-8 file systems and cut to 511 bytes as `torch` lists them. A zip or tar,
compressed or not, holding a package root and a symbolic link, or a symbolic link named `.data`
in any case, is reported unread: a `LOW` "Unscanned model file" finding and an
`unexamined_component` coverage shortfall name the archive; its summary names the first link.
Tar hard links count too. Unix mode identifies zip links. Unpacked package loads may follow
links beyond the root, and a link named `.data` may make a root. An archive holding a package
root and a non-ASCII name not marked as UTF-8 is reported unread the same way; its summary
names the first such member. In a tar, this covers header and GNU long names, and PAX `path`
names with `hdrcharset` `BINARY`. Unpacking tools decode these names by different code pages,
so source can land below the root. `torch`'s `PackageExporter` marks every name as UTF-8. The
run is `indeterminate` (exit `2`) unless another finding fails the run's policy. GNU `tar`,
busybox `tar`, `git archive`, `bsdtar` with `--format ustar` or `--format gnutar`, Python's
`tarfile` in USTAR or GNU format, Info-ZIP `zip` and macOS `ditto` store non-ASCII names
without marking them as UTF-8. `bsdtar` writing a tar in its default format or a zip in a
UTF-8 locale, Python's `tarfile` in its default PAX format and Python's `zipfile` mark such
names as UTF-8. Windows `tar.exe` writing a zip stores such names as OEM code-page bytes
without the UTF-8 flag. PowerShell `Compress-Archive` sets the flag. The
summary also names the call that applies a state no `numpy` or Python pickler writes:
`numpy.dtype.__setstate__` for forged dtype flags, byte order, item size or alignment,
an eight-item datetime or timedelta dtype state without its unit, or a layout with a field
or title at a negative offset or ending past the item size, a subarray wider than the item,
an item size that disagrees with the `V<n>` type string, object flags when the fields or
subarray hold no objects, or flags outside one byte;
`numpy.ndarray.__setstate__` for an object array given fewer items
than its shape has elements; and `<module>.<class>.__setstate__` for a `BUILD` applied to an
allowlisted class itself, such as `collections.Counter.__setstate__`, including one a
`torch` legacy persistent id carries (the item after `"module"`, or a tar-format id's
first item). It names
`numpy.ndarray.__new__` for an object dtype or a negative offset over a buffer. The dtype,
object-array item-count and buffer checks also cover what `_rebuild_from_type_v2` calls and
the state it applies, and the dtype and object-array checks the dtypes and arrays
a persistent id carries. A baseline fingerprint includes the
summary, so a file that imports a different callable is a new finding, even when the
listing is long enough to be cut by the evidence bound. Callables found in the members
read before a member that failed are still reported. A pickle that imports a callable
and then one whose name the scanner cannot resolve, or names one by an extension-registry
code, or that is cut by a read bound, is reported both ways: the finding for what was
found, and the file as unread. An extension code counts where a loader reads the bytes
as a pickle: from the first byte of a file or member named as one (`*.pkl`, `*.pt`,
`data.pkl`, an object array); in the four pickles that follow a first pickle returning the
legacy `torch.save` magic number; in a file or member named `.bin`, `.sav`, `.p`, `.model`
or `.dat`, or a file with no suffix (a member with no suffix is not read this way), when its
stream after the code reaches a clean `STOP`, calls what the code named, imports a callable
not on the allowlist under a dotted name, or applies state the rule cannot prove safe in a
stream that also imports a callable under a dotted name, allowlisted or not (if
the stream after the code first reaches a size or opcode bound, crosses the end of a frame
or hides an import's operands, the file or member is reported unread);
and wherever a pickle opens with a `PROTO` opcode of any protocol. It stays data in a
tensor storage beside a checkpoint's `data.pkl`, a numeric array, everything after those
four pickles in a file whose first pickle returns the magic number, whatever the file is
named, a
member named as no model, and after a complete pickle without a `PROTO` opcode.
Storage is still reported when it holds a pickle with a dotted-name import, a `PROTO` header with hidden operands or a read cut short, or an archive.
A member any zip reader shows as `data.pkl` is read as a pickle.

## Other formats

```bash
guardana scan . --format json    # machine-readable findings + summary
guardana scan . --format sarif   # SARIF 2.1.0, for GitHub code-scanning upload
guardana scan . --format junit   # JUnit XML, for CI test-result reporting
```

Every format says when a run is not a clean pass, each in its own vocabulary. A run that
stopped early, verified or measured nothing, missed coverage, had a suite decline,
could not run a check or left a check without a verdict prints no `✓` in the terminal, is
an `<error>` testcase in JUnit, and sets SARIF's `executionSuccessful` to `false` with one
`toolExecutionNotifications` entry per cause (`guardana.open_question.*`,
`guardana.check_error.*`, `guardana.coverage_shortfall.*`). A skipped rule counts only when
the policy fails on skips, and then no format renders the run clean either. Either way, a
rule skipped for missing coverage (`missing_capability`, `unsafe_mode`, `not_recorded`,
`not_offered`) stays visible: a SARIF `note` notification (`guardana.skipped.<reason>`) and
a JUnit testcase holding `<skipped>`, counted in the suite's `tests` and `skipped`. A scan's
summary line always states how many components it observed, zero included.

## Baselining existing findings

Turning on a blocking gate for an existing repository is usually all-or-nothing:
either you fix the whole backlog first, or you exclude a rule entirely and go
blind to new occurrences. A baseline is the middle path — accept *today's*
findings with a reason, while a genuinely new one still fails the build.

```bash
# 1. Snapshot the current findings into a baseline file.
guardana scan . --write-baseline guardana-baseline.yaml

# 2. Edit guardana-baseline.yaml: replace each placeholder 'reason' with why the
#    finding is acceptable, and commit the file.

# 3. From now on, scan against it. Baselined findings are reported as WAIVED and
#    do not fail the gate; a NEW finding (a different fingerprint) still does.
guardana scan . --baseline guardana-baseline.yaml
```

A waiver is matched by a **fingerprint** — a stable hash of the rule id, the
finding's file and its evidence summary — so it keeps waiving the same finding but
never a different one. Under `privacy.evidence_mode: metadata_only` the summary is
withheld behind a note that carries a short digest of the redacted summary, so two
findings of one rule in one file still get different fingerprints. Waived findings are never silently dropped: they appear in every format (a
`WAIVED` line in human output, a `waived` array in JSON, `suppressions` in SARIF),
so a reviewer can always see what was accepted and why. A malformed baseline file
is a hard error (exit 3), never a silent "waive nothing" or "waive everything".

`--write-baseline` writes nothing when the run is not entitled to a snapshot: the
gate's own open questions decide — nothing verified, a coverage shortfall, a declined
suite, anything the profile's `fail_on` refuses — and a check that did not run counts
whatever `fail_on_error` says, because a baseline reads its silence as an answer. The
command names what was left open and exits `2`, or `6`/`7` when the run was stopped,
as `scan` itself would.

## Exit codes

`scan` exits `1` (and CI treats the step as failed) when any finding's
severity is at or above the active profile's `fail_on.severity` **and**
either it has no verdict (a static check) or its verdict's `confidence` is
at or above `fail_on.min_confidence`. It exits `2` when the run is `indeterminate`: a
check could not run, a model file no rule read, or a path with no file to scan.
Otherwise it exits `0`. This is the same `gate()` policy logic `probe` uses — see
[`profiles.md`](profiles.md) and [`exit-codes.md`](exit-codes.md).

```bash
guardana scan .
status=$?
[ "$status" -eq 0 ] || echo "gate failed with exit $status, see the findings above"
exit "$status"
```

## Forwarding to a collector

```bash
guardana scan . --reporter server://https://collector.example.com
```

Findings are POSTed to the collector after being printed locally — by default
a collector that refuses or cannot be reached is a warning and changes no exit
code. A profile that sets [`delivery.required`](profiles.md#delivery) prints
an unacknowledged delivery as an `error:` line, and a final `0`, `1` or `2`
becomes `8` (see [`exit-codes.md`](exit-codes.md)). See
[`architecture.md`](architecture.md#the-coreserver-boundary).

## Saving a run for comparison

`--output <path>` writes the report to a file instead of stdout. With
`--format json` that file is a versioned document `guardana diff` reads back, so
you can ask whether the next run is worse than this one — see
[`usage-diff.md`](usage-diff.md).

```bash
guardana scan .  --format json --output run.json
```

Prefer it to a shell redirect: PowerShell redirects write UTF-16, and the reader
on the other end cannot parse that.

If `--output` or its `<stem>.exchanges.jsonl` is a file the scan read, the command exits
`3` after scanning and writes nothing, with these exceptions. The scan recognises each
exception by content, never by name. It replaces an earlier saved run when you repeat
`guardana scan . --format json --output run.json` and exchanges that an adjacent saved
run (`<stem>.json` or `<stem>`) records by digest. A recording named
`customer.exchanges.jsonl` that no saved run records is refused like any other scanned
file.

The scan also replaces an earlier SARIF or JUnit report if its content still matches the
digest it carries. Run `guardana scan . --format sarif --output r.sarif` again and the
command returns the exit code of its own verdict. The scan reads the earlier report like
any other file, and a finding in it counts.

The scan refuses to replace a report whose digest does not match, a SARIF or JUnit
report from Guardana `1.8.1` or earlier, which carries no digest, or a text report
(`--format human`). Remove it before scanning again or write the report outside the
scanned directory. For `r.sarif`, the error reads
`error: --output r.sarif would replace r.sarif, which this scan read — if an earlier scan wrote it, remove it before scanning again; otherwise choose another --output`.

**`--format json` is not optional here.** `--output` on its own writes whatever
`--format` says, and that defaults to human text — a file named like a saved run
that `guardana diff` refuses. Saving any other format warns at the
moment it is written, rather than leaving the mismatch to be discovered on the next
run when comparing with `guardana diff`.
