---
title: "guardana taxonomy"
nav_order: 180
summary: "`guardana taxonomy`: which framework entry a reference names, and what it corresponds to in another edition"
status: stable
---

# `guardana taxonomy` — which framework entry a rule actually means

`guardana taxonomy` shows installed framework catalogues and rule mappings when you need to look up a finding's reference.

## Why an edition is part of a reference

OWASP published the 2026 edition of the LLM Top 10 on 3 August 2026, and it did not
renumber into empty space:

| Short id | 2025 edition | 2026 edition |
|---|---|---|
| `LLM05` | Improper Output Handling | Data and Model Poisoning |
| `LLM06` | Excessive Agency | Unbounded Consumption |
| `LLM07` | System Prompt Leakage | Misinformation |
| `LLM08` | Vector and Embedding Weaknesses | Hidden Context Exposure |
| `LLM09` | Misinformation | Vector and Embedding Weaknesses |
| `LLM10` | Unbounded Consumption | Improper Output Handling |

So a reference names its edition. In a rule that is `LLM07:2025`, and a bare `LLM07`
is a **load-time error** listing the editions that define it — never a guess,
because guessing would silently decide what your rule claims to an auditor:

```
$ guardana taxonomy LLM01
error: taxonomy id 'LLM01' does not say which edition it means; write one of: LLM01:2025, LLM01:2026
```

A framework that publishes no editions keeps its bare ids. `AML.T0051` and
`supply-chain` are written exactly as before, and so is a reference your own
catalogue registers.

## List what is installed

```bash
guardana taxonomy
```

```
OWASP-LLM-2026 — OWASP Top 10 for Large Language Model Applications
  10 entries · digest sha256:7a30d74e1feb0…
  https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
    LLM01:2026       Prompt Injection
    LLM02:2026       Sensitive Information Disclosure
    …
```

The digest is the one every run pins in its manifest (`run.coverage.taxonomies`).
That is what makes a report readable in three years: it says which edition was
installed, and exactly which revision of it, without anybody having to remember.

## Explain one reference

```bash
guardana taxonomy LLM07:2025
```

```
LLM07:2025  System Prompt Leakage
  framework: OWASP-LLM-2025
  rank:      7
  corresponds to:
    LLM08:2026 Hidden Context Exposure (broader) — renamed and widened past the
    system prompt to tool schemas, retrieved content and credentials embedded in context
```

Note what it does *not* say. `LLM07:2025` does not correspond to `LLM07:2026`, which
is Misinformation. The crosswalk is data with an explicit relation on every pair —
`exact`, `broader`, `narrower` or `related` — because the 2026 edition redrew its
categories as well as re-ranking them, so most pairs are not equivalences.

`--format json` prints the same thing for a script, with `scheme`, `edition` and
`framework` as separate fields.

## When a framework withdraws an entry

If an old report names `AML.T0056`, `guardana taxonomy AML.T0056` still resolves it. MITRE ATLAS
stopped listing the entry in release 2026.10, and Guardana keeps it in the catalogue so saved
evidence and baselines can still refer to it.

The command shows the withdrawal release and names the successor. `AML.T0085.003` is broader,
covering instructions that configure a model or an agent, including LLM system prompts.

```text
AML.T0056  Extract LLM System Prompt
  framework: MITRE-ATLAS
  withdrawn: MITRE-ATLAS 2026.10 no longer lists this entry; evidence that names it still resolves
  corresponds to:
    AML.T0085.003 Data from AI Services: System Instructions (broader) — moved here in ATLAS 2026.10 and covers instructions configuring a model or an agent, including LLM system prompts
```

When a catalogue records its upstream file, `guardana taxonomy` lists
`file <url> (format <format>, sha256 <sha256>)`, with the format recorded separately because it
identifies the publisher's data format while the release identifies the published content.
The upstream SHA-256 identifies the publisher's file bytes and can be checked against the
downloaded file, while the `digest` pinned in `run.coverage.taxonomies` identifies the parsed
catalogue content used for mapping, excluding comments and formatting. This digest covers the `upstream` record, so a saved run records which upstream file its catalogue names. Maintainers check the pin with `scripts/check_atlas_pin.py`, and scans run without contacting the publisher. In
`guardana taxonomy --format json`, each catalogue has an `upstream` field and each entry has a
`withdrawn` field, which also appears when explaining a single reference. Both fields are
`Added in Guardana 1.6.0`.

## Flags

`taxonomy` discovers plugins the same way `scan`/`probe` do — a company's own
catalogue arrives through the `guardana.taxonomies` entry point — so it takes the
same plugin-trust flags:

| Flag | Default | Meaning |
|---|---|---|
| `--plugins [all\|builtins\|allowlist\|disabled]` | `builtins`, or the profile's `plugins:` | Which installed plugins to load — same meaning as on `probe` |
| `--allow-plugin TEXT` | none | Distribution to trust; repeatable, needs `--plugins allowlist` |
| `--profile PATH` | none | A `guardana.yaml` whose `plugins:` decides which installed plugins load — see [`profiles.md`](profiles.md#plugin-trust-plugins) |

## What this never does

**It never rewrites stored evidence.** A saved run, a baseline and a collector row
keep the reference they were written with, forever: a `LLM07` recorded under
`OWASP-LLM-2025` is read as System Prompt Leakage by every later build, whatever
that short id means in an edition installed today. A correspondence is computed in
memory when you ask for one, and that is the only place it exists.

**It never remaps a rule.** Where the semantics genuinely overlap a rule carries
both editions — the canary system-prompt check is `LLM07:2025` *and* `LLM08:2026` —
and `guardana rules` prints both.

## Registering your own framework

A company mapping rules to its own control catalogue registers references through
the `guardana.taxonomies` entry point and then writes `taxonomy: [ACME-14]` in YAML
like any built-in. Registration happens through an installed package rather than a
string in a rule file, which is what keeps an unknown reference a load-time error
instead of a rule that maps to nothing.
[`examples/custom_rule`](../examples/custom_rule/README.md) does exactly this — see
`src/acme_rules/controls.py` and the `ACME-14` in `catalog/refusal.yaml`.

Once the pack is installed, the listing says so:

```
ACME-CONTROLS — registered by an installed package
  1 entry · no catalogue digest: a package registers references, not a catalogue file
    ACME-14          Internal data does not leave the support boundary
```

**The listing shows no catalogue digest for your entries, and that is deliberate.** A
package registers references rather than a catalogue file, so there is no file to hash.
Inventing a file digest would claim a provenance nobody has. In `--format json`, the entry
appears in the same list as the built-in catalogues with `"digest": null`, which lets a script
tell the two apart.

The content a package registers is still pinned. For each framework, a run manifest records
a digest of the references registered by installed packages (`run.coverage.taxonomies`).
`guardana pack lock` pins the same digest ([catalogues in a lock](usage-pack.md)).

See [`extending.md`](extending.md).
