---
title: "The collector"
nav_order: 300
summary: "the optional collector: what a run verified and where, organizations and projects, persistence, migrations, health and readiness"
status: beta
---

# The collector — tenants, persistence, migrations, and what a database does not fix

The collector (`guardana-server`) aggregates findings from many agents. It is
**optional in every direction**: the engine never imports it, no feature needs it,
and nothing is sent anywhere unless a run is given `--reporter`.

> **Maturity: beta.** It keeps what it is given, **requires an API key** for every
> route that carries a finding, isolates one **project** from another, and records
> what each run verified and where — with an optional **environment pin** that
> makes a credential reach exactly one environment in both directions. Findings carry a **lifecycle** and waivers
> that expire, every state change is **audited**, and **retention** is a policy an
> operator applies. Still ahead of it: RBAC and human identities.

## Standing one up: three commands

```bash
pip install "guardana-server[serve]"                    # the collector and the ASGI server serve needs
export GUARDANA_DATABASE_URL=postgresql://guardana:secret@db:5432/guardana
guardana-collector migrate
guardana-collector bootstrap --org acme --project web   # prints the key, once
guardana-collector serve                                # http://127.0.0.1:8000
```

`bootstrap` creates the organization, the project and the first key together,
because a security boundary that adds four commands to the first run is a boundary
that makes a tool nobody starts. The granular commands below exist for the second
team, not for the first one.

`bootstrap` takes `--key-name TEXT` (default `first-key`): what to call the first
key. It also takes `--scope [ingest|read]` (default `ingest` only): repeatable,
exactly like `key create`.

`serve` binds **loopback** unless told otherwise: `--host 0.0.0.0` is a decision,
so it is one you type. It needs an ASGI server, which is an extra
(`pip install "guardana-server[serve]"`) rather than a dependency — a deployment
already running gunicorn or hypercorn should not be made to carry a second one,
and any of them can run the app directly:

```bash
gunicorn -k uvicorn.workers.UvicornWorker 'guardana.server:create_app()'
uvicorn 'guardana.server:create_app' --factory        # what serve does for you
```

Or as a container, where the same three commands are three `docker run`s:

```bash
docker run --rm -e GUARDANA_DATABASE_URL="$GUARDANA_DATABASE_URL" \
  ghcr.io/guardana/guardana-collector:1.8 migrate
docker run --rm -e GUARDANA_DATABASE_URL="$GUARDANA_DATABASE_URL" \
  ghcr.io/guardana/guardana-collector:1.8 bootstrap --org acme --project web
docker run -d -p 8000:8000 -e GUARDANA_DATABASE_URL="$GUARDANA_DATABASE_URL" \
  ghcr.io/guardana/guardana-collector:1.8
```

The image's default command is `serve --host 0.0.0.0 --port 8000`, and it does
**not** migrate on start — see
[`deploy/docker/README.md`](../deploy/docker/README.md) for why, and for the
health and readiness endpoints an orchestrator should use.

Then point a run at it:

```bash
export GUARDANA_COLLECTOR_TOKEN=gdn_…
guardana scan . --reporter server://https://collector.example.com
```

## What a run says it verified

```bash
guardana scan . --ai-system support-agent --environment production
guardana probe … --ai-system support-agent --environment staging --deployment-id 2026-08-05.3
```

or, for a pipeline that would otherwise repeat itself on every step:

```bash
export GUARDANA_AI_SYSTEM=support-agent
export GUARDANA_ENVIRONMENT=production      # a flag still wins over the variable
```

Without this a project's history is one undifferentiated stream, and "did
production get worse since Tuesday" has no answer in it.

**The commit is read from whatever CI this is** — `GITHUB_SHA`, `CI_COMMIT_SHA`,
`GIT_COMMIT`, `BUILD_SOURCEVERSION` — because the answer that matters is the one
nobody had to remember to pass. **The environment and the AI system are never
guessed.** A branch is not an environment and a repository is not an AI system: a
monorepo has several systems, and one repository deployed twice is one system in
two environments. A guessed value is one a team would build a dashboard on.

Nothing is created in advance. The collector records the names a run used, and

```bash
guardana-collector system list [--project acme/web]
guardana-collector environment list [--project acme/web]
guardana-collector deployment list [--ai-system support-agent]
```

read them back. Requiring an administrator to register a system first would put a
human step between a pipeline and its first report, and a pipeline that fails on a
missing prerequisite gets commented out rather than fixed. The cost is that a typo
creates a second system — and the listing is what makes that mistake visible
rather than silent. Correct it by running the pipeline with the right name; the
wrong one stays as the empty system it is.

`Production`, `production ` and `production` are one environment: names are folded
and stripped at the door, so grouping does not depend on who typed what.

## Pinning a key to one environment

```bash
guardana-collector key create --project acme/web --name prod-ci --environment production
```

A pinned key **writes and reads only that environment**. A run declaring a
different one is refused with `403` — never "prefer the more specific one", never a
silent relabel. A run declaring *nothing* is stored under the pin, because the
credential asserted the environment and the run did not contradict it; storing it
unlabelled would let a pinned key write evidence into a place it cannot itself
read.

Read *and* write, not write alone: a pin that bounded writes while letting the same
key read every environment would be a half-boundary that reads as a whole one.

It is **optional**, and that is the trade. One pipeline legitimately deploys to
dev, staging and production, and sourcing the environment from the key would mean
three credentials per project for every team — while the blast radius is already
bounded, because the key names the project. Pin the credential that must not be
able to write production evidence; leave the rest unpinned.

An unpinned key sees the whole project, labelled runs and unlabelled ones alike. A
*pinned* key does not see unlabelled runs: they belong to the project and to no
environment, and folding them into every one would let a laptop run appear as
production evidence.

## Reading back what the collector holds

```bash
guardana-collector run list [--project acme/web] [--environment production]
guardana-collector finding list [--project acme/web] [--environment production]
```

`run list` is the time axis: when a run arrived, which system and environment it
was about, its **gate**, and where it came from. The gate is the fact a collector
without it cannot supply — findings alone cannot tell a failing run from one whose
findings a baseline waived. A run whose agent did not say prints `unknown`, never
blank and never `pass`.

`finding list` groups every sighting by the identity the engine computes — the rule
and where it was found, never the evaluator's rationale, which moves on every
re-run — and shows how many runs saw it, first and last. `--environment E` lists only
findings seen in E, filters before the limit, and counts runs within E. That is the "has this been
there since Tuesday, or is it new" question.

**Runs, not sightings.** One run's rule can report the same identity several times
— `malicious_dependency` names three bad packages in a single `requirements.txt`,
and the identity is the rule plus the path — so counting rows would answer "how
often was this printed" while the column claims to answer the other question. A
finding a single scan reported three times reads `1 runs`.

**A retried job is stored once.** A retry with the same run id in the same project and
environment whose content matches the stored run is accepted with `200`,
`"duplicate": true` and `"compared": true`: a retry is not a failure and must not turn a
pipeline red, and counting it twice would make a regression answer from a duplicate.
A retry whose content differs is refused with `409`, with the detail naming the run,
and nothing is stored. Content is compared as stored: after redaction and environment
labelling. A run stored before the collector kept content digests (migration `0009`)
cannot be compared: its retry is accepted as a duplicate with `"compared": false`.
The CLI warns, naming the run, and the submission counts as delivered.
An agent older than 0.9 sends no run id, identifies nothing, and is stored every time —
which is honest, not clever.

## Triage: what somebody decided about a finding

A finding is an entity, not just a pile of sightings. It carries a status, an
owner, and — when a team accepts the risk — a waiver with a name, a reason and a
date it lapses.

```bash
guardana-collector finding list --project acme/web [--status open]
guardana-collector finding status 1854bc20 --project acme/web --status acknowledged --owner alice
guardana-collector finding waive  1854bc20 --project acme/web \
  --approver alice --reason "vendor fix due in September" --expires 2026-09-30
```

Identities are `sha256:…`, so every command takes a **unique, non-empty hexadecimal
prefix**, optionally beginning with `sha256:`, and matches it literally. A prefix of any
other form is refused with exit `3`.
An ambiguous one is refused with the candidates listed and nothing is changed:
acting on the wrong finding is worse than being asked to type four more
characters.

| Status | Means |
|---|---|
| `open` | seen; nobody has said anything, or a waiver lapsed |
| `acknowledged` | a human has read it |
| `in_progress` | somebody is fixing it |
| `resolved` | believed fixed |
| `false_positive` | the rule is wrong here |
| `accepted_risk` | waived, with an approver, a reason and a date |

**A `resolved` finding reopens when it is seen again.** This is the transition
the whole model exists for: a fix that did not hold must not stay green because
somebody once ticked a box. A `false_positive` stays one — the identity *is* the
rule plus the location, so it really is the same judgement — and an
`accepted_risk` stays accepted until its date.

**A waiver expires, and the expiry is applied when you read it.** The collector
runs no scheduler, so nothing has to happen for a lapsed waiver to stop waiving:
the finding lists as `open` again and says which waiver ran out. Backdating is
allowed and announced, because recording a decision that has already run out is a
legitimate thing to do and a surprise is not.

### This is not `guardana baseline`, and does not replace it

|  | `guardana baseline` | collector waiver |
|---|---|---|
| Changes the build's exit code | **yes** | **no** |
| Lives | next to the code, in git | in the collector, shared by the team |
| Answers | "should this pipeline fail today" | "did anybody decide anything about this" |

The collector never tells an agent what to do. A gate that relies on a server to decide
whether to fail fails open when the network fails. To stop a build from failing, use
`guardana baseline` ([usage-baseline.md](usage-baseline.md)). The collector does not export
its waivers as a baseline file.

## The audit log

```bash
guardana-collector audit list [--project acme/web] [--limit 50]
```

State changes only: keys created and revoked, tenants created and renamed,
findings triaged, schema migrated and rolled back, anything deleted. Reads are not
recorded — a log that grows with every dashboard refresh is a log nobody reads.

**Every row says what kind of actor it was, and the difference matters:**

| Kind | Example | Worth |
|---|---|---|
| `key` | `key:prod-ci (id 4)` | **verified** — the credential was presented and matched |
| `cli` | `cli:alice@ops-1` | **asserted** — an operator with database access said so |

A CLI actor is the operating-system user, taken from the environment rather than typed.
`--actor` overrides it for a shared operations account. This is not authentication: anybody
who can reach the database can write any name. The log still records the actor because a log
usually answers what happened, roughly when, and by which route. Labelling this assertion as
proof would be the same false green the tool refuses in a verdict. The
collector has no user accounts or role-based access control, so the log records no verified
person.

- **The audit log is not tamper-evident.** It has no per-row signature or hash chain. Anyone with database write access can edit or delete rows. It records actions; it does not prove them.

`api_keys.created_by` is filled by the same actor, and a stored submission now
records **which key wrote it**.

One event can never be recorded: rolling back the migration that created the log
removes the log. The command says so on stderr rather than failing after the fact.

## Retention: keeping less, on purpose

```bash
guardana-collector retention set   --project acme/web --keep-days 90
guardana-collector retention show  --project acme/web
guardana-collector retention apply --project acme/web --dry-run
guardana-collector retention apply --project acme/web
```

Per **project**, because the tenant is the project everywhere else here and a
policy at a different granularity is one that eventually deletes somebody else's
evidence. A project nobody has told keeps everything, and `apply` **refuses**
without a policy rather than falling back to a default — deleting on a default is
a collector that removes evidence because nobody said not to.

**Applying is a command, never a background job.** There is no scheduler in the
collector, so "what deleted my evidence" is answerable from the audit log rather
than from source. Run it yourself, or from a cron you wrote.

`apply` reports and audits the submissions it actually deletes, so concurrent
passes never claim the same rows. `--dry-run` reports how many would go at that moment.
A read overlapping a retention pass returns each submission with its findings
as they stood when the read began, never emptied halfway through.

Two things retention deliberately does not touch:

- **The audit log.** A log pruned by the policy it describes cannot answer
  questions about the pruning.
- **Triage.** A tracked finding outlives its occurrences: its status and waiver
  stay, and the sighting count falls to zero. Otherwise a finding that reappears
  after a prune arrives as new and somebody re-decides what they already decided.

## Deleting a project, an organization, or a typo

```bash
guardana-collector project delete --project acme/web --yes
guardana-collector org delete --slug acme --yes
guardana-collector system merge --project acme/web --from suport-agent --into support-agent
```

`--yes` is required on both deletions, and deleting an organization **refuses
while it still holds projects**: cascading two levels of tenancy from one word is
exactly the command somebody runs at three in the morning in a shell they thought
was pointed elsewhere. Delete the projects first, one at a time.

The record of a deletion is filed under the *organization*, because audit events
cascade from a project — an event about a deleted project, filed under that
project, would be deleted by the deletion it describes.

`system merge` is the one operation here that edits the past rather than removing
it. It exists because the alternative is a permanent second AI system created by
one keystroke, which is what makes people stop trusting an inventory.

## Organizations and projects

**The tenant is the project.** An organization is what a project belongs to and
what gets named; isolation runs along the project, because that is the line a team
draws for itself — `web` and `api` are not the same body of evidence even when one
department pays for both.

```bash
guardana-collector org create --slug acme --name "Acme Inc"
guardana-collector org list                             # marks the adopted one
guardana-collector org rename --slug adopted --to acme
guardana-collector project create --org acme --slug web --name "Web app"
guardana-collector project list [--org acme]
guardana-collector project rename --project acme/web --to api
```

**The project comes from the key, never from the envelope.** If the envelope named
it, the runner would declare where it writes — and a credential that does not
bound the write is not a boundary at all. Adding key-scoped projects required no
envelope change or engine change: an agent and a collector upgrade independently,
and no fleet has to move in step with a collector. The cost is real and accepted:
a team with ten projects needs ten keys in CI.

**Deleting an organization or a project is its own command**
([below](#deleting-a-project-an-organization-or-a-typo)), and the foreign keys are
`on delete restrict`, so nothing cascades by accident.

**Renaming is safe.** A key hangs off a project's identity, not its name, so
`project rename` does not invalidate anything.

### What migration `0003` did to a collector that already had data

It **adopted** it rather than refusing to run. Refusing is the most faithful to "a
decision, never a default", but it stops an upgrade half-way, and that is exactly
the pressure that produces workarounds.

Every pre-tenancy submission and every pre-tenancy key landed in one organization
called `adopted` — named for what happened, because a thing called `default` is a
thing nobody chose. Three conditions make that honest rather than convenient:

- it is created **only when there is something to adopt**, so a fresh install gets
  no tenant it never asked for;
- **old keys keep working**, because adoption must not be a silent invalidation of
  a fleet of credentials;
- **it can be renamed**, because a name a migration invented must not be permanent.

`org list` marks it and says where it came from, so an administrator who upgraded
without reading a changelog still finds out where their history went.

**Rolling `0003` back refuses when two tenants would be merged.** Dropping the
tenant column on a database serving two teams folds their evidence into one
undifferentiated pile, so the down migration counts the tenants across the
submissions *and* the keys first and raises rather than doing it.

## What the collector refuses and redacts on ingest

`POST /findings` redacts recognisable secrets with engine patterns and `[redacted:<label>:<12 hex digits>]`; a value reaching past a recognised key becomes one placeholder with it; placeholders the engine writes remain unchanged. Redacted fields: `source`; every finding and unverified result's title, target reference, evidence summary/detail and verdict rationale; every error's source, stage and reason; the missing items of every skipped rule. Ids, identity, rule ids, taxonomy, evaluator ids, run summary and declared deployment fields remain as sent (deployment fields are operator declarations; see the privacy guide).

Post-redaction overflow (4,096 characters: `source`/error sources; 65,536: other text fields) returns `422`; nothing is stored. A v8 envelope without `findings`, `unverified`, `errors` or `summary` returns `422`, naming the missing field. `summary` must be a non-null object containing `rules_run`, `rules_executed`, `rules_skipped`, `max_severity`, `unverified` and `errors`. A null summary returns `422` at `summary`. A missing summary field returns `422` at `summary.<field>` with "Field required". An explicit `null` for `max_severity` is valid. The collector stores nothing when it rejects the envelope.

Across accepted envelope versions, published-schema violations return `422`, one error entry (`loc`, `msg`, `input`) per value: severity outside exact-case `INFO`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`; verdict outcome outside `pass`/`fail`/`inconclusive`; confidence outside [0,1] or nonfinite; negative counts; negative/infinite wall time; gate outside `pass`/`fail`/`indeterminate`; evidence mode outside `metadata_only`/`redacted`/`full`; a skip reason outside `missing_capability`/`unsafe_mode`/`not_applicable`/`not_recorded`/`not_offered`; an identity that is present but not `sha256:` followed by 64 lower-case hex digits. Permitted `null` remains accepted.

Data stored earlier reads back unchanged, including any secret it holds; redaction applies to new submissions. The dashboard never ranks an unknown severity as the worst.

## Limits: how much one caller may send, and how often

| Variable | Default | What it bounds |
|---|---|---|
| `GUARDANA_MAX_BODY_BYTES` | `8388608` (8 MiB) | one request body; over it answers `413` |
| `GUARDANA_RATE_LIMIT_PER_MINUTE` | `120` | requests per caller per rolling minute; over it answers `429` with `Retry-After` |

`0` turns a limit off and is something somebody types. A value that is not a
number is refused **at start-up** rather than treated as "no limit": a typo must
not silently remove a control.

The size check counts bytes off the wire rather than trusting `Content-Length` — a
header is a claim, and a chunked request need not make one. Liveness and readiness
are never rate limited: a readiness probe answered `429` is a rolling deploy that
stalls, which is a self-inflicted outage caused by a control meant to prevent one.

**The rate limiter lives in the process.** A deployment running four workers has
four times the limit, and there is no shared counter. That is stated rather than
implied, because a limit somebody believes is global and is not is worse than one
they know to put a reverse proxy in front of. For a real global limit, rate-limit
at the proxy that already terminates your TLS.

A credential is charged on its own only after the collector has accepted it; every
other request — no key, a rejected key, a key no route checked — is charged to the
peer address. One noisy agent cannot spend a whole fleet's allowance, and a client
inventing a new token per request cannot buy a fresh one. Key acceptance and
usage are separate: a route that checks no key, such as `/healthz` or `/readyz`,
leaves its count unchanged. A key refused by one route and accepted again resumes
its existing minute. The limiter tracks at
most 10,000 callers per process. A key is counted once regardless of the case or surrounding spaces in its `Bearer` scheme; an Authorization header with a scheme other than `Bearer` is charged to the peer address.

## Choosing where submissions go

There is no default, on purpose. A store nobody chose is a store somebody
deploys, and the ephemeral one loses everything on restart.

```bash
# Durable. What a team should run.
export GUARDANA_DATABASE_URL=postgresql://guardana:secret@db:5432/guardana

# Ephemeral, and you had to say so. For evaluating Guardana on a laptop.
export GUARDANA_STORAGE=memory
```

With neither set, the collector refuses to start and says which to set. This is
the same rule as "no default credentials", one layer down: the unsafe
configuration must not be the one you get by not deciding.

## API keys

Every route that carries a finding needs one. Keys live in the database, so a
collector with no database cannot authenticate anybody — and refuses to be built
rather than serving openly.

```bash
guardana-collector key create --project acme/web --name github-actions   # ingest only
guardana-collector key create --project acme/web --name dashboard --scope read
guardana-collector key create --project acme/web --name ci --expires-in-days 90
guardana-collector key list [--project acme/web]              # prefixes, never secrets
guardana-collector key revoke <prefix>
```

**`--project` is required, and this command does not guess** even when exactly one
project exists. Issuing a credential against a tenant nobody named has the same
shape as a default credential, and `bootstrap` already covers the case where there
is only one. `--expires-in-days` must be at least `1`; a smaller value exits `3` and
stores nothing. `key list` shows each key as `active`, `expired` or `revoked`, with
its expiry.

```bash
export GUARDANA_COLLECTOR_TOKEN=gdn_…                                # never a flag: see below
guardana scan . --reporter server://https://collector.example.com
curl -H "Authorization: Bearer gdn_…" https://collector.example.com/findings
```

**Two scopes, not one.** `ingest` writes runs; `read` browses them. A CI job needs
to write and never to browse, and a single scope covering both would make every
pipeline credential a full read of every finding the organisation has recorded.
`key create` therefore defaults to `ingest` alone.

**The agent reads its key from `GUARDANA_COLLECTOR_TOKEN`**, not from a flag. A
credential on a command line lands in shell history, in `ps`, and in the echoed
command of most CI logs — the same reason `probe` takes `--api-key-env` rather
than `--api-key`. A collector that rejects a submission says so as a warning
naming the status, because a whole fleet quietly failing to report while a
dashboard shows stale data as current is the failure that matters. What the
collector says back, and why it could not be reached, is printed with that key
withheld, recognisable secrets redacted and control characters dropped, so a
collector that echoes the `Authorization` header cannot put the key in a CI log or
rewrite the terminal.

**`--reporter` takes the collector's URL, not a route.** The reporter appends the
ingest path itself, so `server://https://collector.example.com` is the whole thing
a pipeline needs to know. A URL that already carries a path is left alone, for a
deployment behind a reverse proxy that maps one.

**The URL keeps its own scheme**, `http://` or `https://` — `server://` says
"send this to a collector" and does not decide how. A bare `host:port` is
refused before the run starts, with a `3` and a message naming both forms,
because guessing would mean either sending evidence over plaintext to a remote
host or breaking every local evaluation, and neither is a guess worth making on
somebody's behalf.

**Shown once.** There is no command and no endpoint that returns a key after it is
created — a credential a system can re-read is a credential that leaks through
every path that reads it. Only a digest is stored: a stolen backup of a collector
database must not also be a set of working credentials for the thing that produced
its contents.

**Absence is refusal.** A fresh collector has no keys and accepts nothing. That is
the behaviour, not an oversight: a system reading "no credentials configured" as
"no credentials required" is the shape of every default-admin incident there has
ever been. `key list` says so plainly on an empty collector.

Every failure — unknown key, malformed key, revoked, expired — answers with the
same `401` and the same sentence. Saying which one would turn the endpoint into a
way to enumerate valid prefixes. A key that *is* valid and lacks the scope gets
`403` instead, because that is a different fact and a pipeline retrying its
credentials forever is not the right outcome.

### The dashboard signs in with a read key

`GUARDANA_DASHBOARD=1` mounts a read-only page. It used to refuse to mount on a
collector that requires keys — correctly, because a browser has nowhere to put a
bearer token and every panel would have loaded empty. Now the browser signs in:

```bash
guardana-collector key create --project acme/web --name panel --scope read
# then open the collector and paste the key once
```

The key is stored in an `HttpOnly`, `SameSite=Strict` cookie that the page itself cannot read.
`key revoke` ends the session, and the session also ends when the key expires. There are no
user accounts: the key is the page's only identity.

**The cookie holds the read-scoped API key itself.** Stealing it gives read access until the key is revoked or expires. It is marked `Secure` only when the request reaches the collector as `https`, directly or through a trusted `X-Forwarded-Proto`; over plain http the key travels in clear. It is a browser-session cookie with no remember-me, refresh or idle timeout. Bound its lifetime with `--expires-in-days` on the panel key.

**The cookie authenticates reads and nothing else.** Ingest takes a bearer header
only, so a page on another origin cannot make a signed-in browser submit findings.
That is enforced in the guard rather than left to `SameSite`, because a control
that rests on one browser flag fails the day somebody adds an exception for a
proxy.

A signed-in browser sees exactly what the key sees: one project, and one
environment when the key is pinned to one. It cannot reach further than a `curl`
with the same key.

The panel's `/stats` aggregates the newest 1,000 submissions of that project, not
its whole history, so a refresh costs the same on a collector that has held a
project for years. The response says which: `window.limit` is the bound, and
`window.complete` is `false` when older submissions exist that the totals leave
out. `guardana-collector run list --limit N` still lists the older runs.

The list of sources with only older submissions and its completeness flag are
`window.sources_outside` and `window.sources_outside_complete`
(`Added in Guardana 1.7.0`). The list is sorted by name and is empty when
`window.complete` is `true`. A source that has never submitted appears in neither
`by_source` nor `window.sources_outside`. The flag is `false` when the collector
stops at its limit of checking the first 1,000 source names in name order, so the
list may omit some sources. The list names only sources the same key can already
read: the key's project and, for a pinned key, only its environment. An unpinned
key's list covers every environment in the project, including runs that declared
none.

`/stats` also counts what runs did not check. `totals.skipped` counts rules skipped
for any reason except `not_applicable`. A bare rule id from an agent older than skip
reasons also counts because it gives no reason. A run that names no rule it ran or
skipped adds nothing to `totals.skipped`; it is counted in
`totals.coverage_not_recorded`. It was sent without a `summary`, or its profile left no
rule to run. `by_gate` counts submissions per
recorded gate, using `not_recorded` when a run sent none. Each `by_source` row carries
its `skipped` and `coverage_not_recorded` counts and its newest run's `gate` (`null`
when that run sent none). The page gives skipped checks and indeterminate gates their
own tiles, says how many runs named no rule, and lists each beside the
findings. A run with a skipped check, no named rule or an undecided gate therefore
never reads as "No findings".

`GET /stats` responds only while the dashboard is mounted, to a read key or a signed-in
browser:

```bash
curl -s -H "Authorization: Bearer $READ_KEY" https://collector.example.com/stats
```

| Key | What it holds |
|---|---|
| `window` | `{limit, complete}`: the bound, `1000`, and whether every submission fitted inside it |
| `totals` | `{submissions, sources, findings, unverified, errors, skipped, coverage_not_recorded}` over the window. `submissions` counts submissions and `sources` distinct sources; `findings`, `unverified` and `errors` count entries; `skipped` counts skipped rules whose reason is not `not_applicable`; `coverage_not_recorded` counts runs that named no rule they ran or skipped (`Added in Guardana 1.8.0`) |
| `by_severity` | findings per severity name |
| `by_gate` | submissions per recorded gate, with `not_recorded` for a run that sent none |
| `by_source` | one row per source, most findings first: `{source, findings, unverified, errors, skipped, coverage_not_recorded, gate, worst_severity, last_seen}`; `gate` is the newest run's |
| `by_rule` | the 10 rules with the most findings, as `{rule_id, count}` |
| `series` | up to 24 equal time buckets across the window, each `{t, findings, unverified, errors}`; empty when nothing is stored |

`last_seen` and `t` are Unix times in seconds, taken when the collector received a submission;
a bucket's `t` is its start time.

### A database outage is not a rejected key

If the collector cannot reach its database while checking a key, it answers `503`,
not `401`. A fleet told its credentials were rejected goes and rotates credentials
that were fine — and the agent-side warning talks about matching schema versions,
which is advice about the wrong thing entirely. Nothing is leaked by the
distinction: `/readyz` already tells any caller whether the database is reachable.

### Running without any of it

`GUARDANA_ALLOW_UNAUTHENTICATED=1` (or `allow_unauthenticated=True` when building
the app in code) accepts a collector anyone who can reach the port can read and
write. It exists for evaluating Guardana on a laptop, and it has to be typed:
combined with choosing the ephemeral store, that is two explicit switches for the
toy configuration and none for the real one.

## The HTTP API

The optional collector stores and serves results submitted by Guardana runs. It starts no scan, probe or other job. Runs execute where Guardana runs (the CLI, CI, the Python API), and the CLI submits them with `--reporter server://<collector URL>`.

`/openapi.json` lists routes, key permissions and refusals: `401` for a missing or unaccepted key, `403` for insufficient permission, `409` when `POST /findings` names a run already stored, in that project and environment, with different content, and `503` when the database cannot be reached to check the key.

The collector serves no interactive API viewer because FastAPI's default viewers load scripts, styles and fonts from third-party hosts. `/docs`, `/redoc` and `/docs/oauth2-redirect` return `404`. To browse the API, download the document (`curl --fail --show-error "$COLLECTOR_URL/openapi.json" -o openapi.json`) and open it in an OpenAPI viewer installed on your machine.

| Route | Permission | Session cookie accepted |
| --- | --- | --- |
| `POST /findings` | `ingest` | No |
| `GET /findings` | `read` | Yes |
| `GET /trend` | `read` | Yes |
| `GET /stats` (dashboard only) | `read` | Yes |
| `/healthz`, `/readyz` | None (public) | — |
| `/catalog`, `/` (dashboard only) | None (public) | — |
| `POST /session`, `DELETE /session` (dashboard only) | None; `POST` takes a `read` key in its body | — |
| `/openapi.json` | None (public) | — |

Send keys as `Authorization: Bearer <key>`. Read routes also accept the `guardana_session` cookie set by the dashboard after `POST /session`; a `Bearer` header takes precedence. Permissions belong to keys, not OAuth2 scopes.

With `GUARDANA_ALLOW_UNAUTHENTICATED=1`, no route requires a key and the OpenAPI document declares no security requirement.

`--reporter` sends the whole versioned envelope: gate, run id and findings. Its schema is [`schemas/collector-envelope-v8.schema.json`](../schemas/collector-envelope-v8.schema.json). The envelope is [smaller than the saved run](#what-the-envelope-leaves-out), so keep the run and its inputs too: see the [evidence checklist](adopt-guardana.md#evidence-checklist).

This example posts a hand-written synthetic envelope to show its shape:

```bash
export INGEST_KEY=gdn_…   # a key with the ingest permission
export READ_KEY=gdn_…     # a key with the read permission
curl -s -X POST https://collector.example.com/findings \
  -H "Authorization: Bearer $INGEST_KEY" -H "Content-Type: application/json" \
  -d '{"schema_version": 8, "source": "ci/acme-web",
       "findings": [{"rule_id": "acme.synthetic_check", "severity": "HIGH",
                     "title": "Synthetic finding", "target_ref": "app/settings.py:3",
                     "evidence": {"summary": "a synthetic example"}}],
       "unverified": [], "errors": [],
       "summary": {"rules_run": 1, "rules_executed": ["acme.synthetic_check"],
                   "rules_skipped": [], "max_severity": "HIGH", "unverified": 0, "errors": 0}}'
curl -s -H "Authorization: Bearer $READ_KEY" "https://collector.example.com/findings?limit=1"
curl -s -H "Authorization: Bearer $READ_KEY" https://collector.example.com/trend   # {"HIGH": 1} on a fresh project
```

### Reading results back

`GET /findings` returns the newest submissions the key may read, newest first, as a JSON list
of envelopes in their stored form. It takes two query parameters:

| Parameter | Default | Meaning |
|---|---|---|
| `limit` | `100` | how many submissions, from `1` to `1000`; anything else is refused with `422` |
| `source` | none | only submissions whose `source` is exactly this value |

There is no cursor or offset. A reader gets at most the newest 1,000 matching submissions;
older submissions are not accessible through this route.
`guardana-collector run list --limit N` lists older runs for an operator with database access.
`GET /trend` returns finding counts by severity across everything the key's project stores.

### What the envelope leaves out

The envelope is smaller than the saved run and has its own version (8). The collector keeps
only what the envelope contains: `source`, `findings`, `unverified`, `errors`, a `summary`
(`rules_run`, `rules_executed`, `rules_skipped` as `{rule_id, reason, missing}`,
`max_severity`, and the `unverified` and `errors` counts), the declared `deployment`, and a
`run` block (`run_id`, `started_at`, `completed_at`, `tool_version`, `gate`,
`evidence_mode`, `requests`, `input_tokens`, `output_tokens`, `wall_time_seconds`). It does
not contain waived findings, observations, assessments, the file listing, coverage shortfalls,
why a run stopped, a skip's `detail`, or the manifest's rule, suite and trial records. A
`gate` of `indeterminate` means the run did not pass; the saved run explains why. A tool that
needs the whole result reads the saved run ([reading results](reading-results.md)).

## Migrations

```bash
guardana-collector status      # what is applied, what is pending
guardana-collector migrate     # apply everything pending
guardana-collector rollback    # undo the most recent (--steps N for more)
```

Exit codes match [the table the rest of the tool uses](exit-codes.md): `0` did
what was asked, `1` the database said no, `3` the command was pointed at nothing,
`4` the database could not be reached. Every command that needs the database,
`status` included, exits `4` when the connection cannot be opened; an error after
it opened is `1`. `serve` opens its own connections and starts without one.

**Every migration ships a rollback**, checked when the migration set is loaded
rather than when it is needed. A schema change that cannot be undone is an upgrade
nobody will risk, and "we will write the rollback if we need it" is a decision
made under exactly the pressure that produces bad rollbacks.

**Each migration runs in one transaction**, together with the row that records it.
One that fails half-way leaves the database as it found it, rather than in a state
no version describes.

**A Postgres advisory lock covers the whole run**, so two replicas starting
together cannot both apply the same version.

### Five things the runner refuses

| Refused | Why |
|---|---|
| an installation with a migration file missing | the installation is incomplete, and a database without that change would look current; with no files at all, an empty database would. `migrate` and `status` exit `1` and `/readyz` answers `503`. Reinstall `guardana-server` |
| a migration edited after it was applied | two databases now disagree about what version four *is*, and nothing else would ever notice. The checksum is recorded when it is applied and checked every time after. Add a new migration instead |
| a migration numbered below the highest applied one | a rebase accident. Applying only what comes after would skip it on that database forever, while every other database has it |
| a database holding a migration this build does not ship | it was written by a newer Guardana, and an older collector would write rows the newer schema does not describe |
| rolling back `0003` on a database holding two tenants | dropping the tenant column would merge two teams' evidence into one undifferentiated pile. The only refusal tied to a single migration, because only this one can destroy an isolation boundary |

Rolling back `0004` needs no refusal: it drops labels, which loses information and
merges no tenants, and the submissions themselves stay.

`rollback --steps N` undoes one migration at a time, each in its own transaction.
A refusal at `0003` comes after the later migrations are already rolled back.
The command exits `1`; `migrate` applies them again, but labels dropped by rolling
back `0004` stay lost.

## Health and readiness are two questions

```bash
curl -s localhost:8000/healthz   # the process is running. Touches no database
curl -s localhost:8000/readyz    # the schema this build expects is the one present
```

`/readyz` returns `503` while a migration is pending, so a rolling deploy does not
send traffic at a schema that is not there yet — and returns `503` again after a
rollback, which is the direction that matters during an incident. `/`, `/healthz` and `/readyz` also answer `HEAD` with the status and headers `GET` gives and no body, so a `HEAD` monitor sees the same `503`.

Under `GUARDANA_STORAGE=memory` it reports `"storage": "memory"` rather than a
plain "ready". A fleet view that cannot tell durable from ephemeral will read one
as the other, and the ephemeral one is the one that forgets.

## Applying migrations

`guardana-collector migrate` is the supported path. `GUARDANA_MIGRATE_ON_START=1`
makes the server migrate before serving, which is what a single-node Docker
Compose wants and what a rolling deploy should not have: migrating on boot means
two versions of the code briefly run against one schema. A migration that builds an
index, such as `0010`, blocks writes to stored submissions until the index is built,
so on a large collector apply it when ingest can wait.

## Running one locally

```bash
docker compose -f deploy/docker-compose.dev.yml up -d
export GUARDANA_DATABASE_URL=postgresql://guardana:guardana@127.0.0.1:55439/guardana_test
uv run guardana-collector migrate
uv run guardana-collector bootstrap --org acme --project web    # prints the key once
uv run --with uvicorn guardana-collector serve
```

(`--with uvicorn` because the ASGI server is an extra and this repository does not
carry it as a development dependency.)

Then point a run at it:

```bash
export GUARDANA_COLLECTOR_TOKEN=gdn_…
guardana scan . --reporter server://http://127.0.0.1:8000
```

To look at nothing but the dashboard, skip all of it — `GUARDANA_STORAGE=memory`
with `GUARDANA_ALLOW_UNAUTHENTICATED=1` still starts a collector with a working
page, no database, no organization and no key.

A submission counts as delivered only when the collector answers with its own
acknowledgement — a JSON object whose `status` is `ok`, with an integer `stored` and a
boolean `duplicate`, which every collector that accepts envelope 8 sends. The
acknowledgement also carries `compared`, `true` when a duplicate's content matched the
stored run, `false` when the stored run predates content digests, and `null` for a new
run; delivery does not depend on it. Only `false` on a duplicate produces a warning.
An acknowledgement without the field, from an older collector, produces none.
Any other `2xx`, from a proxy, a health check or
another service at the collector's address, is `could not submit to reporter: the response was not a collector acknowledgement`.

By default a collector that is unreachable or does not acknowledge never changes a gate's
exit code — the scan already ran and its verdict stands on its own. A collector that
*rejects* a submission says so, because a whole fleet silently failing to report while a
dashboard shows stale data as current is the failure that matters. A pipeline whose run
only counts once the collector holds it sets [`delivery.required`](profiles.md#delivery) in
its profile: then each of those is an `error:` and the command exits `8`, with the verdict
printed. The client honours the proxy variables (`HTTPS_PROXY`, `NO_PROXY`): the collector
is a destination the operator names, reached through the operator's network.

## Contributing to the collector

Its tests need a real PostgreSQL. Without one they **skip**, so changing a rule
does not require running a database. Setting `GUARDANA_REQUIRE_POSTGRES=1` turns
that skip into a failure, and CI sets it — because "the isolation test did not
run" reading as a green build is the same fail-open this project refuses
everywhere else, relocated into the test suite.

```bash
docker compose -f deploy/docker-compose.dev.yml up -d
uv run pytest packages/guardana-server
```

Every assertion about storage runs against **both** the in-memory store and
PostgreSQL, from one parametrised contract test. Two implementations tested apart
become two implementations that behave differently, and the one nobody runs
locally is the one that behaves differently in production. The cross-tenant tests
run against both for the same reason, and a further test walks the `Store`
protocol and fails on any method that does not take a tenant scope first.

## See also

- [`architecture.md`](architecture.md#the-coreserver-boundary) — why the engine never imports this
- [`privacy.md`](privacy.md) — evidence is redacted by the agent before it is sent
