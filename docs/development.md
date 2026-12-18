# newrelic-cli Development Guide

This is the repo-local guide for New Relic-specific facts. Shared Open CLI
Collective standards and automation remain canonical in their own repositories.

## Project Overview

newrelic-cli builds the `nrq` command-line interface for New Relic. It uses Cobra
for commands and exposes a public `api/` package for Go callers.

`nrq` covers APM applications, alerts, dashboards, deployments, entities, log
parsing rules, NerdGraph, NRQL, synthetic monitors, users, API keys, and
connection checks.

## Quick Commands

```bash
make build      # build ./nrq from ./cmd/nrq
make test       # run tests with race detection
make test-cover # run tests with coverage output
make lint       # run golangci-lint
make fmt        # go fmt ./...
make verify     # fmt + lint + test
make install    # move nrq to /usr/local/bin
make clean      # remove local build artifacts
```

On macOS outside CI, `make build` signs `nrq` with your Apple Development certificate as `org.open-cli-collective.nrq`, so a rebuilt binary keeps its own Keychain access (native reads, writes and deletes) instead of asking again. Set `LOCAL_CODESIGN=0` to skip it or `LOCAL_CODESIGN_IDENTITY` to pick a certificate by name or SHA-1 when you have several. A signed build inherits the Keychain grant you gave earlier builds, so build a branch you have not reviewed with `go build -tags=keyring_no1password,keyring_nopassage -o nrq ./cmd/nrq`, which uses the same keyring tags but never signs and takes no flags from the branch's Makefile (its version reads as the default); `LOCAL_CODESIGN=0 make build` also skips signing, but only a Makefile you trust honors it. See cli-common [distribution.md](https://github.com/open-cli-collective/cli-common/blob/main/docs/distribution.md).

## Repo Structure

```text
newrelic-cli/
├── cmd/nrq/main.go
├── api/          # public New Relic API client package
├── internal/
│   ├── alertreplay/ # replays NRQL alert conditions over past data
│   ├── ascode/   # stderr note before writes to resources managed as code
│   ├── cmd/      # Cobra commands by resource
│   ├── config/   # non-secret config
│   ├── dashcompare/ # runs two versions of a dashboard's queries and compares the results
│   ├── keychain/ # cli-common credstore adapter and legacy migration
│   ├── nrql/     # reads NRQL: quoted text, comments, keywords, clauses
│   ├── outfile/  # checks an output file can be written before slow work starts
│   ├── runfeed/  # ends a command's status feed when a signal stops it
│   ├── secretout/ # where a command sends a secret value it returns
│   ├── svgcard/  # text, clipping and base style shared by the comparison cards
│   ├── version/  # build-time version injection
│   └── view/     # text/table rendering helpers
├── Makefile
└── go.mod
```

## Command Patterns

- Commands use options structs for dependency injection.
- Resource command packages expose `Register` functions.
- New command packages live under `internal/cmd/<resource>/`.
- Add API methods in `api/` when a command needs new New Relic API coverage.
- Use dedicated API identifier types such as `EntityGUID`, `APIKey`, and
  `AccountID` at input/config boundaries.

## Output Contract

Resource reads emit text output only through table/plain rendering. JSON is
reserved for local control-plane envelopes such as `set-credential`,
`config show`, and `config test`, plus passthrough surfaces such as `nerdgraph`
and `nrql`.

Shared output policy:

```md
Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/output-and-rendering.md
Local convenience copy, if present: `../cli-common/docs/output-and-rendering.md`
```

## Credentials And Config

The New Relic API key is stored in the OS keyring through
`cli-common/credstore` under ref `newrelic-cli/default`, key `api_key`.
It is not stored in plaintext, not stored in `config.yml`, and not read from the
environment at runtime.

Non-secret `account_id` and `region` live in
`~/.config/newrelic-cli/config.yml` alongside `credential_ref` and optional
`keyring.backend`.

Credential ingress is through `nrq init` or `nrq set-credential`, using stdin,
`--from-env` style inputs, or interactive no-echo prompts. `nrq me` is the
scripted verification command for key/account access.

A command that returns a secret value (an API key from `keys get` or `keys
create`) never prints it by default: output shows `<redacted>`, and the value
goes only where the caller sends it through `internal/secretout`. Register
the flags with `secretout.AddFlags` (`--reveal`, `--to-file`, `--overwrite`,
`--to-command`), call `Sink.Check()` before any API call so a bad destination
fails before anything is read or created, print the value with
`Sink.Show(value)`, and deliver it with `Sink.Write`. `internal/secretout` is
to be replaced by the shared package in cli-common once that is published, so
extend that one rather than this copy.

Shared credential, state, and scriptability policy:

```md
Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/working-with-secrets.md
Local convenience copy, if present: `../cli-common/docs/working-with-secrets.md`

Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/working-with-state.md
Local convenience copy, if present: `../cli-common/docs/working-with-state.md`

Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/scriptability.md
Local convenience copy, if present: `../cli-common/docs/scriptability.md`
```

## Environment Variables

- `NEWRELIC_API_KEY` - setup ingress only for `init` / `set-credential`
  `--from-env`; not read at runtime.
- `NEWRELIC_ACCOUNT_ID` - non-secret runtime override and init ingress target.
- `NEWRELIC_REGION` - non-secret runtime override.
- `NEWRELIC_CLI_KEYRING_BACKEND` - backend selector.
- `NEWRELIC_CLI_KEYRING_PASSPHRASE` - file-backend passphrase for headless use.
- `NEWRELIC_CLI_NO_AS_CODE_NOTICE` - `1`/`true` hides the stderr note printed
  before writes to resources commonly managed as code (`internal/ascode`).
- `STATUS_FEED_DIR`, `STATUS_FEED_PARENT` - set by a host that shows progress;
  see Status Feed.

## Status Feed

`nrq alerts compare` and `nrq dashboards compare` write a status feed with
`github.com/piekstra/status-feed`. Their messages give counts only, never
condition names, signal names, chart titles, facet values or queries, and `End`
carries the code the process returns: `exitcode.FromError` when the command
finishes or fails, and 130 or 143 with state `idle` when a signal stops it
(`runfeed.EndOnSignal`). A command that writes a file after slow work checks
it first with `outfile.CheckWritable`.

Shared status feed policy (§5.1):

```md
Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/output-and-rendering.md
Local convenience copy, if present: `../cli-common/docs/output-and-rendering.md`
```

## Dashboard Comparison

`nrq dashboards compare` runs `internal/dashcompare`: `pair` matches the
charts of both versions (widget id, then page and title, then title, then an
identical query, then a similar query on the same page), `Compare` runs each
changed chart's first query in both versions over one period, `shape` reduces
the results to rows or one time series, `judge` names what changed, and
`Card` draws it. `Period` and `facetNames` read queries through
`internal/nrql`, which `internal/alertreplay` uses too: it skips quoted text
(with backslash escapes) and comments, and splits a query into clauses and a
clause into items. Labels come from the queries as run, with variables filled.
`--hide` letters every facet value whose names match, and also every value
whose facet it cannot name, so a query it misreads hides more rather than
less. A query New Relic rejects is a failing chart; any other error
stops the command. Values within 1% count as equal, because New Relic
estimates percentiles and unique counts.

## Alert Replay

`nrq alerts compare` runs `internal/alertreplay`: `Fetch` reads each aggregation
window (value, event count, first and last event time) with one NRQL query for
as many windows as fit in New Relic's 366-bucket limit (`windowsPerQuery`, fewer
for sliding windows), `Replay` applies the condition to those windows without any API
call, `Compare` pairs incidents across the two versions, and `Card` draws them
as SVG, so drawing needs no browser.

New Relic's documentation leaves some evaluation rules open. These were read
from the open and close times in an account's `NrAiIncident` events, which is
also how to check a change to `Replay`:

- Windows start at multiples of the window length since the Unix epoch, or of the
  slide for sliding windows.
- Event flow needs a later event from the same facet. An event from another
  facet does not close the window.
- `violationTimeLimitSeconds` counts from the end of the window that completed
  the threshold, not from when the incident was recorded. A signal that is still
  breaching opens again once it completes the whole threshold duration again.
- A lost signal that closes an incident does so `expirationDuration` after the
  last event.

A one-time check replayed each condition behind 30 days of threshold incidents
and matched by condition and breach time. 275 of 290 incidents of standing
conditions matched. Of the other 15, 11 had expired data or began before the
replayed period, 3 were a manual close, a double record and a pairing mistake in
the check, and 1 is unexplained. Conditions created or edited while already breaching matched
less (35 of 49), because a replay does not know when a condition existed. The
tool for that check is not in this repo, so the tests in `internal/alertreplay`
are what a change to `Replay` must pass.

Not confirmed that way: how many sliding windows make up a "for at least"
duration. `Replay` counts one per slide.

## Managed-As-Code Note

Commands that write dashboards, alert policies or conditions, or synthetic
monitors call `ascode.Notify` once, immediately before the write (before a
delete's confirmation prompt), so the note is visible even when the write
fails. `nerdgraph query` derives the kinds from the document with
`ascode.MutationKinds`, which matches top-level mutation fields only, including
those reached through fragments. A new write command for one of these
resources calls `ascode.Notify`; a new resource kind is a constant in
`ascode.Kind`, an entry in `allKinds`, its plural, and a case in
`classifyMutationField`.

The detected field names come from the `Mutation` type of the NerdGraph schema
(browse it in the [NerdGraph API explorer](https://api.newrelic.com/graphiql)).
When changing `internal/ascode`, check that type for new `dashboard*`,
`alerts*` and `synthetics*` fields that create, update or delete these
resources, and add each to `classifyMutationField` with a test case. The note goes to stderr only and never changes stdout
or the exit code.

## Shared Repo Standards

Use these sources for shared repository policy. Do not copy their mechanics into
this guide.

```md
Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/command-surface.md
Local convenience copy, if present: `../cli-common/docs/command-surface.md`

Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/repo-layout.md
Local convenience copy, if present: `../cli-common/docs/repo-layout.md`

Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/ci.md
Local convenience copy, if present: `../cli-common/docs/ci.md`

Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/release.md
Local convenience copy, if present: `../cli-common/docs/release.md`

Source of truth: https://github.com/open-cli-collective/cli-common/blob/main/docs/distribution.md
Local convenience copy, if present: `../cli-common/docs/distribution.md`
```

## Shared Automation

Use `open-cli-collective/.github` for shared action and reusable workflow
implementations.

```md
Source of truth: https://github.com/open-cli-collective/.github
Local convenience copy, if present: `../.github`
```

## Dependencies

- `github.com/open-cli-collective/cli-common` - shared credential storage.
- `github.com/piekstra/status-feed` - progress for long-running commands.
- `github.com/spf13/cobra` - command framework.
- `github.com/fatih/color` - terminal color support.
- `github.com/stretchr/testify` - test assertions.
