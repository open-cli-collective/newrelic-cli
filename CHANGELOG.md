# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **`dashboards compare` runs two versions of a dashboard's queries over the
  same period** and shows which charts would look different. `--svg` draws
  them, and `--hide` replaces chosen facet values in the image.
- **`alerts compare` replays two versions of a NRQL alert condition over past
  data** and shows when each would have opened. `--svg` draws the result, and
  `--hide-signal-names` numbers the signals in it instead of naming them.

### Fixed

- **`dashboards compare` names a chart whose rewrite only drops or adds rows**
  ("Drops 7 rows") instead of "Numbers change", and the image draws those rows
  first.

### Security

- **`keys get` and `keys create` no longer print a key's value by default.**
  They printed it, which is how a key value can reach an agent transcript or a
  CI log. Output now shows `<redacted>`, and the value goes to one destination
  you name: `--reveal` prints it, `--to-file <path>` writes it to a new file
  with mode 0600 (`--overwrite` replaces a file), and `--to-command <cmd>`
  runs the command with the value on stdin. A destination that cannot be used
  fails before any API call. A script that read the value from
  `keys create --output plain` gets `<redacted>` in that column and moves to
  `--to-file` or `--to-command`. `keys get --output plain` gains a last column
  for the value: `<redacted>`, the value with `--reveal`, or empty when the API
  returned none.

### Changed

- **Migrated all commands off deprecated New Relic APIs onto NerdGraph.**
  New Relic is replacing the REST v2 API with NerdGraph and has deprecated the
  Synthetics REST API (legacy runtimes only; new legacy-runtime monitors have
  been blocked since Aug 2024). Affected commands:
  - `synthetics` — full CRUD now uses the runtime-capable NerdGraph mutations;
    monitors can be identified by ID, entity GUID, or name; monitor JSON
    accepts optional `script` and `runtime` fields. Status `MUTED` is no
    longer accepted (REST-only concept). Creates now require a configured
    account ID.
  - `deployments` — `list`/`create` now use the change tracking API. Output
    reports the change tracking `deploymentId`/`version` (previously numeric
    marker ID/revision); `create` gains `--commit`.
  - `apps` — `list`/`get` now use entity search; `get`/`metrics` accept app
    ID, name, or entity GUID. Status column now shows NerdGraph alert
    severity values (NOT_ALERTING/WARNING/CRITICAL/NOT_CONFIGURED).
    `metrics` reads metric names via NRQL (`uniques(metricName) FROM Metric`,
    past day) and requires a configured account ID.
  - `alerts list` — now uses `policiesSearch` (paginated) and requires a
    configured account ID.
  The Go `api` package keeps the REST implementations as `*REST` methods,
  each marked `Deprecated:` with a link to the New Relic notice; the README
  documents the deprecation status of every New Relic API nrq touches.
- Fixed `alerts get` showing policy ID 0: NerdGraph serializes policy IDs as
  strings, which the parser now accepts.
- Fixed entity GUID parsing to accept NerdGraph's unpadded base64 encoding —
  previously `synthetics get/update/delete <guid>`, `apps get <guid>`, and
  `deployments --guid` failed on real GUIDs whose decoded length required
  padding.
- `synthetics update` now prints the applied state from the mutation
  response, since `get`/`list` read the entity index, which can lag changes
  by a minute or so.

- Chocolatey package renamed from `newrelic-cli` to `nrq-cli` ([#69](https://github.com/open-cli-collective/newrelic-cli/pull/69))
- **Binary renamed to `nrq`** - The CLI binary is now `nrq` (short for New Relic query). Install via `brew install newrelic-cli`, run with `nrq`. ([#63](https://github.com/open-cli-collective/newrelic-cli/pull/63))
- Module path migrated to `github.com/open-cli-collective/newrelic-cli` ([#56](https://github.com/open-cli-collective/newrelic-cli/pull/56))

### Added

- Writes to resources that teams commonly manage as code print a one-time note
  to stderr before the write: `dashboards create/update/delete`,
  `synthetics create/update/delete`, and `nerdgraph query` mutations that
  create, update or delete dashboards, alert policies, NRQL alert conditions
  or synthetic monitors. Stdout and exit codes are unchanged. Set
  `NEWRELIC_CLI_NO_AS_CODE_NOTICE=1` to hide it.
- Linux distribution support via Snap, APT, and RPM packages ([#67](https://github.com/open-cli-collective/newrelic-cli/pull/67))
- `nrq init` command for guided API key setup ([#60](https://github.com/open-cli-collective/newrelic-cli/pull/60))
- `nrq config test` and `config clear` subcommands ([#60](https://github.com/open-cli-collective/newrelic-cli/pull/60))
- CRUD operations for dashboards: `dashboards create`, `dashboards update`, `dashboards delete` ([#61](https://github.com/open-cli-collective/newrelic-cli/pull/61))
- CRUD operations for synthetics monitors: `synthetics create`, `synthetics update`, `synthetics delete` ([#61](https://github.com/open-cli-collective/newrelic-cli/pull/61))
- NRQL query UX improvements: `--since`, `--until` time flags and `nrql` shortcut command ([#59](https://github.com/open-cli-collective/newrelic-cli/pull/59))
- `--limit` flag for all list commands ([#57](https://github.com/open-cli-collective/newrelic-cli/pull/57))
