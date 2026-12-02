# The migration identity of a release

`stego migration identity [--parts] [<project-dir>]` prints one line: the lower-case hex SHA-256 of all that the
migration job of the release (the mode `migrate` of the service binary, `service.Migrate` of the runtime library)
does (ST-DLV-DS03, ST-DLV-CLI03). A deploy tool can run the job only when the identity of the new release differs
from the identity of the release whose job last completed on the same database and SpiceDB.

```sh
id=$(stego migration identity api)          # 64 hex digits
stego migration identity --parts api        # "<sha256> <part>" per part, then the identity
```

It reads the files of the project and changes none. Exit 1: the project has no migration job, or its inputs cannot
be read (no `out/internal/stegoruntime`, a runtime library that `go.mod` replaces or that `go.sum` does not hash, a
generated file that does not parse). Exit 2: a usage error. Treat each failure as "run the job".

## What it covers

| Part | What it holds | Why |
| --- | --- | --- |
| `runtime <module>` | the version of `registry/runtime` that `go.mod` requires and its `go.sum` hash | the steps of the job, the migration texts of the outbox, audit, idempotency, tenant, inbox and authorization tables, the schema manifest check, the release identity row |
| `decl out <name>` | each declaration of the generated `main` that the mode `migrate` reaches from `main` (with `init`), with no comment | the start of the mode before `Migrate` |
| `decl out/internal/stegoruntime <name>` | each declaration of the runtime wiring that `Migrate` reaches: roles, grants, tenant schema, seal leases, the `parts` func, ... | the `service.Migration` value and the parts that the job checks |
| `file <path>` | each file of each generated package that those declarations name, and of each generated package that one of them imports, with sub-folders of no Go file (`migrations/`); CR LF read as LF | the ledger (migration names, bodies, `compatible_with` sets, contract steps), `SchemaRelease`, the schema manifest, backfills, the SpiceDB schema text and definitions, the audit, outbox, tenancy and inbox packages, worker names and leases |

So it changes with a new or changed migration, the SpiceDB schema, the release identity row (`Parts.Release` and the
workers digest), the roles, grants, leases and backfills, and the runtime library; and with the form
`stego-migration-identity/1`.

## What it leaves out, and why that is safe

- **Hand-written code** (fills, domain packages): the job receives only generated values and runtime texts; the
  generated workers package names fills, but the job reads only worker names, leases and consumer tables.
- **Generated route packages** (`internal/api`, commands, queries) and declarations that `Migrate` does not reach
  (routes, `run`, `DeclarationVersion`): the job does not run them. A type of a route package in a func signature
  (the `afterSlots` parameter of `parts`) runs no code: `Migrate` passes nil.
- **Fields of `service.Parts` and `service.WorkerParts` that the job does not read** (`partsNotRead`,
  `workerPartsNotRead` in `internal/delivery/migration_identity.go`). A test fails when the runtime library adds a
  field that is in neither list (ST-DLV-DS03-T06); an unlisted field is part of the identity.
- **`STEGO_SERVICE_VERSION` and every other setting of the environment**: the identity is of the release, not of the
  environment. A new database, a restored database, another SpiceDB or a change of the migration settings needs a run
  of the job whatever the identity.
- **Other modules of `go.mod`** (the driver, gRPC): they do not change the SQL or the schema that the job writes.

## What a skipped job does not do

The job also does maintenance that does not depend on the release. A deploy tool that skips it must know:

- **Audit partitions** of this month and the next: the controller lease runs the same maintenance (`audit.Maintainer`).
- **Release reports older than one day** (`lease.CleanReleases`): only the job deletes them. The rows of processes
  that stopped with no report stay until the next run; a report out of its window does not count as running.
- **A backfill that a run stopped** resumes on the next run only: record the identity only after a job that completed.
- **The schema manifest check** of the job refuses a database that was changed by hand; the start of a pod only alerts.

So run the job when the identity changes, when the last run failed, and at least on a fixed period (for example
daily).
