# The migration identity of a release

`stego migration identity [--parts] [<project-dir>]` prints one line: the lower-case hex SHA-256 of all that the
migration job of the release (the mode `migrate` of the service binary, `service.Migrate` of the runtime library)
does (ST-DLV-DS03, ST-DLV-CLI03). A deploy tool can run the job only when the identity of the new release differs
from the identity of the release whose job last completed on the same database and SpiceDB.

```sh
id=$(stego migration identity api) || id=""
printf '%s\n' "$id" | grep -Eqx '[0-9a-f]{64}' || id=""   # not one 64-hex line: no identity, run the job
stego migration identity --parts api        # "<sha256> <part>" per part, then the identity
```

Accept as an identity only an exit status of 0 and a last line of exactly 64 lower-case hex digits
(`^[0-9a-f]{64}$`); treat everything else, an empty output included, as "run the job". It reads the files of the
project and changes none. Exit 1: the project has no migration job, its inputs cannot be read or covered (no
`out/internal/stegoruntime`, a runtime library that `go.mod` replaces or that `go.sum` does not hash, a module of a
`module` part replaced by a folder, a generated file or a hand-written Go file that is not a regular file, a generated file that does not parse, a `//go:embed` or `//go:linkname`
directive, `import "C"` or a non-Go source in `out/` or the wiring), or standard output cannot be written. Exit 2: a
usage error, and `-h` or `--help` of `migration identity`, which print the usage on standard error and nothing on
standard output. Treat each failure as "run the job".

## What it covers

| Part | What it holds | Why |
| --- | --- | --- |
| `runtime <module>` | the version of `registry/runtime` that `go.mod` requires and its `go.sum` hash | the steps of the job, the migration texts of the outbox, audit, idempotency, tenant, inbox and authorization tables, the schema manifest check, the release identity row |
| `module <path>` | for each module that the runtime library requires directly (pgx, authzed-go, spicedb, gRPC, ...) and that `go.mod` requires: the selected version, its `go.sum` hash and its replacement; for a runtime library that is not in `partsClassifiedFor`, each module that `go.mod` requires but the project's own modules (a path under the project's module path that `go.mod` replaces with a folder of the project, such as erp-demo's `api/domain` replaced with `./domain`) | the driver that runs the migration texts, the SpiceDB client and schema compiler that write and read back the schema; a fill can raise them with no runtime change; another runtime library may require other modules |
| `decl out <name>` | each declaration of the generated `main` that the mode `migrate` runs: what `main` reaches, each `func init` (named by its file and place, so two of one text are two parts) and each package-level var whose value has a call or a receive, with all that they reach (`run` included), with no comment | the start of the mode before `Migrate` |
| `decl out/internal/stegoruntime <name>` | each declaration of the runtime wiring that `Migrate` reaches, each `func init` and each var whose value has a call or a receive: roles, grants, tenant schema, seal leases, the `parts` func, ... | the `service.Migration` value and the parts that the job checks |
| `decl <package> <name>` | each `func init` and each var whose value has a call or a receive, with what they reach, of every other generated package that `main` or the wiring imports, directly, through another generated package or through a hand-written package (a fill or a domain package that imports `out/probes`, say) | Go runs them before `main` in every mode |
| `file <path>` | each file of each generated package that one of those declarations names (the package of the type of a parameter that the func uses: a method called on it, a copy, an interface, a generic func, `fmt`), that such a package imports, or that a part imports with the dot name, with sub-folders of no Go file (`migrations/`), and every file of its folder tree when it uses `//go:embed`; CR LF read as LF | the ledger (migration names, bodies, `compatible_with` sets, contract steps), `SchemaRelease`, the schema manifest, backfills, the SpiceDB schema text and definitions, the audit, outbox, tenancy and inbox packages, worker names and leases |

So it changes with a new or changed migration, the SpiceDB schema, the release identity row (`Parts.Release` and the
workers digest), the roles, grants, leases and backfills, the runtime library and its modules, and any generated code
that runs in the mode `migrate`; and with the form `stego-migration-identity/1`. In today's generated output the
wiring calls `api.Entities()` for `Parts.Collections` and the route package `internal/api` builds its commands and
queries in var initializers, so the route package (and `slots` and `tracing`, which it imports) is a part: a change of
a route changes the identity, and the job runs once more. That is safe; a narrower identity needs a generator that
keeps code out of what runs at the start.

## What it leaves out, and why that is safe

- **Hand-written code** (fills, domain packages). The generated `main` imports every fill, so each fill's `func init`
  and package-level var initializers **do run in the mode `migrate`**, before `Migrate`. They are not parts. This is
  safe only because a fill cannot reach the generated state of the job (Go's `internal` rule keeps it out of
  `out/internal/*`) and because **fills must not change process or runtime-library state at init**: no `os.Setenv`, no
  change of an exported var of the runtime library, of `slog`'s default logger, of `http.DefaultTransport` or of a
  `database/sql` driver. A fill that does so needs a run of the job on each change.
  The import lines of hand-written packages are read: a generated package that a fill imports (directly or through
  a domain package) has its `func init` and var initializers in the identity. A file that the build leaves out
  only adds packages: its imports are read too. A hand-written package is found as the build finds it: a package
  of a module that `go.mod` requires under the module path (the longest module path that holds the import path) is
  in the folder of the project with which `go.mod` replaces that module (such as `./domain`; a replace of the
  required version wins over a replace of every version, and a replace of another version does not apply). A
  package of such a module that `go.mod` does not replace with a folder of the project (a released version, a
  folder out of the project) is refused when a file that the build compiles imports it: the build compiles its
  code, which the identity does not read, and a generated package that it imports (`out/probes` and the other
  packages out of `out/internal`) runs in the mode `migrate`. The build is that of the generated Containerfile:
  linux/amd64, `CGO_ENABLED=0`, no extra build tag (`go/build` MatchFile), with the tool and release tags of the
  pinned Go 1.26.12 with `GOAMD64=v1` and an empty `GOEXPERIMENT` (such as `amd64.v1`, `goexperiment.greenteagc`
  and `go1.1` to `go1.26`), whatever the environment of stego is. The same import in a file that this build leaves
  out (`//go:build ignore`, `tools`, `_windows.go`, a file that imports `C`) is not refused. A folder of the main module that the project does not
  hold (an import of a file that the build leaves out) and a file whose imports do not parse are skipped: no code of
  theirs runs, because the build leaves out the file, or else stops with an error. A hand-written Go file that is
  not a regular file is refused. Hand-written code of a third-party module (not under the module path) is not
  read: it must not import the generated code of the service.
- **Declarations that the mode `migrate` does not run** (routes of the wiring, `run`, `DeclarationVersion`): the job
  does not run them, unless a `func init` or a var initializer reaches them. A type of a generated package in a func
  signature (the `afterSlots` parameter of `parts`) runs no code of that package unless the func uses the parameter:
  `Migrate` passes nil.
- **Fields of `service.Parts` and `service.WorkerParts` that the job does not read** (`partsNotRead`,
  `workerPartsNotRead` in `internal/migrationidentity/migration_identity.go`), when their value has no call. The lists hold
  for the runtime library versions in `partsClassifiedFor` (version and `go.sum` hash); for any other runtime library
  no field is left out. When the declaration names an operator or an opener relation, the job reads `Service`,
  `SubjectType` and `Provisioning` too (`partsReadForGrants`), so they are in the identity of such a service. A test
  fails when the runtime library adds a field that is in neither list (ST-DLV-DS03-T06),
  and when the generator pins a runtime library that the lists were not checked against (ST-DLV-DS03-T09).
- **`STEGO_SERVICE_VERSION` and every other setting of the environment**: the identity is of the release, not of the
  environment. A new database, a restored database, another SpiceDB or a change of the migration settings needs a run
  of the job whatever the identity. The lists of the operators and the openers
  ([STEGO_PROVISIONING_OPERATORS and STEGO_PROVISIONING_OPENERS](operations.md#name-the-operators-of-a-service-in-its-deployment))
  are such settings: a person whom you take out of a list keeps the grant until the job runs.
- **Other modules of `go.mod`** that the runtime library does not require directly, and `vendor/` and `go.work`,
  which the generated Containerfile does not use (`GOWORK=off`, `-mod=readonly`). This holds only for a runtime
  library in `partsClassifiedFor`; for any other each module of `go.mod` is a part, and a project that replaces one
  of them with a folder is refused. The project's own modules (a path under its module path that `go.mod` replaces
  with a folder of the project, such as a domain module replaced with `./domain`) are never parts: the runtime
  library cannot require them, and their code is hand-written. A module under the module path that `go.mod` does
  not replace with a folder of the project is not the project's own: the module path alone does not make it so.

## What a skipped job does not do

The job also does work that does not depend on the release. A deploy tool that skips it must know that none of this
happens until the next run:

- **Audit partitions** of this month and the next: the controller lease runs the same maintenance (`audit.Maintainer`).
- **Release reports older than one day** (`lease.CleanReleases`): only the job deletes them. The rows of processes
  that stopped with no report stay until the next run; a report out of its window does not count as running.
- **A backfill that a run stopped** resumes on the next run only: record the identity only after a job that completed.
- **The schema manifest check** of the job refuses a database that was changed by hand; the start of a pod only alerts.
- **The SpiceDB schema** is not written again, waited for or read back. A SpiceDB whose datastore was reset or
  restored, or whose schema another writer changed, keeps the wrong schema; the read-back check that refuses a schema
  that another writer wrote does not run.
- **The operators and the openers** that the deployment names are not written again: a grant that somebody wrote or
  deleted by hand stays so, and a changed list has no effect.
- **The idempotent texts are not run again**: roles, `REVOKE`/`GRANT` of the runtime, worker, relay and purge roles,
  row-level security, the controller lease rows. Grants or objects dropped or changed by hand stay so.
- **The outbox identity-sequence check** does not run.
- **The validation of `NOT VALID` tenant keys** does not run.

So run the job when the identity changes, when the last run failed, and at least on a fixed period (for example
daily).
