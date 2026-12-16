# postgres-adapter

Version 5.0.0 removes the GORM store (ST-SUP-RC20-OC39). STEGO has one data
path: the generated commands and queries on the runtime library
(`registry/runtime`) carry all data access. This component does not emit a
store, an entity model, a session factory, a generic DAO or GORM
`AutoMigrate`.

For a service with entities, the component emits these files:

- `tables.go` and `migrations/001_initial.sql`: the table of each entity as
  SQL from the declaration, with the tenant column first in a pooled service,
  the key `id`, the declared fields with their checks, `created_time`,
  `updated_time`, `version` and, for a protected entity, `authz_token`.
- `migrate.go`: the migration ledger in `stego_schema.migrations`. `Migrate`
  applies each registered migration one time, in the byte order of its name,
  and records the digest of its body. A row that is not the registered
  history stops the migration with `ErrMigrationLedger`. Version 6.0.0 runs
  the ledger on `database/sql`: `Migrate`, `CheckLedger` and the marker
  functions take a `context.Context` and a `Database`, which is a `*sql.DB`
  or a `*sql.Conn`. Each migration and its ledger row commit in one
  transaction under the ledger lock, so two migration jobs that run at the
  same time apply each migration one time.
- `migrations/step_<position>_<change>_<phase>.sql`: the migration of each
  step of the schema history, after `001_initial` and the row-level security
  of the tenancy component (ST-SUP-RC01-OC22). Version 6.1.0 makes
  `001_initial` the baseline: the tables of the first release, with every
  schema step undone, so its body and its ledger digest do not change when a
  later release adds an entity or a field. The step of an add creates the
  table of a new entity, with the row-level security of an owned table in a
  pooled service, or adds the column of a new field with its checks, foreign
  key and indexes. It changes nothing that is there. The ledger records the
  `compatible_with` set of each step row, and the code of the release before
  a step accepts that row (ST-SUP-RC01-OC27, ST-SUP-RC01-OC28). The migration
  job adds the `compatible_with` column to a ledger that has none
  (ST-SUP-RC01-OC29). Version 6.2.0 makes the marker digest the digest of
  the stored shape of the baseline: its tables, columns, keys and checks,
  with no collection and no permission (ST-SUP-RC01-OC42). The marker check
  also accepts the digest that an earlier release wrote. The ledger takes no
  migration but `001_initial`, `100_tenancy_row_security` and the steps
  (ST-SUP-RC01-OC43).
- `schema_generation.go`: the [schema generation marker](schema-generation.md).
- `database.go`: `OpenDatabase`, the opener of the runtime library's package
  `registry/runtime/pgconn/pgadapter`, with verified TLS, the loopback test mode
  and the pool bounds of the `STEGO_DATABASE_*` settings, and with
  otel-tracing the database signal of the telemetry runtime.
- `runtime_access.go`: `TenantConfig` gives the runtime library's connectors
  the configuration of `OpenDatabase` (`pgadapter.TenantConfig`). `CheckLedger` lets the migration job
  refuse, before it writes, a database whose ledger is not the history of
  this release or that holds a table of the declaration with no ledger.
- `schema_manifest.go`: `SchemaManifest`, what the commands and queries need
  of the tables: the columns with their types and `NOT NULL`, the
  constraints, the primary key and unique indexes and, on an owned table,
  row-level security with its tenant policy. It comes from the same model as
  `001_initial`. At startup the service runtime reads the catalog as the
  runtime role and does not start on a database that does not hold it. The
  log names each missing or different object (ST-SUP-RC01-OC12).

For a service with no entity, the component emits `database.go` only.

## Settings

| Setting | Values | Use |
| --- | --- | --- |
| `schema_generation` | a lower-case name | Necessary for a service with entities. The name of the marker. |
| `migrations` | `startup` (default), `external` | `external` lets the migration job run the migrations. |
| `writer_lease` | `off`, or leave it out | The single-writer lease of the GORM store is removed. The value `single` is refused. |
| `connection_string` | text | The database connection. |

## Refusals

The component refuses these declarations with an error that names
ST-SUP-RC20-OC39:

- A service with entities that does not have the `command` and the `query`
  components. Add the two components, or use an archetype that has them.
- An entity with `generation_fields`, `observations`, `conditions`,
  `cleanup_owners` or `cleanup_targets`. Only the GORM store used them.
- `writer_lease: single`.

The `tsl-search` component is removed too. A list search of `rest-crud` uses
the equality filter of the query runtime (ST-SUP-RP11-LC20).
