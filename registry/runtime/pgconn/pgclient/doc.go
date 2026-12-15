// Package pgclient is the PostgreSQL client runtime of the postgres-client component: explicit single-row reads with
// verified TLS and read-only session defaults, the logical database lifecycle of a provisioning account (credential
// preparation, creation, repair, quarantine and deletion with a private server ledger), and the schema callback of a
// managed database. It is the same for every service, so it lives in the runtime library (ST-STD-RUNTIME-R05), under
// the connector package pgconn because it opens its own pgx connections (ST-STD-RUNTIME-R06). It is a library, not a
// framework: the application calls its functions with explicit Options, and it calls back only into the schema
// callback and the OperationTracer that the caller gives.
package pgclient
