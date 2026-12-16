// Package pgadapter is the PostgreSQL adapter runtime of the runtime library (ST-SUP-RP29): the opener of the
// postgres-adapter component (ST-SUP-RC01), with its verified TLS policy, its loopback test mode, its pool bounds
// from the process environment, its connect deadline and its connect errors with no text of the connection; the
// configuration of the runtime library's connectors from it; the database signal of a traced service; and the check
// of a database with no migration ledger that the migration job runs. What varies with the service is an argument:
// the Trace of Options and the table list of CheckTables.
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): generated code calls its functions and types, and the
// package calls back into no generated code and owns no main loop.
package pgadapter
