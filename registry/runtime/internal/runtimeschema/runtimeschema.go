// Package runtimeschema holds the name of the PostgreSQL schema of the runtime library. The migration job makes the
// shared tables and functions of the runtime in this schema, such as leases, audit_event and stego_tenants. The schema
// public then holds only the tables, indexes and functions of the declared entities, so an entity can have the name of
// a table of the runtime. A feature whose tables only a part of the roles may reach, such as the outbox, keeps a schema
// of its own, whose name starts with Prefix.
package runtimeschema

// Schema is the schema of the shared tables and functions of the runtime. Each statement names it, and no search path
// holds it (ST-STD-TXN-R19).
const Schema = "stego"

// Prefix starts the name of each other schema of the runtime, such as stego_outbox.
const Prefix = Schema + "_"
