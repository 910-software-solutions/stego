package service

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/internal/runtimeschema"
)

// StepRuntimeSchema is the step that makes the schema stego of the shared tables and functions of the runtime, before
// the first text that names one of them. It comes right after the ledger check, which writes nothing.
const StepRuntimeSchema = "runtime_schema"

// runtimeSchema is the step StepRuntimeSchema on the job's connection: it runs ownSchemaText as the owner role. It is
// the one place of the job that makes the schema, so a check or a move of the tables of an older database goes here,
// before the text.
func runtimeSchema(ctx context.Context, conn *sql.Conn, m Migration) error {
	return textStep(ctx, conn, m.OwnerRole, StepRuntimeSchema, ownSchemaText(m))
}

// ownSchemaText gives the text that makes the schema stego, which the owner role then owns, with no right for PUBLIC
// and USAGE for the roles of ownSchemaRoles. USAGE only lets a role name an object of the schema: the text of each
// table and each function grants the role what it may do with it. No role gets CREATE here, so no role but the owner can
// make a table or a function in the schema. The text runs again with no error on a database that it made.
func ownSchemaText(m Migration) string {
	schema := quote(runtimeschema.Schema)
	var roles []string
	for _, role := range ownSchemaRoles(m) {
		roles = append(roles, quote(role))
	}
	return "CREATE SCHEMA IF NOT EXISTS " + schema + ";\n" +
		"REVOKE ALL ON SCHEMA " + schema + " FROM PUBLIC;\n" +
		"GRANT USAGE ON SCHEMA " + schema + " TO " + strings.Join(roles, ", ") + ";\n"
}

// ownSchemaRoles are the roles of the service that name an object of the schema stego in a statement of their own or in
// a SECURITY DEFINER function that they own, each once:
//   - the runtime role, for each table and function of the runtime;
//   - the worker role, for the audit record, the keys, the tenant list and the revocations in the transaction of a
//     message;
//   - the purge role, for the purge function of the keys, which it owns;
//   - the outbox relay role, for the functions of the revocations, which it owns;
//   - the login role of the authorization relay, for the revocation floor, when the declared parts name one.
//
// A consuming worker runs as the worker role (consumerRoles). A foreign key of an entity table to stego_tenants needs no
// USAGE for the role that writes the row, since PostgreSQL checks it as the owner of the tenant list.
func ownSchemaRoles(m Migration) []string {
	roles := []string{m.RuntimeRole, m.WorkerRole, m.PurgeRole, m.OutboxRelayRole}
	if m.Parts != nil {
		roles = append(roles, m.Parts.RelayRole)
	}
	var out []string
	for _, role := range roles {
		if role != "" && !slices.Contains(out, role) {
			out = append(out, role)
		}
	}
	return out
}
