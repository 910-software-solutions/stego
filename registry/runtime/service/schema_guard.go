package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"

	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The event names of the WARN lines of the schema guard: SchemaAdoptedEvent when the job takes a schema that names no
// service, because its own database holds a release already, and SchemaTakenOverEvent when the setting
// STEGO_SPICEDB_TAKE_OVER lets it take the schema of another service (ST-SUP-RP14-LC21).
const (
	SchemaAdoptedEvent   = "migrate.schema.adopted"
	SchemaTakenOverEvent = "migrate.schema.taken_over"
)

// TakeOverNoService is the value of STEGO_SPICEDB_TAKE_OVER for a schema that names no service. The ID of a service
// holds no underscore, so it is never the ID of a service.
const TakeOverNoService = "no_service"

// MigrateSchemaOwnerFault is the fault class of a SpiceDB that belongs to another service (ST-SUP-RP14-LC21).
const MigrateSchemaOwnerFault = "spicedb.schema_owner"

// migrateOwnerRemedy is the fixed remedy of MigrateSchemaOwnerFault; the line migrate.step.refused names the service.
const migrateOwnerRemedy = "this SpiceDB belongs to another service, and each service needs its own SpiceDB: set STEGO_SPICEDB_ENDPOINT and STEGO_SPICEDB_KEY_FILE to the SpiceDB of this service, then run the migration Job again; only when nothing else uses this SpiceDB, set STEGO_SPICEDB_TAKE_OVER for one run to the value that the line migrate.step.refused gives"

// takeOverForm is the form of a value of STEGO_SPICEDB_TAKE_OVER: the ID of a service, TakeOverNoService, or the whole mark
// of a form that this release does not know (authz.MarkedService).
var takeOverForm = regexp.MustCompile(`^([a-z]([a-z0-9-]{0,61}[a-z0-9])?|` + TakeOverNoService + `|` + authz.ServiceMarkPrefix + `[a-z][a-z0-9_]{1,62}[a-z0-9])$`)

// SchemaOwnerError is the refusal of a SpiceDB whose schema belongs to another service, or to nobody that the job
// knows. The job wrote nothing to it.
type SchemaOwnerError struct {
	// Service is the permanent ID of the service that the served schema names, or empty when it names none.
	Service string
	// Name is the name that the comment on the mark gives that service, or empty. It is for a person and decides nothing.
	Name string
	// Unread tells that this release cannot read the served schema, so it cannot tell whose it is. No setting takes such
	// a SpiceDB over.
	Unread bool
}

// takeOver is the value of STEGO_SPICEDB_TAKE_OVER that names the refused schema.
func (e *SchemaOwnerError) takeOver() string {
	if e.Service == "" {
		return TakeOverNoService
	}
	return e.Service
}

func (e *SchemaOwnerError) Error() string {
	if e.Unread {
		return "this release cannot read the schema of this SpiceDB, so it cannot tell which service it belongs to; each service needs its own SpiceDB; nothing is written"
	}
	if e.Service == "" {
		return "the schema of this SpiceDB names no service and is not empty, and the database of this service holds no release, so the schema belongs to somebody else; each service needs its own SpiceDB; nothing is written"
	}
	whose := e.Service
	if e.Name != "" && e.Name != e.Service {
		whose = e.Name + " with the ID " + e.Service
	}
	return fmt.Sprintf("this SpiceDB belongs to the service %s; each service needs its own SpiceDB; nothing is written", whose)
}

// Refusal gives the text of the refusal, which the job logs: it names the other service, and the value that takes its
// SpiceDB over.
func (e *SchemaOwnerError) Refusal() string {
	if e.Unread {
		return e.Error()
	}
	return e.Error() + "; to take this SpiceDB over when no other service uses it, set " + SpiceDBTakeOverSetting + " to " + e.takeOver() + " for one run"
}

// CauseClass gives refused, the cause of a check that refused the step.
func (e *SchemaOwnerError) CauseClass() string  { return "refused" }
func (e *SchemaOwnerError) FaultClass() string  { return MigrateSchemaOwnerFault }
func (e *SchemaOwnerError) FaultObject() string { return "spicedb" }
func (e *SchemaOwnerError) FaultRemedy() string { return migrateOwnerRemedy }

// schemaGuard lets the migration job write its schema only to the SpiceDB of its own service (ST-SUP-RP14-LC21).
type schemaGuard struct {
	// mark is the definition that names the service of the job (Migration.ServiceMark); empty checks nothing.
	mark string
	// released tells that the job's database held a release before the job wrote anything (holdsRelease).
	released bool
	// takeOver is the value of STEGO_SPICEDB_TAKE_OVER, or empty.
	takeOver string
}

// check reads the served schema and refuses, with a *SchemaOwnerError, one of another service. Migrate calls it just
// before each WriteSchema, since SpiceDB has no write that depends on the schema it holds.
func (g schemaGuard) check(ctx context.Context, conn grpc.ClientConnInterface) error {
	if g.mark == "" {
		return nil
	}
	owner, err := authz.ReadSchemaOwner(ctx, conn)
	if errors.Is(err, authz.ErrServedSchema) {
		return &SchemaOwnerError{Unread: true}
	}
	if err != nil {
		return err
	}
	if owner.Empty {
		return nil
	}
	if len(owner.Marks) == 0 {
		switch {
		case g.released:
			// A release from before the marks wrote this schema: the job of the next release takes it and marks it,
			// with no step of an operator.
			slog.WarnContext(ctx, "migrate: the schema of this SpiceDB names no service; the database of this service holds a release, so the job takes the schema as its own and writes the ID of the service to it", otel.SlogEventKey, SchemaAdoptedEvent)
			return nil
		case g.takeOver == TakeOverNoService:
			g.takenOver(ctx, "of no service")
			return nil
		}
		return &SchemaOwnerError{}
	}
	others := slices.DeleteFunc(slices.Clone(owner.Marks), func(mark authz.ServiceMark) bool { return mark.Definition == g.mark })
	for _, mark := range others {
		if service := authz.MarkedService(mark.Definition); service != g.takeOver {
			return &SchemaOwnerError{Service: service, Name: mark.Name}
		}
	}
	if len(others) > 0 {
		g.takenOver(ctx, "of the service "+g.takeOver)
	}
	return nil
}

// takenOver writes the line of a take-over.
func (g schemaGuard) takenOver(ctx context.Context, whose string) {
	slog.WarnContext(ctx, "migrate: the job takes over the SpiceDB "+whose+", as "+SpiceDBTakeOverSetting+" says; remove the setting after this run", otel.SlogEventKey, SchemaTakenOverEvent)
}

// holdsRelease tells whether the database holds a release whose migration job came to its end: the migration ledger has
// a row, and so has the table of the release identity in the schema tenants, which the last step of the job writes. A
// first job that failed left the ledger rows and an empty identity table, so its next run still takes no schema that
// names no service. A database of a release from before that table has the ledger alone, which is then enough. It writes
// nothing. Migrate calls it before its first write, so that the rows of the job itself never count.
func holdsRelease(ctx context.Context, conn *sql.Conn, tenants string) (bool, error) {
	has := func(table string) (there, holds bool, err error) {
		if err = conn.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass($1) IS NOT NULL", table).Scan(&there); err != nil || !there {
			return there, false, err
		}
		err = conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+table+")").Scan(&holds)
		return there, holds, err
	}
	if _, applied, err := has(LedgerTable); err != nil || !applied {
		return false, err
	}
	there, ended, err := has(quote(tenants) + "." + tenant.IdentityTable)
	return !there || ended, err
}
