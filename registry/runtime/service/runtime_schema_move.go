package service

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/runtimeschema"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn/pgadapter"
)

// This file moves an older database: a release before the schema stego made the tables and the functions of the runtime
// in the schema public. A job that made empty tables beside them would start a service with no members, so it stops
// first, and moves them when the operator asks for it (ST-SUP-RP14-LC29). The move changes no row.

// The faults of the step StepRuntimeSchema. Each one leaves the database as it is.
const (
	RuntimeSchemaNotMoved       = "runtime_schema.not_moved"
	RuntimeSchemaTwoPlaces      = "runtime_schema.two_places"
	RuntimeSchemaUnknownTable   = "runtime_schema.unknown_table"
	RuntimeSchemaForeignOwner   = "runtime_schema.foreign_owner"
	RuntimeSchemaReleaseRunning = "runtime_schema.release_running"
	RuntimeSchemaNotGranted     = "runtime_schema.not_granted"
)

// RuntimeSchemaMovedEvent is the event of the line of a move, with the counts of the tables and the functions.
const RuntimeSchemaMovedEvent = "migrate.runtime_schema.moved"

// RuntimeSchemaOwnSQLEvent is the event of the warning of a move that names the functions which are not of stego and
// whose text still has the old place of a table or a function of stego.
const RuntimeSchemaOwnSQLEvent = "migrate.runtime_schema.own_sql"

var runtimeSchemaRemedies = map[string]string{
	RuntimeSchemaNotMoved: "the tables of stego of a release before are in the schema public: make a backup, stop each process of the service, and run the migration job once with " +
		MoveTablesSetting + "=1; it moves them to the schema stego and keeps each row",
	RuntimeSchemaTwoPlaces: "a table of stego is in the schema public and in the schema stego: look at the rows of both, " +
		"keep the one that the service uses, and remove the other one as the database administrator",
	RuntimeSchemaUnknownTable: "the schema public has a relation with the name of a table of stego that neither stego nor an entity of the service made: " +
		"rename it or move it to another schema as its owner, then run the migration job again",
	RuntimeSchemaForeignOwner: "the schema stego is there and the owner role of the service does not own it: give it to the owner role with ALTER SCHEMA stego OWNER TO, or remove it when it is empty",
	RuntimeSchemaReleaseRunning: "a process of the service runs: scale each deployment of the service to zero, wait until the processes end, " +
		"and run the migration job again",
	RuntimeSchemaNotGranted: "the owner role of the service may not make a schema in the database: as the database administrator, run GRANT CREATE ON DATABASE for the owner role, " +
		"and run the migration job again",
}

// runtimeSchemaRefusal is a refusal of the step: text names the tables and no value of a row, so the job logs it
// (Refusal).
type runtimeSchemaRefusal struct{ class, object, text string }

func (r *runtimeSchemaRefusal) Error() string       { return "service: " + r.text }
func (r *runtimeSchemaRefusal) Refusal() string     { return r.text }
func (r *runtimeSchemaRefusal) FaultClass() string  { return r.class }
func (r *runtimeSchemaRefusal) FaultObject() string { return r.object }
func (r *runtimeSchemaRefusal) FaultRemedy() string { return runtimeSchemaRemedies[r.class] }
func (r *runtimeSchemaRefusal) CauseClass() string  { return "refused" }

// entityColumns are the columns that each table of an entity has in every release, and that no table of the runtime has
// together.
var entityColumns = []string{"id", "created_time", "updated_time"}

// runtimeSchema is the step StepRuntimeSchema, in one transaction as the owner role: it refuses a schema stego of
// another owner and looks for the tables of the runtime in the schema public. With none there it makes the schema with
// its rights (ownSchemaText), and gives false. With such tables it changes nothing: it refuses them, or, when move says
// so, gives true, and the job runs moveRuntimeSchema after each check that can still refuse it.
func runtimeSchema(ctx context.Context, conn *sql.Conn, m Migration, move bool) (bool, error) {
	due := false
	err := lockedStep(ctx, conn, m.OwnerRole, StepRuntimeSchema, func(tx *sql.Tx) error {
		old, err := oldTables(ctx, tx, m)
		if err != nil {
			return err
		}
		if due = len(old) > 0; !due {
			return makeOwnSchema(ctx, tx, m)
		}
		if !move {
			names := tableNames(old)
			return &runtimeSchemaRefusal{class: RuntimeSchemaNotMoved, object: "public." + names[0], text: fmt.Sprintf(
				"the schema public holds %d tables of stego of a release before this one: %s. This release has them in the schema %s. The job changed nothing",
				len(names), strings.Join(names, ", "), runtimeschema.Schema)}
		}
		return nil
	})
	if err != nil || !due {
		return false, err
	}
	// Early, so that a service that runs is told before the job writes to SpiceDB. The move looks again.
	return true, refuseRunning(ctx, conn, m)
}

// moveRuntimeSchema is the step StepRuntimeSchemaMove: it makes the schema stego and moves the tables and the functions
// of the runtime to it in one transaction, with the row of the ledger that keeps each older release away. A move that
// fails changes nothing.
func moveRuntimeSchema(ctx context.Context, conn *sql.Conn, m Migration) error {
	// This look waits, so it holds no lock.
	if err := refuseRunning(ctx, conn, m); err != nil {
		return err
	}
	return lockedStep(ctx, conn, m.OwnerRole, StepRuntimeSchemaMove, func(tx *sql.Tx) error {
		old, err := oldTables(ctx, tx, m)
		if err != nil {
			return err
		}
		if err := makeOwnSchema(ctx, tx, m); err != nil {
			return err
		}
		functions, err := moveObjects(ctx, tx, m, old)
		if err != nil {
			return fmt.Errorf("service: move the tables of stego to the schema %s: %w", runtimeschema.Schema, err)
		}
		if err := recordRuntimeSchema(ctx, tx); err != nil {
			return err
		}
		own, err := ownSQL(ctx, tx, tableNames(old))
		if err != nil {
			return err
		}
		slog.InfoContext(ctx, "migrate: the job moved the tables of stego from the schema public to the schema "+runtimeschema.Schema, otel.SlogEventKey, RuntimeSchemaMovedEvent,
			"tables", len(old), "functions", functions)
		if len(own) > 0 {
			slog.WarnContext(ctx, "migrate: these functions are not of stego, and their text names a table or a function of stego in the schema public, where it is no more: "+strings.Join(own, ", "),
				otel.SlogEventKey, RuntimeSchemaOwnSQLEvent)
		}
		return nil
	})
}

// makeOwnSchema makes the schema stego with its rights, and refuses one of another owner that came between the look of
// oldTables and the statement.
func makeOwnSchema(ctx context.Context, tx *sql.Tx, m Migration) error {
	if _, err := tx.ExecContext(ctx, ownSchemaText(m)); err != nil {
		return err
	}
	var owner string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.pg_get_userbyid(n.nspowner)::text FROM pg_catalog.pg_namespace n WHERE n.nspname = $1", runtimeschema.Schema).Scan(&owner); err != nil {
		return err
	}
	if owner != m.OwnerRole {
		return foreignOwner()
	}
	return nil
}

func foreignOwner() error {
	return &runtimeSchemaRefusal{class: RuntimeSchemaForeignOwner, object: runtimeschema.Schema,
		text: "the schema " + runtimeschema.Schema + " is there, and the owner role of the service does not own it. The job changed nothing"}
}

// recordRuntimeSchema writes the row pgadapter.RuntimeSchemaRow into the migration ledger, when the database has one,
// with no compatible_with set. A release that had the tables in the schema public does not know the row, so its job and
// its service refuse the database before they make or read anything, and never start on empty tables of their own. The
// ledger of this release, and the start of its service, leave the row out.
func recordRuntimeSchema(ctx context.Context, tx *sql.Tx) error {
	var ledger bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('"+LedgerTable+"') IS NOT NULL").Scan(&ledger); err != nil || !ledger {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO "+LedgerTable+" (version, digest) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING", pgadapter.RuntimeSchemaRow, pgadapter.RuntimeSchemaRow)
	return err
}

// catalog reads the catalog: the connection of the job or a transaction on it.
type catalog interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// oldTable is a table of the runtime in the schema public: one of publicTables, or a partition of one.
type oldTable struct {
	name string
	// partition tells that the table is a partition, which the refusal does not name.
	partition bool
}

func tableNames(tables []oldTable) []string {
	var names []string
	for _, t := range tables {
		if !t.partition {
			names = append(names, t.name)
		}
	}
	return names
}

// oldTables gives the tables of the runtime of a release before in the schema public, with their partitions, in the
// order of publicTables. It tells them by their shape, since an entity can have such a name, and refuses what it cannot
// tell:
//   - a table with the columns of each entity (entityColumns) is the table of an entity and stays;
//   - a table with the columns of publicTables that the owner role owns is one of the runtime, and is refused when the
//     schema stego has one of its name too;
//   - any other relation with such a name is refused, but one with a common name (publicTable.common) stays.
func oldTables(ctx context.Context, db catalog, m Migration) ([]oldTable, error) {
	var foreign, granted bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname = $1 AND n.nspowner OPERATOR(pg_catalog.<>) (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = $2)),
  EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname = $1) OR pg_catalog.has_database_privilege($2::name, pg_catalog.current_database(), 'CREATE')`,
		runtimeschema.Schema, m.OwnerRole).Scan(&foreign, &granted); err != nil {
		return nil, err
	}
	if foreign {
		return nil, foreignOwner()
	}
	if !granted {
		return nil, &runtimeSchemaRefusal{class: RuntimeSchemaNotGranted, object: runtimeschema.Schema,
			text: "the owner role " + m.OwnerRole + " may not make the schema " + runtimeschema.Schema + " in this database. The job changed nothing"}
	}
	names := make([]string, len(publicTables))
	for i, t := range publicTables {
		names[i] = t.name
	}
	// Each relation with such a name: its kind, whether the owner role owns it, its columns, and whether the schema
	// stego has one of its name. Each list is one text, as no name here holds a comma.
	rows, err := db.QueryContext(ctx, `SELECT c.relname::text, c.relkind IN ('r', 'p') AND NOT c.relispartition, r.rolname = $2,
  COALESCE((SELECT pg_catalog.string_agg(a.attname::text, ',') FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped), ''),
  EXISTS (SELECT 1 FROM pg_catalog.pg_class o JOIN pg_catalog.pg_namespace s ON s.oid = o.relnamespace WHERE s.nspname = $3 AND o.relname = c.relname)
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
WHERE n.nspname = 'public' AND c.relkind NOT IN ('i', 'I', 't') AND c.relname = ANY(pg_catalog.string_to_array($1, ','))`,
		strings.Join(names, ","), m.OwnerRole, runtimeschema.Schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := map[string]bool{}
	var unknown, twice []string
	for rows.Next() {
		var name, columns string
		var table, owned, both bool
		if err := rows.Scan(&name, &table, &owned, &columns, &both); err != nil {
			return nil, err
		}
		has := strings.Split(columns, ",")
		i := slices.IndexFunc(publicTables, func(t publicTable) bool { return t.name == name })
		switch {
		case table && containsAll(has, entityColumns):
		case publicTables[i].common && (!table || !containsAll(has, publicTables[i].columns)):
		case !table || !owned || !containsAll(has, publicTables[i].columns):
			unknown = append(unknown, name)
		case both:
			twice = append(twice, name)
		default:
			found[name] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, &runtimeSchemaRefusal{class: RuntimeSchemaUnknownTable, object: "public." + unknown[0], text: "the schema public holds " + strings.Join(unknown, ", ") +
			", which have the name of a table of stego and are neither a table that stego made nor the table of an entity. The job changed nothing"}
	}
	if len(twice) > 0 {
		slices.Sort(twice)
		return nil, &runtimeSchemaRefusal{class: RuntimeSchemaTwoPlaces, object: "public." + twice[0], text: "the tables " + strings.Join(twice, ", ") +
			" of stego are in the schema public and in the schema " + runtimeschema.Schema + ". The job takes neither of the two and changed nothing"}
	}
	var tables []oldTable
	for _, name := range names {
		if found[name] {
			tables = append(tables, oldTable{name: name})
		}
	}
	return tables, nil
}

func containsAll(has, want []string) bool {
	for _, w := range want {
		if !slices.Contains(has, w) {
			return false
		}
	}
	return true
}

// sessionSample is the time between two looks at the sessions of the roles of the service. A process that runs keeps a
// session of its pool, and the pod of a new release that waits for this job opens one only for a moment.
const sessionSample = 2 * time.Second

// refuseRunning refuses while a process of the service runs: a release before this one reads and writes the tables at
// their old place. It reads the release reports, when the database has their table, and then the sessions of the roles
// of the service, as a service with no schema change has no reports.
func refuseRunning(ctx context.Context, db catalog, m Migration) error {
	refuse := func(what string) error {
		return &runtimeSchemaRefusal{class: RuntimeSchemaReleaseRunning, object: "stego_schema.releases",
			text: "the tables of stego move only while the service is stopped, and " + what + ". The job changed nothing"}
	}
	var reports bool
	if err := db.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('stego_schema.releases') IS NOT NULL").Scan(&reports); err != nil {
		return err
	}
	if reports {
		var running int64
		if err := db.QueryRowContext(ctx, `SELECT pg_catalog.count(*) FROM stego_schema.releases r
WHERE r.seen_at > pg_catalog.clock_timestamp() - r.every_ms * $1::integer * interval '1 millisecond'`, lease.ReleaseWindow).Scan(&running); err != nil {
			return err
		}
		if running > 0 {
			return refuse(fmt.Sprintf("%d processes of it reported in the last seconds", running))
		}
	}
	var kept []int64
	for look := range 3 {
		if look > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(sessionSample):
			}
		}
		open, err := serviceSessions(ctx, db, m)
		if err != nil {
			return err
		}
		if look == 0 {
			kept = open
		}
		kept = slices.DeleteFunc(kept, func(pid int64) bool { return !slices.Contains(open, pid) })
		if len(kept) == 0 {
			return nil
		}
	}
	return refuse(fmt.Sprintf("%d sessions of its roles stay open in the database", len(kept)))
}

// serviceSessions gives the process IDs of the sessions of the login roles of the service in this database.
func serviceSessions(ctx context.Context, db catalog, m Migration) ([]int64, error) {
	roles := []string{m.RuntimeRole, m.WorkerRole}
	if m.Parts != nil {
		roles = append(roles, m.Parts.RelayRole)
	}
	rows, err := db.QueryContext(ctx, `SELECT a.pid FROM pg_catalog.pg_stat_activity a
WHERE a.datname = pg_catalog.current_database() AND a.pid <> pg_catalog.pg_backend_pid() AND a.usename::text = ANY(pg_catalog.string_to_array($1, ','))`, strings.Join(roles, ","))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var open []int64
	for rows.Next() {
		var pid int64
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		open = append(open, pid)
	}
	return open, rows.Err()
}

// publicFunction is a function of the runtime in the schema public: its signature with the types of its arguments, and
// its owner.
type publicFunction struct{ name, signature, owner string }

// moveObjects moves tables with their partitions and the functions of publicFunctions to the schema stego in tx, and
// writes the new place into the bodies of the functions of the runtime. PostgreSQL moves the indexes, the constraints,
// the row types and the identity sequences of a table with it, and keeps its rows, policies, triggers, foreign keys and
// grants, which hold no name of a schema. It gives the count of the functions.
func moveObjects(ctx context.Context, tx *sql.Tx, m Migration, tables []oldTable) (int, error) {
	schema := quote(runtimeschema.Schema)
	names := tableNames(tables)
	partitions, err := texts(ctx, tx, `WITH RECURSIVE parts(oid) AS (
  SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class p ON p.oid = i.inhparent JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
  WHERE n.nspname = 'public' AND p.relname = ANY(pg_catalog.string_to_array($1, ','))
  UNION SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN parts ON parts.oid = i.inhparent)
SELECT c.relname::text FROM parts JOIN pg_catalog.pg_class c ON c.oid = parts.oid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY 1`, strings.Join(names, ","))
	if err != nil {
		return 0, err
	}
	for _, name := range slices.Concat(names, partitions) {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE "+quote("public")+"."+quote(name)+" SET SCHEMA "+schema); err != nil {
			return 0, err
		}
	}
	functions, err := oldFunctions(ctx, tx, m, names)
	if err != nil {
		return 0, err
	}
	for _, f := range functions {
		if err := asFunctionOwner(ctx, tx, m, f.owner, schema, "ALTER FUNCTION "+quote("public")+"."+f.signature+" SET SCHEMA "+schema); err != nil {
			return 0, err
		}
		if !slices.Contains(names, f.name) {
			names = append(names, f.name)
		}
	}
	return len(functions), rewriteBodies(ctx, tx, m, slices.Concat(names, partitions))
}

// functionOwners are the roles of the service that own functions of the runtime: the owner role, and the two roles that
// it can become and that never log in.
func functionOwners(m Migration) []string {
	return []string{m.OwnerRole, m.PurgeRole, m.OutboxRelayRole}
}

// oldFunctions gives the functions of publicFunctions in the schema public that a role of the service owns. The trigger
// function of a table that stays is one of an entity with such a name, so it stays too. The
// functions of the ledger of money have common names, so they move only with a table of it.
func oldFunctions(ctx context.Context, db catalog, m Migration, moved []string) ([]publicFunction, error) {
	names := publicFunctions
	if !slices.ContainsFunc(publicTables, func(t publicTable) bool { return t.common && slices.Contains(moved, t.name) }) {
		names = slices.DeleteFunc(slices.Clone(names), func(name string) bool { return strings.HasPrefix(name, "ledger_") })
	}
	rows, err := db.QueryContext(ctx, `SELECT p.proname::text, pg_catalog.quote_ident(p.proname) || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')', r.rolname::text
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE n.nspname = 'public' AND p.prokind = 'f' AND p.proname = ANY(pg_catalog.string_to_array($1, ',')) AND r.rolname = ANY(pg_catalog.string_to_array($2, ','))
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid WHERE t.tgfoid = p.oid AND c.relnamespace = n.oid)
ORDER BY 1, 2`, strings.Join(names, ","), strings.Join(functionOwners(m), ","))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var functions []publicFunction
	for rows.Next() {
		var f publicFunction
		if err := rows.Scan(&f.name, &f.signature, &f.owner); err != nil {
			return nil, err
		}
		functions = append(functions, f)
	}
	return functions, rows.Err()
}

// asFunctionOwner runs a statement on a function of schema as its owner. PostgreSQL wants the right CREATE on the schema
// for it, which a role other than the owner role gets for the one statement only.
func asFunctionOwner(ctx context.Context, tx *sql.Tx, m Migration, owner, schema, statement string) error {
	statements := []string{statement}
	if owner != m.OwnerRole {
		statements = []string{"GRANT CREATE ON SCHEMA " + schema + " TO " + quote(owner), "SET LOCAL ROLE " + quote(owner), statement,
			"SET LOCAL ROLE " + quote(m.OwnerRole), "REVOKE CREATE ON SCHEMA " + schema + " FROM " + quote(owner)}
	}
	for _, s := range statements {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// rewriteBodies writes the schema stego in place of public before each name of names in the body of each function of
// the runtime, such as stego_schema.backfill_checkpoint, which no later text of the job makes again. The definition
// comes from the catalog, so the function keeps its search path, its security and its owner, and CREATE OR REPLACE
// keeps its rights. A function in the schema stego names no other schema public than the one it was in, so its texts
// 'public' and '"public"', from which it builds a statement, change too.
func rewriteBodies(ctx context.Context, tx *sql.Tx, m Migration, names []string) error {
	old := publicNames(names)
	rows, err := tx.QueryContext(ctx, `SELECT pg_catalog.quote_ident(n.nspname), n.nspname = $1, r.rolname::text, pg_catalog.pg_get_functiondef(p.oid)
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE (n.nspname = $1 OR pg_catalog.starts_with(n.nspname, $2)) AND p.prokind = 'f' AND r.rolname = ANY(pg_catalog.string_to_array($3, ',')) AND pg_catalog.strpos(p.prosrc, 'public') > 0
ORDER BY p.oid`, runtimeschema.Schema, runtimeschema.Prefix, strings.Join(functionOwners(m), ","))
	if err != nil {
		return err
	}
	defer rows.Close()
	type definition struct{ schema, owner, text string }
	var changed []definition
	for rows.Next() {
		var d definition
		var own bool
		if err := rows.Scan(&d.schema, &own, &d.owner, &d.text); err != nil {
			return err
		}
		text := old.ReplaceAllString(d.text, runtimeschema.Schema+".$1")
		if own {
			text = strings.NewReplacer("'public'", "'"+runtimeschema.Schema+"'", `'"public"'`, `'"`+runtimeschema.Schema+`"'`).Replace(text)
		}
		if text != d.text {
			d.text = text
			changed = append(changed, d)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range changed {
		if err := asFunctionOwner(ctx, tx, m, d.owner, d.schema, d.text); err != nil {
			return err
		}
	}
	return nil
}

// ownSQL gives the functions of every other schema whose text names a table of moved or a function of the runtime in the
// schema public, such as a function of an operator: the move does not change them, and they fail when they run.
func ownSQL(ctx context.Context, db catalog, moved []string) ([]string, error) {
	return texts(ctx, db, `SELECT p.oid::pg_catalog.regprocedure::text FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', $1) AND NOT pg_catalog.starts_with(n.nspname, $2)
  AND p.prosrc ~ $3 ORDER BY 1`, runtimeschema.Schema, runtimeschema.Prefix, `(\mpublic|"public")\."?(`+strings.Join(slices.Concat(moved, publicFunctions), "|")+`)\M`)
}

// publicNames matches each name of names with the schema public before it, each part quoted or not.
func publicNames(names []string) *regexp.Regexp {
	return regexp.MustCompile(`(?:\bpublic|"public")\."?(` + strings.Join(names, "|") + `)\b"?`)
}

// texts reads the one text column of a query.
func texts(ctx context.Context, db catalog, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		out = append(out, text)
	}
	return out, rows.Err()
}
