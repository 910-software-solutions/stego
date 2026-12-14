package check_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/tables-check/boards"
	"example.com/tables-check/boardsbase"
	"example.com/tables-check/boardsnote"
	"example.com/tables-check/boardsrn"
	"example.com/tables-check/boardsrnbase"
	"example.com/tables-check/boardsrnc"
	"example.com/tables-check/boardsrt"
	"example.com/tables-check/boardsrtbase"
	"example.com/tables-check/boardsrtc"
	"example.com/tables-check/boardsslug"
	"example.com/tables-check/bounds"
	"example.com/tables-check/invstep"
	"example.com/tables-check/previous"
	"example.com/tables-check/storage"
	"example.com/tables-check/tenancy"
	"example.com/tables-check/uniquebase"
	"example.com/tables-check/widgets"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	runtimetenant "github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// server opens the PostgreSQL server of STEGO_TEST_POSTGRES_DSN as its administrator and drops the roles of the
// tenancy component when the test ends, because roles belong to the server and not to one database.
func server(t *testing.T) (*pgx.ConnConfig, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Fatal("STEGO_TEST_POSTGRES_DSN names no PostgreSQL server")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() {
		for _, role := range []string{tenancy.RuntimeRole, tenancy.OwnerRole} {
			if _, err := admin.Exec("DROP ROLE IF EXISTS " + pgx.Identifier{role}.Sanitize()); err != nil {
				t.Error(err)
			}
		}
		admin.Close()
	})
	return cfg, admin
}

// database makes a new database with the roles of the tenancy component, and gives the administrator's
// connection to it. It is dropped before the roles.
func database(t *testing.T, cfg *pgx.ConnConfig, admin *sql.DB) (*pgx.ConnConfig, *sql.DB) {
	t.Helper()
	name := "tables_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE DATABASE " + pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	own := cfg.Copy()
	own.Database = name
	db := stdlib.OpenDB(*own)
	t.Cleanup(func() {
		db.Close()
		// The drop gets 30 seconds, and a drop that fails is logged: the cleanup alone never fails the test.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Logf("pgtest: cleanup failed: drop the database %s: %v", name, err)
		}
	})
	if _, err := db.Exec(tenancy.Roles); err != nil {
		t.Fatalf("role migration: %v", err)
	}
	return own, db
}

// migrate runs the migration job of one release as the owner role, on one connection so that SET ROLE holds for
// every statement, and then grants the runtime role the access that the adapter declares in accessFile.
func migrate(t *testing.T, cfg *pgx.ConnConfig, admin *sql.DB, run func(context.Context, *sql.Conn) error, accessFile string) {
	t.Helper()
	ctx := context.Background()
	job := stdlib.OpenDB(*cfg)
	defer job.Close()
	conn, err := job.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, conn); err != nil {
		t.Fatalf("migrate as the owner role: %v", err)
	}
	data, err := os.ReadFile(accessFile)
	if err != nil {
		t.Fatal(err)
	}
	var objects []struct {
		Schema, Name, Kind string
		Privileges         []string
	}
	if err := json.Unmarshal(data, &objects); err != nil {
		t.Fatal(err)
	}
	for _, object := range objects {
		if len(object.Privileges) == 0 {
			continue
		}
		kind := "TABLE"
		if object.Kind == "sequence" {
			kind = "SEQUENCE"
		}
		statement := "GRANT " + strings.Join(object.Privileges, ", ") + " ON " + kind + " " + pgx.Identifier{object.Schema, object.Name}.Sanitize() + " TO " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()
		if _, err := admin.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if _, err := admin.Exec("GRANT USAGE ON SCHEMA stego_schema TO " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
}

// catalogQueries read the schema of the service's two schemas from pg_catalog in a fixed order: the relations
// with their row-level security, owner and grants, the columns with their types, nullability and defaults by
// name, the constraints, the indexes, the triggers, the policies and the ledger rows without their apply time.
var catalogQueries = []string{
	`SELECT n.nspname, c.relname, c.relkind::text, c.relrowsecurity, c.relforcerowsecurity, pg_catalog.pg_get_userbyid(c.relowner), coalesce(c.relacl::text, '')
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('public', 'stego_schema') ORDER BY 1, 2`,
	`SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull, coalesce(pg_catalog.pg_get_expr(d.adbin, d.adrelid), '')
FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE n.nspname IN ('public', 'stego_schema') AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped ORDER BY 1, 2`,
	`SELECT c.relname, k.conname, k.contype::text, pg_catalog.pg_get_constraintdef(k.oid)
FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid = k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('public', 'stego_schema') ORDER BY 1, 2`,
	`SELECT schemaname, tablename, indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname IN ('public', 'stego_schema') ORDER BY 1, 2, 3`,
	`SELECT c.relname, t.tgname, pg_catalog.pg_get_triggerdef(t.oid)
FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('public', 'stego_schema') AND NOT t.tgisinternal ORDER BY 1, 2`,
	`SELECT schemaname, tablename, policyname, permissive, roles::text, cmd, coalesce(qual, ''), coalesce(with_check, '')
FROM pg_catalog.pg_policies WHERE schemaname IN ('public', 'stego_schema') ORDER BY 1, 2, 3`,
	`SELECT version, digest FROM stego_schema.migrations ORDER BY version`,
}

// catalog reads the catalog of the database as lines of text, one for each row of catalogQueries.
func catalog(t *testing.T, db *sql.DB) []string {
	t.Helper()
	var lines []string
	for i, query := range catalogQueries {
		rows, err := db.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for j := range values {
				pointers[j] = &values[j]
			}
			if err := rows.Scan(pointers...); err != nil {
				t.Fatal(err)
			}
			parts := make([]string, len(values))
			for j, value := range values {
				parts[j] = fmt.Sprint(value)
			}
			lines = append(lines, fmt.Sprintf("%d|%s", i, strings.Join(parts, "|")))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	return lines
}

// column is one column of a table as pg_catalog states it.
type column struct {
	Name, Type, Default string
	NotNull             bool
}

// columns reads the columns of a table of public in their order in the table.
func columns(t *testing.T, db *sql.DB, table string) []column {
	t.Helper()
	rows, err := db.Query(`SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull, coalesce(pg_catalog.pg_get_expr(d.adbin, d.adrelid), '')
FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, "public."+table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []column
	for rows.Next() {
		var c column
		if err := rows.Scan(&c.Name, &c.Type, &c.NotNull, &c.Default); err != nil {
			t.Fatal(err)
		}
		found = append(found, c)
	}
	return found
}

// insertOrder writes one Order row as the runtime role in a transaction of the tenant, as a generated command
// does, and gives the version and the token the row got.
func insertOrder(t *testing.T, db *sql.DB, tenant, sku string) (int64, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	var version int64
	var token string
	if err := tx.QueryRow(`INSERT INTO public."orders" ("id", "sku", "qty") VALUES ($1, $2, 3) RETURNING "version", "authz_token"`,
		uuid.Must(uuid.NewV7()).String(), sku).Scan(&version, &token); err != nil {
		t.Fatalf("insert an order as the runtime role: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return version, token
}

// write runs statement as the runtime role in a transaction of the tenant and gives the SQLSTATE of its error, or
// "" when it commits.
func write(t *testing.T, db *sql.DB, tenant, statement string, args ...any) string {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(statement, args...); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return pgErr.Code
		}
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return ""
}

// writeMarked runs one statement as write does, in a transaction of the release of a schema step, which sets the
// writer marker stego.schema_step to the open changes of the release first (ST-SUP-RC01-OC23).
func writeMarked(t *testing.T, db *sql.DB, tenant, marker, statement string, args ...any) string {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true), pg_catalog.set_config('stego.schema_step', $2, true)", tenant, marker); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(statement, args...); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return pgErr.Code
		}
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return ""
}

// longField is a field whose check constraint name is longer than PostgreSQL keeps.
const longField = "a_long_field_name_that_pushes_the_check_name_past_the_limit"

func TestTables(t *testing.T) {
	cfg, admin := server(t)

	t.Run("ST-SUP-RC01-OC41-T01 The tables are SQL from the declaration, with no store", func(t *testing.T) {
		freshCfg, fresh := database(t, cfg, admin)
		migrate(t, freshCfg, fresh, func(ctx context.Context, conn *sql.Conn) error { return storage.Migrate(ctx, conn) }, "access.json")

		want := []column{
			{Name: "tenant_id", Type: "text", NotNull: true, Default: "current_setting('app.tenant'::text)"},
			{Name: "id", Type: "uuid", NotNull: true},
			{Name: "sku", Type: "text", NotNull: true},
			{Name: "qty", Type: "bigint", NotNull: true},
			{Name: "created_time", Type: "timestamp with time zone", NotNull: true, Default: "now()"},
			{Name: "updated_time", Type: "timestamp with time zone", NotNull: true, Default: "now()"},
			{Name: "version", Type: "bigint", NotNull: true, Default: "1"},
			{Name: "authz_token", Type: "text", NotNull: true, Default: "''::text"},
		}
		got := columns(t, fresh, "orders")
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("the table orders does not match the declaration:\n got %v\nwant %v", got, want)
		}
		rows, err := fresh.Query(`SELECT ic.relname, i.indisprimary, a.attname FROM pg_catalog.pg_index i
JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
WHERE i.indrelid = 'public.orders'::regclass`)
		if err != nil {
			t.Fatal(err)
		}
		indexes, primary := 0, false
		for rows.Next() {
			var index, first string
			var isPrimary bool
			if err := rows.Scan(&index, &isPrimary, &first); err != nil {
				t.Fatal(err)
			}
			indexes++
			primary = primary || isPrimary
			if first != "tenant_id" {
				t.Errorf("the index %s of orders starts with %s, not with the tenant column", index, first)
			}
		}
		rows.Close()
		if !primary || indexes < 2 {
			t.Errorf("orders has %d indexes, the primary key %v; want the primary key and the unique index of sku", indexes, primary)
		}
		if version, token := insertOrder(t, fresh, "tenant-a", "sku-1"); version != 1 || token != "" {
			t.Errorf("a new row has the version %d and the token %q; want 1 and no token", version, token)
		}

		// The upgraded database: the migration job of the release before this one runs, the service writes a row,
		// and then the migration job of this release runs on the same database.
		upgradedCfg, upgraded := database(t, cfg, admin)
		migrate(t, upgradedCfg, upgraded, func(ctx context.Context, conn *sql.Conn) error { return previous.Migrate(ctx, conn) }, "access.json")
		insertOrder(t, upgraded, "tenant-a", "sku-1")
		migrate(t, upgradedCfg, upgraded, func(ctx context.Context, conn *sql.Conn) error { return storage.Migrate(ctx, conn) }, "access.json")
		var kept int
		if err := upgraded.QueryRow(`SELECT count(*) FROM public."orders"`).Scan(&kept); err != nil || kept != 1 {
			t.Errorf("the upgraded database keeps %d rows, error %v; want 1", kept, err)
		}
		freshCatalog, upgradedCatalog := catalog(t, fresh), catalog(t, upgraded)
		if strings.Join(freshCatalog, "\n") != strings.Join(upgradedCatalog, "\n") {
			t.Errorf("a new database and an upgraded one differ (ST-GEN-INV35):\nnew:\n%s\nupgraded:\n%s",
				strings.Join(freshCatalog, "\n"), strings.Join(upgradedCatalog, "\n"))
		}
		if len(freshCatalog) == 0 {
			t.Error("the catalog is empty")
		}
	})

	t.Run("ST-SUP-RC01-OC41-T02 Each field type and constraint is a column that PostgreSQL holds", func(t *testing.T) {
		cfg, db := database(t, cfg, admin)
		migrate(t, cfg, db, func(ctx context.Context, conn *sql.Conn) error { return widgets.Migrate(ctx, conn) }, "widgets_access.json")
		types := map[string]string{}
		for _, c := range columns(t, db, "widgets") {
			types[c.Name] = fmt.Sprint(c.Type, " ", c.NotNull)
		}
		want := map[string]string{"tenant_id": "text true", "id": "uuid true", "name": "character varying(64) true", "kind": "text true",
			"weight": "double precision true", "ratio": "real false", "count": "integer true", "total": "bigint true", "active": "boolean true",
			"payload": "jsonb false", "blob": "bytea false", "seen": "timestamp with time zone false", "code": "text true", "serial": "text true",
			"version": "bigint true", "authz_token": "text true", longField: "text false", "created_time": "timestamp with time zone true", "updated_time": "timestamp with time zone true"}
		if fmt.Sprint(types) != fmt.Sprint(want) {
			t.Errorf("the columns of widgets:\n got %v\nwant %v", types, want)
		}
		insert := `INSERT INTO public."widgets" ("id", "name", "kind", "weight", "count", "total", "code", "serial") VALUES ($1, $2, $3, $4, 1, 2, $5, $6)`
		first := uuid.Must(uuid.NewV7()).String()
		if code := write(t, db, "tenant-a", insert, first, "first", "small", 1.5, "c1", "s1"); code != "" {
			t.Fatalf("a valid widget is refused with %s", code)
		}
		refused := map[string][]any{
			"an enum value that is not declared": {uuid.NewString(), "second", "huge", 1.5, "c2", "s2"},
			"a name under its min_length":        {uuid.NewString(), "x", "small", 1.5, "c3", "s3"},
			"a weight over its max":              {uuid.NewString(), "third", "small", 1001.0, "c4", "s4"},
			"a weight that is not a number":      {uuid.NewString(), "fourth", "small", "NaN", "c5", "s5"},
		}
		for name, args := range refused {
			if code := write(t, db, "tenant-a", insert, args...); code != "23514" {
				t.Errorf("%s: SQLSTATE %q, want the check violation 23514", name, code)
			}
		}
		if code := write(t, db, "tenant-a", insert, uuid.NewString(), "first", "large", 1.5, "c6", "s6"); code != "23505" {
			t.Errorf("a second widget named first of one tenant: SQLSTATE %q, want the unique violation 23505", code)
		}
		if code := write(t, db, "tenant-a", insert, uuid.NewString(), "fifth", "small", 1.5, "c1", "s7"); code != "23505" {
			t.Errorf("a second widget of the unique_composite code c1 and kind small: SQLSTATE %q, want 23505", code)
		}
		if code := write(t, db, "tenant-b", insert, uuid.NewString(), "first", "small", 1.5, "c1", "s1"); code != "" {
			t.Errorf("the name first of another tenant is refused with %s: the tenant column does not lead the unique index", code)
		}
		catalogID := uuid.NewString()
		if _, err := db.Exec(`INSERT INTO public."catalogs" ("id", "code") VALUES ($1, 'shared')`, catalogID); err != nil {
			t.Fatal(err)
		}
		order := `INSERT INTO public."orders" ("id", "widget_id", "catalog_id") VALUES ($1, $2, $3)`
		if code := write(t, db, "tenant-a", order, uuid.NewString(), first, catalogID); code != "" {
			t.Errorf("an order of the tenant's own widget is refused with %s", code)
		}
		if code := write(t, db, "tenant-b", order, uuid.NewString(), first, catalogID); code != "23503" {
			t.Errorf("an order of tenant-b that names a widget of tenant-a: SQLSTATE %q, want the foreign key violation 23503", code)
		}
	})
	t.Run("ST-SUP-RC01-OC12-T09 The schema manifest is the model of the migrations, which PostgreSQL holds", func(t *testing.T) {
		cfg, db := database(t, cfg, admin)
		migrate(t, cfg, db, func(ctx context.Context, conn *sql.Conn) error { return widgets.Migrate(ctx, conn) }, "widgets_access.json")
		// The runtime role reads the catalog, as the service runtime does at startup.
		runtime := cfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		if _, err := db.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		ctx := context.Background()
		if err := manifest.Check(ctx, reader, owned(widgets.SchemaManifest)); err != nil {
			t.Fatalf("the database that the migrations made does not hold the schema manifest: %v", err)
		}
		// The bounds of each shape: each CHECK definition of the manifest is the text that PostgreSQL writes.
		boundsCfg, boundsDB := database(t, cfg, admin)
		migrate(t, boundsCfg, boundsDB, func(ctx context.Context, conn *sql.Conn) error { return bounds.Migrate(ctx, conn) }, "bounds_access.json")
		if _, err := boundsDB.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		boundsRuntime := boundsCfg.Copy()
		boundsRuntime.User, boundsRuntime.Password = tenancy.RuntimeRole, "tables-check"
		boundsReader := stdlib.OpenDB(*boundsRuntime)
		defer boundsReader.Close()
		if err := manifest.Check(ctx, boundsReader, owned(bounds.SchemaManifest)); err != nil {
			t.Fatalf("the database of the bounds does not hold the schema manifest: %v", err)
		}
		if _, err := db.Exec(`ALTER TABLE public."orders" DROP CONSTRAINT "orders_widget_id_fkey"`); err != nil {
			t.Fatal(err)
		}
		if err := manifest.Check(ctx, reader, owned(widgets.SchemaManifest)); !errors.Is(err, manifest.ErrNotSatisfied) ||
			!strings.Contains(err.Error(), "table public.orders: constraint orders_widget_id_fkey is missing") {
			t.Fatalf("a dropped foreign key gave %v, want the fault that names it", err)
		}
	})

	t.Run("ST-SUP-RC01-OC40-T04 The schema manifest names the tenant key of each owned table, which holds on PostgreSQL with row-level security", func(t *testing.T) {
		cfg, db := database(t, cfg, admin)
		migrate(t, cfg, db, func(ctx context.Context, conn *sql.Conn) error { return widgets.Migrate(ctx, conn) }, "widgets_access.json")
		insert := `INSERT INTO public."widgets" ("tenant_id", "id", "name", "kind", "weight", "count", "total", "code", "serial") VALUES ($1, $2, $3, 'small', 1.5, 1, 2, $4, $4)`
		if code := write(t, db, "tenant-a", insert, "tenant-a", uuid.NewString(), "before", "c-before"); code != "" {
			t.Fatalf("a widget of tenant-a before the key: %s", code)
		}
		if keys := addTenantKeys(t, db, widgets.SchemaManifest, "tenant-a", "tenant-b"); keys != 2 {
			t.Fatalf("the manifest of widgets names %d tenant keys, want one for each of the owned tables widgets and orders", keys)
		}
		if _, err := db.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := cfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		if err := manifest.Check(context.Background(), reader, keyed(widgets.SchemaManifest)); err != nil {
			t.Fatalf("the database with the tenant keys does not hold the schema manifest: %v", err)
		}
		// The key of each owned table refers to the tenant list with NO ACTION, and an index of the table leads with
		// the tenant column; the shared table catalogs has no key.
		rows, err := db.Query(`SELECT c.relname, k.confdeltype::text || k.confupdtype::text, EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] WHERE i.indrelid = c.oid AND a.attname = 'tenant_id' AND i.indisvalid AND i.indpred IS NULL)
FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
WHERE k.contype = 'f' AND k.confrelid = 'public.stego_tenants'::regclass ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		var keyedTables []string
		for rows.Next() {
			var table, actions string
			var led bool
			if err := rows.Scan(&table, &actions, &led); err != nil {
				t.Fatal(err)
			}
			keyedTables = append(keyedTables, table)
			if actions != "aa" || !led {
				t.Errorf("the tenant key of %s has the actions %s and an index led by the tenant column %v, want aa and true", table, actions, led)
			}
		}
		rows.Close()
		if !slices.Equal(keyedTables, []string{"orders", "widgets"}) {
			t.Errorf("the tables with a tenant key are %v, want orders and widgets", keyedTables)
		}
		// The WITH CHECK of the tenant policy refuses a row of another tenant, listed or not, and the key refuses a
		// row of an unlisted tenant of the transaction.
		for _, other := range []string{"tenant-b", "tenant-z"} {
			if code := write(t, db, "tenant-a", insert, other, uuid.NewString(), "other-"+other, "c-"+other); code != "42501" {
				t.Errorf("a widget of tenant-a for %s: SQLSTATE %q, want the row-level security refusal 42501", other, code)
			}
		}
		if code := write(t, db, "tenant-z", insert, "tenant-z", uuid.NewString(), "unlisted", "c-unlisted"); code != "23503" {
			t.Errorf("a widget of the unlisted tenant-z: SQLSTATE %q, want the foreign key violation 23503", code)
		}
		if code := write(t, db, "tenant-a", insert, "tenant-a", uuid.NewString(), "after", "c-after"); code != "" {
			t.Errorf("a widget of the listed tenant-a: SQLSTATE %q", code)
		}
	})

	t.Run("ST-SUP-RC01-OC12-T10 The schema manifest names each search index as a lookup index, and a database without one does not satisfy it", func(t *testing.T) {
		noteCfg, noted := database(t, cfg, admin)
		migrate(t, noteCfg, noted, func(ctx context.Context, conn *sql.Conn) error { return boardsnote.Migrate(ctx, conn) }, "boardsnote_access.json")
		if _, err := noted.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := noteCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		ctx := context.Background()
		if err := manifest.Check(ctx, reader, owned(boardsnote.SchemaManifest)); err != nil {
			t.Fatalf("the database that the migrations made does not hold the schema manifest: %v", err)
		}
		// Decision on ST-SUP-Q123 (b): a dropped search index is a fault of the class other, which a start alerts and
		// the migration job refuses (ST-SUP-RP14-LC06, ST-SUP-RP14-LC03).
		for _, c := range []struct{ name, change, fault string }{
			{"a dropped search index", `DROP INDEX public."boards_note_search"`, "table public.boards: index boards_note_search is missing"},
			{"a search index on other columns", `CREATE INDEX "boards_note_search" ON public."boards" ("note")`,
				"table public.boards: index boards_note_search does not have the columns (tenant_id, note) of the manifest"},
		} {
			if _, err := noted.Exec(c.change); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			err := manifest.Check(ctx, reader, owned(boardsnote.SchemaManifest))
			var mismatch *manifest.Mismatch
			if !errors.As(err, &mismatch) || len(mismatch.Faults) != 1 || mismatch.Faults[0] != c.fault || manifest.FaultClass(mismatch.Faults[0]) != "other" {
				t.Errorf("%s: Check gave %v, want the one fault %q of the class other", c.name, err, c.fault)
			}
		}
		if _, err := noted.Exec(`DROP INDEX public."boards_note_search"; CREATE INDEX "boards_note_search" ON public."boards" ("tenant_id", "note")`); err != nil {
			t.Fatal(err)
		}
		if err := manifest.Check(ctx, reader, owned(boardsnote.SchemaManifest)); err != nil {
			t.Fatalf("Check refused the restored database: %v", err)
		}
	})

	// renamed migrates the release before the rename, writes the board first with the title "first" as that
	// release, and migrates the rename at expand; it gives the database and the ID of the board.
	renamed := func(t *testing.T) (*pgx.ConnConfig, *sql.DB, string) {
		t.Helper()
		upCfg, up := database(t, cfg, admin)
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrnbase.Migrate(ctx, conn) }, "boardsrnbase_access.json")
		first := uuid.Must(uuid.NewV7()).String()
		if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES ($1, 'first')`, first); code != "" {
			t.Fatalf("the release before writes no board: %s", code)
		}
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrn.Migrate(ctx, conn) }, "boardsrn_access.json")
		return upCfg, up, first
	}
	// pair reads the old and the new column of the board id.
	pair := func(t *testing.T, db *sql.DB, id string) (sql.NullString, sql.NullString) {
		t.Helper()
		var title, heading sql.NullString
		if err := db.QueryRow(`SELECT "title", "heading" FROM public."boards" WHERE "id" = $1`, id).Scan(&title, &heading); err != nil {
			t.Fatal(err)
		}
		return title, heading
	}
	// backfill moves the rows of tenant-a whose new column is unset as the backfill batch does, as the owner role with
	// the backfill setting of the change, and gives the SQLSTATE of the validation of the completeness CHECK of the
	// generated copy that follows it, or empty when it passes.
	backfill := func(t *testing.T, db *sql.DB, move bool) string {
		t.Helper()
		copy := boardsrn.BackfillCopies[0]
		if move {
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(),
				"SELECT pg_catalog.set_config('stego.backfill_change', '" + copy.Change + "', true), pg_catalog.set_config('app.tenant', 'tenant-a', true)",
				`UPDATE public."boards" SET "heading" = "title" WHERE "heading" IS NULL`} {
				if _, err := tx.Exec(statement); err != nil {
					t.Fatalf("%.60s: %v", statement, err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(copy.Validate()); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) {
				return pgErr.Code
			}
			t.Fatal(err)
		}
		return ""
	}
	// next is a write of the release of the rename: its transactions set the writer marker to its open changes.
	next := func(t *testing.T, db *sql.DB, statement string, args ...any) string {
		t.Helper()
		return writeMarked(t, db, "tenant-a", strings.Join(boardsrn.SchemaSteps, ","), statement, args...)
	}

	t.Run("ST-GEN-UC12-R02-T02 The expand migration of a rename keeps the old column and adds the new one nullable, with its CHECK, its indexes and the sync trigger", func(t *testing.T) {
		_, up, _ := renamed(t)
		var notNull, newNotNull bool
		var newDefault sql.NullString
		if err := up.QueryRow(`SELECT a.attnotnull FROM pg_catalog.pg_attribute a WHERE a.attrelid = 'public.boards'::regclass AND a.attname = 'title'`).Scan(&notNull); err != nil || !notNull {
			t.Errorf("the old column title is not NOT NULL any more (%v)", err)
		}
		if err := up.QueryRow(`SELECT a.attnotnull, pg_catalog.pg_get_expr(d.adbin, d.adrelid) FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid = 'public.boards'::regclass AND a.attname = 'heading'`).Scan(&newNotNull, &newDefault); err != nil || newNotNull || newDefault.Valid {
			t.Errorf("the new column heading is NOT NULL %v with the default %v (error %v), want nullable with no default", newNotNull, newDefault, err)
		}
		var indexes []string
		rows, err := up.Query(`SELECT indexname FROM pg_catalog.pg_indexes WHERE schemaname = 'public' AND tablename = 'boards' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			indexes = append(indexes, name)
		}
		rows.Close()
		for _, column := range []string{"title", "heading"} {
			if !slices.ContainsFunc(indexes, func(n string) bool { return strings.Contains(n, column) }) {
				t.Errorf("the table has the indexes %v, with no search index of %s", indexes, column)
			}
		}
		// title is unique: both columns have their unique key, valid, while both releases run (decision on ST-GEN-Q18 (a)).
		var keys int
		if err := up.QueryRow(`SELECT count(*) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
WHERE i.indrelid = 'public.boards'::regclass AND i.indisunique AND i.indisvalid AND c.relname IN ('boards_title_key', 'boards_heading_key')`).Scan(&keys); err != nil || keys != 2 {
			t.Errorf("the table has %d valid unique keys of title and heading (error %v), want 2", keys, err)
		}
		var checks int
		if err := up.QueryRow(`SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid = 'public.boards'::regclass AND contype = 'c' AND convalidated AND pg_catalog.pg_get_constraintdef(oid) LIKE '%heading%'`).Scan(&checks); err != nil || checks != 1 {
			t.Errorf("the new column has %d validated CHECK constraints (error %v), want 1", checks, err)
		}
		var triggers int
		if err := up.QueryRow(`SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.boards'::regclass AND NOT tgisinternal AND tgname = 'boards_heading_sync'`).Scan(&triggers); err != nil || triggers != 1 {
			t.Errorf("the table has %d sync triggers boards_heading_sync (error %v), want 1", triggers, err)
		}
	})

	t.Run("ST-SUP-RC01-OC23-T01 The sync trigger copies from the column that changed and refuses only two changes that differ", func(t *testing.T) {
		_, up, first := renamed(t)
		if title, heading := pair(t, up, first); title.String != "first" || heading.Valid {
			t.Fatalf("before the backfill the board of the release before is %v, %v; want first and no new value", title, heading)
		}
		before, after := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
		// The release before writes only the old column; the trigger copies it into the new one.
		if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES ($1, 'old-only')`, before); code != "" {
			t.Fatalf("an insert of the release before: %s", code)
		}
		if title, heading := pair(t, up, before); title.String != "old-only" || heading.String != "old-only" {
			t.Errorf("an insert of the release before gives %v, %v; want old-only in both", title, heading)
		}
		// The release of the rename writes only the new column; the trigger copies it into the old one.
		if code := next(t, up, `INSERT INTO public."boards" ("id", "heading") VALUES ($1, 'new-only')`, after); code != "" {
			t.Fatalf("an insert of the release of the rename: %s", code)
		}
		if title, heading := pair(t, up, after); title.String != "new-only" || heading.String != "new-only" {
			t.Errorf("an insert of the release of the rename gives %v, %v; want new-only in both", title, heading)
		}
		both := uuid.Must(uuid.NewV7()).String()
		if code := next(t, up, `INSERT INTO public."boards" ("id", "title", "heading") VALUES ($1, 'same', 'same')`, both); code != "" {
			t.Errorf("an insert with both columns equal: %s", code)
		}
		if code := write(t, up, "tenant-a", `UPDATE public."boards" SET "title" = 'old-changed' WHERE "id" = $1`, after); code != "" {
			t.Fatalf("an update of the old column: %s", code)
		}
		if title, heading := pair(t, up, after); title.String != "old-changed" || heading.String != "old-changed" {
			t.Errorf("an update of the old column gives %v, %v; want old-changed in both", title, heading)
		}
		if code := next(t, up, `UPDATE public."boards" SET "heading" = 'new-changed' WHERE "id" = $1`, before); code != "" {
			t.Fatalf("an update of the new column: %s", code)
		}
		if title, heading := pair(t, up, before); title.String != "new-changed" || heading.String != "new-changed" {
			t.Errorf("an update of the new column gives %v, %v; want new-changed in both", title, heading)
		}
		if code := write(t, up, "tenant-a", `UPDATE public."boards" SET "title" = 'agree', "heading" = 'agree' WHERE "id" = $1`, before); code != "" {
			t.Errorf("an update of both columns to values that agree: %s", code)
		}
		for _, writer := range []func(*testing.T, *sql.DB, string, ...any) string{
			func(t *testing.T, db *sql.DB, s string, args ...any) string {
				return write(t, db, "tenant-a", s, args...)
			}, next,
		} {
			if code := writer(t, up, `UPDATE public."boards" SET "title" = 'one', "heading" = 'two' WHERE "id" = $1`, before); code != "23514" {
				t.Errorf("an update of both columns to values that differ gives %q, want 23514", code)
			}
		}
		if code := write(t, up, "tenant-a", `UPDATE public."boards" SET "note" = 'a note' WHERE "id" = $1`, before); code != "" {
			t.Fatalf("an update of a third column: %s", code)
		}
		if title, heading := pair(t, up, before); title.String != "agree" || heading.String != "agree" {
			t.Errorf("an update of a third column changed the pair to %v, %v", title, heading)
		}
	})

	t.Run("ST-SUP-RC01-OC25-T01 The checkpoint row is the owner's and changes only by the fenced statement", func(t *testing.T) {
		_, up, _ := renamed(t)
		var owner string
		var moved, token int64
		if err := up.QueryRow(`SELECT pg_catalog.pg_get_userbyid(c.relowner), b.rows_moved, b.token FROM stego_schema.backfills b, pg_catalog.pg_class c
WHERE c.oid = 'stego_schema.backfills'::regclass AND b.change_id = 'board-title-rename'`).Scan(&owner, &moved, &token); err != nil || owner != tenancy.OwnerRole || moved != 0 || token != 0 {
			t.Fatalf("the checkpoint row is owned by %q with %d moved and the token %d (error %v); want the owner role, 0 and 0", owner, moved, token, err)
		}
		for _, statement := range []string{
			`UPDATE stego_schema.backfills SET rows_moved = 99 WHERE change_id = 'board-title-rename'`,
			`DELETE FROM stego_schema.backfills WHERE change_id = 'board-title-rename'`,
			`INSERT INTO stego_schema.backfills (change_id) VALUES ('other')`,
		} {
			if code := write(t, up, "tenant-a", statement); code != "42501" {
				t.Errorf("as the runtime role %q gives %q, want 42501", statement, code)
			}
		}
		// The definer functions run with their own search path: a function of the caller's schema does not stand in
		// for one that they call.
		var definer bool
		var config string
		if err := up.QueryRow(`SELECT bool_and(prosecdef), string_agg(coalesce(array_to_string(proconfig, ';'), 'none'), '|' ORDER BY proname) FROM pg_catalog.pg_proc
WHERE pronamespace = 'stego_schema'::regnamespace AND proname IN ('backfill_read', 'backfill_checkpoint')`).Scan(&definer, &config); err != nil || !definer ||
			config != "search_path=pg_catalog, pg_temp|search_path=pg_catalog, pg_temp" {
			t.Errorf("the checkpoint functions are SECURITY DEFINER %v with %q (error %v), want true and search_path=pg_catalog, pg_temp", definer, config, err)
		}
		// EXECUTE is the owner's alone: PUBLIC and the runtime role cannot run either function, so the runtime role
		// cannot read, lock or change the row (decision on finding M1 of the security review of PR #291).
		checkpointFunction := "stego_schema.backfill_checkpoint(text, bytea, bigint, bigint, bigint, text, boolean, bigint, text, text, text)"
		for _, role := range []string{"public", tenancy.RuntimeRole} {
			var may bool
			if err := up.QueryRow(`SELECT has_function_privilege($1, 'stego_schema.backfill_read(text)', 'EXECUTE') OR has_function_privilege($1, $2, 'EXECUTE')`, role, checkpointFunction).Scan(&may); err != nil || may {
				t.Errorf("%s may run a checkpoint function: %v (error %v)", role, may, err)
			}
		}
		leaseName := "stego.backfill.board-title-rename"
		fenced := `SELECT stego_schema.backfill_checkpoint('board-title-rename', '\x01'::bytea, 5, 0, 0, '', false, $1, 'uuid', '` + leaseName + `', 'job-a')`
		for _, statement := range []string{
			`SELECT count(*) FROM stego_schema.backfill_read('board-title-rename')`,
			strings.Replace(fenced, "$1", "7", 1),
		} {
			if code := write(t, up, "tenant-a", statement); code != "42501" {
				t.Errorf("as the runtime role %q gives %q, want 42501", statement, code)
			}
		}
		// asOwner runs the statements in one transaction as the owner role, the role of the backfill in the migration
		// job, and gives the result of the last.
		asOwner := func(statements ...string) int64 {
			t.Helper()
			tx, err := up.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			var changed int64
			for i, statement := range statements {
				if i < len(statements)-1 {
					if _, err := tx.Exec(statement); err != nil {
						t.Fatalf("%.60s: %v", statement, err)
					}
					continue
				}
				if err := tx.QueryRow(statement).Scan(&changed); err != nil {
					t.Fatalf("the fenced checkpoint statement as the owner role: %v", err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			return changed
		}
		asOwner(lease.LeasesTable, `INSERT INTO public.leases (name, holder, expires_at, token) VALUES ('`+leaseName+`', 'job-a', now() + interval '1 hour', 7) ON CONFLICT (name) DO NOTHING`, `SELECT 0`)
		if got := asOwner(strings.Replace(fenced, "$1", "7", 1)); got != 1 {
			t.Errorf("the fenced statement of the lease holder with the token 7 changed %d rows, want 1", got)
		}
		if got := asOwner(strings.Replace(fenced, "$1", "3", 1)); got != 0 {
			t.Errorf("the fenced statement with the stale token 3 changed %d rows, want 0", got)
		}
		if err := up.QueryRow(`SELECT rows_moved, token FROM stego_schema.backfills WHERE change_id = 'board-title-rename'`).Scan(&moved, &token); err != nil || moved != 5 || token != 7 {
			t.Errorf("after the fenced statements the row has %d moved and the token %d (error %v), want 5 and 7", moved, token, err)
		}
	})

	t.Run("ST-SUP-RC01-OC23-T05 The completeness CHECK comes NOT VALID with the sync trigger, the release before restarts after each phase, and the release of the rename only after the validation", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up, first := renamed(t)
		if _, err := up.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := upCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		copy := boardsrn.BackfillCopies[0]
		var definition string
		var validated bool
		read := func() {
			t.Helper()
			if err := up.QueryRow(`SELECT pg_catalog.pg_get_constraintdef(oid), convalidated FROM pg_catalog.pg_constraint WHERE conrelid = 'public.boards'::regclass AND conname = $1`, copy.Check).Scan(&definition, &validated); err != nil {
				t.Fatalf("the completeness CHECK %s: %v", copy.Check, err)
			}
		}
		read()
		if want := "CHECK (((heading IS NOT NULL) OR (title IS NULL))) NOT VALID"; definition != want || validated {
			t.Fatalf("after the expand migrations the CHECK is %q, validated %v; want %q", definition, validated, want)
		}
		accepts := func(phase string, wantRename bool) {
			t.Helper()
			if err := manifest.Check(ctx, reader, owned(boardsrnbase.SchemaManifest)); err != nil {
				t.Errorf("%s: the schema manifest of the release before refuses the database: %v", phase, err)
			}
			err := manifest.Check(ctx, reader, owned(boardsrn.SchemaManifest))
			if wantRename && err != nil {
				t.Errorf("%s: the schema manifest of the release of the rename refuses the database: %v", phase, err)
			}
			if !wantRename && err == nil {
				t.Errorf("%s: the schema manifest of the release of the rename accepts the completeness CHECK NOT VALID", phase)
			}
		}
		accepts("at expand", false)
		// The row that the release before wrote before the step has no new value: the validation fails, and the
		// CHECK stays NOT VALID.
		if code := backfill(t, up, false); code != "23514" {
			t.Fatalf("the validation with an unmoved row gives %q, want 23514", code)
		}
		read()
		if validated {
			t.Fatal("the CHECK is validated after a failed validation")
		}
		accepts("after a failed validation", false)
		// A write of the release before to another column of the unmoved row meets the CHECK: the trigger of
		// version 2 sets the new column.
		if code := write(t, up, "tenant-a", `UPDATE public."boards" SET "note" = 'a note' WHERE "id" = $1`, first); code != "" {
			t.Fatalf("an update of a third column of an unmoved row by the release before: %s", code)
		}
		if title, heading := pair(t, up, first); heading.String != title.String {
			t.Fatalf("after an update of a third column the pair is %v, %v; want the new column set from the old", title, heading)
		}
		// An insert of the release before and one of the release of the rename each meet the CHECK.
		if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES ($1, 'old-only')`, uuid.Must(uuid.NewV7()).String()); code != "" {
			t.Fatalf("an insert of the release before: %s", code)
		}
		if code := next(t, up, `INSERT INTO public."boards" ("id", "heading") VALUES ($1, 'new-only')`, uuid.Must(uuid.NewV7()).String()); code != "" {
			t.Fatalf("an insert of the release of the rename: %s", code)
		}
		if code := backfill(t, up, true); code != "" {
			t.Fatalf("the validation after the backfill gives %s", code)
		}
		read()
		if !validated {
			t.Fatal("the CHECK is not validated after the validation passed")
		}
		accepts("after the backfill", true)
	})

	t.Run("ST-GEN-UC12-R03-T02 Each release accepts the schema of a rename at expand by its own manifest, and the release before refuses a changed sync function", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up, _ := renamed(t)
		if _, err := up.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := upCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		if err := boardsrnbase.CheckLedger(ctx, up); err != nil {
			t.Errorf("the ledger check of the release before refuses the rename: %v", err)
		}
		if err := manifest.Check(ctx, reader, owned(boardsrnbase.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release before refuses the rename at expand: %v", err)
		}
		// The release of the rename runs after its backfill, which validates the completeness CHECK (decision on
		// ST-SUP-Q120 (c)).
		if code := backfill(t, up, true); code != "" {
			t.Fatalf("the validation of the completeness CHECK after the backfill gives %s", code)
		}
		if err := manifest.Check(ctx, reader, owned(boardsrnbase.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release before refuses the rename after its backfill: %v", err)
		}
		if err := manifest.Check(ctx, reader, owned(boardsrn.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release of the rename refuses its own expand step after its backfill: %v", err)
		}
		// A sync function that is not the template's text is refused by both.
		if _, err := up.Exec(`CREATE OR REPLACE FUNCTION stego_steps.boards_heading_sync() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER VOLATILE SET search_path = pg_catalog, pg_temp AS $f$BEGIN RETURN NEW; END;$f$`); err != nil {
			t.Fatal(err)
		}
		for name, m := range map[string]manifest.Manifest{"before": boardsrnbase.SchemaManifest, "rename": boardsrn.SchemaManifest} {
			if err := manifest.Check(ctx, reader, owned(m)); err == nil {
				t.Errorf("the schema manifest of the release %s accepts a sync function that is not the template's", name)
			}
		}
	})

	// contractBase migrates the release before the rename, makes the tenant list with tenant-a as the owner role, as
	// the migration job does, writes 100 boards of tenant-a as that release, and migrates the rename at expand.
	contractBase := func(t *testing.T) (*pgx.ConnConfig, *sql.DB) {
		t.Helper()
		upCfg, up := database(t, cfg, admin)
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrnbase.Migrate(ctx, conn) }, "boardsrnbase_access.json")
		list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := up.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(), list, "INSERT INTO public.stego_tenants (tenant_id) VALUES ('tenant-a')"} {
			if _, err := tx.Exec(statement); err != nil {
				_ = tx.Rollback()
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title") SELECT gen_random_uuid(), 'b' || g FROM generate_series(1, 100) g`); code != "" {
			t.Fatalf("the release before writes no boards: %s", code)
		}
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrn.Migrate(ctx, conn) }, "boardsrn_access.json")
		return upCfg, up
	}
	// move moves n rows of tenant-a whose new column is unset, as the backfill batch does; n < 0 moves them all.
	move := func(t *testing.T, db *sql.DB, n int) {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		limit := ""
		if n >= 0 {
			limit = fmt.Sprintf(" LIMIT %d", n)
		}
		for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(),
			"SELECT pg_catalog.set_config('stego.backfill_change', 'board-title-rename', true), pg_catalog.set_config('app.tenant', 'tenant-a', true)",
			`UPDATE public."boards" SET "heading" = "title" WHERE "id" IN (SELECT "id" FROM public."boards" WHERE "heading" IS NULL ORDER BY "id"` + limit + `)`} {
			if _, err := tx.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// finish marks the backfill of the change complete as the backfill does: it validates the completeness CHECK
	// first, and then sets the completion time of its row.
	finish := func(t *testing.T, db *sql.DB) {
		t.Helper()
		move(t, db, -1)
		for _, statement := range []string{boardsrn.BackfillCopies[0].Validate(),
			"UPDATE stego_schema.backfills SET completed_at = now() WHERE change_id = 'board-title-rename'"} {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
	}
	// contract runs the migration job of the release after the rename as the owner role, as migrate does, and gives
	// its error.
	contract := func(t *testing.T, cfg *pgx.ConnConfig) error {
		t.Helper()
		ctx := context.Background()
		job := stdlib.OpenDB(*cfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		return boardsrnc.Migrate(ctx, conn)
	}
	// refusal gives the text of a refused contract step, which the migration job logs, or fails the test.
	refusal := func(t *testing.T, err error) string {
		t.Helper()
		var refused interface{ Refusal() string }
		if !errors.As(err, &refused) {
			t.Fatalf("the contract step ends with %v, want a refusal", err)
		}
		return refused.Refusal()
	}
	// contracted checks that the contract step finished: no old column, no trigger, no function, no completeness
	// or NOT NULL CHECK, heading NOT NULL, and the ledger row of the step last with the expand migration as its set.
	contracted := func(t *testing.T, db *sql.DB) {
		t.Helper()
		for _, c := range columns(t, db, "boards") {
			if c.Name == "title" {
				t.Errorf("the old column title is still there")
			}
			if c.Name == "heading" && !c.NotNull {
				t.Errorf("the new column heading is nullable after the contract step")
			}
		}
		var objects int
		if err := db.QueryRow(`SELECT (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.boards'::regclass AND NOT tgisinternal)
  + (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'stego_steps')
  + (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid = 'public.boards'::regclass AND conname IN ('boards_heading_complete', 'boards_heading_not_null', 'boards_title_check'))`).Scan(&objects); err != nil {
			t.Fatal(err)
		}
		if objects != 0 {
			t.Errorf("%d triggers, sync functions or CHECKs of the change are left after the contract step", objects)
		}
		var last, set string
		if err := db.QueryRow(`SELECT version, compatible_with::text FROM stego_schema.migrations ORDER BY version COLLATE "C" DESC LIMIT 1`).Scan(&last, &set); err != nil {
			t.Fatal(err)
		}
		if last != "step_0002_board-title-rename_contract" || set != "{step_0001_board-title-rename_expand}" {
			t.Errorf("the last ledger row is %s with the set %s, want the contract step with its expand migration", last, set)
		}
	}
	// reader is a session of the runtime role on the database, for the schema manifest checks.
	reader := func(t *testing.T, upCfg *pgx.ConnConfig, up *sql.DB) *sql.DB {
		t.Helper()
		if _, err := up.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := upCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		db := stdlib.OpenDB(*runtime)
		t.Cleanup(func() { db.Close() })
		return db
	}

	t.Run("ST-SUP-RC01-OC24-T01 The contract migration refuses with rows left and writes no ledger row", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up := contractBase(t)
		move(t, up, 40)
		before := catalog(t, up)
		text := refusal(t, contract(t, upCfg))
		if !strings.Contains(text, "board-title-rename") || !strings.Contains(text, "not complete") || !strings.Contains(text, "new one empty: 60;") {
			t.Errorf("the refusal with 60 rows left says: %s", text)
		}
		if after := catalog(t, up); !slices.Equal(before, after) {
			t.Errorf("the refused contract step changed the catalog or the ledger:\n%s", strings.Join(after, "\n"))
		}
		// The backfill completes, then a session that passes the trigger and the CHECK leaves one row with no new
		// value, and adds the CHECK again NOT VALID: the step refuses on the CHECK and counts the one row.
		finish(t, up)
		for _, statement := range []string{`ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_complete"`,
			`UPDATE public."boards" SET "heading" = NULL WHERE "id" = (SELECT "id" FROM public."boards" ORDER BY "id" LIMIT 1)`,
			`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_complete" CHECK (("heading" IS NOT NULL) OR ("title" IS NULL)) NOT VALID`} {
			tx, err := up.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("SET LOCAL session_replication_role = replica"); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		before = catalog(t, up)
		text = refusal(t, contract(t, upCfg))
		if !strings.Contains(text, "board-title-rename") || !strings.Contains(text, "boards_heading_complete is not validated") || !strings.Contains(text, "new one empty: 1;") {
			t.Errorf("the refusal with one row left after completion says: %s", text)
		}
		if after := catalog(t, up); !slices.Equal(before, after) {
			t.Errorf("the refused contract step changed the catalog or the ledger:\n%s", strings.Join(after, "\n"))
		}
		// With every row moved and the CHECK validated, a backfill row that is not complete, or that counts failed
		// rows, still refuses the step.
		move(t, up, -1)
		if _, err := up.Exec(boardsrn.BackfillCopies[0].Validate()); err != nil {
			t.Fatal(err)
		}
		if _, err := up.Exec("UPDATE stego_schema.backfills SET completed_at = NULL WHERE change_id = 'board-title-rename'"); err != nil {
			t.Fatal(err)
		}
		before = catalog(t, up)
		if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "the backfill is not complete") || !strings.Contains(text, "new one empty: 0;") {
			t.Errorf("the refusal with the CHECK validated and the backfill not complete says: %s", text)
		}
		if _, err := up.Exec("UPDATE stego_schema.backfills SET completed_at = now(), failed_rows = 2 WHERE change_id = 'board-title-rename'"); err != nil {
			t.Fatal(err)
		}
		if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "the backfill has 2 failed rows") {
			t.Errorf("the refusal with failed rows says: %s", text)
		}
		if _, err := up.Exec("UPDATE stego_schema.backfills SET failed_rows = 0 WHERE change_id = 'board-title-rename'"); err != nil {
			t.Fatal(err)
		}
		if after := catalog(t, up); !slices.Equal(before, after) {
			t.Errorf("a refused contract step changed the catalog or the ledger:\n%s", strings.Join(after, "\n"))
		}
		// Then the step drops the trigger and the old column, and writes the ledger row; the release of the rename
		// and the release after it accept the schema, and the release before the rename no longer starts.
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the contract step after the backfill: %v", err)
		}
		contracted(t, up)
		runtime := reader(t, upCfg, up)
		for name, m := range map[string]manifest.Manifest{"of the rename": boardsrn.SchemaManifest, "after the rename": boardsrnc.SchemaManifest} {
			if err := manifest.Check(ctx, runtime, owned(m)); err != nil {
				t.Errorf("the schema manifest of the release %s refuses the database after the contract step: %v", name, err)
			}
		}
		if err := boardsrnbase.CheckLedger(ctx, up); err == nil {
			t.Error("the ledger check of the release before the rename accepts the database after the contract step")
		}
		// A run again changes nothing.
		before = catalog(t, up)
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the contract step again: %v", err)
		}
		if after := catalog(t, up); !slices.Equal(before, after) {
			t.Errorf("a run of the job again changed the catalog:\n%s", strings.Join(after, "\n"))
		}
		// A new database that the migrations of the release after the rename make gets the same catalog, but the
		// tenant list, which the migration job makes, and the board rows (ST-GEN-INV35).
		freshCfg, fresh := database(t, cfg, admin)
		migrate(t, freshCfg, fresh, func(ctx context.Context, conn *sql.Conn) error { return boardsrnc.Migrate(ctx, conn) }, "boardsrnc_access.json")
		without := func(lines []string) []string {
			var out []string
			for _, line := range lines {
				if !strings.Contains(line, "stego_tenants") {
					out = append(out, line)
				}
			}
			return out
		}
		if got, want := without(catalog(t, fresh)), without(before); !slices.Equal(got, want) {
			t.Errorf("a new database has another catalog than the upgraded one:\nnew\n%s\nupgraded\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})

	// job runs the migration job of one release as the owner role, as migrate does, and gives its error.
	job := func(t *testing.T, cfg *pgx.ConnConfig, run func(context.Context, *sql.Conn) error) error {
		t.Helper()
		ctx := context.Background()
		db := stdlib.OpenDB(*cfg)
		defer db.Close()
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		return run(ctx, conn)
	}
	base := func(ctx context.Context, conn *sql.Conn) error { return boardsrnbase.Migrate(ctx, conn) }
	atExpand := func(ctx context.Context, conn *sql.Conn) error { return boardsrn.Migrate(ctx, conn) }
	const expandStep, contractStep = "step_0001_board-title-rename_expand", "step_0002_board-title-rename_contract"
	// ledgerSets reads each ledger row with its compatible_with set, as text, or "none" for a row with no set.
	ledgerSets := func(t *testing.T, db *sql.DB) map[string]string {
		t.Helper()
		rows, err := db.Query(`SELECT version, coalesce(compatible_with::text, 'none') FROM stego_schema.migrations`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		sets := map[string]string{}
		for rows.Next() {
			var version, set string
			if err := rows.Scan(&version, &set); err != nil {
				t.Fatal(err)
			}
			sets[version] = set
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return sets
	}

	t.Run("ST-SUP-RC01-OC27-T01 Each step row records its compatible_with set, and an old row has none", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the contract step: %v", err)
		}
		sets := ledgerSets(t, up)
		earlier := boardsrnbase.MigrationDigests()
		if len(earlier) == 0 {
			t.Fatal("the release before registers no migration")
		}
		for name := range earlier {
			if set, found := sets[name]; !found || set != "none" {
				t.Errorf("the row %s of the release before has the set %q (found %v), want no set", name, set, found)
			}
		}
		// The expand step writes its migration and those of its sync trigger, indexes and validation, each a row of
		// the step at expand with the empty set; the contract step writes one row.
		expandRows := 0
		for name, set := range sets {
			switch {
			case earlier[name] != "" || name == contractStep:
			case strings.HasPrefix(name, expandStep):
				expandRows++
				if set != "{}" {
					t.Errorf("the row %s of the step at expand has the set %q, want the empty set", name, set)
				}
			default:
				t.Errorf("the ledger holds the row %s with the set %q, which is of no release of the change", name, set)
			}
		}
		if _, found := sets[expandStep]; !found || expandRows < 2 {
			t.Errorf("the ledger holds %d rows of the step at expand, want its migration %s and those of its parts: %v", expandRows, expandStep, sets)
		}
		if got := sets[contractStep]; got != "{"+expandStep+"}" {
			t.Errorf("the contract row has the set %q, want the expand step's migration %s", got, expandStep)
		}
	})

	t.Run("ST-SUP-RC01-OC28-T01 Rows ahead of the code are accepted only within their compatible_with set", func(t *testing.T) {
		ctx := context.Background()
		// opens runs the migration job and the read-only ledger check of the code of run on the database, and gives
		// the error of the job; a refusal changes neither the catalog nor the ledger, and the check agrees with it.
		opens := func(t *testing.T, cfg *pgx.ConnConfig, db *sql.DB, name string, run func(context.Context, *sql.Conn) error, check func(context.Context, *sql.DB) error) error {
			t.Helper()
			before := catalog(t, db)
			err := job(t, cfg, run)
			if err != nil && !slices.Equal(before, catalog(t, db)) {
				t.Errorf("the refused job of %s changed the catalog or the ledger", name)
			}
			if checked := check(ctx, db); (checked == nil) != (err == nil) {
				t.Errorf("the ledger check of %s gives %v, and its job %v", name, checked, err)
			}
			return err
		}
		baseCheck := func(ctx context.Context, db *sql.DB) error { return boardsrnbase.CheckLedger(ctx, db) }
		expandCheck := func(ctx context.Context, db *sql.DB) error { return boardsrn.CheckLedger(ctx, db) }
		upCfg, up := contractBase(t)
		if err := opens(t, upCfg, up, "the code before the change", base, baseCheck); err != nil {
			t.Errorf("the code before the change refuses the database at expand: %v", err)
		}
		finish(t, up)
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the contract step: %v", err)
		}
		if err := opens(t, upCfg, up, "the code before the change", base, baseCheck); !errors.Is(err, boardsrnbase.ErrMigrationLedger) {
			t.Errorf("the code before the change opens the database after contract with %v, want ErrMigrationLedger", err)
		}
		if err := opens(t, upCfg, up, "the code at expand", atExpand, expandCheck); err != nil {
			t.Errorf("the code at expand refuses the database after contract: %v", err)
		}
		// On a second database at expand, the row ahead of the code before the change is the expand row alone.
		otherCfg, other := contractBase(t)
		for _, c := range []struct{ name, set string }{
			{"a set that names a migration the code does not register", "'{step_0009_board-title-other_expand}'"},
			{"no set", "NULL"},
		} {
			if _, err := other.Exec("UPDATE stego_schema.migrations SET compatible_with = " + c.set + " WHERE version = '" + expandStep + "'"); err != nil {
				t.Fatal(err)
			}
			if err := opens(t, otherCfg, other, "the code before the change", base, baseCheck); !errors.Is(err, boardsrnbase.ErrMigrationLedger) {
				t.Errorf("the code before the change opens the database whose row ahead has %s with %v, want ErrMigrationLedger", c.name, err)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC44-T01 The contract migration refuses while a release that does not know the change reports itself", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		runtime := reader(t, upCfg, up)
		// The runtime role reports a process of the release before the rename and one of the release of the rename.
		beat := func(holder, release, version string) {
			t.Helper()
			if _, err := runtime.Exec("SELECT stego_schema.release_beat($1, $2, $3, 10000)", holder, release, version); err != nil {
				t.Fatalf("the report of %s: %v", version, err)
			}
		}
		old, current := strings.Repeat("a", 32), strings.Repeat("b", 32)
		beat(old, "100_tenancy_row_security", "v1")
		beat(current, "step_0001_board-title-rename_expand_validate", "v2")
		before := catalog(t, up)
		text := refusal(t, contract(t, upCfg))
		if !strings.Contains(text, "board-title-rename") || !strings.Contains(text, "v1 (1 processes)") || strings.Contains(text, "v2") ||
			!strings.Contains(text, "step_0001_board-title-rename_expand") {
			t.Errorf("the refusal while v1 reports says: %s", text)
		}
		if after := catalog(t, up); !slices.Equal(before, after) {
			t.Errorf("the refused contract step changed the catalog or the ledger:\n%s", strings.Join(after, "\n"))
		}
		// A report older than three of its intervals is not a running process.
		if _, err := up.Exec("UPDATE stego_schema.releases SET seen_at = now() - interval '31 seconds' WHERE holder = $1", old); err != nil {
			t.Fatal(err)
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the contract step after the report of v1 aged: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC44-T02 The statement that drops the sync trigger checks the running releases again", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		runtime := reader(t, upCfg, up)
		// A session holds a lock on the table, so the first statement of the step waits at its lock timeout; while
		// it waits, the release before reports a process, and then the lock ends.
		hold, err := up.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hold.Exec(`LOCK TABLE public."boards" IN ACCESS SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- contract(t, upCfg) }()
		until := time.Now().Add(10 * time.Second)
		for waiting := 0; waiting == 0; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(until) {
				t.Fatal("the contract step does not wait for the lock")
			}
			if err := up.QueryRow(`SELECT count(*) FROM pg_catalog.pg_locks WHERE relation = 'public.boards'::regclass AND NOT granted`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := runtime.Exec("SELECT stego_schema.release_beat($1, '100_tenancy_row_security', 'v1', 10000)", strings.Repeat("c", 32)); err != nil {
			t.Fatal(err)
		}
		if err := hold.Rollback(); err != nil {
			t.Fatal(err)
		}
		text := refusal(t, <-done)
		if !strings.Contains(text, "v1 (1 processes)") {
			t.Errorf("the refusal of the guard says: %s", text)
		}
		var trigger, title int
		if err := up.QueryRow(`SELECT (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.boards'::regclass AND tgname = 'boards_heading_sync'),
  (SELECT count(*) FROM pg_catalog.pg_attribute WHERE attrelid = 'public.boards'::regclass AND attname = 'title' AND NOT attisdropped)`).Scan(&trigger, &title); err != nil {
			t.Fatal(err)
		}
		var rows int
		if err := up.QueryRow(`SELECT count(*) FROM stego_schema.migrations WHERE version LIKE '%_contract'`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if trigger != 1 || title != 1 || rows != 0 {
			t.Errorf("after the refusal of the guard the trigger is there %d, the old column %d, and the ledger has %d contract rows; want 1, 1 and 0", trigger, title, rows)
		}
	})

	t.Run("ST-SUP-RC01-OC39-T01 A contract waits for locks only within its timeout and retries, and makes a column required in steps", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up := contractBase(t)
		finish(t, up)
		runtime := reader(t, upCfg, up)
		// A reader of the table under a statement timeout of 2.5 s runs during each run; no statement of the step
		// may hold its strong lock for longer than the lock timeout of 1 s.
		readers := func() func() []error {
			stop := make(chan struct{})
			var mu sync.Mutex
			var failures []error
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					tx, err := up.Begin()
					if err == nil {
						_, err = tx.Exec("SET LOCAL statement_timeout = '2500ms'")
						if err == nil {
							_, err = tx.Exec(`SELECT count(*) FROM public."boards"`)
						}
						_ = tx.Rollback()
					}
					if err != nil {
						mu.Lock()
						failures = append(failures, err)
						mu.Unlock()
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
			return func() []error { close(stop); wg.Wait(); return failures }
		}
		// A lock for the whole run: the first statement that needs the strong lock waits 10 times and the step fails
		// with no ledger row, the trigger and the old column still there.
		hold, err := up.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hold.Exec(`LOCK TABLE public."boards" IN ACCESS SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		stopReaders := readers()
		start := time.Now()
		err = contract(t, upCfg)
		elapsed := time.Since(start)
		if failures := stopReaders(); len(failures) > 0 {
			t.Errorf("a reader failed while the step waited for its lock: %v", failures[0])
		}
		if err == nil || !strings.Contains(err.Error(), "waited for its lock 10 times") || elapsed < 10*time.Second {
			t.Errorf("under a lock for the whole run the step ends with %v after %v; want 10 waits of 1 s", err, elapsed)
		}
		_ = hold.Rollback()
		var trigger, title, rows int
		state := func() {
			t.Helper()
			if err := up.QueryRow(`SELECT (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.boards'::regclass AND tgname = 'boards_heading_sync'),
  (SELECT count(*) FROM pg_catalog.pg_attribute WHERE attrelid = 'public.boards'::regclass AND attname = 'title' AND NOT attisdropped),
  (SELECT count(*) FROM stego_schema.migrations WHERE version LIKE '%_contract')`).Scan(&trigger, &title, &rows); err != nil {
				t.Fatal(err)
			}
		}
		state()
		if trigger != 1 || title != 1 || rows != 0 {
			t.Errorf("after the failed run the trigger is there %d, the old column %d, and the ledger has %d contract rows", trigger, title, rows)
		}
		// A lock for about two waits: the step goes on after the lock ends and finishes.
		hold, err = up.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hold.Exec(`LOCK TABLE public."boards" IN ACCESS SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(1500*time.Millisecond, func() { _ = hold.Rollback() })
		stopReaders = readers()
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the step after a short lock: %v", err)
		}
		if failures := stopReaders(); len(failures) > 0 {
			t.Errorf("a reader failed during the step: %v", failures[0])
		}
		contracted(t, up)
		// On a second database, a run before stopped after the drop of the trigger: the rerun finishes. The release
		// of the rename accepts the schema between the statements.
		upCfg, up = contractBase(t)
		finish(t, up)
		runtime = reader(t, upCfg, up)
		for _, statement := range []string{`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_not_null" CHECK ("heading" IS NOT NULL) NOT VALID`} {
			if _, err := up.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		if err := manifest.Check(ctx, runtime, owned(boardsrn.SchemaManifest)); err != nil {
			t.Errorf("the release of the rename refuses the NOT NULL CHECK NOT VALID of the step: %v", err)
		}
		for _, statement := range []string{`ALTER TABLE public."boards" VALIDATE CONSTRAINT "boards_heading_not_null"`,
			`ALTER TABLE public."boards" ALTER COLUMN "heading" SET NOT NULL`, `ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_not_null"`,
			`ALTER TABLE public."boards" ALTER COLUMN "title" DROP NOT NULL`, `DROP TRIGGER "boards_heading_sync" ON public."boards"`} {
			if _, err := up.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		if err := manifest.Check(ctx, runtime, owned(boardsrn.SchemaManifest)); err != nil {
			t.Errorf("the release of the rename refuses the schema after the drop of the trigger: %v", err)
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the rerun after the drop of the trigger: %v", err)
		}
		contracted(t, up)
		// On a third database, a run before stopped after ADD CONSTRAINT committed: the rerun adds no second CHECK,
		// validates it and finishes.
		upCfg, up = contractBase(t)
		finish(t, up)
		if _, err := up.Exec(`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_not_null" CHECK ("heading" IS NOT NULL) NOT VALID`); err != nil {
			t.Fatal(err)
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the rerun after ADD CONSTRAINT: %v", err)
		}
		contracted(t, up)
	})

	// titleThere tells whether the old column title is still there.
	titleThere := func(t *testing.T, db *sql.DB) bool {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_attribute WHERE attrelid = 'public.boards'::regclass AND attname = 'title' AND NOT attisdropped`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	// contractRows counts the ledger rows of the contract step.
	contractRows := func(t *testing.T, db *sql.DB) int {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM stego_schema.migrations WHERE version LIKE '%_contract'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("ST-SUP-RC01-OC24-T03 A rerun that finds the sync trigger gone and the old column there checks the step in full again", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		runtime := reader(t, upCfg, up)
		// A run stopped after the drop of the trigger and its function, with the completeness CHECK and the old
		// column left, as a hand change or a run of an earlier build of the step leaves them; then the release before
		// starts again, reports and edits a board.
		for _, statement := range []string{`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_not_null" CHECK ("heading" IS NOT NULL) NOT VALID`,
			`ALTER TABLE public."boards" VALIDATE CONSTRAINT "boards_heading_not_null"`, `ALTER TABLE public."boards" ALTER COLUMN "heading" SET NOT NULL`,
			`ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_not_null"`, `ALTER TABLE public."boards" ALTER COLUMN "title" DROP NOT NULL`,
			`DROP TRIGGER "boards_heading_sync" ON public."boards"`, `DROP FUNCTION stego_steps."boards_heading_sync"()`} {
			if _, err := up.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		v1 := strings.Repeat("d", 32)
		if _, err := runtime.Exec("SELECT stego_schema.release_beat($1, '100_tenancy_row_security', 'v1', 10000)", v1); err != nil {
			t.Fatal(err)
		}
		if code := write(t, up, "tenant-a", `UPDATE public."boards" SET "title" = 'edited by v1' WHERE "id" = (SELECT "id" FROM public."boards" ORDER BY "id" LIMIT 1)`); code != "" {
			t.Fatalf("the release before cannot edit a board: %s", code)
		}
		before := catalog(t, up)
		text := refusal(t, contract(t, upCfg))
		if !strings.Contains(text, "v1 (1 processes)") {
			t.Errorf("the rerun while v1 reports says: %s", text)
		}
		if after := catalog(t, up); !slices.Equal(before, after) || !titleThere(t, up) || contractRows(t, up) != 0 {
			t.Errorf("the refused rerun changed the catalog or the ledger, or dropped the old column:\n%s", strings.Join(after, "\n"))
		}
		// When the completeness CHECK is gone too, the rerun refuses on the CHECK, also with no release running.
		if _, err := runtime.Exec("SELECT stego_schema.release_stop($1)", v1); err != nil {
			t.Fatal(err)
		}
		if _, err := up.Exec(`ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_complete"`); err != nil {
			t.Fatal(err)
		}
		if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "boards_heading_complete is not there") {
			t.Errorf("the rerun with no completeness CHECK says: %s", text)
		}
		if !titleThere(t, up) || contractRows(t, up) != 0 {
			t.Error("the rerun with no completeness CHECK dropped the old column or wrote the ledger row")
		}
		// With the CHECK there again and validated and no release running, the rerun finishes.
		if _, err := up.Exec(`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_complete" CHECK (("heading" IS NOT NULL) OR ("title" IS NULL))`); err != nil {
			t.Fatal(err)
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the rerun with the full check passed: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC24-T04 The check refuses a constraint of the name of the completeness CHECK that is not its exact definition", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		for _, definition := range []string{`CHECK (("heading" IS NOT NULL) OR ("title" IS NULL) OR true)`, `CHECK (("heading" IS NOT NULL) OR ("title" IS NULL)) NO INHERIT`,
			`CHECK (("heading" IS NOT NULL) OR ("title" IS NOT NULL))`} {
			for _, statement := range []string{`ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_complete"`,
				`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_complete" ` + definition} {
				if _, err := up.Exec(statement); err != nil {
					t.Fatalf("%.60s: %v", statement, err)
				}
			}
			before := catalog(t, up)
			if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "the constraint boards_heading_complete is not the completeness CHECK of the change") {
				t.Errorf("the check with %s says: %s", definition, text)
			}
			if after := catalog(t, up); !slices.Equal(before, after) || contractRows(t, up) != 0 {
				t.Errorf("the refused step with %s changed the catalog or the ledger", definition)
			}
		}
		for _, statement := range []string{`ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_complete"`,
			`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_complete" CHECK (("heading" IS NOT NULL) OR ("title" IS NULL))`} {
			if _, err := up.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the step with the exact CHECK: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC24-T05 The check refuses a sync trigger that is disabled, fires only on a replica or runs another function", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		original := `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT OR UPDATE ON public."boards" FOR EACH ROW EXECUTE FUNCTION stego_steps."boards_heading_sync"()`
		if _, err := up.Exec(`CREATE FUNCTION public."boards_heading_sync"() RETURNS trigger LANGUAGE plpgsql AS $f$BEGIN RETURN NEW; END;$f$`); err != nil {
			t.Fatal(err)
		}
		for name, statements := range map[string][]string{
			"disabled":         {`ALTER TABLE public."boards" DISABLE TRIGGER "boards_heading_sync"`},
			"replica only":     {`ALTER TABLE public."boards" ENABLE REPLICA TRIGGER "boards_heading_sync"`},
			"another function": {`DROP TRIGGER "boards_heading_sync" ON public."boards"`, `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT OR UPDATE ON public."boards" FOR EACH ROW EXECUTE FUNCTION public."boards_heading_sync"()`},
		} {
			for _, statement := range statements {
				if _, err := up.Exec(statement); err != nil {
					t.Fatalf("%s: %.60s: %v", name, statement, err)
				}
			}
			before := catalog(t, up)
			if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "the sync trigger boards_heading_sync is disabled or does not run its sync function") {
				t.Errorf("the check with a sync trigger that is %s says: %s", name, text)
			}
			if after := catalog(t, up); !slices.Equal(before, after) || contractRows(t, up) != 0 {
				t.Errorf("the refused step with a sync trigger that is %s changed the catalog or the ledger", name)
			}
			for _, statement := range []string{`DROP TRIGGER "boards_heading_sync" ON public."boards"`, original} {
				if _, err := up.Exec(statement); err != nil {
					t.Fatal(err)
				}
			}
		}
		// A trigger that fires always runs its function on every write, so the step goes on.
		if _, err := up.Exec(`ALTER TABLE public."boards" ENABLE ALWAYS TRIGGER "boards_heading_sync"`); err != nil {
			t.Fatal(err)
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the step with the sync trigger enabled always: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC24-T06 The check refuses a sync trigger of the name and function that is not the trigger that the step made", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		original := `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT OR UPDATE ON public."boards" FOR EACH ROW EXECUTE FUNCTION stego_steps."boards_heading_sync"()`
		// Each trigger has the name and the sync function of the step, is enabled, and does not copy each write of
		// the release before into the new column (security review of PR #320, L1).
		for _, variant := range []struct{ name, statement string }{
			{"INSERT only", `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT ON public."boards" FOR EACH ROW EXECUTE FUNCTION stego_steps."boards_heading_sync"()`},
			{"WHEN (false)", `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT OR UPDATE ON public."boards" FOR EACH ROW WHEN (false) EXECUTE FUNCTION stego_steps."boards_heading_sync"()`},
			{"UPDATE OF another column", `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT OR UPDATE OF "id" ON public."boards" FOR EACH ROW EXECUTE FUNCTION stego_steps."boards_heading_sync"()`},
			{"FOR EACH STATEMENT", `CREATE TRIGGER "boards_heading_sync" BEFORE INSERT OR UPDATE ON public."boards" FOR EACH STATEMENT EXECUTE FUNCTION stego_steps."boards_heading_sync"()`},
			{"AFTER ROW", `CREATE TRIGGER "boards_heading_sync" AFTER INSERT OR UPDATE ON public."boards" FOR EACH ROW EXECUTE FUNCTION stego_steps."boards_heading_sync"()`},
		} {
			for _, statement := range []string{`DROP TRIGGER "boards_heading_sync" ON public."boards"`, variant.statement} {
				if _, err := up.Exec(statement); err != nil {
					t.Fatalf("%s: %.60s: %v", variant.name, statement, err)
				}
			}
			before := catalog(t, up)
			if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "the sync trigger boards_heading_sync is disabled or does not run its sync function before each write of a row") {
				t.Errorf("the check with a sync trigger %s says: %s", variant.name, text)
			}
			if after := catalog(t, up); !slices.Equal(before, after) || contractRows(t, up) != 0 {
				t.Errorf("the refused step with a sync trigger %s changed the catalog or the ledger", variant.name)
			}
		}
		// The trigger as the step made it passes the check, and the step goes on.
		for _, statement := range []string{`DROP TRIGGER "boards_heading_sync" ON public."boards"`, original} {
			if _, err := up.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the step with the sync trigger that the step made: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC24-T09 The contract check counts the rows with the old column set and the new one empty last, and refuses while one is left", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		// A row that the completeness CHECK let through with its new value empty: a superuser marks a CHECK of the
		// exact definition validated over it, so that every other part of the check passes.
		for _, statement := range []string{`ALTER TABLE public."boards" DROP CONSTRAINT "boards_heading_complete"`,
			`UPDATE public."boards" SET "heading" = NULL WHERE "id" = (SELECT "id" FROM public."boards" ORDER BY "id" LIMIT 1)`,
			`ALTER TABLE public."boards" ADD CONSTRAINT "boards_heading_complete" CHECK (("heading" IS NOT NULL) OR ("title" IS NULL)) NOT VALID`,
			`UPDATE pg_catalog.pg_constraint SET convalidated = true WHERE conrelid = 'public.boards'::regclass AND conname = 'boards_heading_complete'`} {
			tx, err := up.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("SET LOCAL session_replication_role = replica"); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		was := catalog(t, up)
		if text := refusal(t, contract(t, upCfg)); !strings.Contains(text, "board-title-rename") || !strings.Contains(text, "new one empty: 1;") {
			t.Errorf("the refusal with one row left past a validated CHECK says: %s", text)
		}
		if now := catalog(t, up); !slices.Equal(was, now) {
			t.Errorf("the refused contract step changed the catalog or the ledger")
		}
	})

	t.Run("ST-SUP-RC01-OC24-T07 The check accepts the sync trigger that the step made when the schema of the sync functions is on the search path of the job", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		// With stego_steps on the search path, pg_get_triggerdef leaves the schema out of the name of a visible
		// function, so a compare on the path of the session refuses the trigger that the step made (review of
		// PR #320, info).
		onPath := upCfg.Copy()
		onPath.RuntimeParams["search_path"] = "stego_steps, public"
		var definition string
		check := stdlib.OpenDB(*onPath)
		defer check.Close()
		if err := check.QueryRow(`SELECT pg_catalog.pg_get_triggerdef(t.oid) FROM pg_catalog.pg_trigger t WHERE t.tgrelid = 'public.boards'::regclass AND t.tgname = 'boards_heading_sync'`).Scan(&definition); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(definition, "stego_steps.") {
			t.Fatalf("the trigger definition on the search path of the job names the schema of the function: %s", definition)
		}
		if err := contract(t, onPath); err != nil {
			t.Fatalf("the step with stego_steps on the search path of the job: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC24-T10 The check reads the step tables on the search path pg_catalog, pg_temp, so an operator in public does not run in its compares", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		// An operator * of integer and interval in public is a closer match than the one of pg_catalog for the
		// window of runningReleases, r.every_ms * $2::integer * interval '1 millisecond', which pg_catalog has only for
		// double precision, so on the search path of the session it would run (security review of PR #332, INFO-3).
		// A release before the change that reported a day ago: the window is computed for its row, and the release
		// does not run any more.
		for _, statement := range []string{
			`INSERT INTO stego_schema.releases (holder, release, version, every_ms, seen_at) VALUES (repeat('f', 32), '100_tenancy_row_security', 'v0', 10000, now() - interval '1 day')`,
			`CREATE FUNCTION public.t10_trap(integer, interval) RETURNS interval LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'the operator * of public ran'; END$$`,
			`CREATE OPERATOR public.* (LEFTARG = integer, RIGHTARG = interval, FUNCTION = public.t10_trap)`,
		} {
			if _, err := up.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		defer func() {
			_, _ = up.Exec(`DROP OPERATOR IF EXISTS public.* (integer, interval)`)
			_, _ = up.Exec(`DROP FUNCTION IF EXISTS public.t10_trap(integer, interval)`)
		}()
		var shown string
		if err := up.QueryRow(`SELECT (2 * interval '1 millisecond')::text`).Scan(&shown); err == nil || !strings.Contains(err.Error(), "the operator * of public ran") {
			t.Fatalf("on the search path of the session the trap does not run: %q, %v", shown, err)
		}
		if err := contract(t, upCfg); err != nil {
			t.Fatalf("the step with an operator * of integer and interval in public: %v", err)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC39-T03 A write of the release before after the drop of the sync trigger fails and loses no edit", func(t *testing.T) {
		upCfg, up := contractBase(t)
		finish(t, up)
		runtime := reader(t, upCfg, up)
		// A session holds the sync function, so the step waits at the drop of the function after the drop of the
		// trigger commits; then the release before reports and edits a board.
		hold, err := up.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Rollback()
		if _, err := hold.Exec(`ALTER FUNCTION stego_steps."boards_heading_sync"() COST 101`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- contract(t, upCfg) }()
		until := time.Now().Add(20 * time.Second)
		for gone := false; !gone; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(until) {
				_ = hold.Rollback()
				t.Fatalf("the step does not drop the trigger: %v", <-done)
			}
			var n int
			if err := up.QueryRow(`SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.boards'::regclass AND tgname = 'boards_heading_sync'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			gone = n == 0
		}
		if _, err := runtime.Exec("SELECT stego_schema.release_beat($1, '100_tenancy_row_security', 'v1', 10000)", strings.Repeat("e", 32)); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := up.QueryRow(`SELECT "id"::text FROM public."boards" ORDER BY "id" LIMIT 1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		code := write(t, up, "tenant-a", `UPDATE public."boards" SET "title" = 'edited by v1' WHERE "id" = $1::uuid`, id)
		_ = hold.Rollback()
		if err := <-done; err != nil {
			t.Fatalf("the step after the hold of the function: %v", err)
		}
		var heading string
		if err := up.QueryRow(`SELECT "heading" FROM public."boards" WHERE "id" = $1::uuid`, id).Scan(&heading); err != nil {
			t.Fatal(err)
		}
		// The old column went with the trigger, so the edit fails with undefined_column and changes nothing.
		if code != "42703" {
			t.Errorf("the edit of the release before after the drop of the trigger gives %q and the new column holds %q; want 42703 and no edit lost", code, heading)
		}
		contracted(t, up)
	})

	t.Run("ST-SUP-RC01-OC22-T03 An add step takes a database with rows to the schema of a new database, and the release before still runs on it", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up := database(t, cfg, admin)
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		first := uuid.Must(uuid.NewV7()).String()
		if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES ($1, 'first')`, first); code != "" {
			t.Fatalf("the release before writes no board: %s", code)
		}
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")

		// The row of the release before is kept, with no note and the default rank.
		var title string
		var note sql.NullString
		var rank int
		if err := up.QueryRow(`SELECT "title", "note", "rank" FROM public."boards" WHERE "id" = $1`, first).Scan(&title, &note, &rank); err != nil || title != "first" || note.Valid || rank != 0 {
			t.Errorf("the board of the release before is %q, %v, %d (error %v); want first, no note and rank 0", title, note, rank, err)
		}
		// Each step row has the empty compatible_with set of a step at expand, and the rows before it have none
		// (ST-SUP-RC01-OC27).
		rows, err := up.Query(`SELECT version, coalesce(compatible_with::text, 'none') FROM stego_schema.migrations ORDER BY version COLLATE "C"`)
		if err != nil {
			t.Fatal(err)
		}
		var ledger []string
		for rows.Next() {
			var version, set string
			if err := rows.Scan(&version, &set); err != nil {
				t.Fatal(err)
			}
			ledger = append(ledger, version+" "+set)
		}
		rows.Close()
		want := "001_initial none,100_tenancy_row_security none,step_0001_add-card_expand {},step_0002_add-board-note_expand {}," +
			"step_0002_add-board-note_expand_index_01 {},step_0002_add-board-note_expand_validate {},step_0003_add-board-rank_expand {},step_0003_add-board-rank_expand_index_01 {}"
		if strings.Join(ledger, ",") != want {
			t.Errorf("the ledger is %v, want %s", ledger, want)
		}

		// The release before runs on the schema of the release with the steps: its read-only ledger check, its schema
		// generation check and its schema manifest accept the database, and it writes and reads as before.
		if _, err := up.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := upCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		if err := boardsbase.CheckLedger(ctx, up); err != nil {
			t.Errorf("the ledger check of the release before refuses the steps: %v", err)
		}
		if err := boardsbase.VerifySchema(ctx, up); err != nil {
			t.Errorf("the schema check of the release before refuses the database: %v", err)
		}
		// The schema manifest of the release before accepts the constant default of the column rank that a later add
		// gives, on the table of a declared entity (ST-GEN-Q15 (a)).
		if err := manifest.Check(ctx, reader, owned(boardsbase.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release before refuses the database after an add with a default: %v", err)
		}
		if err := manifest.Check(ctx, reader, owned(boards.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release with the steps refuses the database: %v", err)
		}
		if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES ($1, 'second')`, uuid.Must(uuid.NewV7()).String()); code != "" {
			t.Errorf("the release before writes no board after the steps: %s", code)
		}
		// The new table has the tenant wall of a table of the baseline: a card of one tenant is not seen by another.
		if code := write(t, up, "tenant-a", `INSERT INTO public."cards" ("id", "board_id", "code") VALUES ($1, $2, 'c1')`, uuid.Must(uuid.NewV7()).String(), first); code != "" {
			t.Fatalf("the release with the steps writes no card: %s", code)
		}
		if code := write(t, up, "tenant-b", `UPDATE public."cards" SET "code" = 'stolen'`); code != "" {
			t.Fatalf("an update of another tenant: %s", code)
		}
		var code string
		if err := up.QueryRow(`SELECT "code" FROM public."cards"`).Scan(&code); err != nil || code != "c1" {
			t.Errorf("another tenant changed the card to %q (error %v)", code, err)
		}
		if code := write(t, up, "tenant-b", `INSERT INTO public."cards" ("tenant_id", "id", "board_id") VALUES ('tenant-a', $1, $2)`, uuid.Must(uuid.NewV7()).String(), first); code != "42501" {
			t.Errorf("a card written into another tenant gives %q, want 42501", code)
		}
		// A card of one tenant cannot refer to a board of another: the foreign key holds the tenant column.
		if code := write(t, up, "tenant-b", `INSERT INTO public."cards" ("id", "board_id") VALUES ($1, $2)`, uuid.Must(uuid.NewV7()).String(), first); code != "23503" {
			t.Errorf("a card of tenant-b that refers to a board of tenant-a gives %q, want 23503", code)
		}
		// The table of the step has the tenant wall of a table of the baseline: the same row-level security, the
		// same policy text and the same grants.
		wall := func(table string) string {
			var state string
			if err := up.QueryRow(`SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text || '|' || coalesce(c.relacl::text, '') || '|' ||
  coalesce((SELECT pg_catalog.string_agg(p.policyname || ' ' || p.permissive || ' ' || p.roles::text || ' ' || p.cmd || ' ' || coalesce(p.qual, '') || ' ' || coalesce(p.with_check, ''), ';' ORDER BY p.policyname)
    FROM pg_catalog.pg_policies p WHERE p.schemaname = 'public' AND p.tablename = c.relname), '')
FROM pg_catalog.pg_class c WHERE c.oid = $1::pg_catalog.regclass`, "public."+table).Scan(&state); err != nil {
				t.Fatal(err)
			}
			return state
		}
		if cards, boards := wall("cards"), wall("boards"); cards != boards || !strings.HasPrefix(cards, "true|true|") || !strings.Contains(cards, "stego_tenant") {
			t.Errorf("the tenant wall of the step table cards is %q, want that of the baseline table boards, %q", cards, boards)
		}
		// The migration job of the release before runs again, as in a rollback of the job, and changes nothing.
		before := catalog(t, up)
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		if after := catalog(t, up); strings.Join(before, "\n") != strings.Join(after, "\n") {
			t.Error("the migration job of the release before changed the database after the steps")
		}

		// Adds with no default, here of the table cards, the optional field note and the optional reference parent_id,
		// whose foreign key the release before accepts in its exact form (ST-SUP-RP15-LC03), and the optional fields
		// note, level, score and mood, whose CHECK constraints it accepts in their exact forms (ST-SUP-RP15-LC01-T11):
		// the release before restarts on the database after the add migrations, and its ledger, schema and manifest
		// checks accept it.
		noteCfg, noted := database(t, cfg, admin)
		migrate(t, noteCfg, noted, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		migrate(t, noteCfg, noted, func(ctx context.Context, conn *sql.Conn) error { return boardsnote.Migrate(ctx, conn) }, "boardsnote_access.json")
		var checks string
		if err := noted.QueryRow(`SELECT pg_catalog.string_agg(conname, ',' ORDER BY conname) FROM pg_catalog.pg_constraint
  WHERE conrelid = 'public.boards'::pg_catalog.regclass AND contype = 'c'`).Scan(&checks); err != nil || checks != "boards_level_check,boards_mood_check,boards_note_check,boards_score_check" {
			t.Errorf("the add steps give the CHECK constraints %q (error %v), want those of level, mood, note and score", checks, err)
		}
		if _, err := noted.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		noteRuntime := noteCfg.Copy()
		noteRuntime.User, noteRuntime.Password = tenancy.RuntimeRole, "tables-check"
		noteReader := stdlib.OpenDB(*noteRuntime)
		defer noteReader.Close()
		if err := boardsbase.CheckLedger(ctx, noted); err != nil {
			t.Errorf("the ledger check of the release before refuses the adds with no default: %v", err)
		}
		if err := boardsbase.VerifySchema(ctx, noted); err != nil {
			t.Errorf("the schema check of the release before refuses the adds with no default: %v", err)
		}
		if err := manifest.Check(ctx, noteReader, owned(boardsbase.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release before refuses the adds with no default: %v", err)
		}
		if err := manifest.Check(ctx, noteReader, owned(boardsnote.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release with the adds refuses the database: %v", err)
		}

		// A new database that the migrations of the release with the steps make has the same schema (ST-GEN-INV35).
		freshCfg, fresh := database(t, cfg, admin)
		migrate(t, freshCfg, fresh, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		freshCatalog, upCatalog := catalog(t, fresh), catalog(t, up)
		if strings.Join(freshCatalog, "\n") != strings.Join(upCatalog, "\n") {
			t.Errorf("a new database and an upgraded one differ (ST-GEN-INV35):\nnew:\n%s\nupgraded:\n%s",
				strings.Join(freshCatalog, "\n"), strings.Join(upCatalog, "\n"))
		}
	})

	t.Run("ST-SUP-RC01-OC22-T04 A step waits for a lock only within its lock timeout and runs again, and a reader keeps getting its row", func(t *testing.T) {
		ctx := context.Background()
		lockCfg, locked := database(t, cfg, admin)
		migrate(t, lockCfg, locked, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		first := uuid.Must(uuid.NewV7()).String()
		if code := write(t, locked, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES ($1, 'first')`, first); code != "" {
			t.Fatalf("the release before writes no board: %s", code)
		}
		// A session of the release before holds a lock on boards in an open transaction, as a long read does.
		holder, err := locked.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		if _, err := holder.ExecContext(ctx, `BEGIN; LOCK TABLE public."boards" IN ACCESS SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		job := stdlib.OpenDB(*lockCfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- boards.Migrate(ctx, conn) }()
		// The step waits for its ACCESS EXCLUSIVE lock behind the holder.
		deadline := time.Now().Add(10 * time.Second)
		for {
			var waiting bool
			if err := locked.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE relation = 'public.boards'::pg_catalog.regclass AND mode = 'AccessExclusiveLock' AND NOT granted)`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the step never waits for its lock on boards")
			}
			time.Sleep(20 * time.Millisecond)
		}
		// A reader that comes after the waiting step gets its row within the lock timeout of the step and a margin,
		// and never waits for the holder: the step gives up its place in the queue when its lock timeout ends.
		started := time.Now()
		for i := 0; i < 3; i++ {
			var title string
			tx, err := locked.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SET LOCAL statement_timeout = '2500ms'`); err != nil {
				t.Fatal(err)
			}
			err = tx.QueryRow(`SELECT "title" FROM public."boards" WHERE "id" = $1`, first).Scan(&title)
			_ = tx.Rollback()
			if err != nil {
				t.Fatalf("a read of the release before while the step waits: %v", err)
			}
			if title != "first" {
				t.Fatalf("a read of the release before gives %q", title)
			}
			time.Sleep(500 * time.Millisecond)
		}
		// The step runs again after each lock timeout and does not fail while the holder holds its lock.
		if wait := time.Since(started); wait < 2*time.Second {
			time.Sleep(2*time.Second - wait)
		}
		select {
		case err := <-done:
			t.Fatalf("the migration job ended while the holder held its lock, with %v; want it to wait and run again", err)
		default:
		}
		if _, err := holder.ExecContext(ctx, `COMMIT`); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("the migration job after the holder ended: %v", err)
			}
		case <-time.After(60 * time.Second):
			t.Fatal("the migration job did not end after the holder ended")
		}
		var rows int
		if err := locked.QueryRow(`SELECT count(*) FROM stego_schema.migrations WHERE version LIKE 'step_%'`).Scan(&rows); err != nil || rows != 6 {
			t.Errorf("the ledger holds %d step rows (error %v), want 6", rows, err)
		}
	})

	t.Run("ST-SUP-RC01-OC22-T05 An add step on a table with rows scans no row under its strong lock, and the release before restarts after each phase", func(t *testing.T) {
		ctx := context.Background()
		stepCfg, stepped := database(t, cfg, admin)
		migrate(t, stepCfg, stepped, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		if _, err := stepped.Exec(`INSERT INTO public."boards" ("tenant_id", "id", "title") SELECT 'tenant-a', gen_random_uuid(), 'b' || g FROM generate_series(1, 2000) AS g`); err != nil {
			t.Fatal(err)
		}
		if _, err := stepped.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := stepCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		// The migrations of the add steps of boardsnote in the order of the ledger, as the files give them; each phase
		// is applied as the owner role, and the release before restarts after each one.
		names, err := os.ReadDir("../boardsnote/migrations")
		if err != nil {
			t.Fatal(err)
		}
		job := stdlib.OpenDB(*stepCfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		var phases []string
		for _, entry := range names {
			name := strings.TrimSuffix(entry.Name(), ".sql")
			if !strings.HasPrefix(name, "step_") {
				continue
			}
			body, err := os.ReadFile("../boardsnote/migrations/" + entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			phases = append(phases, name)
			switch {
			case strings.Contains(name, "_index_"):
				if !strings.HasPrefix(string(body), "CREATE INDEX CONCURRENTLY IF NOT EXISTS ") && !strings.HasPrefix(string(body), "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ") {
					t.Errorf("%s does not build its index concurrently: %s", name, body)
				}
				if _, err := conn.ExecContext(ctx, string(body)); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			case strings.HasSuffix(name, "_validate"):
				if _, err := conn.ExecContext(ctx, string(body)); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			default:
				// The migration of the step itself: in one transaction, it scans no row of boards and builds no
				// index, while it holds the ACCESS EXCLUSIVE lock of an ALTER TABLE (decision on finding F2).
				tx, err := conn.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				// The view holds the counts of the session that are not yet reported, so the step's are the difference.
				const scanned = `SELECT coalesce((SELECT seq_scan + coalesce(idx_scan, 0) FROM pg_catalog.pg_stat_xact_user_tables WHERE relid = 'public.boards'::pg_catalog.regclass), 0)`
				var before int64
				if err := tx.QueryRowContext(ctx, scanned).Scan(&before); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if _, err := tx.ExecContext(ctx, string(body)); err != nil {
					_ = tx.Rollback()
					t.Fatalf("%s: %v", name, err)
				}
				var scans int64
				var modes string
				if err := tx.QueryRowContext(ctx, scanned+`,
  coalesce((SELECT pg_catalog.string_agg(mode, ',' ORDER BY mode) FROM pg_catalog.pg_locks WHERE pid = pg_catalog.pg_backend_pid() AND relation = 'public.boards'::pg_catalog.regclass), '')`).Scan(&scans, &modes); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if scans -= before; scans != 0 {
					t.Errorf("%s scans boards %d times while it holds the locks %s; want no scan", name, scans, modes)
				}
				for _, line := range strings.Split(string(body), "\n") {
					if strings.HasPrefix(line, "CREATE") && strings.Contains(line, " INDEX ") && strings.Contains(line, `ON public."boards"`) {
						t.Errorf("%s builds an index of boards in the transaction of the step: %s", name, line)
					}
				}
				// Each CHECK and foreign key that the step adds to boards is not yet validated: PostgreSQL validates a
				// constraint that is not NOT VALID by a scan in the transaction that adds it.
				var added, notValid int
				if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE NOT convalidated) FROM pg_catalog.pg_constraint
  WHERE conrelid = 'public.boards'::pg_catalog.regclass AND contype IN ('c', 'f') AND conname = ANY ($1)`, constraintsOf(string(body))).Scan(&added, &notValid); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if added != notValid || added != len(constraintsOf(string(body))) {
					t.Errorf("%s adds %d constraints to boards, of which %d are not yet validated; want each of %v NOT VALID", name, added, notValid, constraintsOf(string(body)))
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			}
			if err := boardsbase.VerifySchema(ctx, stepped); err != nil {
				t.Errorf("after %s the schema check of the release before refuses the database: %v", name, err)
			}
			if err := manifest.Check(ctx, reader, owned(boardsbase.SchemaManifest)); err != nil {
				t.Errorf("after %s the schema manifest of the release before refuses the database: %v", name, err)
			}
		}
		if len(phases) < 6 || !slices.ContainsFunc(phases, func(n string) bool { return strings.HasSuffix(n, "_validate") }) || !slices.ContainsFunc(phases, func(n string) bool { return strings.Contains(n, "_index_") }) {
			t.Errorf("the add steps of boardsnote have the migrations %v; want each phase", phases)
		}
		// After every phase the constraints are validated, and the release with the steps accepts the database.
		var invalid int
		if err := stepped.QueryRow(`SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid = 'public.boards'::pg_catalog.regclass AND NOT convalidated`).Scan(&invalid); err != nil || invalid != 0 {
			t.Errorf("%d constraints of boards are not validated after the steps (error %v)", invalid, err)
		}
		if err := manifest.Check(ctx, reader, owned(boardsnote.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release with the steps refuses the database: %v", err)
		}
	})

	t.Run("ST-SUP-RC01-OC22-T09 The validate migration of an add step checks each row of an owned table for a new foreign key, past row-level security", func(t *testing.T) {
		ctx := context.Background()
		fkCfg, db := database(t, cfg, admin)
		migrate(t, fkCfg, db, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		first, second := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
		if _, err := db.Exec(`INSERT INTO public."boards" ("tenant_id", "id", "title") VALUES ('tenant-a', $1, 'first'), ('tenant-a', $2, 'second')`, first, second); err != nil {
			t.Fatal(err)
		}
		job := stdlib.OpenDB(*fkCfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		// The job applies the migrations of boardsnote before the validation of the reference parent_id, each with
		// its ledger row, as the owner role.
		const validate = "step_0003_add-board-parent-id_expand_validate"
		entries, err := os.ReadDir("../boardsnote/migrations")
		if err != nil {
			t.Fatal(err)
		}
		var body string
		for _, entry := range entries {
			name := strings.TrimSuffix(entry.Name(), ".sql")
			if !strings.HasPrefix(name, "step_") || name > validate {
				continue
			}
			data, err := os.ReadFile("../boardsnote/migrations/" + entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if name == validate {
				body = string(data)
				continue
			}
			if _, err := conn.ExecContext(ctx, string(data)); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if _, err := conn.ExecContext(ctx, "INSERT INTO stego_schema.migrations (version, digest, compatible_with) VALUES ($1, $2, '{}')", name, boardsnote.Digest(string(data))); err != nil {
				t.Fatal(err)
			}
		}
		if !strings.Contains(body, `VALIDATE CONSTRAINT "boards_parent_id_fkey"`) {
			t.Fatalf("the migration %s does not validate the foreign key of parent_id: %q", validate, body)
		}
		// A row that the key refuses, which only a write past the key can make: a session in the replica role
		// fires no trigger of the key. The row of tenant-a refers to a board that is not there.
		orphan, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{"SET LOCAL session_replication_role = replica", `UPDATE public."boards" SET "parent_id" = '` + uuid.Must(uuid.NewV7()).String() + `' WHERE "id" = '` + first + `'`} {
			if _, err := orphan.Exec(statement); err != nil {
				_ = orphan.Rollback()
				t.Fatal(err)
			}
		}
		if err := orphan.Commit(); err != nil {
			t.Fatal(err)
		}
		// PostgreSQL 17.7 validates the key with one query as the owner role, which row-level security limits to the
		// rows of the tenant setting, here none: the body run as it is gives no error.
		plain, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, control := plain.ExecContext(ctx, body)
		_ = plain.Rollback()
		t.Logf("the body of %s run as it is as the owner role gives %v", validate, control)
		acl := func() string {
			var text string
			if err := db.QueryRow(`SELECT coalesce(relacl::text, '') FROM pg_catalog.pg_class WHERE oid = 'public.boards'::pg_catalog.regclass`).Scan(&text); err != nil {
				t.Fatal(err)
			}
			return text
		}
		state := func() (validated bool, rows int) {
			if err := db.QueryRow(`SELECT (SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid = 'public.boards'::pg_catalog.regclass AND conname = 'boards_parent_id_fkey'),
  (SELECT count(*) FROM stego_schema.migrations WHERE version = $1)`, validate).Scan(&validated, &rows); err != nil {
				t.Fatal(err)
			}
			return validated, rows
		}
		before := acl()
		err = boardsnote.Migrate(ctx, conn)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23503" || !strings.Contains(err.Error(), validate) {
			t.Fatalf("the job over a row that the key refuses gives %v, want the foreign key violation 23503 at %s", err, validate)
		}
		// The refusal names the step, the table and the key, and no row value (ST-SUP-RC01-OC46).
		var refused interface{ Refusal() string }
		if !errors.As(err, &refused) || !strings.Contains(refused.Refusal(), validate) || !strings.Contains(refused.Refusal(), "boards_parent_id_fkey") ||
			!strings.Contains(refused.Refusal(), "public.boards") || strings.Contains(refused.Refusal(), first) {
			t.Fatalf("the job over a row that the key refuses gives no refusal that names the step, the table and the key and no row value: %v", err)
		}
		if validated, rows := state(); validated || rows != 0 {
			t.Errorf("after the refusal the key is validated %v with %d ledger rows of %s, want it NOT VALID and no row", validated, rows, validate)
		}
		if after := acl(); after != before {
			t.Errorf("the refused validation changed the grants of boards from %q to %q", before, after)
		}
		// Once the row is fixed, the job validates the key and every later migration, and the owner role reads
		// boards again.
		if _, err := db.Exec(`UPDATE public."boards" SET "parent_id" = $1 WHERE "id" = $2`, second, first); err != nil {
			t.Fatal(err)
		}
		if err := boardsnote.Migrate(ctx, conn); err != nil {
			t.Fatalf("the job after the row is fixed: %v", err)
		}
		if validated, rows := state(); !validated || rows != 1 {
			t.Errorf("after the job the key is validated %v with %d ledger rows of %s", validated, rows, validate)
		}
		var reads bool
		if err := db.QueryRow(`SELECT pg_catalog.has_table_privilege($1, 'public.boards', 'SELECT')`, tenancy.OwnerRole).Scan(&reads); err != nil || !reads {
			t.Errorf("the owner role reads boards after the job: %v (error %v)", reads, err)
		}
	})

	t.Run("ST-SUP-RC01-OC38-T02 An index of an add step is built concurrently, and a failed build drops its invalid index at once", func(t *testing.T) {
		ctx := context.Background()
		slugCfg, slugged := database(t, cfg, admin)
		migrate(t, slugCfg, slugged, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		if _, err := slugged.Exec(`INSERT INTO public."boards" ("tenant_id", "id", "title") VALUES ('tenant-a', gen_random_uuid(), 'a'), ('tenant-a', gen_random_uuid(), 'b')`); err != nil {
			t.Fatal(err)
		}
		// A database event trigger gives both rows one slug right after the ALTER TABLE of the step, so the unique
		// build that follows fails on a duplicate after it made its index.
		if _, err := slugged.Exec(`CREATE FUNCTION public.dup_slug() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'public.boards'::pg_catalog.regclass AND attname = 'slug') THEN
    UPDATE public."boards" SET "slug" = 'same';
  END IF;
END $$;
CREATE EVENT TRIGGER dup_slug ON ddl_command_end WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION public.dup_slug();`); err != nil {
			t.Fatal(err)
		}
		job := stdlib.OpenDB(*slugCfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		index := func() (bool, bool) {
			var present, valid bool
			if err := slugged.QueryRow(`SELECT count(*) > 0, coalesce(bool_and(i.indisvalid), false) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
  WHERE c.relname = 'boards_slug_key'`).Scan(&present, &valid); err != nil {
				t.Fatal(err)
			}
			return present, valid
		}
		ledger := func(version string) bool {
			var found bool
			if err := slugged.QueryRow(`SELECT EXISTS (SELECT 1 FROM stego_schema.migrations WHERE version = $1)`, version).Scan(&found); err != nil {
				t.Fatal(err)
			}
			return found
		}
		// The step builds the search index of slug, then its unique index.
		const step, build = "step_0001_add-board-slug_expand", "step_0001_add-board-slug_expand_index_02"
		if err := boardsslug.Migrate(ctx, conn); err == nil || !strings.Contains(err.Error(), build) {
			t.Fatalf("the migration job with a duplicate gives %v, want the failure of %s", err, build)
		}
		if present, _ := index(); present {
			t.Error("the failed build left its invalid index; want it dropped at once (decision on finding F9)")
		}
		if !ledger(step) || ledger(build) {
			t.Errorf("after the failed build the ledger holds the step %v and the build %v; want the step only", ledger(step), ledger(build))
		}
		// The job holds no lock after it ends: neither the ledger lock of its session nor a transaction. Only the
		// locks of this test's database count: the jobs of other tests run on the same server at the same time.
		var held int
		if err := slugged.QueryRow(`SELECT count(*) FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND granted
  AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())`).Scan(&held); err != nil || held != 0 {
			t.Errorf("after the failed build %d advisory locks are held (error %v), want none", held, err)
		}
		// An invalid index of the same name that a build which stopped part way left is dropped before the next build.
		if _, err := slugged.Exec(`DROP EVENT TRIGGER dup_slug`); err != nil {
			t.Fatal(err)
		}
		if _, err := slugged.Exec(`CREATE UNIQUE INDEX CONCURRENTLY boards_slug_key ON public."boards" ("tenant_id", "slug")`); err == nil {
			t.Fatal("a unique build over the duplicate succeeded")
		}
		if present, valid := index(); !present || valid {
			t.Fatalf("the stand-in for a stopped build left the index present %v, valid %v; want an invalid index", present, valid)
		}
		if _, err := slugged.Exec(`UPDATE public."boards" SET "slug" = NULL`); err != nil {
			t.Fatal(err)
		}
		if err := boardsslug.Migrate(ctx, conn); err != nil {
			t.Fatalf("the migration job after the duplicate is gone: %v", err)
		}
		if present, valid := index(); !present || !valid || !ledger(build) {
			t.Errorf("after the second job the index is present %v and valid %v, and the ledger holds the build %v; want all", present, valid, ledger(build))
		}
		if _, err := slugged.Exec("DROP FUNCTION public.dup_slug(); ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'tables-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := slugCfg.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "tables-check"
		reader := stdlib.OpenDB(*runtime)
		defer reader.Close()
		if err := manifest.Check(ctx, reader, owned(boardsslug.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release with the step refuses the database: %v", err)
		}
		// The release before does not name the unique index of slug, and accepts it in the exact form of a later add
		// step: the tenant column first, on the column that it does not list.
		if err := manifest.Check(ctx, reader, owned(boardsbase.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release before refuses the database after the step: %v", err)
		}
	})

	// slugJob makes a database that the Board release before migrated, with two boards, and gives the session of the
	// migration job of the release with the add of Board.slug as the owner role.
	slugJob := func(t *testing.T) (*sql.DB, *sql.Conn) {
		t.Helper()
		ctx := context.Background()
		slugCfg, slugged := database(t, cfg, admin)
		migrate(t, slugCfg, slugged, func(ctx context.Context, conn *sql.Conn) error { return boardsbase.Migrate(ctx, conn) }, "boardsbase_access.json")
		if _, err := slugged.Exec(`INSERT INTO public."boards" ("tenant_id", "id", "title") VALUES ('tenant-a', gen_random_uuid(), 'a'), ('tenant-a', gen_random_uuid(), 'b')`); err != nil {
			t.Fatal(err)
		}
		job := stdlib.OpenDB(*slugCfg)
		t.Cleanup(func() { _ = job.Close() })
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		return slugged, conn
	}
	ledgerHolds := func(t *testing.T, db *sql.DB, version string) bool {
		t.Helper()
		var found bool
		if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM stego_schema.migrations WHERE version = $1)`, version).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	indexState := func(t *testing.T, db *sql.DB, name string) (bool, bool) {
		t.Helper()
		var present, valid bool
		if err := db.QueryRow(`SELECT count(*) > 0, coalesce(bool_and(i.indisvalid), false) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
  WHERE c.relname = $1`, name).Scan(&present, &valid); err != nil {
			t.Fatal(err)
		}
		return present, valid
	}
	const slugSearch, slugUnique = "step_0001_add-board-slug_expand_index_01", "step_0001_add-board-slug_expand_index_02"

	t.Run("ST-SUP-RC01-OC38-T03 An index build waits for an older transaction with no lock timeout, and is built once", func(t *testing.T) {
		ctx := context.Background()
		busy, conn := slugJob(t)
		// A database event trigger counts each CREATE INDEX and DROP INDEX, so a build that ends at the lock timeout and
		// runs again shows.
		if _, err := busy.Exec(`CREATE SEQUENCE public.index_builds; CREATE SEQUENCE public.index_drops;
CREATE FUNCTION public.count_index() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  IF tg_tag = 'CREATE INDEX' THEN PERFORM nextval('public.index_builds'); ELSE PERFORM nextval('public.index_drops'); END IF;
END $$;
CREATE EVENT TRIGGER count_index ON ddl_command_start WHEN TAG IN ('CREATE INDEX', 'DROP INDEX') EXECUTE FUNCTION public.count_index();`); err != nil {
			t.Fatal(err)
		}
		// A transaction of another session holds a snapshot for 3 s, longer than the lock timeout of a step. It holds
		// no lock on boards, so the ALTER TABLE of the step does not wait for it; CREATE INDEX CONCURRENTLY does.
		holder, err := busy.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		if _, err := holder.ExecContext(ctx, `BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM pg_catalog.pg_class`); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		done := make(chan error, 1)
		go func() { done <- boardsslug.Migrate(ctx, conn) }()
		time.Sleep(3*time.Second - time.Since(started))
		select {
		case err := <-done:
			t.Fatalf("the migration job ended while an older transaction was open, with %v; want the build to wait for it", err)
		default:
		}
		if _, err := holder.ExecContext(ctx, `COMMIT`); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("the migration job after the older transaction ended: %v", err)
			}
		case <-time.After(60 * time.Second):
			t.Fatal("the migration job did not end after the older transaction ended")
		}
		var builds, drops int64
		if err := busy.QueryRow(`SELECT (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.index_builds), (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.index_drops)`).Scan(&builds, &drops); err != nil {
			t.Fatal(err)
		}
		if builds != 2 || drops != 0 {
			t.Errorf("the job ran %d index builds and %d drops, want 2 builds, one for each index of the step, and no drop", builds, drops)
		}
		for _, name := range []string{"boards_slug_search", "boards_slug_key"} {
			if present, valid := indexState(t, busy, name); !present || !valid {
				t.Errorf("the index %s is present %v and valid %v, want both", name, present, valid)
			}
		}
		if !ledgerHolds(t, busy, slugSearch) || !ledgerHolds(t, busy, slugUnique) {
			t.Error("the ledger does not hold the rows of both index builds")
		}
	})

	t.Run("ST-SUP-RC01-OC38-T04 A failed drop of the invalid index after a failed build runs again, and when it still fails the job fails and names the index", func(t *testing.T) {
		ctx := context.Background()
		for _, c := range []struct {
			name     string
			failures int
		}{{"a drop that fails twice", 2}, {"a drop that always fails", 1000}} {
			t.Run(c.name, func(t *testing.T) {
				db, conn := slugJob(t)
				// The event trigger of ST-SUP-RC01-OC38-T02 makes the unique build fail on a duplicate, and a second one
				// refuses the first drops of an index. It counts each drop with a session advisory lock of key
				// (4242, n), which a rollback does not release. It does not count with nextval: after a checkpoint,
				// nextval logs the sequence and gives the transaction of the drop an ID, and then DROP INDEX
				// CONCURRENTLY fails as it is not the first action of its transaction, so a drop that the trigger
				// let through failed and ran again.
				if _, err := db.Exec(fmt.Sprintf(`CREATE FUNCTION public.dup_slug() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'public.boards'::pg_catalog.regclass AND attname = 'slug') THEN
    UPDATE public."boards" SET "slug" = 'same';
  END IF;
END $$;
CREATE EVENT TRIGGER dup_slug ON ddl_command_end WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION public.dup_slug();
CREATE FUNCTION public.fail_drop() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  drop_number bigint;
BEGIN
  SELECT count(*) + 1 INTO drop_number FROM pg_catalog.pg_locks
    WHERE locktype = 'advisory' AND classid = 4242 AND objsubid = 2 AND pid = pg_catalog.pg_backend_pid();
  PERFORM pg_catalog.pg_advisory_lock(4242, drop_number::integer);
  IF drop_number <= %d THEN
    RAISE EXCEPTION 'the test refuses the drop';
  END IF;
END $$;
CREATE EVENT TRIGGER fail_drop ON ddl_command_start WHEN TAG IN ('DROP INDEX') EXECUTE FUNCTION public.fail_drop();`, c.failures)); err != nil {
					t.Fatal(err)
				}
				err := boardsslug.Migrate(ctx, conn)
				if err == nil || !strings.Contains(err.Error(), slugUnique) {
					t.Fatalf("the migration job with a duplicate gives %v, want the failure of %s", err, slugUnique)
				}
				var drops int64
				if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND classid = 4242 AND objsubid = 2`).Scan(&drops); err != nil {
					t.Fatal(err)
				}
				present, valid := indexState(t, db, "boards_slug_key")
				if c.failures == 2 {
					if present || drops != 3 || strings.Contains(err.Error(), "drops of it failed") {
						t.Errorf("after two failed drops the index is present %v after %d drops, and the job gives %v; want it dropped by the third drop and only the build failure", present, drops, err)
					}
				} else if !present || valid || drops != 5 || !strings.Contains(err.Error(), `the failed build left the invalid index public."boards_slug_key", and 5 drops of it failed`) {
					t.Errorf("when each drop fails the index is present %v and valid %v after %d drops, and the job gives %v; want the invalid index named in the error after 5 drops", present, valid, drops, err)
				}
				if ledgerHolds(t, db, slugUnique) {
					t.Error("the ledger holds the failed build")
				}
			})
		}
	})

	t.Run("ST-SUP-RC01-OC38-T05 An index build fails when a relation of its name is there and is not the index of the step", func(t *testing.T) {
		ctx := context.Background()
		for _, c := range []struct{ name, setup, failed string }{
			{"a table of the name of the search index", `CREATE TABLE public."boards_slug_search" (x integer)`, slugSearch},
			{"an index of the name of the unique index with another definition", `CREATE INDEX "boards_slug_key" ON public."boards" ("tenant_id")`, slugUnique},
		} {
			t.Run(c.name, func(t *testing.T) {
				db, conn := slugJob(t)
				if _, err := db.Exec(c.setup); err != nil {
					t.Fatal(err)
				}
				if err := boardsslug.Migrate(ctx, conn); err == nil || !strings.Contains(err.Error(), c.failed) {
					t.Fatalf("the migration job gives %v, want the failure of %s", err, c.failed)
				}
				if ledgerHolds(t, db, c.failed) {
					t.Errorf("the ledger holds %s, whose index the step did not build", c.failed)
				}
			})
		}
		// A rerun after a build that succeeded and wrote no ledger row finds the index of the step and records it.
		t.Run("the index of the step from a build that wrote no ledger row", func(t *testing.T) {
			db, conn := slugJob(t)
			if err := boardsslug.Migrate(ctx, conn); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`DELETE FROM stego_schema.migrations WHERE version >= $1`, slugUnique); err != nil {
				t.Fatal(err)
			}
			if err := boardsslug.Migrate(ctx, conn); err != nil || !ledgerHolds(t, db, slugUnique) {
				t.Errorf("the rerun gives %v and the ledger holds the build %v; want no error and the row", err, ledgerHolds(t, db, slugUnique))
			}
		})
	})

	t.Run("ST-SUP-RC01-OC42-T02 The marker check accepts the digest of the stored shape and the one a release before wrote, and no other", func(t *testing.T) {
		ctx := context.Background()
		markCfg, mark := database(t, cfg, admin)
		migrate(t, markCfg, mark, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		var definition string
		if err := mark.QueryRow(`SELECT definition FROM stego_schema.generation`).Scan(&definition); err != nil || definition != boards.SchemaDefinition {
			t.Fatalf("a new database holds the marker digest %q (error %v), want the digest of the stored shape %s", definition, err, boards.SchemaDefinition)
		}
		before := os.Getenv("STEGO_TEST_MARKER_BEFORE")
		if len(before) != 64 || before == boards.SchemaDefinition {
			t.Fatalf("the digest of a release before is %q", before)
		}
		// A database that a release before ST-SUP-RC01-OC42 made holds the digest of the entities and collections.
		if _, err := mark.Exec(`UPDATE stego_schema.generation SET definition = $1`, before); err != nil {
			t.Fatal(err)
		}
		if err := boards.VerifySchema(ctx, mark); err != nil {
			t.Errorf("the marker check refuses the digest that a release before wrote: %v", err)
		}
		migrate(t, markCfg, mark, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		if _, err := mark.Exec(`UPDATE stego_schema.generation SET definition = $1`, strings.Repeat("0", 64)); err != nil {
			t.Fatal(err)
		}
		if err := boards.VerifySchema(ctx, mark); !errors.Is(err, boards.ErrSchemaGeneration) {
			t.Errorf("the marker check gives %v for the digest of another declaration, want ErrSchemaGeneration", err)
		}
	})

	t.Run("ST-SUP-RC01-OC42-T03 The migration job rewrites the marker digest of a release before to the digest of the stored shape once", func(t *testing.T) {
		ctx := context.Background()
		markCfg, mark := database(t, cfg, admin)
		migrate(t, markCfg, mark, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		before := os.Getenv("STEGO_TEST_MARKER_BEFORE")
		if len(before) != 64 || before == boards.SchemaDefinition {
			t.Fatalf("the digest of a release before is %q", before)
		}
		// A database that a release before ST-SUP-RC01-OC42 made holds the digest of the entities and collections.
		if _, err := mark.Exec(`UPDATE stego_schema.generation SET definition = $1`, before); err != nil {
			t.Fatal(err)
		}
		var versions int
		if err := mark.QueryRow(`SELECT count(*) FROM stego_schema.migrations`).Scan(&versions); err != nil {
			t.Fatal(err)
		}
		migrate(t, markCfg, mark, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		var definition string
		var after int
		if err := mark.QueryRow(`SELECT definition, (SELECT count(*) FROM stego_schema.migrations) FROM stego_schema.generation`).Scan(&definition, &after); err != nil {
			t.Fatal(err)
		}
		if definition != boards.SchemaDefinition || after != versions {
			t.Errorf("after the migration job the marker holds %q and the ledger %d rows; want the digest of the stored shape %s and the %d rows before", definition, after, boards.SchemaDefinition, versions)
		}
		if err := boards.VerifySchema(ctx, mark); err != nil {
			t.Errorf("the marker check refuses the rewritten digest: %v", err)
		}
		// A digest that is neither stays as it is: the job rewrites only the digest of a release before.
		other := strings.Repeat("0", 64)
		if _, err := mark.Exec(`UPDATE stego_schema.generation SET definition = $1`, other); err != nil {
			t.Fatal(err)
		}
		job := stdlib.OpenDB(*markCfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if err := boards.Migrate(ctx, conn); !errors.Is(err, boards.ErrSchemaGeneration) {
			t.Errorf("the migration job gives %v on the digest of another declaration, want ErrSchemaGeneration", err)
		}
		if err := mark.QueryRow(`SELECT definition FROM stego_schema.generation`).Scan(&definition); err != nil || definition != other {
			t.Errorf("the migration job changed the digest of another declaration to %q (error %v)", definition, err)
		}
		// A job that fails its ledger check, here on an edited migration, leaves the digest of a release before as it
		// is, so the pods of that release can still restart.
		if _, err := mark.Exec(`UPDATE stego_schema.generation SET definition = $1`, before); err != nil {
			t.Fatal(err)
		}
		if _, err := mark.Exec(`UPDATE stego_schema.migrations SET digest = $1 WHERE version = '001_initial'`, strings.Repeat("f", 64)); err != nil {
			t.Fatal(err)
		}
		if err := boards.Migrate(ctx, conn); !errors.Is(err, boards.ErrMigrationLedger) {
			t.Errorf("the migration job gives %v on an edited migration, want ErrMigrationLedger", err)
		}
		if err := mark.QueryRow(`SELECT definition FROM stego_schema.generation`).Scan(&definition); err != nil || definition != before {
			t.Errorf("a job that fails its ledger check left the marker %q (error %v), want the digest of a release before", definition, err)
		}
	})

	// retyped migrates the release before the retypes and the require, makes the tenant list with tenant-a as the
	// owner role, as the migration job does, writes as that release a board and a tag for each of the values, the
	// board's revision and the tag's level, each titled by its index, and migrates the three changes at expand.
	retyped := func(t *testing.T, revisions []string, levels []int64) (*pgx.ConnConfig, *sql.DB) {
		t.Helper()
		upCfg, up := database(t, cfg, admin)
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrtbase.Migrate(ctx, conn) }, "boardsrtbase_access.json")
		list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := up.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(), list, "INSERT INTO public.stego_tenants (tenant_id) VALUES ('tenant-a')"} {
			if _, err := tx.Exec(statement); err != nil {
				_ = tx.Rollback()
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		for i, revision := range revisions {
			if code := write(t, up, "tenant-a", `INSERT INTO public."boards" ("id", "title", "revision") VALUES (gen_random_uuid(), $1, $2)`, "old"+strconv.Itoa(i), revision); code != "" {
				t.Fatalf("the release before writes no board %q: %s", revision, code)
			}
		}
		for i, level := range levels {
			if code := write(t, up, "tenant-a", `INSERT INTO public."tags" ("id", "title", "level") VALUES (gen_random_uuid(), $1, $2)`, "old"+strconv.Itoa(i), level); code != "" {
				t.Fatalf("the release before writes no tag %d: %s", level, code)
			}
		}
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrt.Migrate(ctx, conn) }, "boardsrt_access.json")
		return upCfg, up
	}
	// retypeCopy gives the generated copy of the backfill of the change.
	retypeCopy := func(t *testing.T, change string) lease.Copy {
		t.Helper()
		for _, c := range boardsrt.BackfillCopies {
			if c.Change == change {
				c.Tenants = "public.stego_tenants"
				return c
			}
		}
		t.Fatalf("the release of the retypes has no backfill copy of %s", change)
		return lease.Copy{}
	}
	// batches runs the batch statement of the copy c over every row as the owner role, as the backfill does, in one
	// transaction, and gives the counts of rows moved and failed.
	batches := func(t *testing.T, db *sql.DB, c lease.Copy) (int64, int64) {
		t.Helper()
		step, err := c.Step()
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		var moved, failed int64
		var after *lease.Key
		for {
			batch, err := step(context.Background(), tx, after, 7)
			if err != nil {
				t.Fatal(err)
			}
			if batch.Read == 0 {
				break
			}
			moved, failed = moved+batch.Moved, failed+batch.Failed
			key := batch.LastKey
			after = &key
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return moved, failed
	}
	// rowsOf reads the columns of every row of tenant-a of the table by its title, as text, with "<null>" for NULL.
	rowsOf := func(t *testing.T, db *sql.DB, table string, columns ...string) map[string][]string {
		t.Helper()
		var list []string
		for _, c := range columns {
			list = append(list, "coalesce("+pgx.Identifier{c}.Sanitize()+"::text, '<null>')")
		}
		rows, err := db.Query(`SELECT "title", ` + strings.Join(list, ", ") + ` FROM public.` + pgx.Identifier{table}.Sanitize() + ` WHERE "tenant_id" = 'tenant-a'`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string][]string{}
		for rows.Next() {
			var title string
			values := make([]string, len(columns))
			targets := []any{&title}
			for i := range values {
				targets = append(targets, &values[i])
			}
			if err := rows.Scan(targets...); err != nil {
				t.Fatal(err)
			}
			out[title] = values
		}
		return out
	}
	// marked is a write of the release of the retypes: its transactions set the writer marker to its open changes.
	marked := func(t *testing.T, db *sql.DB, statement string, args ...any) string {
		t.Helper()
		return writeMarked(t, db, "tenant-a", strings.Join(boardsrt.SchemaSteps, ","), statement, args...)
	}
	before := func(t *testing.T, db *sql.DB, statement string, args ...any) string {
		t.Helper()
		return write(t, db, "tenant-a", statement, args...)
	}

	t.Run("ST-SUP-RC01-OC23-T02 The sync trigger of a retype and of a require converts and fills, and refuses only two changes that differ", func(t *testing.T) {
		_, up := retyped(t, []string{"7"}, []int64{70})
		if got := rowsOf(t, up, "boards", "revision", "revision_int64", "locale")["old0"]; !slices.Equal(got, []string{"7", "<null>", "en"}) {
			t.Fatalf("before the backfill the board of the release before is %v", got)
		}
		if got := rowsOf(t, up, "tags", "level", "level_string")["old0"]; !slices.Equal(got, []string{"70", "<null>"}) {
			t.Fatalf("before the backfill the tag of the release before is %v", got)
		}
		// The release before writes only the old columns; the trigger converts each into its new column, and the
		// require's default gives the new field its fill value.
		for _, statement := range []string{`INSERT INTO public."boards" ("id", "title", "revision") VALUES (gen_random_uuid(), 'old', '12')`,
			`INSERT INTO public."tags" ("id", "title", "level") VALUES (gen_random_uuid(), 'old', -5)`} {
			if code := before(t, up, statement); code != "" {
				t.Fatalf("an insert of the release before: %s", code)
			}
		}
		// The release of the retypes writes only the new columns; the trigger converts each back into its old column.
		for _, statement := range []string{`INSERT INTO public."boards" ("id", "title", "revision_int64", "locale") VALUES (gen_random_uuid(), 'new', 31, 'fr')`,
			`INSERT INTO public."tags" ("id", "title", "level_string") VALUES (gen_random_uuid(), 'new', '9007199254740993')`} {
			if code := marked(t, up, statement); code != "" {
				t.Fatalf("an insert of the release of the retypes: %s", code)
			}
		}
		b, g := rowsOf(t, up, "boards", "revision", "revision_int64", "locale"), rowsOf(t, up, "tags", "level", "level_string")
		if !slices.Equal(b["old"], []string{"12", "12", "en"}) || !slices.Equal(g["old"], []string{"-5", "-5"}) ||
			!slices.Equal(b["new"], []string{"31", "31", "fr"}) || !slices.Equal(g["new"], []string{"9007199254740993", "9007199254740993"}) {
			t.Errorf("the inserts give the boards %v and the tags %v", b, g)
		}
		// Updates of each side convert into the other.
		for _, w := range []struct {
			writer    func(*testing.T, *sql.DB, string, ...any) string
			statement string
		}{{before, `UPDATE public."boards" SET "revision" = '40' WHERE "title" = 'new'`}, {before, `UPDATE public."tags" SET "level" = 41 WHERE "title" = 'new'`},
			{marked, `UPDATE public."boards" SET "revision_int64" = 50 WHERE "title" = 'old'`}, {marked, `UPDATE public."tags" SET "level_string" = '51' WHERE "title" = 'old'`}} {
			if code := w.writer(t, up, w.statement); code != "" {
				t.Fatalf("%.60s: %s", w.statement, code)
			}
		}
		b, g = rowsOf(t, up, "boards", "revision", "revision_int64"), rowsOf(t, up, "tags", "level", "level_string")
		if !slices.Equal(b["new"], []string{"40", "40"}) || !slices.Equal(g["new"], []string{"41", "41"}) || !slices.Equal(b["old"], []string{"50", "50"}) || !slices.Equal(g["old"], []string{"51", "51"}) {
			t.Errorf("updates of each side give the boards %v and the tags %v", b, g)
		}
		// Both columns set to values that agree after the conversion are accepted; to values that differ, refused.
		if code := before(t, up, `UPDATE public."boards" SET "revision" = '60', "revision_int64" = 60 WHERE "title" = 'old'`); code != "" {
			t.Errorf("an update of both columns to values that agree: %s", code)
		}
		for name, writer := range map[string]func(*testing.T, *sql.DB, string, ...any) string{"before": before, "retype": marked} {
			for _, statement := range []string{`UPDATE public."boards" SET "revision" = '61', "revision_int64" = 62 WHERE "title" = 'old'`,
				`UPDATE public."tags" SET "level" = 1, "level_string" = '2' WHERE "title" = 'old'`} {
				if code := writer(t, up, statement); code != "23514" {
					t.Errorf("the release %s: %.70s gives %q, want 23514", name, statement, code)
				}
			}
		}
		if code := before(t, up, `INSERT INTO public."boards" ("id", "title", "revision", "revision_int64") VALUES (gen_random_uuid(), 'clash', '1', 2)`); code != "23514" {
			t.Errorf("an insert of the release before that sets the new column to a value that differs gives %q, want 23514", code)
		}
	})

	t.Run("ST-SUP-RC01-OC33-T01 A value that does not convert gets the fill value and the old release's write is accepted", func(t *testing.T) {
		_, up := retyped(t, nil, nil)
		for _, value := range []string{"12", "abc"} {
			if code := before(t, up, `INSERT INTO public."boards" ("id", "title", "revision") VALUES (gen_random_uuid(), $1, $1)`, value); code != "" {
				t.Fatalf("the release before writes %s: %s", value, code)
			}
		}
		got := rowsOf(t, up, "boards", "revision", "revision_int64")
		if !slices.Equal(got["12"], []string{"12", "12"}) || !slices.Equal(got["abc"], []string{"abc", "0"}) {
			t.Errorf("the writes of the release before give %v; want 12 and then the fill value 0", got)
		}
		if code := before(t, up, `UPDATE public."boards" SET "revision" = '9999999999999999999999' WHERE "title" = '12'`); code != "" {
			t.Errorf("an update of the release before to a value out of range is refused: %s", code)
		}
		if got := rowsOf(t, up, "boards", "revision_int64")["12"]; !slices.Equal(got, []string{"0"}) {
			t.Errorf("an update to a value out of range gives %v, want the fill value 0", got)
		}
	})

	t.Run("ST-SUP-RC01-OC36-T02 The batch of a retype converts the unset rows after the checkpoint, counts the rows that do not convert with no fill value, and fills them with one", func(t *testing.T) {
		var revisions []string
		var levels []int64
		for i := 0; i < 20; i++ {
			revision := strconv.Itoa(i)
			if i%7 == 3 {
				revision = "x" + revision
			}
			revisions, levels = append(revisions, revision), append(levels, int64(i)*1000003)
		}
		_, up := retyped(t, revisions, levels)
		// The retype of revision with no fill value: the guard keeps the 3 rows that do not convert unset, and counts them.
		noFill := retypeCopy(t, "board-revision-retype")
		noFill.Convert = strings.Replace(noFill.Convert, "ELSE '0' END", "ELSE NULL END", 1)
		noFill.Guard = "pg_catalog.pg_input_is_valid({K}, 'pg_catalog.int8')"
		if moved, failed := batches(t, up, noFill); moved != 17 || failed != 3 {
			t.Errorf("the batch with no fill value moves %d and counts %d failed, want 17 and 3", moved, failed)
		}
		if moved, failed := batches(t, up, noFill); moved != 0 || failed != 3 {
			t.Errorf("a second batch over the same rows moves %d and counts %d failed, want 0 and 3", moved, failed)
		}
		// With the fill value, the same batch fills the 3 rows and changes no other.
		was := rowsOf(t, up, "boards", "revision", "revision_int64")
		if moved, failed := batches(t, up, retypeCopy(t, "board-revision-retype")); moved != 3 || failed != 0 {
			t.Errorf("the batch with the fill value moves %d and counts %d failed, want 3 and 0", moved, failed)
		}
		for title, values := range rowsOf(t, up, "boards", "revision", "revision_int64") {
			want := was[title]
			if want[1] == "<null>" {
				want = []string{want[0], "0"}
			}
			if !slices.Equal(values, want) {
				t.Errorf("the board %s is %v after the fill, want %v", title, values, want)
			}
		}
		// The total retype of level moves every row and counts none failed.
		if moved, failed := batches(t, up, retypeCopy(t, "tag-level-retype")); moved != 20 || failed != 0 {
			t.Errorf("the batch of the total retype moves %d and counts %d failed, want 20 and 0", moved, failed)
		}
		for _, c := range boardsrt.BackfillCopies {
			if _, err := up.Exec(c.Validate()); err != nil {
				t.Errorf("the completeness CHECK of %s does not validate after its batches: %v", c.Change, err)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC36-T01 A batch moves only unset rows after the checkpoint, fills or counts rows that do not convert, and counts duplicates", func(t *testing.T) {
		// tenantList makes the tenant list with tenant-a and tenant-b as the owner role, as the migration job does.
		tenantList := func(t *testing.T, db *sql.DB) {
			t.Helper()
			list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(), list, "INSERT INTO public.stego_tenants (tenant_id) VALUES ('tenant-a'), ('tenant-b')"} {
				if _, err := tx.Exec(statement); err != nil {
					_ = tx.Rollback()
					t.Fatalf("%.60s: %v", statement, err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		// rowVersions reads each row of the table with the transaction that last wrote it (xmin), so a batch that
		// writes a row, even with the same values, shows.
		rowVersions := func(t *testing.T, db *sql.DB, table string) map[string]string {
			t.Helper()
			rows, err := db.Query(`SELECT "id"::text, xmin::text || ':' || pg_catalog.row_to_json(r)::text FROM public.` + pgx.Identifier{table}.Sanitize() + ` r`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			out := map[string]string{}
			for rows.Next() {
				var id, version string
				if err := rows.Scan(&id, &version); err != nil {
					t.Fatal(err)
				}
				out[id] = version
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			return out
		}

		// The rename of Board.title to heading at expand over 12 boards of tenant-a: the first run moves each, a second
		// run over the same key range moves none and writes no row.
		renameCfg, rename := database(t, cfg, admin)
		migrate(t, renameCfg, rename, func(ctx context.Context, conn *sql.Conn) error { return boardsrnbase.Migrate(ctx, conn) }, "boardsrnbase_access.json")
		tenantList(t, rename)
		if code := write(t, rename, "tenant-a", `INSERT INTO public."boards" ("id", "title") SELECT gen_random_uuid(), 'b' || g FROM generate_series(1, 12) g`); code != "" {
			t.Fatalf("the release before writes no boards: %s", code)
		}
		migrate(t, renameCfg, rename, func(ctx context.Context, conn *sql.Conn) error { return boardsrn.Migrate(ctx, conn) }, "boardsrn_access.json")
		renameCopy := boardsrn.BackfillCopies[0]
		renameCopy.Tenants = "public.stego_tenants"
		if moved, failed := batches(t, rename, renameCopy); moved != 12 || failed != 0 {
			t.Errorf("the batch of the rename moves %d and counts %d failed, want 12 and 0", moved, failed)
		}
		was := rowVersions(t, rename, "boards")
		if moved, failed := batches(t, rename, renameCopy); moved != 0 || failed != 0 {
			t.Errorf("a second batch of the rename over the same rows moves %d and counts %d failed, want 0 and 0", moved, failed)
		}
		if now := rowVersions(t, rename, "boards"); !maps.Equal(was, now) {
			t.Errorf("a second batch of the rename wrote rows:\nbefore %v\nafter  %v", was, now)
		}
		for title, values := range rowsOf(t, rename, "boards", "title", "heading") {
			if values[0] != title || values[1] != title {
				t.Errorf("the board %s holds the title and heading %v after the batches, want the title in both", title, values)
			}
		}

		// The retype of Board.revision at expand over 20 boards, 3 of which do not convert: with no fill value the batch
		// counts the 3 and leaves them unset, again over the same rows; with the fill value it fills the 3 alone.
		var revisions []string
		for i := 0; i < 20; i++ {
			revision := strconv.Itoa(i)
			if i%7 == 3 {
				revision = "x" + revision
			}
			revisions = append(revisions, revision)
		}
		_, retype := retyped(t, revisions, nil)
		noFill := retypeCopy(t, "board-revision-retype")
		noFill.Convert = strings.Replace(noFill.Convert, "ELSE '0' END", "ELSE NULL END", 1)
		noFill.Guard = "pg_catalog.pg_input_is_valid({K}, 'pg_catalog.int8')"
		if moved, failed := batches(t, retype, noFill); moved != 17 || failed != 3 {
			t.Errorf("the batch with no fill value moves %d and counts %d failed, want 17 and 3", moved, failed)
		}
		was = rowVersions(t, retype, "boards")
		if moved, failed := batches(t, retype, noFill); moved != 0 || failed != 3 {
			t.Errorf("a second batch with no fill value moves %d and counts %d failed, want 0 and 3", moved, failed)
		}
		if now := rowVersions(t, retype, "boards"); !maps.Equal(was, now) {
			t.Errorf("a second batch with no fill value wrote rows:\nbefore %v\nafter  %v", was, now)
		}
		for title, values := range rowsOf(t, retype, "boards", "revision", "revision_int64") {
			if strings.HasPrefix(values[0], "x") != (values[1] == "<null>") {
				t.Errorf("the board %s holds %v after the batch with no fill value, want the new value unset exactly when the old does not convert", title, values)
			}
		}
		if moved, failed := batches(t, retype, retypeCopy(t, "board-revision-retype")); moved != 3 || failed != 0 {
			t.Errorf("the batch with the fill value moves %d and counts %d failed, want 3 and 0", moved, failed)
		}
		for title, values := range rowsOf(t, retype, "boards", "revision", "revision_int64") {
			if strings.HasPrefix(values[0], "x") && values[1] != "0" {
				t.Errorf("the board %s holds %v after the batch with the fill value, want the fill value 0", title, values)
			}
		}

		// The unique change site-name-eu-unique at expand over sites with two duplicate groups of its key in tenant-a
		// (alpha twice and beta three times in eu), and rows outside the key, delta of each tenant in eu among them, which
		// is one value in two tenants and so no group: its batch counts 2 groups and writes no row.
		uniqueCfg, unique := database(t, cfg, admin)
		migrate(t, uniqueCfg, unique, func(ctx context.Context, conn *sql.Conn) error { return uniquebase.Migrate(ctx, conn) }, "uniquebase_access.json")
		tenantList(t, unique)
		for _, row := range []struct{ tenant, name, region string }{
			{"tenant-a", "alpha", "eu"}, {"tenant-a", "alpha", "eu"}, {"tenant-a", "beta", "eu"}, {"tenant-a", "beta", "eu"},
			{"tenant-a", "beta", "eu"}, {"tenant-a", "gamma", "eu"}, {"tenant-a", "alpha", "us"}, {"tenant-a", "gamma", "us"},
			{"tenant-a", "gamma", "us"}, {"tenant-a", "delta", "eu"}, {"tenant-b", "alpha", "eu"}, {"tenant-b", "delta", "eu"},
		} {
			if code := write(t, unique, row.tenant, `INSERT INTO public."sites" ("id", "name", "region") VALUES (gen_random_uuid(), $1, $2)`, row.name, row.region); code != "" {
				t.Fatalf("the release before writes no site: %s", code)
			}
		}
		migrate(t, uniqueCfg, unique, func(ctx context.Context, conn *sql.Conn) error { return invstep.Migrate(ctx, conn) }, "invstep_access.json")
		if len(invstep.BackfillDuplicates) != 1 {
			t.Fatalf("the release of the unique change has the duplicate counts %+v, want one", invstep.BackfillDuplicates)
		}
		count := invstep.BackfillDuplicates[0]
		step, err := count.Step("")
		if err != nil {
			t.Fatal(err)
		}
		if got := count.Tenants(""); got != `"public".stego_tenants` {
			t.Fatalf("the tenant list of the duplicate count is %q, want \"public\".stego_tenants", got)
		}
		was = rowVersions(t, unique, "sites")
		// The backfill runs each batch in a transaction of one tenant of the list, with the tenant set first and the
		// tenant in the context of the step (lease.BackfillSettings.Tenants); a step with no tenant in its context is
		// refused.
		if _, err := step(context.Background(), nil, nil, 2); err == nil {
			t.Fatal("the step of an owned table with no tenant in its context gave no error")
		}
		listed, err := unique.Query("SELECT tenant_id FROM public.stego_tenants ORDER BY tenant_id")
		if err != nil {
			t.Fatal(err)
		}
		var tenants []runtimetenant.Tenant
		for listed.Next() {
			tn, err := runtimetenant.ScanRows(listed)
			if err != nil {
				t.Fatal(err)
			}
			tenants = append(tenants, tn)
		}
		listed.Close()
		var groups int64
		var read int
		perTenant := map[string]int{}
		for _, tn := range tenants {
			var after *lease.Key
			ctx, err := runtimetenant.WithTenant(context.Background(), tn)
			if err != nil {
				t.Fatal(err)
			}
			for {
				tx, err := runtimetenant.BeginOn(ctx, unique, tn, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
					t.Fatal(err)
				}
				batch, err := step(ctx, tx, after, 2)
				if err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if batch.Read == 0 {
					break
				}
				if batch.LastKey.Parts[0].Value != tn.ID() {
					t.Fatalf("a batch of %s ends at a key of %s", tn.ID(), batch.LastKey.Parts[0].Value)
				}
				read, groups = read+batch.Read, groups+batch.Duplicates
				perTenant[tn.ID()] += batch.Read
				key := batch.LastKey
				after = &key
			}
		}
		if perTenant["tenant-a"] != 10 || perTenant["tenant-b"] != 2 {
			t.Errorf("the batches read %v rows by tenant, want 10 of tenant-a and 2 of tenant-b, each in its own transactions", perTenant)
		}
		if read != 12 || groups != 2 {
			t.Errorf("the batches of the duplicate count read %d rows and count %d duplicate groups, want 12 and 2", read, groups)
		}
		if now := rowVersions(t, unique, "sites"); !maps.Equal(was, now) {
			t.Errorf("the batches of the duplicate count wrote rows:\nbefore %v\nafter  %v", was, now)
		}
	})

	t.Run("ST-SUP-RC01-OC37-T02 The expand step of a require gives each row there and each insert of the release before the fill value at once, and rewrites no table", func(t *testing.T) {
		upCfg, up := database(t, cfg, admin)
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrtbase.Migrate(ctx, conn) }, "boardsrtbase_access.json")
		if code := before(t, up, `INSERT INTO public."boards" ("id", "title", "revision") SELECT gen_random_uuid(), 'b' || g, '1' FROM generate_series(1, 50) g`); code != "" {
			t.Fatal(code)
		}
		node := func() uint32 {
			var n uint32
			if err := up.QueryRow(`SELECT relfilenode FROM pg_catalog.pg_class WHERE oid = 'public.boards'::regclass`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		was := node()
		migrate(t, upCfg, up, func(ctx context.Context, conn *sql.Conn) error { return boardsrt.Migrate(ctx, conn) }, "boardsrt_access.json")
		if now := node(); now != was {
			t.Errorf("the expand steps rewrote the table boards: relfilenode %d, then %d", was, now)
		}
		var unset int
		if err := up.QueryRow(`SELECT count(*) FROM public."boards" WHERE "locale" IS DISTINCT FROM 'en'`).Scan(&unset); err != nil {
			t.Fatal(err)
		}
		if unset != 0 {
			t.Errorf("%d rows there do not read the fill value en", unset)
		}
		if code := before(t, up, `INSERT INTO public."boards" ("id", "title", "revision") VALUES (gen_random_uuid(), 'late', '2')`); code != "" {
			t.Fatal(code)
		}
		if got := rowsOf(t, up, "boards", "locale")["late"]; !slices.Equal(got, []string{"en"}) {
			t.Errorf("an insert of the release before reads %v, want the fill value en", got)
		}
		var backfill, triggers int
		if err := up.QueryRow(`SELECT (SELECT count(*) FROM stego_schema.backfills WHERE change_id = 'board-locale-require'),
  (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.boards'::regclass AND tgname LIKE '%locale%')`).Scan(&backfill, &triggers); err != nil {
			t.Fatal(err)
		}
		if backfill != 0 || triggers != 0 {
			t.Errorf("the require has %d backfill rows and %d triggers, want none", backfill, triggers)
		}
	})

	t.Run("ST-GEN-UC12-R03-T03 Each release accepts the schema of a retype and a require at expand by its own manifest, and both refuse a changed sync function", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up := retyped(t, []string{"5", "zz"}, []int64{5, 6})
		runtime := reader(t, upCfg, up)
		if err := boardsrtbase.CheckLedger(ctx, up); err != nil {
			t.Errorf("the ledger check of the release before refuses the steps: %v", err)
		}
		if err := manifest.Check(ctx, runtime, owned(boardsrtbase.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release before refuses the steps at expand: %v", err)
		}
		for _, c := range boardsrt.BackfillCopies {
			batches(t, up, retypeCopy(t, c.Change))
			if _, err := up.Exec(c.Validate()); err != nil {
				t.Fatalf("the completeness CHECK of %s does not validate: %v", c.Change, err)
			}
		}
		for name, m := range map[string]manifest.Manifest{"before": boardsrtbase.SchemaManifest, "retype": boardsrt.SchemaManifest} {
			if err := manifest.Check(ctx, runtime, owned(m)); err != nil {
				t.Errorf("the schema manifest of the release %s refuses the steps after the backfill: %v", name, err)
			}
		}
		if _, err := up.Exec(`CREATE OR REPLACE FUNCTION stego_steps.boards_revision_sync() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER VOLATILE SET search_path = pg_catalog, pg_temp AS $f$BEGIN RETURN NEW; END;$f$`); err != nil {
			t.Fatal(err)
		}
		for name, m := range map[string]manifest.Manifest{"before": boardsrtbase.SchemaManifest, "retype": boardsrt.SchemaManifest} {
			if err := manifest.Check(ctx, runtime, owned(m)); err == nil {
				t.Errorf("the schema manifest of the release %s accepts a sync function that is not the template's", name)
			}
		}
	})

	// contractRetype runs the migration job of the release after the retypes and the require as the owner role, as
	// migrate does, and gives its error.
	contractRetype := func(t *testing.T, cfg *pgx.ConnConfig) error {
		t.Helper()
		ctx := context.Background()
		job := stdlib.OpenDB(*cfg)
		defer job.Close()
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		return boardsrtc.Migrate(ctx, conn)
	}
	// completeRetypes runs the batches of each retype, validates its completeness CHECK and marks it complete, as the
	// backfill does.
	completeRetypes := func(t *testing.T, db *sql.DB) {
		t.Helper()
		for _, c := range boardsrt.BackfillCopies {
			batches(t, db, retypeCopy(t, c.Change))
			for _, statement := range []string{c.Validate(), "UPDATE stego_schema.backfills SET completed_at = now() WHERE change_id = '" + c.Change + "'"} {
				if _, err := db.Exec(statement); err != nil {
					t.Fatalf("%.60s: %v", statement, err)
				}
			}
		}
	}

	t.Run("ST-SUP-RC01-OC39-T04 The contract of a retype drops the old column after its backfill, and the contract of a require makes its column required and keeps its default", func(t *testing.T) {
		ctx := context.Background()
		upCfg, up := retyped(t, []string{"5", "6"}, []int64{5, -6})
		was := catalog(t, up)
		var refused interface{ Refusal() string }
		if err := contractRetype(t, upCfg); !errors.As(err, &refused) || !strings.Contains(refused.Refusal(), "board-revision-retype") {
			t.Fatalf("the contract before the backfill ends with %v, want the refusal of board-revision-retype", err)
		}
		if now := catalog(t, up); !slices.Equal(was, now) {
			t.Errorf("the refused contract changed the catalog or the ledger:\n%s", strings.Join(now, "\n"))
		}
		completeRetypes(t, up)
		// The release of the require accepts the NOT NULL CHECK that the contract step adds NOT VALID while it runs.
		runtime := reader(t, upCfg, up)
		if _, err := up.Exec(`ALTER TABLE public."boards" ADD CONSTRAINT "boards_locale_not_null" CHECK ("locale" IS NOT NULL) NOT VALID`); err != nil {
			t.Fatal(err)
		}
		if err := manifest.Check(ctx, runtime, owned(boardsrt.SchemaManifest)); err != nil {
			t.Errorf("the schema manifest of the release of the require refuses the NOT NULL CHECK of its contract step: %v", err)
		}
		if _, err := up.Exec(`ALTER TABLE public."boards" DROP CONSTRAINT "boards_locale_not_null"`); err != nil {
			t.Fatal(err)
		}
		if err := contractRetype(t, upCfg); err != nil {
			t.Fatalf("the contract after the backfill: %v", err)
		}
		want := map[string]column{
			"revision_int64": {Name: "revision_int64", Type: "bigint", NotNull: true},
			"locale":         {Name: "locale", Type: "character varying(10)", NotNull: true, Default: "'en'::character varying"},
			// The contract gives the new column of a field with a default its default (walkthrough 14, W14-B3).
			"level_string": {Name: "level_string", Type: "text", NotNull: true, Default: "'0'::text"},
		}
		for _, table := range []string{"boards", "tags"} {
			for _, c := range columns(t, up, table) {
				if c.Name == "revision" || c.Name == "level" {
					t.Errorf("the old column %s is still there after the contract", c.Name)
				}
				if w, ok := want[c.Name]; ok {
					if c != w {
						t.Errorf("the column %s is %+v after the contract, want %+v", c.Name, c, w)
					}
					delete(want, c.Name)
				}
			}
		}
		if len(want) > 0 {
			t.Errorf("the columns %v are not there after the contract", want)
		}
		b, g := rowsOf(t, up, "boards", "revision_int64", "locale"), rowsOf(t, up, "tags", "level_string")
		if !slices.Equal(b["old0"], []string{"5", "en"}) || !slices.Equal(b["old1"], []string{"6", "en"}) || !slices.Equal(g["old0"], []string{"5"}) || !slices.Equal(g["old1"], []string{"-6"}) {
			t.Errorf("after the contract the boards are %v and the tags %v", b, g)
		}
		for name, m := range map[string]manifest.Manifest{"retype": boardsrt.SchemaManifest, "contract": boardsrtc.SchemaManifest} {
			if err := manifest.Check(ctx, runtime, owned(m)); err != nil {
				t.Errorf("the schema manifest of the release %s refuses the database after the contract: %v", name, err)
			}
		}
		// The release of the retype states no default for level_string, and accepts the default of the contract only
		// with the comment of its relaxed form; with no comment it refuses it.
		var comment string
		if err := up.QueryRow(`SELECT pg_catalog.col_description('public.tags'::regclass, (SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid = 'public.tags'::regclass AND attname = 'level_string'))`).Scan(&comment); err != nil {
			t.Fatal(err)
		}
		if comment != "stego relax step_0002_tag-level-retype_expand\ndefault '0'::text" {
			t.Errorf("the comment of level_string after the contract is %q", comment)
		}
		if _, err := up.Exec(`COMMENT ON COLUMN public."tags"."level_string" IS NULL`); err != nil {
			t.Fatal(err)
		}
		if err := manifest.Check(ctx, runtime, owned(boardsrt.SchemaManifest)); err == nil || !strings.Contains(err.Error(), "level_string") {
			t.Errorf("the schema manifest of the release of the retype accepts the default of level_string with no comment: %v", err)
		}
		if _, err := up.Exec(`COMMENT ON COLUMN public."tags"."level_string" IS E'stego relax step_0002_tag-level-retype_expand\ndefault ''0''::text'`); err != nil {
			t.Fatal(err)
		}
		if code := write(t, up, "tenant-a", `INSERT INTO public."tags" ("id", "title") VALUES (gen_random_uuid(), $1)`, "plain"); code != "" {
			t.Fatalf("an insert with no level after the contract: %s", code)
		}
		if got := rowsOf(t, up, "tags", "level_string")["plain"]; !slices.Equal(got, []string{"0"}) {
			t.Errorf("an insert with no level reads %v after the contract, want the default 0", got)
		}
		// A second run of the migration job changes nothing.
		was = catalog(t, up)
		if err := contractRetype(t, upCfg); err != nil {
			t.Fatalf("a rerun of the contract: %v", err)
		}
		if now := catalog(t, up); !slices.Equal(was, now) {
			t.Errorf("a rerun changed the catalog or the ledger")
		}
	})

	t.Run("ST-SUP-RC01-OC33-T02 Red team: no value is lost or changed between the old and the new type, through each writer, the backfill and the contract", func(t *testing.T) {
		// The edge values of each type, which the release before writes into the old columns before the expand step,
		// so that the backfill converts them, and again after it, so that the trigger does.
		levels := []int64{math.MinInt64, math.MinInt64 + 1, -9007199254740993, -1, 0, 1, 9007199254740993, math.MaxInt64 - 1, math.MaxInt64}
		revisions := []string{"0", "042", "-0", "+7", " 8", "9223372036854775807", "-9223372036854775808", "9223372036854775808", "1e3", "", "abc"}
		// converted is the value of each revision in the new column: its number as PostgreSQL reads an int8, or the
		// fill value 0 for a text that is not one.
		converted := map[string]string{"0": "0", "042": "42", "-0": "0", "+7": "7", " 8": "8", "9223372036854775807": "9223372036854775807",
			"-9223372036854775808": "-9223372036854775808", "9223372036854775808": "0", "1e3": "0", "": "0", "abc": "0"}
		upCfg, up := retyped(t, revisions, levels)
		for i, revision := range revisions {
			if code := before(t, up, `INSERT INTO public."boards" ("id", "title", "revision") VALUES (gen_random_uuid(), $1, $2)`, "late"+strconv.Itoa(i), revision); code != "" {
				t.Fatal(code)
			}
		}
		for i, level := range levels {
			if code := before(t, up, `INSERT INTO public."tags" ("id", "title", "level") VALUES (gen_random_uuid(), $1, $2)`, "late"+strconv.Itoa(i), level); code != "" {
				t.Fatal(code)
			}
			// The same values written by the release of the retypes into the new columns.
			text := strconv.FormatInt(level, 10)
			if code := marked(t, up, `INSERT INTO public."tags" ("id", "title", "level_string") VALUES (gen_random_uuid(), $1, $2)`, "new"+strconv.Itoa(i), text); code != "" {
				t.Fatal(code)
			}
			if code := marked(t, up, `INSERT INTO public."boards" ("id", "title", "revision_int64", "locale") VALUES (gen_random_uuid(), $1, $2, 'de')`, "new"+strconv.Itoa(i), level); code != "" {
				t.Fatal(code)
			}
		}
		completeRetypes(t, up)
		check := func(stage string, contracted bool) {
			t.Helper()
			oldRevision, oldLevel := "revision", "level"
			if contracted {
				oldRevision, oldLevel = "revision_int64", "level_string"
			}
			b, g := rowsOf(t, up, "boards", oldRevision, "revision_int64"), rowsOf(t, up, "tags", oldLevel, "level_string")
			for i, level := range levels {
				text := strconv.FormatInt(level, 10)
				for _, title := range []string{"old", "late", "new"} {
					row := g[title+strconv.Itoa(i)]
					if row[1] != text || (!contracted && row[0] != text) {
						t.Errorf("%s: the level %d written as %s reads %v", stage, level, title, row)
					}
				}
				if row := b["new"+strconv.Itoa(i)]; row[1] != text || (!contracted && row[0] != text) {
					t.Errorf("%s: the revision %d of the release of the retypes reads %v", stage, level, row)
				}
			}
			for i, revision := range revisions {
				for _, title := range []string{"old", "late"} {
					row := b[title+strconv.Itoa(i)]
					// The old column keeps the text that the release before wrote, byte for byte: the backfill passes
					// the trigger, so it never writes the old column.
					if row[1] != converted[revision] || (!contracted && row[0] != revision) {
						t.Errorf("%s: the revision %q written as %s reads %v, want %q in the new column", stage, revision, title, row, converted[revision])
					}
				}
			}
		}
		check("after the backfill", false)
		if err := contractRetype(t, upCfg); err != nil {
			t.Fatalf("the contract: %v", err)
		}
		check("after the contract", true)
	})
}

// constraintsOf gives the names of the constraints that the statements of body add to the table boards.
func constraintsOf(body string) []string {
	var names []string
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(line, `ALTER TABLE public."boards" ADD CONSTRAINT "`); ok {
			names = append(names, rest[:strings.Index(rest, `"`)])
		}
	}
	return names
}

// owned gives the generated manifest m with the owner role of the tenancy component as its owner, as the service
// runtime gives it (service.checkSchema), so the held schema of the sync functions has an owner to check. The tests
// of the migrations run the ledger alone, with no tenant list, so owned leaves out the tenant key of each table,
// which the migration job adds after the tenant list (ST-SUP-RP14-LC03); keyed checks the key.
func owned(m manifest.Manifest) manifest.Manifest {
	m = keyed(m)
	tables := make([]manifest.Table, len(m.Tables))
	for i, table := range m.Tables {
		if key := table.TenantKey; key != nil {
			table.TenantKey = nil
			table.Constraints = slices.DeleteFunc(slices.Clone(table.Constraints), func(c manifest.Constraint) bool { return c.Name == key.Name })
		}
		tables[i] = table
	}
	m.Tables = tables
	return m
}

// keyed gives the generated manifest m with the owner role of the tenancy component as its owner, with the tenant
// key of each owned table.
func keyed(m manifest.Manifest) manifest.Manifest {
	m.Owner = tenancy.OwnerRole
	return m
}

// addTenantKeys makes the tenant list as the owner role, as the migration job does, lists the tenants, and adds and
// validates the tenant key of each table of m that names one, in the form of the migration job (ST-SUP-RP14-LC03),
// and gives the number of keys.
func addTenantKeys(t *testing.T, db *sql.DB, m manifest.Manifest, tenants ...string) int {
	t.Helper()
	list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(), list}
	keys := 0
	for _, table := range m.Tables {
		if key := table.TenantKey; key != nil {
			keys++
			name := pgx.Identifier{table.Schema, table.Name}.Sanitize()
			statements = append(statements, "ALTER TABLE ONLY "+name+" ADD CONSTRAINT "+pgx.Identifier{key.Name}.Sanitize()+" FOREIGN KEY ("+
				pgx.Identifier{key.Column}.Sanitize()+") REFERENCES \"public\".stego_tenants (tenant_id) ON DELETE NO ACTION ON UPDATE NO ACTION NOT VALID",
				"ALTER TABLE ONLY "+name+" VALIDATE CONSTRAINT "+pgx.Identifier{key.Name}.Sanitize())
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			t.Fatalf("%.80s: %v", statement, err)
		}
		if i == 1 {
			for _, id := range tenants {
				if _, err := tx.Exec("INSERT INTO public.stego_tenants (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING", id); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return keys
}
