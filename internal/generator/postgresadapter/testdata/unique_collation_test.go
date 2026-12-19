package check_test

// The unique indexes of text keys in the C collation (code-point order, decided by the owner, John, 2026-12-17,
// recorded in ST-SUP-Q305; ST-SUP-RC01-OC57): the unique index of a unique field, of a unique_composite group, of the
// upsert key of a collection, of a within key and of a declared unique invariant compares text in the C collation; a
// database of a release before, whose unique indexes are in the default collation of the database and whose ledger
// holds the digest of the body that such a release applied, goes through the migration job to the C indexes, with
// the foreign key of a within reference moved onto the new index; a job that stops part way converges on its next
// run; and on a database of a glibc locale, at 0.4 of one CPU, a write of long text of rare characters stays fast.
// The host test TestTables of internal/generator/postgresadapter/tables_test.go runs it in the generated module.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/tables-check/boards"
	"example.com/tables-check/tenancy"
	"example.com/tables-check/uniquecp"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// goldenBodies gives the migration bodies of a golden file of the host test by name.
func goldenBodies(t *testing.T, file string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]string{}
	for _, part := range strings.Split(string(data), "== ")[1:] {
		name, body, _ := strings.Cut(part, "\n")
		bodies[strings.TrimSuffix(name, ".sql")] = body
	}
	if len(bodies) == 0 {
		t.Fatalf("the golden file %s holds no migration body", file)
	}
	return bodies
}

// uniqueOldBodies gives the migration bodies of uniquecp as the adapter wrote them before the code-point order, from
// the golden file of the host test, by name.
func uniqueOldBodies(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("uniquecp_before_code_point.sql")
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]string{}
	for _, part := range strings.Split(string(data), "== ")[1:] {
		name, body, _ := strings.Cut(part, "\n")
		bodies[strings.TrimSuffix(name, ".sql")] = body
	}
	if len(bodies) == 0 {
		t.Fatal("the golden file holds no migration body")
	}
	return bodies
}

// uniqueLists are the statements of the lists that the command generator emits for uniquecp, which the host test
// writes: the upsert-key lookup of the collection folder-settings.
func uniqueLists(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("uniquecp_lists.json")
	if err != nil {
		t.Fatal(err)
	}
	var lists map[string]string
	if err := json.Unmarshal(data, &lists); err != nil {
		t.Fatal(err)
	}
	if lists["upsert-key"] == "" {
		t.Fatal("the host test gives no statement of the upsert-key list")
	}
	return lists
}

// oldUniqueRelease takes the database db, which the job of uniquecp migrated, back to the state of a release before
// the code-point order: each unique index in the default collation under its own name, each foreign key bound to it
// added again and validated onto the old index, and the ledger row of each migration whose body held a unique index
// of text with the digest of the body of that release, which the release registers as an earlier digest and which
// the golden body of that release gives.
func oldUniqueRelease(t *testing.T, db *sql.DB, old map[string]string) {
	t.Helper()
	for _, i := range uniquecp.CollationIndexes() {
		for _, k := range i.Keys {
			if _, err := db.Exec("ALTER TABLE " + pgx.Identifier{k.Schema, k.Table}.Sanitize() + " DROP CONSTRAINT IF EXISTS " + pgx.Identifier{k.Name}.Sanitize()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec("DROP INDEX IF EXISTS " + i.Name); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(strings.ReplaceAll(i.Definition, ` COLLATE "C"`, "")); err != nil {
			t.Fatal(err)
		}
		for _, k := range i.Keys {
			if _, err := db.Exec("ALTER TABLE " + pgx.Identifier{k.Schema, k.Table}.Sanitize() + " ADD CONSTRAINT " + pgx.Identifier{k.Name}.Sanitize() + " " + k.Definition); err != nil {
				t.Fatal(err)
			}
		}
	}
	earlier := uniquecp.EarlierMigrationDigests()
	if len(earlier) == 0 {
		t.Fatal("the release registers no earlier digest of a body with a unique index of text")
	}
	for name, digests := range earlier {
		body, ok := old[name]
		if !ok {
			t.Errorf("the release registers an earlier digest of %s, which the release before did not apply", name)
			continue
		}
		sum := sha256.Sum256([]byte(body))
		if want := hex.EncodeToString(sum[:]); len(digests) != 1 || digests[0] != want {
			t.Errorf("the earlier digests of %s are %v, want the digest %s of the body of the release before", name, digests, want)
		}
		if _, err := db.Exec(`UPDATE stego_schema.migrations SET digest = $1 WHERE version = $2`, digests[0], name); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range uniquecp.CollationIndexes() {
		if got := indexDef(t, db, i.Name); got != strings.ReplaceAll(i.Definition, ` COLLATE "C"`, "") {
			t.Fatalf("the release before has the index %s as %q", i.Name, got)
		}
	}
}

// indexDef gives the definition of the index name, "missing" when there is none, and "invalid ..." for an index that
// is not valid and ready.
func indexDef(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	var definition string
	var valid bool
	err := db.QueryRow(`SELECT pg_catalog.pg_get_indexdef(i.indexrelid), i.indisvalid AND i.indisready FROM pg_catalog.pg_index i WHERE i.indexrelid = pg_catalog.to_regclass($1)`, name).Scan(&definition, &valid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "missing"
	case err != nil:
		t.Fatal(err)
	case !valid:
		return "invalid " + definition
	}
	return definition
}

// uniqueConverged fails the test when a unique index of the release is not in its C form, a temporary index of the
// rebuild is left, a foreign key of the schema public is NOT VALID, or a key of the release is not bound to its index.
func uniqueConverged(t *testing.T, db *sql.DB, when string) {
	t.Helper()
	for _, i := range uniquecp.CollationIndexes() {
		if got := indexDef(t, db, i.Name); got != i.Definition {
			t.Errorf("%s: the index %s is %q, want %q", when, i.Name, got, i.Definition)
		}
		for _, k := range i.Keys {
			var bound, validated bool
			err := db.QueryRow(`SELECT c.conindid = pg_catalog.to_regclass($3), c.convalidated FROM pg_catalog.pg_constraint c WHERE c.conrelid = pg_catalog.to_regclass($1) AND c.conname = $2`,
				pgx.Identifier{k.Schema, k.Table}.Sanitize(), k.Name, i.Name).Scan(&bound, &validated)
			if err != nil {
				t.Fatalf("%s: the foreign key %s of %s: %v", when, k.Name, k.Table, err)
			}
			if !bound || !validated {
				t.Errorf("%s: the foreign key %s is bound to the index %s %v and validated %v, want both", when, k.Name, i.Name, bound, validated)
			}
		}
	}
	var notValid []string
	rows, err := db.Query(`SELECT c.conname FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class r ON r.oid = c.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = r.relnamespace
WHERE n.nspname = 'public' AND NOT c.convalidated ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		notValid = append(notValid, name)
	}
	if len(notValid) > 0 {
		t.Errorf("%s: the constraints %v are NOT VALID", when, notValid)
	}
	var temps int
	if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_class c WHERE c.relkind = 'i' AND c.relname LIKE 'stego\_cp\_%'`).Scan(&temps); err != nil || temps != 0 {
		t.Errorf("%s: %d temporary indexes are left (%v)", when, temps, err)
	}
}

// refusal runs one statement as the runtime role in a transaction of the tenant, with the statement timeout of the
// query runtime, 5 s, and gives the SQLSTATE and the constraint of its error, or two empty strings, and its time. It
// commits a statement that passes when keep is true, and else rolls it back, so a probe changes no row.
func refusal(t *testing.T, db *sql.DB, tenant string, keep bool, statement string, args ...any) (code, constraint string, took time.Duration) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true), pg_catalog.set_config('statement_timeout', '5s', true)", tenant); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = tx.Exec(statement, args...)
	took = time.Since(started)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return pgErr.Code, pgErr.ConstraintName, took
		}
		t.Fatal(err)
	}
	if !keep {
		return "", "", took
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return "", "", took
}

// uniqueRows writes the rows of tenant-a: two folders, a setting of each, open and closed, a project with a sprint and
// a ticket in it, and a second project; it gives the IDs of the first folder, the two projects and the sprint.
func uniqueRows(t *testing.T, db *sql.DB) (folder, project, other, sprint string) {
	t.Helper()
	folder, project, other, sprint = uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, s := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO public."folders" ("id", "code", "region") VALUES ($1, 'f-1', 'eu'), (gen_random_uuid(), 'f-2', 'eu')`, []any{folder}},
		{`INSERT INTO public."settings" ("id", "folder_id", "name", "value", "state") VALUES (gen_random_uuid(), $1, 'colour', 'red', 'open'), (gen_random_uuid(), $1, 'size', 'red', 'closed')`, []any{folder}},
		{`INSERT INTO public."projects" ("id", "name") VALUES ($1, 'p-1'), ($2, 'p-2')`, []any{project, other}},
		{`INSERT INTO public."sprints" ("id", "project_id", "name") VALUES ($1, $2, 's-1')`, []any{sprint, project}},
		{`INSERT INTO public."tickets" ("id", "project_id", "sprint_id", "title") VALUES (gen_random_uuid(), $1, $2, 't-1')`, []any{project, sprint}},
	} {
		if code := write(t, db, "tenant-a", s.statement, s.args...); code != "" {
			t.Fatalf("%s: %s", s.statement, code)
		}
	}
	return folder, project, other, sprint
}

// uniqueRefusals gives the SQLSTATE and the constraint of each write that a unique index or the within key decides,
// by its description, so the forms before and after the rebuild can be compared.
func uniqueRefusals(t *testing.T, db *sql.DB, folder, project, other, sprint string) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, c := range []struct {
		name, statement string
		args            []any
	}{
		{"a second folder with the code f-1", `INSERT INTO public."folders" ("id", "code", "region") VALUES (gen_random_uuid(), 'f-1', 'us')`, nil},
		{"a folder with a new code", `INSERT INTO public."folders" ("id", "code", "region") VALUES (gen_random_uuid(), 'f-3', 'eu')`, nil},
		{"a second setting colour of the folder", `INSERT INTO public."settings" ("id", "folder_id", "name", "value", "state") VALUES (gen_random_uuid(), $1, 'colour', 'blue', 'closed')`, []any{folder}},
		{"a second open setting of the value red", `INSERT INTO public."settings" ("id", "folder_id", "name", "value", "state") VALUES (gen_random_uuid(), $1, 'weight', 'red', 'open')`, []any{folder}},
		{"a second closed setting of the value red", `INSERT INTO public."settings" ("id", "folder_id", "name", "value", "state") VALUES (gen_random_uuid(), $1, 'weight', 'red', 'closed')`, []any{folder}},
		{"a ticket of the sprint in its project", `INSERT INTO public."tickets" ("id", "project_id", "sprint_id", "title") VALUES (gen_random_uuid(), $1, $2, 't')`, []any{project, sprint}},
		{"a ticket of the sprint in another project", `INSERT INTO public."tickets" ("id", "project_id", "sprint_id", "title") VALUES (gen_random_uuid(), $1, $2, 't')`, []any{other, sprint}},
	} {
		code, constraint, _ := refusal(t, db, "tenant-a", false, c.statement, c.args...)
		got[c.name] = code + " " + constraint
	}
	return got
}

// glibcServer opens the server of a glibc locale of STEGO_TEST_GLIBC_POSTGRES_DSN as its administrator, as server
// does, and checks that its databases have the collation en_US.utf8 of the libc provider.
func glibcServer(t *testing.T) (*pgx.ConnConfig, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("STEGO_TEST_GLIBC_POSTGRES_DSN")
	if dsn == "" {
		t.Fatal("STEGO_TEST_GLIBC_POSTGRES_DSN names no PostgreSQL server of a glibc locale")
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
	var collate, provider string
	if err := admin.QueryRow(`SELECT datcollate, datlocprovider::text FROM pg_catalog.pg_database WHERE datname = 'template1'`).Scan(&collate, &provider); err != nil {
		t.Fatal(err)
	}
	if collate != "en_US.utf8" || provider != "c" {
		t.Fatalf("the server of STEGO_TEST_GLIBC_POSTGRES_DSN makes databases of the collation %s of the provider %s, want en_US.utf8 of libc (c)", collate, provider)
	}
	return cfg, admin
}

// rareText gives n characters of four bytes each in UTF-8 from U+20000 to U+2A6DF (CJK Unified Ideographs Extension
// B), whose compare in a glibc locale costs time that grows with the square of their number.
func rareText(n int) string {
	var b strings.Builder
	for range n {
		b.WriteRune(rune(0x20000 + rand.IntN(0xA6E0)))
	}
	return b.String()
}

func TestUniqueCollation(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()
	old := uniqueOldBodies(t)
	job := func(ctx context.Context, conn *sql.Conn) error { return uniquecp.Migrate(ctx, conn) }

	// upgraded makes a database that the job of uniquecp migrated, with the rows of uniqueRows, and takes it back to
	// the release before the code-point order.
	upgraded := func(t *testing.T) (*pgx.ConnConfig, *sql.DB, [4]string) {
		t.Helper()
		own, db := database(t, cfg, admin)
		migrate(t, own, db, job, "uniquecp_access.json")
		folder, project, other, sprint := uniqueRows(t, db)
		oldUniqueRelease(t, db, old)
		return own, db, [4]string{folder, project, other, sprint}
	}

	t.Run("ST-SUP-RC01-OC57-T01 The migration job takes the unique indexes of text keys of a database of a release before to the C collation, moves the within key onto its index, and refuses the same writes", func(t *testing.T) {
		names := map[string]bool{}
		for _, i := range uniquecp.CollationIndexes() {
			names[strings.TrimPrefix(i.Name, "public.")] = true
		}
		for _, want := range []string{`"folders_code_key"`, `"folders_region_code_key"`, `"settings_folder_id_name_key"`, `"one_open_value"`, `"sprints_project_id_id_key"`} {
			if !names[want] {
				t.Errorf("the release does not rebuild the unique index %s in the C collation (it rebuilds %v)", want, names)
			}
		}
		own, db, ids := upgraded(t)
		before := uniqueRefusals(t, db, ids[0], ids[1], ids[2], ids[3])
		for name, want := range map[string]string{
			"a second folder with the code f-1":         "23505 folders_code_key",
			"a folder with a new code":                  " ",
			"a second setting colour of the folder":     "23505 settings_folder_id_name_key",
			"a second open setting of the value red":    "23505 one_open_value",
			"a second closed setting of the value red":  " ",
			"a ticket of the sprint in its project":     " ",
			"a ticket of the sprint in another project": "23503 tickets_sprint_id_within_fkey",
		} {
			if before[name] != want {
				t.Errorf("before the job, %s gives %q, want %q", name, before[name], want)
			}
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after the job")
		if err := uniquecp.CheckLedger(ctx, db); err != nil {
			t.Errorf("the ledger check refuses the database after the job: %v", err)
		}
		if err := uniquecp.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release refuses the database after the job: %v", err)
		}
		// The C collation is deterministic, as the default collation is: each write gives the same answer, with the
		// same constraint, so the command names the same fields.
		after := uniqueRefusals(t, db, ids[0], ids[1], ids[2], ids[3])
		for name, want := range before {
			if got := after[name]; got != want {
				t.Errorf("after the job, %s gives %q, and before it %q", name, got, want)
			}
		}
		// A second run changes nothing.
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after a second job")

		// The upsert-key lookup of the command generator compares the tenant and the name in the C collation, so the
		// unique index of the upsert key serves it on the runtime role under row-level security in each
		// plan_cache_mode.
		if code := write(t, db, "tenant-a", `INSERT INTO public."settings" ("id", "folder_id", "name", "value", "state") SELECT gen_random_uuid(), $1, 'n-' || g, 'v-' || g, 'closed' FROM generate_series(1, 5000) g`, ids[0]); code != "" {
			t.Fatalf("no settings are written: %s", code)
		}
		if _, err := db.Exec(`ANALYZE public.settings`); err != nil {
			t.Fatal(err)
		}
		lookup := uniqueLists(t)["upsert-key"]
		for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
			plan := runtimePlan(t, db, "tenant-a", mode, lookup, "tenant-a", 2, ids[0], "n-77")
			if !strings.Contains(plan, "settings_folder_id_name_key") || strings.Contains(plan, "Seq Scan") {
				t.Errorf("the upsert-key lookup (plan_cache_mode %s) has the plan\n%s\nwant the C index settings_folder_id_name_key and no Seq Scan", mode, plan)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC57-T02 A rebuild that stops after the build or after the swap before the validation of the key converges on the next run, a missing index beside a valid temporary index is not made, and a row that breaks the key stops the job", func(t *testing.T) {
		own, db, _ := upgraded(t)
		var sprints = func() (i struct {
			Name, Temp, Build, Definition string
			Keys                          [][3]string
		}) {
			for _, c := range uniquecp.CollationIndexes() {
				if strings.HasSuffix(c.Name, `"sprints_project_id_id_key"`) {
					i.Name, i.Temp, i.Build, i.Definition = c.Name, c.Temp, c.Build, c.Definition
					for _, k := range c.Keys {
						i.Keys = append(i.Keys, [3]string{pgx.Identifier{k.Schema, k.Table}.Sanitize(), k.Name, k.Definition})
					}
				}
			}
			if i.Name == "" || len(i.Keys) != 1 || i.Keys[0][1] != "tickets_sprint_id_within_fkey" {
				t.Fatalf("the rebuild of sprints_project_id_id_key is %+v, want the index with the within key of tickets", i)
			}
			return i
		}()
		build := strings.Replace(sprints.Build, "CONCURRENTLY IF NOT EXISTS ", "", 1)
		bare := sprints.Name[strings.LastIndex(sprints.Name, ".")+1:]
		key := sprints.Keys[0]
		dropKey := "ALTER TABLE " + key[0] + " DROP CONSTRAINT " + pgx.Identifier{key[1]}.Sanitize()
		addKey := "ALTER TABLE " + key[0] + " ADD CONSTRAINT " + pgx.Identifier{key[1]}.Sanitize() + " " + key[2] + " NOT VALID"

		// A job that stopped after its build, before the swap: the old index, its key, and the valid temporary index.
		if _, err := db.Exec(build); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after the run after a stop before the swap")

		// A job that stopped after the swap and before the validation of the key: the C index under its name and the
		// key added NOT VALID onto it. The key checks each new write already; the next run validates it.
		oldUniqueRelease(t, db, old)
		for _, s := range []string{build, dropKey, "DROP INDEX " + sprints.Name, "ALTER INDEX " + sprints.Temp + " RENAME TO " + bare, addKey} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		var validated bool
		if err := db.QueryRow(`SELECT convalidated FROM pg_catalog.pg_constraint WHERE conname = $1`, key[1]).Scan(&validated); err != nil || validated {
			t.Fatalf("the key is validated %v after its add NOT VALID (%v)", validated, err)
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after the run after a stop before the validation")

		// No index of the name and no key, with a valid temporary index beside them: the swap drops the key and the
		// index, renames and adds the key in one transaction, so no run of the job leaves this state. The job makes
		// neither the index nor the key from it and leaves all as they are, so the check of the schema manifest
		// refuses the database (ST-SUP-RC01-OC12-T08).
		oldUniqueRelease(t, db, old)
		for _, s := range []string{build, dropKey, "DROP INDEX " + sprints.Name} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		if got := indexDef(t, db, sprints.Name); got != "missing" {
			t.Errorf("after the job over a missing index with a valid temporary index the index is %q, want it missing", got)
		}
		var temps, keys int
		if err := db.QueryRow(`SELECT (SELECT count(*) FROM pg_catalog.pg_class c WHERE c.relkind = 'i' AND c.relname LIKE 'stego\_cp\_%'),
	(SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = $1)`, key[1]).Scan(&temps, &keys); err != nil || temps != 1 || keys != 0 {
			t.Errorf("after the job there are %d temporary indexes and %d keys %s (%v), want the one temporary index left and no key made", temps, keys, key[1], err)
		}
		// The database is put back as the job left it after a whole swap, so the cases below start from it.
		for _, s := range []string{"ALTER INDEX " + sprints.Temp + " RENAME TO " + bare, strings.TrimSuffix(addKey, " NOT VALID"),
			"ALTER TABLE " + key[0] + " VALIDATE CONSTRAINT " + pgx.Identifier{key[1]}.Sanitize()} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		uniqueConverged(t, db, "after the database is put back")

		// A row that the key refuses, written while the key was NOT VALID past its trigger, stops the job at the
		// validation with a refusal that names the key, and leaves the key NOT VALID; the next run after the row is
		// corrected validates it.
		oldUniqueRelease(t, db, old)
		for _, s := range []string{build, dropKey, "DROP INDEX " + sprints.Name, "ALTER INDEX " + sprints.Temp + " RENAME TO " + bare, addKey} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		var other, sprint string
		if err := db.QueryRow(`SELECT (SELECT id::text FROM public.projects WHERE name = 'p-2'), (SELECT id::text FROM public.sprints WHERE name = 's-1')`).Scan(&other, &sprint); err != nil {
			t.Fatal(err)
		}
		bad := uuid.NewString()
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"SET session_replication_role = replica",
			`INSERT INTO public.tickets (tenant_id, id, project_id, sprint_id, title) VALUES ('tenant-a', '` + bad + `', '` + other + `', '` + sprint + `', 'bad')`,
			"RESET session_replication_role"} {
			if _, err := conn.ExecContext(ctx, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		_ = conn.Close()
		stopped := jobConn(t, own)
		if err := uniquecp.Migrate(ctx, stopped); err == nil || !strings.Contains(err.Error(), "tickets_sprint_id_within_fkey") || !strings.Contains(err.Error(), "does not validate") {
			t.Errorf("the job over a row that breaks the key gives %v, want the refusal that names tickets_sprint_id_within_fkey", err)
		}
		if err := db.QueryRow(`SELECT convalidated FROM pg_catalog.pg_constraint WHERE conname = $1`, key[1]).Scan(&validated); err != nil || validated {
			t.Errorf("after the refused job the key is validated %v (%v), want NOT VALID", validated, err)
		}
		if _, err := db.Exec(`DELETE FROM public.tickets WHERE id = $1`, bad); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after the run after the row was removed")
	})

	t.Run("ST-SUP-RC01-OC57-T03 On a database of a glibc locale at 0.4 of one CPU, an insert, an upsert lookup and a conflict of 500 four-byte characters with a tenant of 255 bytes each end far within the statement timeout", func(t *testing.T) {
		gcfg, gadmin := glibcServer(t)
		own, db := database(t, gcfg, gadmin)
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after the job on the glibc server")
		tenant := "t-" + rareText(63) + "x"
		if len(tenant) != 255 {
			t.Fatalf("the tenant has %d bytes, want 255", len(tenant))
		}
		folder := uuid.NewString()
		if code, _, _ := refusal(t, db, tenant, true, `INSERT INTO public."folders" ("id", "code", "region") VALUES ($1, $2, 'eu')`, folder, rareText(500)); code != "" {
			t.Fatalf("the folder is not written: %s", code)
		}
		insert := `INSERT INTO public."settings" ("id", "folder_id", "name", "value", "state") VALUES (gen_random_uuid(), $1, $2, $3, 'open')`
		var slowest time.Duration
		var names, values []string
		for range 16 {
			name, value := rareText(500), rareText(500)
			code, _, took := refusal(t, db, tenant, true, insert, folder, name, value)
			if code != "" {
				t.Fatalf("a setting of 500 four-byte characters is not written: %s", code)
			}
			names, values = append(names, name), append(values, value)
			slowest = max(slowest, took)
		}
		lookup := uniqueLists(t)["upsert-key"]
		code, _, lookupTook := refusal(t, db, tenant, false, lookup, tenant, 2, folder, rareText(500))
		if code != "" {
			t.Fatalf("the upsert-key lookup fails with %s", code)
		}
		// An upsert of a stored key: its lookup finds the row; an insert of it is refused by the index of the upsert
		// key, and of a stored open value by the index of the invariant, each with its constraint.
		_, _, storedTook := refusal(t, db, tenant, false, lookup, tenant, 2, folder, names[7])
		dupCode, dupName, dupTook := refusal(t, db, tenant, false, insert, folder, names[7], rareText(500))
		valCode, valName, valTook := refusal(t, db, tenant, false, insert, folder, rareText(500), values[9])
		t.Logf("C collation: slowest insert %v, lookup of a new key %v, of a stored key %v, conflict of the upsert key %v, of the invariant %v", slowest, lookupTook, storedTook, dupTook, valTook)
		if dupCode != "23505" || dupName != "settings_folder_id_name_key" || valCode != "23505" || valName != "one_open_value" {
			t.Errorf("the conflicts give %s %s and %s %s, want 23505 of settings_folder_id_name_key and of one_open_value", dupCode, dupName, valCode, valName)
		}
		limit := 2 * time.Second
		for name, took := range map[string]time.Duration{"the slowest insert": slowest, "the lookup of a new key": lookupTook, "the lookup of a stored key": storedTook,
			"the conflict of the upsert key": dupTook, "the conflict of the invariant": valTook} {
			if took > limit {
				t.Errorf("%s took %v on the glibc server, want at most %v", name, took, limit)
			}
		}

		// The same insert against the index of the upsert key in the default collation of the database, as a release
		// before built it, costs a compare of the glibc locale for each key that it meets: the test tells the two forms
		// apart. The index is built again over one setting only, so its own build sorts no long text (a build over the
		// 16 settings sorts them in that locale and can take minutes at 0.4 of one CPU); one insert then compares its
		// name with the name of that setting at least once. The next run of the job rebuilds the index.
		var index string
		for _, i := range uniquecp.CollationIndexes() {
			if strings.HasSuffix(i.Name, `"settings_folder_id_name_key"`) {
				index = i.Definition
			}
		}
		for _, s := range []string{`DROP INDEX public.settings_folder_id_name_key`,
			`DELETE FROM public.settings WHERE id <> (SELECT min(id::text)::uuid FROM public.settings)`,
			strings.ReplaceAll(index, ` COLLATE "C"`, "")} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		code, _, defaultTook := refusal(t, db, tenant, false, insert, folder, rareText(500), rareText(500))
		t.Logf("default collation: one insert against one key ended with %q after %v", code, defaultTook)
		if code != "" && code != "57014" {
			t.Errorf("an insert against the index in the default collation failed with %s", code)
		}
		if defaultTook < 300*time.Millisecond || defaultTook < 50*slowest {
			t.Errorf("an insert against one key of the index in the default collation took %v, and the slowest insert against 16 keys in the C collation %v: the glibc server does not show the cost that the C collation removes", defaultTook, slowest)
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		uniqueConverged(t, db, "after the job that rebuilds the index of the default collation")
	})

	t.Run("ST-SUP-RC01-OC57-T05 The migration job takes a database of release 3.353.0, with its search indexes in the C collation and its unique indexes in the default collation, through the ledger check to the C unique indexes", func(t *testing.T) {
		// The bodies that release 3.353.0 wrote for boards, the generator of work item 01a2844c at 13abb236c: the
		// search indexes in the C collation, the unique index cards_code_key in the default collation.
		released := goldenBodies(t, "boards_steps_3.353.0.sql")
		earlier := boards.EarlierMigrationDigests()
		current := boards.MigrationDigests()
		var withUnique []string
		for name, body := range released {
			sum := sha256.Sum256([]byte(body))
			digest := hex.EncodeToString(sum[:])
			if digest == current[name] {
				continue
			}
			if !slices.Contains(earlier[name], digest) {
				t.Errorf("the release does not take the digest %s of %s of release 3.353.0 (it takes %s and %v)", digest, name, current[name], earlier[name])
			}
			if strings.Contains(body, "CREATE UNIQUE INDEX") {
				withUnique = append(withUnique, name)
			}
		}
		if len(withUnique) == 0 {
			t.Fatal("no body of release 3.353.0 holds a unique index of text, so the case proves nothing")
		}
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		// The state of release 3.353.0: each unique index of text in the default collation, the search indexes as they
		// are, and the ledger rows with the digests of the bodies of that release.
		uniques := 0
		for _, i := range boards.CollationIndexes() {
			if !strings.HasPrefix(i.Definition, "CREATE UNIQUE INDEX ") {
				continue
			}
			uniques++
			for _, s := range []string{"DROP INDEX " + i.Name, strings.ReplaceAll(i.Definition, ` COLLATE "C"`, "")} {
				if _, err := db.Exec(s); err != nil {
					t.Fatalf("%s: %v", s, err)
				}
			}
		}
		if uniques == 0 {
			t.Fatal("boards has no unique index of text to rebuild")
		}
		for name, body := range released {
			sum := sha256.Sum256([]byte(body))
			if _, err := db.Exec(`UPDATE stego_schema.migrations SET digest = $1 WHERE version = $2`, hex.EncodeToString(sum[:]), name); err != nil {
				t.Fatal(err)
			}
		}
		if code := write(t, db, "tenant-a", `INSERT INTO public."boards" ("id", "title") VALUES (gen_random_uuid(), 'b-1')`); code != "" {
			t.Fatalf("no board is written: %s", code)
		}
		if err := boards.CheckLedger(ctx, db); err != nil {
			t.Fatalf("the ledger check refuses the database of release 3.353.0: %v", err)
		}
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		for _, i := range boards.CollationIndexes() {
			if got := indexDef(t, db, i.Name); got != i.Definition {
				t.Errorf("after the job the index %s is %q, want %q", i.Name, got, i.Definition)
			}
		}
		if err := boards.CheckLedger(ctx, db); err != nil {
			t.Errorf("the ledger check refuses the database after the job: %v", err)
		}
		if err := boards.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release refuses the database after the job: %v", err)
		}
	})


	t.Run("ST-SUP-RC01-OC57-T07 The migration job converts only a unique index of its earlier form, and leaves a missing unique index, one on other columns or with a predicate as it is", func(t *testing.T) {
		for _, c := range []struct{ name, statement, want string }{
			{"a missing unique index", `DROP INDEX public.folders_code_key`, "missing"},
			{"a unique index on other columns", `DROP INDEX public.folders_code_key; CREATE UNIQUE INDEX folders_code_key ON public.folders (tenant_id, region)`,
				"CREATE UNIQUE INDEX folders_code_key ON public.folders USING btree (tenant_id, region)"},
			{"a unique index with a predicate", `DROP INDEX public.folders_code_key; CREATE UNIQUE INDEX folders_code_key ON public.folders (tenant_id, code) WHERE region = 'eu'`,
				"CREATE UNIQUE INDEX folders_code_key ON public.folders USING btree (tenant_id, code) WHERE (region = 'eu'::text)"},
			{"a lookup index of the name", `DROP INDEX public.folders_code_key; CREATE INDEX folders_code_key ON public.folders (tenant_id, code)`,
				"CREATE INDEX folders_code_key ON public.folders USING btree (tenant_id, code)"},
		} {
			t.Run(c.name, func(t *testing.T) {
				own, db := database(t, cfg, admin)
				migrate(t, own, db, job, "uniquecp_access.json")
				if _, err := db.Exec(c.statement); err != nil {
					t.Fatal(err)
				}
				// The job of the release passes and changes nothing of the index, so the check of the schema manifest
				// (ST-SUP-RC01-OC12), which the migration job of the service runs before its backfills, refuses it.
				migrate(t, own, db, job, "uniquecp_access.json")
				if got := indexDef(t, db, "public.folders_code_key"); got != c.want {
					t.Errorf("after the job the index folders_code_key is %q, want %q as it was", got, c.want)
				}
				var temps int
				if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_class c WHERE c.relkind = 'i' AND c.relname LIKE 'stego\_cp\_%'`).Scan(&temps); err != nil || temps != 0 {
					t.Errorf("the job left %d temporary indexes (%v)", temps, err)
				}
			})
		}
		// The unique index that a within key is bound to: one on other columns, with the key bound to the primary key
		// instead, is left as it is, and so is the key.
		own, db := database(t, cfg, admin)
		migrate(t, own, db, job, "uniquecp_access.json")
		for _, s := range []string{`ALTER TABLE public.tickets DROP CONSTRAINT tickets_sprint_id_within_fkey`, `DROP INDEX public.sprints_project_id_id_key`,
			`CREATE UNIQUE INDEX sprints_project_id_id_key ON public.sprints (tenant_id, id, project_id)`} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		if got, want := indexDef(t, db, "public.sprints_project_id_id_key"), "CREATE UNIQUE INDEX sprints_project_id_id_key ON public.sprints USING btree (tenant_id, id, project_id)"; got != want {
			t.Errorf("after the job the index sprints_project_id_id_key is %q, want %q as it was", got, want)
		}
		var keys int
		if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = 'tickets_sprint_id_within_fkey'`).Scan(&keys); err != nil || keys != 0 {
			t.Errorf("the job made the within key again (%d, %v)", keys, err)
		}
		// The index that the within key is bound to in its earlier form, as a release before built it, with the key
		// dropped, or replaced under its name by one of another definition: the swap would drop and add the key, so the
		// job converts nothing. The index stays in its earlier form, no temporary index is built, the key stays as it
		// is, and the check of the schema manifest refuses the database (ST-SUP-RC01-OC12).
		var sprints uniquecp.CollationIndex
		for _, i := range uniquecp.CollationIndexes() {
			if strings.HasSuffix(i.Name, `"sprints_project_id_id_key"`) {
				sprints = i
			}
		}
		if len(sprints.Keys) != 1 {
			t.Fatalf("the rebuild of sprints_project_id_id_key has the keys %v, want the within key of tickets", sprints.Keys)
		}
		earlierIndex := strings.ReplaceAll(sprints.Definition, ` COLLATE "C"`, "")
		dropKey := `ALTER TABLE public.tickets DROP CONSTRAINT tickets_sprint_id_within_fkey`
		for _, c := range []struct {
			name    string
			changes []string
			key     string
		}{
			{"the index in its earlier form with the within key dropped", []string{dropKey}, "missing"},
			{"the index in its earlier form with the within key replaced by one with ON DELETE CASCADE", []string{dropKey,
				`ALTER TABLE public.tickets ADD CONSTRAINT tickets_sprint_id_within_fkey FOREIGN KEY (tenant_id, project_id, sprint_id) REFERENCES public.sprints (tenant_id, project_id, id) ON DELETE CASCADE`},
				"FOREIGN KEY (tenant_id, project_id, sprint_id) REFERENCES sprints(tenant_id, project_id, id) ON DELETE CASCADE"},
			{"the index in its earlier form with the within key replaced by one on the plain key of sprints", []string{dropKey,
				`ALTER TABLE public.tickets ADD CONSTRAINT tickets_sprint_id_within_fkey FOREIGN KEY (tenant_id, sprint_id) REFERENCES public.sprints (tenant_id, id)`},
				"FOREIGN KEY (tenant_id, sprint_id) REFERENCES sprints(tenant_id, id)"},
		} {
			t.Run(c.name, func(t *testing.T) {
				own, db := database(t, cfg, admin)
				migrate(t, own, db, job, "uniquecp_access.json")
				oldUniqueRelease(t, db, old)
				for _, s := range c.changes {
					if _, err := db.Exec(s); err != nil {
						t.Fatalf("%s: %v", s, err)
					}
				}
				keyOf := func() string {
					var definition string
					err := db.QueryRow(`SELECT pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE conname = 'tickets_sprint_id_within_fkey'`).Scan(&definition)
					if errors.Is(err, sql.ErrNoRows) {
						return "missing"
					}
					if err != nil {
						t.Fatal(err)
					}
					return definition
				}
				if got := keyOf(); got != c.key {
					t.Fatalf("before the job the key is %q, want %q", got, c.key)
				}
				migrate(t, own, db, job, "uniquecp_access.json")
				if got := indexDef(t, db, sprints.Name); got != earlierIndex {
					t.Errorf("after the job the index is %q, want it in its earlier form %q", got, earlierIndex)
				}
				if got := indexDef(t, db, sprints.Temp); got != "missing" {
					t.Errorf("after the job the temporary index is %q, want none", got)
				}
				if got := keyOf(); got != c.key {
					t.Errorf("after the job the key is %q, want it as it was, %q", got, c.key)
				}
				if _, err := db.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'unique-check'"); err != nil {
					t.Fatal(err)
				}
				runtime := own.Copy()
				runtime.User, runtime.Password = tenancy.RuntimeRole, "unique-check"
				reader := stdlib.OpenDB(*runtime)
				defer reader.Close()
				if err := manifest.Check(ctx, reader, owned(uniquecp.SchemaManifest)); err == nil || !strings.Contains(err.Error(), "tickets_sprint_id_within_fkey") {
					t.Errorf("the check of the schema manifest gives %v, want a fault that names tickets_sprint_id_within_fkey", err)
				}
			})
		}

		// A within key dropped from a database whose index is in its C form is not made again either, and the job
		// does not fail on it: the check of the schema manifest refuses the database.
		own, db = database(t, cfg, admin)
		migrate(t, own, db, job, "uniquecp_access.json")
		if _, err := db.Exec(`ALTER TABLE public.tickets DROP CONSTRAINT tickets_sprint_id_within_fkey`); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, job, "uniquecp_access.json")
		if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = 'tickets_sprint_id_within_fkey'`).Scan(&keys); err != nil || keys != 0 {
			t.Errorf("the job made the dropped within key again (%d, %v)", keys, err)
		}
	})

	t.Run("ST-SUP-RC01-OC57-T08 A change by hand to the bound key or to the index during the build leaves the swap to change nothing, and the check of the schema manifest refuses the database", func(t *testing.T) {
		var sprints uniquecp.CollationIndex
		for _, i := range uniquecp.CollationIndexes() {
			if strings.HasSuffix(i.Name, `"sprints_project_id_id_key"`) {
				sprints = i
			}
		}
		if len(sprints.Keys) != 1 || sprints.Keys[0].Table != "tickets" {
			t.Fatalf("the rebuild of sprints_project_id_id_key has the keys %v, want the within key of tickets", sprints.Keys)
		}
		earlierIndex := strings.ReplaceAll(sprints.Definition, ` COLLATE "C"`, "")
		dropKey := `ALTER TABLE public.tickets DROP CONSTRAINT tickets_sprint_id_within_fkey`
		addKey := `ALTER TABLE public.tickets ADD CONSTRAINT tickets_sprint_id_within_fkey FOREIGN KEY (tenant_id, project_id, sprint_id) REFERENCES public.sprints (tenant_id, project_id, id)`
		otherIndex := `CREATE UNIQUE INDEX sprints_project_id_id_key ON public.sprints USING btree (tenant_id, project_id, id) INCLUDE (name)`
		for _, c := range []struct {
			name         string
			changes      []string
			index, fault string
		}{
			{"the bound key dropped", []string{dropKey}, earlierIndex, "tickets_sprint_id_within_fkey"},
			{"the bound key replaced by one with ON DELETE CASCADE", []string{dropKey, addKey + ` ON DELETE CASCADE`}, earlierIndex, "tickets_sprint_id_within_fkey"},
			{"the index replaced by one of another definition", []string{dropKey, `DROP INDEX public.sprints_project_id_id_key`, otherIndex, addKey}, otherIndex, "table public.sprints"},
		} {
			t.Run(c.name, func(t *testing.T) {
				own, db, _ := upgraded(t)
				keyOf := func() string {
					var definition string
					err := db.QueryRow(`SELECT pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE conname = 'tickets_sprint_id_within_fkey'`).Scan(&definition)
					if errors.Is(err, sql.ErrNoRows) {
						return "missing"
					}
					if err != nil {
						t.Fatal(err)
					}
					return definition
				}
				// A session holds the lock of tickets, the table of the bound key, which the swap locks first, from
				// before the job starts. The check of the job before the build and the build CONCURRENTLY of the index
				// of sprints take no lock of tickets, so they run; the swap then waits for the lock. The session makes
				// its change by hand and commits while the swap waits: a change that commits after the check before the
				// build and before the swap.
				holder, err := db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.Close()
				if _, err := holder.ExecContext(ctx, "BEGIN; LOCK TABLE public.tickets IN ACCESS EXCLUSIVE MODE"); err != nil {
					t.Fatal(err)
				}
				job := make(chan error, 1)
				conn := jobConn(t, own)
				go func() { job <- uniquecp.Migrate(ctx, conn) }()
				deadline := time.Now().Add(2 * time.Minute)
				for {
					var waiting, built bool
					if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE relation = 'public.tickets'::pg_catalog.regclass AND NOT granted),
	EXISTS (SELECT 1 FROM pg_catalog.pg_index WHERE indexrelid = pg_catalog.to_regclass($1) AND indisvalid AND indisready)`, sprints.Temp).Scan(&waiting, &built); err != nil {
						t.Fatal(err)
					}
					if waiting && built {
						break
					}
					select {
					case err := <-job:
						t.Fatalf("the job ended with %v before its swap of sprints_project_id_id_key waited for the lock of tickets", err)
					default:
					}
					if time.Now().After(deadline) {
						t.Fatal("the swap of sprints_project_id_id_key does not wait for the lock of tickets after the build within 2 minutes")
					}
					time.Sleep(50 * time.Millisecond)
				}
				for _, s := range c.changes {
					if _, err := holder.ExecContext(ctx, s); err != nil {
						t.Fatalf("%s: %v", s, err)
					}
				}
				if _, err := holder.ExecContext(ctx, "COMMIT"); err != nil {
					t.Fatal(err)
				}
				changedKey := keyOf()
				if err := <-job; err != nil {
					t.Fatalf("the job over the change during the build: %v", err)
				}
				// The swap checked the index and the key again under its locks and rolled back: the index, the key and
				// the temporary index are as the change left them.
				if got := indexDef(t, db, sprints.Name); got != c.index {
					t.Errorf("after the job the index is %q, want it as the change left it, %q", got, c.index)
				}
				if got := keyOf(); got != changedKey {
					t.Errorf("after the job the key is %q, want it as the change left it, %q", got, changedKey)
				}
				if got := indexDef(t, db, sprints.Temp); got != sprints.TempDefinition {
					t.Errorf("after the job the temporary index is %q, want the one the build made, %q", got, sprints.TempDefinition)
				}
				// A next run changes nothing either: the index is no longer of its earlier form, or its key is not the
				// key of the release.
				migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return uniquecp.Migrate(ctx, conn) }, "uniquecp_access.json")
				if got := indexDef(t, db, sprints.Name); got != c.index {
					t.Errorf("after the next job the index is %q, want %q", got, c.index)
				}
				if got := keyOf(); got != changedKey {
					t.Errorf("after the next job the key is %q, want %q", got, changedKey)
				}
				if _, err := db.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'unique-check'"); err != nil {
					t.Fatal(err)
				}
				runtime := own.Copy()
				runtime.User, runtime.Password = tenancy.RuntimeRole, "unique-check"
				reader := stdlib.OpenDB(*runtime)
				defer reader.Close()
				// The check names the first fault it finds: the key, or for the index of another definition its table,
				// which holds that index and the unique temporary index that the manifest names neither of.
				if err := manifest.Check(ctx, reader, owned(uniquecp.SchemaManifest)); err == nil || !strings.Contains(err.Error(), c.fault) {
					t.Errorf("the check of the schema manifest gives %v, want a fault that names %s", err, c.fault)
				}
			})
		}
	})
}
