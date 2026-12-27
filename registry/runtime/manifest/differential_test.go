package manifest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

// sameCheck runs the check of m on db with the reads of ST-SUP-Q254 (check) and with the per-table reads before it
// (legacyCheck), for Check when job is nil and for CheckCatalog else, and fails the test when they give other
// faults, other faults in another order, other blocking faults, or one refuses and the other does not. Two errors
// that are no *Mismatch are the same outcome: the text of a read that fails names the read. It gives the faults, or
// the error of the batched reads.
func sameCheck(t *testing.T, name string, db Beginner, m Manifest, job *Job) ([]string, error) {
	t.Helper()
	ctx := context.Background()
	got, old := check(ctx, db, m, job), legacyCheck(ctx, db, m, job)
	var gotMismatch, oldMismatch *Mismatch
	gotIs, oldIs := errors.As(got, &gotMismatch), errors.As(old, &oldMismatch)
	switch {
	case gotIs && oldIs:
		if !slices.Equal(gotMismatch.Faults, grantOptionsSorted(oldMismatch.Faults)) {
			t.Errorf("%s: the batched reads give the faults\n%q\nand the per-table reads\n%q", name, gotMismatch.Faults, oldMismatch.Faults)
		}
		if !slices.Equal(gotMismatch.Blocking, oldMismatch.Blocking) {
			t.Errorf("%s: the batched reads give the blocking faults %q, and the per-table reads %q", name, gotMismatch.Blocking, oldMismatch.Blocking)
		}
		return gotMismatch.Faults, nil
	case got == nil && old == nil:
		return nil, nil
	case !gotIs && !oldIs && got != nil && old != nil:
		return nil, got
	default:
		t.Errorf("%s: the batched reads give %v, and the per-table reads %v", name, got, old)
		return nil, got
	}
}

// grantOptionsSorted gives faults with each run of faults of privileges with the grant option of one table or
// partition sorted: the reads of one table at a time gave them in the order of the rows of the catalog, which is no
// fixed order, and the batched reads sort them (security review sec-102, B2). Every other fault keeps its place. The
// faults of a schema are not sorted: checkSchema gives them in the order of the ACL in both codes (sec-102, C1).
func grantOptionsSorted(faults []string) []string {
	sorted := slices.Clone(faults)
	const marker, suffix = ": the privilege ", " is granted with the grant option"
	for i := 0; i < len(sorted); {
		prefix, _, ok := strings.Cut(sorted[i], marker)
		if !ok || !strings.HasSuffix(sorted[i], suffix) || !(strings.HasPrefix(prefix, "table ") || strings.HasPrefix(prefix, "partition ")) {
			i++
			continue
		}
		j := i + 1
		for j < len(sorted) && strings.HasPrefix(sorted[j], prefix+marker) && strings.HasSuffix(sorted[j], suffix) {
			j++
		}
		slices.Sort(sorted[i:j])
		i = j
	}
	return sorted
}

// sameInvalid checks that Validate refuses m, and that Check and CheckCatalog refuse it with that error both ways.
func sameInvalid(t *testing.T, name string, admin, reader *sql.DB, role string, m Manifest) {
	t.Helper()
	want := m.Validate()
	if want == nil {
		t.Fatalf("%s: Validate accepts the manifest", name)
	}
	ctx := context.Background()
	for _, c := range []struct {
		db  Beginner
		job *Job
	}{{reader, nil}, {admin, &Job{RuntimeRole: role}}} {
		got, old := check(ctx, c.db, m, c.job), legacyCheck(ctx, c.db, m, c.job)
		if got == nil || old == nil || got.Error() != want.Error() || old.Error() != want.Error() {
			t.Errorf("%s: the batched reads give %v and the per-table reads %v, want the refusal of Validate %v", name, got, old, want)
		}
	}
}

// sameChecks runs sameCheck for m on the database of the test in the two ways that a check runs: Check as the
// runtime role (reader), and CheckCatalog as the owner (admin) for the runtime role before the backfills of the job,
// with open changes. It gives the faults of both, and fails the test on any other error.
func sameChecks(t *testing.T, name string, admin, reader *sql.DB, role string, m Manifest) []string {
	t.Helper()
	faults, err := sameCheck(t, name+" (Check as the runtime role)", reader, m, nil)
	if err != nil {
		t.Errorf("%s: Check gives %v", name, err)
	}
	open := []Open{{Schema: "public", Table: "books", Check: "books_note_v2_complete"}, {Schema: "public", Table: "s03", Check: "s03_note_v2_complete"}}
	more, err := sameCheck(t, name+" (CheckCatalog before the backfills)", admin, m, &Job{RuntimeRole: role, BeforeBackfill: true, Open: open})
	if err != nil {
		t.Errorf("%s: CheckCatalog gives %v", name, err)
	}
	return append(faults, more...)
}

// differentialManifests are the manifests that each test database of the package is checked against when its test
// ends (database), so each state that a test leaves is read both ways: the manifest of the tests with books
// partitioned, and the one with books and folders as tables of declared entities, the held schema of the sync
// functions, two functions, a held and a shared schema, the runtime role as a confined role, the grants of books
// checked, an optional constraint, an optional index and a droppable column.
func differentialManifests(role string) map[string]Manifest {
	kitchen := stepManifest()
	kitchen.Functions = []Function{{Name: "public.books_maintain", Language: "plpgsql", Source: " BEGIN RETURN 1; END ", SecurityDefiner: true,
		Config: []string{"search_path=pg_catalog, pg_temp", "lock_timeout=2s"}, Returns: "integer", Execute: []string{role}},
		{Name: "public.books_count", Args: "integer", Language: "sql", Source: "SELECT 1", Returns: "integer"}}
	kitchen.Schemas = append(kitchen.Schemas, Schema{Name: "public", Shared: true}, Schema{Name: "books_held", Usage: []string{role}})
	kitchen.Confined = []string{role}
	kitchen.Tables[1].CheckGrants = true
	kitchen.Tables[1].Grants = []Grant{{Role: role, Privileges: []string{"SELECT", "INSERT"}}, {Role: role, Privileges: []string{"UPDATE"}, Columns: []string{"note"}}}
	kitchen.Tables[1].OptionalConstraints = []Constraint{{Name: "books_note_v2_complete", Kind: KindCheck, Definition: "CHECK (((note_v2 IS NOT NULL) OR (note IS NULL)))"}}
	kitchen.Tables[1].OptionalIndexes = []Index{{Name: "books_pages_live", Columns: []string{"tenant_id", "pages"}, Predicate: "(note IS NULL)"}}
	kitchen.Tables[0].Columns = append(kitchen.Tables[0].Columns, Column{Name: "gone", Type: "text", Droppable: true})
	return map[string]Manifest{"partitioned": partitionedWant(), "kitchen": kitchen}
}

// differential checks the database that a test leaves both ways (sameCheck): against the manifest with books
// partitioned with Check as the runtime role, and against the kitchen manifest with CheckCatalog before the
// backfills, with an open change (differentialManifests).
func differential(t *testing.T, admin, reader *sql.DB, role string) {
	t.Helper()
	manifests := differentialManifests(role)
	sameCheck(t, "the database at the end of "+t.Name()+" against the manifest partitioned", reader, manifests["partitioned"], nil)
	sameCheck(t, "the database at the end of "+t.Name()+" against the manifest kitchen (CheckCatalog)", admin, manifests["kitchen"],
		&Job{RuntimeRole: role, BeforeBackfill: true, Open: []Open{{Schema: "public", Table: "books", Check: "books_note_v2_complete"}}})
}

// synthetic gives the statements and the manifest of n tables as a service declares them (s00 to s<n-1>): each the
// table of a declared entity with a tenant column, row-level security, a tenant policy, a check, a foreign key to
// the table before it, a unique key with a predicate, a lookup index, a trigger and grants to the runtime role
// role; every fifth with an identity column; and a partitioned table with two partitions, two functions of the
// manifest, the held schema of the sync functions and the runtime role as a confined role.
func synthetic(n int, role string) (string, Manifest) {
	var b strings.Builder
	fmt.Fprintf(&b, `CREATE SCHEMA stego_steps; REVOKE ALL ON SCHEMA stego_steps FROM PUBLIC;
CREATE FUNCTION public.synth_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
CREATE FUNCTION public.synth_count(integer) RETURNS integer LANGUAGE sql AS 'SELECT $1';
REVOKE ALL ON FUNCTION public.synth_count(integer) FROM PUBLIC; GRANT EXECUTE ON FUNCTION public.synth_count(integer) TO %[1]s;
CREATE FUNCTION public.synth_maintain() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN 1; END $$;
REVOKE ALL ON FUNCTION public.synth_maintain() FROM PUBLIC; GRANT EXECUTE ON FUNCTION public.synth_maintain() TO %[1]s;
`, role)
	wall := "(tenant_id = current_setting('app.tenant'::text, true))"
	m := Manifest{Owner: testOwner, Schemas: []Schema{{Name: "stego_steps", Steps: true}}, Confined: []string{role}, Functions: []Function{
		{Name: "public.synth_count", Args: "integer", Language: "sql", Source: "SELECT $1", Returns: "integer", Execute: []string{role}},
		{Name: "public.synth_maintain", Language: "plpgsql", Source: " BEGIN RETURN 1; END ", SecurityDefiner: true,
			Config: []string{"search_path=pg_catalog, pg_temp"}, Returns: "integer", Execute: []string{role}}}}
	reject := Function{Name: "public.synth_reject", Language: "plpgsql", Source: " BEGIN RAISE EXCEPTION 'no'; END "}
	for i := range n {
		name := fmt.Sprintf("s%02d", i)
		identity := i%5 == 4
		fmt.Fprintf(&b, `CREATE TABLE public.%[1]s (
  tenant_id text NOT NULL DEFAULT current_setting('app.tenant'),
  id uuid NOT NULL,
  version bigint NOT NULL DEFAULT 1,
  name character varying(255) NOT NULL,
  note text,
  amount integer,
  parent_id uuid,
  created_time timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT %[1]s_pkey PRIMARY KEY (tenant_id, id),
  CONSTRAINT %[1]s_name_check CHECK (char_length(name) >= 1));
CREATE UNIQUE INDEX %[1]s_name_key ON public.%[1]s (tenant_id, name) WHERE note IS NULL;
CREATE INDEX %[1]s_name_search ON public.%[1]s (tenant_id, name);
ALTER TABLE public.%[1]s ENABLE ROW LEVEL SECURITY; ALTER TABLE public.%[1]s FORCE ROW LEVEL SECURITY;
CREATE POLICY stego_tenant ON public.%[1]s USING ("tenant_id" = pg_catalog.current_setting('app.tenant', true))
  WITH CHECK ("tenant_id" = pg_catalog.current_setting('app.tenant', true));
CREATE TRIGGER %[1]s_reject_row BEFORE DELETE ON public.%[1]s FOR EACH ROW EXECUTE FUNCTION public.synth_reject();
GRANT SELECT, INSERT, UPDATE ON public.%[1]s TO %[2]s;
`, name, role)
		t := Table{Schema: "public", Name: name, Entity: true, RowSecurity: true, CheckGrants: true,
			Columns: []Column{{Name: "tenant_id", Type: "text", NotNull: true, Default: "current_setting('app.tenant'::text)"},
				{Name: "id", Type: "uuid", NotNull: true}, {Name: "version", Type: "bigint", NotNull: true, Default: "1"},
				{Name: "name", Type: "character varying(255)", NotNull: true}, {Name: "note", Type: "text"}, {Name: "amount", Type: "integer"},
				{Name: "parent_id", Type: "uuid"}, {Name: "created_time", Type: "timestamp with time zone", NotNull: true, Default: "now()"}},
			Constraints: []Constraint{{Name: name + "_pkey", Kind: KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id, id)"},
				{Name: name + "_name_check", Kind: KindCheck, Definition: "CHECK ((char_length((name)::text) >= 1))"}},
			Indexes: []Index{{Name: name + "_pkey", Columns: []string{"tenant_id", "id"}},
				{Name: name + "_name_key", Columns: []string{"tenant_id", "name"}, Predicate: "(note IS NULL)"},
				{Name: name + "_name_search", Columns: []string{"tenant_id", "name"}, Lookup: true}},
			Policies: []Policy{{Name: "stego_tenant", Command: "*", Using: wall, WithCheck: wall}},
			Triggers: []Trigger{{Name: name + "_reject_row", Timing: "BEFORE", Row: true, Events: []string{"DELETE"}, Function: reject}},
			Grants:   []Grant{{Role: role, Privileges: []string{"SELECT", "INSERT", "UPDATE"}}}}
		if i > 0 {
			fmt.Fprintf(&b, "ALTER TABLE public.%[1]s ADD CONSTRAINT %[1]s_parent_id_fkey FOREIGN KEY (tenant_id, parent_id) REFERENCES public.s%02[2]d (tenant_id, id);\n", name, i-1)
			t.Constraints = append(t.Constraints, Constraint{Name: name + "_parent_id_fkey", Kind: KindForeignKey,
				Definition: fmt.Sprintf("FOREIGN KEY (tenant_id, parent_id) REFERENCES public.s%02d(tenant_id, id)", i-1)})
		}
		if identity {
			fmt.Fprintf(&b, "ALTER TABLE public.%s ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY (CACHE 1);\n", name)
			t.Columns = append(t.Columns, Column{Name: "seq", Type: "bigint", NotNull: true, Identity: "a"})
		}
		m.Tables = append(m.Tables, t)
	}
	b.WriteString(`CREATE TABLE public.synth_log (tenant_id text NOT NULL, seq bigint NOT NULL, note text,
  CONSTRAINT synth_log_pkey PRIMARY KEY (tenant_id, seq)) PARTITION BY LIST (tenant_id);
ALTER TABLE public.synth_log ENABLE ROW LEVEL SECURITY; ALTER TABLE public.synth_log FORCE ROW LEVEL SECURITY;
CREATE POLICY stego_tenant ON public.synth_log USING ("tenant_id" = pg_catalog.current_setting('app.tenant', true))
  WITH CHECK ("tenant_id" = pg_catalog.current_setting('app.tenant', true));
CREATE TRIGGER synth_log_reject_row BEFORE UPDATE OR DELETE ON public.synth_log FOR EACH ROW EXECUTE FUNCTION public.synth_reject();
CREATE TABLE public.synth_log_a PARTITION OF public.synth_log FOR VALUES IN ('a');
CREATE TABLE public.synth_log_all PARTITION OF public.synth_log DEFAULT;
CREATE TRIGGER synth_log_a_mark BEFORE TRUNCATE ON public.synth_log_a FOR EACH STATEMENT EXECUTE FUNCTION public.synth_reject();
CREATE TRIGGER synth_log_all_mark BEFORE TRUNCATE ON public.synth_log_all FOR EACH STATEMENT EXECUTE FUNCTION public.synth_reject();
`)
	m.Tables = append(m.Tables, Table{Schema: "public", Name: "synth_log", Partitioned: true, RowSecurity: true,
		Columns:           []Column{{Name: "tenant_id", Type: "text", NotNull: true}, {Name: "seq", Type: "bigint", NotNull: true}, {Name: "note", Type: "text"}},
		Constraints:       []Constraint{{Name: "synth_log_pkey", Kind: KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id, seq)"}},
		Indexes:           []Index{{Name: "synth_log_pkey", Columns: []string{"tenant_id", "seq"}}},
		Policies:          []Policy{{Name: "stego_tenant", Command: "*", Using: wall, WithCheck: wall}},
		Triggers:          []Trigger{{Name: "synth_log_reject_row", Timing: "BEFORE", Row: true, Events: []string{"UPDATE", "DELETE"}, Function: reject}},
		PartitionTriggers: []Trigger{{Name: "_mark", Timing: "BEFORE", Events: []string{"TRUNCATE"}, Function: reject}}})
	return b.String(), m
}

// mutation is one change of the database or of the manifest of synthetic: statement, with %role% for the runtime role,
// changes the database, and manifest, when it is not nil, the manifest. clean tells that Check accepts the change.
// any tells that the change has no expectation beyond the same outcome both ways, and invalid that the manifest is
// refused by Validate, both ways with the same error.
type mutation struct {
	name, statement     string
	manifest            func(*Manifest)
	clean, any, invalid bool
}

// mutations are the changes of the differential test: each object that Check reads, missing, extra or other.
var mutations = []mutation{
	{name: "a missing column", statement: "ALTER TABLE public.s03 DROP COLUMN note CASCADE"},
	{name: "a missing droppable column", statement: "ALTER TABLE public.s03 DROP COLUMN amount",
		manifest: func(m *Manifest) { m.Tables[3].Columns[5].Droppable = true }},
	{name: "an extra column of a built-in type", statement: "ALTER TABLE public.s01 ADD COLUMN extra text", clean: true},
	{name: "an extra column of a domain", statement: "CREATE DOMAIN public.short AS text CHECK (length(VALUE) < 9); ALTER TABLE public.s01 ADD COLUMN extra public.short"},
	{name: "an extra column with a constant default", statement: "ALTER TABLE public.s01 ADD COLUMN extra text DEFAULT 'x'", clean: true},
	{name: "an extra column with a default of a function", statement: "ALTER TABLE public.s01 ADD COLUMN extra text DEFAULT current_user"},
	{name: "a column of another type", statement: "ALTER TABLE public.s02 ALTER COLUMN name TYPE character varying(300)"},
	{name: "a nullable column", statement: "ALTER TABLE public.s02 ALTER COLUMN name DROP NOT NULL"},
	{name: "a NOT NULL column that the manifest takes nullable", statement: "ALTER TABLE public.s02 ALTER COLUMN note SET NOT NULL", clean: true},
	{name: "another collation", statement: `ALTER TABLE public.s02 ALTER COLUMN note TYPE text COLLATE "POSIX"`},
	{name: "the C collation", statement: `ALTER TABLE public.s02 ALTER COLUMN note TYPE text COLLATE "C"`, clean: true},
	{name: "another default", statement: "ALTER TABLE public.s04 ALTER COLUMN version SET DEFAULT 2"},
	{name: "the same default of another type", statement: "ALTER TABLE public.s04 ALTER COLUMN version SET DEFAULT 1::smallint"},
	{name: "a dropped default", statement: "ALTER TABLE public.s04 ALTER COLUMN created_time DROP DEFAULT"},
	{name: "an added default", statement: "ALTER TABLE public.s04 ALTER COLUMN note SET DEFAULT 'n'"},
	{name: "a generated column", statement: "ALTER TABLE public.s04 ADD COLUMN shout text GENERATED ALWAYS AS (upper(note)) STORED"},
	{name: "a missing index", statement: "DROP INDEX public.s05_name_key"},
	{name: "a missing lookup index", statement: "DROP INDEX public.s05_name_search"},
	{name: "an extra index with a predicate", statement: "CREATE INDEX s06_amount ON public.s06 (amount) WHERE amount > 0"},
	{name: "an extra index with an expression", statement: "CREATE INDEX s06_lower ON public.s06 (lower(name))"},
	{name: "an extra plain index", statement: "CREATE INDEX s06_amount ON public.s06 (tenant_id, amount)", clean: true},
	{name: "an extra unique index", statement: "CREATE UNIQUE INDEX s06_amount_key ON public.s06 (tenant_id, amount)", clean: true},
	{name: "an extra unique index of another name", statement: "CREATE UNIQUE INDEX s06_other ON public.s06 (tenant_id, amount)"},
	{name: "a unique index of the manifest that is a lookup", statement: "DROP INDEX public.s06_name_search; CREATE UNIQUE INDEX s06_name_search ON public.s06 (tenant_id, name)"},
	{name: "an index with another predicate", statement: "DROP INDEX public.s06_name_key; CREATE UNIQUE INDEX s06_name_key ON public.s06 (tenant_id, name)"},
	{name: "an index with another operator class", statement: "DROP INDEX public.s06_name_key; CREATE UNIQUE INDEX s06_name_key ON public.s06 (tenant_id, name varchar_pattern_ops) WHERE note IS NULL"},
	{name: "an index with nulls not distinct", statement: "DROP INDEX public.s06_name_key; CREATE UNIQUE INDEX s06_name_key ON public.s06 (tenant_id, name) NULLS NOT DISTINCT WHERE note IS NULL"},
	{name: "a table of another owner", statement: "DO $$ BEGIN CREATE ROLE manifest_diff_other NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$; ALTER TABLE public.s07 OWNER TO manifest_diff_other"},
	{name: "row-level security off", statement: "ALTER TABLE public.s07 DISABLE ROW LEVEL SECURITY"},
	{name: "row-level security not forced", statement: "ALTER TABLE public.s07 NO FORCE ROW LEVEL SECURITY"},
	{name: "a changed policy", statement: "ALTER POLICY stego_tenant ON public.s08 USING (true)"},
	{name: "a policy of one role", statement: "ALTER POLICY stego_tenant ON public.s08 TO %role%"},
	{name: "a dropped policy", statement: "DROP POLICY stego_tenant ON public.s08"},
	{name: "an extra permissive policy", statement: "CREATE POLICY open_door ON public.s08 USING (true)"},
	{name: "an extra restrictive policy", statement: "CREATE POLICY closed_door ON public.s08 AS RESTRICTIVE USING (true)"},
	{name: "a trigger function with another body", statement: "CREATE OR REPLACE FUNCTION public.synth_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$"},
	{name: "a trigger function of SECURITY DEFINER", statement: "ALTER FUNCTION public.synth_reject() SECURITY DEFINER"},
	{name: "a function of the manifest with another body", statement: "CREATE OR REPLACE FUNCTION public.synth_maintain() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN 2; END $$"},
	{name: "a function of the manifest that is STABLE", statement: "ALTER FUNCTION public.synth_count(integer) STABLE"},
	{name: "a missing function of the manifest", statement: "DROP FUNCTION public.synth_count(integer)"},
	{name: "a function of the manifest that PUBLIC may run", statement: "GRANT EXECUTE ON FUNCTION public.synth_maintain() TO PUBLIC"},
	{name: "a function of the manifest of another owner", statement: "DO $$ BEGIN CREATE ROLE manifest_diff_other NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$; ALTER FUNCTION public.synth_maintain() OWNER TO manifest_diff_other"},
	{name: "an overload of a function of the manifest", statement: "CREATE FUNCTION public.synth_reject(integer) RETURNS integer LANGUAGE sql AS 'SELECT 1'"},
	{name: "a function of the manifest by another signature", statement: "SELECT 1", manifest: func(m *Manifest) { m.Functions[0].Args = "bigint" }},
	{name: "a trigger function of the manifest named by another owner", statement: "SELECT 1", manifest: func(m *Manifest) { m.Tables[2].Triggers[0].Function.Owner = "manifest_nobody" }},
	{name: "an extra grant", statement: "GRANT DELETE ON public.s09 TO %role%"},
	{name: "a revoked grant", statement: "REVOKE UPDATE ON public.s09 FROM %role%"},
	{name: "a grant to PUBLIC", statement: "GRANT SELECT ON public.s09 TO PUBLIC"},
	{name: "a grant of a column", statement: "GRANT SELECT (note) ON public.s09 TO PUBLIC"},
	{name: "a grant with the grant option", statement: "GRANT SELECT ON public.s09 TO %role% WITH GRANT OPTION"},
	{name: "a grant of a column of the manifest", statement: "REVOKE UPDATE ON public.s09 FROM %role%; GRANT UPDATE (note) ON public.s09 TO %role%",
		manifest: func(m *Manifest) {
			m.Tables[9].Grants = []Grant{{Role: m.Confined[0], Privileges: []string{"SELECT", "INSERT"}}, {Role: m.Confined[0], Privileges: []string{"UPDATE"}, Columns: []string{"note"}}}
		}, clean: true},
	{name: "an identity sequence with a cache", statement: "ALTER TABLE public.s04 ALTER COLUMN seq SET CACHE 5"},
	{name: "an identity sequence that cycles", statement: "ALTER TABLE public.s04 ALTER COLUMN seq SET CYCLE"},
	{name: "an identity BY DEFAULT", statement: "ALTER TABLE public.s04 ALTER COLUMN seq SET GENERATED BY DEFAULT"},
	{name: "a dropped identity", statement: "ALTER TABLE public.s04 ALTER COLUMN seq DROP IDENTITY"},
	{name: "an extra identity", statement: "ALTER TABLE public.s03 ALTER COLUMN amount SET NOT NULL, ALTER COLUMN amount ADD GENERATED BY DEFAULT AS IDENTITY"},
	{name: "an identity of another type", statement: "ALTER TABLE public.s09 ALTER COLUMN seq TYPE integer"},
	{name: "a dropped check", statement: "ALTER TABLE public.s10 DROP CONSTRAINT s10_name_check"},
	{name: "another check", statement: "ALTER TABLE public.s10 DROP CONSTRAINT s10_name_check; ALTER TABLE public.s10 ADD CONSTRAINT s10_name_check CHECK (char_length(name) >= 2)"},
	{name: "a check that is not validated", statement: "ALTER TABLE public.s10 DROP CONSTRAINT s10_name_check; ALTER TABLE public.s10 ADD CONSTRAINT s10_name_check CHECK (char_length(name) >= 1) NOT VALID"},
	{name: "an extra check", statement: "ALTER TABLE public.s10 ADD CONSTRAINT s10_amount_check CHECK (amount > 0)"},
	{name: "an extra foreign key", statement: "ALTER TABLE public.s10 ADD CONSTRAINT s10_other_fkey FOREIGN KEY (tenant_id, parent_id) REFERENCES public.s00 (tenant_id, id)"},
	{name: "a foreign key that cascades to a table", statement: "CREATE TABLE public.leak (tenant_id text, id uuid, FOREIGN KEY (tenant_id, id) REFERENCES public.s10 (tenant_id, id) ON DELETE CASCADE)"},
	{name: "an exclusion constraint", statement: "ALTER TABLE public.s10 ADD CONSTRAINT s10_excl EXCLUDE USING btree (amount WITH =)"},
	{name: "a missing table", statement: "DROP TABLE public.s11 CASCADE"},
	{name: "a view in place of a table", statement: "DROP TABLE public.s11 CASCADE; CREATE VIEW public.s11 AS SELECT 1 AS x"},
	{name: "an extra table", statement: "CREATE TABLE public.extra (x int)", clean: true},
	{name: "a table that inherits", statement: "CREATE TABLE public.heir () INHERITS (public.s11)"},
	{name: "a disabled trigger", statement: "ALTER TABLE public.s12 DISABLE TRIGGER s12_reject_row"},
	{name: "a dropped trigger", statement: "DROP TRIGGER s12_reject_row ON public.s12"},
	{name: "an extra trigger", statement: "CREATE TRIGGER s12_more AFTER INSERT ON public.s12 FOR EACH ROW EXECUTE FUNCTION public.synth_reject()"},
	{name: "a rule", statement: "CREATE TABLE public.leak (LIKE public.s12); CREATE RULE s12_leak AS ON INSERT TO public.s12 DO ALSO INSERT INTO public.leak VALUES (NEW.*)"},
	{name: "a partition trigger", statement: "CREATE TRIGGER copy BEFORE INSERT ON public.synth_log_a FOR EACH ROW EXECUTE FUNCTION public.synth_reject()"},
	{name: "a disabled clone on a partition", statement: "ALTER TABLE public.synth_log_a DISABLE TRIGGER synth_log_reject_row"},
	{name: "a missing statement trigger of a partition", statement: "DROP TRIGGER synth_log_all_mark ON public.synth_log_all"},
	{name: "a partition of another owner", statement: "DO $$ BEGIN CREATE ROLE manifest_diff_other NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$; ALTER TABLE public.synth_log_a OWNER TO manifest_diff_other"},
	{name: "a partition with a grant", statement: "GRANT SELECT (note) ON public.synth_log_a TO PUBLIC"},
	{name: "a partition with a rule", statement: "CREATE TABLE public.leak (LIKE public.synth_log); CREATE RULE l AS ON INSERT TO public.synth_log_a DO ALSO INSERT INTO public.leak VALUES (NEW.*)"},
	{name: "a partition with a check of its own", statement: "ALTER TABLE public.synth_log_a ADD CONSTRAINT own_check CHECK (seq > 0)"},
	{name: "a partition with a unique index of its own", statement: "CREATE UNIQUE INDEX own_key ON public.synth_log_a (seq)"},
	{name: "a partition that is partitioned", statement: "CREATE TABLE public.synth_log_b PARTITION OF public.synth_log FOR VALUES IN ('b') PARTITION BY LIST (seq)"},
	{name: "a table that the manifest takes partitioned", statement: "SELECT 1", manifest: func(m *Manifest) {
		m.Tables[13].Partitioned, m.Tables[13].Entity, m.Tables[13].PartitionTriggers = true, false, m.Tables[14].PartitionTriggers
	}},
	{name: "a partitioned table that the manifest takes plain", statement: "SELECT 1", manifest: func(m *Manifest) {
		m.Tables[14].Partitioned, m.Tables[14].PartitionTriggers = false, nil
	}},
	{name: "a schema of the name of the runtime role", statement: "CREATE SCHEMA %role%"},
	{name: "a table of the search path of the runtime role", statement: "CREATE SCHEMA shadow; CREATE TABLE shadow.s01 (x int); CREATE TABLE shadow.s02 (x int); CREATE FUNCTION shadow.synth_maintain() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER ROLE %role% SET search_path = shadow, public"},
	{name: "a table of the name of a table later on the search path", statement: "CREATE SCHEMA later; CREATE TABLE later.s01 (x int); ALTER ROLE %role% SET search_path = public, later"},
	{name: "a search path setting of the database", statement: "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = public', current_database()); END $$"},
	{name: "a session_replication_role of the role", statement: "ALTER ROLE %role% SET session_replication_role = replica"},
	{name: "a function in the held schema", statement: "CREATE FUNCTION stego_steps.extra() RETURNS int LANGUAGE sql AS 'SELECT 1'"},
	{name: "a held schema of another owner", statement: "DO $$ BEGIN CREATE ROLE manifest_diff_other NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$; ALTER SCHEMA stego_steps OWNER TO manifest_diff_other"},
	{name: "a held schema that PUBLIC may use", statement: "GRANT USAGE ON SCHEMA stego_steps TO PUBLIC"},
	{name: "a missing held schema", statement: "DROP SCHEMA stego_steps CASCADE", manifest: func(m *Manifest) { m.Schemas[0].Steps = false }},
	{name: "a confined role that owns a table", statement: "CREATE TABLE public.extra (x int); ALTER TABLE public.extra OWNER TO %role%"},
	{name: "a confined role that holds a privilege on another relation", statement: "CREATE TABLE public.extra (x int); GRANT SELECT ON public.extra TO %role%"},
	{name: "a missing confined role", statement: "SELECT 1", manifest: func(m *Manifest) { m.Confined = append(m.Confined, "manifest_nobody") }},
	{name: "another owner in the manifest", statement: "SELECT 1", manifest: func(m *Manifest) { m.Owner = "manifest_nobody" }},
	{name: "no owner in the manifest", statement: "SELECT 1", manifest: func(m *Manifest) { m.Owner, m.Schemas = "", nil }, clean: true},
	{name: "a table of the manifest in another schema", statement: "SELECT 1", manifest: func(m *Manifest) { m.Tables[5].Schema = "elsewhere" }},
	{name: "a lower-case copy of an index step", statement: "ALTER TABLE public.s01 ADD COLUMN name_lower text COLLATE \"C\" GENERATED ALWAYS AS (lower((name)::text)) STORED", clean: true},
	// The changes of the security review sec-102, aimed at a false pass of the batched reads: the same name in
	// another schema, quoted and mixed-case names, swaps, partitions, overloads and moved functions, the search path,
	// NULLs, the order of the faults, and names of more than 63 bytes, which Validate refuses (X28, X29).
	// same name, other schema
	{name: "X01 a drifted table of the same name in another schema", statement: `CREATE SCHEMA other; CREATE TABLE other.s03 (x int, tenant_id text);
CREATE INDEX s03_x ON other.s03 (x) WHERE x > 0; CREATE POLICY stego_tenant ON other.s03 USING (true); GRANT ALL ON other.s03 TO PUBLIC;
CREATE TRIGGER s03_reject_row AFTER INSERT ON other.s03 FOR EACH ROW EXECUTE FUNCTION public.synth_reject();
CREATE TABLE other.leak (x int, tenant_id text); CREATE RULE r AS ON INSERT TO other.s03 DO ALSO INSERT INTO other.leak VALUES (NEW.*);
ALTER TABLE other.s03 ADD CONSTRAINT s03_name_check CHECK (x > 1); COMMENT ON COLUMN other.s03.x IS 'stego relax varchar(255)'`, clean: true},
	{name: "X02 RLS off on a table, a clean copy of the same name in another schema", statement: `CREATE SCHEMA other; CREATE TABLE other.s03 (LIKE public.s03 INCLUDING ALL);
ALTER TABLE other.s03 ENABLE ROW LEVEL SECURITY; ALTER TABLE other.s03 FORCE ROW LEVEL SECURITY;
CREATE POLICY stego_tenant ON other.s03 USING ("tenant_id" = pg_catalog.current_setting('app.tenant', true)) WITH CHECK ("tenant_id" = pg_catalog.current_setting('app.tenant', true));
ALTER TABLE public.s03 DISABLE ROW LEVEL SECURITY`},
	{name: "X03 the table of the manifest in another schema, the drifted one in public", statement: `CREATE SCHEMA other; ALTER TABLE public.s05 SET SCHEMA other;
CREATE TABLE public.s05 (LIKE other.s05 INCLUDING ALL)`, manifest: func(m *Manifest) {}},
	// quoting and case
	{name: "X04 a quoted mixed-case schema and name, clean", statement: `CREATE SCHEMA "Odd Schema"; ALTER TABLE public.s03 SET SCHEMA "Odd Schema";
ALTER TABLE "Odd Schema".s03 RENAME TO "S03""x"; GRANT USAGE ON SCHEMA "Odd Schema" TO %role%`, manifest: oddName(nil), clean: true},
	{name: "X05 a quoted mixed-case table with RLS off", statement: `CREATE SCHEMA "Odd Schema"; ALTER TABLE public.s03 SET SCHEMA "Odd Schema";
ALTER TABLE "Odd Schema".s03 RENAME TO "S03""x"; ALTER TABLE "Odd Schema"."S03""x" NO FORCE ROW LEVEL SECURITY; GRANT USAGE ON SCHEMA "Odd Schema" TO %role%`, manifest: oddName(nil)},
	{name: "X06 a quoted mixed-case table, a lower-case lookalike clean, the real one with an extra policy", statement: `CREATE SCHEMA "Odd Schema"; CREATE SCHEMA "odd schema"; ALTER TABLE public.s03 SET SCHEMA "Odd Schema";
ALTER TABLE "Odd Schema".s03 RENAME TO "S03""x"; CREATE TABLE "odd schema"."s03""x" (LIKE "Odd Schema"."S03""x" INCLUDING ALL);
CREATE POLICY open_door ON "Odd Schema"."S03""x" USING (true); GRANT USAGE ON SCHEMA "Odd Schema", "odd schema" TO %role%`, manifest: oddName(nil)},
	{name: "X07 the upper-case lookalike in place of a dropped table", statement: `CREATE TABLE public."S05" (LIKE public.s05 INCLUDING ALL); DROP TABLE public.s05 CASCADE`},
	{name: "X08 a table of a name with a dot and a quote", statement: `ALTER TABLE public.s03 RENAME TO "s.0""3"; ALTER TABLE public."s.0""3" DISABLE ROW LEVEL SECURITY`,
		manifest: func(m *Manifest) {
			m.Tables[3].Name = `s.0"3`
			m.Tables[4].Constraints[2].Definition = `FOREIGN KEY (tenant_id, parent_id) REFERENCES public."s.0""3"(tenant_id, id)`
		}},
	// swaps
	{name: "X09 two tables swapped by name", statement: `ALTER TABLE public.s07 RENAME TO tmp; ALTER TABLE public.s08 RENAME TO s07; ALTER TABLE public.tmp RENAME TO s08`},
	{name: "X10 two tables swapped with every object renamed, one with RLS off", statement: `ALTER TABLE public.s13 DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.s12 RENAME TO tmp; ALTER TABLE public.s13 RENAME TO s12; ALTER TABLE public.tmp RENAME TO s13;
ALTER TABLE public.s12 RENAME CONSTRAINT s13_pkey TO x_pkey; ALTER TABLE public.s13 RENAME CONSTRAINT s12_pkey TO s13_pkey; ALTER TABLE public.s12 RENAME CONSTRAINT x_pkey TO s12_pkey;
ALTER TABLE public.s12 RENAME CONSTRAINT s13_name_check TO x_c; ALTER TABLE public.s13 RENAME CONSTRAINT s12_name_check TO s13_name_check; ALTER TABLE public.s12 RENAME CONSTRAINT x_c TO s12_name_check;
ALTER TABLE public.s12 RENAME CONSTRAINT s13_parent_id_fkey TO x_f; ALTER TABLE public.s13 RENAME CONSTRAINT s12_parent_id_fkey TO s13_parent_id_fkey; ALTER TABLE public.s12 RENAME CONSTRAINT x_f TO s12_parent_id_fkey;
ALTER INDEX public.s13_name_key RENAME TO x_k; ALTER INDEX public.s12_name_key RENAME TO s13_name_key; ALTER INDEX public.x_k RENAME TO s12_name_key;
ALTER INDEX public.s13_name_search RENAME TO x_s; ALTER INDEX public.s12_name_search RENAME TO s13_name_search; ALTER INDEX public.x_s RENAME TO s12_name_search;
ALTER TRIGGER s13_reject_row ON public.s12 RENAME TO x_t; ALTER TRIGGER s12_reject_row ON public.s13 RENAME TO s13_reject_row; ALTER TRIGGER x_t ON public.s12 RENAME TO s12_reject_row`},
	// partitions
	{name: "X11 a partition detached", statement: `ALTER TABLE public.synth_log DETACH PARTITION public.synth_log_a`, any: true},
	{name: "X12 a partition with a rule attached", statement: `CREATE TABLE public.leak (LIKE public.synth_log); CREATE TABLE public.p_b (LIKE public.synth_log);
CREATE TRIGGER p_b_mark BEFORE TRUNCATE ON public.p_b FOR EACH STATEMENT EXECUTE FUNCTION public.synth_reject();
CREATE RULE l AS ON INSERT TO public.p_b DO ALSO INSERT INTO public.leak VALUES (NEW.*); ALTER TABLE public.synth_log ATTACH PARTITION public.p_b FOR VALUES IN ('b')`},
	{name: "X13 a partition of the name of a table of the manifest in another schema, with a rule", statement: `CREATE SCHEMA other; CREATE TABLE public.leak (LIKE public.synth_log);
CREATE TABLE other.s03 PARTITION OF public.synth_log FOR VALUES IN ('z'); CREATE TRIGGER s03_mark BEFORE TRUNCATE ON other.s03 FOR EACH STATEMENT EXECUTE FUNCTION public.synth_reject();
CREATE RULE l AS ON INSERT TO other.s03 DO ALSO INSERT INTO public.leak VALUES (NEW.*)`},
	{name: "X14 a clean partition of the name of a table of the manifest, a rule on that table", statement: `CREATE SCHEMA other; CREATE TABLE public.leak (LIKE public.s03);
CREATE TABLE other.s03 PARTITION OF public.synth_log FOR VALUES IN ('z'); CREATE TRIGGER s03_mark BEFORE TRUNCATE ON other.s03 FOR EACH STATEMENT EXECUTE FUNCTION public.synth_reject();
CREATE RULE l AS ON INSERT TO public.s03 DO ALSO INSERT INTO public.leak VALUES (NEW.*)`},
	{name: "X15 a partition of the manifest table that is also a table of the manifest", statement: `CREATE TABLE public.leak (LIKE public.synth_log); CREATE RULE l AS ON INSERT TO public.synth_log_a DO ALSO INSERT INTO public.leak VALUES (NEW.*)`,
		manifest: func(m *Manifest) {
			m.Tables = append(m.Tables, Table{Schema: "public", Name: "synth_log_a", Columns: m.Tables[14].Columns,
				Constraints: m.Tables[14].Constraints, Indexes: []Index{{Name: "synth_log_a_pkey", Columns: []string{"tenant_id", "seq"}}}})
		}},
	// functions
	{name: "X16 an overload in another schema on the search path", statement: `CREATE SCHEMA other; CREATE FUNCTION other.synth_count(integer) RETURNS integer LANGUAGE sql AS 'SELECT 2';
ALTER ROLE %role% SET search_path = other, public`},
	{name: "X17 an overload of other args in the same schema", statement: `CREATE FUNCTION public.synth_count(text) RETURNS integer LANGUAGE sql AS 'SELECT 2'`},
	{name: "X18 a function of the manifest by args, the one in the database of other args", statement: `DROP FUNCTION public.synth_count(integer);
CREATE FUNCTION public.synth_count(bigint) RETURNS integer LANGUAGE sql AS 'SELECT 1'; REVOKE ALL ON FUNCTION public.synth_count(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.synth_count(bigint) TO %role%`},
	{name: "X19 a function with arguments of the name of a trigger function", statement: `CREATE FUNCTION public.synth_reject(text) RETURNS integer LANGUAGE sql AS 'SELECT 1'`},
	{name: "X30 a trigger on a function of the same name and body in another schema", statement: `CREATE SCHEMA other; CREATE FUNCTION other.synth_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
DROP TRIGGER s12_reject_row ON public.s12; CREATE TRIGGER s12_reject_row BEFORE DELETE ON public.s12 FOR EACH ROW EXECUTE FUNCTION other.synth_reject()`},
	{name: "X31 a trigger function of the manifest moved to another schema and a lookalike in its place", statement: `CREATE SCHEMA other; ALTER FUNCTION public.synth_reject() SET SCHEMA other;
CREATE FUNCTION public.synth_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$`},
	{name: "X32 a function of the manifest moved away, an overload of other args in its place", statement: `CREATE SCHEMA other; ALTER FUNCTION public.synth_maintain() SET SCHEMA other;
CREATE FUNCTION public.synth_maintain(integer) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN 1; END $$`},
	{name: "X20 a shadow of a function in a quoted schema with a comma on the path", statement: `CREATE SCHEMA "Sh,ad"; CREATE FUNCTION "Sh,ad".synth_maintain() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE TABLE "Sh,ad".s01 (x int); ALTER ROLE %role% SET search_path = "Sh,ad", public`},
	{name: "X21 a shadow table in $user", statement: `CREATE TABLE public.zz (x int); DO $$ BEGIN EXECUTE format('CREATE SCHEMA %I', current_user); END $$`, any: true},
	// NULLs and ordering
	{name: "X22 a policy with no USING and a policy with no WITH CHECK", statement: `CREATE POLICY ins ON public.s08 FOR INSERT WITH CHECK (true); CREATE POLICY sel ON public.s09 FOR SELECT USING (true)`},
	{name: "X23 a function of the manifest with no settings", statement: `ALTER FUNCTION public.synth_maintain() RESET ALL`},
	{name: "X24 a comment set to NULL and a comment of a relax form on a key column", statement: `COMMENT ON COLUMN public.s01.note IS NULL; COMMENT ON COLUMN public.s01.id IS 'stego relax uuid'`, clean: true},
	{name: "X25 referring foreign keys of names in other cases and schemas", statement: `CREATE SCHEMA "Zeta"; CREATE SCHEMA alpha;
CREATE TABLE "Zeta"."B" (tenant_id text, id uuid, CONSTRAINT "B_fk" FOREIGN KEY (tenant_id, id) REFERENCES public.s10 (tenant_id, id) ON DELETE CASCADE);
CREATE TABLE alpha.a (tenant_id text, id uuid, CONSTRAINT a_fk FOREIGN KEY (tenant_id, id) REFERENCES public.s10 (tenant_id, id) ON UPDATE SET NULL);
CREATE TABLE "Zeta".b (tenant_id text, id uuid, CONSTRAINT "_fk" FOREIGN KEY (tenant_id, id) REFERENCES public.s10 (tenant_id, id) ON DELETE SET DEFAULT)`},
	{name: "X26 partitions and rules of names in other cases", statement: `CREATE TABLE public.leak (LIKE public.synth_log);
CREATE TABLE public."B_part" PARTITION OF public.synth_log FOR VALUES IN ('B'); CREATE TABLE public.a_part PARTITION OF public.synth_log FOR VALUES IN ('a2');
CREATE TABLE public."_part" PARTITION OF public.synth_log FOR VALUES IN ('_');
CREATE RULE "Zr" AS ON INSERT TO public.s02 DO ALSO INSERT INTO public.leak (tenant_id) VALUES (NEW.tenant_id);
CREATE RULE ar AS ON UPDATE TO public.s02 DO ALSO INSERT INTO public.leak (tenant_id) VALUES (NEW.tenant_id);
CREATE RULE "_r" AS ON DELETE TO public.s02 DO ALSO INSERT INTO public.leak (tenant_id) VALUES (OLD.tenant_id)`},
	{name: "X27 extra grants with the grant option to several roles", statement: `DO $$ BEGIN CREATE ROLE "Zrole" NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE arole NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
GRANT SELECT ON public.s09 TO "Zrole" WITH GRANT OPTION; GRANT SELECT ON public.s09 TO arole WITH GRANT OPTION; GRANT UPDATE (note) ON public.s09 TO arole WITH GRANT OPTION;
GRANT DELETE ON public.s09 TO %role% WITH GRANT OPTION`},
	// The grant option of a schema in the order of the ACL, not sorted (sec-102, C1); the grant option of a table in an
	// ACL order that is not sorted: the rows of the catalog come in no fixed order, so the 21 privileges of three
	// roles make a check that does not sort them fail on each run but by a chance of 1 in 21! (sec-102, C2).
	{name: "C1 grants of a schema with the grant option, in an ACL order that is not sorted", statement: `DO $$ BEGIN CREATE ROLE "Zrole" NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE arole NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
GRANT USAGE ON SCHEMA stego_steps TO arole WITH GRANT OPTION; GRANT USAGE ON SCHEMA stego_steps TO "Zrole" WITH GRANT OPTION`},
	{name: "C2 grants of all privileges of a table with the grant option to three roles, in an ACL order that is not sorted", statement: `DO $$ BEGIN CREATE ROLE "Zrole" NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE arole NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE brole NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
GRANT ALL ON public.s08 TO arole WITH GRANT OPTION; GRANT ALL ON public.s08 TO "Zrole" WITH GRANT OPTION; GRANT ALL ON public.s08 TO brole WITH GRANT OPTION`},
	// long names
	{name: "X28 a shadow of a function of a long multibyte name on the search path", statement: `CREATE FUNCTION public."` + long40 + `"() RETURNS integer LANGUAGE sql AS 'SELECT 1';
REVOKE ALL ON FUNCTION public."` + long40 + `"() FROM PUBLIC; GRANT EXECUTE ON FUNCTION public."` + long40 + `"() TO %role%;
CREATE SCHEMA shadow; CREATE FUNCTION shadow."` + long40 + `"() RETURNS integer LANGUAGE sql AS 'SELECT 2';
ALTER ROLE %role% SET search_path = shadow, public`,
		manifest: func(m *Manifest) {
			m.Functions = append(m.Functions, Function{Name: "public." + long40, Language: "sql", Source: "SELECT 1", Returns: "integer", Execute: []string{m.Confined[0]}})
		}, invalid: true},
	{name: "X29 a table of a long multibyte name", statement: `ALTER TABLE public.s13 RENAME TO "` + long40 + `"`,
		manifest: func(m *Manifest) { m.Tables[13].Name = long40 }, invalid: true},
	{name: "a relaxed column", statement: "ALTER TABLE public.s01 ALTER COLUMN name TYPE character varying(300); COMMENT ON COLUMN public.s01.name IS 'stego relax varchar(255)'"},
}

// bounded bounds each change, so a change that waits for a lock fails and does not hold the test.
const bounded = "SET lock_timeout = '10s'; SET statement_timeout = '30s'; "

func TestBatchedCatalogReads(t *testing.T) {
	t.Run("ST-SUP-RP15-LC01-T22 Check reads the catalog of all tables at once and gives the faults of the reads of one table at a time", func(t *testing.T) {
		admin, reader := database(t)
		var role string
		if err := reader.QueryRow("SELECT current_user").Scan(&role); err != nil {
			t.Fatal(err)
		}
		// A read of more values than a row of the catalog holds is refused when the statement is made (sec-102, B3).
		if _, err := catalogStatement(append(slices.Clone(catalogParts), functionParts...)); err != nil {
			t.Fatalf("the reads of the catalog do not fit a row: %v", err)
		}
		wide := catalogPart{kind: rowTrigger, rel: "0", columns: make([]string, catalogWidth+1), from: "FROM t"}
		if _, err := catalogStatement([]catalogPart{wide}); err == nil {
			t.Errorf("catalogStatement takes a read of %d values, more than the %d of a row", catalogWidth+1, catalogWidth)
		}
		statements, _ := synthetic(14, role)
		// Each case runs on a copy of a template database that holds the tables, so each starts from the same state.
		template := "manifest_diff_" + strings.TrimPrefix(role, "manifest_reader_")
		mustExec(t, admin, "CREATE DATABASE "+template)
		t.Cleanup(func() {
			pgtest.DropDatabase(t, admin, template)
			_, _ = admin.Exec("DROP ROLE IF EXISTS manifest_diff_other")
		})
		templateAdmin, templateReader := open(t, admin, template, role)
		mustExec(t, templateAdmin, fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s; ", template, role)+statements)
		_, m := synthetic(14, role)
		if faults := sameChecks(t, "the synthetic tables", templateAdmin, templateReader, role, m); faults != nil {
			t.Fatalf("Check refuses the synthetic tables: %q", faults)
		}
		// The statements of a check, and its connections, do not grow with the tables of the manifest: one connection,
		// and the same statements for 2 tables as for 14 (decision ST-SUP-Q254).
		counts := map[int][2]int64{}
		for _, n := range []int{2, 14} {
			_, m := synthetic(n, role)
			if n < 14 {
				m.Tables = append(m.Tables[:n], m.Tables[len(m.Tables)-1])
			}
			for _, job := range []*Job{nil, {RuntimeRole: role}} {
				db, counter := counted(t, admin, template, role, job != nil)
				// The runtime role holds privileges on the tables that the manifest of 2 tables leaves out: faults, and
				// the same reads.
				if err := check(context.Background(), db, m, job); err != nil && !errors.Is(err, ErrNotSatisfied) {
					t.Fatalf("Check of %d tables: %v", n, err)
				}
				c := counts[n]
				c[0] += counter.statements.Load()
				c[1] += counter.connections.Load()
				counts[n] = c
				if _, err := sameCheck(t, fmt.Sprintf("the synthetic tables, %d of them", n), db, m, job); err != nil {
					t.Fatal(err)
				}
				_ = db.Close()
			}
		}
		if counts[2] != counts[14] || counts[2][1] != 2 {
			t.Errorf("Check and CheckCatalog make %d statements on %d connections for 2 tables, and %d on %d for 14; want the same statements, each check on one connection",
				counts[2][0], counts[2][1], counts[14][0], counts[14][1])
		}
		_ = templateAdmin.Close()
		_ = templateReader.Close()
		copyOf := func(t *testing.T) (*sql.DB, *sql.DB) {
			name := fmt.Sprintf("%s_%d", template, rand.Uint32())
			mustExec(t, admin, "CREATE DATABASE "+name+" TEMPLATE "+template+" STRATEGY FILE_COPY")
			t.Cleanup(func() {
				pgtest.DropDatabase(t, admin, name)
				_, _ = admin.Exec("ALTER ROLE " + role + " RESET ALL")
				_, _ = admin.Exec("DROP SCHEMA IF EXISTS " + role)
			})
			return open(t, admin, name, role)
		}
		for _, change := range mutations {
			t.Run(change.name, func(t *testing.T) {
				a, r := copyOf(t)
				mustExec(t, a, bounded+strings.ReplaceAll(change.statement, "%role%", role))
				_, m := synthetic(14, role)
				if change.manifest != nil {
					change.manifest(&m)
				}
				if change.invalid {
					sameInvalid(t, change.name, a, r, role, m)
					return
				}
				faults := sameChecks(t, change.name, a, r, role, m)
				if !change.any && change.clean != (len(faults) == 0) {
					t.Errorf("%s: Check gives the faults %q", change.name, faults)
				}
			})
		}
		// Several changes at once, on tables and objects that each change picks, in a fixed pseudo-random order.
		random := rand.New(rand.NewPCG(254, 254))
		for round := range 12 {
			t.Run(fmt.Sprintf("five changes at once, round %d", round), func(t *testing.T) {
				a, r := copyOf(t)
				_, m := synthetic(14, role)
				var names []string
				for _, i := range random.Perm(len(mutations))[:5] {
					change := mutations[i]
					if change.invalid {
						// A manifest that Validate refuses is checked alone above.
						continue
					}
					t.Logf("change: %s", change.name)
					if _, err := a.Exec(bounded + strings.ReplaceAll(change.statement, "%role%", role)); err != nil {
						continue
					}
					if change.manifest != nil {
						change.manifest(&m)
					}
					names = append(names, change.name)
				}
				sameChecks(t, strings.Join(names, ", "), a, r, role, m)
			})
		}
	})
}

// statementCounter counts the statements and the new connections of a pool (pgx tracers).
type statementCounter struct{ statements, connections atomic.Int64 }

func (c *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.statements.Add(1)
	return ctx
}

func (c *statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (c *statementCounter) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	c.connections.Add(1)
	return ctx
}

func (c *statementCounter) TraceConnectEnd(context.Context, pgx.TraceConnectEndData) {}

// counted opens the database name of the server of admin, a database of the test (database), with a pool that counts
// its statements and connections, as role, or as the superuser when owner.
func counted(t *testing.T, admin *sql.DB, name, role string, owner bool) (*sql.DB, *statementCounter) {
	t.Helper()
	var server string
	if err := admin.QueryRow("SELECT current_database()").Scan(&server); err != nil {
		t.Fatal(err)
	}
	d, ok := testDSN.Load(server)
	if !ok {
		t.Fatalf("no URL of the test database %s", server)
	}
	u, err := url.Parse(d.(string))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	dsn := u.String()
	if !owner {
		dsn = readerURL(t, dsn, role)
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	counter := &statementCounter{}
	config.Tracer = counter
	return stdlib.OpenDB(*config), counter
}

// oddName moves s03 of the manifest to "Odd Schema"."S03""x".
func oddName(more func(*Manifest)) func(*Manifest) {
	return func(m *Manifest) {
		m.Tables[3].Schema, m.Tables[3].Name = "Odd Schema", `S03"x`
		m.Tables[4].Constraints[2].Definition = `FOREIGN KEY (tenant_id, parent_id) REFERENCES "Odd Schema"."S03""x"(tenant_id, id)`
		if more != nil {
			more(m)
		}
	}
}

// long40 is a name of 40 characters and 78 bytes: 38 é and 2 e.
const long40 = "ééééééééééééééééééééééééééééééééééééééee"

// open opens the database name of the server of admin as its superuser and as role, the role of database.
func open(t *testing.T, admin *sql.DB, name, role string) (*sql.DB, *sql.DB) {
	t.Helper()
	var server string
	if err := admin.QueryRow("SELECT current_database()").Scan(&server); err != nil {
		t.Fatal(err)
	}
	dsn, ok := testDSN.Load(server)
	if !ok {
		t.Fatalf("no URL of the test database %s", server)
	}
	u, err := url.Parse(dsn.(string))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	superuser, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = superuser.Close() })
	reader, err := sql.Open("pgx", readerURL(t, u.String(), role))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return superuser, reader
}

// The per-table catalog reads of Check and CheckCatalog before ST-SUP-Q254 (registry/runtime v0.224.0, sol/main
// b572e9a17), kept only for the differential test above: each function is the one of that version,
// renamed with the prefix legacy, and the functions that it calls and that ST-SUP-Q254 left as they were are shared.
// Copied by agents/q254/legacy.py; do not edit.

// check is Check when job is nil, with the checks of its session, and CheckCatalog for job when it is not.
func legacyCheck(ctx context.Context, db Beginner, m Manifest, job *Job) (err error) {
	if db == nil {
		return errors.New("manifest: Check needs a database")
	}
	if err := m.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("manifest: read the catalog: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// The search path of the session, and the role that it runs as, before the check fixes its own path.
	var path, role string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.array_to_string(pg_catalog.current_schemas(true), chr(31)), current_user").Scan(&path, &role); err != nil {
		return fmt.Errorf("manifest: read the catalog: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path = pg_catalog, pg_temp"); err != nil {
		return fmt.Errorf("manifest: read the catalog: %w", err)
	}
	var faults []string
	if job != nil && job.RuntimeRole != "" {
		found, err := legacyCheckRoleSettings(ctx, tx, m, job.RuntimeRole)
		if err != nil {
			return fmt.Errorf("manifest: read the settings of the role %s: %w", job.RuntimeRole, err)
		}
		faults = append(faults, found...)
	}
	if job == nil {
		found, err := legacyCheckSearchPath(ctx, tx, m, strings.Split(path, "\x1f"), role)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the search path: %w", err)
		}
		faults = append(faults, found...)
		// session_replication_role replica or local skips each ordinary trigger, so the triggers of the manifest
		// would not run in this session or in the sessions of its role.
		var replication string
		if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('session_replication_role')").Scan(&replication); err != nil {
			return fmt.Errorf("manifest: read the catalog: %w", err)
		}
		if replication != "origin" {
			faults = append(faults, "the session runs with session_replication_role "+replication+", which skips the triggers")
		}
	}
	tables, entities, shared := map[uint32]bool{}, map[uint32]bool{}, map[uint32]bool{}
	for _, t := range m.Tables {
		var oid sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.to_regclass(pg_catalog.quote_ident($1) || '.' || pg_catalog.quote_ident($2))::pg_catalog.oid`,
			t.Schema, t.Name).Scan(&oid); err != nil {
			return fmt.Errorf("manifest: read the catalog of the table %s.%s: %w", t.Schema, t.Name, err)
		}
		if oid.Valid {
			tables[uint32(oid.Int64)] = true
			entities[uint32(oid.Int64)] = t.Entity
			shared[uint32(oid.Int64)] = t.Entity && !t.RowSecurity
		}
	}
	steps := &stepState{owner: m.Owner, entities: entities, shared: shared, accepted: map[uint32]bool{}}
	if job != nil && job.BeforeBackfill {
		steps.open = map[string]bool{}
		for _, o := range job.Open {
			steps.open[o.Schema+"."+o.Table+"\x1f"+o.Check] = true
		}
	}
	for _, sc := range m.Schemas {
		if sc.Steps {
			steps.schema = sc.Name
		}
	}
	for _, t := range m.Tables {
		found, err := legacyCheckTable(ctx, tx, t, m.Owner, steps)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the table %s.%s: %w", t.Schema, t.Name, err)
		}
		faults = append(faults, found...)
	}
	for _, f := range m.Functions {
		found, err := legacyCheckFunction(ctx, tx, f, m.Owner)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the function %s: %w", f.Name, err)
		}
		faults = append(faults, found...)
	}
	named, err := legacyNamedFunctions(ctx, tx, m)
	if err != nil {
		return fmt.Errorf("manifest: read the catalog of the functions: %w", err)
	}
	for _, sc := range m.Schemas {
		found, err := checkSchema(ctx, tx, sc, m.Owner, named, steps.accepted)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the schema %s: %w", sc.Name, err)
		}
		faults = append(faults, found...)
	}
	found, err := legacyCheckNames(ctx, tx, m, named)
	if err != nil {
		return fmt.Errorf("manifest: read the catalog of the functions: %w", err)
	}
	faults = append(faults, found...)
	for _, role := range m.Confined {
		found, err := checkConfined(ctx, tx, role, m.Owner, named, tables)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the objects of the role %s: %w", role, err)
		}
		faults = append(faults, found...)
	}
	if len(faults) > 0 {
		return &Mismatch{Faults: faults, Blocking: steps.blocking}
	}
	return nil
}

// checkSearchPath gives a fault for each relation that has the name of a table of the manifest in a schema of the
// search path of the session (path, as current_schemas(true) gives it) that comes before the schema of the table, or
// in any schema of the path when the path does not hold that schema: a name with no schema resolves to it first. It
// gives a fault for each function that has the name of a function of the manifest in a schema of the path before the
// schema of that function, when the path holds that schema. It also refuses a schema
// named after the role of the session (role), which the default search path "$user", public puts first.
func legacyCheckSearchPath(ctx context.Context, tx *sql.Tx, m Manifest, path []string, role string) ([]string, error) {
	var faults []string
	var own bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1)`, role).Scan(&own); err != nil {
		return nil, err
	}
	if own {
		faults = append(faults, "the schema "+role+" has the name of the role of the session, which a search path of \"$user\" puts first")
	}
	// earlier gives the schemas of the path before schema, or the whole path when it does not hold schema.
	earlier := func(schema string) []string {
		if i := slices.Index(path, schema); i >= 0 {
			return path[:i]
		}
		return path
	}
	type object struct{ kind, schema, name string }
	var objects []object
	for _, t := range m.Tables {
		objects = append(objects, object{"relation", t.Schema, t.Name})
	}
	for _, f := range m.Functions {
		schema, fn, _ := strings.Cut(f.Name, ".")
		objects = append(objects, object{"function", schema, fn})
	}
	for _, o := range objects {
		// A function of the manifest is called with its schema (ST-STD-TXN-R19), so only a function earlier on the
		// path than its own schema, when that schema is on it, could stand in for a call with no schema.
		if o.kind == "function" && !slices.Contains(path, o.schema) {
			continue
		}
		before := earlier(o.schema)
		if len(before) == 0 {
			continue
		}
		query := `SELECT n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relname = $1 AND n.nspname = ANY ($2::text[]) AND n.nspname <> $3 ORDER BY 1`
		if o.kind == "function" {
			query = `SELECT DISTINCT n.nspname FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE p.proname = $1 AND n.nspname = ANY ($2::text[]) AND n.nspname <> $3 ORDER BY 1`
		}
		rows, err := tx.QueryContext(ctx, query, o.name, before, o.schema)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var schema string
			if err := rows.Scan(&schema); err != nil {
				rows.Close()
				return nil, err
			}
			faults = append(faults, fmt.Sprintf("the %s %s.%s comes before %s.%s on the search path of the session", o.kind, schema, o.name, o.schema, o.name))
		}
		if err := closed(rows); err != nil {
			return nil, err
		}
	}
	return faults, nil
}

// checkRoleSettings gives a fault for each setting of search_path or session_replication_role in pg_db_role_setting
// that a new session of role in this database gets, but the role's own search_path public, pg_temp that the role
// migration of the service sets (rolePath), and the faults of checkSearchPath for the search path that such a session
// gets: the value of the setting that wins, or "$user", public. A session of the role then finds a name with
// no schema as the start check finds it (review of PR #305, M2, orchestrator under the owner's delegation,
// 2026-11-14). A role that the catalog does not hold has no setting.
func legacyCheckRoleSettings(ctx context.Context, tx *sql.Tx, m Manifest, role string) ([]string, error) {
	var faults []string
	path := `"$user", public`
	pathSet := false
	for _, source := range roleSettingSources {
		rows, err := tx.QueryContext(ctx, `SELECT c FROM pg_catalog.pg_db_role_setting s, pg_catalog.pg_roles r, pg_catalog.pg_database d,
  pg_catalog.unnest(s.setconfig) AS c WHERE r.rolname = $1 AND d.datname = pg_catalog.current_database() AND `+source.where+` ORDER BY 1`, role)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var setting string
			if err := rows.Scan(&setting); err != nil {
				rows.Close()
				return nil, err
			}
			name, value, _ := strings.Cut(setting, "=")
			switch strings.ToLower(name) {
			case "search_path":
				if !source.own || !slices.Equal(searchPath(value, role), rolePath) {
					faults = append(faults, "the role "+role+" gets search_path from a setting "+source.name+", which the manifest does not allow")
				}
				if !pathSet {
					path, pathSet = value, true
				}
			case "session_replication_role":
				faults = append(faults, "the role "+role+" gets session_replication_role from a setting "+source.name+", which skips the triggers")
			}
		}
		if err := closed(rows); err != nil {
			return nil, err
		}
	}
	found, err := legacyCheckSearchPath(ctx, tx, m, searchPath(path, role), role)
	if err != nil {
		return nil, err
	}
	return append(faults, found...), nil
}

// namedFunctions gives the oids of the functions of the manifest that the database holds, the functions of
// Manifest.Functions by their signature and the trigger functions by their name and no argument, each with the role
// that the manifest names as its owner, or "" when it names none.
func legacyNamedFunctions(ctx context.Context, tx *sql.Tx, m Manifest) (map[uint32]string, error) {
	signatures := map[string]string{}
	for _, f := range m.Functions {
		signatures[f.Name+"("+f.Args+")"] = f.Owner
	}
	for _, t := range m.Tables {
		for _, tr := range slices.Concat(t.Triggers, t.PartitionTriggers, t.OptionalTriggers) {
			signatures[tr.Function.Name+"()"] = tr.Function.Owner
		}
	}
	named := map[uint32]string{}
	for signature, owner := range signatures {
		var oid sql.NullInt64
		// A function of no argument is found by its schema and name in the catalog, which needs no USAGE on its
		// schema, as a trigger function in the held schema of the sync functions has none.
		query, args := `SELECT pg_catalog.to_regprocedure($1)::pg_catalog.oid`, []any{signature}
		if function, ok := strings.CutSuffix(signature, "()"); ok {
			schema, fn, _ := strings.Cut(function, ".")
			query = `SELECT (SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = $1 AND p.proname = $2 AND p.pronargs = 0)`
			args = []any{schema, fn}
		}
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&oid); err != nil {
			return nil, err
		}
		if oid.Valid {
			named[uint32(oid.Int64)] = owner
		}
	}
	return named, nil
}

// checkNames gives a fault for each function that has the schema and the name of a function of the manifest and that
// is not one of the manifest, such as an overload with other argument types, which a call with untyped arguments
// could run in its place. A function in a held schema is the fault of that schema.
func legacyCheckNames(ctx context.Context, tx *sql.Tx, m Manifest, named map[uint32]string) ([]string, error) {
	held := map[string]bool{}
	for _, sc := range m.Schemas {
		if !sc.Shared {
			held[sc.Name] = true
		}
	}
	seen := map[string]bool{}
	var names []string
	add := func(f string) {
		if schema, _, _ := strings.Cut(f, "."); !held[schema] && !seen[f] {
			seen[f] = true
			names = append(names, f)
		}
	}
	for _, f := range m.Functions {
		add(f.Name)
	}
	for _, t := range m.Tables {
		for _, tr := range slices.Concat(t.Triggers, t.PartitionTriggers, t.OptionalTriggers) {
			add(tr.Function.Name)
		}
	}
	slices.Sort(names)
	var faults []string
	for _, f := range names {
		schema, fn, _ := strings.Cut(f, ".")
		rows, err := tx.QueryContext(ctx, `SELECT p.oid, p.oid::pg_catalog.regprocedure::text FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1 AND p.proname = $2 ORDER BY 2`, schema, fn)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var oid uint32
			var signature string
			if err := rows.Scan(&oid, &signature); err != nil {
				rows.Close()
				return nil, err
			}
			if _, ok := named[oid]; !ok {
				faults = append(faults, "function "+signature+" has the name of a function of the manifest, and is not one of it")
			}
		}
		if err := closed(rows); err != nil {
			return nil, err
		}
	}
	return faults, nil
}

// checkFunction gives the faults of one function of the manifest that takes no argument: missing, or with another
// language, source, SECURITY DEFINER, settings or owner. Its fault names the function only.
func legacyCheckFunction(ctx context.Context, tx *sql.Tx, f Function, wantOwner string) ([]string, error) {
	schema, fn, _ := strings.Cut(f.Name, ".")
	var language, source, config, owner, grantees, volatility, result string
	var definer, strict bool
	// A function with arguments is found by its signature, and one with none by its name and no argument.
	where := `n.nspname = $1 AND p.proname = $2 AND p.pronargs = 0`
	args := []any{schema, fn}
	if f.Args != "" {
		where = `p.oid = pg_catalog.to_regprocedure($1)`
		args = []any{f.Name + "(" + f.Args + ")"}
	}
	// The grantees of EXECUTE other than the owner, by name, PUBLIC for grantee 0, each marked when it holds the grant
	// option, which would let it give EXECUTE on; a function with no ACL has the default one, which gives EXECUTE to
	// PUBLIC.
	err := tx.QueryRowContext(ctx, `SELECT l.lanname, p.prosrc, COALESCE(pg_catalog.array_to_string(p.proconfig, chr(31)), ''), p.prosecdef,
  pg_catalog.pg_get_userbyid(p.proowner),
  COALESCE((SELECT pg_catalog.string_agg(CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END ||
      CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END, chr(31))
    FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
    WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner), ''),
  p.proisstrict, p.provolatile::text, pg_catalog.pg_get_function_result(p.oid)
  FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace JOIN pg_catalog.pg_language l ON l.oid = p.prolang
  WHERE `+where, args...).Scan(&language, &source, &config, &definer, &owner, &grantees, &strict, &volatility, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{"function " + f.Name + " is missing"}, nil
	}
	if err != nil {
		return nil, err
	}
	wantVolatility := f.Volatility
	if wantVolatility == "" {
		wantVolatility = "v"
	}
	switch {
	case language != f.Language || source != f.Source || definer != f.SecurityDefiner || config != strings.Join(f.Config, "\x1f"):
		return []string{"function " + f.Name + " is not the function of the manifest"}, nil
	case strict != f.Strict || volatility != wantVolatility || result != f.Returns:
		return []string{"function " + f.Name + " has another strictness, volatility or result than the manifest"}, nil
	case f.Owner != "" && owner != f.Owner, f.Owner == "" && wantOwner != "" && owner != wantOwner:
		return []string{"function " + f.Name + " has another owner"}, nil
	}
	// The grantees are sorted here, byte by byte, and not by the collation of the database.
	if sortedJoin(strings.Split(grantees, "\x1f")) != sortedJoin(f.Execute) {
		return []string{"function " + f.Name + " may be run by roles that the manifest does not name"}, nil
	}
	return nil, nil
}

// checkTable gives the faults of one table.
func legacyCheckTable(ctx context.Context, tx *sql.Tx, t Table, wantOwner string, steps *stepState) ([]string, error) {
	id := t.Schema + "." + t.Name
	var (
		oid                    uint32
		owner                  uint32
		ownerName, kind        string
		rowSecurity, forceRows bool
		partition              bool
		child, parent          bool
	)
	err := tx.QueryRowContext(ctx, `SELECT c.oid, c.relowner, pg_catalog.pg_get_userbyid(c.relowner), c.relkind::text, c.relrowsecurity,
  c.relforcerowsecurity, c.relispartition,
  EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid),
  EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhparent = c.oid)
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p')`,
		t.Schema, t.Name).Scan(&oid, &owner, &ownerName, &kind, &rowSecurity, &forceRows, &partition, &child, &parent)
	if errors.Is(err, sql.ErrNoRows) {
		steps.block("table " + id + " is missing")
		return []string{"table " + id + " is missing"}, nil
	}
	if err != nil {
		return nil, err
	}
	var faults []string
	fault := func(format string, args ...any) {
		faults = append(faults, "table "+id+": "+fmt.Sprintf(format, args...))
	}
	// A partition or a child of another table is read through its parent, which the tenant wall of the manifest
	// does not hold; a partitioned table routes its rows to partitions whose triggers the manifest does not name.
	switch {
	case kind == "p" && !t.Partitioned:
		fault("the table is partitioned, and the manifest needs a plain table")
	case kind != "p" && t.Partitioned:
		fault("the table is not partitioned, and the manifest needs a partitioned table")
	}
	if partition || child {
		fault("the table is a partition or a child of another table")
	}
	if parent && !t.Partitioned {
		fault("another table inherits from the table")
	}
	if wantOwner != "" && ownerName != wantOwner {
		fault("the table belongs to the role %s, and the manifest needs %s", ownerName, wantOwner)
	}
	// The step rules hold only on a plain table that is no partition, inherits from no table and that no table
	// inherits from (ST-SUP-RP15-LC02 rule 1).
	plainTable := kind == "r" && !partition && !child && !parent
	var stepCols map[string]tableColumn
	// relaxed holds the columns that the relax step of a later release marked (ST-SUP-RP15-LC04).
	var relaxed *relaxState
	if t.Entity && plainTable {
		if stepCols, err = legacyStepColumns(ctx, tx, oid); err != nil {
			return nil, err
		}
		marked, err := legacyRelaxedColumns(ctx, tx, oid)
		if err != nil {
			return nil, err
		}
		if len(marked) > 0 {
			relaxed = &relaxState{table: t.Name, columns: marked, named: map[string]Constraint{}}
			for _, c := range t.Constraints {
				relaxed.named[c.Name] = c
			}
		}
	}

	type column struct {
		typ, collation string
		notNull        bool
		plainCollation bool
		builtin        bool
	}
	columns := map[string]column{}
	rows, err := tx.QueryContext(ctx, `SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
  a.attcollation IN (0, 100, 950), COALESCE(cn.nspname || '.' || co.collname, ''), `+builtinTypeSQL+`
  FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
  LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
  LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = co.collnamespace
  WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		var c column
		if err := rows.Scan(&n, &c.typ, &c.notNull, &c.plainCollation, &c.collation, &c.builtin); err != nil {
			rows.Close()
			return nil, err
		}
		columns[n] = c
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	for _, want := range t.Columns {
		got, ok := columns[want.Name]
		switch {
		case !ok:
			fault("column %s is missing", want.Name)
			if !want.Droppable {
				steps.block(faults[len(faults)-1])
			}
		case got.typ != want.Type && !relaxed.acceptType(want, got.typ):
			fault("column %s has the type %s, and the manifest needs %s", want.Name, got.typ, want.Type)
		case want.NotNull && !got.notNull && !relaxed.acceptNullable(want.Name):
			fault("column %s is nullable, and the manifest needs NOT NULL", want.Name)
		case !got.plainCollation:
			fault("column %s has the collation %s, and the manifest needs the default or the C collation", want.Name, got.collation)
		case want.Generated != "" && got.collation != "pg_catalog.C":
			// The prefix search compares the copy in the C collation, which its index orders by (ST-SUP-RP11-LC25).
			fault("column %s has the collation %s, and the manifest needs the C collation of a lower-case copy", want.Name, got.collation)
		}
	}
	// A column that the manifest does not list is of a built-in base type of pg_catalog: a domain, an enum, a range or
	// a type of another schema can run a function of the database on each INSERT that leaves the column out, such as
	// the CHECK of a domain (decisions of the orchestrator under the owner's delegation, 2026-11-13: an entity table
	// refuses an unlisted column of a non-built-in type, and so does each other table of the manifest).
	{
		listed := map[string]bool{}
		for _, c := range t.Columns {
			listed[c.Name] = true
		}
		var unlisted []string
		for n, c := range columns {
			if !listed[n] && !c.builtin {
				unlisted = append(unlisted, n)
			}
		}
		slices.Sort(unlisted)
		for _, n := range unlisted {
			fault("column %s is not in the manifest and has the type %s, which is no built-in base type of pg_catalog", n, columns[n].typ)
		}
	}
	// On the table of a declared entity, the lower-case copy of a later index step is accepted in its exact form
	// (acceptCopies; decision on the security review sec-73, M2), so the release before starts after the step.
	var copies map[string]bool
	if t.Entity && plainTable {
		facts := map[string]copyFacts{}
		for n, c := range columns {
			facts[n] = copyFacts{typ: c.typ, collation: c.collation, notNull: c.notNull}
		}
		if copies, err = legacyAcceptCopies(ctx, tx, t, oid, facts); err != nil {
			return nil, err
		}
	}
	found, err := legacyCheckDefaults(ctx, tx, oid, t.Columns, t.Entity, relaxed.defaults(), copies)
	if err != nil {
		return nil, err
	}
	for _, f := range found {
		fault("%s", f)
	}
	found, err = legacyCheckIdentities(ctx, tx, oid, t.Columns)
	if err != nil {
		return nil, err
	}
	for _, f := range found {
		fault("%s", f)
	}

	type constraint = constraintRow
	constraints := map[string]constraint{}
	rows, err = tx.QueryContext(ctx, `SELECT c.conname, c.contype::text, pg_catalog.pg_get_constraintdef(c.oid), c.convalidated
  FROM pg_catalog.pg_constraint c WHERE c.conrelid = $1`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		var c constraint
		if err := rows.Scan(&n, &c.kind, &c.definition, &c.validated); err != nil {
			rows.Close()
			return nil, err
		}
		constraints[n] = c
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	// completes are the CHECKs that the manifest does not name and that are not the CHECK of a later add step, by
	// name with their definitions; each is a fault unless it is the completeness CHECK of the accepted sync trigger.
	completes := map[string]string{}
	if t.RowSecurity || t.CheckGrants {
		// A referential action runs with the rights of the table owner and passes row-level security and the
		// grants, and a check or exclusion constraint runs its expression or operators as the role that writes the
		// row, so on a table with row-level security or that checks its grants each one is the manifest's.
		namedConstraints := map[string]bool{}
		for _, want := range slices.Concat(t.Constraints, t.OptionalConstraints) {
			namedConstraints[want.Name] = true
		}
		var extra []string
		for n, c := range constraints {
			if !namedConstraints[n] && (c.kind == KindForeignKey || c.kind == KindCheck || c.kind == kindExclusion) {
				extra = append(extra, n)
			}
		}
		slices.Sort(extra)
		for _, n := range extra {
			kind := constraints[n].kind
			// The CHECK of a relax of a marked column (ST-SUP-RP15-LC04).
			if relaxed.acceptRelax(n, constraints[n]) {
				continue
			}
			// On the table of a declared entity, the foreign key and the CHECK of a later add step are accepted in
			// their exact forms (ST-SUP-RP15-LC03, ST-SUP-RP15-LC01).
			if t.Entity && plainTable && kind != kindExclusion {
				accept := acceptForeignKey
				if kind == KindCheck {
					accept = func(ctx context.Context, tx *sql.Tx, t Table, rel uint32, n string, _ *stepState, columns map[string]tableColumn) (bool, error) {
						return acceptCheck(ctx, tx, t, rel, n, columns)
					}
				}
				ok, err := accept(ctx, tx, t, oid, n, steps, stepCols)
				if err != nil {
					return nil, err
				}
				if ok {
					continue
				}
				// The completeness CHECK of a later step at expand is accepted only with the sync trigger of that
				// step, which the triggers below find (ST-SUP-RP15-LC02 rule 8).
				if kind == KindCheck {
					completes[n] = constraints[n].definition
					continue
				}
			}
			switch kind {
			case KindForeignKey:
				fault("constraint %s is a foreign key that the manifest does not name", n)
			case KindCheck:
				fault("constraint %s is a check constraint that the manifest does not name", n)
			default:
				fault("constraint %s is an exclusion constraint that the manifest does not name", n)
			}
		}
	}
	// A foreign key of another table that refers to this one with an action that writes deletes or changes its rows
	// with the rights of its owner, past row-level security.
	rows, err = tx.QueryContext(ctx, `SELECT rn.nspname || '.' || r.relname || '.' || c.conname FROM pg_catalog.pg_constraint c
  JOIN pg_catalog.pg_class r ON r.oid = c.conrelid JOIN pg_catalog.pg_namespace rn ON rn.oid = r.relnamespace
  WHERE c.contype = 'f' AND c.confrelid = $1 AND c.conrelid <> $1
    AND (c.confdeltype NOT IN ('a', 'r') OR c.confupdtype NOT IN ('a', 'r')) ORDER BY 1`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		fault("the foreign key %s refers to the table with an action that writes", n)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	for _, want := range t.Constraints {
		got, ok := constraints[want.Name]
		if relaxed.acceptNamed(want, got, ok, constraints) {
			continue
		}
		switch {
		case !ok:
			fault("constraint %s is missing", want.Name)
		case got.kind != want.Kind || strings.TrimSuffix(got.definition, " NOT VALID") != want.Definition:
			fault("constraint %s is not the constraint of the manifest", want.Name)
		case !got.validated:
			fault("constraint %s is not validated", want.Name)
		}
	}
	for _, want := range t.OptionalConstraints {
		got, ok := constraints[want.Name]
		switch {
		case !ok:
		case got.kind != want.Kind || strings.TrimSuffix(got.definition, " NOT VALID") != want.Definition:
			fault("constraint %s is not the constraint of the manifest", want.Name)
		case !got.validated && !want.NotValid && !steps.openCheck(t, want.Name):
			fault("constraint %s is not validated", want.Name)
		}
	}

	type index struct {
		columns, collations                       []string
		predicate                                 string
		unique, valid, ready, immediate, distinct bool
		expressions, plainKeys, primary           bool
	}
	indexes := map[string]*index{}
	rows, err = tx.QueryContext(ctx, `SELECT ic.relname, i.indisunique, i.indisvalid, i.indisready, i.indimmediate, i.indisprimary,
  NOT i.indnullsnotdistinct, i.indexprs IS NOT NULL, COALESCE(pg_catalog.pg_get_expr(i.indpred, i.indrelid), ''),
  NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(i.indclass::pg_catalog.oid[]) WITH ORDINALITY AS k(opclass, o)
    JOIN pg_catalog.pg_opclass oc ON oc.oid = k.opclass WHERE k.o <= i.indnkeyatts AND NOT oc.opcdefault)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(i.indcollation::pg_catalog.oid[]) WITH ORDINALITY AS k(coll, o)
    WHERE k.o <= i.indnkeyatts AND k.coll NOT IN (0, 100, 950))
  FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid = $1`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		i := &index{}
		if err := rows.Scan(&n, &i.unique, &i.valid, &i.ready, &i.immediate, &i.primary, &i.distinct, &i.expressions, &i.predicate, &i.plainKeys); err != nil {
			rows.Close()
			return nil, err
		}
		indexes[n] = i
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	// The key columns of each index, one row each in order, so no name of a column can stand for two.
	rows, err = tx.QueryContext(ctx, `SELECT ic.relname, COALESCE(a.attname, ''), CASE WHEN (i.indcollation::pg_catalog.oid[])[k.o - 1] = 950 THEN 'C' ELSE '' END
  FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
  CROSS JOIN LATERAL pg_catalog.unnest(i.indkey::pg_catalog.int2[]) WITH ORDINALITY AS k(n, o)
  LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.n AND k.n > 0
  WHERE i.indrelid = $1 AND k.o <= i.indnkeyatts ORDER BY ic.relname, k.o`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n, column, collation string
		if err := rows.Scan(&n, &column, &collation); err != nil {
			rows.Close()
			return nil, err
		}
		if i := indexes[n]; i != nil {
			i.columns = append(i.columns, column)
			i.collations = append(i.collations, collation)
		}
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	for n, want := range slices.Concat(t.Indexes, t.OptionalIndexes) {
		got, ok := indexes[want.Name]
		switch {
		case !ok && n >= len(t.Indexes):
		case !ok:
			fault("index %s is missing", want.Name)
		case !got.unique && !want.Lookup:
			fault("index %s is not unique", want.Name)
		case got.unique && want.Lookup:
			fault("index %s is unique, and the manifest needs a lookup index", want.Name)
		case got.expressions || !slices.Equal(got.columns, want.Columns):
			fault("index %s does not have the columns (%s) of the manifest", want.Name, strings.Join(want.Columns, ", "))
		case got.predicate != want.Predicate:
			fault("index %s does not have the predicate of the manifest", want.Name)
		case !got.valid || !got.ready:
			fault("index %s is not valid", want.Name)
		case !got.immediate:
			fault("index %s is deferrable", want.Name)
		case !got.distinct:
			fault("index %s treats nulls as not distinct", want.Name)
		case !got.plainKeys:
			fault("index %s has an operator class or a collation that is not the default", want.Name)
		case !collationsMatch(want.Collations, got.collations):
			fault("index %s does not have the C collation that the manifest needs on the keys (%s)", want.Name, strings.Join(cKeys(want), ", "))
		}
	}

	if t.RowSecurity || t.CheckGrants {
		// An expression or a predicate of an index is computed on each INSERT or UPDATE as the role that writes the
		// row, with the functions that it calls, so on a table with row-level security or that checks its grants each
		// such index is one of the manifest. An index on plain columns runs only the built-in functions of its
		// operator class, which only a superuser can make. A unique index checks its key over the rows of every
		// tenant, past row-level security, so a write that fails on it with 23505 tells the writer that a row it
		// cannot read holds the value: each unique index is one of the manifest too (review of PR #270). On the table
		// of a declared entity, the unique index of a later add step is accepted in its exact form (acceptUnique).
		namedIndexes := map[string]bool{}
		for _, want := range slices.Concat(t.Indexes, t.OptionalIndexes) {
			namedIndexes[want.Name] = true
		}
		var primary []string
		for _, i := range indexes {
			if i.primary {
				primary = i.columns
			}
		}
		var extra, unique []string
		for n, i := range indexes {
			switch {
			case namedIndexes[n]:
			case i.expressions || i.predicate != "":
				extra = append(extra, n)
			case i.unique:
				// An index that a build left invalid or not ready is no step form (security review of PR #484, L1).
				if t.Entity && plainTable && !i.primary && i.valid && i.ready && i.immediate && i.distinct && i.plainKeys && acceptUnique(t, n, i.columns, primary, stepCols) {
					continue
				}
				unique = append(unique, n)
			}
		}
		slices.Sort(extra)
		for _, n := range extra {
			fault("index %s has an expression or a predicate, and the manifest does not name it", n)
		}
		slices.Sort(unique)
		for _, n := range unique {
			fault("index %s is a unique index that the manifest does not name", n)
		}
	}

	if t.RowSecurity && (!rowSecurity || !forceRows) {
		fault("row-level security is not enabled and forced")
	}
	type policy struct {
		command, using, withCheck, roles string
		permissive, public               bool
	}
	policies := map[string]policy{}
	rows, err = tx.QueryContext(ctx, `SELECT polname, polcmd::text, polpermissive, polroles = '{0}'::pg_catalog.oid[],
  COALESCE(pg_catalog.pg_get_expr(polqual, polrelid), ''), COALESCE(pg_catalog.pg_get_expr(polwithcheck, polrelid), ''),
  COALESCE((SELECT pg_catalog.string_agg(CASE WHEN r = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(r) END, chr(31))
    FROM pg_catalog.unnest(polroles) AS r), '')
  FROM pg_catalog.pg_policy WHERE polrelid = $1`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		var p policy
		if err := rows.Scan(&n, &p.command, &p.permissive, &p.public, &p.using, &p.withCheck, &p.roles); err != nil {
			rows.Close()
			return nil, err
		}
		// polroles keeps the order of the statement, so the names are sorted here, byte by byte as sortedJoin sorts.
		p.roles = sortedJoin(strings.Split(p.roles, "\x1f"))
		policies[n] = p
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	named := map[string]bool{}
	for _, want := range t.Policies {
		named[want.Name] = true
		got, ok := policies[want.Name]
		switch {
		case !ok:
			fault("policy %s is missing", want.Name)
		case !got.permissive || got.command != want.Command || got.using != want.Using || got.withCheck != want.WithCheck:
			fault("policy %s is not the policy of the manifest", want.Name)
		case len(want.Roles) == 0 && !got.public:
			fault("policy %s is not the policy of the manifest", want.Name)
		case len(want.Roles) > 0 && got.roles != sortedJoin(want.Roles):
			fault("policy %s applies to other roles than the manifest names", want.Name)
		}
	}
	if t.RowSecurity || t.CheckGrants {
		// A permissive policy widens what a role sees, and the expression of each policy, restrictive too, runs as the
		// role that reads or writes a row, with the functions that it calls, so on a table with row-level security or
		// that checks its grants each policy is the manifest's.
		var extra []string
		for n := range policies {
			if !named[n] {
				extra = append(extra, n)
			}
		}
		slices.Sort(extra)
		for _, n := range extra {
			if policies[n].permissive {
				fault("policy %s is a permissive policy that the manifest does not name", n)
				continue
			}
			fault("policy %s is a restrictive policy that the manifest does not name", n)
		}
	}

	if t.CheckGrants {
		found, err := legacyCheckGrants(ctx, tx, oid, t.Grants)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			fault("%s", f)
		}
	}

	triggers, err := legacyReadTriggers(ctx, tx, oid, owner)
	if err != nil {
		return nil, err
	}
	namedTriggers := map[string]bool{}
	namedRows := map[uint32]string{}
	// An optional trigger may be missing; when the table has a trigger of its name, it is the trigger of the manifest.
	// The columns that a present optional sync trigger moves are in no other sync trigger (ST-SUP-RP15-LC02 rule 2).
	used := map[string]bool{}
	for _, want := range t.OptionalTriggers {
		namedTriggers[want.Name] = true
		got, ok := triggers[want.Name]
		if !ok {
			continue
		}
		if f := triggerFault(want, got); f != "" {
			fault("trigger %s %s", want.Name, f)
		}
		if stepCols != nil {
			var pairs [][2]string
			for k := range stepCols {
				for u := range stepCols {
					if k != u {
						pairs = append(pairs, [2]string{k, u})
					}
				}
			}
			if match, ok := syncPair(got.source, steps.owner, pairs, stepCols); ok {
				used[match.k], used[match.u] = true, true
			}
		}
	}
	for _, want := range t.Triggers {
		namedTriggers[want.Name] = true
		got, ok := triggers[want.Name]
		if !ok {
			fault("trigger %s is missing", want.Name)
			continue
		}
		if want.Row {
			namedRows[got.oid] = want.Name
		}
		if f := triggerFault(want, got); f != "" {
			fault("trigger %s %s", want.Name, f)
		}
	}
	if t.RowSecurity || t.CheckGrants {
		// A trigger runs on every row that a role writes, and can drop, change or copy it, so on a table with
		// row-level security or that checks its grants, such as the revocation floor, each trigger is the
		// manifest's.
		var extra []string
		for n := range triggers {
			if !namedTriggers[n] {
				extra = append(extra, n)
			}
		}
		slices.Sort(extra)
		// On the table of a declared entity, one sync trigger of a later step is accepted in its strict template form
		// (ST-SUP-RP15-LC02); two or more are each refused.
		accepted := map[string]uint32{}
		matches := map[string]syncMatch{}
		if t.Entity && plainTable {
			var keys []stepKey
			for n, i := range indexes {
				if i.unique || i.primary {
					keys = append(keys, stepKey{name: n, columns: i.columns, primary: i.primary,
						exact: i.valid && i.ready && i.immediate && i.distinct && !i.expressions && i.predicate == "" && i.plainKeys})
				}
			}
			for _, n := range extra {
				function, match, ok, err := acceptSync(ctx, tx, t, oid, n, steps, stepCols, keys, used)
				if err != nil {
					return nil, err
				}
				if ok {
					accepted[n] = function
					matches[n] = match
				}
			}
		}
		// The completeness CHECK of the accepted sync trigger, of template version 2 or later, is accepted in its exact
		// form, NOT VALID as the step adds it or validated as the backfill leaves it (ST-SUP-RP15-LC02 rule 8; decision
		// on ST-SUP-Q120 (c), orchestrator under the owner's delegation, 2026-11-14).
		if len(accepted) == 1 {
			for _, match := range matches {
				n := CompleteName(t.Name, match.u)
				if definition, ok := completes[n]; ok && match.version >= 2 &&
					strings.TrimSuffix(definition, " NOT VALID") == CompleteDefinition(match.k, match.u, match.conversion, match.hasFill) {
					delete(completes, n)
				}
			}
		}
		for _, n := range extra {
			if function, ok := accepted[n]; ok && len(accepted) == 1 {
				steps.accepted[function] = true
				continue
			}
			if _, ok := accepted[n]; ok {
				fault("trigger %s is one of more than one sync trigger that the manifest does not name", n)
				continue
			}
			fault("trigger %s is a trigger that the manifest does not name", n)
		}
	}
	var unnamed []string
	for n := range completes {
		unnamed = append(unnamed, n)
	}
	slices.Sort(unnamed)
	for _, n := range unnamed {
		fault("constraint %s is a check constraint that the manifest does not name", n)
	}

	// A rule rewrites each statement on the table, and can copy or drop its rows, so a table of the manifest has none.
	rows, err = tx.QueryContext(ctx, `SELECT rulename FROM pg_catalog.pg_rewrite WHERE ev_class = $1 ORDER BY rulename`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		fault("rule %s is a rule that the manifest does not allow", n)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	if t.Partitioned {
		found, err := legacyCheckPartitions(ctx, tx, t, oid, ownerName, namedRows, t.RowSecurity || t.CheckGrants)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			fault("%s", f)
		}
	}
	return faults, nil
}

// checkDefaults gives the faults of the defaults of the columns of the table oid against columns: a generated
// column; a default of a column that the manifest states none for, listed or not, but for the case of entity below; a
// default that is not the one of the manifest; and a default that the manifest states and the column lacks. A default
// is the one of the manifest when its text is the same, or when both are literals of built-in types (literal) and the column's
// type is one of builtinType and the two values are the same as the column's type. Check reads the two values only in
// that case, with the literals as parameters, so the comparison runs only built-in input and cast functions.
//
// On the table of a declared entity (entity), a default of a column that the manifest does not list is accepted when
// it is a literal (literalDefault) whose type is one of builtinType, on a column whose type is one of builtinType, such
// as the constant default that a later add step gives its new column (decision on ST-GEN-Q15 (a)); Check does not read
// its value. A literal is stored as a constant, so an INSERT that leaves the column out runs no function of the
// database for it but the built-in length coercion of a type with a length, such as character varying(255); and
// checkTable refuses an unlisted column of any table whose type is no built-in base type of pg_catalog, such as a
// domain with a CHECK that calls a function (decision of the orchestrator under the owner's delegation, 2026-11-13).
// A listed column keeps the default of the manifest.
func legacyCheckDefaults(ctx context.Context, tx *sql.Tx, oid uint32, columns []Column, entity bool, relaxed map[string]string, copies map[string]bool) ([]string, error) {
	want := map[string]string{}
	listed := map[string]bool{}
	generated := map[string]string{}
	for _, c := range columns {
		want[c.Name] = c.Default
		listed[c.Name] = true
		generated[c.Name] = c.Generated
	}
	type stored struct{ name, expr, typ, generated string }
	var defaults []stored
	rows, err := tx.QueryContext(ctx, `SELECT a.attname, pg_catalog.pg_get_expr(d.adbin, d.adrelid), pg_catalog.format_type(a.atttypid, a.atttypmod),
  a.attgenerated::text
  FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
  WHERE d.adrelid = $1 AND NOT a.attisdropped ORDER BY a.attnum`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d stored
		if err := rows.Scan(&d.name, &d.expr, &d.typ, &d.generated); err != nil {
			rows.Close()
			return nil, err
		}
		defaults = append(defaults, d)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	var faults []string
	got := map[string]bool{}
	for _, d := range defaults {
		got[d.name] = true
		expected := want[d.name]
		switch {
		case d.generated == "s" && generated[d.name] != "" && d.expr == generated[d.name]:
			// The stored generated column of the manifest, with its exact expression (ST-SUP-RC01-OC55).
		case d.generated == "s" && generated[d.name] != "":
			faults = append(faults, "column "+d.name+" has another generation expression than the manifest states")
		case d.generated != "" && copies[d.name]:
			// The lower-case copy of a later index step in its exact form (acceptCopies).
		case d.generated != "":
			faults = append(faults, "column "+d.name+" is a generated column, which the manifest does not state")
		case generated[d.name] != "":
			faults = append(faults, "column "+d.name+" is not the generated column that the manifest states")
		case expected == "" && listed[d.name] && relaxed[d.name] != "":
			// The default that the relax step of a later release gave the column, in the exact form of its marker
			// (ST-SUP-RP15-LC04), compared as a stated default.
			same, err := sameLiteral(ctx, tx, d.expr, relaxed[d.name], d.typ)
			if err != nil {
				return nil, err
			}
			if !same {
				faults = append(faults, "column "+d.name+" has another default than the relax step of the column states")
			}
		case expected == "" && entity && !listed[d.name]:
			if _, _, ok := literal(d.expr); !ok || !builtinType.MatchString(d.typ) {
				faults = append(faults, "column "+d.name+" has a default that the manifest does not state, and that is not a constant of a built-in type")
			}
		case expected == "":
			faults = append(faults, "column "+d.name+" has a default that the manifest does not state")
		case d.expr == expected:
		case literalPair(d.expr, expected) && builtinType.MatchString(d.typ):
			// Both are constants of built-in types: compare their values as the column's type, with the literals as
			// parameters and only built-in type names in the statement.
			gotText, gotType, _ := literal(d.expr)
			wantText, wantType, _ := literal(expected)
			var same bool
			if err := tx.QueryRowContext(ctx, "SELECT ($1::"+gotType+")::"+d.typ+" IS NOT DISTINCT FROM ($2::"+wantType+")::"+d.typ,
				gotText, wantText).Scan(&same); err != nil {
				return nil, err
			}
			if !same {
				faults = append(faults, "column "+d.name+" has another default than the manifest states")
			}
		default:
			faults = append(faults, "column "+d.name+" has another default than the manifest states")
		}
	}
	for _, c := range columns {
		if c.Default != "" && !got[c.Name] {
			faults = append(faults, "column "+c.Name+" has no default, and the manifest states one")
		}
		if c.Generated != "" && !got[c.Name] {
			faults = append(faults, "column "+c.Name+" is not the generated column that the manifest states")
		}
	}
	return faults, nil
}

// checkIdentities gives the faults of the identity columns of the table oid against columns: an identity on a column
// that the manifest states none for, listed or not, another kind of identity, a stated identity that is missing, and
// an identity whose sequence does not count up by 1 from 1 to the maximum of its type with a cache of 1 and no cycle.
// A column of the manifest that a serial sequence fills (a default of nextval) needs the same checks of its
// sequence; no manifest states one yet. A RESTART is not seen here, as the role of the check cannot read the
// sequence: the migration job checks it (ST-SUP-RP14-LC03).
func legacyCheckIdentities(ctx context.Context, tx *sql.Tx, oid uint32, columns []Column) ([]string, error) {
	want := map[string]string{}
	for _, c := range columns {
		want[c.Name] = c.Identity
	}
	type identity struct{ name, kind, typ string }
	var identities []identity
	rows, err := tx.QueryContext(ctx, `SELECT a.attname, a.attidentity::text, pg_catalog.format_type(a.atttypid, a.atttypmod)
  FROM pg_catalog.pg_attribute a WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped AND a.attidentity <> '' ORDER BY a.attnum`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var i identity
		if err := rows.Scan(&i.name, &i.kind, &i.typ); err != nil {
			rows.Close()
			return nil, err
		}
		identities = append(identities, i)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	var faults []string
	got := map[string]bool{}
	for _, i := range identities {
		got[i.name] = true
		switch {
		case want[i.name] == "":
			faults = append(faults, "column "+i.name+" is an identity that the manifest does not state")
			continue
		case want[i.name] != i.kind:
			faults = append(faults, "column "+i.name+" is another identity than the manifest states")
			continue
		}
		var increment, minimum, maximum, cache int64
		var cycle bool
		var seqType string
		err := tx.QueryRowContext(ctx, `SELECT s.seqincrement, s.seqmin, s.seqmax, s.seqcache, s.seqcycle, pg_catalog.format_type(s.seqtypid, NULL)
  FROM pg_catalog.pg_sequence s WHERE s.seqrelid = pg_catalog.pg_get_serial_sequence(($1::pg_catalog.oid)::pg_catalog.regclass::text, $2)::pg_catalog.regclass`,
			oid, i.name).Scan(&increment, &minimum, &maximum, &cache, &cycle, &seqType)
		if errors.Is(err, sql.ErrNoRows) {
			faults = append(faults, "column "+i.name+" is an identity with no sequence")
			continue
		}
		if err != nil {
			return nil, err
		}
		// A cache above 1 gives each session a block of its own, so a later insert of another session can take a smaller
		// value than an earlier one.
		if top, ok := identityMax[i.typ]; !ok || increment != 1 || minimum != 1 || maximum != top || cache != 1 || cycle || seqType != i.typ {
			faults = append(faults, "column "+i.name+" is an identity whose sequence does not count up by 1 from 1 to the maximum of its type with a cache of 1 and no cycle")
		}
	}
	for _, c := range columns {
		if c.Identity != "" && !got[c.Name] {
			faults = append(faults, "column "+c.Name+" is no identity, and the manifest states one")
		}
	}
	return faults, nil
}

// checkGrants gives the faults of the privileges of the table oid and its columns against grants: each privilege
// that a role other than the owner holds, PUBLIC as grantee 0, and that grants does not name, each one with the grant
// option, and each privilege of grants that the table does not give. Each fault names the role, the privilege and the
// column, which are objects of the catalog.
func legacyCheckGrants(ctx context.Context, tx *sql.Tx, oid uint32, grants []Grant) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type, '', a.is_grantable
  FROM pg_catalog.pg_class c, pg_catalog.aclexplode(c.relacl) a WHERE c.oid = $1 AND c.relacl IS NOT NULL AND a.grantee <> c.relowner
  UNION ALL
  SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type, t.attname, a.is_grantable
  FROM pg_catalog.pg_attribute t JOIN pg_catalog.pg_class c ON c.oid = t.attrelid, pg_catalog.aclexplode(t.attacl) a
  WHERE t.attrelid = $1 AND t.attacl IS NOT NULL AND NOT t.attisdropped AND a.grantee <> c.relowner`, oid)
	if err != nil {
		return nil, err
	}
	got := map[string]bool{}
	var faults []string
	for rows.Next() {
		var role, privilege, column string
		var grantable bool
		if err := rows.Scan(&role, &privilege, &column, &grantable); err != nil {
			rows.Close()
			return nil, err
		}
		key := grantKey(role, privilege, column)
		if grantable {
			faults = append(faults, "the privilege "+key+" is granted with the grant option")
		}
		got[key] = true
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, g := range grants {
		for _, privilege := range g.Privileges {
			if len(g.Columns) == 0 {
				want[grantKey(g.Role, privilege, "")] = true
			}
			for _, column := range g.Columns {
				want[grantKey(g.Role, privilege, column)] = true
			}
		}
	}
	var extra, missing []string
	for key := range got {
		if !want[key] {
			extra = append(extra, key)
		}
	}
	for key := range want {
		if !got[key] {
			missing = append(missing, key)
		}
	}
	slices.Sort(extra)
	slices.Sort(missing)
	for _, key := range extra {
		faults = append(faults, "the privilege "+key+" is granted, and the manifest does not grant it")
	}
	for _, key := range missing {
		faults = append(faults, "the privilege "+key+" of the manifest is not granted")
	}
	return faults, nil
}

// readTriggers reads the triggers of the table rel that are not internal, by name, with their functions; ownerSame
// tells that the function belongs to owner.
func legacyReadTriggers(ctx context.Context, tx *sql.Tx, rel, owner uint32) (map[string]catalogTrigger, error) {
	triggers := map[string]catalogTrigger{}
	rows, err := tx.QueryContext(ctx, `SELECT t.tgname, t.oid, t.tgparentid, t.tgtype, t.tgenabled::text, pn.nspname || '.' || p.proname, l.lanname,
  p.prosrc, COALESCE(pg_catalog.array_to_string(p.proconfig, chr(31)), ''), p.prosecdef,
  t.tgqual IS NULL AND pg_catalog.cardinality(t.tgattr::pg_catalog.int2[]) = 0 AND t.tgnargs = 0,
  p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AND p.pronargs = 0 AND p.provolatile = 'v' AND NOT p.proretset,
  p.proowner = $2, pg_catalog.pg_get_userbyid(p.proowner)
  FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
  JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace JOIN pg_catalog.pg_language l ON l.oid = p.prolang
  WHERE t.tgrelid = $1 AND NOT t.tgisinternal`, rel, owner)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		var tr catalogTrigger
		if err := rows.Scan(&n, &tr.oid, &tr.parent, &tr.tgtype, &tr.enabled, &tr.function, &tr.language, &tr.source, &tr.config,
			&tr.securityDefiner, &tr.plain, &tr.fits, &tr.ownerSame, &tr.functionOwner); err != nil {
			rows.Close()
			return nil, err
		}
		triggers[n] = tr
	}
	return triggers, closed(rows)
}

// checkPartitions gives the faults of the partitions of the partitioned table t (oid parent, owned by owner). A row
// written to the table is written to a partition, so each partition is a plain table of the owner with no rule; its
// triggers are the clones of the row triggers of the manifest on the table, each enabled, and the triggers that
// Table.PartitionTriggers names for each partition; it grants no privilege, on it or on a column, to another role
// than its owner, since a partition has no row-level security of its own; and it has a clone of each row trigger of
// the manifest. With strict, it has no check, exclusion or foreign key constraint of its own, and no unique index or
// index with an expression or a predicate that is not a partition of an index of the table.
// namedRows are the row triggers of the manifest on the table, by oid.
func legacyCheckPartitions(ctx context.Context, tx *sql.Tx, t Table, parent uint32, owner string, namedRows map[uint32]string, strict bool) ([]string, error) {
	type partition struct {
		oid, relowner         uint32
		name, kind, ownerName string
		isPartition, granted  bool
	}
	var partitions []partition
	rows, err := tx.QueryContext(ctx, `SELECT c.oid, n.nspname || '.' || c.relname, c.relkind::text, c.relowner,
  pg_catalog.pg_get_userbyid(c.relowner), c.relispartition,
  EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a WHERE a.grantee <> c.relowner)
  OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute att CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
    WHERE att.attrelid = c.oid AND a.grantee <> c.relowner)
  FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE i.inhparent = $1 ORDER BY 2`, parent)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p partition
		if err := rows.Scan(&p.oid, &p.name, &p.kind, &p.relowner, &p.ownerName, &p.isPartition, &p.granted); err != nil {
			rows.Close()
			return nil, err
		}
		partitions = append(partitions, p)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	var faults []string
	for _, p := range partitions {
		fault := func(format string, args ...any) {
			faults = append(faults, "partition "+p.name+": "+fmt.Sprintf(format, args...))
		}
		if p.kind != "r" || !p.isPartition {
			fault("the partition is not a plain table partition")
		}
		if p.ownerName != owner {
			fault("the partition belongs to the role %s, and the table belongs to %s", p.ownerName, owner)
		}
		// A partition has no row-level security of its own: a role with a grant on it reads or writes the rows of
		// every tenant past the policy of the table, so only the owner holds a privilege on it.
		if p.granted {
			fault("the partition grants a privilege on it or on a column to another role than its owner")
		}
		var rules int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_rewrite WHERE ev_class = $1`, p.oid).Scan(&rules); err != nil {
			return nil, err
		}
		if rules > 0 {
			fault("the partition has a rule")
		}
		// A row that the table routes to the partition meets the check, exclusion and foreign key constraints and the
		// indexes of the partition, and a foreign key and a unique index check their key past row-level security, so
		// with strict (row-level security or checked grants) the partition holds no such constraint of its own, and no
		// unique index or index with an expression or a predicate that is not a partition of an index of the table.
		if strict {
			var own []string
			rows, err := tx.QueryContext(ctx, `SELECT c.conname FROM pg_catalog.pg_constraint c
  WHERE c.conrelid = $1 AND c.contype IN ('c', 'x', 'f') AND c.conislocal
  UNION ALL SELECT ic.relname FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
  WHERE i.indrelid = $1 AND (i.indexprs IS NOT NULL OR i.indpred IS NOT NULL OR i.indisunique)
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits h WHERE h.inhrelid = i.indexrelid) ORDER BY 1`, p.oid)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var n string
				if err := rows.Scan(&n); err != nil {
					rows.Close()
					return nil, err
				}
				own = append(own, n)
			}
			if err := closed(rows); err != nil {
				return nil, err
			}
			for _, n := range own {
				fault("%s is a check, exclusion or foreign key constraint, a unique index or an index with an expression or a predicate of the partition alone", n)
			}
		}
		triggers, err := legacyReadTriggers(ctx, tx, p.oid, p.relowner)
		if err != nil {
			return nil, err
		}
		_, relname, _ := strings.Cut(p.name, ".")
		own := map[string]Trigger{}
		for _, want := range t.PartitionTriggers {
			own[relname+want.Name] = want
		}
		cloned := map[uint32]bool{}
		var names []string
		for n := range triggers {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			got := triggers[n]
			if want, ok := own[n]; ok && got.parent == 0 {
				if f := triggerFault(want, got); f != "" {
					fault("trigger %s %s", n, f)
				}
				delete(own, n)
				continue
			}
			if _, named := namedRows[got.parent]; got.parent == 0 || !named {
				fault("trigger %s is a trigger that the manifest does not name", n)
				continue
			}
			cloned[got.parent] = true
			if got.enabled != "O" && got.enabled != "A" {
				fault("trigger %s is disabled", n)
			}
		}
		var missing []string
		for oid, n := range namedRows {
			if !cloned[oid] {
				missing = append(missing, n)
			}
		}
		for n := range own {
			missing = append(missing, n)
		}
		slices.Sort(missing)
		for _, n := range missing {
			fault("trigger %s is missing", n)
		}
	}
	return faults, nil
}

// stepColumns reads the columns of the table rel.
func legacyStepColumns(ctx context.Context, tx *sql.Tx, rel uint32) (map[string]tableColumn, error) {
	columns := map[string]tableColumn{}
	rows, err := tx.QueryContext(ctx, `SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull, a.atthasdef,
  a.attgenerated <> '' OR a.attidentity <> '', `+builtinTypeSQL+`
  FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
  WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped`, rel)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		var c tableColumn
		if err := rows.Scan(&n, &c.typ, &c.notNull, &c.hasDefault, &c.derived, &c.builtin); err != nil {
			rows.Close()
			return nil, err
		}
		columns[n] = c
	}
	return columns, closed(rows)
}

// relaxedColumns reads the columns of the table rel whose comment is a relaxed form, that are no column of its
// primary key and none of the fixed columns, with their forms.
func legacyRelaxedColumns(ctx context.Context, tx *sql.Tx, rel uint32) (map[string]relaxForm, error) {
	rows, err := tx.QueryContext(ctx, `SELECT a.attname, pg_catalog.col_description(a.attrelid, a.attnum) FROM pg_catalog.pg_attribute a
  WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped
    AND pg_catalog.starts_with(pg_catalog.col_description(a.attrelid, a.attnum), $2)
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = a.attrelid AND i.indisprimary AND a.attnum = ANY (i.indkey))`,
		rel, RelaxMarker+" ")
	if err != nil {
		return nil, err
	}
	relaxed := map[string]relaxForm{}
	for rows.Next() {
		var n, comment string
		if err := rows.Scan(&n, &comment); err != nil {
			rows.Close()
			return nil, err
		}
		if form, ok := parseRelax(comment); ok && !fixedColumns[n] {
			relaxed[n] = form
		}
	}
	return relaxed, closed(rows)
}

// acceptCopies gives the generated columns of the entity table t (oid) that the manifest does not list and that are
// the lower-case copy of a later index step in its exact form (ST-SUP-RC01-OC55; decision on the security review
// sec-73, M2): the column LowerColumn(source) of the type text with the C collation, nullable, stored, generated
// ALWAYS AS lower(source), or lower((source)::text) for a source of the type character varying, as pg_get_expr gives
// it with the search path pg_catalog, pg_temp, so the expression runs only lower of pg_catalog; the source a column
// of the type text or character varying that is no column of the primary key, no column that the manifest marks
// Secret and no sealed column <column>_sealed; each name quoted as quote_ident quotes it. A copy has no constraint,
// and its index, of the tenant column and the copy, is a plain index that the release before accepts as any other
// index that is not unique, so the release before the index step starts on the database after it, and a generated
// column of any other expression stays a fault.
func legacyAcceptCopies(ctx context.Context, tx *sql.Tx, t Table, oid uint32, columns map[string]copyFacts) (map[string]bool, error) {
	listed := map[string]bool{}
	for _, c := range t.Columns {
		listed[c.Name] = true
	}
	type candidate struct{ name, source, got, want string }
	var candidates []candidate
	rows, err := tx.QueryContext(ctx, `SELECT a.attname, pg_catalog.pg_get_expr(d.adbin, d.adrelid),
  pg_catalog.quote_ident(s.attname), s.attname
  FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  JOIN pg_catalog.pg_attribute s ON s.attrelid = a.attrelid AND s.attnum > 0 AND NOT s.attisdropped AND s.attnum <> a.attnum
  WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = 's'
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = a.attrelid AND i.indisprimary AND s.attnum = ANY (i.indkey))`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c candidate
		var quoted string
		if err := rows.Scan(&c.name, &c.got, &quoted, &c.source); err != nil {
			rows.Close()
			return nil, err
		}
		if listed[c.name] || c.name != LowerColumn(c.source) {
			continue
		}
		c.want = "lower(" + quoted + ")"
		if strings.HasPrefix(columns[c.source].typ, "character varying") {
			c.want = "lower((" + quoted + ")::text)"
		}
		candidates = append(candidates, c)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	accepted := map[string]bool{}
	for _, c := range candidates {
		copied, source := columns[c.name], columns[c.source]
		if c.got != c.want || copied.typ != "text" || copied.collation != "pg_catalog.C" || copied.notNull ||
			(source.typ != "text" && !strings.HasPrefix(source.typ, "character varying")) || strings.HasSuffix(c.source, "_sealed") ||
			slices.ContainsFunc(t.Columns, func(m Column) bool { return m.Name == c.source && m.Secret }) {
			continue
		}
		accepted[c.name] = true
	}
	return accepted, nil
}
