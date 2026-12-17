package manifest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// copyOf gives the statements of the lower-case copy of the column source of books with the expression expression
// and its prefix index, as the generator's index step makes them (ST-SUP-RC01-OC55).
func copyOf(source, expression string) string {
	return `ALTER TABLE public.books ADD COLUMN ` + source + `_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (` + expression + `) STORED;
CREATE INDEX books_` + source + `_prefix ON public.books (tenant_id, ` + source + `_lower)`
}

func TestPrefixIndex(t *testing.T) {
	t.Run("ST-SUP-RP15-LC01-T20 Check takes the lower-case copy and the prefix index of a manifest in their exact form and refuses another expression, collation or index", func(t *testing.T) {
		ctx := context.Background()
		// withCopy is the manifest of the schema with the lower-case copy of note and its prefix index.
		withCopy := func() Manifest {
			m := want()
			m.Tables[1].Columns = append(m.Tables[1].Columns, Column{Name: "note_lower", Type: "text", Generated: "lower(note)"})
			m.Tables[1].Indexes = append(m.Tables[1].Indexes, Index{Name: "books_note_prefix", Columns: []string{"tenant_id", "note_lower"}, Lookup: true})
			return m
		}
		admin, reader := database(t)
		if _, err := admin.Exec(copyOf("note", "pg_catalog.lower(note)")); err != nil {
			t.Fatal(err)
		}
		if err := Check(ctx, reader, withCopy()); err != nil {
			t.Fatalf("Check refused the lower-case copy of the manifest: %v", err)
		}
		// The manifest with no copy finds a generated column that it does not state.
		var mismatch *Mismatch
		if err := Check(ctx, reader, want()); !errors.As(err, &mismatch) ||
			!slices.Contains(mismatch.Faults, "table public.books: column note_lower is a generated column, which the manifest does not state") {
			t.Errorf("Check of the manifest with no copy gave %v", err)
		}
		for name, c := range map[string]struct{ statement, fault string }{
			"upper in place of lower": {copyOf("note", "pg_catalog.upper(note)"), "column note_lower has another generation expression than the manifest states"},
			"a function of public": {`CREATE FUNCTION public.lower(text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT $1 $$;` + copyOf("note", "public.lower(note)"),
				"column note_lower has another generation expression than the manifest states"},
			"the default collation": {strings.Replace(copyOf("note", "pg_catalog.lower(note)"), ` COLLATE pg_catalog."C"`, "", 1),
				"column note_lower has the collation pg_catalog.default, and the manifest needs the C collation of a lower-case copy"},
			"a column that is not generated": {`ALTER TABLE public.books ADD COLUMN note_lower text COLLATE pg_catalog."C"; CREATE INDEX books_note_prefix ON public.books (tenant_id, note_lower)`,
				"column note_lower is not the generated column that the manifest states"},
			"an operator class": {`ALTER TABLE public.books ADD COLUMN note_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED; CREATE INDEX books_note_prefix ON public.books (tenant_id, note_lower text_pattern_ops)`,
				"index books_note_prefix has an operator class or a collation that is not the default"},
			"an index of lower(note)": {`ALTER TABLE public.books ADD COLUMN note_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED; CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note))`,
				"index books_note_prefix does not have the columns (tenant_id, note_lower) of the manifest"},
			"no tenant column": {`ALTER TABLE public.books ADD COLUMN note_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED; CREATE INDEX books_note_prefix ON public.books (note_lower)`,
				"index books_note_prefix does not have the columns (tenant_id, note_lower) of the manifest"},
		} {
			t.Run(name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(c.statement); err != nil {
					t.Fatal(err)
				}
				var mismatch *Mismatch
				if err := Check(ctx, reader, withCopy()); !errors.As(err, &mismatch) || !slices.Contains(mismatch.Faults, "table public.books: "+c.fault) {
					t.Errorf("Check of %s gave %v, want the fault %q", c.statement, err, c.fault)
				}
			})
		}
		if err := (Manifest{Owner: "o", Tables: []Table{{Schema: "public", Name: "t", Columns: []Column{{Name: "a_lower", Type: "text", Generated: "lower(a)", Default: "''::text"}}}}}).Validate(); err == nil {
			t.Error("Validate took a generated column with a default")
		}
	})

	t.Run("ST-SUP-RP15-LC01-T21 Check of the release before takes the lower-case copy and the prefix index of a later index step only in their exact form", func(t *testing.T) {
		ctx := context.Background()
		// before is the manifest of the release before the index step: books is the table of a declared entity, and
		// the manifest names no copy and no prefix index.
		before := func() Manifest {
			m := want()
			m.Tables[1].Entity = true
			return m
		}
		for name, statement := range map[string]string{
			"a text column":              copyOf("note", "pg_catalog.lower(note)"),
			"a character varying column": copyOf("title", "pg_catalog.lower(title)"),
		} {
			t.Run("accepts "+name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(statement); err != nil {
					t.Fatal(err)
				}
				if err := Check(ctx, reader, before()); err != nil {
					t.Errorf("Check of the release before refused %s: %v", statement, err)
				}
			})
		}
		for name, c := range map[string]struct {
			statement string
			mark      func(*Manifest)
		}{
			"another name":             {statement: `ALTER TABLE public.books ADD COLUMN note_low text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED`},
			"the name of a column":     {statement: `ALTER TABLE public.books ADD COLUMN title_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED`},
			"upper":                    {statement: copyOf("note", "pg_catalog.upper(note)")},
			"a function of public":     {statement: `CREATE FUNCTION public.lower(text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT $1 $$;` + copyOf("note", "public.lower(note)")},
			"lower of an expression":   {statement: copyOf("note", "pg_catalog.lower(note || 'x')")},
			"the default collation":    {statement: strings.Replace(copyOf("note", "pg_catalog.lower(note)"), ` COLLATE pg_catalog."C"`, "", 1)},
			"NOT NULL":                 {statement: `ALTER TABLE public.books ADD COLUMN title_lower text COLLATE pg_catalog."C" NOT NULL GENERATED ALWAYS AS (pg_catalog.lower(title)) STORED`},
			"a character varying copy": {statement: `ALTER TABLE public.books ADD COLUMN note_lower varchar(500) COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED`},
			"a column of another type": {statement: `ALTER TABLE public.books ADD COLUMN pages_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower((pages)::text)) STORED`},
			"a column of the key":      {statement: `ALTER TABLE public.books ADD COLUMN tenant_id_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(tenant_id)) STORED`},
			"a sealed column":          {statement: `ALTER TABLE public.books ADD COLUMN code_sealed text; ` + copyOf("code_sealed", "pg_catalog.lower(code_sealed)")},
			"a secret column": {statement: copyOf("note", "pg_catalog.lower(note)"), mark: func(m *Manifest) {
				for i := range m.Tables[1].Columns {
					if m.Tables[1].Columns[i].Name == "note" {
						m.Tables[1].Columns[i].Secret = true
					}
				}
			}},
			"a unique index of the copy": {statement: `ALTER TABLE public.books ADD COLUMN note_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED; CREATE UNIQUE INDEX books_note_prefix ON public.books (tenant_id, note_lower)`},
		} {
			t.Run("refuses "+name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(c.statement); err != nil {
					t.Fatal(err)
				}
				m := before()
				if c.mark != nil {
					c.mark(&m)
				}
				var mismatch *Mismatch
				if err := Check(ctx, reader, m); !errors.As(err, &mismatch) {
					t.Errorf("Check of the release before took %s: %v", c.statement, err)
				}
			})
		}
		// A column of the C collation (postgres-adapter 7.1.0, ST-SUP-RC01-OC56): the copy reads it in the default
		// collation, and Check of the release before takes that form only for such a column, and the form with no
		// COLLATE only for a column of the default collation.
		toC := `ALTER TABLE public.books ALTER COLUMN note TYPE text COLLATE pg_catalog."C", ALTER COLUMN title TYPE character varying(255) COLLATE pg_catalog."C";`
		for name, statement := range map[string]string{
			"a text column of the C collation":              toC + copyOf("note", `pg_catalog.lower(note COLLATE pg_catalog."default")`),
			"a character varying column of the C collation": toC + copyOf("title", `pg_catalog.lower(title COLLATE pg_catalog."default")`),
		} {
			t.Run("ST-SUP-RC01-OC56-T04 accepts "+name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(statement); err != nil {
					t.Fatal(err)
				}
				if err := Check(ctx, reader, before()); err != nil {
					t.Errorf("Check of the release before refused %s: %v", statement, err)
				}
			})
		}
		for name, statement := range map[string]string{
			"the copy of a C column that reads it in C":           toC + copyOf("note", `pg_catalog.lower(note)`),
			"the copy of a default column with COLLATE default":   copyOf("note", `pg_catalog.lower(note COLLATE pg_catalog."default")`),
			"the copy of a C column that reads it in another one": toC + copyOf("note", `pg_catalog.lower(note COLLATE pg_catalog."POSIX")`),
		} {
			t.Run("ST-SUP-RC01-OC56-T04 refuses "+name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(statement); err != nil {
					t.Fatal(err)
				}
				var mismatch *Mismatch
				if err := Check(ctx, reader, before()); !errors.As(err, &mismatch) {
					t.Errorf("Check of the release before took %s: %v", statement, err)
				}
			})
		}
		// On a table that is not the table of a declared entity, the exact form is a fault too.
		admin, reader := database(t)
		if _, err := admin.Exec(copyOf("note", "pg_catalog.lower(note)")); err != nil {
			t.Fatal(err)
		}
		var mismatch *Mismatch
		if err := Check(ctx, reader, want()); !errors.As(err, &mismatch) {
			t.Errorf("Check took the lower-case copy on a table that is not of a declared entity: %v", err)
		}
	})
}
