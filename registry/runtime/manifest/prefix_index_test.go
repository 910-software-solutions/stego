package manifest

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestPrefixIndex(t *testing.T) {
	t.Run("ST-SUP-RP15-LC01-T20 Check takes the prefix index of a manifest in its exact definition and refuses another expression, operator class or function", func(t *testing.T) {
		ctx := context.Background()
		const index = "books_note_prefix"
		const create = `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`
		// withPrefix is the manifest of the schema with the prefix index of note.
		withPrefix := func() Manifest {
			m := want()
			m.Tables[1].Indexes = append(m.Tables[1].Indexes, Index{Name: index, Columns: []string{"tenant_id", "note"}, Lookup: true,
				Definition: "CREATE INDEX books_note_prefix ON public.books USING btree (tenant_id, lower(note) text_pattern_ops)"})
			return m
		}
		admin, reader := database(t)
		if _, err := admin.Exec(create); err != nil {
			t.Fatal(err)
		}
		if err := Check(ctx, reader, withPrefix()); err != nil {
			t.Fatalf("Check refused the prefix index of the manifest: %v", err)
		}
		// The manifest with no prefix index names the index an expression that it does not name.
		var mismatch *Mismatch
		if err := Check(ctx, reader, want()); !errors.As(err, &mismatch) ||
			!slices.Contains(mismatch.Faults, "table public.books: index "+index+" has an expression or a predicate, and the manifest does not name it") {
			t.Errorf("Check of the manifest with no prefix index gave %v", err)
		}
		for name, statement := range map[string]string{
			"no operator class":       `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note))`,
			"upper in place of lower": `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.upper(note) text_pattern_ops)`,
			"a function of public":    `CREATE FUNCTION public.lower(text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT $1 $$; CREATE INDEX books_note_prefix ON public.books (tenant_id, public.lower(note) text_pattern_ops)`,
			"no tenant column":        `CREATE INDEX books_note_prefix ON public.books (pg_catalog.lower(note) text_pattern_ops)`,
			"a predicate":             create + ` WHERE pages > 1`,
			"a unique index":          `CREATE UNIQUE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`,
			"another collation":       `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) COLLATE "POSIX" text_pattern_ops)`,
		} {
			t.Run(name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(statement); err != nil {
					t.Fatal(err)
				}
				var mismatch *Mismatch
				if err := Check(ctx, reader, withPrefix()); !errors.As(err, &mismatch) {
					t.Errorf("Check took the index %s: %v", statement, err)
				}
			})
		}
	})

	t.Run("ST-SUP-RP15-LC01-T21 Check of the release before takes the prefix index of a later index step only in its exact form", func(t *testing.T) {
		ctx := context.Background()
		// before is the manifest of the release before the index step: books is the table of a declared entity, and
		// the manifest names no prefix index.
		before := func() Manifest {
			m := want()
			m.Tables[1].Entity = true
			return m
		}
		for name, statement := range map[string]string{
			"a text column":              `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`,
			"a character varying column": `CREATE INDEX books_title_prefix ON public.books (tenant_id, pg_catalog.lower(title) text_pattern_ops)`,
		} {
			t.Run("accepts "+name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(statement); err != nil {
					t.Fatal(err)
				}
				if err := Check(ctx, reader, before()); err != nil {
					t.Errorf("Check of the release before refused the prefix index %s: %v", statement, err)
				}
			})
		}
		for name, statement := range map[string]string{
			"another name":             `CREATE INDEX books_note_lower ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`,
			"the name of a column":     `CREATE INDEX books_title_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`,
			"no operator class":        `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note))`,
			"upper in place of lower":  `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.upper(note) text_pattern_ops)`,
			"a function of public":     `CREATE FUNCTION public.lower(text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT $1 $$; CREATE INDEX books_note_prefix ON public.books (tenant_id, public.lower(note) text_pattern_ops)`,
			"no tenant column":         `CREATE INDEX books_note_prefix ON public.books (pg_catalog.lower(note) text_pattern_ops)`,
			"a second key":             `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops, pages)`,
			"a predicate":              `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops) WHERE pages > 1`,
			"a unique index":           `CREATE UNIQUE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`,
			"another collation":        `CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) COLLATE "POSIX" text_pattern_ops)`,
			"a column of another type": `CREATE INDEX books_pages_prefix ON public.books (tenant_id, pg_catalog.lower(pages::text) text_pattern_ops)`,
		} {
			t.Run("refuses "+name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(statement); err != nil {
					t.Fatal(err)
				}
				var mismatch *Mismatch
				if err := Check(ctx, reader, before()); !errors.As(err, &mismatch) {
					t.Errorf("Check of the release before took the index %s: %v", statement, err)
				}
			})
		}
		// On a table that is not the table of a declared entity, the exact form is a fault too.
		admin, reader := database(t)
		if _, err := admin.Exec(`CREATE INDEX books_note_prefix ON public.books (tenant_id, pg_catalog.lower(note) text_pattern_ops)`); err != nil {
			t.Fatal(err)
		}
		var mismatch *Mismatch
		if err := Check(ctx, reader, want()); !errors.As(err, &mismatch) {
			t.Errorf("Check took the prefix index on a table that is not of a declared entity: %v", err)
		}
	})
}
