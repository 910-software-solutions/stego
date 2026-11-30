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
}
