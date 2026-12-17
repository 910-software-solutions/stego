package manifest

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestIndexCollation(t *testing.T) {
	t.Run("ST-SUP-RP15-LC01-T24 Check takes a search index in the C collation that the manifest names and refuses one in the default collation", func(t *testing.T) {
		ctx := context.Background()
		// withSearch is the manifest of the schema with the search index of title, whose keys the manifest needs in the
		// C collation (Index.Collations), as the generator names a search index (text order is code-point order,
		// decision of the Product owner, 2026-12-17).
		withSearch := func(collations ...string) Manifest {
			m := want()
			m.Tables[1].Indexes = append(m.Tables[1].Indexes, Index{Name: "books_title_search", Columns: []string{"tenant_id", "title"}, Collations: collations, Lookup: true})
			return m
		}
		const fault = "table public.books: index books_title_search does not have the C collation that the manifest needs on the keys (tenant_id, title)"
		for _, c := range []struct {
			name, statement string
			collations      []string
			fault           string
		}{
			{"both keys in C", `CREATE INDEX books_title_search ON public.books (tenant_id COLLATE pg_catalog."C", title COLLATE pg_catalog."C")`, []string{"C", "C"}, ""},
			{"both keys in C, unqualified", `CREATE INDEX books_title_search ON public.books (tenant_id COLLATE "C", title COLLATE "C")`, []string{"C", "C"}, ""},
			{"the default collation", `CREATE INDEX books_title_search ON public.books (tenant_id, title)`, []string{"C", "C"}, fault},
			{"the tenant column in the default collation", `CREATE INDEX books_title_search ON public.books (tenant_id, title COLLATE pg_catalog."C")`, []string{"C", "C"}, fault},
			{"the column in the default collation", `CREATE INDEX books_title_search ON public.books (tenant_id COLLATE pg_catalog."C", title)`, []string{"C", "C"}, fault},
			{"no Collations takes the default collation", `CREATE INDEX books_title_search ON public.books (tenant_id, title)`, nil, ""},
			{"no Collations takes the C collation", `CREATE INDEX books_title_search ON public.books (tenant_id COLLATE pg_catalog."C", title COLLATE pg_catalog."C")`, nil, ""},
			{"an empty item takes the default collation", `CREATE INDEX books_title_search ON public.books (tenant_id COLLATE pg_catalog."C", title)`, []string{"C", ""}, ""},
			{"another collation", `CREATE INDEX books_title_search ON public.books (tenant_id COLLATE pg_catalog."C", title COLLATE pg_catalog."POSIX")`, []string{"C", "C"},
				"table public.books: index books_title_search has an operator class or a collation that is not the default"},
		} {
			t.Run(c.name, func(t *testing.T) {
				admin, reader := database(t)
				if _, err := admin.Exec(c.statement); err != nil {
					t.Fatal(err)
				}
				err := Check(ctx, reader, withSearch(c.collations...))
				if c.fault == "" {
					if err != nil {
						t.Fatalf("Check refused %s: %v", c.statement, err)
					}
					return
				}
				var mismatch *Mismatch
				if !errors.As(err, &mismatch) || !slices.Equal(mismatch.Faults, []string{c.fault}) || FaultClass(c.fault) != "other" {
					t.Errorf("Check of %s gave %v, want the one fault %q of the class other", c.statement, err, c.fault)
				}
			})
		}
		// Validate takes Collations of one item for each column, each "" or C, and refuses another.
		for name, collations := range map[string][]string{"fewer items than columns": {"C"}, "more items than columns": {"C", "C", "C"}, "another collation": {"C", "POSIX"}} {
			if err := withSearch(collations...).Validate(); err == nil {
				t.Errorf("%s: Validate took the collations %q", name, collations)
			}
		}
		if err := withSearch("C", "").Validate(); err != nil {
			t.Errorf("Validate refused the collations C and \"\": %v", err)
		}
	})
}
