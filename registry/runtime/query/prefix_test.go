package query

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestListPrefix(t *testing.T) {
	t.Run("ST-SUP-RP11-LC25-T01 A prefix search matches the start of a text field in any case, and a wildcard of the text matches only itself", func(t *testing.T) {
		e := newEnv(t)
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		// The sku keeps its lower-case copy with its prefix index, as an index step makes them (ST-SUP-RC01-OC55).
		e.insert(t, `ALTER TABLE app.reservations ADD COLUMN sku_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(sku)) STORED`)
		e.insert(t, `CREATE INDEX reservations_sku_prefix ON app.reservations (tenant_id, sku_lower)`)
		// The vendors of the record are reservations whose sku is the vendor name. Tenant t2 has a row for each search,
		// which no list of t1 may give.
		for i, name := range append([]string{"Smith", "smithers", "Blacksmith", "50%_off", "50Xoff", `a\b`, `a\\b`}, unicodeNames...) {
			e.insert(t, "INSERT INTO app.reservations (tenant_id, id, sku) VALUES ('t1', $1, $2)", fmt.Sprintf("v-%02d", i), name)
		}
		for i, name := range []string{"Smitty", "SMI-2", "50%_two", `a\b-t2`, "x' or 1=1 --", "İstanbul-t2", "a\U0010FFFF-t2", "\U0010FFFF-t2", "\uD7FF-t2"} {
			e.insert(t, "INSERT INTO app.reservations (tenant_id, id, sku) VALUES ('t2', $1, $2)", fmt.Sprintf("w-%02d", i), name)
		}
		vendors := typedReservations(t)
		q := mustQuery(t, "vendors", vendors)
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		// list pages through the list of t1 with the search, limit rows a page, on a transaction of the pool db, and
		// gives the names in the order of the list, or the error of the first page that fails.
		list := func(db *sql.DB, search string, limit int, order []OrderBy) ([]string, error) {
			where, err := ParseSearch(search, map[string]FieldKind{"sku": KindString}, MaxFilter)
			if err != nil {
				return nil, err
			}
			tx, err := tenant.Begin(context.Background(), db, tn, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, vendors)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			after := Cursor{}
			for range 50 {
				page, err := repo.List(context.Background(), ListRequest{Limit: limit, After: after, Where: where, Order: order})
				if err != nil {
					return nil, err
				}
				for _, item := range page.Items {
					names = append(names, item.Value().SKU)
				}
				if !page.More {
					return names, nil
				}
				after = page.Next
			}
			t.Fatalf("the list of %q does not end", search)
			return nil, nil
		}
		bySKU := []OrderBy{{Field: "sku"}}
		for _, c := range []struct {
			search string
			want   []string
		}{
			{"sku ^= 'smi'", []string{"Smith", "smithers", "smi"}},
			{"sku ^= 'SMI'", []string{"Smith", "smithers", "smi"}},
			{"sku ^= '50%'", []string{"50%_off"}},
			{"sku ^= '50%_'", []string{"50%_off"}},
			{"sku ^= '50_'", nil},
			{`sku ^= 'a\'`, []string{`a\\b`, `a\b`}},
			{`sku ^= 'a\b'`, []string{`a\b`}},
			{`sku ^= 'a\\'`, []string{`a\\b`}},
			{"sku ^= 'x'' or 1=1 --'", nil},
			{"sku ^= 'mith'", nil},
			// The edges of the range: the text itself, U+10FFFF after the text and alone, and U+D7FF, after which
			// U+E000 is the next code point.
			{"sku ^= 'a\U0010FFFF'", []string{"a\U0010FFFF", "a\U0010FFFFb", "a\U0010FFFF\U0010FFFF"}},
			{"sku ^= 'A\U0010FFFF\U0010FFFF'", []string{"a\U0010FFFF\U0010FFFF"}},
			{"sku ^= '\U0010FFFF'", []string{"\U0010FFFF", "\U0010FFFFz"}},
			{"sku ^= '\U0010FFFFZ'", []string{"\U0010FFFFz"}},
			{"sku ^= '\uD7FF'", []string{"\uD7FF", "\uD7FFx"}},
			{"sku ^= 'straße'", []string{"Straße"}},
			{"sku ^= '日本'", []string{"日本", "日本語テキスト"}},
		} {
			// Every page size gives the same rows: one page, pages of one row, in the order of the key and of the sku,
			// on the runtime role's pool and on a pool that row-level security does not hold, so the scope of the
			// statement alone keeps the rows of t2 out.
			for _, db := range []*sql.DB{e.db, e.admin} {
				for _, limit := range []int{100, 1} {
					for _, order := range [][]OrderBy{nil, bySKU} {
						got, err := list(db, c.search, limit, order)
						slices.Sort(got)
						if want := slices.Sorted(slices.Values(c.want)); err != nil || !slices.Equal(got, want) {
							t.Errorf("%s (limit %d, order %v, bypass %v) gave %q, %v; want %q", c.search, limit, order, db == e.admin, got, err, c.want)
						}
					}
				}
			}
		}
		// A page of one row at a time in the order of the sku gives each row once, in order.
		var ordered []string
		rows, err := e.admin.Query(`SELECT sku FROM app.reservations WHERE tenant_id = 't1' AND sku IN ('Smith', 'smi', 'smithers') ORDER BY sku, id`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var sku string
			if err := rows.Scan(&sku); err != nil {
				t.Fatal(err)
			}
			ordered = append(ordered, sku)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := list(e.db, "sku ^= 'smi'", 1, bySKU); err != nil || len(ordered) != 3 || !slices.Equal(got, ordered) {
			t.Errorf("the pages of one row in sku order gave %q, %v; want %q in the database's order", got, err, ordered)
		}

		// Each search of a list of texts gives the rows of t1 whose sku, in lower case, starts with the text in lower
		// case, as the database's own lower and starts_with give them: the case mapping of the copy and of the text
		// is the database's, as for the Turkish İ and ı, the sharp s and the texts of several bytes a character.
		for _, text := range append(slices.Clone(unicodeNames), "i", "I", "İ", "ı", "ss", "SS", "ẞ", "Ä", "ä", "a", "A", "\U0010FFFF\U0010FFFF", "\uE000", "ÜNÏ", "äP") {
			var want []string
			rows, err := e.admin.Query(`SELECT sku FROM app.reservations WHERE tenant_id = 't1' AND pg_catalog.starts_with(pg_catalog.lower(sku), pg_catalog.lower($1))`, text)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var sku string
				if err := rows.Scan(&sku); err != nil {
					t.Fatal(err)
				}
				want = append(want, sku)
			}
			if err := rows.Close(); err != nil {
				t.Fatal(err)
			}
			slices.Sort(want)
			search := "sku ^= '" + strings.ReplaceAll(text, "'", "''") + "'"
			for _, db := range []*sql.DB{e.db, e.admin} {
				got, err := list(db, search, 100, nil)
				slices.Sort(got)
				if err != nil || !slices.Equal(got, want) {
					t.Errorf("%q (bypass %v) gave %q, %v; the database's lower and starts_with give %q", search, db == e.admin, got, err, want)
				}
			}
		}

		// The statement compares the lower-case copy with two bounds of the bound text, and no text of the search.
		// Each function, operator, type and collation is named with its schema (sec-73 I1).
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
		if err != nil {
			t.Fatal(err)
		}
		repo, err := Repo(h, vendors)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.List(context.Background(), ListRequest{Where: []Equal{{Field: "sku", Value: "50%_'x", Prefix: true}}}); err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback()
		var read *statement
		for _, s := range rec.all() {
			if strings.Contains(s.sql, "app.reservations") {
				read = &s
			}
		}
		if read == nil || !strings.Contains(read.sql, `sku_lower OPERATOR(pg_catalog.>=) (pg_catalog.lower($2::pg_catalog.text) COLLATE pg_catalog."C")`) ||
			!strings.Contains(read.sql, `sku_lower OPERATOR(pg_catalog.<) ((pg_catalog.left(pg_catalog.rtrim(pg_catalog.lower($2::pg_catalog.text), pg_catalog.chr(1114111)), -1)`) ||
			!strings.Contains(read.sql, TenantColumn+" = $1") || strings.Contains(read.sql, "'x") || strings.Contains(read.sql, "~~") ||
			len(read.args) < 2 || read.args[1] != `50%_'x` {
			t.Errorf("the prefix statement is %+v, want a range of sku_lower with the text bound as $2", read)
		}

		// A prefix search refuses an empty text and a field of another kind, with an error that holds no part of the
		// search.
		fields := map[string]FieldKind{"name": KindString, "code": KindText, "small": KindInt32, "done": KindBool}
		for _, text := range []string{"name ^= ''", "small ^= '1'", "small ^= 1", "code ^= 'a'", "done ^= 't'", "secret ^= 'SECRETX'", "name ^ = 'SECRETX'", "name ^= SECRETX"} {
			if got, err := ParseSearch(text, fields, MaxFilter); !errors.Is(err, ErrBadRequest) || got != nil || strings.Contains(err.Error(), "SECRETX") {
				t.Errorf("ParseSearch(%q) = %v, %v; want a refusal that holds no part of the text", text, got, err)
			}
		}
		if got, err := ParseSearch("name ^= 'Ab''c' and code = 'x' and name2 = 'y'", map[string]FieldKind{"name": KindString, "code": KindText, "name2": KindString}, MaxFilter); err != nil ||
			fmt.Sprint(got) != fmt.Sprint([]Equal{{Field: "name", Value: "Ab'c", Prefix: true}, {Field: "code", Value: "x"}, {Field: "name2", Value: "y"}}) {
			t.Errorf("a prefix and two equal conditions gave %v, %v", got, err)
		}
		// List refuses a prefix condition that ParseSearch would not give: an empty text, a value that is not a text,
		// a pii field and a column of another declared type.
		charges := chargeEntity(t)
		qc := mustListQuery(t, "list-charges", charges, "view")
		for name, where := range map[string][]Equal{
			"an empty text": {{Field: "id", Value: "", Prefix: true}},
			"a number":      {{Field: "amount", Value: int64(4), Prefix: true}},
			"an int column": {{Field: "amount", Value: "4", Prefix: true}},
			"a pii field":   {{Field: "card_last4", Value: "4", Prefix: true}},
			"a NUL":         {{Field: "id", Value: "a\x00", Prefix: true}},
		} {
			_, err := Run(context.Background(), rt, qc, bound(t, "t1", "user:u-7", qc.Name()), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Charge], error) {
					repo, err := Repo(h, charges)
					if err != nil {
						return ListResult[Charge]{}, err
					}
					return repo.List(ctx, ListRequest{Where: where})
				})
			if !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s: the list gave %v, want ErrBadRequest", name, err)
			}
		}
		// A text column of an entity that declares no types is refused too: the runtime takes a prefix condition only on
		// a column that Spec.Types declares text (security review sec-73, L1), and that Spec.Prefixed names, as only
		// such a column has the lower-case copy (sec-73, M2).
		untyped := reservationEntity(t)
		qu := mustQuery(t, "untyped", untyped)
		unprefixed := typedReservationsWith(t, nil)
		qn := mustQuery(t, "unprefixed", unprefixed)
		for _, c := range []struct {
			entity *Entity[Reservation]
			query  *Query
			typed  bool
		}{{untyped, qu, false}, {unprefixed, qn, false}, {vendors, q, true}} {
			entity, query, typed := c.entity, c.query, c.typed
			tx, err := tenant.Begin(context.Background(), e.db, tn, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			h, err := bind(context.Background(), rt, tx, tn, p, query, noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, entity)
			if err != nil {
				t.Fatal(err)
			}
			_, err = repo.List(context.Background(), ListRequest{Where: []Equal{{Field: "sku", Value: "smi", Prefix: true}}})
			_ = tx.Rollback()
			if typed != (err == nil) || (!typed && !errors.Is(err, ErrBadRequest)) {
				t.Errorf("a prefix condition on sku of an entity with declared types %v gave %v", typed, err)
			}
		}

		// The cursor of a prefix search is refused for the equal search of the same text, and the other way round.
		cursorOf := func(where []Equal) (Cursor, error) {
			tx, err := tenant.Begin(context.Background(), e.db, tn, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, vendors)
			if err != nil {
				t.Fatal(err)
			}
			page, err := repo.List(context.Background(), ListRequest{Limit: 1, Where: where})
			return page.Next, err
		}
		prefix := []Equal{{Field: "sku", Value: "smi", Prefix: true}}
		equal := []Equal{{Field: "sku", Value: "smi"}}
		first, err := cursorOf(prefix)
		if err != nil || !first.started {
			t.Fatalf("the first page of the prefix search gave %v", err)
		}
		if _, err := cursorOfAfter(t, e, rt, q, vendors, first, equal); !errors.Is(err, ErrBadCursor) {
			t.Errorf("the cursor of the prefix search for the equal search gave %v, want ErrBadCursor", err)
		}
		if _, err := cursorOfAfter(t, e, rt, q, vendors, first, prefix); err != nil {
			t.Errorf("the cursor of the prefix search for itself gave %v", err)
		}
		if filterDigest(prefix) == filterDigest(equal) {
			t.Error("the digest of a prefix filter is the digest of the equal filter of its text")
		}
	})
}

// unicodeNames are the skus of t1 with characters of several bytes, whose lower case the database's case mapping
// gives, and with the code points at the edges of the bounds of a prefix range (ST-SUP-RP11-LC25).
var unicodeNames = []string{"İstanbul", "istanbul", "ISTANBUL", "ıslak", "Straße", "STRASSE", "strasse", "ẞig", "日本", "日本語テキスト",
	"Ünïcode", "Äpfel", "äpfel", "smi", "sm", "a\U0010FFFF", "a\U0010FFFFb", "a\U0010FFFF\U0010FFFF", "\U0010FFFF", "\U0010FFFFz",
	"\uD7FF", "\uD7FFx", "\uE000", "\uE000x", "b"}

// typedReservations is reservationEntity with the declared type of each column, text, as the query generator gives
// every entity (security review sec-73, L1), and the prefix index of sku.
func typedReservations(t *testing.T) *Entity[Reservation] {
	t.Helper()
	return typedReservationsWith(t, []string{"sku"})
}

// typedReservationsWith is typedReservations with the prefix indexes of the columns prefixed.
func typedReservationsWith(t *testing.T, prefixed []string) *Entity[Reservation] {
	t.Helper()
	e, err := NewEntity(Spec{Name: "reservation", Schema: "app", Table: "reservations", Key: "id", Columns: []string{"id", "sku"},
		Types: map[string]ColumnType{"id": ColumnText, "sku": ColumnText}, Prefixed: prefixed},
		func(r Row) (Reservation, error) {
			id, err := r.Text("id")
			if err != nil {
				return Reservation{}, err
			}
			sku, err := r.Text("sku")
			return Reservation{ID: id, SKU: sku}, err
		})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// cursorOfAfter lists one page of vendors in t1 after the cursor with the filter where.
func cursorOfAfter(t *testing.T, e *env, rt *Runtime, q *Query, vendors *Entity[Reservation], after Cursor, where []Equal) (ListResult[Reservation], error) {
	t.Helper()
	tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
	tx, err := tenant.Begin(context.Background(), e.db, tn, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
	if err != nil {
		t.Fatal(err)
	}
	repo, err := Repo(h, vendors)
	if err != nil {
		t.Fatal(err)
	}
	return repo.List(context.Background(), ListRequest{Limit: 1, After: after, Where: where})
}
