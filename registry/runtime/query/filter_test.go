package query

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestListFilter(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T01 A list keeps the rows whose declared fields equal the filter, with bound values and a cursor of that filter", func(t *testing.T) {
		e := newEnv(t)
		// Each order whose key ends in 3 is denied: the filtered list keeps only allowed rows.
		denied := func(r authz.EvaluationRequest) bool { return !strings.HasSuffix(keyOf(r.Resource), "3") }
		rt := e.servedRuntime(t, &fakeDecision{decide: denied})
		var want []string
		for i := range 250 {
			id := fmt.Sprintf("o-%03d", (i*37)%250)
			total := int64(i % 9)
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, total)
			if total == 4 && !strings.HasSuffix(id, "3") {
				want = append(want, id)
			}
		}
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t2', 'o-900', 4)")
		slices.Sort(want)
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		// list runs one page of the list of entity with the request.
		list := func(entity *Entity[Order], q *Query, request ListRequest) (ListResult[Order], error) {
			return Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
					repo, err := Repo(h, entity)
					if err != nil {
						return ListResult[Order]{}, err
					}
					return repo.List(ctx, request)
				})
		}
		// all pages through the list with the filter and the order, through the text of each cursor.
		all := func(entity *Entity[Order], q *Query, where []Equal, order []OrderBy) []string {
			var got []string
			text := ""
			for pages := 0; ; pages++ {
				after, err := rt.ParseCursor(q, tn, p, text)
				if err != nil {
					t.Fatalf("page %d: the cursor does not parse: %v", pages, err)
				}
				page, err := list(entity, q, ListRequest{Limit: 3, After: after, Where: where, Order: order})
				if err != nil {
					t.Fatal(err)
				}
				for _, item := range page.Items {
					if item.Value().Total != 4 {
						t.Fatalf("the filtered list gave the order %s with total %d", item.ID(), item.Value().Total)
					}
					got = append(got, item.ID())
				}
				if !page.More {
					return got
				}
				if text, err = rt.CursorText(q, tn, p, page.Next); err != nil {
					t.Fatal(err)
				}
				if pages > 200 {
					t.Fatal("the list does not end")
				}
			}
		}
		orders := orderEntity(t, false)
		q := mustListQuery(t, "list-orders", orders, "view")
		if got := all(orders, q, []Equal{{Field: "total", Value: int64(4)}}, nil); !slices.Equal(got, want) {
			t.Errorf("the filtered list in key order gave %v, want %v", got, want)
		}
		ordered := all(orders, q, []Equal{{Field: "total", Value: 4}}, []OrderBy{{Field: "id", Descending: true}})
		if !slices.Equal(ordered, reversed(want)) {
			t.Errorf("the filtered list in order gave %v, want %v", ordered, reversed(want))
		}
		// An entity whose list uses the resource search pages the table when the provider has no search.
		searched := orderEntity(t, true)
		qs := mustListQuery(t, "list-searched-orders", searched, "view")
		if got := all(searched, qs, []Equal{{Field: "total", Value: int64(4)}}, nil); !slices.Equal(got, want) {
			t.Errorf("the filtered list of a searched entity gave %v, want %v", got, want)
		}

		// A value is a parameter: text that would be SQL matches no row and changes nothing.
		page, err := list(orders, q, ListRequest{Where: []Equal{{Field: "id", Value: "o-001' OR '1'='1"}}})
		if err != nil || len(page.Items) != 0 {
			t.Errorf("a filter value with SQL text gave %d rows and %v, want none", len(page.Items), err)
		}

		// A cursor holds its filter: a cursor of one filter, or of none, is refused for another.
		first, err := list(orders, q, ListRequest{Limit: 2, Where: []Equal{{Field: "total", Value: int64(4)}}})
		if err != nil || !first.More {
			t.Fatalf("the first filtered page gave more %v and %v", first.More, err)
		}
		text, err := rt.CursorText(q, tn, p, first.Next)
		if err != nil {
			t.Fatal(err)
		}
		after, err := rt.ParseCursor(q, tn, p, text)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := list(orders, q, ListRequest{Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		for name, request := range map[string]ListRequest{
			"another value":    {After: after, Where: []Equal{{Field: "total", Value: int64(5)}}},
			"another type":     {After: after, Where: []Equal{{Field: "total", Value: "4"}}},
			"no filter":        {After: after},
			"a cursor of none": {After: plain.Next, Where: []Equal{{Field: "total", Value: int64(4)}}},
		} {
			if _, err := list(orders, q, request); !errors.Is(err, ErrBadCursor) {
				t.Errorf("%s: the list gave %v, want ErrBadCursor", name, err)
			}
		}

		// The filter names declared fields only, each once, at most MaxFilter, with a value of a plain type.
		var many []Equal
		for i := range MaxFilter + 1 {
			many = append(many, Equal{Field: fmt.Sprintf("f%d", i), Value: 1})
		}
		for name, where := range map[string][]Equal{
			"an undeclared field": {{Field: "note", Value: "x"}},
			"the tenant column":   {{Field: TenantColumn, Value: "t2"}},
			"a field twice":       {{Field: "total", Value: 4}, {Field: "total", Value: 5}},
			"a value of bytes":    {{Field: "total", Value: []byte("4")}},
			"a nil value":         {{Field: "total", Value: nil}},
			"too many":            many,
		} {
			if _, err := list(orders, q, ListRequest{Where: where}); !errors.Is(err, ErrBadRequest) || strings.Contains(fmt.Sprint(err), "o-0") {
				t.Errorf("%s: the list gave %v, want ErrBadRequest with no row", name, err)
			}
		}
	})
}

// reversed gives a copy of s in the other order.
func reversed(s []string) []string {
	r := slices.Clone(s)
	slices.Reverse(r)
	return r
}

func TestParseSearch(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T02 A list search is read into equality conditions of declared fields only", func(t *testing.T) {
		fields := map[string]FieldKind{"name": KindText, "qty": KindInt64, "small": KindInt32, "weight": KindFloat, "done": KindBool}
		for text, want := range map[string][]Equal{
			"":             nil,
			"name = 'a b'": {{Field: "name", Value: "a b"}},
			"name='it''s'": {{Field: "name", Value: "it's"}},
			"qty = 3 AND done = true and weight = 2.5": {{Field: "qty", Value: int64(3)}, {Field: "done", Value: true}, {Field: "weight", Value: 2.5}},
			"  name = 'x'  ":            {{Field: "name", Value: "x"}},
			"name = 'x'' OR ''1''=''1'": {{Field: "name", Value: "x' OR '1'='1"}},
		} {
			got, err := ParseSearch(text, fields, MaxFilter)
			if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("ParseSearch(%q) = %v, %v; want %v", text, got, err, want)
			}
		}
		many := strings.Repeat("qty = 1 and ", MaxFilter) + "name = 'x'"
		for _, text := range []string{
			"secret = 'x'", "name = 'x' and name = 'y'", "name = 'x' or qty = 1", "name != 'x'", "name = x",
			"qty = 'x'", "qty = 1.5", "done = yes", "name = 'open", "name = 'x' and", "(name = 'x')",
			"name = 'x'; DROP TABLE t", strings.Repeat("a", MaxSearch+1), "name = '\xff'", many,
			"small = 2147483648", "qty = 9223372036854775808", "name = 'a\x00b'",
		} {
			if got, err := ParseSearch(text, fields, MaxFilter); !errors.Is(err, ErrBadRequest) || got != nil || strings.Contains(err.Error(), "DROP") {
				t.Errorf("ParseSearch(%.40q) = %v, %v; want a refusal that holds no part of the text", text, got, err)
			}
		}
		// The room of a list with a scope and implicit fields is smaller.
		if _, err := ParseSearch("name = 'x' and qty = 1", fields, 1); !errors.Is(err, ErrBadRequest) {
			t.Errorf("two conditions with room for one gave %v, want ErrBadRequest", err)
		}
		if got, err := ParseSearch("name = 'x'", fields, 1); err != nil || len(got) != 1 {
			t.Errorf("one condition with room for one gave %v, %v", got, err)
		}
	})
}

func TestListFilterCost(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T03 A list call decides as often whether rows it may not see match or not, a sensitive field neither filters nor orders, and each statement has a time limit", func(t *testing.T) {
		e := newEnv(t)
		// Every order of total 7 is denied, and no order has total 8.
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return !strings.HasSuffix(keyOf(r.Resource), "-7") }}
		rt := e.servedRuntime(t, port)
		for i := range 20 {
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", fmt.Sprintf("o-%02d-%d", i, 7), 7)
		}
		orders := orderEntity(t, false)
		q := mustListQuery(t, "list-orders", orders, "view")
		batchesOf := func(where []Equal) int {
			before := len(port.batches)
			page, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
					repo, err := Repo(h, orders)
					if err != nil {
						return ListResult[Order]{}, err
					}
					return repo.List(ctx, ListRequest{Limit: 5, Where: where})
				})
			if err != nil || len(page.Items) != 0 {
				t.Fatalf("the list of %v gave %d rows and %v, want none", where, len(page.Items), err)
			}
			port.mu.Lock()
			defer port.mu.Unlock()
			return len(port.batches) - before
		}
		hidden, none := batchesOf([]Equal{{Field: "total", Value: int64(7)}}), batchesOf([]Equal{{Field: "total", Value: int64(8)}})
		if hidden != 1 || none != 1 {
			t.Errorf("a call whose filter matches only rows that the caller may not see made %d batch decisions, and one that matches no row %d; want 1 and 1", hidden, none)
		}

		// A pii field neither filters nor orders a list: a match would tell its value.
		charges := chargeEntity(t)
		qc := mustListQuery(t, "list-charges", charges, "view")
		for name, request := range map[string]ListRequest{
			"a filter on pii": {Where: []Equal{{Field: "card_last4", Value: "4242"}}},
			"an order on pii": {Order: []OrderBy{{Field: "card_last4"}}},
		} {
			_, err := Run(context.Background(), rt, qc, bound(t, "t1", "user:u-7", qc.Name()), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Charge], error) {
					repo, err := Repo(h, charges)
					if err != nil {
						return ListResult[Charge]{}, err
					}
					return repo.List(ctx, request)
				})
			if !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s gave %v, want ErrBadRequest", name, err)
			}
		}

		// Each statement of the query's transaction ends within the time limit.
		var limit string
		_, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
			func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (struct{}, error) {
				return struct{}{}, h.core.tx.QueryRowContext(ctx, "SHOW statement_timeout").Scan(&limit)
			})
		if err != nil || limit != "5s" {
			t.Errorf("the statement time limit of a query is %q (%v), want 5s", limit, err)
		}
	})
}

func TestSmallListSearch(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T05 A filtered list of an entity of small expected cardinality never pages the table, so its work does not tell whether hidden rows match", func(t *testing.T) {
		e := newEnv(t)
		// The principal may see the orders o-00 to o-09; o-10 to o-29 are hidden. Allowed rows of total 4 are the even
		// ones; each hidden row has total 7.
		var allowed, want []string
		for i := range 30 {
			id, total := fmt.Sprintf("o-%02d", i), int64(7)
			if i < 10 {
				allowed = append(allowed, id)
				total = int64(4 + i%2)
				if i%2 == 0 {
					want = append(want, id)
				}
			}
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, total)
		}
		// The search gives the allowed orders, in pages of the requested limit.
		port := &fakeDecision{decide: func(authz.EvaluationRequest) bool { return false }, search: func(r authz.SearchRequest) authz.SearchResult {
			from := 0
			if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
				fmt.Sscan(cursor, &from)
			}
			to := min(from+r.Page.Limit, len(allowed))
			var result authz.SearchResult
			for _, id := range allowed[from:to] {
				result.Resources = append(result.Resources, resourceIn(t, "t1", "order", id))
			}
			if to < len(allowed) {
				result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
			}
			return result
		}}
		rt := e.servedRuntime(t, port)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		// pages lists through every page with the filter on one traced transaction, and gives the IDs, the statements
		// that read the table and the number of searches.
		pages := func(where []Equal) (ids []string, reads []statement, searches int) {
			rec := &statements{}
			tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, searched)
			if err != nil {
				t.Fatal(err)
			}
			port.mu.Lock()
			asked := len(port.asked)
			port.mu.Unlock()
			after := Cursor{}
			for range 20 {
				page, err := repo.List(context.Background(), ListRequest{Limit: 3, After: after, Where: where})
				if err != nil {
					t.Fatal(err)
				}
				for _, item := range page.Items {
					ids = append(ids, item.ID())
				}
				if !page.More {
					break
				}
				after = page.Next
			}
			for _, s := range rec.all() {
				if strings.Contains(s.sql, "app.orders") {
					reads = append(reads, s)
				}
			}
			port.mu.Lock()
			defer port.mu.Unlock()
			return ids, reads, len(port.asked) - asked
		}
		got, reads, searches := pages([]Equal{{Field: "total", Value: int64(4)}})
		if !slices.Equal(got, want) {
			t.Errorf("the filtered list gave %v, want %v", got, want)
		}
		for _, s := range reads {
			if !strings.Contains(s.sql, "= ANY(") {
				t.Errorf("the filtered list of a small entity paged the table: %s", s.sql)
			}
		}
		port.mu.Lock()
		batches := len(port.batches)
		port.mu.Unlock()
		if batches != 0 || searches == 0 {
			t.Errorf("the filtered list made %d batch decisions and %d searches, want none and at least one", batches, searches)
		}
		// The work of a filter that only hidden rows match is the work of a filter that no row matches.
		hiddenIDs, hiddenReads, hiddenSearches := pages([]Equal{{Field: "total", Value: int64(7)}})
		noneIDs, noneReads, noneSearches := pages([]Equal{{Field: "total", Value: int64(8)}})
		if len(hiddenIDs) != 0 || len(noneIDs) != 0 || len(hiddenReads) != len(noneReads) || hiddenSearches != noneSearches {
			t.Errorf("a filter that only hidden rows match gave %v in %d reads and %d searches, one that no row matches %v in %d reads and %d searches; want none in the same work",
				hiddenIDs, len(hiddenReads), hiddenSearches, noneIDs, len(noneReads), noneSearches)
		}
	})
}

func TestSmallListOnce(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T15 A list with no order of an entity of small expected cardinality gives each row once in the order of the key, also with a filter over the text of its cursor", func(t *testing.T) {
		spice := startSpiceDB(t)
		e := newEnv(t)
		user, folder := authz.Subject{Type: "user", ID: "u-7"}, authz.Resource{Type: "folder", ID: "f-1"}
		tuples := []authz.Tuple{{Resource: folder, Relation: "viewer", Subject: user}}
		var all, even []string
		for i := range 12 {
			id := fmt.Sprintf("o-%02d", i)
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, i%2)
			if i%4 == 3 {
				continue // This order is hidden.
			}
			// The principal reaches each order itself, and some through the folder too, so the search gives those twice.
			tuples = append(tuples, authz.Tuple{Resource: resourceIn(t, "t1", "order", id), Relation: "viewer", Subject: user})
			if i%3 != 1 {
				tuples = append(tuples, authz.Tuple{Resource: resourceIn(t, "t1", "order", id), Relation: "folder", Subject: authz.Subject{Type: "folder", ID: "f-1"}})
			}
			all = append(all, id)
			if i%2 == 0 {
				even = append(even, id)
			}
		}
		if _, err := spice.provider.Touch(context.Background(), tuples, nil); err != nil {
			t.Fatal(err)
		}
		found, err := spice.provider.Search(context.Background(), authz.SearchRequest{Subject: user, Action: authz.Action{Name: "view"}, ResourceType: "order",
			Consistency: authz.Fresh(), Page: authz.Page{Limit: 100}})
		if err != nil || len(found.Resources) <= len(all) {
			t.Fatalf("the search gives %d results for %d orders (%v), so the case proves nothing", len(found.Resources), len(all), err)
		}
		rt := e.servedRuntime(t, spice.provider)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		for _, c := range []struct {
			name  string
			where []Equal
			want  []string
		}{
			{"no filter", nil, all},
			{"a filter", []Equal{{Field: "total", Value: int64(0)}}, even},
		} {
			for _, limits := range [][]int{{1}, {2}, {3}, {100}, {4, 1, 2}} {
				var got []string
				text := ""
				for n := 0; n == 0 || text != ""; n++ {
					if n > 20 {
						t.Fatalf("%s, limits %v: the list does not end", c.name, limits)
					}
					after, err := rt.ParseCursor(q, tn, p, text)
					if err != nil {
						t.Fatal(err)
					}
					limit := limits[min(n, len(limits)-1)]
					page, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
						func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
							repo, err := Repo(h, searched)
							if err != nil {
								return ListResult[Order]{}, err
							}
							return repo.List(ctx, ListRequest{Limit: limit, After: after, Where: c.where})
						})
					if err != nil {
						t.Fatalf("%s, limits %v: page %d: %v", c.name, limits, n+1, err)
					}
					for _, item := range page.Items {
						got = append(got, item.ID())
					}
					if text = ""; page.More {
						if len(page.Items) != limit {
							t.Errorf("%s, limits %v: page %d holds %d orders before the end, want %d", c.name, limits, n+1, len(page.Items), limit)
						}
						if text, err = rt.CursorText(q, tn, p, page.Next); err != nil {
							t.Fatal(err)
						}
					}
				}
				if !slices.Equal(got, c.want) {
					t.Errorf("%s, limits %v: the pages give %v, want %v", c.name, limits, got, c.want)
				}
			}
		}
	})
	t.Run("ST-SUP-RP11-LC20-T16 The bound of the searched keys counts each key once, and holds for a list with no order too", func(t *testing.T) {
		e := newEnv(t)
		keys := MaxSearchKeys
		// The search gives each key two times, one time in each half.
		port := &fakeDecision{decide: func(authz.EvaluationRequest) bool { return true }, search: func(r authz.SearchRequest) authz.SearchResult {
			from := 0
			if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
				fmt.Sscan(cursor, &from)
			}
			to := min(from+r.Page.Limit, 2*keys)
			var result authz.SearchResult
			for i := from; i < to; i++ {
				result.Resources = append(result.Resources, resourceIn(t, "t1", "order", fmt.Sprintf("k-%05d", i%keys)))
			}
			if to < 2*keys {
				result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
			}
			return result
		}}
		rt := e.servedRuntime(t, port)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		for _, order := range [][]OrderBy{nil, {{Field: "total"}}} {
			for _, c := range []struct {
				keys    int
				refused bool
			}{{MaxSearchKeys, false}, {MaxSearchKeys + 1, true}} {
				keys = c.keys
				_, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
					func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
						repo, err := Repo(h, searched)
						if err != nil {
							return ListResult[Order]{}, err
						}
						return repo.List(ctx, ListRequest{Order: order})
					})
				if errors.Is(err, ErrTooManyKeys) != c.refused || (err != nil && !c.refused) {
					t.Errorf("a list in the order %v with %d keys, each given twice, gave %v; want it refused: %t", order, c.keys, err, c.refused)
				}
			}
		}
	})
}

func TestSmallListForeign(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T17 A list whose search mostly gives rows of other tenants pages the table, and may change between the two ways at each page", func(t *testing.T) {
		e := newEnv(t)
		var visible []string
		total := map[string]int{}
		for i := range 30 {
			id := fmt.Sprintf("o-%02d", i)
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, i%2)
			if total[id] = i % 2; i%3 == 1 {
				visible = append(visible, id)
			}
		}
		allowed := map[string]bool{}
		for _, id := range visible {
			allowed[resourceIn(t, "t1", "order", id).ID] = true
		}
		// The search gives some visible orders, then foreign results of another tenant, then the other visible orders.
		before, foreign := 0, 0
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return allowed[r.Resource.ID] }, search: func(r authz.SearchRequest) authz.SearchResult {
			from := 0
			if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
				fmt.Sscan(cursor, &from)
			}
			to := min(from+r.Page.Limit, len(visible)+foreign)
			var result authz.SearchResult
			for i := from; i < to; i++ {
				switch {
				case i < before:
					result.Resources = append(result.Resources, resourceIn(t, "t1", "order", visible[i]))
				case i < before+foreign:
					result.Resources = append(result.Resources, resourceIn(t, "t2", "order", fmt.Sprintf("f-%05d", i)))
				default:
					result.Resources = append(result.Resources, resourceIn(t, "t1", "order", visible[i-foreign]))
				}
			}
			if to < len(visible)+foreign {
				result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
			}
			return result
		}}
		reader := sdkmetric.NewManualReader()
		az, err := authz.New(authz.Config{Provider: port, DB: e.db, Schema: "authz", Outbox: e.queue})
		if err != nil {
			t.Fatal(err)
		}
		rt, err := New(Config{DB: e.db, AuditDB: e.auditDB, Audit: e.writer, AuditSettings: audit.Settings{Level: audit.LevelChange},
			Authz: az, Service: "shop", Meter: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))})
		if err != nil {
			t.Fatal(err)
		}
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		abandoned := func() (count int64) {
			var data metricdata.ResourceMetrics
			if err := reader.Collect(context.Background(), &data); err != nil {
				t.Fatal(err)
			}
			for _, scope := range data.ScopeMetrics {
				for _, m := range scope.Metrics {
					if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "query.list.search_abandoned" {
						for _, point := range sum.DataPoints {
							count += point.Value
							if entity, _ := point.Attributes.Value("entity"); point.Attributes.Len() != 1 || entity.AsString() != "order" {
								t.Errorf("a data point has the attributes %v, want the entity order only", point.Attributes.ToSlice())
							}
						}
					}
				}
			}
			return count
		}
		for _, c := range []struct {
			name string
			// before is the number of visible orders before the foreign results, and foreign their number at each page
			// of the list in turn.
			before  int
			foreign []int
		}{
			{"below the bound", 5, []int{MaxForeignResults - 1}},
			{"no own row before the bound", 0, []int{MaxForeignResults}},
			{"some own rows before the bound", 5, []int{MaxForeignResults + MaxLimit}},
			{"far over the bound", 5, []int{6 * MaxForeignResults}},
			{"a change to the table and back", 5, []int{0, MaxForeignResults + MaxLimit}},
			{"a change to the search and back", 5, []int{MaxForeignResults + MaxLimit, 0}},
		} {
			before = c.before
			for _, order := range [][]OrderBy{nil, {{Field: "total", Descending: true}}} {
				for _, where := range [][]Equal{nil, {{Field: "total", Value: int64(1)}}} {
					for _, limit := range []int{3, 100} {
						name := fmt.Sprintf("%s, order %v, filter %v, limit %d", c.name, order, where, limit)
						var want, got []string
						for _, id := range visible {
							if where == nil || total[id] == 1 {
								want = append(want, id)
							}
						}
						if order != nil {
							slices.SortStableFunc(want, func(a, b string) int { return total[b] - total[a] })
						}
						counted, over := abandoned(), int64(0)
						var after Cursor
						for n := 0; ; n++ {
							if n > 20 {
								t.Fatalf("%s: the list does not end", name)
							}
							if foreign = c.foreign[n%len(c.foreign)]; foreign >= MaxForeignResults {
								over++
							}
							page, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
								func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
									repo, err := Repo(h, searched)
									if err != nil {
										return ListResult[Order]{}, err
									}
									return repo.List(ctx, ListRequest{Limit: limit, After: after, Order: order, Where: where})
								})
							if err != nil {
								t.Fatalf("%s: page %d: %v", name, n+1, err)
							}
							for _, item := range page.Items {
								got = append(got, item.ID())
							}
							if !page.More {
								break
							}
							after = page.Next
						}
						if !slices.Equal(got, want) {
							t.Errorf("%s: the pages hold %v, want %v", name, got, want)
						}
						if n := abandoned() - counted; n != over {
							t.Errorf("%s: the metric counts %d lists, want %d", name, n, over)
						}
					}
				}
			}
		}
	})
}

func TestSmallListOrder(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T06 An ordered list of an entity of small expected cardinality reads only the searched keys, and more keys than the bound fail closed", func(t *testing.T) {
		e := newEnv(t)
		// The principal may see o-10 to o-14; hidden rows sort before and after them, by key and by total.
		var allowed []string
		for i := range 25 {
			id := fmt.Sprintf("o-%02d", i)
			if i >= 10 && i < 15 {
				allowed = append(allowed, id)
			}
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, int64(i%3))
		}
		var keys []string
		port := &fakeDecision{decide: func(authz.EvaluationRequest) bool { return true }, search: func(r authz.SearchRequest) authz.SearchResult {
			from := 0
			if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
				fmt.Sscan(cursor, &from)
			}
			to := min(from+r.Page.Limit, len(keys))
			var result authz.SearchResult
			for _, id := range keys[from:to] {
				result.Resources = append(result.Resources, resourceIn(t, "t1", "order", id))
			}
			if to < len(keys) {
				result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
			}
			return result
		}}
		rt := e.servedRuntime(t, port)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		list := func(request ListRequest) (ListResult[Order], []statement, error) {
			rec := &statements{}
			tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, searched)
			if err != nil {
				t.Fatal(err)
			}
			page, err := repo.List(context.Background(), request)
			return page, rec.all(), err
		}
		// Every decision allows, so only the searched keys keep the hidden rows out.
		keys = allowed
		var got []string
		after := Cursor{}
		for range 10 {
			page, seen, err := list(ListRequest{Limit: 2, After: after, Order: []OrderBy{{Field: "total", Descending: true}}, Where: []Equal{{Field: "total", Value: int64(1)}}})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range seen {
				if strings.Contains(s.sql, "app.orders") && !strings.Contains(s.sql, "= ANY(") {
					t.Errorf("the ordered list of a small entity paged the table: %s", s.sql)
				}
			}
			for _, item := range page.Items {
				got = append(got, item.ID())
			}
			if !page.More {
				break
			}
			after = page.Next
		}
		if want := []string{"o-10", "o-13"}; !slices.Equal(got, want) {
			t.Errorf("the ordered list of total 1 gave %v, want the visible %v", got, want)
		}
		// One key over the bound fails closed, with an error that names the entity and the bound.
		keys = make([]string, MaxSearchKeys+1)
		for i := range keys {
			keys[i] = fmt.Sprintf("k-%05d", i)
		}
		_, seen, err := list(ListRequest{Order: []OrderBy{{Field: "total"}}})
		if !errors.Is(err, ErrTooManyKeys) || !strings.Contains(err.Error(), "entity order") || !strings.Contains(err.Error(), strconv.Itoa(MaxSearchKeys)) {
			t.Errorf("an ordered list with %d searched keys gave %v, want ErrTooManyKeys that names the entity and the bound", len(keys), err)
		}
		for _, s := range seen {
			if strings.Contains(s.sql, "app.orders") {
				t.Errorf("the refused list read the table: %s", s.sql)
			}
		}
		// The bound itself is taken.
		keys = keys[:MaxSearchKeys]
		if _, _, err := list(ListRequest{Order: []OrderBy{{Field: "total"}}}); err != nil {
			t.Errorf("an ordered list with %d searched keys gave %v, want it taken", len(keys), err)
		}
	})
}

func TestSearchedListOnce(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T11 An ordered list of searched keys reads the rows of the keys once in the call, over several chunks", func(t *testing.T) {
		e := newEnv(t)
		var keys []string
		for i := range 3 * MinChunk {
			id := fmt.Sprintf("o-%03d", i)
			keys = append(keys, id)
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, int64(i))
		}
		// Only the last rows of the order are allowed, so the call reads chunk after chunk.
		allowed := map[string]bool{}
		for i := 290; i < 300; i++ {
			allowed[resourceIn(t, "t1", "order", fmt.Sprintf("o-%03d", i)).ID] = true
		}
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return allowed[r.Resource.ID] },
			search: func(r authz.SearchRequest) authz.SearchResult {
				from := 0
				if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
					fmt.Sscan(cursor, &from)
				}
				to := min(from+r.Page.Limit, len(keys))
				var result authz.SearchResult
				for _, id := range keys[from:to] {
					result.Resources = append(result.Resources, resourceIn(t, "t1", "order", id))
				}
				if to < len(keys) {
					result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
				}
				return result
			}}
		rt := e.servedRuntime(t, port)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
		if err != nil {
			t.Fatal(err)
		}
		repo, err := Repo(h, searched)
		if err != nil {
			t.Fatal(err)
		}
		page, err := repo.List(context.Background(), ListRequest{Limit: 5, Order: []OrderBy{{Field: "total"}}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, item := range page.Items {
			got = append(got, item.ID())
		}
		if want := []string{"o-290", "o-291", "o-292", "o-293", "o-294"}; !slices.Equal(got, want) {
			t.Fatalf("the list gave %v, want %v", got, want)
		}
		reads, fetches, closes := 0, 0, 0
		for _, s := range rec.all() {
			switch {
			case strings.Contains(s.sql, "WITH v AS MATERIALIZED"):
				reads++
			case strings.HasPrefix(s.sql, "FETCH FORWARD"):
				fetches++
			case strings.HasPrefix(s.sql, "CLOSE "):
				closes++
			}
		}
		if reads != 1 || fetches < 3 || closes != 1 {
			t.Fatalf("the call read the rows of the keys %d times over %d fetches with %d closes, want once over at least 3 fetches and one close", reads, fetches, closes)
		}
		// The cursor is closed, so a second list in the same transaction declares its own, and since the first is
		// closed it takes the same name: the statement text repeats from call to call.
		if _, err := repo.List(context.Background(), ListRequest{Limit: 5, Order: []OrderBy{{Field: "total"}}}); err != nil {
			t.Fatalf("a second list in the transaction: %v", err)
		}
		var names []string
		for _, s := range rec.all() {
			if name, ok := strings.CutPrefix(s.sql, "DECLARE "); ok {
				name, _, _ = strings.Cut(name, " ")
				names = append(names, name)
			}
		}
		if !slices.Equal(names, []string{"stego_searched_list_1", "stego_searched_list_1"}) {
			t.Fatalf("the two lists, one after the other, declared %v, want stego_searched_list_1 twice", names)
		}
	})
	t.Run("ST-SUP-RP11-LC20-T12 Two ordered lists of searched keys on one transaction, one inside the other, each read through a cursor of its own", func(t *testing.T) {
		e := newEnv(t)
		var keys []string
		for i := range 3 * MinChunk {
			id := fmt.Sprintf("o-%03d", i)
			keys = append(keys, id)
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, int64(i))
		}
		allowed := map[string]bool{}
		for i := 290; i < 300; i++ {
			allowed[resourceIn(t, "t1", "order", fmt.Sprintf("o-%03d", i)).ID] = true
		}
		// inner runs list B once, from inside a decision of list A, while the cursor of list A is open.
		var inner func() error
		innerErr, ran := error(nil), false
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool {
			if !ran && inner != nil {
				ran = true
				innerErr = inner()
			}
			return allowed[r.Resource.ID]
		},
			search: func(r authz.SearchRequest) authz.SearchResult {
				from := 0
				if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
					fmt.Sscan(cursor, &from)
				}
				to := min(from+r.Page.Limit, len(keys))
				var result authz.SearchResult
				for _, id := range keys[from:to] {
					result.Resources = append(result.Resources, resourceIn(t, "t1", "order", id))
				}
				if to < len(keys) {
					result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
				}
				return result
			}}
		rt := e.servedRuntime(t, port)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		repoOn := func() *Repository[Order] {
			t.Helper()
			h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, searched)
			if err != nil {
				t.Fatal(err)
			}
			return repo
		}
		outer, second := repoOn(), repoOn()
		order := ListRequest{Limit: 5, Order: []OrderBy{{Field: "total"}}}
		var innerIDs []string
		inner = func() error {
			page, err := second.List(context.Background(), order)
			for _, item := range page.Items {
				innerIDs = append(innerIDs, item.ID())
			}
			return err
		}
		page, err := outer.List(context.Background(), order)
		if err != nil {
			t.Fatalf("list A: %v", err)
		}
		if !ran || innerErr != nil {
			t.Fatalf("list B inside a decision of list A ran %v and failed: %v", ran, innerErr)
		}
		var outerIDs []string
		for _, item := range page.Items {
			outerIDs = append(outerIDs, item.ID())
		}
		want := []string{"o-290", "o-291", "o-292", "o-293", "o-294"}
		if !slices.Equal(outerIDs, want) || !slices.Equal(innerIDs, want) {
			t.Fatalf("list A gave %v and list B %v, want %v in both", outerIDs, innerIDs, want)
		}
		declared := map[string]bool{}
		for _, s := range rec.all() {
			if name, ok := strings.CutPrefix(s.sql, "DECLARE "); ok {
				name, _, _ = strings.Cut(name, " ")
				if declared[name] || !strings.HasPrefix(name, "stego_searched_list_") {
					t.Fatalf("a list declared the cursor %s, which another list declared or which is not a cursor of a list", name)
				}
				declared[name] = true
			}
		}
		if len(declared) != 2 || !declared["stego_searched_list_1"] || !declared["stego_searched_list_2"] {
			t.Fatalf("the two lists declared the cursors %v, want stego_searched_list_1 and _2", declared)
		}
	})
	t.Run("ST-SUP-RP11-LC20-T13 A list whose decision panics leaves no open cursor on its transaction", func(t *testing.T) {
		e := newEnv(t)
		var keys []string
		for i := range 3 * MinChunk {
			id := fmt.Sprintf("o-%03d", i)
			keys = append(keys, id)
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', $1, $2)", id, int64(i))
		}
		panics := true
		port := &fakeDecision{decide: func(authz.EvaluationRequest) bool {
			if panics {
				panic("the decision port fails")
			}
			return true
		},
			search: func(r authz.SearchRequest) authz.SearchResult {
				from := 0
				if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
					fmt.Sscan(cursor, &from)
				}
				to := min(from+r.Page.Limit, len(keys))
				var result authz.SearchResult
				for _, id := range keys[from:to] {
					result.Resources = append(result.Resources, resourceIn(t, "t1", "order", id))
				}
				if to < len(keys) {
					result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
				}
				return result
			}}
		rt := e.servedRuntime(t, port)
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
		if err != nil {
			t.Fatal(err)
		}
		repo, err := Repo(h, searched)
		if err != nil {
			t.Fatal(err)
		}
		order := ListRequest{Limit: 5, Order: []OrderBy{{Field: "total"}}}
		recovered := func() (value any) {
			defer func() { value = recover() }()
			_, _ = repo.List(context.Background(), order)
			return nil
		}()
		if recovered == nil {
			t.Fatal("the decision did not panic through the list")
		}
		declared := false
		for _, s := range rec.all() {
			declared = declared || strings.HasPrefix(s.sql, "DECLARE ")
		}
		if !declared {
			t.Fatal("the list declared no cursor before its decision, so the test shows nothing")
		}
		var open int
		if err := tx.QueryRowContext(context.Background(), "SELECT count(*) FROM pg_cursors WHERE name LIKE 'stego_searched_list_%'").Scan(&open); err != nil {
			t.Fatal(err)
		}
		if open != 0 {
			t.Fatalf("after the panic the transaction holds %d open cursors, want none", open)
		}
		// pg_cursors also lists the portal of the count query itself, so only the cursors of a list are counted.
		// The number is free again: the next list on the transaction takes stego_searched_list_1.
		panics = false
		if _, err := repo.List(context.Background(), order); err != nil {
			t.Fatalf("a list after the panic: %v", err)
		}
		last := ""
		for _, s := range rec.all() {
			if name, ok := strings.CutPrefix(s.sql, "DECLARE "); ok {
				last, _, _ = strings.Cut(name, " ")
			}
		}
		if last != "stego_searched_list_1" {
			t.Fatalf("the list after the panic declared %s, want stego_searched_list_1", last)
		}
	})
}

func TestSmallListOrderWork(t *testing.T) {
	e := newEnv(t)
	// An index of the order field, which the planner walks when it may test the keys row by row.
	e.insert(t, "CREATE INDEX orders_total ON app.orders (tenant_id, total)")
	// Each case loads its two tenants alone and drops the rows of the case before, so only one large set of rows is
	// in the table at a time; the counts are the smallest at which the planner walks the index of total for the
	// statement that tests the keys row by row.
	const shown, hidden = 2000, 40000
	load := func(t *testing.T, statements ...string) {
		t.Helper()
		e.insert(t, "TRUNCATE app.orders")
		for _, statement := range statements {
			e.insert(t, statement)
		}
		e.insert(t, "VACUUM ANALYZE app.orders")
	}
	visibleRows := func(total, tenants string) string {
		return fmt.Sprintf("INSERT INTO app.orders (tenant_id, id, total) SELECT t, 'v-' || lpad(g::text, 5, '0'), %s FROM generate_series(0, %d) g, (VALUES %s) AS x(t)", total, shown-1, tenants)
	}
	hiddenRows := func(tenant, total string) string {
		return fmt.Sprintf("INSERT INTO app.orders (tenant_id, id, total) SELECT '%s', 'h-' || g, %s FROM generate_series(1, %d) g", tenant, total, hidden)
	}
	// The caller sees the same orders in both tenants of a case.
	var visible []string
	for i := range shown {
		visible = append(visible, fmt.Sprintf("v-%05d", i))
	}
	// order: the hidden orders sort before the visible ones by total in t1, and after them in t2.
	order := []string{visibleRows("1000000 + g", "('t1'), ('t2')"), hiddenRows("t1", "g"), hiddenRows("t2", "2000000 + g")}
	// filtered: the visible orders all of total 7, in t3 with 4000 hidden orders of total 7 that match the filter and
	// the rest of total 8, and in t4 with hidden orders of total 8 only.
	filtered := []string{visibleRows("7", "('t3'), ('t4')"), hiddenRows("t3", "CASE WHEN g <= 4000 THEN 7 ELSE 8 END"), hiddenRows("t4", "8")}
	// page: the visible orders of total 77 in t5 and t6, whose keys are spread among the hidden keys, with 1000
	// hidden orders of total 77 in t5 and none in t6; total 77 is rare, so its index is selective enough for the
	// planner to walk it.
	page := []string{
		fmt.Sprintf("INSERT INTO app.orders (tenant_id, id, total) SELECT t, md5('v' || g), 77 FROM generate_series(0, %d) g, (VALUES ('t5'), ('t6')) AS x(t)", shown-1),
		fmt.Sprintf("INSERT INTO app.orders (tenant_id, id, total) SELECT 't5', md5('h' || g), CASE WHEN g <= 1000 THEN 77 ELSE 78 END FROM generate_series(1, %d) g", hidden),
		fmt.Sprintf("INSERT INTO app.orders (tenant_id, id, total) SELECT 't6', md5('h' || g), 78 FROM generate_series(1, %d) g", hidden),
	}
	// spread are the visible keys of t5 and t6, md5('v' || g), in the order of the key.
	var spread []string
	for i := range shown {
		sum := md5.Sum([]byte(fmt.Sprintf("v%d", i)))
		spread = append(spread, hex.EncodeToString(sum[:]))
	}
	slices.Sort(spread)
	var current string
	port := &fakeDecision{decide: func(authz.EvaluationRequest) bool { return true }, search: func(r authz.SearchRequest) authz.SearchResult {
		from := 0
		if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
			fmt.Sscan(cursor, &from)
		}
		keys := visible
		if current == "t5" || current == "t6" {
			keys = spread
		}
		to := min(from+r.Page.Limit, len(keys))
		var result authz.SearchResult
		for _, id := range keys[from:to] {
			result.Resources = append(result.Resources, resourceIn(t, current, "order", id))
		}
		if to < len(keys) {
			result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
		}
		return result
	}}
	rt := e.servedRuntime(t, port)
	searched := orderEntity(t, true)
	q := mustListQuery(t, "list-searched-orders", searched, "view")
	p := mustPrincipal(t, "user:u-7")
	var listBuffers func(t *testing.T, id string, request ListRequest) ([]string, int)
	// buffers lists the first page in the order of total as tenant id, and gives its IDs and the shared buffers
	// that the ordered statement of the list reads, from EXPLAIN (ANALYZE, BUFFERS) of the same statement.
	buffers := func(t *testing.T, id string, where []Equal) ([]string, int) {
		return listBuffers(t, id, ListRequest{Limit: 4, Order: []OrderBy{{Field: "total"}}, Where: where})
	}
	listBuffers = func(t *testing.T, id string, request ListRequest) ([]string, int) {
		current = id
		tn := mustTenant(t, id)
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
		if err != nil {
			t.Fatal(err)
		}
		repo, err := Repo(h, searched)
		if err != nil {
			t.Fatal(err)
		}
		page, err := repo.List(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, item := range page.Items {
			ids = append(ids, item.ID())
		}
		for _, s := range rec.all() {
			if !strings.Contains(s.sql, "app.orders") || !strings.Contains(s.sql, "ORDER BY") {
				continue
			}
			// An ordered list of searched keys reads its rows through a cursor, so the plan explained here is the
			// plan of that cursor: EXPLAIN takes the DECLARE itself, with the cursor's planner options.
			if len(request.Order) > 0 && !strings.HasPrefix(s.sql, "DECLARE ") {
				t.Fatalf("the ordered list read its rows with %q, not through the cursor of the list", s.sql)
			}
			var plan []struct {
				Plan struct {
					Hit  int `json:"Shared Hit Blocks"`
					Read int `json:"Shared Read Blocks"`
				} `json:"Plan"`
			}
			var text []byte
			if err := e.admin.QueryRowContext(context.Background(), "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+s.sql, s.args...).Scan(&text); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(text, &plan); err != nil || len(plan) != 1 {
				t.Fatalf("the plan %s: %v", text, err)
			}
			var nodes []map[string]any
			if err := json.Unmarshal(text, &nodes); err != nil || len(nodes) != 1 {
				t.Fatalf("the plan %s: %v", text, err)
			}
			lastRowsRead = rowsRead(nodes[0]["Plan"])
			return ids, plan[0].Plan.Hit + plan[0].Plan.Read
		}
		t.Fatal("the list ran no ordered statement")
		return nil, 0
	}
	t.Run("ST-SUP-RP11-LC20-T07 The work of an ordered list of an entity of small expected cardinality depends neither on where hidden rows sort nor on whether they match its filter", func(t *testing.T) {
		load(t, order...)
		beforeIDs, before := buffers(t, "t1", nil)
		beforeRows := lastRowsRead
		afterIDs, after := buffers(t, "t2", nil)
		afterRows := lastRowsRead
		want := []string{"v-00000", "v-00001", "v-00002", "v-00003"}
		if !slices.Equal(beforeIDs, want) || !slices.Equal(afterIDs, want) {
			t.Errorf("the first pages were %v and %v, want %v in both tenants", beforeIDs, afterIDs, want)
		}
		if before > 2*after+50 || beforeRows != afterRows {
			t.Errorf("the ordered list read %d buffers and %v rows of the table with hidden rows before the visible ones, and %d buffers and %v rows with them after; the work depends on where hidden rows sort", before, beforeRows, after, afterRows)
		}
		// A filter on an indexed field: hidden rows that match it cost no more than hidden rows that do not.
		load(t, filtered...)
		seven := []Equal{{Field: "total", Value: int64(7)}}
		matchIDs, match := buffers(t, "t3", seven)
		matchRows := lastRowsRead
		noneIDs, none := buffers(t, "t4", seven)
		noneRows := lastRowsRead
		if !slices.Equal(matchIDs, want) || !slices.Equal(noneIDs, want) {
			t.Errorf("the filtered first pages were %v and %v, want %v in both tenants", matchIDs, noneIDs, want)
		}
		if match > 2*none+50 || matchRows != noneRows {
			t.Errorf("the filtered ordered list read %d buffers and %v rows of the table with hidden rows that match the filter, and %d buffers and %v rows with hidden rows that do not; the work depends on hidden matches", match, matchRows, none, noneRows)
		}
	})
	t.Run("ST-SUP-RP11-LC20-T09 The work of a filtered list of an entity of small expected cardinality in the order of the key does not depend on whether hidden rows match its filter", func(t *testing.T) {
		// A full page of 1000 keys with the filter total = 77, which takes the keys of the search and reads their rows in the order of the key.
		load(t, page...)
		request := ListRequest{Limit: 1000, Where: []Equal{{Field: "total", Value: int64(77)}}}
		matchIDs, match := listBuffers(t, "t5", request)
		matchRows := lastRowsRead
		noneIDs, none := listBuffers(t, "t6", request)
		noneRows := lastRowsRead
		if len(matchIDs) != 1000 || !slices.Equal(matchIDs, noneIDs) {
			t.Errorf("the filtered pages gave %d and %d visible orders, want the same 1000 in both tenants", len(matchIDs), len(noneIDs))
		}
		if match > 2*none+50 || matchRows != noneRows {
			t.Errorf("the filtered list in the order of the key read %d buffers and %v rows of the table with hidden rows that match the filter, and %d buffers and %v rows with hidden rows that do not; the work depends on hidden matches", match, matchRows, none, noneRows)
		}
	})
}

// lastRowsRead is the number of rows of the table that the last plan of listBuffers read.
var lastRowsRead float64

// rowsRead sums, over the nodes of an EXPLAIN (ANALYZE, FORMAT JSON) plan that read the orders table, the rows that
// each gave in all its loops and the rows that its filter or recheck removed: every row of the table it read.
func rowsRead(node any) float64 {
	m, ok := node.(map[string]any)
	if !ok {
		return 0
	}
	total := 0.0
	if m["Relation Name"] == "orders" {
		number := func(name string) float64 { v, _ := m[name].(float64); return v }
		total += number("Actual Rows")*number("Actual Loops") + number("Rows Removed by Filter") + number("Rows Removed by Index Recheck")
	}
	children, _ := m["Plans"].([]any)
	for _, child := range children {
		total += rowsRead(child)
	}
	return total
}

func TestOverBoundWarning(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T08 The warning of a list over the bound is logged at most once a minute, with the count of lists", func(t *testing.T) {
		var out strings.Builder
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
		t.Cleanup(func() { slog.SetDefault(previous) })
		clock := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
		b := &boundWarning{every: time.Minute, now: func() time.Time { return clock }}
		for range 1000 {
			b.warn(context.Background(), "order")
		}
		clock = clock.Add(time.Minute)
		b.warn(context.Background(), "order")
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 2 || !strings.Contains(lines[0], "entity=order") || !strings.Contains(lines[0], "bound=10000") ||
			!strings.HasSuffix(lines[0], "lists=1") || !strings.HasSuffix(lines[1], "lists=1000") {
			t.Errorf("1001 lists over the bound in a minute and one after it logged %d lines:\n%s\nwant one with lists=1 and one with lists=1000", len(lines), out.String())
		}
	})
}

func TestOverBoundMetric(t *testing.T) {
	t.Run("ST-SUP-RP11-LC20-T10 Each ordered list over the bound counts in the metric query.list.over_bound with its entity", func(t *testing.T) {
		e := newEnv(t)
		keys := make([]string, MaxSearchKeys+1)
		for i := range keys {
			keys[i] = fmt.Sprintf("k-%05d", i)
		}
		port := &fakeDecision{decide: func(authz.EvaluationRequest) bool { return true }, search: func(r authz.SearchRequest) authz.SearchResult {
			from := 0
			if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
				fmt.Sscan(cursor, &from)
			}
			to := min(from+r.Page.Limit, len(keys))
			var result authz.SearchResult
			for _, id := range keys[from:to] {
				result.Resources = append(result.Resources, resourceIn(t, "t1", "order", id))
			}
			if to < len(keys) {
				result.Next = authz.NewPageToken("fake", fmt.Sprint(to), authz.Fresh())
			}
			return result
		}}
		reader := sdkmetric.NewManualReader()
		meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		az, err := authz.New(authz.Config{Provider: port, DB: e.db, Schema: "authz", Outbox: e.queue})
		if err != nil {
			t.Fatal(err)
		}
		rt, err := New(Config{DB: e.db, AuditDB: e.auditDB, Audit: e.writer, AuditSettings: audit.Settings{Level: audit.LevelChange},
			Authz: az, Service: "shop", Meter: meter})
		if err != nil {
			t.Fatal(err)
		}
		searched := orderEntity(t, true)
		q := mustListQuery(t, "list-searched-orders", searched, "view")
		list := func() error {
			_, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
					repo, err := Repo(h, searched)
					if err != nil {
						return ListResult[Order]{}, err
					}
					return repo.List(ctx, ListRequest{Order: []OrderBy{{Field: "total"}}})
				})
			return err
		}
		counted := func() (int64, []string) {
			var data metricdata.ResourceMetrics
			if err := reader.Collect(context.Background(), &data); err != nil {
				t.Fatal(err)
			}
			var total int64
			var entities []string
			for _, scope := range data.ScopeMetrics {
				for _, m := range scope.Metrics {
					if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "query.list.over_bound" {
						for _, point := range sum.DataPoints {
							total += point.Value
							// The entity is the one attribute: a tenant or principal attribute would tell more than the
							// entity and split the count.
							if point.Attributes.Len() != 1 {
								t.Errorf("a data point of query.list.over_bound has the attributes %v, want the entity only", point.Attributes.ToSlice())
							}
							value, _ := point.Attributes.Value("entity")
							entities = append(entities, value.AsString())
						}
					}
				}
			}
			return total, entities
		}
		for want := int64(1); want <= 2; want++ {
			if err := list(); !errors.Is(err, ErrTooManyKeys) {
				t.Fatalf("list %d over the bound gave %v, want ErrTooManyKeys", want, err)
			}
			if total, entities := counted(); total != want || !slices.Equal(entities, []string{"order"}) {
				t.Errorf("after %d lists over the bound the metric counts %d for %v, want %d for order", want, total, entities, want)
			}
		}
	})
}
