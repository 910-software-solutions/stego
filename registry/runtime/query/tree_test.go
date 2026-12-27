package query

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestTreeStatements(t *testing.T) {
	t.Run("ST-SUP-RP11-LC26-T01 An entity that is no tree runs each statement of a read and of a list as before trees, byte for byte", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o1', 1), ('t1', 'o2', 2), ('t1', 'o3', 3)")
		found := func(authz.SearchRequest) authz.SearchResult {
			return authz.SearchResult{Resources: []authz.Resource{resourceIn(t, "t1", "order", "o1"), resourceIn(t, "t1", "order", "o2")}}
		}
		where := []Equal{{Field: "total", Value: int64(2)}}
		byTotal := []OrderBy{{Field: "total", Descending: true}}
		for name, c := range map[string]struct {
			search bool
			read   func(ctx context.Context, repo *Repository[Order]) error
			want   []string
		}{
			"a read": {read: func(ctx context.Context, repo *Repository[Order]) error { _, err := repo.Get(ctx, "o1"); return err },
				want: []string{"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND id = $2"}},
			"a list by key": {read: func(ctx context.Context, repo *Repository[Order]) error {
				page, err := repo.List(ctx, ListRequest{Limit: 1})
				if err == nil {
					_, err = repo.List(ctx, ListRequest{Limit: 1, After: page.Next})
				}
				return err
			}, want: []string{"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 ORDER BY id LIMIT $2",
				"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3"}},
			"a filtered list in an order": {read: func(ctx context.Context, repo *Repository[Order]) error {
				page, err := repo.List(ctx, ListRequest{Limit: 1, Where: where, Order: byTotal})
				if err == nil {
					_, err = repo.List(ctx, ListRequest{Limit: 1, Where: where, Order: byTotal, After: page.Next})
				}
				return err
			}, want: []string{"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND total = $2 ORDER BY total DESC NULLS LAST, id ASC LIMIT $3",
				"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND total = $4 AND (((total IS NULL OR total < $2)) OR (total = $2 AND id > $3)) ORDER BY total DESC NULLS LAST, id ASC LIMIT $5"}},
			"a list by resource search": {search: true, read: func(ctx context.Context, repo *Repository[Order]) error {
				_, err := repo.List(ctx, ListRequest{Where: where})
				return err
			}, want: []string{"WITH v AS MATERIALIZED (SELECT * FROM app.orders WHERE tenant_id = $1 AND id = ANY($2)) SELECT id, total, authz_token FROM v WHERE true AND total = $3 ORDER BY id"}},
			"an ordered list by resource search": {search: true, read: func(ctx context.Context, repo *Repository[Order]) error {
				_, err := repo.List(ctx, ListRequest{Order: byTotal})
				return err
			}, want: []string{"DECLARE stego_searched_list_1 NO SCROLL CURSOR FOR WITH v AS MATERIALIZED (SELECT * FROM app.orders WHERE tenant_id = $1 AND id = ANY($2)) SELECT id, total, authz_token FROM v WHERE true ORDER BY total DESC NULLS LAST, id ASC",
				"FETCH FORWARD 100 FROM stego_searched_list_1", "CLOSE stego_searched_list_1"}},
		} {
			rt := e.runtimeOf(t, &fakeDecision{decide: allowAll, search: found})
			rec := &statements{}
			tx, err := tenant.Begin(context.Background(), e.traced(t, rec), mustTenant(t, "t1"), &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			orders := orderEntity(t, c.search)
			h, err := bind(context.Background(), rt, tx, mustTenant(t, "t1"), mustPrincipal(t, "user:u-7"), mustQuery(t, "orders", orders), noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, orders)
			if err != nil {
				t.Fatal(err)
			}
			before := len(rec.all())
			err = c.read(context.Background(), repo)
			var got []string
			for _, s := range rec.all()[before:] {
				if s.sql != `SELECT token FROM "authz".authz_floor WHERE only_row` {
					got = append(got, s.sql)
				}
			}
			_ = tx.Rollback()
			if err != nil || !slices.Equal(got, c.want) {
				t.Errorf("%s gave %v and the statements\n%q\nwant\n%q", name, err, got, c.want)
			}
		}
	})
}
