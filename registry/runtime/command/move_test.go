package command

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// TestMoves proves that an update that moves a row of an entity with a resource type of its own to another referenced
// row, or to none, decides the permission of the reference on the row that it leaves too.
func TestMoves(t *testing.T) {
	t.Run("ST-SUP-RP10-LC05-T30 A command moves or clears a reference only with the permission of the reference on the row that it leaves", func(t *testing.T) {
		e := newEnv(t)
		products, orders, nodes := referenceEntities(e)
		e.exec(`INSERT INTO customers (tenant_id, id, name, email) VALUES ('t1', 'c1', 'C1', 'c1@example.com'), ('t1', 'c2', 'C2', 'c2@example.com')`,
			`INSERT INTO products (tenant_id, id, name) VALUES ('t1', 'p1', 'P1'), ('t1', 'p2', 'P2')`,
			`INSERT INTO placed_orders (tenant_id, id, customer_id, product_id) VALUES ('t1', 'po1', 'c1', 'p1')`,
			`INSERT INTO nodes (tenant_id, id, parent_id) VALUES ('t1', 'a', ''), ('t1', 'b', ''), ('t1', 'n', 'a')`,
			`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o5', 'open'), ('t1', 'o6', 'open')`,
			`INSERT INTO reservations (tenant_id, id, order_id, sku) VALUES ('t1', 'r1', 'o5', 's')`)
		cmd := e.command("place", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "place", &Resource{Type: "service", Service: "orders"}
		}, orders, e.customerE, products, nodes, e.orders, e.typedRes)
		// The caller may read each row, may act on each row that moves, and holds the permission of each reference on
		// each new row, and on no old one.
		held := []string{"place service:orders", "place order:po1", "view order:po1", "place node:n", "view node:n", "place reservation:r1",
			"view reservation:r1", "view customer:c2", "view product:p2", "view node:a", "view node:b", "view order:o6",
			"place_order customer:c2", "add_child node:b", "place order:o6"}
		moveOrder := func(customer, product string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, orders).GetForUpdate(ctx, "po1")
				if err != nil {
					return err
				}
				v := from.Value()
				var parents []Ref
				if customer != v.CustomerID {
					c, err := repo(t, h, e.customerE).Get(ctx, customer)
					if err != nil {
						return err
					}
					parents = append(parents, c)
				}
				if product != v.ProductID {
					p, err := repo(t, h, products).Get(ctx, product)
					if err != nil {
						return err
					}
					parents = append(parents, p)
				}
				v.CustomerID, v.ProductID = customer, product
				_, err = repo(t, h, orders).Update(ctx, from, v, parents...)
				return err
			}
		}
		moveNode := func(parent string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, nodes).GetForUpdate(ctx, "n")
				if err != nil {
					return err
				}
				v := from.Value()
				v.ParentID = parent
				var parents []Ref
				if parent != "" {
					p, err := repo(t, h, nodes).Get(ctx, parent)
					if err != nil {
						return err
					}
					parents = append(parents, p)
				}
				_, err = repo(t, h, nodes).Update(ctx, from, v, parents...)
				return err
			}
		}
		moveReservation := func(ctx context.Context, h *Handle[testProbe]) error {
			from, err := repo(t, h, e.typedRes).GetForDelete(ctx, "r1")
			if err != nil {
				return err
			}
			to, err := repo(t, h, e.orders).Get(ctx, "o6")
			if err != nil {
				return err
			}
			_, err = repo(t, h, e.typedRes).Update(ctx, from, reservation{ID: "r1", OrderID: "o6", SKU: "s"}, to)
			return err
		}
		const stored = `SELECT count(*) FROM placed_orders WHERE id = 'po1' AND customer_id = $1 AND product_id = $2`
		const parentOf = `SELECT count(*) FROM nodes WHERE id = 'n' AND parent_id = $1`
		const orderOf = `SELECT count(*) FROM reservations WHERE id = 'r1' AND order_id = $1`
		// Each case starts from the rows that the case before it left.
		for i, c := range []struct {
			name string
			move func(ctx context.Context, h *Handle[testProbe]) error
			// needs are the permissions on the rows that the move leaves.
			needs      []string
			query      string
			old, moved []any
			tuples     []string
		}{
			{"one reference moves", moveOrder("c2", "p1"), []string{"place_order customer:c1"}, stored, []any{"c1", "p1"}, []any{"c2", "p1"},
				[]string{"delete order:po1#customer@customer:c1", "touch order:po1#customer@customer:c2"}},
			{"the other reference moves", moveOrder("c2", "p2"), []string{"view product:p1"}, stored, []any{"c2", "p1"}, []any{"c2", "p2"},
				[]string{"delete order:po1#product@product:p1", "touch order:po1#product@product:p2"}},
			{"an optional reference moves", moveNode("b"), []string{"add_child node:a"}, parentOf, []any{"a"}, []any{"b"},
				[]string{"delete node:n#parent@node:a", "touch node:n#parent@node:b"}},
			{"a reference that names no permission moves with the permission of the command", moveReservation, []string{"place order:o5"}, orderOf,
				[]any{"o5"}, []any{"o6"}, nil},
		} {
			grants := func(more ...string) {
				var relations []string
				for _, g := range slices.Concat(held, more) {
					relations = append(relations, grant(t, "user:u-7", g))
				}
				e.decision.setRelations(relations...)
			}
			key := "k-lc05-t30-" + string(rune('a'+i))
			grants()
			before := e.tuples()
			e.decision.taken()
			if _, err := e.run(cmd, e.request("t1", u7(t), key, `{}`), fillOf(c.move)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s: the move with no permission on the old row gave %v, want not found", c.name, err)
			}
			if got := decisions(e); !slices.Contains(got, c.needs[0]) {
				t.Fatalf("%s: the move was decided as %v, want %s", c.name, got, c.needs[0])
			}
			if e.count(c.query, c.old...) != 1 || len(e.tuples()) != len(before) || e.keyRows(key) != 0 {
				t.Fatalf("%s: the denied move left a write, a tuple or a key row", c.name)
			}
			grants(c.needs...)
			if _, err := e.run(cmd, e.request("t1", u7(t), key+"-ok", `{}`), fillOf(c.move)); err != nil {
				t.Fatalf("%s: the move with the permission on both rows gave %v", c.name, err)
			}
			if e.count(c.query, c.moved...) != 1 {
				t.Fatalf("%s: the allowed move did not write the row", c.name)
			}
			if got := e.tuples()[len(before):]; c.tuples != nil && !slices.Equal(got, c.tuples) {
				t.Fatalf("%s: the move enqueued %v, want %v", c.name, got, c.tuples)
			}
		}

		// n is now under b. A clear decides b alone, and a move from no row decides the new row alone.
		noB := slices.DeleteFunc(slices.Clone(held), func(g string) bool { return g == "add_child node:b" })
		for _, c := range []struct {
			name, parent string
			held         []string
			want         error
			decided      []string
			under        string
		}{
			{"the clear with no permission on b", "", noB, ErrNotFound, []string{"add_child node:b"}, "b"},
			{"the clear with the permission on b", "", held, nil, []string{"add_child node:b"}, ""},
			{"the set of a with no permission on it", "a", held, ErrNotFound, []string{"add_child node:a"}, ""},
			{"the set of b", "b", held, nil, []string{"add_child node:b"}, "b"},
		} {
			var relations []string
			for _, g := range c.held {
				relations = append(relations, grant(t, "user:u-7", g))
			}
			e.decision.setRelations(relations...)
			e.decision.taken()
			if _, err := e.run(cmd, e.request("t1", u7(t), "k-lc05-t30-"+c.name, `{}`), fillOf(moveNode(c.parent))); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Fatalf("%s gave %v, want %v", c.name, err, c.want)
			}
			got := slices.DeleteFunc(decisions(e), func(d string) bool { return !slices.Contains([]string{"add_child node:a", "add_child node:b"}, d) })
			if !slices.Equal(got, c.decided) || e.count(parentOf, c.under) != 1 {
				t.Fatalf("%s decided %v on the parents, want %v and the row under %q", c.name, got, c.decided, c.under)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC05-T31 A worker moves a row only with its permission, and a consumer also with that of the stager, on the row that it leaves", func(t *testing.T) {
		c := newCostEnv(t)
		c.exec(`INSERT INTO cost_items (tenant_id, id, org_id, authz_token) VALUES ('t1', 'p-old', 'o1', 'zt-old'), ('t1', 'p-new', 'o1', 'zt-new')`,
			`INSERT INTO price_histories (tenant_id, id, cost_item_id, price, authz_token) VALUES ('t1', 'h1', 'p-old', '1', 'zt-h1')`)
		move := func(to string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, c.prices).GetForUpdate(ctx, "h1")
				if err != nil {
					return err
				}
				v := from.Value()
				v.CostItemID = to
				if to == "" {
					_, err = repo(t, h, c.prices).Update(ctx, from, v)
					return err
				}
				p, err := repo(t, h, c.items).Get(ctx, to)
				if err != nil {
					return err
				}
				_, err = repo(t, h, c.prices).Update(ctx, from, v, p)
				return err
			}
		}
		under := func(what, item string) {
			t.Helper()
			if c.count(`SELECT count(*) FROM price_histories WHERE id = 'h1' AND cost_item_id = $1`, item) != 1 {
				t.Fatalf("%s: h1 is not under %q", what, item)
			}
		}
		const worker, caller = "service_account:move-prices", "user:u-7"
		allow := func(more ...string) {
			relations := []string{grant(t, worker, "sync price_history:h1"), grant(t, worker, "sync cost_item:p-new"),
				grant(t, caller, "stage price_history:h1"), grant(t, caller, "stage cost_item:p-new")}
			c.decision.setRelations(append(relations, more...)...)
		}
		workerOld, stagerOld := grant(t, worker, "sync cost_item:p-old"), grant(t, caller, "stage cost_item:p-old")

		interval := c.worker("move-prices", "sync", nil, c.items, c.prices)
		allow()
		c.decision.taken()
		if err := RunWorker(c.ctx, c.crt, interval, tick, mustTenant(t, "t1"), nil, workerFill(move("p-new"))); !errors.Is(err, ErrRefused) {
			t.Fatalf("the worker's move out of p-old gave %v, want the refused error", err)
		}
		if got := c.decided(true); !slices.Contains(got, worker+" sync cost_item:p-old") {
			t.Fatalf("the worker's move was decided as %v, want its permission on p-old", got)
		}
		under("the refused move of the worker", "p-old")
		allow(workerOld)
		if err := RunWorker(c.ctx, c.crt, interval, tick, mustTenant(t, "t1"), nil, workerFill(move("p-new"))); err != nil {
			t.Fatalf("the worker's move with its permission on both rows gave %v", err)
		}
		under("the move of the worker", "p-new")

		consumer := func(writes ...Declared) *Worker[testProbe] {
			return c.worker("move-prices", "sync", func(s *WorkerSpec[testProbe]) {
				s.Interval, s.Stagers = 0, map[string]string{"place-costs": "stage"}
			}, writes...)
		}
		both, pricesOnly := consumer(c.items, c.prices), consumer(c.prices)
		for _, k := range []struct {
			name string
			w    *Worker[testProbe]
			// token is the authorization token of p-old, to the new row, and grants what the principals hold on p-old.
			token, to string
			grants    []string
			// want is the outcome of the run and its cause, or empty for a commit.
			want, cause string
			decided     string
		}{
			{"no permission of the worker", both, "zt-old", "p-new", []string{stagerOld}, "rolled_back", "refused", worker + " sync cost_item:p-old"},
			{"no permission of the stager", both, "zt-old", "p-new", []string{workerOld}, "denied", "staging_denied", caller + " stage cost_item:p-old"},
			// The relay has not written the relations of p-old yet, so the deny is undecided (ST-SUP-RP10-LC17).
			{"no relations of the old row yet", both, "", "p-new", nil, "undecided", "relations_pending", worker + " sync cost_item:p-old"},
			{"no relations of the old row yet, and a clear", both, "", "", nil, "undecided", "relations_pending", worker + " sync cost_item:p-old"},
			// A worker that does not name CostItem cannot read the token, so the deny is a deny.
			{"a clear of a worker that does not name the old row's entity", pricesOnly, "", "", nil, "rolled_back", "refused", worker + " sync cost_item:p-old"},
			{"the permission of both", both, "zt-old", "p-new", []string{workerOld, stagerOld}, "", "", caller + " stage cost_item:p-old"},
		} {
			c.exec(`UPDATE price_histories SET cost_item_id = 'p-old' WHERE id = 'h1'`, `UPDATE cost_items SET authz_token = '`+k.token+`' WHERE id = 'p-old'`)
			allow(k.grants...)
			c.decision.taken()
			err := c.consume(k.w, move(k.to))
			if got := c.decided(true); !slices.Contains(got, k.decided) {
				t.Fatalf("%s: the move was decided as %v, want %s", k.name, got, k.decided)
			}
			if k.want == "" {
				if err != nil {
					t.Fatalf("%s: the move gave %v, want a commit", k.name, err)
				}
				under(k.name, k.to)
				continue
			}
			if outcome, cause := consumerOutcome(err); !errors.Is(err, ErrRefused) || string(outcome) != k.want || cause != k.cause {
				t.Fatalf("%s: the move gave %v (%s %s), want the refused error, %s %s", k.name, err, outcome, cause, k.want, k.cause)
			}
			under(k.name, "p-old")
		}
	})
}

// grant is the relationship of subject for permission and resource, such as "view order:o1", in the tenant t1.
func grant(t *testing.T, subject, permission string) string {
	t.Helper()
	action, resource, _ := strings.Cut(permission, " ")
	resourceType, id, _ := strings.Cut(resource, ":")
	return relation(t, subject, action, "t1", resourceType, id)
}

// decisions takes the decisions that the port made since the last take, each as its action and its resource.
func decisions(e *env) []string {
	var out []string
	for _, d := range e.decision.taken() {
		out = append(out, d.Action+" "+d.Resource)
	}
	return out
}
