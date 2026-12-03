package command

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// TestCommandReads proves that a command reads an entity of its reads through a read-only repository only, decided
// with the entity's read and list permission as the caller, and can reach no write of it (ST-SUP-RP10-LC53, decision
// ST-SUP-Q257 (a)).
func TestCommandReads(t *testing.T) {
	e := newEnv(t)
	e.exec(readWalletDDL, "GRANT SELECT, INSERT, UPDATE, DELETE ON read_wallets TO "+e.roles[0],
		"ALTER TABLE read_wallets ENABLE ROW LEVEL SECURITY", "ALTER TABLE read_wallets FORCE ROW LEVEL SECURITY",
		"CREATE POLICY read_wallets_tenant ON read_wallets USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
		`INSERT INTO read_wallets (tenant_id, id, label, api_key) VALUES ('t1', 'w1', 'one', '\x0102'), ('t1', 'w2', 'two', '\x0304'), ('t1', 'w3', 'three', '\x0506')`,
		`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o5', 'open', 't5')`)
	view, err := NewEntity(readWalletViewSpec())
	if err != nil {
		t.Fatal(err)
	}
	full := spec("Wallet", "wallet", "read_wallets", []string{"label", "api_key"},
		func(row Scanner) (readWallet, Meta, error) {
			var v readWallet
			var m Meta
			err := row.Scan(&v.ID, &v.Label, OpenAt("read_wallets", "api_key", &v.ID, &v.APIKey), &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v readWallet) []any {
			return []any{v.ID, v.Label, SealAt("read_wallets", "api_key", v.ID, v.APIKey)}
		},
		func(v readWallet) map[string]any { return map[string]any{"id": v.ID, "label": v.Label} })
	full.Sealed = true
	written, err := NewEntity(full)
	if err != nil {
		t.Fatal(err)
	}
	all, err := NewList(view, ListSpec{Name: "all", Read: `SELECT id, label, version, authz_token FROM read_wallets WHERE tenant_id = $1 ORDER BY id LIMIT $2`})
	if err != nil {
		t.Fatal(err)
	}
	// The caller may reserve on o5, and on every wallet, also w2; it may view w1 and w3 and not w2. A read of a wallet
	// is thus decided with view, the read permission of the entity, and never with reserve, the command's own.
	e.decision.setAllow(func(subject, action, resource string) bool {
		if subject != "user:u-7" {
			return false
		}
		switch {
		case action == "reserve":
			return resource == "order:o5" || strings.HasPrefix(resource, "wallet:")
		case action == "view":
			return resource == "wallet:w1" || resource == "wallet:w3"
		}
		return false
	})
	t.Cleanup(func() { e.decision.setAllow(nil) })
	cmd := e.command("sum-wallets", func(s *CommandSpec[testProbe]) {
		s.Permission, s.Resource = "reserve", orderResource()
		s.Reads = []Declared{view}
		s.Lists = []AnyList{all}
	}, e.reservationE)
	keys := 0
	run := func(fill func(ctx context.Context, h *Handle[testProbe]) error) error {
		keys++
		req := e.request("t1", u7(t), "k-reads-"+strings.Repeat("x", keys), `{}`)
		req.Resource = "o5"
		_, err := e.run(cmd, req, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return ok, fill(ctx, h)
		})
		return err
	}
	wallets := func() string {
		rows, err := e.pool.QueryContext(e.ctx, `SELECT tenant_id || ':' || id || ':' || label || ':' || encode(api_key, 'hex') || ':' || version FROM read_wallets ORDER BY tenant_id, id`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, ",")
	}
	before := wallets()

	t.Run("ST-SUP-RP10-LC53-T02 A command reads the rows of an entity of its reads with no secret, decided with the entity's read and list permission as the caller", func(t *testing.T) {
		e.statements.reset()
		e.decision.taken()
		var got readWalletView
		var listed []string
		if err := run(func(ctx context.Context, h *Handle[testProbe]) error {
			r, err := ReadRepo(h, view)
			if err != nil {
				return err
			}
			one, err := r.Get(ctx, "w1")
			if err != nil {
				return err
			}
			got = one.Value()
			rows, err := r.List(ctx, all, 10)
			if err != nil {
				return err
			}
			for _, row := range rows {
				listed = append(listed, row.ID()+"="+row.Value().Label)
			}
			_, err = repo(t, h, e.reservationE).Create(ctx, reservation{ID: "r-reads", OrderID: "o5", SKU: strings.Join(listed, ",")}, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got != (readWalletView{ID: "w1", Label: "one"}) || strings.Join(listed, ",") != "w1=one,w3=three" {
			t.Fatalf("the command read %+v and listed %v; want w1 one, and w1 and w3 without w2, which the caller may not view", got, listed)
		}
		if n := e.count(`SELECT count(*) FROM reservations WHERE id = 'r-reads'`); n != 1 {
			t.Fatalf("the command did not commit its write")
		}
		for _, s := range e.statements.all() {
			if strings.Contains(s, "api_key") || (strings.Contains(s, "read_wallets") && strings.Contains(strings.ToUpper(s), "FOR ")) {
				t.Fatalf("a statement of the command names the secret column or locks a wallet: %s", s)
			}
		}
		var actions []string
		for _, c := range e.decision.taken() {
			if strings.HasPrefix(c.Resource, "wallet:") {
				actions = append(actions, c.Subject+" "+c.Action)
			}
		}
		slices.Sort(actions)
		actions = slices.Compact(actions)
		if !slices.Equal(actions, []string{"user:u-7 view"}) {
			t.Fatalf("the wallets were decided as %v; want only view, the read and list permission of Wallet, as the caller", actions)
		}
	})
	t.Run("ST-SUP-RP10-LC53-T02 A row of an entity of its reads that the caller may not read is not found, also when the caller holds the command's permission on it", func(t *testing.T) {
		err := run(func(ctx context.Context, h *Handle[testProbe]) error {
			r, err := ReadRepo(h, view)
			if err != nil {
				return err
			}
			_, err = r.Get(ctx, "w2")
			return err
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("the read of the wallet that the caller may not view gave %v, want not found", err)
		}
	})
	t.Run("ST-SUP-RP10-LC53-T02 A command that only reads an entity cannot write it: each repository that writes it is refused with no statement, and its rows stay as they are", func(t *testing.T) {
		other, err := NewEntity(readWalletViewSpec())
		if err != nil {
			t.Fatal(err)
		}
		for name, call := range map[string]func(ctx context.Context, h *Handle[testProbe]) error{
			"Repo of the read-only entity": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := Repo(h, view)
				return err
			},
			"Repo of the written declaration of the entity it reads": func(ctx context.Context, h *Handle[testProbe]) error {
				r, err := Repo(h, written)
				if err != nil {
					return err
				}
				// Never reached when Repo refuses: the update of a secret, which a command that only reads may not make.
				from, err := r.GetForUpdate(ctx, "w1")
				if err != nil {
					return err
				}
				v := from.Value()
				v.APIKey = sealed.SecretOf("stolen")
				_, err = r.Update(ctx, from, v)
				return err
			},
			"ReadRepo of the written declaration": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := ReadRepo(h, written)
				return err
			},
			"ReadRepo of an entity it does not read": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := ReadRepo(h, other)
				return err
			},
		} {
			var refused error
			_ = run(func(ctx context.Context, h *Handle[testProbe]) error {
				e.statements.reset()
				refused = call(ctx, h)
				if s := e.statements.all(); len(s) != 0 {
					t.Errorf("%s ran a statement: %v", name, s)
				}
				return refused
			})
			if refused == nil || !strings.Contains(refused.Error(), "Wallet") {
				t.Errorf("%s gave %v, want an error that names Wallet", name, refused)
			}
		}
		if after := wallets(); after != before {
			t.Fatalf("the wallets changed from %s to %s", before, after)
		}
	})
	t.Run("ST-SUP-RP10-LC53-T02 A command stages no effect for a value that it only reads", func(t *testing.T) {
		e.decision.taken()
		var staged error
		if err := run(func(ctx context.Context, h *Handle[testProbe]) error {
			r, err := ReadRepo(h, view)
			if err != nil {
				return err
			}
			w1, err := r.Get(ctx, "w1")
			if err != nil {
				return err
			}
			staged = h.Effects().Stage(ctx, "billing", "noted", w1, json.RawMessage(`{"n":1}`))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if staged == nil || !strings.Contains(staged.Error(), "only reads") || !strings.Contains(staged.Error(), "Wallet") {
			t.Fatalf("Stage of a read wallet gave %v, want a refusal that names Wallet and that the command only reads it", staged)
		}
		for _, c := range e.decision.taken() {
			if c.Resource == "wallet:w1" && c.Action != "view" {
				t.Fatalf("the refused effect decided %s on wallet:w1", c.Action)
			}
		}
		if n := e.outboxRows("t1", "billing"); n != 0 {
			t.Fatalf("the refused effect left %d outbox rows", n)
		}
	})
	t.Run("ST-SUP-RP10-LC53-T02 A list of a child entity that a command only reads decides the read permission of the parent as the caller", func(t *testing.T) {
		// Order o6: the caller may view it and may not reserve it. The read-only child declares the reference
		// permission reserve, which a write of the child decides; a command that only reads the child decides view, the
		// read permission of Order, on the parent row (security review sec-104, E1).
		e.exec(`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o6', 'open', 't6')`,
			`INSERT INTO reservations (tenant_id, id, order_id, sku) VALUES ('t1', 'r6a', 'o6', 'a'), ('t1', 'r6b', 'o6', 'b')`)
		e.decision.setAllow(func(subject, action, resource string) bool {
			if subject != "user:u-7" {
				return false
			}
			switch {
			case action == "reserve":
				return resource == "order:o5"
			case action == "view":
				return resource == "order:o6"
			}
			return false
		})
		orderView, err := NewEntity(EntitySpec[order]{Name: "Order", ResourceType: "order", ReadPermission: "view", ListPermission: "view", ReadOnly: true,
			Select: `SELECT id, status, version, authz_token FROM orders WHERE tenant_id = $1 AND id = $2`,
			Scan: func(row Scanner) (order, Meta, error) {
				var v order
				var m Meta
				err := row.Scan(&v.ID, &v.Status, &m.Version, &m.Token)
				m.ID = v.ID
				return v, m, err
			},
			Clone: func(v order) order { return v }, ValidID: func(id string) bool { return id != "" }})
		if err != nil {
			t.Fatal(err)
		}
		childView, err := NewEntity(EntitySpec[reservation]{Name: "ReservationUnderOrder", ReadOnly: true,
			Select: `SELECT id, order_id, sku, version, authz_token FROM reservations WHERE tenant_id = $1 AND id = $2`,
			Scan: func(row Scanner) (reservation, Meta, error) {
				var v reservation
				var m Meta
				err := row.Scan(&v.ID, &v.OrderID, &v.SKU, &m.Version, &m.Token)
				m.ID = v.ID
				return v, m, err
			},
			Clone: func(v reservation) reservation { return v }, ValidID: func(id string) bool { return id != "" },
			Parent: []Reference[reservation]{{Entity: "Order", ResourceType: "order", Permission: "reserve", ID: func(v reservation) string { return v.OrderID }}}})
		if err != nil {
			t.Fatal(err)
		}
		ofParent, err := NewList(childView, ListSpec{Name: "of-parent",
			Read:   "SELECT id, order_id, sku, version, authz_token FROM reservations WHERE tenant_id = $1 AND order_id = $3 ORDER BY id LIMIT $2",
			Values: DeclaredValues(ListValue{Parent: "Order"})})
		if err != nil {
			t.Fatal(err)
		}
		child := e.command("list-children", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "reserve", orderResource()
			s.Reads = []Declared{orderView, childView}
			s.Lists = []AnyList{ofParent}
		}, e.reservationE)
		var listed []string
		var decided []string
		req := e.request("t1", u7(t), "k-reads-child", `{}`)
		req.Resource = "o5"
		_, err = e.run(child, req, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			orders, err := ReadRepo(h, orderView)
			if err != nil {
				return ok, err
			}
			o6, err := orders.Get(ctx, "o6")
			if err != nil {
				return ok, err
			}
			children, err := ReadRepo(h, childView)
			if err != nil {
				return ok, err
			}
			e.decision.taken()
			rows, err := children.List(ctx, ofParent.With(o6), 10)
			for _, c := range e.decision.taken() {
				decided = append(decided, c.Action+"@"+c.Resource)
			}
			for _, r := range rows {
				listed = append(listed, r.ID())
			}
			return ok, err
		})
		if err != nil {
			t.Fatalf("the list of the children of o6 gave %v (decisions %v), want the rows: the caller may view o6", err, decided)
		}
		if strings.Join(listed, ",") != "r6a,r6b" || strings.Join(decided, ",") != "view@order:o6" {
			t.Fatalf("the list gave %v with the decisions %v; want r6a,r6b and only view@order:o6", listed, decided)
		}
	})
	t.Run("ST-SUP-RP10-LC53-T02 A command that mixes reads and writes is refused", func(t *testing.T) {
		for name, s := range map[string]CommandSpec[testProbe]{
			"the read-only entity in Writes":                  {Writes: []Declared{view}},
			"the written entity in Reads":                     {Writes: []Declared{e.orders}, Reads: []Declared{written}},
			"both declarations of one entity":                 {Writes: []Declared{written}, Reads: []Declared{view}},
			"a nil entity in Reads":                           {Writes: []Declared{e.orders}, Reads: []Declared{nil}},
			"a list of an entity it neither writes nor reads": {Writes: []Declared{e.orders}, Lists: []AnyList{all}},
		} {
			s.Name, s.Probe = "mixed", newTestProbe
			if _, err := NewCommand(s); err == nil {
				t.Errorf("NewCommand with %s is accepted", name)
			}
		}
	})
}
