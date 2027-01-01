package command

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

// guestEnv is the env of the tests of a guest: the guest guest:g-1 may view and comment on the order o1, and nothing on
// o2, both of the tenant t1. The member user:g-1, the same person under the person type, may do everything.
func guestEnv(t *testing.T) (e *env, guest, member authz.Principal) {
	t.Helper()
	e = newEnv(t)
	e.exec(`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o1', 'open', 't1'), ('t1', 'o2', 'open', 't2')`,
		`INSERT INTO reservations (tenant_id, id, order_id, sku, authz_token) VALUES ('t1', 'r1', 'o1', 'a', 't1'), ('t1', 'r2', 'o2', 'b', 't2')`)
	e.decision.setAllow(func(subject, action, resource string) bool {
		if subject == "guest:g-1" {
			return resource == "order:o1" && (action == "view" || action == "comment")
		}
		return subject == "user:g-1"
	})
	return e, person(t, "guest:g-1"), person(t, "user:g-1")
}

// TestGuest proves what a guest may do in a command. Each refused step passes for a member, so the test shows that the
// refusal is the one of the guest.
func TestGuest(t *testing.T) {
	type fill = func(ctx context.Context, h *Handle[testProbe]) error
	// bothRun runs the fill as the member, who must pass, and as the guest, and gives the error of the guest.
	bothRun := func(t *testing.T, e *env, cmd *Command[testProbe], guest, member authz.Principal, name string, f fill) error {
		t.Helper()
		if _, err := e.run(cmd, e.request("t1", member, name+"-member", `{}`), fillOf(f)); err != nil {
			t.Fatalf("%s: the member is refused: %v", name, err)
		}
		_, err := e.run(cmd, e.request("t1", guest, name+"-guest", `{}`), fillOf(f))
		return err
	}

	t.Run("ST-SUP-RP10-LC78-T01 A command in which no permission was decided and allowed commits nothing for a guest and answers not found", func(t *testing.T) {
		e, guest, member := guestEnv(t)
		cmd := e.command("open", nil, e.orders)
		if err := bothRun(t, e, cmd, guest, member, "nothing", func(context.Context, *Handle[testProbe]) error { return nil }); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a command that decides nothing gives the guest %v, want not found", err)
		}
		if n := e.count(`SELECT count(*) FROM stego.idempotency_keys`); n != 1 {
			t.Fatalf("the two calls left %d stored answers, want the member's only", n)
		}
		// A transient answer of the fill is stored nowhere, and the guest does not get it either.
		result, err := e.run(cmd, e.request("t1", guest, "transient", `{}`), func(context.Context, *Handle[testProbe]) (idempotency.Response, error) {
			return idempotency.Response{Status: 503, Body: []byte(`{"told":"a member only"}`)}, nil
		})
		if !errors.Is(err, ErrNotFound) || len(result.Response.Body) != 0 {
			t.Fatalf("a transient answer gives the guest %q and %v, want not found and no answer", result.Response.Body, err)
		}
		// A read that was decided and allowed is enough for a command that only reads.
		if err := bothRun(t, e, cmd, guest, member, "reads", func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := repo(t, h, e.orders).Get(ctx, "o1")
			return err
		}); err != nil {
			t.Fatalf("a command that reads a row that the guest may view gives %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC78-T02 A command that declares no permission changes, deletes and stages an effect only for a row that a guest created in it", func(t *testing.T) {
		e, guest, member := guestEnv(t)
		cmd := e.command("open", nil, e.orders)
		for name, f := range map[string]fill{
			"update": func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, e.orders).GetForUpdate(ctx, "o1")
				if err != nil {
					return err
				}
				_, err = repo(t, h, e.orders).Update(ctx, from, order{ID: "o1", Status: "changed"})
				return err
			},
			"effect": func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, e.orders).GetForUpdate(ctx, "o1")
				if err != nil {
					return err
				}
				return h.Effects().Stage(ctx, "billing", "noted", from, []byte(`{}`))
			},
		} {
			before := e.count(`SELECT version FROM orders WHERE tenant_id = 't1' AND id = 'o1'`)
			staged := e.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = 'billing'`)
			if err := bothRun(t, e, cmd, guest, member, name, f); !errors.Is(err, ErrNotFound) {
				t.Errorf("the %s of a row that the guest may only view gives %v, want not found", name, err)
			}
			changed := e.count(`SELECT version FROM orders WHERE tenant_id = 't1' AND id = 'o1'`) - before
			effects := e.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = 'billing'`) - staged
			if want := map[string]int{"update": 1, "effect": 0}[name]; changed != want {
				t.Errorf("the %s changed the row %d times, want %d: the member's only", name, changed, want)
			}
			if want := map[string]int{"update": 0, "effect": 1}[name]; effects != want {
				t.Errorf("the %s staged %d effects, want %d: the member's only", name, effects, want)
			}
		}
		_, err := e.run(cmd, e.request("t1", guest, "delete", `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
			from, err := repo(t, h, e.orders).GetForDelete(ctx, "o1")
			if err != nil {
				return err
			}
			return repo(t, h, e.orders).Delete(ctx, from)
		}))
		if n := e.count(`SELECT count(*) FROM orders WHERE tenant_id = 't1' AND id = 'o1'`); !errors.Is(err, ErrNotFound) || n != 1 {
			t.Errorf("the delete of a row that the guest may only view gives %v and leaves %d rows, want not found and 1", err, n)
		}
	})

	t.Run("ST-SUP-RP10-LC78-T03 The fill of an upsert changes a stored row for a guest only after its declared permission allowed it on that row", func(t *testing.T) {
		e, guest, _ := guestEnv(t)
		upsert := e.command("upsert", func(s *CommandSpec[testProbe]) { s.StoredPermission = "comment" }, e.orders)
		update := func(key string, cmd *Command[testProbe], action string) error {
			_, err := e.run(cmd, e.request("t1", guest, key, `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, e.orders).GetForUpdate(ctx, "o1")
				if err != nil {
					return err
				}
				if action != "" {
					if allowed, err := h.Authz().Evaluate(ctx, action, from, nil); err != nil || !allowed {
						return errors.Join(errors.New("not allowed"), err)
					}
				}
				_, err = repo(t, h, e.orders).Update(ctx, from, order{ID: "o1", Status: key})
				return err
			}))
			return err
		}
		if err := update("decided", upsert, "comment"); err != nil {
			t.Errorf("the update of the row that the upsert decided gives %v", err)
		}
		if err := update("undecided", upsert, ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("the update of a row that the upsert did not decide gives %v, want not found", err)
		}
		if err := update("another", upsert, "view"); !errors.Is(err, ErrNotFound) {
			t.Errorf("the update after another permission allowed gives %v, want not found", err)
		}
		if err := update("undeclared", e.command("open", nil, e.orders), "comment"); !errors.Is(err, ErrNotFound) {
			t.Errorf("the update in a command that declares no such permission gives %v, want not found", err)
		}
		if _, err := NewCommand(CommandSpec[testProbe]{Name: "both", Writes: []Declared{e.orders}, Probe: newTestProbe,
			Permission: "edit", Resource: orderResource(), StoredPermission: "comment"}); err == nil {
			t.Error("a command declares a permission that Run decides and one that its fill decides, and passes")
		}
	})

	t.Run("ST-SUP-RP10-LC78-T04 The create of a guest in a command that declares no permission needs an allowed decision on a row that it refers to", func(t *testing.T) {
		e, guest, member := guestEnv(t)
		// The entity Reservation refers to nothing; ReservationUnderOrder names no permission for its reference; and
		// Remark names the permission comment.
		remarkSpec := e.underOrder.spec
		remarkSpec.Name = "Remark"
		remarkSpec.Parent = slices.Clone(remarkSpec.Parent)
		remarkSpec.Parent[0].Permission = "comment"
		remarks, err := NewEntity(remarkSpec)
		if err != nil {
			t.Fatal(err)
		}
		cmd := e.command("open", nil, e.orders, e.reservationE, e.underOrder, remarks)
		create := func(entity *Entity[reservation], id, under string) fill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				// The key of the row differs for the two callers.
				id := id + h.Principal().Subject().Type
				if under == "" {
					// The read is a decision that allowed, so the refusal is not the one of T01.
					if _, err := repo(t, h, e.orders).Get(ctx, "o1"); err != nil {
						return err
					}
					_, err := repo(t, h, entity).Create(ctx, reservation{ID: id, OrderID: "o1", SKU: "x"})
					return err
				}
				parent, err := repo(t, h, e.orders).Get(ctx, under)
				if err != nil {
					return err
				}
				_, err = repo(t, h, entity).Create(ctx, reservation{ID: id, OrderID: under, SKU: "x"}, parent)
				return err
			}
		}
		if err := bothRun(t, e, cmd, guest, member, "no-reference", create(e.reservationE, "n1", "")); !errors.Is(err, ErrNotFound) {
			t.Errorf("a create that refers to nothing gives %v, want not found", err)
		}
		if err := bothRun(t, e, cmd, guest, member, "no-permission", create(e.underOrder, "n2", "o1")); !errors.Is(err, ErrNotFound) {
			t.Errorf("a create whose reference names no permission gives %v, want not found", err)
		}
		if err := bothRun(t, e, cmd, guest, member, "decided", create(remarks, "n3", "o1")); err != nil {
			t.Errorf("a create under a row that allows it gives %v", err)
		}
		if err := bothRun(t, e, cmd, guest, member, "elsewhere", create(remarks, "n4", "o2")); !errors.Is(err, ErrNotFound) {
			t.Errorf("a create under another row gives %v, want not found", err)
		}
		if n := e.count(`SELECT count(*) FROM reservations WHERE id LIKE 'n%guest'`); n != 1 {
			t.Errorf("the guest wrote %d rows, want the one of n3", n)
		}
	})

	t.Run("ST-SUP-RP10-LC78-T05 A guest reads and lists an entity with no resource type only when a permission was decided on a row that it refers to", func(t *testing.T) {
		e, guest, member := guestEnv(t)
		byOrder := func(entity *Entity[reservation], name string) *List[reservation] {
			spec := e.ofOrder.spec
			spec.Name = name
			l, err := NewList(entity, spec)
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		// The entity Reservation with a bound of a locked list.
		openSpec := e.reservationE.spec
		openSpec.Name, openSpec.LockAtMost = "OpenReservation", 3
		openE, err := NewEntity(openSpec)
		if err != nil {
			t.Fatal(err)
		}
		open := byOrder(openE, "open-of-order")
		linkSpec := e.reservationE.spec
		linkSpec.Name, linkSpec.Link = "ReservationLink", true
		link, err := NewEntity(linkSpec)
		if err != nil {
			t.Fatal(err)
		}
		cmd := e.command("reads", func(s *CommandSpec[testProbe]) {
			s.Lists = []AnyList{open, e.ofOrder}
		}, e.orders, openE, e.underOrder, link)
		get := func(entity *Entity[reservation], id string) fill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				if _, err := repo(t, h, e.orders).Get(ctx, "o1"); err != nil {
					return err
				}
				_, err := repo(t, h, entity).Get(ctx, id)
				return err
			}
		}
		if err := bothRun(t, e, cmd, guest, member, "get-open", get(openE, "r1")); !errors.Is(err, ErrNotFound) {
			t.Errorf("the read of a row that refers to nothing gives %v, want not found", err)
		}
		if err := bothRun(t, e, cmd, guest, member, "get-child", get(e.underOrder, "r1")); err != nil {
			t.Errorf("the read of a child of a row that the guest may view gives %v", err)
		}
		if err := bothRun(t, e, cmd, guest, member, "get-other-child", get(e.underOrder, "r2")); !errors.Is(err, ErrNotFound) {
			t.Errorf("the read of a child of another row gives %v, want not found", err)
		}
		if err := bothRun(t, e, cmd, guest, member, "get-link", get(link, "r2")); err != nil {
			t.Errorf("the check of the path of a row gives %v", err)
		}
		for name, list := range map[string]fill{
			"list": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, openE).List(ctx, open.With("o1"), 10)
				return err
			},
			// A list with no row is refused as one with rows is, so it does not tell that there is none.
			"empty-list": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, openE).List(ctx, open.With("o9"), 10)
				return err
			},
			"locked-list": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, openE).ListForUpdate(ctx, open.With("o1"), nil)
				return err
			},
			"empty-locked-list": func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, openE).ListForUpdate(ctx, open.With("o9"), nil)
				return err
			},
		} {
			if err := bothRun(t, e, cmd, guest, member, name, list); !errors.Is(err, ErrNotFound) {
				t.Errorf("the %s of an entity that refers to nothing gives %v, want not found", name, err)
			}
		}
		// The locked list of a child is decided on its loaded parent, with the permission of the command.
		comment := e.command("comment", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "comment", orderResource()
		}, e.orders, e.underOrder)
		for _, c := range []struct {
			under string
			rows  int
		}{{"o1", 1}, {"o3", 0}} {
			e.exec(`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o3', 'open', 't3') ON CONFLICT DO NOTHING`)
			e.decision.setAllow(func(subject, action, resource string) bool { return subject == "guest:g-1" && resource != "order:o2" })
			req := e.request("t1", guest, "children-"+c.under, `{}`)
			req.Resource = "o1"
			rows := -1
			_, err := e.run(comment, req, fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				parent, err := repo(t, h, e.orders).Get(ctx, c.under)
				if err != nil {
					return err
				}
				children, err := repo(t, h, e.underOrder).ListForUpdate(ctx, e.ofOrder.With(c.under), parent)
				rows = len(children)
				return err
			}))
			if err != nil || rows != c.rows {
				t.Errorf("the locked list of the children of %s gives %d rows and %v, want %d", c.under, rows, err, c.rows)
			}
		}
		linkSpec.ResourceType, linkSpec.ReadPermission, linkSpec.ListPermission = "reservation", "view", "view"
		if _, err := NewEntity(linkSpec); err == nil {
			t.Error("a link with a resource type passes")
		}
	})

	t.Run("ST-SUP-RP10-LC78-T07 A guest uses up no attempt of a counted field of a row on which the permission of the command was not decided", func(t *testing.T) {
		const id, right = "0198a1b2-0000-7000-8000-000000000001", "4711"
		e := newEnv(t)
		pinWallets(t, e, id, right)
		s := pinWalletEntity(t).spec
		s.ResourceType, s.ReadPermission = "wallet", "view"
		wallets, err := NewEntity(s)
		if err != nil {
			t.Fatal(err)
		}
		e.decision.setAllow(func(subject, action, resource string) bool {
			return subject == "user:owner" || action == "view" || action == "pay"
		})
		rt := e.runtime(func(c *Config) { c.Entities = []Declared{wallets} })
		open := e.command("check", nil, wallets)
		pay := e.command("pay", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "pay", &Resource{Type: "wallet", Token: "SELECT authz_token FROM pin_wallets WHERE tenant_id = $1 AND id = $2 FOR SHARE", ValidID: ValidUUID}
		}, wallets)
		n := 0
		try := func(cmd *Command[testProbe], who, pin string) (matched bool, err error) {
			n++
			req := e.request("t1", person(t, who), fmt.Sprint("k-", n), `{}`)
			req.Resource = id
			_, err = e.runOn(rt, cmd, req, fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				w, err := repo(t, h, wallets).Get(ctx, id)
				if err != nil {
					return err
				}
				v := w.Value()
				matched = v.PIN.Matches(pin)
				return nil
			}))
			return matched, err
		}
		for range 6 {
			if matched, err := try(open, "guest:g-1", right); matched || !errors.Is(err, ErrNotFound) {
				t.Fatalf("a guest who may only view the row checks its code: matched %t, %v", matched, err)
			}
		}
		if n := e.count("SELECT count(*) FROM stego.attempt_counts"); n != 0 {
			t.Errorf("the refused guest left %d counts", n)
		}
		if matched, err := try(open, "user:owner", right); err != nil || !matched {
			t.Errorf("the owner with the right code gets matched %t, %v", matched, err)
		}
		if matched, err := try(pay, "guest:g-1", right); err != nil || !matched {
			t.Errorf("a guest with the permission of the command gets matched %t, %v", matched, err)
		}
	})

	t.Run("ST-SUP-RP10-LC78-T08 The fill of a guest gives no person, guest, service account or group a right and takes none, and relates rows", func(t *testing.T) {
		e, guest, member := guestEnv(t)
		cmd := e.command("comment", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "comment", orderResource()
			s.Relations = []authz.Relation{{ResourceType: "order", Name: "viewer"}}
		}, e.orders)
		row := func(id string) authz.Subject {
			r, err := authz.NewResource(mustTenant(t, "t1"), "folder", id)
			if err != nil {
				t.Fatal(err)
			}
			return authz.Subject{Type: r.Type, ID: r.ID}
		}
		n := 0
		relate := func(p authz.Principal, subject authz.Subject, relation string, take bool) error {
			n++
			req := e.request("t1", p, fmt.Sprint("relate-", n), `{}`)
			req.Resource = "o1"
			_, err := e.run(cmd, req, fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, e.orders).GetForUpdate(ctx, "o1")
				if err != nil {
					return err
				}
				resource, err := authz.NewResource(h.Tenant(), "order", "o1")
				if err != nil {
					return err
				}
				write := h.Authz().Relate
				if take {
					write = h.Authz().Unrelate
				}
				_, err = write(ctx, from, authz.Tuple{Resource: resource, Relation: "viewer", Subject: subject, SubjectRelation: relation})
				return err
			}))
			return err
		}
		for _, take := range []bool{false, true} {
			for _, c := range []struct {
				subject  authz.Subject
				relation string
			}{{authz.Subject{Type: "user", ID: "g-1"}, ""}, {authz.Subject{Type: "user", ID: "friend"}, ""}, {authz.Subject{Type: "service_account", ID: "w"}, ""}, {row("team"), "member"}} {
				if err := relate(member, c.subject, c.relation, take); err != nil {
					t.Errorf("a member relates %s with %v", c.subject, err)
				}
				if err := relate(guest, c.subject, c.relation, take); err == nil {
					t.Errorf("a guest relates %s#%s (take: %t)", c.subject, c.relation, take)
				}
			}
			if err := relate(guest, guest.Subject(), "", take); err == nil {
				t.Errorf("a guest relates themselves (take: %t)", take)
			}
		}
		if err := relate(guest, row("f1"), "", false); err != nil {
			t.Errorf("a guest with the permission of the command relates two rows with %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC78-T09 A guest changes no reference through which rights come to a row, and a member and another field of a guest pass", func(t *testing.T) {
		e := newEnv(t)
		products, _, nodes := referenceEntities(e)
		e.exec(`INSERT INTO nodes (tenant_id, id, parent_id) VALUES ('t1', 'x', ''), ('t1', 'y', ''), ('t1', 'n', 'x')`, `INSERT INTO products (tenant_id, id, name) VALUES ('t1', 'p', 'old')`)
		e.decision.setAllow(func(string, string, string) bool { return true })
		cmd := e.command("move", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "edit", &Resource{Type: "node", Token: "SELECT authz_token FROM nodes WHERE tenant_id = $1 AND id = $2 FOR SHARE", ValidID: func(id string) bool { return id != "" }}
		}, nodes, products)
		n := 0
		move := func(who, to string) error {
			n++
			req := e.request("t1", person(t, who), fmt.Sprint("m-", n), `{}`)
			req.Resource = "n"
			_, err := e.run(cmd, req, fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, nodes).GetForUpdate(ctx, "n")
				if err != nil {
					return err
				}
				if to == "" {
					_, err = repo(t, h, nodes).Update(ctx, from, node{ID: "n"})
					return err
				}
				parent, err := repo(t, h, nodes).Get(ctx, to)
				if err != nil {
					return err
				}
				_, err = repo(t, h, nodes).Update(ctx, from, node{ID: "n", ParentID: to}, parent)
				return err
			}))
			return err
		}
		at := func() string {
			var parent string
			if err := e.admin.QueryRowContext(e.ctx, "SELECT parent_id FROM nodes WHERE tenant_id = 't1' AND id = 'n'").Scan(&parent); err != nil {
				t.Fatal(err)
			}
			return parent
		}
		for _, to := range []string{"y", ""} {
			if err := move("guest:g-1", to); !errors.Is(err, ErrNotFound) || at() != "x" {
				t.Errorf("a guest moves the row to %q: %v, and it is at %q", to, err, at())
			}
		}
		if err := move("user:g-1", "y"); err != nil || at() != "y" {
			t.Errorf("a member moves the row: %v, and it is at %q", err, at())
		}
		if _, err := e.run(cmd, func() Request { r := e.request("t1", person(t, "guest:g-1"), "p-1", `{}`); r.Resource = "n"; return r }(), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
			from, err := repo(t, h, products).GetForUpdate(ctx, "p")
			if err != nil {
				return err
			}
			_, err = repo(t, h, products).Update(ctx, from, product{ID: "p", Name: "new"})
			return err
		})); err != nil {
			t.Errorf("a guest with the permission changes a name with %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC05-T33 The caller relationship of a create is written for a guest as guest, and only when its relation admits a guest", func(t *testing.T) {
		e := newEnv(t)
		guest := person(t, "guest:g-1")
		s := relationshipEntity(e, "user").spec
		s.Relationships = []Relationship[placedOrder]{{Relation: "owner", SubjectType: "user"}, {Relation: "author", SubjectType: "user", Guest: true}}
		orders, err := NewEntity(s)
		if err != nil {
			t.Fatal(err)
		}
		cmd := placeCommand(e, orders)
		create := func(p authz.Principal, id string) []string {
			before := len(e.tuples())
			if _, err := e.run(cmd, e.request("t1", p, "k-"+id, `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, orders).Create(ctx, placedOrder{ID: id, CustomerID: "c1", ProductID: "p1"})
				return err
			})); err != nil {
				t.Fatal(err)
			}
			return e.tuples()[before:]
		}
		if got, want := create(guest, "g1"), []string{"touch order:g1#author@guest:UNQUALIFIED(g-1)"}; !slices.Equal(got, want) {
			t.Errorf("the create of the guest enqueued %v, want %v", got, want)
		}
		if got, want := create(person(t, "user:g-1"), "m1"), []string{"touch order:m1#owner@user:UNQUALIFIED(g-1)", "touch order:m1#author@user:UNQUALIFIED(g-1)"}; !slices.Equal(got, want) {
			t.Errorf("the create of the member enqueued %v, want %v", got, want)
		}
		s.Relationships = []Relationship[placedOrder]{{Relation: "buyer", SubjectType: "user", Guest: true, FieldName: "customer_id",
			Field: func(v placedOrder) string { return v.CustomerID }}}
		if _, err := NewEntity(s); err == nil {
			t.Error("a relationship whose subject a field gives admits a guest, and passes")
		}
	})

	t.Run("ST-SUP-RP06-LC07-T05 A fill relates and unrelates no guest, neither the caller nor another one", func(t *testing.T) {
		e := newEnv(t)
		e.exec(`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o1', 'open', 't1')`)
		cmd := e.command("share", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "edit", orderResource()
			s.Relations = []authz.Relation{{ResourceType: "order", Name: "editor"}}
		}, e.orders)
		for _, c := range []struct{ caller, subject string }{{"guest:g-1", "g-1"}, {"guest:g-1", "g-2"}, {"user:g-1", "g-1"}} {
			for _, unrelate := range []bool{false, true} {
				before := len(e.tuples())
				req := e.request("t1", person(t, c.caller), strings.ReplaceAll(c.caller, ":", "-")+c.subject+map[bool]string{true: "-un"}[unrelate], `{}`)
				req.Resource = "o1"
				_, err := e.run(cmd, req, fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
					on, err := repo(t, h, e.orders).GetForUpdate(ctx, "o1")
					if err != nil {
						return err
					}
					resource, err := authz.NewResource(h.Tenant(), "order", "o1")
					if err != nil {
						return err
					}
					tuple := authz.Tuple{Resource: resource, Relation: "editor", Subject: authz.Subject{Type: authz.GuestType, ID: c.subject}}
					if unrelate {
						_, err = h.Authz().Unrelate(ctx, on, tuple)
					} else {
						_, err = h.Authz().Relate(ctx, on, tuple)
					}
					return err
				}))
				if err == nil || !strings.Contains(err.Error(), "guest") || len(e.tuples()) != before {
					t.Errorf("%s relates guest:%s (delete %v): %v with %d tuples, want a refusal and none", c.caller, c.subject, unrelate, err, len(e.tuples())-before)
				}
			}
		}
	})
}
