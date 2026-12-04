package command

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

// TestChildReads proves the read of a row of a child entity in a command: a Get with no lock decides the read
// permission of the parent as the caller, also for a child that the command writes; a locked read does not; and a
// reference with a resource type and no read permission is an internal error unless the parent's read is public
// (ST-SUP-RP10-LC13; security reviews sec-104, I1, and sec-105, L1, T1, T2).
func TestChildReads(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o5', 'open', 't5'), ('t1', 'o6', 'open', 't6')`,
		`INSERT INTO reservations (tenant_id, id, order_id, sku) VALUES ('t1', 'r6', 'o6', 'a')`)
	// The caller may reserve on o5, the decided resource, and on o6; it may view o6 only while viewO6 is set.
	viewO6 := true
	e.decision.setAllow(func(subject, action, resource string) bool {
		if subject != "user:u-7" {
			return false
		}
		switch action {
		case "reserve":
			return resource == "order:o5" || resource == "order:o6"
		case "view":
			return viewO6 && resource == "order:o6"
		}
		return false
	})
	t.Cleanup(func() { e.decision.setAllow(nil) })
	decisions := func() string {
		var out []string
		for _, c := range e.decision.taken() {
			out = append(out, c.Action+"@"+c.Resource)
		}
		return strings.Join(out, ",")
	}
	cmd := e.command("child-reads", func(s *CommandSpec[testProbe]) {
		s.Permission, s.Resource = "reserve", orderResource()
	}, e.orders, e.underOrder)
	keys := 0
	run := func(c *Command[testProbe], fill func(ctx context.Context, h *Handle[testProbe]) error) error {
		keys++
		req := e.request("t1", u7(t), "k-child-reads-"+strings.Repeat("x", keys), `{}`)
		req.Resource = "o5"
		_, err := e.run(c, req, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return ok, fill(ctx, h)
		})
		return err
	}

	t.Run("ST-SUP-RP10-LC13-T04 A command's Get of a row of a child entity that it writes decides the read permission of the parent as the caller", func(t *testing.T) {
		type answer struct {
			err       error
			decisions string
		}
		got := map[string]answer{}
		if err := run(cmd, func(ctx context.Context, h *Handle[testProbe]) error {
			children := repo(t, h, e.underOrder)
			for _, c := range []struct {
				name, id string
				view     bool
			}{{"allowed", "r6", true}, {"denied", "r6", false}, {"missing", "r404", false}} {
				viewO6 = c.view
				e.decision.taken()
				_, err := children.Get(ctx, c.id)
				got[c.name] = answer{err: err, decisions: decisions()}
			}
			viewO6 = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if a := got["allowed"]; a.err != nil || a.decisions != "view@order:o6" {
			t.Fatalf("the read of r6 gave %+v; want the row after only view@order:o6", a)
		}
		denied, missing := got["denied"], got["missing"]
		if !errors.Is(denied.err, ErrNotFound) || denied.decisions != "view@order:o6" {
			t.Fatalf("the read of r6 by a caller who holds reserve and not view on o6 gave %+v; want not found after only view@order:o6", denied)
		}
		if !errors.Is(missing.err, ErrNotFound) || missing.err.Error() != denied.err.Error() || strings.Count(missing.decisions, "@") != 1 {
			t.Fatalf("the read of the missing r404 gave %+v; want the answer of the denied r6 after one decision", missing)
		}
	})

	t.Run("ST-SUP-RP10-LC13-T05 A locked read of a child row decides on its loaded parent and not the read permission of the parent", func(t *testing.T) {
		var locked error
		var decided string
		if err := run(cmd, func(ctx context.Context, h *Handle[testProbe]) error {
			viewO6 = true
			o6, err := repo(t, h, e.orders).Get(ctx, "o6")
			if err != nil {
				return err
			}
			// The caller loses its view of o6; it keeps reserve, the command's permission, which the locked read decides.
			viewO6 = false
			e.decision.taken()
			_, locked = repo(t, h, e.underOrder).GetForUpdate(ctx, "r6", o6)
			decided = decisions()
			viewO6 = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if locked != nil || strings.Contains(decided, "view@") || !strings.Contains(decided, "reserve@order:o6") {
			t.Fatalf("the locked read of r6 gave %v with the decisions %q; want the row after reserve@order:o6 and no view", locked, decided)
		}
	})

	t.Run("ST-SUP-RP10-LC13-T06 A command's read of a child whose reference names neither the read permission nor a public read of the parent is an internal error", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			change func(*Reference[reservation])
			want   error
		}{
			{"no read permission", func(r *Reference[reservation]) { r.ReadPermission = "" }, ErrInternal},
			{"a public read", func(r *Reference[reservation]) { r.ReadPermission, r.ReadPublic = "", true }, nil},
		} {
			spec := readChildViewSpec()
			spec.Name = "ChildOf" + strings.ReplaceAll(c.name, " ", "")
			c.change(&spec.Parent[0])
			view, err := NewEntity(spec)
			if err != nil {
				t.Fatal(err)
			}
			reads := e.command("child-reads-"+strings.ReplaceAll(c.name, " ", "-"), func(s *CommandSpec[testProbe]) {
				s.Permission, s.Resource = "reserve", orderResource()
				s.Reads = []Declared{view}
			}, e.reservationE)
			var decided string
			err = run(reads, func(ctx context.Context, h *Handle[testProbe]) error {
				r, err := ReadRepo(h, view)
				if err != nil {
					return err
				}
				viewO6 = false
				defer func() { viewO6 = true }()
				e.decision.taken()
				_, err = r.Get(ctx, "r6")
				decided = decisions()
				return err
			})
			if (c.want == nil && err != nil) || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("the read of r6 with %s gave %v, want %v", c.name, err, c.want)
			}
			if decided != "" {
				t.Fatalf("the read of r6 with %s decided %q, want no decision", c.name, decided)
			}
		}
	})
}
