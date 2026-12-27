package command

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/query"
)

func TestForgetViewer(t *testing.T) {
	t.Run("ST-SUP-RP11-LC28-T15 A command takes a person off the lists in its own transaction and tenant with one row, and a worker that consumes messages and a service with no viewers write nothing", func(t *testing.T) {
		e := newEnv(t)
		e.rt.cfg.Viewers = true
		text, err := query.ViewersMigration(e.roles[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.admin.ExecContext(e.ctx, text); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.admin.Exec("DROP SCHEMA IF EXISTS stego_viewers CASCADE") })
		cmd := e.command("forget-person", nil, e.orders)
		p := u7(t)
		refused := errors.New("refused after the mark")
		forget := func(key string, person authz.Subject, mode mode, fail error) error {
			_, err := e.run(cmd, e.request("t1", p, key, `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				if mode != 0 {
					h.st.mode = mode
				}
				if err := h.ForgetViewer(ctx, person); err != nil {
					return err
				}
				return fail
			}))
			return err
		}
		marks := func() (got string) {
			t.Helper()
			if err := e.admin.QueryRowContext(e.ctx, "SELECT coalesce(string_agg(tenant_id || ' ' || actor_id, ',' ORDER BY 1), '') FROM (SELECT tenant_id, actor_id FROM stego_viewers.forgotten) f").Scan(&got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		sam := authz.Subject{Type: "user", ID: "issuer|sam"}
		if err := forget("k-1", sam, 0, refused); !errors.Is(err, refused) || marks() != "" {
			t.Fatalf("a command that rolled back gave %v and left the marks %q", err, marks())
		}
		for _, key := range []string{"k-2", "k-3"} {
			if err := forget(key, sam, 0, nil); err != nil || marks() != "t1 user:issuer|sam" {
				t.Fatalf("the command %s gave %v and left the marks %q, want one", key, err, marks())
			}
		}
		for name, person := range map[string]authz.Subject{"no person": {}, "no type": {ID: "x"}, "no ID": {Type: "user"}} {
			if err := forget("k-"+name, person, 0, nil); err == nil {
				t.Errorf("%s is not refused", name)
			}
		}
		if err := forget("k-4", authz.Subject{Type: "user", ID: "kim"}, modeConsumer, nil); err == nil || marks() != "t1 user:issuer|sam" {
			t.Errorf("a worker that consumes messages gave %v and left the marks %q", err, marks())
		}
		e.rt.cfg.Viewers = false
		if _, err := e.admin.ExecContext(e.ctx, "DROP SCHEMA stego_viewers CASCADE"); err != nil {
			t.Fatal(err)
		}
		if err := forget("k-5", sam, 0, nil); err != nil {
			t.Errorf("the command of a service with no viewers gave %v, want nothing to do", err)
		}
	})
}

func TestDeleteForgetsViews(t *testing.T) {
	t.Run("ST-SUP-RP11-LC28-T09 A delete of a row removes the entries of who viewed it in its transaction, only of that row, and a service with no viewers sends no such statement", func(t *testing.T) {
		e := newEnv(t)
		e.rt.cfg.Viewers = true
		text, err := query.ViewersMigration(e.roles[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.admin.ExecContext(e.ctx, text); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.admin.Exec("DROP SCHEMA IF EXISTS stego_viewers CASCADE") })
		cmd := e.command("remove-order", nil, e.orders)
		p := u7(t)
		create := func(key, id string) {
			t.Helper()
			if _, err := e.run(cmd, e.request("t1", p, key, `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, e.orders).Create(ctx, order{ID: id, Status: "new"})
				return err
			})); err != nil {
				t.Fatal(err)
			}
		}
		remove := func(key, id string, fail error) error {
			_, err := e.run(cmd, e.request("t1", p, key, `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
				r := repo(t, h, e.orders)
				o, err := r.GetForDelete(ctx, id)
				if err != nil {
					return err
				}
				if err := r.Delete(ctx, o); err != nil {
					return err
				}
				return fail
			}))
			return err
		}
		create("k-1", "o-v1")
		create("k-2", "o-v2")
		if _, err := e.admin.ExecContext(e.ctx, `INSERT INTO stego_viewers.entries SELECT tenant_id, type, id, actor, now(), now()
 FROM unnest(ARRAY['t1', 't2']) tenant_id, unnest(ARRAY['order', 'item']) type, unnest(ARRAY['o-v1', 'o-v2']) id, unnest(ARRAY['user:a', 'user:b']) actor`); err != nil {
			t.Fatal(err)
		}
		count := func(where string) (n int) {
			t.Helper()
			if err := e.admin.QueryRowContext(e.ctx, "SELECT count(*) FROM stego_viewers.entries WHERE "+where).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		const row = "tenant_id = 't1' AND resource_type = 'order' AND resource_id = 'o-v1'"
		refused := errors.New("refused after the delete")
		if err := remove("k-3", "o-v1", refused); !errors.Is(err, refused) || count("true") != 16 {
			t.Fatalf("a delete that rolled back gave %v and left %d entries, want all 16", err, count("true"))
		}
		if err := remove("k-4", "o-v1", nil); err != nil || count(row) != 0 || count("true") != 14 {
			t.Fatalf("the delete gave %v and left %d entries of the row and %d in all, want none and the 14 others", err, count(row), count("true"))
		}
		// A service with no viewers has no such table, and its delete does not name it.
		e.rt.cfg.Viewers = false
		if _, err := e.admin.ExecContext(e.ctx, "DROP SCHEMA stego_viewers CASCADE"); err != nil {
			t.Fatal(err)
		}
		e.statements.reset()
		if err := remove("k-5", "o-v2", nil); err != nil {
			t.Fatal(err)
		}
		if sent := strings.Join(e.statements.all(), "\n"); strings.Contains(sent, "stego_viewers") || !strings.Contains(sent, "DELETE") {
			t.Errorf("the delete of a service with no viewers sent:\n%s", sent)
		}
	})
}
