package authz

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// grantsRecorder is a recorder that also reads direct grants.
type grantsRecorder struct{ recorder }

func (r *grantsRecorder) Grants(_ context.Context, request GrantRequest) (GrantResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	return GrantResult{Resources: []Resource{{Type: request.ResourceType, ID: request.ResourceIDPrefix + "YQ"}}, Token: tok(1)}, nil
}

func TestGuestsAllowed(t *testing.T) {
	ctx := context.Background()
	env := newPG(t)
	// The function of the migration job, as tenant.SharesMigration makes it, over a table that the test changes.
	for _, statement := range []string{
		"CREATE TABLE authz.choices (tenant_id text PRIMARY KEY, allowed boolean NOT NULL)",
		"INSERT INTO authz.choices VALUES ('t1', true), ('t2', true)",
		`CREATE FUNCTION authz.stego_guests_allowed(p_tenant text) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS
			$$ SELECT allowed FROM authz.choices WHERE tenant_id = p_tenant AND p_tenant = current_setting('app.tenant', true) $$`,
	} {
		if _, err := env.admin.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	choose := func(t *testing.T, allowed bool) {
		t.Helper()
		if _, err := env.admin.ExecContext(ctx, "UPDATE authz.choices SET allowed = $1 WHERE tenant_id = 't1'", allowed); err != nil {
			t.Fatal(err)
		}
	}
	identity := verifiedIdentity(t, "u-42")
	guest, err := Guest(identity)
	if err != nil {
		t.Fatal(err)
	}
	member, err := Person("user", identity)
	if err != nil {
		t.Fatal(err)
	}
	t1 := mustTenant(t, "t1")
	resource, err := NewResource(t1, "document", "a")
	if err != nil {
		t.Fatal(err)
	}
	bound := func(t *testing.T, rt *Runtime, in tenant.Tenant, p Principal) *Handle {
		t.Helper()
		tx, err := tenant.Begin(ctx, env.runtime, in, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		handle, err := rt.Bind(tx, in, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	provider := func() *grantsRecorder {
		return &grantsRecorder{recorder{allow: func(EvaluationRequest) bool { return true },
			search: func(SearchRequest) SearchResult { return SearchResult{Resources: []Resource{resource}} }}}
	}
	// gives is how many of the five ways to ask give the row, and the first error.
	gives := func(h *Handle) (n int, failed error) {
		note := func(ok bool, err error) {
			if ok {
				n++
			}
			if failed == nil {
				failed = err
			}
		}
		rows := []Row{{Resource: resource}}
		one, err := h.Evaluate(ctx, "view", resource, Token{}, nil)
		note(one.Allowed, err)
		page, err := h.List("view", nil).Page(ctx, rows)
		note(len(page) == 1, err)
		each, err := h.EvaluateEach(ctx, []string{"view", "edit"}, rows)
		note(len(each) == 1 && len(each[0]) == 2 && each[0][0] && each[0][1], err)
		if err == nil && (len(each) != 1 || len(each[0]) != 2) {
			t.Errorf("one row with two permissions gave %v", each)
		}
		found, err := h.Search(ctx, "view", "document", nil, Page{})
		note(len(found.Keys) == 1, err)
		granted, err := h.Grants(ctx, "document", "viewer", Page{})
		note(len(granted.Keys) == 1, err)
		return n, failed
	}

	t.Run("ST-SUP-RP06-LC31-T01 Each way to ask of a guest gives nothing while the tenant allows no guests, in a transaction that is open already too, and a member asks as before", func(t *testing.T) {
		choose(t, true)
		asked := provider()
		rt := env.runtimeOf(t, asked, nil)
		if err := rt.GuestsIn("authz"); err != nil {
			t.Fatal(err)
		}
		open, person := bound(t, rt, t1, guest), bound(t, rt, t1, member)
		if n, err := gives(open); n != 5 || err != nil {
			t.Fatalf("a guest gets %d of 5, %v", n, err)
		}
		choose(t, false)
		before := asked.calls
		if n, err := gives(open); n != 0 || err != nil {
			t.Errorf("after the change the open transaction of a guest gets %d, %v, want nothing", n, err)
		}
		if asked.calls != before {
			t.Errorf("the provider was asked %d times for a guest who gets nothing", asked.calls-before)
		}
		if n, err := gives(person); n != 5 || err != nil {
			t.Errorf("a member gets %d of 5, %v", n, err)
		}
		choose(t, true)
		if n, err := gives(open); n != 5 || err != nil {
			t.Errorf("after the change back a guest gets %d of 5, %v", n, err)
		}
	})

	t.Run("ST-SUP-RP06-LC31-T02 A read of the choice that fails is an error and no allow, and a service with no guests gives a guest nothing", func(t *testing.T) {
		choose(t, true)
		rt := env.runtimeOf(t, provider(), nil)
		if err := rt.GuestsIn("nowhere"); err != nil {
			t.Fatal(err)
		}
		if n, err := gives(bound(t, rt, t1, guest)); n != 0 || err == nil || !strings.Contains(err.Error(), "allows guests") {
			t.Errorf("with no function a guest gets %d, %v, want the error", n, err)
		}
		if err := rt.GuestsIn(""); err != nil {
			t.Fatal(err)
		}
		if n, err := gives(bound(t, rt, t1, guest)); n != 0 || err != nil {
			t.Errorf("in a service with no guests a guest gets %d, %v", n, err)
		}
		if n, err := gives(bound(t, rt, t1, member)); n != 5 || err != nil {
			t.Errorf("in a service with no guests a member gets %d of 5, %v", n, err)
		}
	})
}
