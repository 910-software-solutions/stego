package command

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// The proof of the runtime part of ST-STD-TXN-R09 (system principals are subjects, never a bypass) on one database
// of the local PostgreSQL server: a worker decides as its own service account, that subject holds only the
// relations the schema grants it, written for it when its tenant is provisioned, and nothing lets it skip the
// decision. ST-STD-TXN-R09-T02 holds the part at generation.

func TestSystemPrincipalStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R09-T01 A worker decides as its own service account, which holds only the relations its tenant was given, and is refused without them", func(t *testing.T) {
		// The schema grants relations to the service account: a Provision of a tenant stages the worker's own tuple.
		f := newProvisioningFixture(t, nil, TenantSpec{Workers: []string{"sync-partner-orders"}})
		if status, body := f.send("/stego/tenants", "k-r09", `{"tenant_id":"org-r09","admins":[{"subject":"ann"}]}`); status != http.StatusCreated {
			t.Fatalf("the Provision answered %d %s", status, body)
		}
		tenantResource, err := authz.TenantResource(mustTenant(t, "org-r09"))
		if err != nil {
			t.Fatal(err)
		}
		want := "touch " + tenantResource.Type + ":" + tenantResource.ID + "#worker_sync_partner_orders@service_account:sync-partner-orders"
		if got := f.tuples(t, "org-r09"); !slices.Contains(got, want) {
			t.Fatalf("the Provision staged %v, want the worker's own tuple %s", got, want)
		}

		// The worker calls the decision port with its own service-account subject, and the port decides it as it
		// decides any subject: with the relation the worker acts, without it the worker is refused.
		e := newEnv(t)
		e.exec(`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o-1', 'new')`)
		w := e.worker("sync-partner-orders", "sync", nil, e.orders)
		run := func() (string, error) {
			var principal string
			err := RunWorker(e.ctx, e.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(func(ctx context.Context, h *Handle[testProbe]) error {
				principal = h.Principal().Subject().String()
				_, err := updateOrder(ctx, h, e.orders, "o-1", "synced")
				return err
			}))
			return principal, err
		}
		e.decision.setRelations(
			relation(t, "service_account:sync-partner-orders", "view", "t1", "order", "o-1"),
			relation(t, "service_account:sync-partner-orders", "sync", "t1", "order", "o-1"))
		e.decision.taken()
		principal, err := run()
		if err != nil {
			t.Fatalf("the worker with its relations failed: %v", err)
		}
		calls := e.decision.taken()
		if principal != "service_account:sync-partner-orders" || len(calls) == 0 {
			t.Fatalf("the worker ran as %q with %d decisions, want its service account and at least one decision", principal, len(calls))
		}
		for _, c := range calls {
			if c.Subject != "service_account:sync-partner-orders" {
				t.Errorf("the worker asked a decision for the subject %q, want its own service account", c.Subject)
			}
		}
		if n := e.count(`SELECT count(*) FROM orders WHERE tenant_id = 't1' AND id = 'o-1' AND status = 'synced'`); n != 1 {
			t.Fatalf("the allowed write of the worker is not stored")
		}

		e.decision.setRelations()
		e.exec(`UPDATE orders SET status = 'new' WHERE tenant_id = 't1' AND id = 'o-1'`)
		if _, err := run(); !errors.Is(err, ErrRefused) {
			t.Fatalf("the worker without its relations gave %v, want the refused error: a system principal is no bypass", err)
		}
		if n := e.count(`SELECT count(*) FROM orders WHERE tenant_id = 't1' AND id = 'o-1' AND status = 'synced'`); n != 0 {
			t.Fatalf("the refused write of the worker is stored")
		}
		for _, c := range e.decision.taken() {
			if c.Subject != "service_account:sync-partner-orders" {
				t.Errorf("the refused worker asked a decision for the subject %q, want its own service account", c.Subject)
			}
		}
	})
}

// The proof of the runtime part of ST-STD-TXN-R18: the revocation status route, the one route whose decision is not a
// permission, allows only the principal and tenant that made the write, and asks the provider nothing.
// ST-STD-TXN-R18-T01 holds the checking and the router at generation.
func TestRevocationRouteStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R18-T02 The revocation status route answers only the principal and tenant that made the write, with no decision call", func(t *testing.T) {
		r := newRevocationEnv(t, 0, 0)
		location := r.create("u-7@t1", "k-r18", "o-r18", nil).Response.Header.Get(authz.RevocationLocationHeader)
		if !strings.HasPrefix(location, authz.RevocationPath) {
			t.Fatalf("the write answered the location %q, want one under %s", location, authz.RevocationPath)
		}
		before := r.port.decided()
		if answer, body, _ := r.status("u-7@t1", location, ""); answer.Code != http.StatusOK || body["state"] == "" {
			t.Fatalf("the writer reads its revocation as %d %v, want 200 with its state", answer.Code, body)
		}
		for _, who := range []string{"u-8@t1", "u-7@t2"} {
			if answer, _, _ := r.status(who, location, ""); answer.Code != http.StatusNotFound {
				t.Fatalf("%s read the revocation of u-7@t1: %d, want 404", who, answer.Code)
			}
		}
		if answer, _, _ := r.status("u-7@t1", authz.RevocationPath+uuid.NewString(), ""); answer.Code != http.StatusNotFound {
			t.Fatalf("the writer read a revocation that is not one: %d, want 404, the same answer", answer.Code)
		}
		if answer, _, _ := r.status("", location, ""); answer.Code != http.StatusUnauthorized {
			t.Fatalf("a read with no identity answered %d, want 401", answer.Code)
		}
		if n := r.port.decided() - before; n != 0 {
			t.Fatalf("the status route asked the provider %d decisions, want none: its decision is the writer, not a permission", n)
		}
	})
}
