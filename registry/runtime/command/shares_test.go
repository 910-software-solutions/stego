package command

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// shared gives sub a share on the order row of the team, as an acceptance leaves it: the share and its tuple.
func (f *rolesFixture) shared(t *testing.T, sub, row string, member bool) {
	t.Helper()
	account := accounttest.ID(memberIssuer, sub)
	if _, err := f.env.admin.ExecContext(f.ctx, "INSERT INTO stego.stego_shares (tenant_id, entity, row_id, person, relation, member, invitation_id) VALUES ($1, 'ent-order', $2, $3, 'viewer', $4, gen_random_uuid())",
		team, row, "user:"+account, member); err != nil {
		t.Fatal(err)
	}
	subject := "guest:" + account
	if member {
		subject = "user:" + account
	}
	f.provider.mu.Lock()
	defer f.provider.mu.Unlock()
	f.provider.tuples[f.order(t, row)+"#viewer@"+subject] = true
}

func (f *rolesFixture) order(t *testing.T, row string) string {
	t.Helper()
	resource, err := authz.NewResource(mustTenant(t, team), "order", row)
	if err != nil {
		t.Fatal(err)
	}
	return resource.Type + ":" + resource.ID
}

// viewers gives who holds the relation viewer on the order row at the provider, as type:sub.
func (f *rolesFixture) viewers(t *testing.T, row string) string {
	t.Helper()
	f.provider.mu.Lock()
	defer f.provider.mu.Unlock()
	var out []string
	for tuple := range f.provider.tuples {
		if subject, ok := strings.CutPrefix(tuple, f.order(t, row)+"#viewer@"); ok {
			for _, sub := range []string{"ann", "bob", "cid", "dan"} {
				subject = strings.Replace(subject, accounttest.ID(memberIssuer, sub), sub, 1)
			}
			out = append(out, subject)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestSharesFollow(t *testing.T) {
	t.Run("ST-SUP-RP04-LC15-T14 Each change of the members changes the tuples of the shares in its transaction: a guest who joins becomes a member there, and who leaves, is removed or is set out loses them", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		for _, sub := range []string{"bob", "cid", "dan"} {
			f.shared(t, sub, "o1", false)
		}
		if got := f.viewers(t, "o1"); got != "guest:bob guest:cid guest:dan" {
			t.Fatalf("the viewers are %q", got)
		}
		f.join(t, "bob", `"editor"`)
		f.join(t, "cid", `"editor"`)
		if got := f.viewers(t, "o1"); got != "guest:dan user:bob user:cid" {
			t.Errorf("after two guests joined the viewers are %q", got)
		}
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "r-1", personBody("bob", ""))
		if got := f.viewers(t, "o1"); got != "guest:dan user:cid" {
			t.Errorf("after the removal the viewers are %q", got)
		}
		f.must(t, http.StatusOK, "", "cid", "POST /stego/members/leave", "l-1", "")
		if got := f.viewers(t, "o1"); got != "guest:dan" {
			t.Errorf("after the leaving the viewers are %q", got)
		}
		// The operator makes a guest the administrator in place of ann, who holds a share too.
		f.shared(t, "ann", "o1", true)
		f.want(t, http.StatusOK, "", "op", "POST /stego/tenants/"+team+"/admins", "a-1", adminsBody("", "dan"))
		f.provider.land(t)
		if got := f.viewers(t, "o1"); got != "user:dan" {
			t.Errorf("after the change of the administrators the viewers are %q", got)
		}
		if n := f.count("SELECT count(*) FROM stego.stego_shares"); n != 1 {
			t.Errorf("%d shares stay, want that of dan", n)
		}
	})

	t.Run("ST-SUP-RC27-OC12-T09 A Retire deletes the shares of the tenant and its invitations to a row", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.shared(t, "bob", "o1", false)
		f.exec("INSERT INTO stego.stego_share_invitations (invitation_id, tenant_id, digest, entity, row_id, relation, inviter, expires_at) VALUES (gen_random_uuid(), '" + team + "', sha256('x'), 'ent-order', 'o1', 'viewer', 'user:a', now() + interval '1 hour')")
		f.want(t, http.StatusOK, "", "op", "POST /stego/tenants/"+team+"/retire", "r-1", "")
		if n := f.count("SELECT (SELECT count(*) FROM stego.stego_shares) + (SELECT count(*) FROM stego.stego_share_invitations)"); n != 0 {
			t.Errorf("the retired tenant keeps %d shares and invitations", n)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T06 Each delete of a row in a command ends its shares and its open invitations, and a delete that does not commit ends none", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.exec("INSERT INTO orders (tenant_id, id, status) VALUES ('team', 'o1', 'open'), ('team', 'o2', 'old'), ('team', 'o3', 'old'), ('team', 'o4', 'open')")
		for _, row := range []string{"o1", "o2", "o3", "o4"} {
			f.shared(t, "bob", row, false)
			f.exec("INSERT INTO stego.stego_share_invitations (invitation_id, tenant_id, digest, entity, row_id, relation, inviter, expires_at) VALUES (gen_random_uuid(), 'team', sha256('" + row + "'), 'ent-order', '" + row + "', 'viewer', 'user:a', now() + interval '1 hour')")
		}
		s := f.orders.spec
		s.Name, s.LockAtMost, s.DeleteRows = "SharedOrder", 10, "DELETE FROM orders WHERE tenant_id = $1 AND id = ANY($2)"
		var err error
		if s.EndShares, err = tenant.EndSharesOf("stego", "ent-order"); err != nil {
			t.Fatal(err)
		}
		orders, err := NewEntity(s)
		if err != nil {
			t.Fatal(err)
		}
		old, err := NewList(orders, ListSpec{Name: "old",
			Read:   "SELECT id, status, version, authz_token FROM orders WHERE tenant_id = $1 AND status = $3 ORDER BY id LIMIT $2",
			Lock:   "SELECT id, status, version, authz_token FROM orders WHERE tenant_id = $1 AND id = ANY($2) AND status = $3 ORDER BY id FOR NO KEY UPDATE",
			Values: DeclaredValues(ListValue{Param: "status"})})
		if err != nil {
			t.Fatal(err)
		}
		f.decision.setAllow(func(string, string, string) bool { return true })
		rt := f.env.runtime(func(c *Config) { c.Entities = []Declared{orders} })
		cmd := f.command("clear", func(s *CommandSpec[testProbe]) { s.Lists = []AnyList{old} }, orders)
		left := func() string {
			var text string
			if err := f.env.admin.QueryRowContext(f.ctx, "SELECT coalesce(string_agg(row_id, ' ' ORDER BY row_id), '') || '|' || (SELECT coalesce(string_agg(row_id, ' ' ORDER BY row_id), '') FROM stego.stego_share_invitations) FROM stego.stego_shares").Scan(&text); err != nil {
				t.Fatal(err)
			}
			return text
		}
		failed := context.Canceled
		one := func(end error) func(context.Context, *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				from, err := repo(t, h, orders).GetForDelete(ctx, "o1")
				if err != nil {
					return err
				}
				if err := repo(t, h, orders).Delete(ctx, from); err != nil {
					return err
				}
				return end
			}
		}
		by := person(t, "user:u-1")
		if _, err := f.runOn(rt, cmd, f.env.request(team, by, "k-1", `{}`), fillOf(one(failed))); err == nil || left() != "o1 o2 o3 o4|o1 o2 o3 o4" {
			t.Fatalf("a delete that failed (%v) left the shares %q", err, left())
		}
		// Each guest who loses a share with the row gets none of their stored answers again, and a member keeps theirs.
		bob := accounttest.ID(memberIssuer, "bob")
		stored := func(principal string) int {
			return f.count("SELECT response_code FROM stego.idempotency_keys WHERE key = 'old' AND principal_id = '" + principal + "'")
		}
		for _, principal := range []string{"guest:" + bob, "user:" + bob, "guest:" + accounttest.ID(memberIssuer, "cid")} {
			f.exec("INSERT INTO stego.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, response_code, response_headers, response_body, locked_at, expires_at) VALUES ('team', '" + principal +
				"', 'old', 'f', 'completed', 201, '{}', 'a row', now(), now() + interval '1 hour')")
		}
		if _, err := f.runOn(rt, cmd, f.env.request(team, by, "k-5", `{}`), fillOf(one(failed))); err == nil || stored("guest:"+bob) != 201 {
			t.Errorf("a delete that failed (%v) left the answer %d", err, stored("guest:"+bob))
		}
		if _, err := f.runOn(rt, cmd, f.env.request(team, by, "k-2", `{}`), fillOf(one(nil))); err != nil || left() != "o2 o3 o4|o2 o3 o4" {
			t.Fatalf("the delete of o1 (%v) left the shares %q", err, left())
		}
		if guest, member, other := stored("guest:"+bob), stored("user:"+bob), stored("guest:"+accounttest.ID(memberIssuer, "cid")); guest != 410 || member != 201 || other != 201 {
			t.Errorf("after the delete the stored answers are %d of the guest, %d of the member and %d of another guest", guest, member, other)
		}
		all := func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := repo(t, h, orders).DeleteAll(ctx, old.With("old"), nil)
			return err
		}
		// A guest deletes no row in a command that declares no permission, one by one or as a list.
		if _, err := f.runOn(rt, cmd, f.env.request(team, person(t, "guest:g-1"), "k-3", `{}`), fillOf(all)); err == nil || left() != "o2 o3 o4|o2 o3 o4" {
			t.Fatalf("the list that a guest deletes (%v) left the shares %q", err, left())
		}
		if _, err := f.runOn(rt, cmd, f.env.request(team, by, "k-4", `{}`), fillOf(all)); err != nil || left() != "o4|o4" {
			t.Fatalf("the delete of a list (%v) left the shares %q", err, left())
		}
		s.Name, s.ResourceType = "Bare", ""
		if _, err := NewEntity(s); err == nil {
			t.Error("an entity with shares and no resource type passes")
		}
	})
}
