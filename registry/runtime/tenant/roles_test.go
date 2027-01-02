package tenant

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// newRolesPG is newMembersPG with the roles of the members and the invitations, whose admin role is admin.
func newRolesPG(t *testing.T) *pgEnv {
	t.Helper()
	env := newMembersPG(t)
	env.addRoles(t)
	return env
}

func (e *pgEnv) addRoles(t *testing.T) {
	t.Helper()
	text, err := MemberRolesMigration("stego", e.runtime, "admin")
	if err != nil {
		t.Fatal(err)
	}
	adminExec(t, e.ownerDB, text)
}

// change runs one hook of ChangeMembers on the tenant id.
func (e *pgEnv) change(t *testing.T, id string, hook Hook) error {
	return ChangeMembers(context.Background(), e.runtimeDB, "stego", mustRequested(t, id), 5*time.Second, []Hook{hook})
}

func (e *pgEnv) setRoles(t *testing.T, id, person string, roles ...string) error {
	return e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		return SetRoles(ctx, q, "stego", tenant, person, roles)
	})
}

// invite makes an invitation of inviter to the tenant id, whose secret is secret, and gives its ID.
func (e *pgEnv) invite(t *testing.T, id, inviter, secret string, roles ...string) string {
	t.Helper()
	made := NewInvitation{ID: uuid.NewString(), Digest: sha256.Sum256([]byte(secret)), Roles: roles, Inviter: inviter, Life: time.Hour, MaxOpen: 100}
	if err := e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		ends, err := Invite(ctx, q, "stego", tenant, made)
		if err == nil && (ends.Before(time.Now().Add(59*time.Minute)) || ends.After(time.Now().Add(61*time.Minute))) {
			t.Errorf("the invitation ends at %s, want one hour from now", ends)
		}
		return err
	}); err != nil {
		t.Fatalf("invite to %s: %v", id, err)
	}
	return made.ID
}

// accept gives what the acceptance of secret by who does, with the roles editor and manager declared.
func (e *pgEnv) accept(t *testing.T, who, secret string, maxMembers int) (accepted Acceptance, err error) {
	digest := sha256.Sum256([]byte(secret))
	target, err := Invited(context.Background(), e.runtimeDB, GivenSecret{Schema: "stego", Digest: digest}, personOf(who))
	if err != nil {
		return Acceptance{}, err
	}
	err = ChangeMembers(context.Background(), e.runtimeDB, "stego", target, 5*time.Second, []Hook{func(ctx context.Context, q Querier, tenant Tenant) (err error) {
		accepted, err = Accept(ctx, q, "stego", tenant, digest, newcomer(who, "sign-in of "+who), []string{"editor", "manager"}, maxMembers)
		return err
	}})
	return accepted, err
}

// listed gives the members of the tenant id as person=roles.
func (e *pgEnv) listed(t *testing.T, id string) string {
	t.Helper()
	target := mustRequested(t, id)
	tx, err := Begin(context.Background(), e.runtimeDB, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	members, _, err := MembersOf(context.Background(), querier{tx: tx}, "stego", target, "", MaxMemberPage)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range members {
		out = append(out, m.Person+"="+strings.Join(m.Roles, "+"))
	}
	return strings.Join(out, " ")
}

func TestInvitation(t *testing.T) {
	t.Run("ST-SUP-RP04-LC14-T01 One invitation admits one person, also when 20 people give its secret at one time", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		id := env.invite(t, "t1", "user:a", "s1", "editor", "manager")
		var joined atomic.Int32
		var who atomic.Value
		var wg sync.WaitGroup
		for i := range 20 {
			person := fmt.Sprintf("user:p%d", i)
			wg.Go(func() {
				switch accepted, err := env.accept(t, person, "s1", 100); {
				case err == nil:
					joined.Add(1)
					who.Store(person)
					if accepted.Again || accepted.Invitation != id || !slices.Equal(accepted.Roles, []string{"editor", "manager"}) {
						t.Errorf("the acceptance gave %+v", accepted)
					}
				case !errors.Is(err, ErrNoInvitation):
					t.Errorf("a late acceptance gave %v, want ErrNoInvitation", err)
				}
			})
		}
		wg.Wait()
		winner, _ := who.Load().(string)
		if want := "user:a=admin " + winner + "=editor+manager"; joined.Load() != 1 || env.listed(t, "t1") != want {
			t.Fatalf("%d people joined and the members are %q, want %q", joined.Load(), env.listed(t, "t1"), want)
		}
		// The same person gets the same answer again, as long as they are a member.
		if again, err := env.accept(t, winner, "s1", 100); err != nil || !again.Again || again.Invitation != id {
			t.Errorf("the second acceptance of %s gave %+v, %v", winner, again, err)
		}
		if err := env.setRoles(t, "t1", winner); err != nil {
			t.Fatal(err)
		}
		if _, err := env.accept(t, winner, "s1", 100); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("a removed person came back with the same secret: %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC14-T02 A secret that is unknown, ended, withdrawn, of a retired tenant or of an undeclared role admits nobody, with one error", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "gone", "user:a")
		env.invite(t, "t1", "user:a", "ended", "editor")
		withdrawn := env.invite(t, "t1", "user:a", "withdrawn", "editor")
		env.invite(t, "t1", "user:a", "undeclared", "auditor")
		env.invite(t, "gone", "user:a", "retired", "editor")
		adminExec(t, env.ownerDB, "UPDATE stego.stego_invitations SET expires_at = now() - interval '1 second' WHERE digest = sha256('ended')")
		for _, want := range []string{InvitationWithdrawn, InvitationWithdrawn} {
			if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
				state, err := Withdraw(ctx, q, "stego", tenant, withdrawn)
				if err == nil && state != want {
					t.Errorf("the withdrawal gave the state %q", state)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		if err := Retire(context.Background(), env.runtimeDB, "stego", mustRequested(t, "gone"), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
			return EndMembers(ctx, q, "stego", tenant)
		}}); err != nil {
			t.Fatal(err)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_invitations WHERE tenant_id = 'gone'") + env.count(t, "SELECT count(*) FROM stego.stego_member_roles WHERE tenant_id = 'gone'"); n != 0 {
			t.Errorf("the retired tenant keeps %d roles and invitations", n)
		}
		for _, secret := range []string{"unknown", "", "ended", "withdrawn", "undeclared", "retired"} {
			if _, err := env.accept(t, "user:b", secret, 100); !errors.Is(err, ErrNoInvitation) {
				t.Errorf("the secret %q gave %v, want ErrNoInvitation", secret, err)
			}
		}
		if got := env.listed(t, "t1"); got != "user:a=admin" {
			t.Errorf("the members are %q", got)
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := Withdraw(ctx, q, "stego", tenant, uuid.NewString())
			return err
		}); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("the withdrawal of an unknown invitation gave %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC14-T03 An open invitation ends when the person who made it loses a role, leaves or is no administrator any more", func(t *testing.T) {
		env := newRolesPG(t)
		for name, lose := range map[string]func(id string) error{
			"loses a role": func(id string) error { return env.setRoles(t, id, "user:m", "editor") },
			"leaves":       func(id string) error { return env.setRoles(t, id, "user:m") },
			"is set out":   func(id string) error { env.admins(t, id, "user:a"); return nil },
		} {
			id := strings.ReplaceAll(name, " ", "-")
			env.admins(t, id, "user:a", "user:m")
			if err := env.setRoles(t, id, "user:m", "admin", "editor", "manager"); err != nil {
				t.Fatal(err)
			}
			env.invite(t, id, "user:m", "of m "+id, "editor")
			env.invite(t, id, "user:a", "of a "+id, "editor")
			if err := lose(id); err != nil {
				t.Fatal(err)
			}
			if _, err := env.accept(t, "user:b", "of m "+id, 100); !errors.Is(err, ErrNoInvitation) {
				t.Errorf("after the inviter %s the invitation gave %v, want ErrNoInvitation", name, err)
			}
			if _, err := env.accept(t, "user:b", "of a "+id, 100); err != nil {
				t.Errorf("after another member %s the invitation gave %v", name, err)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC14-T04 A member, a full tenant and a full person use up no invitation, and the open ones have a limit", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		id := env.invite(t, "t1", "user:a", "s", "editor")
		if _, err := env.accept(t, "user:a", "s", 100); !errors.Is(err, ErrMemberExists) {
			t.Errorf("the own invitation gave %v, want ErrMemberExists", err)
		}
		if _, err := env.accept(t, "user:b", "s", 1); !errors.Is(err, ErrTenantFull) {
			t.Errorf("a full tenant gave %v, want ErrTenantFull", err)
		}
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_tenants (tenant_id) SELECT 'x' || n FROM generate_series(1, 100) AS n")
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_members (person, tenant_id) SELECT 'user:b', 'x' || n FROM generate_series(1, 100) AS n")
		if _, err := env.accept(t, "user:b", "s", 100); !errors.Is(err, ErrMemberLimit) {
			t.Errorf("a person with 100 tenants gave %v, want ErrMemberLimit", err)
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			open, err := OpenInvitations(ctx, q, "stego", tenant)
			if err != nil || len(open) != 1 || open[0].ID != id || open[0].Inviter != "user:a" || !slices.Equal(open[0].Roles, []string{"editor"}) {
				t.Errorf("the open invitations are %+v, %v, want the one", open, err)
			}
			if state, roles, err := InvitationState(ctx, q, "stego", tenant, id); err != nil || state != InvitationOpen || !slices.Equal(roles, []string{"editor"}) {
				t.Errorf("the invitation is %q with %v, %v", state, roles, err)
			}
			_, err = Invite(ctx, q, "stego", tenant, NewInvitation{ID: uuid.NewString(), Digest: sha256.Sum256([]byte("s2")), Roles: []string{"editor"}, Inviter: "user:a", Life: time.Hour, MaxOpen: 1})
			return err
		}); !errors.Is(err, ErrInvitationLimit) {
			t.Errorf("a second open invitation gave %v, want ErrInvitationLimit", err)
		}
		// An invitation that ended leaves its place, and a person of another tenant can make none.
		adminExec(t, env.ownerDB, "UPDATE stego.stego_invitations SET expires_at = now()")
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := Invite(ctx, q, "stego", tenant, NewInvitation{ID: uuid.NewString(), Digest: sha256.Sum256([]byte("s3")), Roles: []string{"editor"}, Inviter: "user:a", Life: time.Hour, MaxOpen: 1})
			return err
		}); err != nil {
			t.Errorf("after the end of the first the second gave %v", err)
		}
		for name, bad := range map[string]NewInvitation{
			"another person": {Roles: []string{"editor"}, Inviter: "user:z", Life: time.Hour, MaxOpen: 9},
			"the admin role": {Roles: []string{"admin"}, Inviter: "user:a", Life: time.Hour, MaxOpen: 9},
			"no role":        {Inviter: "user:a", Life: time.Hour, MaxOpen: 9},
			"a long life":    {Roles: []string{"editor"}, Inviter: "user:a", Life: MaxInvitationLife + 1, MaxOpen: 9},
		} {
			bad.ID, bad.Digest = uuid.NewString(), sha256.Sum256([]byte(name))
			if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
				_, err := Invite(ctx, q, "stego", tenant, bad)
				return err
			}); err == nil {
				t.Errorf("an invitation with %s was made", name)
			}
		}
	})
}

func TestMemberRoles(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP04-LC15-T01 Two administrators who take each other out at one time leave one", func(t *testing.T) {
		env := newRolesPG(t)
		for round := range 100 {
			env.admins(t, "t1", "user:a", "user:b")
			var wg sync.WaitGroup
			errs := make([]error, 2)
			for i, other := range []string{"user:b", "user:a"} {
				wg.Go(func() { errs[i] = env.setRoles(t, "t1", other) })
			}
			wg.Wait()
			if left := env.listed(t, "t1"); left != "user:a=admin" && left != "user:b=admin" || !(errs[0] == nil && errors.Is(errs[1], ErrLastAdmin)) && !(errs[1] == nil && errors.Is(errs[0], ErrLastAdmin)) {
				t.Fatalf("round %d left %q with %v", round, left, errs)
			}
		}
		for _, roles := range [][]string{{}, {"editor"}} {
			env.admins(t, "t1", "user:a")
			if err := env.setRoles(t, "t1", "user:a", roles...); !errors.Is(err, ErrLastAdmin) {
				t.Errorf("the last administrator with the roles %v gave %v, want ErrLastAdmin", roles, err)
			}
		}
		if got := env.listed(t, "t1"); got != "user:a=admin" {
			t.Errorf("a refused change left %q", got)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T02 The runtime role can neither read nor write the roles and the invitations, and its functions serve the tenant of the transaction only", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:b")
		invitation := env.invite(t, "t2", "user:b", "s", "editor")
		for _, statement := range []string{"SELECT 1 FROM stego.stego_member_roles", "SELECT 1 FROM stego.stego_invitations", "DELETE FROM stego.stego_member_roles",
			"INSERT INTO stego.stego_member_roles VALUES ('t1', 'user:a', 'editor')", "UPDATE stego.stego_invitations SET withdrawn_at = NULL",
			"SELECT stego.stego_drop_member('t1', 'user:a')", "SELECT stego.stego_end_invitations('t2', 'user:b')", "SELECT stego.stego_add_member('user:z', 't1')"} {
			if _, err := env.runtimeDB.ExecContext(ctx, statement); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("%s gave %v, want permission denied", statement, err)
			}
		}
		other := mustRequested(t, "t2")
		for name, hook := range map[string]Hook{
			"SetRoles": func(ctx context.Context, q Querier, _ Tenant) error {
				return SetRoles(ctx, q, "stego", other, "user:b", []string{"admin", "editor"})
			},
			"Withdraw": func(ctx context.Context, q Querier, _ Tenant) error {
				_, err := Withdraw(ctx, q, "stego", other, invitation)
				return err
			},
			"InvitationState": func(ctx context.Context, q Querier, _ Tenant) error {
				_, _, err := InvitationState(ctx, q, "stego", other, invitation)
				return err
			},
		} {
			if err := env.change(t, "t1", hook); err == nil {
				t.Errorf("%s served a tenant that is not the one of the transaction", name)
			}
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, _ Tenant) error {
			roles, err := RolesOf(ctx, q, "stego", other, "user:b")
			members, _, err2 := MembersOf(ctx, q, "stego", other, "", 10)
			open, err3 := OpenInvitations(ctx, q, "stego", other)
			if len(roles)+len(members)+len(open) != 0 {
				t.Errorf("a transaction of t1 read %v, %v and %v of t2", roles, members, open)
			}
			return errors.Join(err, err2, err3)
		}); err != nil {
			t.Error(err)
		}
		if err := env.setRoles(t, "t1", "user:b", "editor"); !errors.Is(err, ErrNoMember) {
			t.Errorf("a member of another tenant gave %v, want ErrNoMember", err)
		}
		if err := env.setRoles(t, "absent", "user:b", "editor"); !errors.Is(err, ErrNotProvisioned) {
			t.Errorf("an absent tenant gave %v, want ErrNotProvisioned", err)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T03 The change of the administrators of a pod of the release before keeps who has another role", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a", "user:b")
		// Each member of the release with no roles is an administrator.
		env.addRoles(t)
		env.addRoles(t)
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=admin" {
			t.Fatalf("the migration gave the roles %q", got)
		}
		if err := env.setRoles(t, "t1", "user:b", "admin", "editor"); err != nil {
			t.Fatal(err)
		}
		if removed := env.admins(t, "t1", "user:c"); !slices.Equal(removed, []string{"user:a", "user:b"}) && !slices.Equal(removed, []string{"user:b", "user:a"}) {
			t.Errorf("the change took the admin role of %v, want a and b", removed)
		}
		if got := env.listed(t, "t1"); got != "user:b=editor user:c=admin" {
			t.Errorf("after the change the roles are %q", got)
		}
		// A person who opens a tenant is its administrator.
		if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(sha256.Sum256([]byte("k")), limitsOf{perPerson: 1, perWindow: 10}, time.Second), opening(t, "new"), given(personOf("user:d")), nil); err != nil {
			t.Fatal(err)
		}
		if got := env.listed(t, "new"); got != "user:d=admin" {
			t.Errorf("the opened tenant has %q", got)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T04 Changes of many tenants that add the same people in another order do not wait on each other for ever", func(t *testing.T) {
		env := newRolesPG(t)
		for _, id := range []string{"t1", "t2"} {
			env.admins(t, id, "user:a")
			for i := range 10 {
				env.invite(t, id, "user:a", fmt.Sprintf("%s-%d", id, i), "editor")
			}
		}
		var wg sync.WaitGroup
		for i := range 10 {
			for _, id := range []string{"t1", "t2"} {
				wg.Go(func() {
					if _, err := env.accept(t, fmt.Sprintf("user:p%d", i), fmt.Sprintf("%s-%d", id, i), 100); err != nil && !errors.Is(err, ErrMemberExists) && !errors.Is(err, ErrNoInvitation) {
						// Another change may have taken the person out first, and then the older invitation admits them no more.
						t.Errorf("an acceptance of %s gave %v", id, err)
					}
				})
			}
			wg.Go(func() {
				// Each change names all of them, from another one on, so it takes nobody out: whom the operator takes out
				// does not come in by an older invitation (ST-SUP-RP04-LC22-T02).
				persons := []string{"user:a"}
				for n := range 10 {
					persons = append(persons, fmt.Sprintf("user:p%d", (i+n)%10))
				}
				if err := ChangeAdmins(ctx, env.runtimeDB, "stego", mustRequested(t, []string{"t1", "t2"}[i%2]), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
					_, err := SetAdmins(ctx, q, "stego", tenant, persons)
					return err
				}}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	})
	t.Run("ST-SUP-RP04-LC15-T05 The list of members comes in pages in the order of the persons, with the invitation of each", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		invitation := env.invite(t, "t1", "user:a", "s", "manager", "editor")
		if _, err := env.accept(t, "user:B", "s", 100); err != nil {
			t.Fatal(err)
		}
		// Byte order, whatever the collation of the database is: B comes before a.
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			first, more, err := MembersOf(ctx, q, "stego", tenant, "", 1)
			if err != nil || !more || len(first) != 1 || first[0].Person != "user:B" || !slices.Equal(first[0].Roles, []string{"editor", "manager"}) || first[0].Way != ByInvitation || first[0].Source != invitation {
				t.Errorf("the first page is %+v, %t, %v", first, more, err)
			}
			second, more, err := MembersOf(ctx, q, "stego", tenant, "user:B", 1)
			if err != nil || more || len(second) != 1 || second[0].Person != "user:a" || second[0].Way != "" || time.Since(second[0].AddedAt) > time.Hour {
				t.Errorf("the second page is %+v, %t, %v", second, more, err)
			}
			for _, limit := range []int{0, MaxMemberPage + 1} {
				if _, _, err := MembersOf(ctx, q, "stego", tenant, "", limit); err == nil {
					t.Errorf("a page of %d was read", limit)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T06 The text of the roles takes a schema with any name and refuses an admin role that is no relation", func(t *testing.T) {
		env := newPG(t)
		schema := `odd "name'`
		adminExec(t, env.ownerDB, "CREATE SCHEMA "+quoteIdent(schema), "GRANT USAGE ON SCHEMA "+quoteIdent(schema)+" TO "+env.runtime)
		list, err := Migration(schema, env.runtime)
		if err != nil {
			t.Fatal(err)
		}
		members, err := MembersMigration(schema, env.runtime)
		if err != nil {
			t.Fatal(err)
		}
		roles, err := MemberRolesMigration(schema, env.runtime, "admin")
		if err != nil {
			t.Fatal(err)
		}
		adminExec(t, env.ownerDB, list, members)
		if ready, err := MemberRolesReady(ctx, env.runtimeDB, schema); err != nil || ready {
			t.Errorf("before the text the roles are ready: %t, %v", ready, err)
		}
		adminExec(t, env.ownerDB, roles, members, roles)
		if ready, err := MemberRolesReady(ctx, env.runtimeDB, schema); err != nil || !ready {
			t.Errorf("after the text the roles are ready: %t, %v", ready, err)
		}
		for _, role := range []string{"", "Admin", "a'b", "a b", strings.Repeat("a", 65)} {
			if _, err := MemberRolesMigration("stego", env.runtime, role); err == nil {
				t.Errorf("the admin role %q was taken", role)
			}
		}
	})
}
