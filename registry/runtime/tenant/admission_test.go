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

	"github.com/google/uuid"
)

// newcomer is the person who with a sign-in of that name.
func newcomer(who, signIn string) Newcomer {
	return Newcomer{Principal: personOf(who), SignIn: uuid.NewSHA1(uuid.Nil, []byte(signIn)).String(), Digest: sha256.Sum256([]byte(signIn))}
}

// admission is who coming by the domain d1 as an editor.
func admission(who string) Admission {
	return Admission{Newcomer: newcomer(who, "sign-in of "+who), Way: ByDomain, Source: uuid.NewSHA1(uuid.Nil, []byte("d1")).String(), Roles: []string{"editor"}, MaxMembers: 100}
}

func (e *pgEnv) admit(t *testing.T, id string, a Admission) (already bool, err error) {
	err = e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) (err error) {
		already, err = Admit(ctx, q, "stego", tenant, a)
		return err
	})
	return already, err
}

// remove takes who out of the tenant id as an administrator does.
func (e *pgEnv) remove(t *testing.T, id, who string) {
	t.Helper()
	if err := e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		if err := Block(ctx, q, "stego", tenant, who); err != nil {
			return err
		}
		return SetRoles(ctx, q, "stego", tenant, who, nil)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAdmission(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP04-LC22-T01 A person comes in once with the roles, the way and the sign-in, and a member stays as they are", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		by := admission("user:b")
		var joined, already atomic.Int32
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				switch was, err := env.admit(t, "t1", by); {
				case err != nil:
					t.Error(err)
				case was:
					already.Add(1)
				default:
					joined.Add(1)
				}
			})
		}
		wg.Wait()
		if joined.Load() != 1 || already.Load() != 9 || env.listed(t, "t1") != "user:a=admin user:b=editor" {
			t.Fatalf("%d joined, %d were members, and the members are %q", joined.Load(), already.Load(), env.listed(t, "t1"))
		}
		// Another way gives a member no role more, and an administrator loses none.
		again := by
		again.Way, again.Source, again.Roles = ByDirectory, uuid.NewString(), []string{"manager"}
		for _, who := range []string{"user:a", "user:b"} {
			again.Newcomer = newcomer(who, "another sign-in")
			if was, err := env.admit(t, "t1", again); err != nil || !was {
				t.Errorf("a second way gave %s %t, %v, want a member already", who, was, err)
			}
		}
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=editor" {
			t.Errorf("a second way left %q", got)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_joins WHERE tenant_id = 't1' AND person = 'user:b' AND way = 'domain' AND source_id = '"+by.Source+"' AND sign_in_id = '"+by.SignIn+"'"); n != 1 {
			t.Error("the membership does not hold its way and its sign-in")
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_joins"); n != 1 {
			t.Errorf("%d rows of ways, want one", n)
		}
	})
	t.Run("ST-SUP-RP04-LC22-T02 A person whom an administrator removed comes back by no way, but by an invitation that is made later", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		old := env.invite(t, "t1", "user:a", "old", "editor")
		if _, err := env.admit(t, "t1", admission("user:b")); err != nil {
			t.Fatal(err)
		}
		env.remove(t, "t1", "user:b")
		sameSignIn := admission("user:b2")
		sameSignIn.Newcomer = newcomer("user:b2", "sign-in of user:b")
		otherSignIn := admission("user:b")
		otherSignIn.Newcomer = newcomer("user:b", "another sign-in")
		directory := admission("user:b")
		directory.Way = ByDirectory
		older := admission("user:b")
		older.Way, older.Source = ByInvitation, old
		unknown := older
		unknown.Source = uuid.NewString()
		for name, a := range map[string]Admission{"the domain": admission("user:b"), "a new account of the sign-in": sameSignIn, "another sign-in of the account": otherSignIn,
			"the directory": directory, "an older invitation": older, "an unknown invitation": unknown} {
			if _, err := env.admit(t, "t1", a); !errors.Is(err, ErrBlocked) {
				t.Errorf("%s gave %v, want ErrBlocked", name, err)
			}
		}
		if _, err := env.accept(t, "user:b", "old", 100); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("the secret of an older invitation gave %v, want ErrNoInvitation", err)
		}
		// The block is of this tenant only, and of this person only.
		if _, err := env.admit(t, "t2", admission("user:b")); err != nil {
			t.Errorf("another tenant gave %v", err)
		}
		if _, err := env.admit(t, "t1", admission("user:c")); err != nil {
			t.Errorf("another person gave %v", err)
		}
		env.invite(t, "t1", "user:a", "new", "manager")
		if _, err := env.accept(t, "user:b", "new", 100); err != nil {
			t.Fatalf("an invitation after the removal gave %v", err)
		}
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=manager user:c=editor" || env.count(t, "SELECT count(*) FROM stego.stego_join_blocks") != 0 {
			t.Errorf("the members are %q, and the block stays", got)
		}
		// Who left by their own act comes back, and so does whom the operator names.
		if err := env.setRoles(t, "t1", "user:c"); err != nil {
			t.Fatal(err)
		}
		if _, err := env.admit(t, "t1", admission("user:c")); err != nil {
			t.Errorf("a person who left gave %v", err)
		}
		env.remove(t, "t1", "user:c")
		if err := ChangeAdmins(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := SetAdmins(ctx, q, "stego", tenant, []string{"user:a", "user:c"})
			return err
		}}); err != nil || env.count(t, "SELECT count(*) FROM stego.stego_join_blocks") != 0 {
			t.Errorf("the operator gave %v, or left the block", err)
		}
	})
	t.Run("ST-SUP-RP04-LC22-T06 A person whom an administrator removed is known by each account that their sign-in opened", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		account := func(name string) string { return uuid.NewSHA1(uuid.Nil, []byte(name)).String() }
		// b came with one sign-in, and two others opened the account too: b took one off, and moved one to the account c.
		b, c := "user:"+account("b"), "user:"+account("c")
		if _, err := env.admit(t, "t1", admission(b)); err != nil {
			t.Fatal(err)
		}
		env.remove(t, "t1", b)
		for signIn, accounts := range map[string][2]any{"taken off": {account("b"), nil}, "moved": {account("c"), account("b")}, "of another": {account("d"), nil}} {
			digest := sha256.Sum256([]byte(signIn))
			if _, err := env.ownerDB.Exec("INSERT INTO stego.stego_sign_in_changes (account_id, from_account, sign_in) VALUES ($1, $2, $3)", accounts[0], accounts[1], digest[:]); err != nil {
				t.Fatal(err)
			}
		}
		by := func(who, signIn string) Admission { a := admission(who); a.Newcomer = newcomer(who, signIn); return a }
		for name, a := range map[string]Admission{"the sign-in that was taken off": by("user:"+account("new"), "taken off"), "the sign-in that moved": by(c, "moved")} {
			if _, err := env.admit(t, "t1", a); !errors.Is(err, ErrBlocked) {
				t.Errorf("%s gave %v, want ErrBlocked", name, err)
			}
		}
		if _, err := env.admit(t, "t1", by("user:"+account("d"), "of another")); err != nil {
			t.Errorf("a person with another history gave %v", err)
		}
		// A later invitation admits them, and ends the block of the account that they had.
		invited := by(c, "moved")
		invited.Way, invited.Source = ByInvitation, env.invite(t, "t1", "user:a", "new", "manager")
		if _, err := env.admit(t, "t1", invited); err != nil || env.count(t, "SELECT count(*) FROM stego.stego_join_blocks") != 0 {
			t.Errorf("an invitation after the removal gave %v, or left the block", err)
		}
	})
	t.Run("ST-SUP-RP04-LC22-T07 Whom the operator takes out comes back by a later invitation alone, and one with another role stays", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a", "user:b", "user:c")
		if err := env.setRoles(t, "t1", "user:c", "admin", "editor"); err != nil {
			t.Fatal(err)
		}
		env.admins(t, "t1", "user:a")
		if got := env.listed(t, "t1"); got != "user:a=admin user:c=editor" || env.count(t, "SELECT count(*) FROM stego.stego_join_blocks") != 1 {
			t.Fatalf("the members are %q", got)
		}
		if _, err := env.admit(t, "t1", admission("user:b")); !errors.Is(err, ErrBlocked) {
			t.Errorf("the domain gave %v, want ErrBlocked", err)
		}
		env.invite(t, "t1", "user:a", "later", "editor")
		if _, err := env.accept(t, "user:b", "later", 100); err != nil {
			t.Errorf("a later invitation gave %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC22-T03 A full tenant, a full person, a retired tenant and an admission with a wrong part change nothing", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		full := admission("user:b")
		full.MaxMembers = 1
		if _, err := env.admit(t, "t1", full); !errors.Is(err, ErrTenantFull) {
			t.Errorf("a full tenant gave %v", err)
		}
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_tenants (tenant_id) SELECT 'x' || n FROM generate_series(1, 100) AS n")
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_members (person, tenant_id) SELECT 'user:b', 'x' || n FROM generate_series(1, 100) AS n")
		if _, err := env.admit(t, "t1", admission("user:b")); !errors.Is(err, ErrMemberLimit) {
			t.Errorf("a person with 100 tenants gave %v", err)
		}
		if _, err := env.admit(t, "absent", admission("user:c")); !errors.Is(err, ErrNotProvisioned) {
			t.Errorf("an absent tenant gave %v", err)
		}
		for name, change := range map[string]func(*Admission){
			"the admin role":                func(a *Admission) { a.Roles = []string{"editor", "admin"} },
			"the admin role of a directory": func(a *Admission) { a.Way, a.Roles = ByDirectory, []string{"admin"} },
			"no role":                       func(a *Admission) { a.Roles = nil },
			"nine roles":                    func(a *Admission) { a.Roles = strings.Split("a b c d e f g h i", " ") },
			"no way":                        func(a *Admission) { a.Way = "" },
			"an unknown way":                func(a *Admission) { a.Way = "opening" },
			"no source":                     func(a *Admission) { a.Source = "" },
			"no sign-in":                    func(a *Admission) { a.SignIn = "" },
			"no limit":                      func(a *Admission) { a.MaxMembers = 0 },
			"no person":                     func(a *Admission) { a.Principal = nil },
		} {
			a := admission("user:c")
			change(&a)
			if _, err := env.admit(t, "t1", a); err == nil {
				t.Errorf("an admission with %s was made", name)
			}
		}
		other := mustRequested(t, "x1")
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, _ Tenant) error {
			_, err := Admit(ctx, q, "stego", other, admission("user:c"))
			return err
		}); err == nil {
			t.Error("an admission served a tenant that is not the one of the transaction")
		}
		if got := env.listed(t, "t1"); got != "user:a=admin" || env.count(t, "SELECT count(*) FROM stego.stego_joins") != 0 {
			t.Errorf("the refused admissions left %q", got)
		}
	})
	t.Run("ST-SUP-RP04-LC22-T04 The runtime role can neither read nor write the ways and the blocks, a retired tenant keeps none, and the blocks of an older release get the column of the directories", func(t *testing.T) {
		env := newRolesPG(t)
		env.admins(t, "t1", "user:a")
		for _, who := range []string{"user:b", "user:c"} {
			if _, err := env.admit(t, "t1", admission(who)); err != nil {
				t.Fatal(err)
			}
		}
		env.remove(t, "t1", "user:c")
		for _, statement := range []string{"SELECT 1 FROM stego.stego_joins", "SELECT 1 FROM stego.stego_join_blocks", "DELETE FROM stego.stego_join_blocks",
			"UPDATE stego.stego_joins SET way = 'invitation'"} {
			if _, err := env.runtimeDB.ExecContext(ctx, statement); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("%s gave %v, want permission denied", statement, err)
			}
		}
		var members []MemberRow
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) (err error) {
			members, _, err = MembersOf(ctx, q, "stego", tenant, "", 10)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		ways := make([]string, len(members))
		for i, m := range members {
			ways[i] = fmt.Sprintf("%s %s %s", m.Person, m.Way, m.Source)
		}
		if want := []string{"user:a  ", "user:b domain " + admission("user:b").Source}; !slices.Equal(ways, want) {
			t.Errorf("the ways are %q, want %q", ways, want)
		}
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
			return EndMembers(ctx, q, "stego", tenant)
		}}); err != nil {
			t.Fatal(err)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_joins") + env.count(t, "SELECT count(*) FROM stego.stego_join_blocks"); n != 0 {
			t.Errorf("the retired tenant keeps %d rows", n)
		}
		// A release before the directories made the table with no by_directory, which the change of the admins writes now.
		adminExec(t, env.ownerDB, "ALTER TABLE stego.stego_join_blocks DROP COLUMN by_directory")
		for range 2 {
			env.addRoles(t)
		}
		env.admins(t, "t2", "user:a")
		env.admins(t, "t2", "user:b")
		if n := env.count(t, "SELECT count(*) FROM stego.stego_join_blocks WHERE person = 'user:a' AND NOT by_directory"); n != 1 {
			t.Errorf("the blocks of the older table hold %d rows of the admin whom the operator took out, want 1", n)
		}
	})
}
