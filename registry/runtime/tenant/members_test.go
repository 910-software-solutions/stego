package tenant

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"go/types"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// person is a stand-in for a principal of the authorization runtime.
type person struct{ seal.PrincipalMark }

func personOf(subject string) person { return person{seal.NewPrincipalMark(subject)} }

// newMembersPG is newPG with the list of members.
func newMembersPG(t *testing.T) *pgEnv {
	t.Helper()
	env := newPG(t)
	text, err := MembersMigration("stego", env.runtime)
	if err != nil {
		t.Fatal(err)
	}
	// The accounts, which account.Migration makes in the same run of the job before this text.
	adminExec(t, env.ownerDB, `CREATE TABLE stego.stego_sign_ins (account_id uuid)`,
		`CREATE TABLE stego.stego_sign_in_changes (change text, account_id uuid, from_account uuid, sign_in bytea)`)
	adminExec(t, env.ownerDB, text)
	return env
}

func (e *pgEnv) members(t *testing.T) *Members {
	t.Helper()
	members, err := NewMembers(e.runtimeDB, "stego", MaxMembersAge)
	if err != nil {
		t.Fatal(err)
	}
	return members
}

// admins makes persons the members of a tenant that Provision makes or that is there already.
func (e *pgEnv) admins(t *testing.T, id string, persons ...string) (removed []string) {
	t.Helper()
	hook := func(ctx context.Context, q Querier, tenant Tenant) (err error) {
		removed, err = SetAdmins(ctx, q, "stego", tenant, persons)
		return err
	}
	ctx := context.Background()
	err := Provision(ctx, e.runtimeDB, "stego", mustRequested(t, id), []Hook{hook})
	if errors.Is(err, ErrProvisioned) {
		err = ChangeAdmins(ctx, e.runtimeDB, "stego", mustRequested(t, id), []Hook{hook})
	}
	if err != nil {
		t.Fatalf("set the administrators of %s: %v", id, err)
	}
	return removed
}

func (e *pgEnv) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := e.db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ids(tenants []Tenant) string {
	list := make([]string, len(tenants))
	for i, t := range tenants {
		list[i] = t.ID()
	}
	return strings.Join(list, ",")
}

func TestMembership(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP04-LC12-T01 A selection gives the tenant of a row of the person, and any other value gives none", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a", "user:b")
		env.admins(t, "t2", "user:b")
		env.admins(t, "retired", "user:a")
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "retired"), nil); err != nil {
			t.Fatal(err)
		}
		members := env.members(t)
		alice := personOf("user:a")
		membership, err := members.Select(ctx, alice, "", "t1")
		if err != nil {
			t.Fatal(err)
		}
		got, err := New(Member(membership, alice))
		if err != nil || got.ID() != "t1" {
			t.Fatalf("the membership gave %v, %v, want t1", got, err)
		}
		// The tenant of another person, one that does not exist, a retired one, and near misses of the own one.
		for _, id := range []string{"t2", "absent", "retired", "", "T1", "t1 ", "t1,t2", "%", "t1' OR '1'='1"} {
			if membership, err := members.Select(ctx, alice, "", id); !errors.Is(err, ErrNotMember) || !membership.IsZero() {
				t.Errorf("the selection of %q gave %v, %v, want ErrNotMember", id, membership, err)
			}
		}
		statements, args := env.statements.log()
		for i, statement := range statements {
			// The driver puts its result formats before the arguments.
			if n := len(args[i]); strings.Contains(statement, "stego_tenants_of") && (strings.Contains(statement, "$2") || args[i][n-1] != "user:a") {
				t.Errorf("a read of the members took %v, want only the person of the principal", args[i])
			}
		}
		if own, err := members.Of(ctx, personOf("user:b")); err != nil || ids(own) != "t1,t2" {
			t.Errorf("the tenants of b are %q, %v, want t1 and t2", ids(own), err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T02 A membership gives no tenant for another principal, and a zero one gives none", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		alice := personOf("user:a")
		membership, err := env.members(t).Select(ctx, alice, "", "t1")
		if err != nil {
			t.Fatal(err)
		}
		for name, source := range map[string]Source{
			"another person":             Member(membership, personOf("user:b")),
			"a zero principal":           Member(membership, person{}),
			"no principal":               Member(membership, nil),
			"a zero membership":          Member(Membership{}, alice),
			"a zero one of nobody":       Member(Membership{}, person{}),
			"a principal that is no one": Member(membership, struct{ seal.Principal }{}),
		} {
			if got, err := New(source); err == nil {
				t.Errorf("%s gave the tenant %v, want none", name, got)
			}
		}
		carried, err := WithMembership(ctx, membership)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := OfRequest(carried, alice); err != nil || got.ID() != "t1" {
			t.Errorf("the request of the member has the tenant %v, %v, want t1", got, err)
		}
		// A request of another person gets nothing from it.
		if got, err := OfRequest(carried, personOf("user:b")); err == nil {
			t.Errorf("the request of another person has the tenant %v, want none", got)
		}
		if got, err := OfRequest(ctx, alice); err == nil {
			t.Errorf("a request with no membership has the tenant %v, want none", got)
		}
		if _, err := WithMembership(ctx, Membership{}); !errors.Is(err, ErrZero) {
			t.Errorf("WithMembership of a zero membership gave %v, want ErrZero", err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T03 The runtime role can neither read nor write the list of members, and calls only its functions", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		for _, statement := range []string{
			"SELECT * FROM stego.stego_members", "SELECT * FROM stego.stego_openings",
			"INSERT INTO stego.stego_members (person, tenant_id) VALUES ('user:x', 't1')",
			"INSERT INTO stego.stego_openings (person, tenant_id) VALUES ('user:x', 't1')",
			"UPDATE stego.stego_members SET person = 'user:x'", "DELETE FROM stego.stego_members", "DELETE FROM stego.stego_openings",
			"SELECT stego.stego_add_member('user:x', 't1')", "SELECT stego.stego_member_room('user:x')",
		} {
			var refused *pgconn.PgError
			if _, err := env.runtimeDB.ExecContext(ctx, statement); !errors.As(err, &refused) || refused.Code != "42501" {
				t.Errorf("%s as the runtime role gave %v, want a refusal for privilege (42501)", statement, err)
			}
		}
		// Each writing function takes only the tenant of its transaction.
		for _, statement := range []string{
			"SELECT * FROM stego.stego_open_tenant('t2', 'user:x', decode(repeat('00', 32), 'hex'), 1, 1)",
			"SELECT * FROM stego.stego_set_admins('t1', '{user:x}')", "SELECT stego.stego_end_members('t1')",
		} {
			if _, err := env.runtimeDB.ExecContext(ctx, statement); err == nil || !strings.Contains(err.Error(), "is not the tenant of the transaction") {
				t.Errorf("%s with no tenant in the transaction gave %v, want a refusal", statement, err)
			}
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_members"); n != 1 {
			t.Errorf("the list holds %d members, want the first one only", n)
		}
		var weak int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM pg_proc WHERE proname LIKE 'stego\\_%' AND (NOT prosecdef"+
			" OR coalesce(array_to_string(proconfig, ';'), '') <> 'search_path=pg_catalog, pg_temp'"+
			" OR has_function_privilege('public', oid, 'EXECUTE'))").Scan(&weak); err != nil || weak != 0 {
			t.Errorf("%d functions lack SECURITY DEFINER or the fixed search_path, or admit everyone (%v)", weak, err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T04 A retired tenant is given to nobody, and its Retire ends the memberships", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		members := env.members(t)
		// The read holds only active tenants, also when nothing ended the memberships of a retired one.
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), nil); err != nil {
			t.Fatal(err)
		}
		if own, err := members.Of(ctx, personOf("user:a")); err != nil || ids(own) != "t2" {
			t.Fatalf("after the retirement the person has %q, %v, want t2", ids(own), err)
		}
		if _, err := members.Select(ctx, personOf("user:a"), "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Fatalf("the selection of the retired tenant gave %v, want ErrNotMember", err)
		}
		end := func(ctx context.Context, q Querier, tenant Tenant) error { return EndMembers(ctx, q, "stego", tenant) }
		if err := ChangeAdmins(ctx, env.runtimeDB, "stego", mustRequested(t, "t2"), []Hook{end}); err == nil {
			t.Error("the members of an active tenant ended")
		}
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t2"), []Hook{end}); err != nil {
			t.Fatal(err)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_members WHERE tenant_id = 't2'"); n != 0 {
			t.Errorf("the list still holds %d members after the Retire", n)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T05 A flood of forged IDs reads the list at most 5 times in 5 s and changes no answer of another person", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a", "user:b")
		members := env.members(t)
		now := time.Unix(1_800_000_000, 0)
		members.now = func() time.Time { return now }
		reads := map[string]int{}
		members.read = func(person string) { reads[person]++ }
		alice, mallory := personOf("user:a"), personOf("user:m")
		if _, err := members.Select(ctx, alice, "", "t1"); err != nil {
			t.Fatal(err)
		}
		for i := range 1000 {
			if _, err := members.Select(ctx, mallory, "", fmt.Sprintf("forged-%d", i)); !errors.Is(err, ErrNotMember) {
				t.Fatalf("a forged ID gave %v", err)
			}
		}
		if reads["user:m"] != 1+MaxMemberReads {
			t.Errorf("the flood read the list %d times, want the first read and %d more", reads["user:m"], MaxMemberReads)
		}
		if _, err := members.Select(ctx, alice, "", "t1"); err != nil || reads["user:a"] != 1 {
			t.Errorf("the flood changed the answer of another person: %v, %d reads", err, reads["user:a"])
		}
		// The cached answer ends with its age.
		now = now.Add(MaxMembersAge)
		if _, err := members.Select(ctx, alice, "", "t1"); err != nil || reads["user:a"] != 2 {
			t.Errorf("after its age the answer was not read again: %v, %d reads", err, reads["user:a"])
		}
	})
	t.Run("ST-SUP-RP04-LC12-T05 A person who was just added is let in at once, and one taken out is out after Forget or the age", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		replica, serving := env.members(t), env.members(t)
		now := time.Unix(1_800_000_000, 0)
		replica.now = func() time.Time { return now }
		bob := personOf("user:b")
		if _, err := replica.Select(ctx, bob, "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Fatalf("a stranger got %v", err)
		}
		env.admins(t, "t1", "user:a", "user:b")
		for _, members := range []*Members{replica, serving} {
			if _, err := members.Select(ctx, bob, "", "t1"); err != nil {
				t.Fatalf("the new member got %v", err)
			}
		}
		removed := env.admins(t, "t1", "user:a")
		if !slices.Equal(removed, []string{"user:b"}) {
			t.Fatalf("the change took out %v, want b", removed)
		}
		serving.Forget(removed...)
		if _, err := serving.Select(ctx, bob, "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("after Forget the removed person got %v", err)
		}
		now = now.Add(MaxMembersAge)
		if _, err := replica.Select(ctx, bob, "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("after the age the removed person got %v on the other replica", err)
		}
		env.admins(t, "t1", "user:a", "user:b")
		if _, err := serving.Select(ctx, bob, "", "t1"); err != nil {
			t.Fatal(err)
		}
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), nil); err != nil {
			t.Fatal(err)
		}
		serving.ForgetTenant("t1")
		if _, err := serving.Select(ctx, bob, "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("after ForgetTenant a member of the retired tenant got %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T05 A read that began before a change does not fill the cache after its Forget", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a", "user:b")
		members := env.members(t)
		bob := personOf("user:b")
		var once sync.Once
		members.read = func(string) {
			once.Do(func() {
				members.Forget(env.admins(t, "t1", "user:a")...)
			})
		}
		if _, err := members.Select(ctx, bob, "", "t1"); err != nil {
			t.Fatalf("the request that came before the change got %v", err)
		}
		if _, err := members.Select(ctx, bob, "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("a request after the change got %v from the read before it", err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T05 Many requests at one time share the read, and a full cache clears", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		members := env.members(t)
		var reads atomic.Int64
		members.read = func(string) { reads.Add(1); time.Sleep(20 * time.Millisecond) }
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				if _, err := members.Select(ctx, personOf("user:a"), "", "t1"); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := reads.Load(); n != 1 {
			t.Errorf("50 requests at one time read the list %d times, want once", n)
		}
		members.read = nil
		for i := range MaxCachedPeople {
			members.people[fmt.Sprint(i)] = &personEntry{}
		}
		if _, err := members.Select(ctx, personOf("user:z"), "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Fatal(err)
		}
		if n := len(members.people); n != 1 || members.held != 0 {
			t.Errorf("the full cache holds %d people and %d tenants after the next answer, want only that one", n, members.held)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T06 A failed read refuses the request and is not kept", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		members := env.members(t)
		adminExec(t, env.ownerDB, "ALTER FUNCTION stego.stego_tenants_of(text) RENAME TO moved")
		if membership, err := members.Select(ctx, personOf("user:a"), "", "t1"); err == nil || errors.Is(err, ErrNotMember) || !membership.IsZero() {
			t.Fatalf("a failed read gave %v, %v, want its error", membership, err)
		}
		if ready, err := MembersReady(ctx, env.runtimeDB, "stego"); err != nil || ready {
			t.Errorf("a database with no function of the list is ready: %v, %v", ready, err)
		}
		adminExec(t, env.ownerDB, "ALTER FUNCTION stego.moved(text) RENAME TO stego_tenants_of")
		if _, err := members.Select(ctx, personOf("user:a"), "", "t1"); err != nil {
			t.Errorf("after the failed read the member got %v", err)
		}
		if ready, err := MembersReady(ctx, env.runtimeDB, "stego"); err != nil || !ready {
			t.Errorf("the database with the list is not ready: %v, %v", ready, err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := env.members(t).Select(canceled, personOf("user:a"), "", "t1"); !errors.Is(err, context.Canceled) {
			t.Errorf("a canceled request got %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T09 Nobody passes 100 memberships, also when many changes run at one time", func(t *testing.T) {
		env := newMembersPG(t)
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_tenants (tenant_id) SELECT 'm' || n FROM generate_series(1, 98) AS n",
			"INSERT INTO stego.stego_members (person, tenant_id) SELECT 'user:a', 'm' || n FROM generate_series(1, 98) AS n")
		var wg sync.WaitGroup
		var limited atomic.Int64
		for i := range 8 {
			target := mustRequested(t, fmt.Sprintf("n%d", i))
			wg.Go(func() {
				err := Provision(ctx, env.runtimeDB, "stego", target, []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
					_, err := SetAdmins(ctx, q, "stego", tenant, []string{"user:a", "user:b"})
					return err
				}})
				switch {
				case errors.Is(err, ErrMemberLimit):
					limited.Add(1)
				case err != nil:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := env.count(t, "SELECT count(*) FROM stego.stego_members WHERE person = 'user:a'"); n != MaxMemberships || limited.Load() != 6 {
			t.Errorf("the person has %d memberships and %d changes were refused, want %d and 6", n, limited.Load(), MaxMemberships)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_tenants WHERE tenant_id LIKE 'n%'"); n != 2 {
			t.Errorf("%d new tenants are in the list, want only the two whose change committed", n)
		}
		if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(sha256.Sum256(nil), limitsOf{1, 1000}, time.Second), opening(t, "own"), given(personOf("user:a")), nil); !errors.Is(err, ErrMemberLimit) {
			t.Errorf("an opening of a person with 100 memberships gave %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T10 The migration text of the list of members runs again with no error, in a schema with any name", func(t *testing.T) {
		env := newPG(t)
		schema := `odd "name'`
		adminExec(t, env.ownerDB, "CREATE SCHEMA "+quoteIdent(schema), "GRANT USAGE ON SCHEMA "+quoteIdent(schema)+" TO "+env.runtime)
		list, err := Migration(schema, env.runtime)
		if err != nil {
			t.Fatal(err)
		}
		text, err := MembersMigration(schema, env.runtime)
		if err != nil {
			t.Fatal(err)
		}
		adminExec(t, env.ownerDB, list, text, list, text)
		if ready, err := MembersReady(ctx, env.runtimeDB, schema); err != nil || !ready {
			t.Errorf("the list of members is not ready: %v, %v", ready, err)
		}
		if strings.Contains(text, "{{") {
			t.Error("the text holds a placeholder")
		}
		for _, name := range []string{"", "a\x00b"} {
			if _, err := MembersMigration(name, env.runtime); err == nil {
				t.Errorf("the schema %q was taken", name)
			}
			if _, err := MembersMigration("stego", name); err == nil {
				t.Errorf("the role %q was taken", name)
			}
		}
	})
}

// opening is the tenant of a decided opening with the ID id.
func opening(t *testing.T, id string) Tenant {
	t.Helper()
	tenant, err := New(Requested(OpenAction, id, decided{seal.NewDecisionMark(id, string(OpenAction))}))
	if err != nil {
		t.Fatal(err)
	}
	return tenant
}

type limitsOf struct{ perPerson, perWindow int }

func openingOf(key [OpeningKeySize]byte, limits limitsOf, lockTimeout time.Duration) Opening {
	return Opening{Schema: "stego", Key: key, PerPerson: limits.perPerson, PerWindow: limits.perWindow, LockTimeout: lockTimeout}
}

func TestSelection(t *testing.T) {
	t.Run("ST-SUP-RP04-LC01-T09 A Membership has no exported field and comes only from the read of Members", func(t *testing.T) {
		scope := typeCheck(t).Scope()
		membership := scope.Lookup("Membership").Type()
		fields := membership.Underlying().(*types.Struct)
		for i := range fields.NumFields() {
			if fields.Field(i).Exported() {
				t.Errorf("Membership has the exported field %s", fields.Field(i).Name())
			}
		}
		var givers []string
		gives := func(name string, sig *types.Signature) {
			for i := range sig.Results().Len() {
				if types.Identical(sig.Results().At(i).Type(), membership) {
					givers = append(givers, name)
				}
			}
		}
		for _, name := range scope.Names() {
			switch object := scope.Lookup(name).(type) {
			case *types.Func:
				gives(name, object.Type().(*types.Signature))
			case *types.TypeName:
				methods := types.NewMethodSet(types.NewPointer(object.Type()))
				for i := range methods.Len() {
					gives(name+"."+methods.At(i).Obj().Name(), methods.At(i).Type().(*types.Signature))
				}
			}
		}
		if strings.Join(givers, ",") != "Members.Select" {
			t.Errorf("%v give a Membership, want only the selection of Members", givers)
		}
	})
	t.Run("ST-SUP-RP04-LC01-T09 A header selects only when it is one value of 1 to 255 visible ASCII characters", func(t *testing.T) {
		for _, id := range []string{"t", "0b9d-1", "a|b", strings.Repeat("x", 255)} {
			if got, err := SelectionOf([]string{id}); err != nil || got != id {
				t.Errorf("%q gave %q, %v", id, got, err)
			}
		}
		for _, values := range [][]string{nil, {}, {""}, {" t"}, {"a b"}, {"t\n"}, {"é"}, {"\x7f"}, {strings.Repeat("x", 256)}, {"t", "t"}, {"t", "u"}} {
			if got, err := SelectionOf(values); !errors.Is(err, ErrNoSelection) || got != "" {
				t.Errorf("%q gave %q, %v, want ErrNoSelection", values, got, err)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC01-T09 A Decision for one action builds the tenant of no other action", func(t *testing.T) {
		actions := []RequestAction{ProvisionAction, RetireAction, AdminsAction, OpenAction}
		for _, for_ := range actions {
			decision := decided{seal.NewDecisionMark("t1", string(for_))}
			for _, asked := range append(actions, "other", "") {
				if _, err := New(Requested(asked, "t1", decision)); (err == nil) != (asked == for_) {
					t.Errorf("a decision for %q asked as %q gave %v", for_, asked, err)
				}
			}
			if _, err := New(Requested(for_, "t2", decision)); err == nil {
				t.Errorf("a decision for t1 built t2 for %q", for_)
			}
		}
	})
}

// given gives principal as the person of an opening, who has an account.
func given(principal seal.Principal) func(context.Context, Querier) (seal.Principal, error) {
	return func(context.Context, Querier) (seal.Principal, error) { return principal, nil }
}

func TestOpenTenant(t *testing.T) {
	ctx := context.Background()
	key := func(name string) [OpeningKeySize]byte { return sha256.Sum256([]byte(name)) }
	// open runs n openings at one time and gives the distinct tenants and the count of each refusal.
	open := func(t *testing.T, env *pgEnv, n int, limits limitsOf, who func(int) (subject, key string)) (tenants map[string]int, limit, busy int) {
		t.Helper()
		var wg sync.WaitGroup
		var mu sync.Mutex
		tenants = map[string]int{}
		for i := range n {
			target := opening(t, fmt.Sprintf("%s-%d", randomSuffix(t), i))
			subject, name := who(i)
			wg.Go(func() {
				got, err := OpenTenant(ctx, env.runtimeDB, openingOf(key(name), limits, 20*time.Second), target, given(personOf(subject)), nil)
				mu.Lock()
				defer mu.Unlock()
				var full *OpenBusy
				switch {
				case err == nil:
					tenants[got.ID()]++
				case errors.Is(err, ErrTenantLimit):
					limit++
				case errors.As(err, &full):
					busy++
					if full.Wait < time.Second || full.Wait > time.Hour {
						t.Errorf("a busy hour asks to wait %s", full.Wait)
					}
				default:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		return tenants, limit, busy
	}
	t.Run("ST-SUP-RP04-LC13-T01 20 openings of one person at one time with 20 keys and the limit 1 make one tenant", func(t *testing.T) {
		env := newMembersPG(t)
		tenants, limit, busy := open(t, env, 20, limitsOf{1, 100}, func(i int) (string, string) { return "user:a", fmt.Sprint(i) })
		if len(tenants) != 1 || limit != 19 || busy != 0 {
			t.Errorf("%d tenants, %d refused by the limit, %d busy, want 1, 19 and 0", len(tenants), limit, busy)
		}
		for table, want := range map[string]int{"stego_tenants": 1, "stego_openings": 1, "stego_members": 1} {
			if n := env.count(t, "SELECT count(*) FROM stego."+table); n != want {
				t.Errorf("%s holds %d rows, want %d", table, n, want)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC13-T02 20 openings at one time with one key give one tenant", func(t *testing.T) {
		env := newMembersPG(t)
		tenants, limit, busy := open(t, env, 20, limitsOf{10, 100}, func(int) (string, string) { return "user:a", "one" })
		if len(tenants) != 1 || limit != 0 || busy != 0 {
			t.Errorf("the tenants are %v, with %d and %d refused, want one tenant for all", tenants, limit, busy)
		}
		// The key of one person is not the key of another.
		if other, _, _ := open(t, env, 1, limitsOf{10, 100}, func(int) (string, string) { return "user:b", "one" }); len(other) != 1 {
			t.Error("another person did not open with the same key")
		} else {
			for id := range other {
				if tenants[id] != 0 {
					t.Error("another person got the tenant of the first with the same key")
				}
			}
		}
	})
	t.Run("ST-SUP-RP04-LC13-T03 Two openings at one time never both take the last place of the hour", func(t *testing.T) {
		env := newMembersPG(t)
		for round := range 5 {
			// Each round leaves one place: the hour holds round+1 tenants and the limit is one more.
			if err := Provision(ctx, env.runtimeDB, "stego", mustRequested(t, fmt.Sprintf("operator-%d", round)), nil); err != nil {
				t.Fatal(err)
			}
			limit := env.count(t, "SELECT count(*) FROM stego.stego_tenants") + 1
			tenants, _, busy := open(t, env, 12, limitsOf{1, limit}, func(i int) (string, string) { return fmt.Sprintf("user:%d-%d", round, i), "k" })
			if len(tenants) != 1 || busy != 11 {
				t.Fatalf("round %d: %d openings took the one place, %d were busy, want 1 and 11", round, len(tenants), busy)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC13-T04 Leaving a tenant frees no place, a Retire does, and the key of a retired tenant opens nothing", func(t *testing.T) {
		env := newMembersPG(t)
		alice, limits := personOf("user:a"), limitsOf{1, 100}
		first, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, time.Second), opening(t, "o1"), given(alice), nil)
		if err != nil {
			t.Fatal(err)
		}
		env.admins(t, "o1", "user:b")
		if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("2"), limits, time.Second), opening(t, "o2"), given(alice), nil); !errors.Is(err, ErrTenantLimit) {
			t.Errorf("after the person left, a second opening gave %v", err)
		}
		if again, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, time.Second), opening(t, "o3"), given(alice), nil); err != nil || again != first {
			t.Errorf("the first key gave %v, %v, want its tenant", again, err)
		}
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "o1"), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, time.Second), opening(t, "o4"), given(alice), nil); !errors.Is(err, ErrRetired) {
			t.Errorf("the key of the retired tenant gave %v", err)
		}
		if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("2"), limits, time.Second), opening(t, "o5"), given(alice), nil); err != nil {
			t.Errorf("after the Retire a new opening gave %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC13-T05 A failed hook, a wait over the lock timeout and a wrong call leave nothing", func(t *testing.T) {
		env := newMembersPG(t)
		alice, limits := personOf("user:a"), limitsOf{1, 100}
		failure := errors.New("the hook fails")
		if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, time.Second), opening(t, "o1"), given(alice),
			[]Hook{func(context.Context, Querier, Tenant) error { return failure }}); !errors.Is(err, failure) {
			t.Fatalf("the failed hook gave %v", err)
		}
		for _, held := range []string{"stego.member:user:a", "stego.openings"} {
			tx, err := env.runtimeDB.BeginTx(ctx, &sql.TxOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", held); err != nil {
				t.Fatal(err)
			}
			var ended *pgconn.PgError
			if _, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, 50*time.Millisecond), opening(t, "o1"), given(alice), nil); !errors.As(err, &ended) || ended.Code != "55P03" {
				t.Errorf("an opening that waits for %s gave %v, want 55P03", held, err)
			}
			_ = tx.Rollback()
		}
		for name, call := range map[string]func() error{
			"a zero tenant": func() error {
				_, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, time.Second), Tenant{}, given(alice), nil)
				return err
			},
			"no person": func() error {
				_, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, time.Second), opening(t, "o1"), given(person{}), nil)
				return err
			},
			"no limit for a person": func() error {
				_, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limitsOf{0, 1}, time.Second), opening(t, "o1"), given(alice), nil)
				return err
			},
			"no limit for the hour": func() error {
				_, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limitsOf{1, 0}, time.Second), opening(t, "o1"), given(alice), nil)
				return err
			},
			"no lock timeout": func() error {
				_, err := OpenTenant(ctx, env.runtimeDB, openingOf(key("1"), limits, 0), opening(t, "o1"), given(alice), nil)
				return err
			},
		} {
			if err := call(); err == nil {
				t.Errorf("%s opened a tenant", name)
			}
		}
		for _, table := range []string{"stego_tenants", "stego_openings", "stego_members"} {
			if n := env.count(t, "SELECT count(*) FROM stego."+table); n != 0 {
				t.Errorf("%s holds %d rows after openings that failed", table, n)
			}
		}
	})
}

func TestSetAdmins(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RC27-OC21-T01 The change makes the members exactly the named persons, and refuses a tenant that is not active", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a", "user:b")
		env.admins(t, "t2", "user:b")
		if removed := env.admins(t, "t1", "user:c", "user:b"); !slices.Equal(removed, []string{"user:a"}) {
			t.Errorf("the change took out %v, want a", removed)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_members WHERE (person, tenant_id) IN (('user:b','t1'),('user:c','t1'),('user:b','t2'))"); n != 3 || env.count(t, "SELECT count(*) FROM stego.stego_members") != 3 {
			t.Errorf("the list does not hold exactly b and c in t1 and b in t2")
		}
		hook := func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := SetAdmins(ctx, q, "stego", tenant, []string{"user:x"})
			return err
		}
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t2"), nil); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"t2", "absent"} {
			if err := ChangeAdmins(ctx, env.runtimeDB, "stego", mustRequested(t, id), []Hook{hook}); !errors.Is(err, ErrNotProvisioned) {
				t.Errorf("the change of %s gave %v, want ErrNotProvisioned", id, err)
			}
		}
		none := func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := SetAdmins(ctx, q, "stego", tenant, nil)
			return err
		}
		if err := ChangeAdmins(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), []Hook{none}); err == nil {
			t.Error("a tenant was left with no administrator")
		}
	})
	t.Run("ST-SUP-RC27-OC21-T01 Changes of two tenants that name the same persons in another order do not block each other", func(t *testing.T) {
		env := newMembersPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		var wg sync.WaitGroup
		for i := range 20 {
			persons := []string{"user:a", "user:b", "user:c"}
			target := mustRequested(t, []string{"t1", "t2"}[i%2])
			if i%4 < 2 {
				slices.Reverse(persons)
			}
			wg.Go(func() {
				if err := ChangeAdmins(ctx, env.runtimeDB, "stego", target, []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
					_, err := SetAdmins(ctx, q, "stego", tenant, persons)
					return err
				}}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	})
}

func TestMovedAccount(t *testing.T) {
	t.Run("ST-SUP-RP04-LC12-T14 An account whose last sign-in moved away gets no place in a tenant", func(t *testing.T) {
		env := newMembersPG(t)
		const moved, other, kept = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_sign_in_changes (change, account_id, from_account) VALUES ('moved', '"+other+"', '"+moved+"'), ('moved', '"+other+"', '"+kept+"')",
			"INSERT INTO stego.stego_sign_ins (account_id) VALUES ('"+other+"'), ('"+kept+"')")
		open := func(account, key string) error {
			_, err := OpenTenant(context.Background(), env.runtimeDB, openingOf(sha256.Sum256([]byte(key)), limitsOf{1, 1000}, time.Second), opening(t, "of-"+key), given(personOf("user:"+account)), nil)
			return err
		}
		var coded interface{ SQLState() string }
		if err := open(moved, "a"); !errors.As(err, &coded) || coded.SQLState() != "40001" {
			t.Errorf("the empty account gave %v, want the state 40001", err)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_members"); n != 0 {
			t.Errorf("%d places were made", n)
		}
		// An account that has a sign-in again, and one with none yet, such as one that a directory made, get theirs.
		for key, account := range map[string]string{"b": kept, "c": "44444444-4444-4444-8444-444444444444"} {
			if err := open(account, key); err != nil {
				t.Errorf("the account %s gave %v", account, err)
			}
		}
	})
}
