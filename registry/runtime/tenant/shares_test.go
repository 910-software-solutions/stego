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
	"github.com/jackc/pgx/v5/pgconn"
)

// newSharesPG is newRolesPG with the shares of rows. The rows are of the entity e1.
func newSharesPG(t *testing.T) *pgEnv {
	t.Helper()
	env := newRolesPG(t)
	env.addShares(t)
	return env
}

func (e *pgEnv) addShares(t *testing.T) {
	t.Helper()
	text, err := SharesMigration("stego", e.runtime, true)
	if err != nil {
		t.Fatal(err)
	}
	// The accounts, which account.Migration makes in the same run of the job before these texts.
	adminExec(t, e.ownerDB, `CREATE TABLE IF NOT EXISTS stego.stego_sign_ins (account_id uuid)`,
		`CREATE TABLE IF NOT EXISTS stego.stego_sign_in_changes (change text, account_id uuid, from_account uuid, sign_in bytea)`, text, text)
}

var testLimits = ShareLimits{Guests: 100, RowPeople: 100, PersonShares: DefaultPersonShares, Tenants: DefaultShareTenants}

// inviteTo makes an invitation of user:a to the row of the tenant id, whose secret is secret, and gives its ID.
func (e *pgEnv) inviteTo(t *testing.T, id, inviter, row, relation, secret string) (string, error) {
	t.Helper()
	made := RowInvitation{SharedRow: SharedRow{Entity: "e1", Row: row, Relation: relation}, ID: uuid.NewString(),
		Digest: sha256.Sum256([]byte(secret)), Inviter: inviter, Life: time.Hour, MaxOpen: 100}
	return made.ID, e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		_, err := InviteToRow(ctx, q, "stego", tenant, made)
		return err
	})
}

// take gives what the acceptance of secret by who does.
func (e *pgEnv) take(t *testing.T, who, secret string, limits ShareLimits) (member, again bool, err error) {
	invited, err := InvitedTo(context.Background(), e.runtimeDB, GivenSecret{Schema: "stego", Digest: sha256.Sum256([]byte(secret))}, personOf(who))
	if err != nil {
		return false, false, err
	}
	err = ChangeMembers(context.Background(), e.runtimeDB, "stego", invited.Tenant, 5*time.Second, []Hook{func(ctx context.Context, q Querier, tenant Tenant) (err error) {
		member, again, err = AcceptToRow(ctx, q, "stego", tenant, invited.ID, newcomer(who, "sign-in of "+who), limits)
		return err
	}})
	return member, again, err
}

// share gives who the relation viewer on the row of the tenant id, by an invitation of user:a.
func (e *pgEnv) share(t *testing.T, id, who, row string) {
	t.Helper()
	secret := uuid.NewString()
	if _, err := e.inviteTo(t, id, "user:a", row, "viewer", secret); err != nil {
		t.Fatalf("invite to %s of %s: %v", row, id, err)
	}
	if _, _, err := e.take(t, who, secret, testLimits); err != nil {
		t.Fatalf("share %s of %s with %s: %v", row, id, who, err)
	}
}

func (e *pgEnv) guests(t *testing.T) *Members {
	t.Helper()
	members, err := NewMembersAndGuests(e.runtimeDB, "stego", MaxMembersAge)
	if err != nil {
		t.Fatal(err)
	}
	return members
}

// settle settles the shares of the tenant id after change, and gives the changes as person row state, in order.
func (e *pgEnv) settle(t *testing.T, id string, change Hook, persons ...string) string {
	t.Helper()
	var out []string
	if err := e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		if err := change(ctx, q, tenant); err != nil {
			return err
		}
		changes, err := SettleShares(ctx, q, "stego", tenant, persons...)
		for _, c := range changes {
			out = append(out, fmt.Sprintf("%s %s %s ended:%t", c.Person, c.Row, c.Relation, c.Ended))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (e *pgEnv) kept(t *testing.T, id string) string {
	t.Helper()
	target := mustRequested(t, id)
	tx, err := Begin(context.Background(), e.runtimeDB, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var out []string
	var after ShareRow
	for {
		shares, more, err := SharesIn(context.Background(), querier{tx: tx}, "stego", target, ShareFilter{}, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range shares {
			out = append(out, fmt.Sprintf("%s:%s member:%t", s.Row, s.Person, s.Member))
		}
		if !more {
			return strings.Join(out, ", ")
		}
		after = shares[len(shares)-1]
	}
}

func TestShares(t *testing.T) {
	ctx := context.Background()
	nothing := func(context.Context, Querier, Tenant) error { return nil }

	t.Run("ST-SUP-RP04-LC23-T01 A live share admits its person to the tenant of its row as a guest, and to no other tenant", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		env.share(t, "t1", "user:g", "r1")
		members := env.guests(t)
		membership, err := members.Select(ctx, personOf("user:g"), "", "t1")
		if err != nil {
			t.Fatal(err)
		}
		in, err := WithMembership(ctx, membership)
		if err != nil || !AsGuest(in) {
			t.Fatalf("the request is one of a guest: %t, %v", AsGuest(in), err)
		}
		if got, err := OfRequest(in, personOf("guest:g")); err != nil || got.ID() != "t1" {
			t.Errorf("the guest gets the tenant %q, %v", got.ID(), err)
		}
		// A code path that takes the guest for a member gets no tenant, and neither does another guest.
		for _, other := range []string{"user:g", "guest:h", "user:a"} {
			if got, err := OfRequest(in, personOf(other)); err == nil {
				t.Errorf("%s gets the tenant %q from the share of a guest", other, got.ID())
			}
		}
		if _, err := members.Select(ctx, personOf("user:g"), "", "t2"); !errors.Is(err, ErrNotMember) {
			t.Errorf("the guest of t1 in t2 gave %v, want ErrNotMember", err)
		}
		if own, err := members.Of(ctx, personOf("user:g")); err != nil || len(own) != 0 {
			t.Errorf("the list of the memberships of a guest is %v, %v, want none", ids(own), err)
		}
		// The administrator is a member, also with a share.
		env.share(t, "t1", "user:a", "r1")
		admin, err := members.Select(ctx, personOf("user:a"), "", "t1")
		if err != nil {
			t.Fatal(err)
		}
		if in, _ := WithMembership(ctx, admin); AsGuest(in) {
			t.Error("a member with a share is taken for a guest")
		}
		// A release that knows no guest reads the list of members alone, so it admits none.
		if _, err := env.members(t).Select(ctx, personOf("user:g"), "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("a service with no guests gave the guest %v, want ErrNotMember", err)
		}
		// The end of the last share ends the way in.
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			member, err := EndShare(ctx, q, "stego", tenant, "user:g", SharedRow{Entity: "e1", Row: "r1", Relation: "viewer"})
			if member {
				t.Error("the ended share says that the guest is a member")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		members.Forget("user:g")
		if _, err := members.Select(ctx, personOf("user:g"), "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("after the end of the share the selection gave %v, want ErrNotMember", err)
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := EndShare(ctx, q, "stego", tenant, "user:g", SharedRow{Entity: "e1", Row: "r1", Relation: "viewer"})
			return err
		}); !errors.Is(err, ErrNoShare) {
			t.Errorf("the second end gave %v, want ErrNoShare", err)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T02 One invitation gives one person one share, and each secret that is no longer good gives nobody one", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a", "user:m")
		env.admins(t, "gone", "user:a")
		if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "one"); err != nil {
			t.Fatal(err)
		}
		var shared atomic.Int32
		var wg sync.WaitGroup
		var winner atomic.Value
		for i := range 10 {
			wg.Go(func() {
				who := fmt.Sprintf("user:p%d", i)
				switch _, again, err := env.take(t, who, "one", testLimits); {
				case err == nil && !again:
					shared.Add(1)
					winner.Store(who)
				case !errors.Is(err, ErrNoInvitation):
					t.Errorf("a late acceptance gave %v, want ErrNoInvitation", err)
				}
			})
		}
		wg.Wait()
		who, _ := winner.Load().(string)
		if want := "r1:" + who + " member:false"; shared.Load() != 1 || env.kept(t, "t1") != want {
			t.Fatalf("%d people got the share and the shares are %q, want %q", shared.Load(), env.kept(t, "t1"), want)
		}
		if _, again, err := env.take(t, who, "one", testLimits); err != nil || !again {
			t.Errorf("the same person with the same secret gets again:%t, %v", again, err)
		}
		// A share that ended does not come back by the same secret.
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := EndShare(ctx, q, "stego", tenant, who, SharedRow{Entity: "e1", Row: "r1", Relation: "viewer"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		withdrawn := ""
		for secret, at := range map[string][2]string{"used": {"t1", "user:a"}, "withdrawn": {"t1", "user:a"}, "ended": {"t1", "user:a"}, "retired": {"gone", "user:a"},
			"of a former member": {"t1", "user:m"}, "older than the removal": {"t1", "user:a"}, "of a deleted row": {"t1", "user:a"}} {
			if secret == "used" {
				continue
			}
			row := "r2"
			if secret == "of a deleted row" {
				row = "r3"
			}
			id, err := env.inviteTo(t, at[0], at[1], row, "viewer", secret)
			if err != nil {
				t.Fatal(err)
			}
			if secret == "withdrawn" {
				withdrawn = id
			}
		}
		adminExec(t, env.ownerDB, "UPDATE stego.stego_share_invitations SET expires_at = now() - interval '1 second' WHERE digest = sha256('ended')")
		end, err := EndSharesOf("stego", "e1")
		if err != nil {
			t.Fatal(err)
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			if err := WithdrawToRow(ctx, q, "stego", tenant, withdrawn); err != nil {
				return err
			}
			if err := WithdrawToRow(ctx, q, "stego", tenant, withdrawn); !errors.Is(err, ErrNoInvitation) {
				t.Errorf("the second withdrawal gave %v", err)
			}
			if _, err := q.ExecContext(ctx, end, tenant.ID(), []string{"r3"}); err != nil {
				return err
			}
			return Block(ctx, q, "stego", tenant, "user:b")
		}); err != nil {
			t.Fatal(err)
		}
		env.admins(t, "t1", "user:a")
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "gone"), nil); err != nil {
			t.Fatal(err)
		}
		for secret, person := range map[string]string{"one": who, "withdrawn": "user:c", "ended": "user:c", "retired": "user:c", "of a former member": "user:c",
			"older than the removal": "user:b", "of a deleted row": "user:c", "unknown": "user:c"} {
			if _, _, err := env.take(t, person, secret, testLimits); !errors.Is(err, ErrNoInvitation) {
				t.Errorf("the secret %q gave %v, want ErrNoInvitation", secret, err)
			}
		}
		if got := env.kept(t, "t1"); got != "" {
			t.Errorf("the shares are %q, want none", got)
		}
		// An administrator who invites a removed person again lets them in, and a guest cannot invite.
		env.share(t, "t1", "user:b", "r1")
		if _, err := env.inviteTo(t, "t1", "user:b", "r1", "viewer", "of a guest"); !errors.Is(err, ErrNoMember) {
			t.Errorf("the invitation of a guest gave %v, want ErrNoMember", err)
		}
		if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "twice"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.take(t, "user:b", "twice", testLimits); !errors.Is(err, ErrShareExists) {
			t.Errorf("a second share of one relation on one row gave %v, want ErrShareExists", err)
		}
	})

	t.Run("ST-SUP-RP04-LC15-T13 The end of a membership ends the shares of the person and their open invitations, and a new member keeps their shares as a member", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a")
		env.share(t, "t1", "user:g", "r1")
		env.share(t, "t1", "user:h", "r1")
		join := func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := Admit(ctx, q, "stego", tenant, admission("user:g"))
			return err
		}
		if got := env.settle(t, "t1", join, "user:g"); got != "user:g r1 viewer ended:false" {
			t.Errorf("the person who joined changes %q", got)
		}
		if got := env.settle(t, "t1", nothing, "user:g"); got != "" {
			t.Errorf("a second settling changes %q", got)
		}
		if got := env.kept(t, "t1"); got != "r1:user:g member:true, r1:user:h member:false" {
			t.Errorf("the shares are %q", got)
		}
		if _, err := env.inviteTo(t, "t1", "user:g", "r1", "viewer", "of g"); err != nil {
			t.Fatal(err)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_share_invitations WHERE accepted_by IS NULL"); n != 1 {
			t.Fatalf("%d open invitations", n)
		}
		// No share gives a person who was taken out a way back in, also before it is settled.
		if err := env.setRoles(t, "t1", "user:g"); err != nil {
			t.Fatal(err)
		}
		if _, err := env.guests(t).Select(ctx, personOf("user:g"), "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("a person who was taken out came back as a guest: %v", err)
		}
		if got := env.settle(t, "t1", nothing); got != "user:g r1 viewer ended:true" {
			t.Errorf("the end of the membership changes %q", got)
		}
		if got := env.kept(t, "t1"); got != "r1:user:h member:false" {
			t.Errorf("the shares are %q, want that of the other guest only", got)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_share_invitations WHERE accepted_by IS NULL"); n != 0 {
			t.Errorf("%d invitations of the person who left stay open", n)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T03 The runtime role reads and writes the shares only through the functions, each for the tenant of its transaction", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a")
		env.share(t, "t1", "user:g", "r1")
		for _, statement := range []string{"SELECT * FROM stego.stego_shares", "SELECT * FROM stego.stego_share_invitations", "DELETE FROM stego.stego_shares",
			"INSERT INTO stego.stego_shares VALUES ('t1', 'e1', 'r2', 'user:g', 'viewer', false, gen_random_uuid())", "UPDATE stego.stego_shares SET member = true"} {
			var refused *pgconn.PgError
			if _, err := env.runtimeDB.ExecContext(ctx, statement); !errors.As(err, &refused) || refused.Code != "42501" {
				t.Errorf("%s as the runtime role gave %v, want a refusal for privilege (42501)", statement, err)
			}
		}
		id := uuid.NewString()
		for _, call := range []string{"stego_settle_shares('t1', NULL)", "stego_end_share('t1', 'e1', 'r1', 'user:g', 'viewer')", "stego_end_shares_of('t1', 'e1', '{r1}')",
			"stego_end_shares('t1')", "stego_invite_to_row('t1', '" + id + "', 'user:a', sha256('x'), 'e1', 'r1', 'viewer', 60, 10)", "stego_withdraw_to_row('t1', '" + id + "')",
			"stego_accept_to_row('t1', '" + id + "', 'user:g', sha256('x'), 1, 1, 1, 1)"} {
			if err := ChangeMembers(ctx, env.runtimeDB, "stego", mustRequested(t, "t2"), 5*time.Second, []Hook{func(ctx context.Context, q Querier, _ Tenant) error {
				_, err := q.ExecContext(ctx, "SELECT * FROM stego."+call)
				return err
			}}); errors.Is(err, ErrNotProvisioned) {
				env.admins(t, "t2", "user:a")
			}
			if err := env.change(t, "t2", func(ctx context.Context, q Querier, _ Tenant) error {
				_, err := q.ExecContext(ctx, "SELECT * FROM stego."+call)
				return err
			}); err == nil || !strings.Contains(err.Error(), "is not the tenant of the transaction") {
				t.Errorf("%s in a transaction of t2 gave %v, want a refusal", call, err)
			}
		}
		for _, call := range []string{"stego_shares_page('t1', NULL, NULL, NULL, NULL, 10)", "stego_invitations_to_rows('t1', NULL, NULL, NULL)"} {
			if n := env.runtimeCount(t, "t2", "SELECT count(*) FROM stego."+call); n != 0 {
				t.Errorf("%s in a transaction of t2 gives %d rows of t1", call, n)
			}
		}
		if got := env.kept(t, "t1"); got != "r1:user:g member:false" {
			t.Errorf("the shares are %q", got)
		}
		var weak int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM pg_proc WHERE proname LIKE 'stego\\_%' AND (NOT prosecdef"+
			" OR coalesce(array_to_string(proconfig, ';'), '') <> 'search_path=pg_catalog, pg_temp'"+
			" OR has_function_privilege('public', oid, 'EXECUTE'))").Scan(&weak); err != nil || weak != 0 {
			t.Errorf("%d functions lack SECURITY DEFINER or the fixed search_path, or admit everyone (%v)", weak, err)
		}
		if ready, err := SharesReady(ctx, env.runtimeDB, "stego"); err != nil || !ready {
			t.Errorf("the shares are ready: %t, %v", ready, err)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T04 Each limit of the shares refuses the next one and changes nothing", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		env.share(t, "t1", "user:g", "r1")
		for name, c := range map[string]struct {
			tenant, who, row string
			limit            func(*ShareLimits)
		}{
			"the shares of a person in a tenant": {"t1", "user:g", "r2", func(l *ShareLimits) { l.PersonShares = 1 }},
			"the people of a row":                {"t1", "user:h", "r1", func(l *ShareLimits) { l.RowPeople = 1 }},
			"the guests of a tenant":             {"t1", "user:h", "r2", func(l *ShareLimits) { l.Guests = 1 }},
			"the tenants of a person":            {"t2", "user:g", "r1", func(l *ShareLimits) { l.Tenants = 1 }},
		} {
			if _, err := env.inviteTo(t, c.tenant, "user:a", c.row, "viewer", name); err != nil {
				t.Fatal(err)
			}
			limits := testLimits
			c.limit(&limits)
			if _, _, err := env.take(t, c.who, name, limits); !errors.Is(err, ErrShareLimit) {
				t.Errorf("%s over its limit gave %v, want ErrShareLimit", name, err)
			}
		}
		if got := env.kept(t, "t1") + env.kept(t, "t2"); got != "r1:user:g member:false" {
			t.Errorf("the shares are %q", got)
		}
		// A member is no guest, so the limit of the guests does not hold them back.
		if _, err := env.inviteTo(t, "t1", "user:a", "r2", "viewer", "member"); err != nil {
			t.Fatal(err)
		}
		limits := testLimits
		limits.Guests = 1
		if member, _, err := env.take(t, "user:a", "member", limits); err != nil || !member {
			t.Errorf("a member gets the share: %t, %v", member, err)
		}
		if err := (ShareLimits{Guests: 1, RowPeople: 1, PersonShares: 1}).Check(); err == nil {
			t.Error("a limit of 0 passes")
		}
	})

	t.Run("ST-SUP-RP04-LC23-T05 The shares and the invitations of a row end with the row, those of a tenant with the tenant, and a service without members has them too", func(t *testing.T) {
		env := newMembersPG(t)
		env.addShares(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		env.share(t, "t1", "user:g", "r1")
		env.share(t, "t1", "user:g", "r2")
		env.share(t, "t2", "user:g", "r1")
		if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "open"); err != nil {
			t.Fatal(err)
		}
		end, err := EndSharesOf("stego", "e1")
		if err != nil {
			t.Fatal(err)
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := q.ExecContext(ctx, end, tenant.ID(), []string{"r1"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got := env.kept(t, "t1") + " | " + env.kept(t, "t2"); got != "r2:user:g member:false | r1:user:g member:false" {
			t.Errorf("after the delete of r1 of t1 the shares are %q", got)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_share_invitations WHERE tenant_id = 't1' AND row_id = 'r1'"); n != 0 {
			t.Errorf("%d invitations to the deleted row stay", n)
		}
		own, more, err := SharesOf(ctx, env.runtimeDB, "stego", personOf("user:g"), OwnShare{}, 1)
		if err != nil || !more || len(own) != 1 || own[0].TenantID != "t1" || own[0].Row != "r2" {
			t.Fatalf("the first page of the person's shares is %+v, more:%t, %v", own, more, err)
		}
		if own, more, err = SharesOf(ctx, env.runtimeDB, "stego", personOf("user:g"), own[0], 1); err != nil || more || len(own) != 1 || own[0].TenantID != "t2" {
			t.Errorf("the second page of the person's shares is %+v, more:%t, %v", own, more, err)
		}
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			return EndShares(ctx, q, "stego", tenant)
		}); err == nil || !strings.Contains(err.Error(), "is not retired") {
			t.Errorf("the end of all shares of an active tenant gave %v, want a refusal", err)
		}
		if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
			return EndShares(ctx, q, "stego", tenant)
		}}); err != nil {
			t.Fatal(err)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_shares WHERE tenant_id = 't1'") + env.count(t, "SELECT count(*) FROM stego.stego_share_invitations WHERE tenant_id = 't1'"); n != 0 {
			t.Errorf("the retired tenant keeps %d shares and invitations", n)
		}
		if _, err := env.guests(t).Select(ctx, personOf("user:g"), "", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("the guest of a retired tenant gave %v, want ErrNotMember", err)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T09 A person whom the operator took out does not come back with an older invitation to a row, and a later one admits them", func(t *testing.T) {
		for name, start := range map[string]func(*testing.T) *pgEnv{"with roles": newSharesPG, "without members": func(t *testing.T) *pgEnv {
			env := newMembersPG(t)
			env.addShares(t)
			return env
		}} {
			env := start(t)
			env.admins(t, "t1", "user:a", "user:b")
			for _, secret := range []string{"older", "older too"} {
				if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", secret); err != nil {
					t.Fatal(err)
				}
			}
			env.admins(t, "t1", "user:a")
			if _, _, err := env.take(t, "user:b", "older", testLimits); !errors.Is(err, ErrNoInvitation) {
				t.Errorf("%s: the older invitation gave %v, want ErrNoInvitation", name, err)
			}
			if _, _, err := env.take(t, "user:c", "older", testLimits); err != nil {
				t.Errorf("%s: another person gave %v", name, err)
			}
			if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "later"); err != nil {
				t.Fatal(err)
			}
			if member, _, err := env.take(t, "user:b", "later", testLimits); err != nil || member {
				t.Errorf("%s: a later invitation gave member:%t, %v", name, member, err)
			}
			env.admins(t, "t1", "user:a", "user:b")
			if n := env.count(t, "SELECT count(*) FROM stego.stego_join_blocks"); n != 0 {
				t.Errorf("%s: the block stays after the operator admits the person", name)
			}
			env.admins(t, "t1", "user:a")
			if err := Retire(ctx, env.runtimeDB, "stego", mustRequested(t, "t1"), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
				return errors.Join(EndShares(ctx, q, "stego", tenant), EndMembers(ctx, q, "stego", tenant))
			}}); err != nil {
				t.Fatal(err)
			}
			if n := env.count(t, "SELECT count(*) FROM stego.stego_join_blocks"); n != 0 {
				t.Errorf("%s: a retired tenant keeps the block", name)
			}
		}
		// The same person with the account that one of their sign-ins moved to since, by the administrator's recovery or by
		// themselves, is taken out too.
		env := newSharesPG(t)
		account := func(name string) string { return uuid.NewSHA1(uuid.Nil, []byte(name)).String() }
		b, c := "user:"+account("b"), "user:"+account("c")
		env.admins(t, "t1", "user:a", b)
		if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "older"); err != nil {
			t.Fatal(err)
		}
		env.admins(t, "t1", "user:a")
		digest := sha256.Sum256([]byte("sign-in of " + c))
		if _, err := env.ownerDB.Exec("INSERT INTO stego.stego_sign_in_changes (change, account_id, from_account, sign_in) VALUES ('recovered', $1, $2, $3)", account("c"), account("b"), digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.take(t, c, "older", testLimits); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("the account that the sign-in moved to gave %v, want ErrNoInvitation", err)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T10 An account whose last sign-in moved away gets no share", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a")
		const moved, other, kept = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
		adminExec(t, env.ownerDB, "INSERT INTO stego.stego_sign_in_changes (change, account_id, from_account) VALUES ('moved', '"+other+"', '"+moved+"'), ('moved', '"+other+"', '"+kept+"')",
			"INSERT INTO stego.stego_sign_ins (account_id) VALUES ('"+other+"'), ('"+kept+"')")
		if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "one"); err != nil {
			t.Fatal(err)
		}
		var coded *pgconn.PgError
		if _, _, err := env.take(t, "user:"+moved, "one", testLimits); !errors.As(err, &coded) || coded.Code != "40001" {
			t.Errorf("the empty account gave %v, want the state 40001", err)
		}
		if _, _, err := env.take(t, "user:"+kept, "one", testLimits); err != nil {
			t.Errorf("an account that has a sign-in again gave %v", err)
		}
	})
}

// runtimeCount runs a counting read as the runtime role in a transaction of the tenant id.
func (e *pgEnv) runtimeCount(t *testing.T, id, query string) (n int) {
	t.Helper()
	tx, err := Begin(context.Background(), e.runtimeDB, mustRequested(t, id), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
