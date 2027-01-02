package tenant

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// allow sets whether the tenant id allows guests, and tells whether that changed it.
func (e *pgEnv) allow(t *testing.T, id string, allowed bool) (changed bool, err error) {
	t.Helper()
	err = e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) (err error) {
		changed, err = AllowGuests(ctx, q, "stego", tenant, allowed)
		return err
	})
	return changed, err
}

// sharing gives the choice of the tenant id with its numbers.
func (e *pgEnv) sharing(t *testing.T, id string) (g GuestSharing) {
	t.Helper()
	target := mustRequested(t, id)
	tx, err := Begin(context.Background(), e.runtimeDB, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if g, err = GuestSharingOf(context.Background(), querier{tx: tx}, "stego", target); err != nil {
		t.Fatal(err)
	}
	return g
}

// own gives the rows of the own shares of who, in each tenant.
func (e *pgEnv) own(t *testing.T, who string) string {
	t.Helper()
	shares, _, err := SharesOf(context.Background(), e.runtimeDB, "stego", personOf(who), OwnShare{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range shares {
		out = append(out, s.TenantID+"/"+s.Row)
	}
	return strings.Join(out, " ")
}

func (e *pgEnv) retire(t *testing.T, id string) error {
	return Retire(context.Background(), e.runtimeDB, "stego", mustRequested(t, id), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error {
		return errors.Join(EndShares(ctx, q, "stego", tenant), EndMembers(ctx, q, "stego", tenant))
	}})
}

func TestGuestSharing(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP04-LC24-T01 A tenant that does not allow guests admits none, makes no invitation and takes no acceptance, and has each share back when it allows them again", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a", "user:m")
		env.admins(t, "t2", "user:a")
		for row, who := range map[string]string{"r1": "user:g", "r2": "user:h", "r3": "user:m"} {
			env.share(t, "t1", who, row)
		}
		env.share(t, "t1", "user:g", "r2")
		env.share(t, "t2", "user:g", "other")
		if _, err := env.inviteTo(t, "t1", "user:a", "r4", "viewer", "older"); err != nil {
			t.Fatal(err)
		}
		before := env.kept(t, "t1")
		if g := env.sharing(t, "t1"); !g.Allowed || g.Guests != 2 || g.Shares != 3 || g.OpenInvitations != 1 || !g.ChangedAt.IsZero() {
			t.Errorf("before the change the tenant has %+v", g)
		}
		members := env.guests(t)
		selects := func(who, id string) error {
			members.ForgetAll()
			_, err := members.Select(ctx, personOf(who), "", id)
			return err
		}
		if err := selects("user:g", "t1"); err != nil {
			t.Fatal(err)
		}
		opens := func() (InvitedRow, error) {
			return InvitedTo(ctx, env.runtimeDB, GivenSecret{Schema: "stego", Digest: sha256.Sum256([]byte("older"))}, personOf("user:n"))
		}
		invited, err := opens()
		if err != nil {
			t.Fatal(err)
		}
		if changed, err := env.allow(t, "t1", false); err != nil || !changed {
			t.Fatalf("the change gave %t, %v", changed, err)
		}
		// An acceptance that read its invitation before the change finds it gone under the locks, and a later one reads none.
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, _, err := AcceptToRow(ctx, q, "stego", tenant, invited.ID, newcomer("user:n", "sign-in of user:n"), testLimits)
			return err
		}); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("an acceptance that began before the change gave %v, want ErrNoInvitation", err)
		}
		if _, err := opens(); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("the read of the invitation gave %v, want ErrNoInvitation", err)
		}
		if changed, err := env.allow(t, "t1", false); err != nil || changed {
			t.Errorf("the same choice again changed it: %t, %v", changed, err)
		}
		if g := env.sharing(t, "t1"); g.Allowed || g.Guests != 2 || g.Shares != 3 || g.OpenInvitations != 1 || g.ChangedAt.IsZero() {
			t.Errorf("after the change the tenant has %+v", g)
		}
		for _, who := range []string{"user:g", "user:h"} {
			if err := selects(who, "t1"); !errors.Is(err, ErrNotMember) {
				t.Errorf("%s gets %v, want the answer for a tenant that is not there", who, err)
			}
		}
		if err := errors.Join(selects("user:g", "t2"), selects("user:m", "t1")); err != nil {
			t.Errorf("a guest of another tenant, or a member: %v", err)
		}
		if g, m := env.own(t, "user:g"), env.own(t, "user:m"); g != "t2/other" || m != "t1/r3" {
			t.Errorf("the own shares are %q and %q", g, m)
		}
		if _, err := env.inviteTo(t, "t1", "user:a", "r1", "viewer", "new"); !errors.Is(err, ErrGuestsNotAllowed) {
			t.Errorf("a new invitation gave %v, want ErrGuestsNotAllowed", err)
		}
		if _, _, err := env.take(t, "user:n", "older", testLimits); !errors.Is(err, ErrNoInvitation) {
			t.Errorf("the older invitation gave %v, want ErrNoInvitation", err)
		}
		if got := env.kept(t, "t1"); got != before {
			t.Errorf("the shares are %q, want all of %q", got, before)
		}
		// An administrator can still end a share.
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			_, err := EndShare(ctx, q, "stego", tenant, "user:h", SharedRow{Entity: "e1", Row: "r2", Relation: "viewer"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if changed, err := env.allow(t, "t1", true); err != nil || !changed {
			t.Fatalf("the change back gave %t, %v", changed, err)
		}
		if err := selects("user:g", "t1"); err != nil {
			t.Errorf("the guest does not come back: %v", err)
		}
		if err := selects("user:h", "t1"); !errors.Is(err, ErrNotMember) {
			t.Errorf("a guest whose share ended in that time gets %v", err)
		}
		if got := env.own(t, "user:g"); got != "t1/r1 t1/r2 t2/other" {
			t.Errorf("the own shares are %q", got)
		}
		if _, _, err := env.take(t, "user:n", "older", testLimits); err != nil {
			t.Errorf("the older invitation gave %v", err)
		}
	})

	t.Run("ST-SUP-RP04-LC24-T02 A tenant gets its choice at its opening, one from before gets it from the migration job by what it has, and a later declaration changes none", func(t *testing.T) {
		env := newSharesPG(t)
		migrate := func(inNewTenants bool) {
			t.Helper()
			text, err := SharesMigration("stego", env.runtime, inNewTenants)
			if err != nil {
				t.Fatal(err)
			}
			adminExec(t, env.ownerDB, text)
		}
		for _, id := range []string{"chosen", "shared", "invited", "ended", "empty"} {
			env.admins(t, id, "user:a")
		}
		env.share(t, "shared", "user:g", "r1")
		for _, id := range []string{"invited", "ended"} {
			if _, err := env.inviteTo(t, id, "user:a", "r1", "viewer", id); err != nil {
				t.Fatal(err)
			}
		}
		// These are as a release before this one left them: with no choice.
		adminExec(t, env.ownerDB, "DELETE FROM stego.stego_guest_choices WHERE tenant_id <> 'chosen'",
			"UPDATE stego.stego_share_invitations SET expires_at = now() - interval '1 second' WHERE tenant_id = 'ended'")
		migrate(false)
		env.admins(t, "new", "user:a")
		choices := func() string {
			var out []string
			for _, id := range []string{"chosen", "shared", "invited", "ended", "empty", "new"} {
				out = append(out, fmt.Sprintf("%s:%t", id, env.sharing(t, id).Allowed))
			}
			return strings.Join(out, " ")
		}
		const want = "chosen:true shared:true invited:true ended:false empty:false new:false"
		if got := choices(); got != want {
			t.Errorf("the choices are %s, want %s", got, want)
		}
		if n := env.count(t, "SELECT count(*) FROM stego.stego_guest_choices"); n != 6 {
			t.Errorf("%d choices are stored, want one for each tenant", n)
		}
		migrate(true)
		if got := choices(); got != want {
			t.Errorf("after another declaration the choices are %s, want %s", got, want)
		}
		// A tenant that the job has not seen has the choice of a new one.
		migrate(false)
		adminExec(t, env.ownerDB, "DELETE FROM stego.stego_guest_choices WHERE tenant_id = 'shared'")
		if err := func() error { _, err := env.guests(t).Select(ctx, personOf("user:g"), "", "shared"); return err }(); !errors.Is(err, ErrNotMember) {
			t.Errorf("a guest of a tenant with no stored choice gets %v", err)
		}
	})

	t.Run("ST-SUP-RP04-LC24-T03 An invitation, an acceptance and the end of a tenant at the moment of the change come before it or see it", func(t *testing.T) {
		env := newSharesPG(t)
		for i := range 12 {
			id := fmt.Sprintf("t%d", i)
			env.admins(t, id, "user:a")
			if _, err := env.inviteTo(t, id, "user:a", "r1", "viewer", "of "+id); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var invited, taken, changed, retired error
			wg.Go(func() { _, invited = env.inviteTo(t, id, "user:a", "r2", "viewer", "new of "+id) })
			wg.Go(func() { _, _, taken = env.take(t, "user:g", "of "+id, testLimits) })
			wg.Go(func() { _, changed = env.allow(t, id, false) })
			end := i%2 == 1
			if end {
				wg.Go(func() { retired = env.retire(t, id) })
			}
			wg.Wait()
			if invited != nil && !errors.Is(invited, ErrGuestsNotAllowed) && !(end && (errors.Is(invited, ErrNotProvisioned) || errors.Is(invited, ErrNoMember))) {
				t.Errorf("%s: the invitation gave %v", id, invited)
			}
			if taken != nil && !errors.Is(taken, ErrNoInvitation) && !(end && errors.Is(taken, ErrNotProvisioned)) {
				t.Errorf("%s: the acceptance gave %v", id, taken)
			}
			if retired != nil || changed != nil && !(end && errors.Is(changed, ErrNotProvisioned)) {
				t.Errorf("%s: the change gave %v, and the end of the tenant %v", id, changed, retired)
			}
			if _, err := env.guests(t).Select(ctx, personOf("user:g"), "", id); !errors.Is(err, ErrNotMember) {
				t.Errorf("%s: after the change the guest gets %v", id, err)
			}
			if _, err := env.inviteTo(t, id, "user:a", "r3", "viewer", "late of "+id); err == nil {
				t.Errorf("%s: an invitation after the change was made", id)
			}
			left := env.count(t, "SELECT (SELECT count(*) FROM stego.stego_guest_choices WHERE tenant_id = $1) + (SELECT count(*) FROM stego.stego_shares WHERE tenant_id = $1) + (SELECT count(*) FROM stego.stego_share_invitations WHERE tenant_id = $1)", id)
			if end && left != 0 {
				t.Errorf("%s: %d rows of the ended tenant are left", id, left)
			}
			if !end && env.sharing(t, id).Allowed {
				t.Errorf("%s allows guests after the change", id)
			}
		}
	})

	t.Run("ST-SUP-RP04-LC24-T06 No choice is left of a tenant that was retired or taken out of the tenant list, also after the next migration job", func(t *testing.T) {
		env := newSharesPG(t)
		left := func(id string) int {
			return env.count(t, "SELECT count(*) FROM stego.stego_guest_choices WHERE tenant_id = $1", id)
		}
		for _, id := range []string{"closed", "open", "other"} {
			env.admins(t, id, "user:a")
			env.share(t, id, "user:g", "r1")
			if changed, err := env.allow(t, id, false); err != nil || !changed || left(id) != 1 {
				t.Fatalf("%s: the change gave %t, %v with %d choices", id, changed, err, left(id))
			}
		}
		for _, id := range []string{"closed", "open"} {
			if err := env.retire(t, id); err != nil {
				t.Fatal(err)
			}
			if n := left(id); n != 0 {
				t.Errorf("%s: %d choices are left after the retirement", id, n)
			}
			// A change that comes late stores nothing.
			if _, err := env.allow(t, id, true); !errors.Is(err, ErrNotProvisioned) || left(id) != 0 {
				t.Errorf("%s: a change after the retirement gave %v with %d choices", id, err, left(id))
			}
		}
		for _, inNewTenants := range []bool{true, false} {
			text, err := SharesMigration("stego", env.runtime, inNewTenants)
			if err != nil {
				t.Fatal(err)
			}
			adminExec(t, env.ownerDB, text)
			if n := left("closed") + left("open"); n != 0 {
				t.Errorf("the migration job with %t gave %d choices to retired tenants", inNewTenants, n)
			}
		}
		// An operator takes a tenant out of the list, a retired one and one that is open with nothing else stored.
		env.admins(t, "bare", "user:a")
		adminExec(t, env.ownerDB, "DELETE FROM stego.stego_members WHERE tenant_id = 'bare'", "DELETE FROM stego.stego_openings WHERE tenant_id = 'bare'",
			"DELETE FROM stego.stego_tenants WHERE tenant_id IN ('closed', 'bare')")
		if n := left("closed") + left("bare"); n != 0 {
			t.Errorf("%d choices are left of tenants that the list does not hold", n)
		}
		if g := env.sharing(t, "other"); g.Allowed || g.Guests != 1 || left("other") != 1 {
			t.Errorf("the choice of another tenant is %+v", g)
		}
	})

	t.Run("ST-SUP-RP04-LC24-T04 The choice of a tenant is told and changed in a transaction of that tenant only, and the worker role may ask for it and for nothing of the shares", func(t *testing.T) {
		env := newSharesPG(t)
		env.admins(t, "t1", "user:a")
		env.admins(t, "t2", "user:a")
		statement, err := GuestsAllowed("stego")
		if err != nil {
			t.Fatal(err)
		}
		asks := func(db *sql.DB, query string, args ...any) (got sql.NullString, err error) {
			tx, err := Begin(ctx, db, mustRequested(t, "t1"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			return got, tx.QueryRowContext(ctx, query, args...).Scan(&got)
		}
		if got, err := asks(env.runtimeDB, statement, "t1"); err != nil || got.String != "true" {
			t.Errorf("the tenant of the transaction: %v, %v", got, err)
		}
		if got, err := asks(env.runtimeDB, statement, "t2"); err != nil || got.String != "false" {
			t.Errorf("another tenant: %v, %v", got, err)
		}
		if _, err := asks(env.runtimeDB, "SELECT stego.stego_allow_guests($1, false)", "t2"); err == nil {
			t.Error("a transaction of t1 changed the choice of t2")
		}
		if got, err := asks(env.runtimeDB, "SELECT count(*) FROM stego.stego_guest_sharing($1)", "t2"); err != nil || got.String != "0" {
			t.Errorf("the numbers of another tenant: %v, %v", got, err)
		}
		if _, err := asks(env.runtimeDB, "SELECT count(*) FROM stego.stego_guest_choices"); err == nil {
			t.Error("the runtime role reads the table of the choices")
		}
		worker := env.role(t, "worker", "")
		grants, err := SharesWorkerGrants("stego", worker, false)
		if err != nil {
			t.Fatal(err)
		}
		adminExec(t, env.ownerDB, "GRANT USAGE ON SCHEMA stego TO "+worker, grants)
		db, err := sql.Open("pgx", env.dsn(worker))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if got, err := asks(db, statement, "t1"); err != nil || got.String != "true" {
			t.Errorf("the worker role asks: %v, %v", got, err)
		}
		for _, refused := range []string{"SELECT count(*) FROM stego.stego_guest_sharing('t1')", "SELECT stego.stego_allow_guests('t1', false)", "SELECT count(*) FROM stego.stego_shares",
			"SELECT count(*) FROM stego.stego_guest_choices", "SELECT stego.stego_end_shares_of('t1', 'e1', ARRAY['r1'])"} {
			if _, err := asks(db, refused); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("the worker role: %s gave %v", refused, err)
			}
		}
	})
}
