package account

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
)

// known gives the identity of a sign-in with its account, as the verifier gives it to a handler.
func known(t *testing.T, a *Accounts, issuer, subject string) authn.Identity {
	t.Helper()
	id, err := a.With(context.Background(), identity(t, issuer, subject))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// membersTable makes the part of the list of members that an attach reads.
const membersTable = "CREATE TABLE public.stego_members (person text NOT NULL, tenant_id text NOT NULL)"

func holdsNothing(context.Context, string) (bool, error)   { return true, nil }
func holdsSomething(context.Context, string) (bool, error) { return false, nil }

func TestAttach(t *testing.T) {
	ctx := context.Background()
	newAccounts := func(t *testing.T) (*env, *Accounts) {
		e := newEnv(t)
		exec(t, e.owner, membersTable)
		return e, e.accounts(t)
	}

	t.Run("ST-SUP-RP33-LC05-T01 A second sign-in opens the same account, with its own ID, and adding it again changes nothing", func(t *testing.T) {
		e, a := newAccounts(t)
		ann := e.ensured(t, a, microsoft, "ann")
		by, added := known(t, a, microsoft, "ann"), identity(t, google, "g-1")
		if got := with(t, a, added); got != "" {
			t.Fatalf("the new sign-in has the account %s", got)
		}
		id, fresh, err := a.Attach(ctx, by, added, "user", holdsSomething)
		if err != nil || !fresh || id == "" {
			t.Fatalf("Attach gave %q, %v, %v", id, fresh, err)
		}
		now := known(t, a, google, "g-1")
		signIn, _ := now.SignIn()
		first, _ := by.SignIn()
		if account, _ := now.Account(); account != ann || signIn != id || signIn == first {
			t.Errorf("the second sign-in %s opens %s, want %s by a sign-in other than %s", signIn, account, ann, first)
		}
		if again, fresh, err := a.Attach(ctx, by, added, "user", holdsSomething); err != nil || fresh || again != id {
			t.Errorf("the same again gave %q, %v, %v, want %q and nothing new", again, fresh, err, id)
		}
		held, err := a.SignIns(ctx, now)
		if err != nil || len(held) != 2 || held[0].ID != first || held[0].Issuer != microsoft || held[1].ID != id || held[1].Issuer != google || !held[0].Works || !held[1].Works {
			t.Errorf("the sign-ins are %+v, %v", held, err)
		}
		// The digest of the sign-in is the one of the ways into a tenant (command.ServeMembers).
		digest := sha256.Sum256([]byte(google + "\x00g-1"))
		var same bool
		if err := e.owner.QueryRow("SELECT sign_in = $1 FROM public.stego_sign_in_changes", digest[:]).Scan(&same); err != nil || !same {
			t.Errorf("the row has another digest of the sign-in: %v", err)
		}
		if n := e.count(t, "stego_sign_in_changes"); n != 1 {
			t.Errorf("there are %d rows of changes, want 1", n)
		}
	})

	t.Run("ST-SUP-RP33-LC05-T02 A sign-in of another account that is in use is refused, and one of an empty account moves", func(t *testing.T) {
		e, a := newAccounts(t)
		ann, other := e.ensured(t, a, microsoft, "ann"), e.ensured(t, a, google, "g-1")
		by, added := known(t, a, microsoft, "ann"), known(t, a, google, "g-1")
		refused := func(name string, free func(context.Context, string) (bool, error), want error) {
			t.Helper()
			if _, fresh, err := a.Attach(ctx, by, added, "user", free); !errors.Is(err, want) || fresh {
				t.Errorf("%s gave %v, %v, want %v", name, fresh, err, want)
			}
			if got := with(t, a, identity(t, google, "g-1")); got != other {
				t.Errorf("%s left the sign-in at %s, want %s", name, got, other)
			}
		}
		refused("an account with a permission", holdsSomething, ErrTaken)
		away := errors.New("away")
		refused("permissions that cannot be read", func(context.Context, string) (bool, error) { return true, away }, away)
		exec(t, e.owner, "INSERT INTO public.stego_members VALUES ('user:' || $1::text, 't1')", other)
		refused("an account in a tenant", holdsNothing, ErrTaken)
		// Another account than the one whose permissions were read: the change is refused under the lock.
		exec(t, e.owner, "DELETE FROM public.stego_members")
		refused("an account that came after the read", func(ctx context.Context, account string) (bool, error) {
			if account != other {
				t.Errorf("the permissions of %s were read, want %s", account, other)
			}
			exec(t, e.owner, "INSERT INTO public.stego_members VALUES ('user:' || $1::text, 't1')", other)
			return true, nil
		}, ErrTaken)
		exec(t, e.owner, "DELETE FROM public.stego_members")
		// A guest of a row, in a service that has guests, is in no tenant.
		exec(t, e.owner, "CREATE TABLE public.stego_shares (tenant_id text, person text)")
		exec(t, e.owner, "INSERT INTO public.stego_shares VALUES ('t1', 'user:' || $1::text)", other)
		refused("the account of a guest", holdsNothing, ErrTaken)
		exec(t, e.owner, "DELETE FROM public.stego_shares")
		if id, fresh, err := a.Attach(ctx, by, added, "user", holdsNothing); err != nil || !fresh || id == "" {
			t.Fatalf("the sign-in of an empty account gave %q, %v, %v", id, fresh, err)
		}
		if got := with(t, a, identity(t, google, "g-1")); got != ann {
			t.Errorf("the moved sign-in opens %s, want %s", got, ann)
		}
		var from string
		if err := e.owner.QueryRow("SELECT from_account FROM public.stego_sign_in_changes WHERE change = 'moved'").Scan(&from); err != nil || from != other {
			t.Errorf("the row of the move names %q, %v, want %s", from, err, other)
		}
		if n := e.count(t, "stego_accounts"); n != 2 {
			t.Errorf("there are %d accounts, want the empty one too", n)
		}
	})

	t.Run("ST-SUP-RP33-LC05-T03 Only a sign-in that opens the account now adds one, for a trusted issuer, and to at most 10", func(t *testing.T) {
		e, a := newAccounts(t)
		if _, _, err := a.Attach(ctx, identity(t, microsoft, "nobody"), identity(t, google, "g-1"), "user", holdsNothing); !errors.Is(err, ErrNone) {
			t.Errorf("a person with no account gave %v", err)
		}
		e.ensured(t, a, microsoft, "ann")
		by := known(t, a, microsoft, "ann")
		if _, _, err := a.Attach(ctx, by, identity(t, "https://evil.example", "ann"), "user", holdsNothing); !errors.Is(err, ErrIssuer) {
			t.Errorf("an issuer that the service does not trust gave %v", err)
		}
		for i := 1; i < MaxPerAccount; i++ {
			if _, _, err := a.Attach(ctx, by, identity(t, google, "g-"+string(rune('a'+i))), "user", holdsNothing); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := a.Attach(ctx, by, identity(t, google, "g-more"), "user", holdsNothing); !errors.Is(err, ErrFull) {
			t.Errorf("sign-in %d gave %v", MaxPerAccount+1, err)
		}
		// Another replica may hold a sign-in that was taken off for a few seconds: it adds nothing.
		exec(t, e.owner, "DELETE FROM public.stego_sign_ins WHERE issuer = $1 AND subject <> 'g-b'", google)
		used := known(t, a, google, "g-b")
		first, _ := by.SignIn()
		if err := a.Detach(ctx, used, first); err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.Attach(ctx, by, identity(t, google, "g-thief"), "user", holdsNothing); !errors.Is(err, ErrNone) {
			t.Errorf("a sign-in that was taken off added one: %v", err)
		}
		if err := a.Detach(ctx, by, first); !errors.Is(err, ErrNone) {
			t.Errorf("a sign-in that was taken off took one off: %v", err)
		}
	})

	t.Run("ST-SUP-RP33-LC05-T04 One new sign-in added to two accounts at one time comes to one of them", func(t *testing.T) {
		e, a := newAccounts(t)
		e.ensured(t, a, microsoft, "ann")
		e.ensured(t, a, microsoft, "bob")
		for round := range 10 {
			added := identity(t, google, "g-"+string(rune('a'+round)))
			errs := make([]error, 2)
			var both sync.WaitGroup
			for i, name := range []string{"ann", "bob"} {
				by := known(t, a, microsoft, name)
				both.Go(func() { _, _, errs[i] = a.Attach(ctx, by, added, "user", holdsSomething) })
			}
			both.Wait()
			if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs...), ErrTaken) {
				t.Fatalf("the two gave %v, want one that has it and one ErrTaken", errs)
			}
			exec(t, e.owner, "DELETE FROM public.stego_sign_ins WHERE issuer = $1", google)
		}
	})

	t.Run("ST-SUP-RP33-LC05-T05 An account adds at most 20 sign-ins in a day, and the end of one has no limit", func(t *testing.T) {
		e, a := newAccounts(t)
		e.ensured(t, a, microsoft, "ann")
		by := known(t, a, microsoft, "ann")
		add := func() (string, error) {
			id, _, err := a.Attach(ctx, by, identity(t, google, "g-1"), "user", holdsNothing)
			return id, err
		}
		for range MaxPerDay {
			id, err := add()
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Detach(ctx, by, id); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := add(); !errors.Is(err, ErrOften) {
			t.Errorf("addition %d gave %v", MaxPerDay+1, err)
		}
		exec(t, e.owner, "UPDATE public.stego_sign_in_changes SET changed_at = changed_at - interval '1 day'")
		if _, err := add(); err != nil {
			t.Errorf("the next day gave %v", err)
		}
	})
}

func TestDetach(t *testing.T) {
	ctx := context.Background()
	start := func(t *testing.T) (e *env, a *Accounts, first, second authn.Identity) {
		t.Helper()
		e = newEnv(t)
		exec(t, e.owner, membersTable)
		a = e.accounts(t)
		e.ensured(t, a, microsoft, "ann")
		first = known(t, a, microsoft, "ann")
		if _, _, err := a.Attach(ctx, first, identity(t, google, "g-1"), "user", holdsNothing); err != nil {
			t.Fatal(err)
		}
		return e, a, first, known(t, a, google, "g-1")
	}
	idOf := func(id authn.Identity) string { signIn, _ := id.SignIn(); return signIn }

	t.Run("ST-SUP-RP33-LC06-T01 A sign-in that was taken off opens nothing at once, and the last one stays", func(t *testing.T) {
		e, a, first, second := start(t)
		if err := a.Detach(ctx, second, idOf(first)); err != nil {
			t.Fatal(err)
		}
		if got := with(t, a, identity(t, microsoft, "ann")); got != "" {
			t.Errorf("the sign-in that was taken off opens %s", got)
		}
		if err := a.Detach(ctx, second, idOf(second)); !errors.Is(err, ErrLast) {
			t.Errorf("the last sign-in gave %v", err)
		}
		var changes []string
		rows, err := e.owner.Query("SELECT change || ' ' || issuer FROM public.stego_sign_in_changes ORDER BY change_id")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var change string
			if err := rows.Scan(&change); err != nil {
				t.Fatal(err)
			}
			changes = append(changes, change)
		}
		if want := []string{"attached " + google, "detached " + microsoft}; !slices.Equal(changes, want) {
			t.Errorf("the changes are %q, want %q", changes, want)
		}
	})

	t.Run("ST-SUP-RP33-LC06-T02 A sign-in of a provider that the service trusts no more does not count as one that works", func(t *testing.T) {
		e, _, first, second := start(t)
		alone, err := New(e.runtime, "public", []string{google})
		if err != nil {
			t.Fatal(err)
		}
		held, err := alone.SignIns(ctx, second)
		if err != nil || len(held) != 2 || held[0].Works || !held[1].Works {
			t.Fatalf("the sign-ins are %+v, %v", held, err)
		}
		if err := alone.Detach(ctx, second, idOf(second)); !errors.Is(err, ErrLast) {
			t.Errorf("the one that works gave %v", err)
		}
		if err := alone.Detach(ctx, second, idOf(first)); err != nil {
			t.Errorf("the one that works no more gave %v", err)
		}
	})

	t.Run("ST-SUP-RP33-LC06-T03 Two sign-ins that take each other off at one time leave one", func(t *testing.T) {
		for range 10 {
			e, a, first, second := start(t)
			errs := make([]error, 2)
			var both sync.WaitGroup
			both.Go(func() { errs[0] = a.Detach(ctx, first, idOf(second)) })
			both.Go(func() { errs[1] = a.Detach(ctx, second, idOf(first)) })
			both.Wait()
			if (errs[0] == nil) == (errs[1] == nil) || e.count(t, "stego_sign_ins") != 1 {
				t.Fatalf("the two gave %v and left %d", errs, e.count(t, "stego_sign_ins"))
			}
		}
	})

	t.Run("ST-SUP-RP33-LC06-T04 Nobody takes off a sign-in of another account, or learns whether it is there", func(t *testing.T) {
		e, a, first, _ := start(t)
		e.ensured(t, a, microsoft, "bob")
		bob := known(t, a, microsoft, "bob")
		for _, id := range []string{idOf(first), "00000000-0000-4000-8000-000000000000", "", "x", strings.ToUpper(idOf(first))} {
			if err := a.Detach(ctx, bob, id); !errors.Is(err, ErrUnknown) {
				t.Errorf("the sign-in %q gave %v", id, err)
			}
		}
		if e.count(t, "stego_sign_ins") != 3 {
			t.Error("a sign-in went")
		}
	})

	t.Run("ST-SUP-RP33-LC07-T01 The row of a change and the change are one, and the runtime role reads and writes none of them", func(t *testing.T) {
		e, a, first, _ := start(t)
		for _, statement := range []string{"SELECT 1 FROM public.stego_sign_in_changes", "DELETE FROM public.stego_sign_in_changes",
			"INSERT INTO public.stego_sign_in_changes (change, account_id, sign_in_id, issuer) SELECT 'x', NULL, NULL, 'x'"} {
			if _, err := e.runtime.ExecContext(ctx, statement); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("%s as the runtime role gave %v, want insufficient_privilege", statement, err)
			}
		}
		exec(t, e.owner, "ALTER TABLE public.stego_sign_in_changes ADD CONSTRAINT none CHECK (false) NOT VALID")
		if _, _, err := a.Attach(ctx, first, identity(t, google, "g-2"), "user", holdsNothing); err == nil {
			t.Error("a sign-in was added with no row")
		}
		var added sql.NullString
		if err := e.owner.QueryRow("SELECT subject FROM public.stego_sign_ins WHERE subject = 'g-2'").Scan(&added); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("the sign-in is there with no row: %v", err)
		}
	})
}
