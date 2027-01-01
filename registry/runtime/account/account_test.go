package account

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

const (
	microsoft = "https://login.example/microsoft"
	google    = "https://login.example/google"
	stranger  = "https://evil.example"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// env is a database that the migration text made, as the owner role, and a pool of the runtime role.
type env struct {
	owner, runtime *sql.DB
	runtimeRole    string
	text           string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	address := pgtest.Database(t, "account")
	admin := open(t, address, "")
	e := &env{runtimeRole: "account_runtime_" + pgtest.Suffix()}
	owner := "account_owner_" + pgtest.Suffix()
	for _, role := range []string{owner, e.runtimeRole} {
		exec(t, admin, "CREATE ROLE "+role+" LOGIN PASSWORD 'account-test'")
		pgtest.DropRoleAtEnd(role)
	}
	exec(t, admin, pgtest.RuntimeSchema(e.runtimeRole)+"GRANT CREATE, USAGE ON SCHEMA stego TO "+owner)
	e.owner, e.runtime = open(t, address, owner), open(t, address, e.runtimeRole)
	var err error
	if e.text, err = Migration("stego", e.runtimeRole); err != nil {
		t.Fatal(err)
	}
	exec(t, e.owner, e.text)
	return e
}

func open(t *testing.T, address, role string) *sql.DB {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		u.User = url.UserPassword(role, "account-test")
	}
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func exec(t *testing.T, db *sql.DB, statement string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), statement, args...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

func (e *env) count(t *testing.T, table string) (n int) {
	t.Helper()
	if err := e.owner.QueryRowContext(context.Background(), "SELECT count(*) FROM stego."+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) accounts(t *testing.T) *Accounts {
	t.Helper()
	a, err := New(e.runtime, "stego", []string{microsoft, google})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e *env) begin(t *testing.T) *sql.Tx {
	t.Helper()
	tx, err := e.runtime.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// ensured makes the account of a sign-in in a transaction of its own.
func (e *env) ensured(t *testing.T, a *Accounts, issuer, subject string) string {
	t.Helper()
	tx := e.begin(t)
	account, err := a.Ensure(context.Background(), tx, issuer, subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return account
}

// identity gives a genuine identity, with no account.
func identity(t *testing.T, issuer, subject string) authn.Identity {
	t.Helper()
	key := authntest.NewKey(t, "k1")
	keys, err := authn.ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: issuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	id, err := verifier.Verify(context.Background(), authntest.Mint(t, authntest.Header("k1"), authntest.Claims(issuer, "orders", subject, time.Now()), key))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func with(t *testing.T, a *Accounts, id authn.Identity) string {
	t.Helper()
	got, err := a.With(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	account, _ := got.Account()
	return account
}

func TestMigration(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP33-LC01-T01 The runtime role reaches the two tables only through the functions, and a grant by mistake shows no row", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		e.ensured(t, a, microsoft, "ann")
		statements := []string{"SELECT count(*) FROM stego.stego_accounts", "SELECT count(*) FROM stego.stego_sign_ins",
			"DELETE FROM stego.stego_sign_ins", "UPDATE stego.stego_sign_ins SET subject = 'bob'", "INSERT INTO stego.stego_accounts DEFAULT VALUES"}
		for _, statement := range statements {
			if _, err := e.runtime.ExecContext(ctx, statement); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("%s as the runtime role gave %v, want insufficient_privilege", statement, err)
			}
		}
		exec(t, e.owner, "GRANT SELECT ON stego.stego_accounts, stego.stego_sign_ins TO "+e.runtimeRole)
		for _, statement := range statements[:2] {
			var seen int
			if err := e.runtime.QueryRowContext(ctx, statement).Scan(&seen); err != nil || seen != 0 {
				t.Errorf("%s after a grant by mistake gave %d rows, %v, want none", statement, seen, err)
			}
		}
		// The next run of the job takes the grant back, and changes nothing else.
		exec(t, e.owner, e.text)
		if _, err := e.runtime.ExecContext(ctx, statements[1]); err == nil {
			t.Error("the text left the grant")
		}
		if e.count(t, "stego_accounts") != 1 || e.count(t, "stego_sign_ins") != 1 {
			t.Error("the second run of the text changed the rows")
		}
	})
	t.Run("ST-SUP-RP33-LC01-T02 Only the runtime role calls the functions, and a database without them is not ready", func(t *testing.T) {
		e := newEnv(t)
		if ready, err := Ready(ctx, e.runtime, "stego"); err != nil || !ready {
			t.Fatalf("Ready gave %t, %v on a database that the text made", ready, err)
		}
		if ready, err := Ready(ctx, e.runtime, "other"); err != nil || ready {
			t.Errorf("Ready gave %t, %v on a schema with no accounts", ready, err)
		}
		for _, function := range functions {
			var public bool
			if err := e.owner.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p, pg_catalog.aclexplode(p.proacl) AS x WHERE p.oid = pg_catalog.to_regprocedure($1) AND x.grantee = 0)",
				"stego."+function).Scan(&public); err != nil || public {
				t.Errorf("PUBLIC may call %s: %t, %v", function, public, err)
			}
		}
		exec(t, e.owner, "REVOKE EXECUTE ON FUNCTION stego.stego_ensure_account(text, text) FROM "+e.runtimeRole)
		if ready, err := Ready(ctx, e.runtime, "stego"); err != nil || ready {
			t.Errorf("Ready gave %t, %v without the right to one function", ready, err)
		}
	})
	t.Run("ST-SUP-RP33-LC01-T03 An account may have no sign-in or two, and a sign-in has one account", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		ann := e.ensured(t, a, microsoft, "ann")
		exec(t, e.owner, "INSERT INTO stego.stego_accounts DEFAULT VALUES")
		exec(t, e.owner, "INSERT INTO stego.stego_sign_ins (issuer, subject, account_id) VALUES ($1, 'ann-g', $2)", google, ann)
		if got := with(t, a, identity(t, google, "ann-g")); got != ann {
			t.Errorf("the second sign-in gave the account %q, want %s", got, ann)
		}
		if _, err := e.owner.ExecContext(ctx, "INSERT INTO stego.stego_sign_ins (issuer, subject, account_id) SELECT $1, 'ann', account_id FROM stego.stego_accounts WHERE account_id <> $2",
			microsoft, ann); err == nil || !strings.Contains(err.Error(), "23505") {
			t.Errorf("a second account for one sign-in gave %v, want a unique violation", err)
		}
	})
}

func TestEnsure(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP33-LC02-T01 Acts at one time for one new sign-in make one account", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		first := e.begin(t)
		want, err := a.Ensure(ctx, first, microsoft, "ann")
		if err != nil {
			t.Fatal(err)
		}
		got := make([]string, 6)
		var wait sync.WaitGroup
		for i := range got {
			wait.Go(func() {
				tx, err := e.runtime.BeginTx(ctx, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer tx.Rollback()
				if got[i], err = a.Ensure(ctx, tx, microsoft, "ann"); err != nil {
					t.Error(err)
					return
				}
				if err := tx.Commit(); err != nil {
					t.Error(err)
				}
			})
		}
		e.waiters(t, len(got))
		if err := first.Commit(); err != nil {
			t.Fatal(err)
		}
		wait.Wait()
		for _, account := range got {
			if account != want {
				t.Errorf("an act gave the account %q, want %s", account, want)
			}
		}
		if n, m := e.count(t, "stego_accounts"), e.count(t, "stego_sign_ins"); n != 1 || m != 1 {
			t.Errorf("there are %d accounts and %d sign-ins, want one of each", n, m)
		}
	})
	t.Run("ST-SUP-RP33-LC02-T02 A refused act leaves no account", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		tx := e.begin(t)
		if _, err := a.Ensure(ctx, tx, microsoft, "ann"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if n, m := e.count(t, "stego_accounts"), e.count(t, "stego_sign_ins"); n != 0 || m != 0 {
			t.Errorf("the refused act left %d accounts and %d sign-ins", n, m)
		}
		if got := with(t, a, identity(t, microsoft, "ann")); got != "" {
			t.Errorf("the sign-in has the account %s after the refused act", got)
		}
	})
	t.Run("ST-SUP-RP33-LC02-T03 A sign-in of an issuer that the service does not trust, or that no token can hold, makes no account and sends no statement", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		tx := e.begin(t)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		// A statement on the ended transaction would give sql.ErrTxDone.
		for _, c := range []struct {
			in   SignIn
			want error
		}{{SignIn{stranger, "ann"}, ErrIssuer}, {SignIn{"", "ann"}, ErrIssuer}, {SignIn{microsoft + "/", "ann"}, ErrIssuer},
			{SignIn{microsoft, ""}, ErrSignIn}, {SignIn{microsoft, " ann"}, ErrSignIn}, {SignIn{microsoft, "a\x00n"}, ErrSignIn},
			{SignIn{microsoft, strings.Repeat("a", authn.MaxSubjectBytes+1)}, ErrSignIn}} {
			if _, err := a.Ensure(ctx, tx, c.in.Issuer, c.in.Subject); !errors.Is(err, c.want) {
				t.Errorf("Ensure of %q gave %v, want %v", c.in, err, c.want)
			}
			if _, err := a.EnsureAll(ctx, tx, []SignIn{{microsoft, "good"}, c.in}); !errors.Is(err, c.want) {
				t.Errorf("EnsureAll with %q gave %v, want %v before the first statement", c.in, err, c.want)
			}
		}
		if n := e.count(t, "stego_accounts"); n != 0 {
			t.Errorf("there are %d accounts, want none", n)
		}
	})
	t.Run("ST-SUP-RP33-LC02-T04 Two lists in opposite orders at one time do not deadlock, and each keeps its own order", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		for round := range 10 {
			ann, bob := SignIn{microsoft, fmt.Sprintf("ann-%d", round)}, SignIn{google, fmt.Sprintf("bob-%d", round)}
			lists := [][]SignIn{{ann, bob, ann}, {bob, ann}}
			got := make([][]string, len(lists))
			var wait sync.WaitGroup
			for i, list := range lists {
				wait.Go(func() {
					tx, err := e.runtime.BeginTx(ctx, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer tx.Rollback()
					if got[i], err = a.EnsureAll(ctx, tx, list); err != nil {
						t.Error(err)
						return
					}
					if err := tx.Commit(); err != nil {
						t.Error(err)
					}
				})
			}
			wait.Wait()
			if t.Failed() {
				return
			}
			if got[0][0] != got[0][2] || got[0][0] != got[1][1] || got[0][1] != got[1][0] || got[0][0] == got[0][1] {
				t.Fatalf("the lists gave %v", got)
			}
		}
	})
	t.Run("ST-SUP-RP33-LC02-T05 An account is made in a transaction only, never on a pool or a connection", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		conn, err := e.runtime.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, pool := a.Ensure(ctx, e.runtime, microsoft, "ann")
		_, one := a.Ensure(ctx, conn, microsoft, "ann")
		_, none := a.Ensure(ctx, nil, microsoft, "ann")
		for _, err := range []error{pool, one, none} {
			if !errors.Is(err, ErrTransaction) {
				t.Errorf("Ensure gave %v, want ErrTransaction", err)
			}
		}
		if n := e.count(t, "stego_accounts"); n != 0 {
			t.Errorf("there are %d accounts, want none", n)
		}
	})
	t.Run("ST-SUP-RP33-LC02-T06 Exists knows an account by its ID in its one form", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		ann := e.ensured(t, a, microsoft, "ann")
		for text, want := range map[string]bool{ann: true, strings.ToUpper(ann) + "x": false, "ann": false, "": false,
			"00000000-0000-0000-0000-000000000000": false, "{" + ann + "}": false} {
			if got, err := a.Exists(ctx, e.runtime, text); err != nil || got != want {
				t.Errorf("Exists(%q) gave %t, %v, want %t", text, got, err, want)
			}
		}
	})
}

// waiters waits until n sessions of the runtime role wait for a lock.
func (e *env) waiters(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		if err := e.runtime.QueryRowContext(context.Background(), "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usename = $1 AND wait_event_type = 'Lock'",
			e.runtimeRole).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d sessions did not wait for the lock", n)
}

func TestWith(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP33-LC03-T01 A sign-in with an account gives it and its own ID, one with none gives nothing and makes nothing, and one email joins no two", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		ann := e.ensured(t, a, microsoft, "ann")
		got, err := a.With(ctx, identity(t, microsoft, "ann"))
		if err != nil {
			t.Fatal(err)
		}
		if account, ok := got.Account(); !ok || account != ann || got.UserID() != "ann" {
			t.Errorf("the identity has the account %q, %t, want %s", account, ok, ann)
		}
		var signIn string
		if err := e.owner.QueryRowContext(ctx, "SELECT sign_in_id::text FROM stego.stego_sign_ins").Scan(&signIn); err != nil {
			t.Fatal(err)
		}
		if id, ok := got.SignIn(); !ok || id != signIn || id == ann {
			t.Errorf("the identity has the sign-in %q, %t, want %s", id, ok, signIn)
		}
		// The same subject at another issuer, and the same person's name in another case, are other sign-ins.
		for _, other := range []authn.Identity{identity(t, google, "ann"), identity(t, microsoft, "Ann")} {
			got, err := a.With(ctx, other)
			if err != nil {
				t.Fatal(err)
			}
			if account, ok := got.Account(); ok {
				t.Errorf("the sign-in %v has the account %s", other.Principal(), account)
			}
			if id, ok := got.SignIn(); ok {
				t.Errorf("the sign-in %v has the ID %s", other.Principal(), id)
			}
		}
		if n := e.count(t, "stego_accounts"); n != 1 {
			t.Errorf("With made accounts: there are %d", n)
		}
	})
	t.Run("ST-SUP-RP33-LC03-T09 Cached gives the account only while With needs no read, and reads nothing", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		want := e.ensured(t, a, microsoft, "ann")
		ann, ben := identity(t, microsoft, "ann"), identity(t, microsoft, "ben")
		a.Forget(SignIn{Issuer: microsoft, Subject: "ann"})
		if _, ok := a.Cached(ann); ok {
			t.Error("Cached knew a sign-in that With has not read")
		}
		with(t, a, ann)
		with(t, a, ben)
		_ = e.runtime.Close()
		if got, ok := a.Cached(ann); !ok || got.Person() != want {
			t.Errorf("Cached gave %q, %t, want the account", got.Person(), ok)
		}
		if got, ok := a.Cached(ben); ok || got.UserID() != "ben" {
			t.Errorf("Cached gave %q, %t for a sign-in with no account, want the identity as it is", got.UserID(), ok)
		}
		a.now = func() time.Time { return time.Now().Add(MaxAge) }
		if _, ok := a.Cached(ann); ok {
			t.Error("Cached gave an answer that is too old for With")
		}
	})
	t.Run("ST-SUP-RP33-LC03-T02 A failed read is an error and no identity, also when an old answer is there", func(t *testing.T) {
		e := newEnv(t)
		a := e.accounts(t)
		e.ensured(t, a, microsoft, "ann")
		id := identity(t, microsoft, "ann")
		with(t, a, id)
		a.now = func() time.Time { return time.Now().Add(MaxAge) }
		_ = e.runtime.Close()
		got, err := a.With(ctx, id)
		if err == nil || got.UserID() != "" {
			t.Fatalf("With gave %v, %v on a closed database, want an error and no identity", got.Principal(), err)
		}
	})
}

func TestCache(t *testing.T) {
	e := newEnv(t)
	id := identity(t, microsoft, "ann")
	in := SignIn{microsoft, "ann"}
	detach := func(t *testing.T) {
		t.Helper()
		exec(t, e.owner, "DELETE FROM stego.stego_sign_ins WHERE subject = 'ann'")
	}
	t.Run("ST-SUP-RP33-LC04-T01 A new account is there for the next request, and an answer ends after 5 seconds", func(t *testing.T) {
		a := e.accounts(t)
		now := time.Now()
		a.now = func() time.Time { return now }
		if got := with(t, a, id); got != "" {
			t.Fatalf("the sign-in has the account %s before it is made", got)
		}
		ann := e.ensured(t, a, microsoft, "ann")
		if got := with(t, a, id); got != ann {
			t.Fatalf("the next request got the account %q, want %s", got, ann)
		}
		detach(t)
		now = now.Add(MaxAge - time.Nanosecond)
		if got := with(t, a, id); got != ann {
			t.Errorf("the cache gave %q within its age, want %s", got, ann)
		}
		now = now.Add(time.Nanosecond)
		if got := with(t, a, id); got != "" {
			t.Errorf("the sign-in that was taken off has the account %s after %s", got, MaxAge)
		}
		// A clock that goes back does not make an old answer young.
		e.ensured(t, a, microsoft, "ann")
		with(t, a, id)
		detach(t)
		now = now.Add(-time.Hour)
		if got := with(t, a, id); got != "" {
			t.Errorf("the cache gave %s from the future", got)
		}
	})
	t.Run("ST-SUP-RP33-LC04-T02 Forget ends an answer at once, and a read that began before it stores nothing", func(t *testing.T) {
		a := e.accounts(t)
		ann := e.ensured(t, a, microsoft, "ann")
		with(t, a, id)
		detach(t)
		a.Forget(in)
		if got := with(t, a, id); got != "" {
			t.Fatalf("the sign-in has the account %s after Forget", got)
		}
		ann = e.ensured(t, a, microsoft, "ann")
		a.read = func() {
			a.read = nil
			detach(t)
			a.Forget(in)
		}
		if got := with(t, a, id); got != ann {
			t.Fatalf("the read that began before the change gave %q, want %s", got, ann)
		}
		if got := with(t, a, id); got != "" {
			t.Errorf("the old read stored the account %s", got)
		}
	})
	t.Run("ST-SUP-RP33-LC04-T03 The cache holds at most 10,000 sign-ins", func(t *testing.T) {
		a := e.accounts(t)
		ann := e.ensured(t, a, microsoft, "ann")
		for i := range MaxEntries {
			a.entries[SignIn{google, fmt.Sprint(i)}] = entry{account: ann, signIn: ann, at: time.Now()}
		}
		if got := with(t, a, id); got != ann || len(a.entries) != 1 {
			t.Errorf("a full cache gave %q and holds %d sign-ins, want %s and only the new one", got, len(a.entries), ann)
		}
	})
}
