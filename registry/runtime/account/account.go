package account

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const (
	// MaxAge is the oldest answer that With gives from its cache (ST-SUP-RP33-LC04).
	MaxAge = 5 * time.Second
	// MaxEntries is the most sign-ins that the cache holds. When it is full, the next sign-in that misses clears it.
	MaxEntries = 10_000
	// MaxSignIns is the most sign-ins that one EnsureAll takes.
	MaxSignIns = 1000
)

var (
	// ErrIssuer is the error of Ensure for an issuer that the service does not trust. It makes nothing.
	ErrIssuer = errors.New("account: the service does not trust the issuer of the sign-in")
	// ErrSignIn is the error of Ensure for an issuer or a subject that no verified token can hold.
	ErrSignIn = errors.New("account: the sign-in has no valid issuer or subject")
	// ErrTransaction is the error of Ensure for a querier that is not a transaction.
	ErrTransaction = errors.New("account: an account is made only in the transaction of the act that needs it")
)

// SignIn is one way in to an account: the issuer of a token and its subject.
type SignIn struct {
	Issuer, Subject string
}

// valid keeps the rule of the verifier, so no row holds a sign-in that no token can have.
func (s SignIn) valid() bool { return authn.ValidSubject(s.Issuer) && authn.ValidSubject(s.Subject) }

// entry is one cached answer.
type entry struct {
	account, signIn string
	at              time.Time
}

// Accounts reads and makes the accounts of one service in one schema. It is safe for concurrent use.
type Accounts struct {
	db                 *sql.DB
	of, ensure, exists string
	// list, attach and detach are the statements of the changes of an account by its own person.
	list, attach, detach, recovered string
	issuers                         []string
	now                             func() time.Time
	// read, when set by a test, runs after each read of a sign-in and before its answer is stored.
	read func()

	mu      sync.Mutex
	entries map[SignIn]entry
	// drops counts the calls of Forget and the clears, so a read that began before one does not store its answer.
	drops uint64
}

// New gives the accounts of schema on db, for a service that trusts issuers.
func New(db *sql.DB, schema string, issuers []string) (*Accounts, error) {
	if db == nil {
		return nil, errors.New("account: no database")
	}
	return newAccounts(db, schema, issuers)
}

// ForJob gives the accounts of schema for the migration job, which makes the accounts of the persons whom the deployment
// names, of issuers, with EnsureAll in a transaction of its own. It has no database, so it reads no sign-in of a request.
func ForJob(schema string, issuers []string) (*Accounts, error) {
	return newAccounts(nil, schema, issuers)
}

func newAccounts(db *sql.DB, schema string, issuers []string) (*Accounts, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	if len(issuers) == 0 || slices.ContainsFunc(issuers, func(issuer string) bool { return !authn.ValidSubject(issuer) }) {
		return nil, errors.New("account: the service needs the issuers that it trusts")
	}
	return &Accounts{db: db, issuers: slices.Clone(issuers), now: time.Now, entries: map[SignIn]entry{},
		of:        "SELECT a.o_account::text, a.o_sign_in::text FROM " + quotedSchema + ".stego_account_of($1, $2) AS a",
		ensure:    "SELECT " + quotedSchema + ".stego_ensure_account($1, $2)::text",
		exists:    "SELECT " + quotedSchema + ".stego_account_exists($1::uuid)",
		list:      "SELECT s.o_sign_in::text, s.o_issuer, s.o_attached_at FROM " + quotedSchema + ".stego_sign_ins_of($1::uuid) AS s",
		recovered: "SELECT r.o_at, r.o_sign_in::text FROM " + quotedSchema + ".stego_last_recovery($1::uuid, $2, $3) AS r",
		attach:    "SELECT s.o_outcome, coalesce(s.o_sign_in::text, '') FROM " + quotedSchema + ".stego_attach_sign_in($1::uuid, $2::uuid, $3, $4, $5, nullif($6, '')::uuid) AS s",
		detach:    "SELECT s.o_outcome, coalesce(s.o_issuer, ''), coalesce(s.o_subject, '') FROM " + quotedSchema + ".stego_detach_sign_in($1::uuid, $2::uuid, $3::uuid, $4) AS s"}, nil
}

// With gives identity with the account of its sign-in, and identity as it is when the sign-in has no account
// (ST-SUP-RP33-LC03). It makes no account. It is one read of one row by its key for each request that the cache does not
// answer. The cache holds only sign-ins that have an account, so a new account is there for the next request, on each
// replica. An answer leaves the cache after MaxAge, at Forget on this replica, and when the cache is full.
func (a *Accounts) With(ctx context.Context, identity authn.Identity) (authn.Identity, error) {
	if a.db == nil {
		return authn.Identity{}, errors.New("account: the accounts of a job read no sign-in")
	}
	in := SignIn{Issuer: identity.Issuer(), Subject: identity.UserID()}
	if !slices.Contains(a.issuers, in.Issuer) || !in.valid() {
		return identity, nil
	}
	now := a.now()
	a.mu.Lock()
	held, ok := a.entries[in]
	drops := a.drops
	a.mu.Unlock()
	if age := now.Sub(held.at); ok && age >= 0 && age < MaxAge {
		return identity.WithAccount(seal.NewAccount(in.Issuer, in.Subject, held.account, held.signIn))
	}
	var account, signIn string
	err := a.db.QueryRowContext(ctx, a.of, in.Issuer, in.Subject).Scan(&account, &signIn)
	none := errors.Is(err, sql.ErrNoRows)
	if err != nil && !none {
		return authn.Identity{}, fmt.Errorf("account: read the account of a sign-in: %w", err)
	}
	if a.read != nil {
		a.read()
	}
	a.mu.Lock()
	if a.drops == drops {
		switch _, held := a.entries[in]; {
		case none:
			delete(a.entries, in)
		case !held && len(a.entries) >= MaxEntries:
			clear(a.entries)
			a.drops++
			fallthrough
		default:
			a.entries[in] = entry{account: account, signIn: signIn, at: now}
		}
	}
	a.mu.Unlock()
	if none {
		return identity, nil
	}
	return identity.WithAccount(seal.NewAccount(in.Issuer, in.Subject, account, signIn))
}

// Cached gives identity with the account of its sign-in when the cache can answer, and false when With would read the
// database. It reads nothing itself, so it is for a step that must stay cheap, such as a limit in front of With.
func (a *Accounts) Cached(identity authn.Identity) (authn.Identity, bool) {
	in := SignIn{Issuer: identity.Issuer(), Subject: identity.UserID()}
	now := a.now()
	a.mu.Lock()
	held, ok := a.entries[in]
	a.mu.Unlock()
	if age := now.Sub(held.at); !ok || age < 0 || age >= MaxAge {
		return identity, false
	}
	known, err := identity.WithAccount(seal.NewAccount(in.Issuer, in.Subject, held.account, held.signIn))
	return known, err == nil
}

// Forget drops the cached answer of in, so the next request of the sign-in on this replica reads the database, and a read
// that began before Forget does not store its answer. The act that takes a sign-in from an account calls it after its
// commit. Another replica may answer from its cache for at most MaxAge.
func (a *Accounts) Forget(in SignIn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.entries, in)
	a.drops++
}

// ForgetAccount is Forget for each sign-in of account, for a change that may have taken more than one off.
func (a *Accounts) ForgetAccount(account string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	maps.DeleteFunc(a.entries, func(_ SignIn, e entry) bool { return e.account == account })
	a.drops++
}

// Ensure gives the account of the sign-in of issuer and subject, and makes one in tx when it has none
// (ST-SUP-RP33-LC02). Two calls for one sign-in at one time give one account: the second waits for the transaction of the
// first, at most for the lock timeout of tx. When tx rolls back, the account that Ensure made is not there. It gives
// ErrIssuer, and sends no statement, for an issuer that the service does not trust.
//
// tx is a transaction of READ COMMITTED, as tenant.Begin opens one by default. In a stricter one, the second of two
// calls gets a unique violation, and no second account.
func (a *Accounts) Ensure(ctx context.Context, tx tenant.Querier, issuer, subject string) (account string, err error) {
	accounts, err := a.EnsureAll(ctx, tx, []SignIn{{Issuer: issuer, Subject: subject}})
	if err != nil {
		return "", err
	}
	return accounts[0], nil
}

// EnsureIdentity is Ensure for the caller: it gives the verified identity with the account of its sign-in, made in tx when
// it had none, so the act names its caller in the transaction that first gives them something (ST-SUP-RP33-LC02).
func (a *Accounts) EnsureIdentity(ctx context.Context, tx tenant.Querier, identity authn.Identity) (authn.Identity, error) {
	in := SignIn{Issuer: identity.Issuer(), Subject: identity.UserID()}
	if _, err := a.EnsureAll(ctx, tx, []SignIn{in}); err != nil {
		return authn.Identity{}, err
	}
	var account, signIn string
	if err := tx.QueryRowContext(ctx, a.of, in.Issuer, in.Subject).Scan(&account, &signIn); err != nil {
		return authn.Identity{}, fmt.Errorf("account: read the account of a sign-in: %w", err)
	}
	return identity.WithAccount(seal.NewAccount(in.Issuer, in.Subject, account, signIn))
}

// EnsureAll is Ensure for a list, in the order of the list. It checks each sign-in before it makes the first account, and
// takes the locks in one order whatever the order of the list is, so two lists at one time do not deadlock. A
// transaction that needs more than one account calls it once.
func (a *Accounts) EnsureAll(ctx context.Context, tx tenant.Querier, signIns []SignIn) ([]string, error) {
	switch tx.(type) {
	case nil, *sql.DB, *sql.Conn:
		return nil, ErrTransaction
	}
	if len(signIns) > MaxSignIns {
		return nil, fmt.Errorf("account: a list may hold at most %d sign-ins", MaxSignIns)
	}
	for _, in := range signIns {
		if !slices.Contains(a.issuers, in.Issuer) {
			return nil, ErrIssuer
		}
		if !in.valid() {
			return nil, ErrSignIn
		}
	}
	ordered := slices.SortedFunc(slices.Values(signIns), func(x, y SignIn) int {
		return cmp.Or(strings.Compare(x.Issuer, y.Issuer), strings.Compare(x.Subject, y.Subject))
	})
	made := make(map[SignIn]string, len(ordered))
	for _, in := range slices.Compact(ordered) {
		var account string
		if err := tx.QueryRowContext(ctx, a.ensure, in.Issuer, in.Subject).Scan(&account); err != nil {
			return nil, fmt.Errorf("account: make the account of a sign-in: %w", err)
		}
		made[in] = account
	}
	accounts := make([]string, len(signIns))
	for i, in := range signIns {
		accounts[i] = made[in]
	}
	return accounts, nil
}

// Exists reports whether account is the ID of an account, for a request that names a person by the account. A text that
// is not an account ID in its one form is no account, and sends no statement.
func (a *Accounts) Exists(ctx context.Context, q tenant.Querier, account string) (bool, error) {
	if !authn.ValidAccount(account) {
		return false, nil
	}
	var found bool
	if err := q.QueryRowContext(ctx, a.exists, account).Scan(&found); err != nil {
		return false, fmt.Errorf("account: look for an account: %w", err)
	}
	return found, nil
}
