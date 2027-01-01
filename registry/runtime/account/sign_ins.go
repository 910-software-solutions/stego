package account

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
)

// MaxPerAccount is the most sign-ins that one account may have.
const MaxPerAccount = 10

// MaxPerDay is the most sign-ins that one account may add in 24 hours, so nobody fills the database with changes. The end
// of a sign-in has no limit, so a person can always take a stolen one off.
const MaxPerDay = 20

var (
	// ErrNone is the error of a change by a sign-in that opens no account, or that opens this one no more.
	ErrNone = errors.New("account: the sign-in opens no account")
	// ErrTaken is the error of Attach for a sign-in that opens another account, which is in use.
	ErrTaken = errors.New("account: the sign-in opens another account")
	// ErrFull is the error of Attach for an account that has MaxPerAccount sign-ins.
	ErrFull = errors.New("account: the account has as many sign-ins as an account may")
	// ErrOften is the error of Attach for an account that added MaxPerDay sign-ins in 24 hours.
	ErrOften = errors.New("account: the account added too many sign-ins in a day")
	// ErrUnknown is the error of Detach for a sign-in that is not one of the account.
	ErrUnknown = errors.New("account: the account has no such sign-in")
	// ErrPermissions is the error of Attach when the permissions of another account could not be read.
	ErrPermissions = errors.New("account: the permissions of an account could not be read")
	// ErrLast is the error of Detach for the last sign-in of the account that works.
	ErrLast = errors.New("account: the account has no other sign-in that works")
)

// Held is one sign-in of an account, as its person sees it. It has no subject.
type Held struct {
	ID, Issuer string
	AttachedAt time.Time
	// Works is false for an issuer that the service does not trust now: nobody can come in by it.
	Works bool
}

// SignIns gives the sign-ins of the account of by, the first one first.
func (a *Accounts) SignIns(ctx context.Context, by authn.Identity) ([]Held, error) {
	account, ok := by.Account()
	if !ok {
		return nil, ErrNone
	}
	rows, err := a.db.QueryContext(ctx, a.list, account)
	if err != nil {
		return nil, fmt.Errorf("account: read the sign-ins of an account: %w", err)
	}
	defer rows.Close()
	var held []Held
	for rows.Next() {
		var h Held
		if err := rows.Scan(&h.ID, &h.Issuer, &h.AttachedAt); err != nil {
			return nil, fmt.Errorf("account: read the sign-ins of an account: %w", err)
		}
		h.Works = slices.Contains(a.issuers, h.Issuer)
		held = append(held, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("account: read the sign-ins of an account: %w", err)
	}
	return held, nil
}

// Recovery is the last recovery of an account: its time, and the ID of the sign-in that it added. SignIn is "" for a
// sign-in that the recovery ended, which opens no account now, or a new one.
type Recovery struct {
	At     time.Time
	SignIn string
}

// LastRecovery gives the last recovery of the account of by, or the one that ended the sign-in of by, and false when
// there is none. So a person who did not ask for a recovery learns why they are out.
func (a *Accounts) LastRecovery(ctx context.Context, by authn.Identity) (Recovery, bool, error) {
	account, ok := by.Account()
	var last Recovery
	var signIn sql.NullString
	err := a.db.QueryRowContext(ctx, a.recovered, sql.NullString{String: account, Valid: ok}, by.Issuer(), by.UserID()).Scan(&last.At, &signIn)
	if errors.Is(err, sql.ErrNoRows) {
		return Recovery{}, false, nil
	}
	if err != nil {
		return Recovery{}, false, fmt.Errorf("account: read the last recovery: %w", err)
	}
	last.SignIn = signIn.String
	return last, true, nil
}

// Attach makes the sign-in of added one more way in to the account of by, and reports whether it is new there
// (ST-SUP-RP33-LC05). Both are identities that the verifier gave for a token, so the caller proved both; it compares no
// address, name or other claim of the two. The caller of Attach checks how old the two sign-ins are.
//
// A sign-in that opens another account is refused with ErrTaken, and accounts are never merged. The one exception is an
// account that nothing hangs on: it is in no tenant, which is checked under the lock, and free, which Attach asks for its
// permissions before the lock, says that it holds none. Its sign-in then moves, and the empty account stays with no way in. subjectType is the subject type of a person.
func (a *Accounts) Attach(ctx context.Context, by, added authn.Identity, subjectType string, free func(ctx context.Context, account string) (bool, error)) (id string, fresh bool, err error) {
	account, ok := by.Account()
	via, _ := by.SignIn()
	in := SignIn{Issuer: added.Issuer(), Subject: added.UserID()}
	switch {
	case !ok:
		return "", false, ErrNone
	case !slices.Contains(a.issuers, in.Issuer):
		return "", false, ErrIssuer
	case !in.valid():
		return "", false, ErrSignIn
	}
	// The account of the added sign-in is read now, and the change is refused when it is another one under the lock.
	var other, ignored string
	if err := a.db.QueryRowContext(ctx, a.of, in.Issuer, in.Subject).Scan(&other, &ignored); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, fmt.Errorf("account: read the account of a sign-in: %w", err)
	}
	if other != "" && other != account {
		empty, err := free(ctx, other)
		if err != nil {
			return "", false, fmt.Errorf("%w: %w", ErrPermissions, err)
		}
		if !empty {
			return "", false, ErrTaken
		}
	}
	var outcome string
	if err := a.db.QueryRowContext(ctx, a.attach, account, via, in.Issuer, in.Subject, subjectType, other).Scan(&outcome, &id); err != nil {
		return "", false, fmt.Errorf("account: add a sign-in to an account: %w", err)
	}
	switch outcome {
	case "attached", "moved":
		a.Forget(in)
		return id, true, nil
	case "again":
		return id, false, nil
	case "gone":
		return "", false, ErrNone
	case "full":
		return "", false, ErrFull
	case "often":
		return "", false, ErrOften
	}
	return "", false, ErrTaken
}

// Detach takes the sign-in with the ID signIn from the account of by (ST-SUP-RP33-LC06). It refuses the last sign-in of an
// issuer that the service trusts, also for two calls at one time. The sign-in opens the account no more: at once on this
// replica, and after at most MaxAge on another.
func (a *Accounts) Detach(ctx context.Context, by authn.Identity, signIn string) error {
	account, ok := by.Account()
	if !ok {
		return ErrNone
	}
	// The ID of a sign-in has the form of the ID of an account.
	if !authn.ValidAccount(signIn) {
		return ErrUnknown
	}
	via, _ := by.SignIn()
	var outcome string
	var in SignIn
	if err := a.db.QueryRowContext(ctx, a.detach, account, via, signIn, a.issuers).Scan(&outcome, &in.Issuer, &in.Subject); err != nil {
		return fmt.Errorf("account: take a sign-in from an account: %w", err)
	}
	switch outcome {
	case "detached":
		a.Forget(in)
		return nil
	case "gone":
		return ErrNone
	case "last":
		return ErrLast
	}
	return ErrUnknown
}
