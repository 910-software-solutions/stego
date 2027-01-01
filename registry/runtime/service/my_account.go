package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The paths of the routes of the caller's own account under the base path (ST-SUP-RC27-OC34).
const (
	MyAccountPath    = "/stego/my-account"
	AddSignInPath    = MyAccountPath + "/sign-ins"
	DetachSignInPath = AddSignInPath + "/{" + signInPathValue + "}/detach"
	signInPathValue  = "signInId"
)

// The codes of the refusals of a change of the caller's own account.
const (
	// ErrorCodeNoAccount refuses a change by a sign-in that opens no account: there is nothing to add to.
	ErrorCodeNoAccount = "account.none"
	// ErrorCodeSignInTaken refuses a sign-in that opens another account, which is in use.
	ErrorCodeSignInTaken = command.ErrorCodeSignInTaken
	// ErrorCodeSignInLimit refuses one more sign-in than account.MaxPerAccount.
	ErrorCodeSignInLimit = "account.sign_in_limit"
	// ErrorCodeSignInOften refuses more than account.MaxPerDay additions in a day.
	ErrorCodeSignInOften = "account.sign_in_changes_limit"
	// ErrorCodeLastSignIn refuses to take off the last sign-in that works.
	ErrorCodeLastSignIn = "account.last_sign_in"
	// ErrorCodeSignInRefused refuses a second token that is not one of a sign-in of the service.
	ErrorCodeSignInRefused = "account.sign_in_refused"
	// ErrorCodeSignInOld refuses a second token whose sign-in is not recent. The refusal of the first one, which the
	// request came with, is authn.ErrorCodeSignInNotRecent.
	ErrorCodeSignInOld = "account.sign_in_not_recent"
)

// DefaultSignInAge is the most age of a sign-in that changes the account of its person, in a service that declares no
// members of a tenant.
const DefaultSignInAge = 15 * time.Minute

// SignInChangedEvent is the event name of the line of a sign-in that a person added to their account or took from it.
// docs/operations.md describes it.
const SignInChangedEvent = "account.sign_in.changed"

// myAccount serves the caller's own account.
type myAccount struct {
	accounts    *account.Accounts
	verifier    *authn.Verifier
	recent      *authn.RecentSignIn
	subjectType string
	problemType string
	// names gives the name of each provider of the list by its issuer.
	names map[string]string
	// recovery reads the open recovery for a person, in a service that declares members; else it is nil.
	recovery func(ctx context.Context, person authz.Principal) (tenant.OpenRecovery, error)
	// free tells whether an account holds no permission outside a tenant.
	free func(ctx context.Context, account string) (bool, error)
}

// signInDemand is how recent a sign-in must be that changes the account of its person, and the claim that proves it: the
// demand that the declaration makes for the changes of the members, or else 15 minutes by auth_time.
func signInDemand(m *MemberRoles) (time.Duration, authn.SignInProof) {
	if m == nil {
		return DefaultSignInAge, authn.SignInByAuthTime
	}
	return m.SignInWithin, m.SignInProof
}

// freeAccount gives the reader that tells whether an account holds no permission on the resource of the whole service,
// which the operator and the opener of tenants hold.
func (svc *Service) freeAccount(p *Provisioning) (func(ctx context.Context, account string) (bool, error), error) {
	resource, err := authz.ServiceResource(p.ResourceType, svc.parts.Service)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, account string) (bool, error) {
		relations, err := svc.provider.RelationsOf(ctx, resource.Type)
		if err != nil {
			return false, err
		}
		for _, relation := range relations {
			held, err := svc.provider.Exists(ctx, authz.Filter{ResourceType: resource.Type, ResourceID: resource.ID, Relation: relation,
				SubjectType: svc.parts.SubjectType, SubjectID: account})
			if held || err != nil {
				return false, err
			}
		}
		return true, nil
	}, nil
}

func newMyAccount(svc *Service, s Settings, p *Provisioning) (*myAccount, error) {
	within, proof := signInDemand(svc.parts.Members)
	recent, err := authn.NewRecentSignIn(within, proof, svc.parts.ProblemType)
	if err != nil {
		return nil, err
	}
	m := &myAccount{accounts: svc.accounts, verifier: svc.verifier, recent: recent, subjectType: svc.parts.SubjectType,
		problemType: svc.parts.ProblemType, names: map[string]string{}}
	if svc.parts.Members != nil {
		m.recovery = func(ctx context.Context, person authz.Principal) (tenant.OpenRecovery, error) {
			return tenant.RecoveryFor(ctx, svc.pool, svc.parts.Workers.TenantSchema, person)
		}
	}
	for _, provider := range s.Providers {
		m.names[provider.Issuer] = provider.Name
	}
	if m.free, err = svc.freeAccount(p); err != nil {
		return nil, err
	}
	return m, nil
}

// MyAccount gives the handlers of the caller's own account: the read of its sign-ins, GET <base path>/stego/my-account,
// the addition of one, POST <base path>/stego/my-account/sign-ins, and the end of one, POST <base
// path>/stego/my-account/sign-ins/{signInId}/detach (ST-SUP-RC27-OC34). The tenant check exempts them: each gives and
// changes only what is the caller's own.
func (svc *Service) MyAccount() (read, add, detach http.Handler) {
	m := svc.tenants.account
	return http.HandlerFunc(m.read), http.HandlerFunc(m.add), http.HandlerFunc(m.detach)
}

// ownSignIn is one sign-in of the answer. It holds no subject.
type ownSignIn struct {
	ID         string    `json:"id"`
	Issuer     string    `json:"issuer"`
	Name       string    `json:"name,omitempty"`
	AttachedAt time.Time `json:"attached_at"`
	Works      bool      `json:"works"`
	ThisOne    bool      `json:"this_one"`
}

// ownRecovery tells of a recovery by an administrator: its time, and the sign-in that it added, or none for a sign-in
// that it ended. The audit log of the tenant tells who made it.
type ownRecovery struct {
	At     time.Time `json:"at"`
	SignIn string    `json:"sign_in,omitempty"`
}

// openRecovery is an open recovery in the answer. It holds no secret, and not who made it, which the audit log of the
// tenant tells.
type openRecovery struct {
	TenantID  string    `json:"tenant_id"`
	ReadyAt   time.Time `json:"ready_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (m *myAccount) read(w http.ResponseWriter, r *http.Request) {
	id, ok := authn.FromContext(r.Context())
	if !ok {
		m.refuse(w, r, http.StatusUnauthorized, "", "")
		return
	}
	m.answer(w, r, id, http.StatusOK)
}

// answer writes the account of id with its sign-ins and the time until which this sign-in may change it, or an account of
// null for a sign-in that opens none.
func (m *myAccount) answer(w http.ResponseWriter, r *http.Request, id authn.Identity, status int) {
	body := struct {
		Account *string     `json:"account"`
		SignIns []ownSignIn `json:"sign_ins"`
		// ChangeUntil and SignInMaxAge tell an app whether the person must sign in again before a change, so that it asks
		// before it sends them to a second provider.
		ChangeUntil  *time.Time `json:"change_until"`
		SignInMaxAge int        `json:"sign_in_max_age"`
		// Recovery is the last recovery of the account, or the one that ended the sign-in of the caller.
		Recovery *ownRecovery `json:"recovery,omitempty"`
		// Open is the recovery of the account that is not used, which the person can refuse.
		Open *openRecovery `json:"open_recovery,omitempty"`
	}{SignIns: []ownSignIn{}, SignInMaxAge: int(m.recent.MaxAge() / time.Second)}
	if own, ok := id.Account(); ok {
		held, err := m.accounts.SignIns(r.Context(), id)
		if err != nil {
			m.fail(w, r, err)
			return
		}
		body.Account = &own
		if until := m.recent.Until(id).UTC(); !until.IsZero() {
			body.ChangeUntil = &until
		}
		if m.recovery != nil {
			person, err := authz.Person(m.subjectType, id)
			if err != nil {
				m.fail(w, r, err)
				return
			}
			switch open, err := m.recovery(r.Context(), person); {
			case err == nil:
				body.Open = &openRecovery{TenantID: open.Tenant.ID(), ReadyAt: open.ReadyAt.UTC(), ExpiresAt: open.EndsAt.UTC()}
			case !errors.Is(err, tenant.ErrNoRecovery):
				m.fail(w, r, err)
				return
			}
		}
		used, _ := id.SignIn()
		for _, h := range held {
			body.SignIns = append(body.SignIns, ownSignIn{ID: h.ID, Issuer: h.Issuer, Name: m.names[h.Issuer],
				AttachedAt: h.AttachedAt.UTC(), Works: h.Works, ThisOne: h.ID == used})
		}
	}
	switch last, found, err := m.accounts.LastRecovery(r.Context(), id); {
	case err != nil:
		m.fail(w, r, err)
		return
	case found:
		body.Recovery = &ownRecovery{At: last.At.UTC(), SignIn: last.SignIn}
	}
	data, err := json.Marshal(body)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json")
	header.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// changes gives the identity of a request that may change the account: it opens one, and its sign-in is recent, so a
// stolen token changes nothing when the sign-in that gave it is older.
func (m *myAccount) changes(w http.ResponseWriter, r *http.Request) (authn.Identity, bool) {
	id, ok := authn.FromContext(r.Context())
	if !ok {
		m.refuse(w, r, http.StatusUnauthorized, "", "")
		return id, false
	}
	if _, ok := id.Account(); !ok {
		m.fail(w, r, account.ErrNone)
		return id, false
	}
	if !m.recent.Holds(id) {
		m.recent.Refuse(w, r, id)
		return id, false
	}
	return id, true
}

// add makes the sign-in of the token of the body one more way in to the account of the caller. The verifier of the
// service checks that token as it checks each other, and its sign-in must be recent too, so the person proved both just
// now (ST-SUP-RP33-LC05).
func (m *myAccount) add(w http.ResponseWriter, r *http.Request) {
	id, ok := m.changes(w, r)
	if !ok {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, authn.MaxTokenBytes+1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Token == "" {
		m.refuse(w, r, http.StatusBadRequest, command.ErrorCodeInvalid, "The body must be one JSON object with the member token.")
		return
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		m.refuse(w, r, http.StatusBadRequest, command.ErrorCodeInvalid, "The body must be one JSON object with the member token.")
		return
	}
	added, err := m.verifier.Verify(r.Context(), body.Token)
	switch {
	case errors.Is(err, authn.ErrKeysAway):
		m.refuse(w, r, http.StatusServiceUnavailable, command.ErrorCodeUnavailable, "")
		return
	case err != nil:
		m.refuse(w, r, http.StatusBadRequest, ErrorCodeSignInRefused, "The token is not one of a sign-in of this service.")
		return
	case !m.recent.Holds(added):
		m.refuse(w, r, http.StatusBadRequest, ErrorCodeSignInOld, "The sign-in of the token is too old. Sign in again there, and send the new token.")
		return
	}
	signIn, fresh, err := m.accounts.Attach(r.Context(), id, added, m.subjectType, m.free)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	status := http.StatusOK
	if fresh {
		status = http.StatusCreated
		m.tell(r.Context(), "attached", id, signIn)
	}
	m.answer(w, r, id, status)
}

// detach takes the sign-in of the path from the account of the caller (ST-SUP-RP33-LC06).
func (m *myAccount) detach(w http.ResponseWriter, r *http.Request) {
	id, ok := m.changes(w, r)
	if !ok {
		return
	}
	signIn := r.PathValue(signInPathValue)
	if err := m.accounts.Detach(r.Context(), id, signIn); err != nil {
		m.fail(w, r, err)
		return
	}
	m.tell(r.Context(), "detached", id, signIn)
	m.answer(w, r, id, http.StatusOK)
}

// tell writes the line of a change. The row of the change in the database is the record; the line is its copy outside of
// the database, for the days after a restore. It holds the opaque IDs only.
func (m *myAccount) tell(ctx context.Context, change string, id authn.Identity, signIn string) {
	of, _ := id.Account()
	slog.InfoContext(ctx, "service: a person changed the sign-ins of their account", otel.SlogEventKey, SignInChangedEvent,
		"change", change, "account", of, "sign_in", signIn)
}

// fail writes the answer to an error of the accounts.
func (m *myAccount) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, account.ErrNone):
		m.refuse(w, r, http.StatusConflict, ErrorCodeNoAccount, "This sign-in opens no account. Sign in with the one that opens yours, and add this one there.")
	case errors.Is(err, account.ErrTaken):
		m.refuse(w, r, http.StatusConflict, ErrorCodeSignInTaken, "This sign-in opens another account. To use it for this account, sign in with it, leave the tenants that it is in, and add it again. When it still opens another account, that one holds a permission of the service, which only the operator can take away.")
	case errors.Is(err, account.ErrFull):
		m.refuse(w, r, http.StatusConflict, ErrorCodeSignInLimit, fmt.Sprintf("An account has at most %d sign-ins.", account.MaxPerAccount))
	case errors.Is(err, account.ErrOften):
		w.Header().Set("Retry-After", "3600")
		m.refuse(w, r, http.StatusTooManyRequests, ErrorCodeSignInOften, fmt.Sprintf("An account adds at most %d sign-ins in a day.", account.MaxPerDay))
	case errors.Is(err, account.ErrLast):
		m.refuse(w, r, http.StatusConflict, ErrorCodeLastSignIn, "This is the last sign-in of the account that works. Add another one first.")
	case errors.Is(err, account.ErrUnknown):
		m.refuse(w, r, http.StatusNotFound, "", "")
	case tenant.Unavailable(err), errors.Is(err, account.ErrPermissions):
		command.LogUnavailable(r.Context(), accountUnavailableLog, "my-account", "http", err)
		m.refuse(w, r, http.StatusServiceUnavailable, command.ErrorCodeUnavailable, "")
	default:
		m.refuse(w, r, http.StatusInternalServerError, command.ErrorCodeInternal, "")
	}
}

func (m *myAccount) refuse(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", strconv.Itoa(1+rand.IntN(3)))
	}
	otel.SetErrorCode(r.Context(), code)
	writeTenantProblemWith(w, status, m.problemType, code, detail)
}

// accountUnavailableLog holds back the warn lines of a change that the database or the permissions could not serve.
var accountUnavailableLog = authz.NewCauseLog(nil)

// accountRoutes gives the routes of the caller's own account beside the route mine of the caller's own tenants.
func accountRoutes(mine string) []string {
	base := strings.TrimSuffix(strings.TrimPrefix(mine, "GET "), MyTenantsPath)
	return []string{"GET " + base + MyAccountPath, "POST " + base + AddSignInPath, "POST " + base + DetachSignInPath}
}
