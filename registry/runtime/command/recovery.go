package command

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds the recovery of an account (ST-SUP-RC27-OC35). A person who lost their sign-in asks an administrator of
// their tenant, who makes one secret for the account. The person signs in with a new sign-in, of any provider of the
// service, and adds it to the account with the secret. Nothing compares an address or a name.

// The actions of the audit rows of a recovery.
const (
	MakeRecoveryCommand   = "recover-member"
	RecoverAccountCommand = "recover-account"
	RefuseRecoveryCommand = "refuse-recovery"
)

const (
	// ErrorCodeNotRecoverable is a recovery for an account that an administrator of one tenant may not open, because it
	// belongs to another tenant too or holds a permission of the whole service: 409. The answer does not tell which.
	ErrorCodeNotRecoverable = "account.not_recoverable"
	// ErrorCodeRecovery is the one answer to a secret that gives back no account, whatever the cause: 404.
	ErrorCodeRecovery = "recovery.not_valid"
	// ErrorCodeRecoveryWaits is a good secret before the end of the wait that the declaration states: 409.
	ErrorCodeRecoveryWaits = "recovery.waits"
	// ErrorCodeSignInTaken is a sign-in that opens another account, which is in use, and ErrorCodeSignInLimit an account
	// with as many sign-ins as it may have: 409.
	ErrorCodeSignInTaken = "account.sign_in_taken"
	ErrorCodeSignInLimit = "account.sign_in_limit"
)

const (
	// RecoveryPrefix starts the text of the secret of a recovery, so that a scanner finds a leaked one.
	RecoveryPrefix = "stgr_"
	// RecoveryLife is how long the secret of a recovery is good.
	RecoveryLife = tenant.MaxRecoveryLife
)

// newSecret makes the text of a secret of 256 random bits that starts with prefix.
func newSecret(prefix string) (string, error) {
	random := make([]byte, invitationSecretSize)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(random), nil
}

// secretOf tells whether text has the one form of a secret that newSecret makes with prefix.
func secretOf(prefix, text string) bool {
	random, ok := strings.CutPrefix(text, prefix)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(random)
	return ok && err == nil && len(decoded) == invitationSecretSize
}

// unbound refuses a person who holds a permission of the whole service, such as the operator: what an administrator of one
// tenant gives back must open no more than that tenant.
func (m *members) unbound(ctx context.Context, account string) error {
	free, err := m.Free(ctx, account)
	switch {
	case err != nil:
		return unavailablef("the permissions of an account were not read")
	case !free:
		return tenant.ErrNotAlone
	}
	return nil
}

// makeRecovery makes a recovery for a member of the tenant. Only an administrator of the tenant may, whatever the role of
// the member. The secret is in the first answer only, as the one of an invitation is.
func (m *members) makeRecovery(_ *http.Request, body []byte, caller string) (*memberChange, string, error) {
	var asked struct {
		Account   string `json:"account"`
		EndOthers bool   `json:"end_others"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	person, known := m.personOf(asked.Account)
	if !known || person == caller {
		return nil, AccountField, nil // A person adds a sign-in to their own account with a proof of both.
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", err
	}
	secret, err := newSecret(RecoveryPrefix)
	if err != nil {
		return nil, "", err
	}
	type answer struct {
		RecoveryID  string    `json:"recovery_id"`
		Account     string    `json:"account"`
		EndOthers   bool      `json:"end_others"`
		ReadyAt     time.Time `json:"ready_at"`
		ExpiresAt   time.Time `json:"expires_at"`
		Secret      string    `json:"secret,omitempty"`
		SecretShown bool      `json:"secret_shown"`
	}
	admin := []string{m.AdminRelation}
	change := &memberChange{command: MakeRecoveryCommand, resourceType: MemberResourceType, resource: person, recent: true, gives: admin}
	change.read = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) ([]string, error) {
		own, err := tenant.RolesOf(ctx, q, m.Schema, t, caller)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(own, m.AdminRelation) {
			return nil, tenant.ErrNoInvitation // A deny, for each other member.
		}
		return m.givenBy(admin), nil
	}
	change.check = func(ctx context.Context) error { return m.unbound(ctx, asked.Account) }
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		ready, ends, err := tenant.MakeRecovery(ctx, q, m.Schema, t, tenant.NewRecovery{ID: id.String(), Digest: sha256.Sum256([]byte(secret)),
			Person: person, Maker: caller, EndOthers: asked.EndOthers, Wait: m.RecoveryWait, Life: RecoveryLife})
		if err != nil {
			return memberWrite{}, err
		}
		return memberWrite{after: map[string]any{"recovery_id": id.String(), "end_others": asked.EndOthers, "ready_at": ready.UTC().Format(time.RFC3339), "expires_at": ends.UTC().Format(time.RFC3339)},
			status: http.StatusCreated,
			answer: answer{RecoveryID: id.String(), Account: asked.Account, EndOthers: asked.EndOthers, ReadyAt: ready.UTC(), ExpiresAt: ends.UTC()}}, nil
	}
	change.finish = func(stored []byte) ([]byte, error) {
		var first answer
		if err := json.Unmarshal(stored, &first); err != nil {
			return nil, err
		}
		first.Secret, first.SecretShown = secret, true
		return json.Marshal(first)
	}
	return change, "", nil
}

// recoverAccount adds the sign-in of the caller to the account of the secret. The caller may have no account yet, and
// belongs to no tenant as this sign-in, so the secret names both. The sign-in must be recent.
func (m *members) recoverAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	if _, err := BindCaller(r.Context(), m.SubjectType); err != nil {
		m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	identity, _ := authn.FromContext(r.Context())
	if !m.Recent.Holds(identity) {
		m.Recent.Refuse(w, r, identity)
		return
	}
	var asked struct {
		Secret string `json:"secret"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody))
	if err != nil || decodeMembers(body, &asked) != nil {
		m.rt.writeProblem(w, http.StatusBadRequest, "", "")
		return
	}
	req := Request{RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	result, err := m.restore(r.Context(), req, identity, asked.Secret)
	if err != nil {
		o := memberOutcome(err)
		m.rt.unlistedOutcome(r.Context(), RecoverAccountCommand, o, Bound{})
		m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	m.rt.answerChange(w, r, result, tenantRevocation{})
}

// restore adds the sign-in of caller to the account of secret, with one audit row in the tenant that the secret comes
// from. The row names the account as its actor, because the sign-in opens that account now, and who made the recovery.
func (m *members) restore(ctx context.Context, req Request, caller authn.Identity, secret string) (Result, error) {
	if !secretOf(RecoveryPrefix, secret) {
		return Result{}, tenant.ErrNoRecovery
	}
	digest := sha256.Sum256([]byte(secret))
	target, person, err := tenant.RecoveryOf(ctx, m.rt.cfg.DB, tenant.GivenSecret{Schema: m.Schema, Digest: digest})
	switch {
	case errors.Is(err, tenant.ErrNoRecovery):
		return Result{}, err
	case err != nil:
		return Result{}, m.failed(err, "the recovery was not read")
	}
	of := m.accountOf(person)
	if err := m.unbound(ctx, of); err != nil {
		return Result{}, err
	}
	other, _ := caller.Account()
	if other != "" && other != of {
		switch free, err := m.Free(ctx, other); {
		case err != nil:
			return Result{}, unavailablef("the permissions of an account were not read")
		case !free:
			return Result{}, tenant.ErrSignInTaken
		}
	}
	var result Result
	hooked := false
	err = tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, target, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the recovery of an account has no transaction of the tenant runtime")
		}
		done, err := tenant.Recover(ctx, q, m.Schema, t, digest, tenant.Recovering{Issuer: caller.Issuer(), Subject: caller.UserID(), Checked: other, MaxSignIns: account.MaxPerAccount})
		if err != nil {
			return err
		}
		if !done.Again {
			// The account of the sign-in, which the line before gave it.
			now, err := m.Accounts.EnsureIdentity(ctx, q, caller)
			if err != nil {
				return err
			}
			if req.Principal, err = authz.Person(m.SubjectType, now); err != nil {
				return err
			}
			if err := m.record(ctx, tx, req, t, RecoverAccountCommand, MemberResourceType, person, nil, map[string]any{"recovery_id": done.ID,
				"made_by": done.Maker, "sign_in_id": done.SignIn, "end_others": done.EndOthers}); err != nil {
				return err
			}
		}
		result.Response, err = memberAnswer(http.StatusOK, map[string]string{TenantIDField: t.ID(), AccountField: of}, false)
		hooked = err == nil
		return err
	}})
	if hooked {
		// Also when the connection broke at the COMMIT, whose outcome is then not known: this replica reads them again.
		m.Accounts.Forget(account.SignIn{Issuer: caller.Issuer(), Subject: caller.UserID()})
		m.Accounts.ForgetAccount(of)
	}
	if err != nil {
		if errors.Is(err, tenant.ErrNotProvisioned) {
			return Result{}, tenant.ErrNoRecovery // The tenant was retired since the read.
		}
		return Result{}, m.changeError(err, hooked)
	}
	return result, nil
}

// refuseRecovery ends the open recovery for the account of the caller, who did not ask for one. The sign-in must be
// recent, so a stolen token does not keep a person out of their account.
func (m *members) refuseRecovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	caller, err := BindCaller(r.Context(), m.SubjectType)
	if err != nil {
		m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	identity, _ := authn.FromContext(r.Context())
	if !m.Recent.Holds(identity) {
		m.Recent.Refuse(w, r, identity)
		return
	}
	req := Request{Principal: caller.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	result, err := m.refuse(r.Context(), req, caller.NoAccount)
	if err != nil {
		o := memberOutcome(err)
		m.rt.unlistedOutcome(r.Context(), RefuseRecoveryCommand, o, Bound{})
		m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	m.rt.answerChange(w, r, result, tenantRevocation{})
}

func (m *members) refuse(ctx context.Context, req Request, noAccount bool) (Result, error) {
	if noAccount {
		return Result{}, tenant.ErrNoRecovery
	}
	open, err := tenant.RecoveryFor(ctx, m.rt.cfg.DB, m.Schema, req.Principal)
	switch {
	case errors.Is(err, tenant.ErrNoRecovery):
		return Result{}, err
	case err != nil:
		return Result{}, m.failed(err, "the recovery was not read")
	}
	var result Result
	hooked, person := false, req.Principal.Subject().String()
	err = tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, open.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the refusal of a recovery has no transaction of the tenant runtime")
		}
		id, err := tenant.RefuseRecovery(ctx, q, m.Schema, t, person)
		if err != nil {
			return err
		}
		if err := m.record(ctx, tx, req, t, RefuseRecoveryCommand, MemberResourceType, person, map[string]any{"recovery_id": id}, nil); err != nil {
			return err
		}
		result.Response, err = memberAnswer(http.StatusOK, map[string]string{TenantIDField: t.ID(), AccountField: m.accountOf(person)}, false)
		hooked = err == nil
		return err
	}})
	if errors.Is(err, tenant.ErrNotProvisioned) {
		return Result{}, tenant.ErrNoRecovery
	}
	if err != nil {
		return Result{}, m.changeError(err, hooked)
	}
	return result, nil
}
