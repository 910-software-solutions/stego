package command

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/companydomain"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds which sign-ins open the tenant of a company, and the two ways back in by a proof in the DNS of the
// company: for an administrator while the sign-in of the company is broken, and for a member of a tenant that lost its
// last administrator. No person of the operator is needed for either.

// The actions of the audit rows.
const (
	GetCompanySignInCommand = "get-company-sign-in"
	SetCompanySignInCommand = "set-company-sign-in"
	AskProofCommand         = "ask-company-proof"
	UseProofCommand         = "use-company-proof"
	ClaimAdminCommand       = "claim-admin"
	RefuseClaimCommand      = "refuse-admin-claim"
)

// The resource types of these audit rows.
const (
	CompanyResourceType      = "company-sign-in"
	CompanyProofResourceType = "company-proof"
)

// ErrorCodeCompanySignIn is the switch to the sign-in of the company only by an administrator whose own sign-in is not
// one of the company, who would lock themselves out: 409.
const ErrorCodeCompanySignIn = "company_sign_in.not_yours"

// adminChallengeLabel ends the name of the service in the record of a proof, so whoever sets it sees that it is no record
// of a join.
const adminChallengeLabel = "-admin"

var errCompanySignIn = errors.New("command: the sign-in of the administrator is not one of the company")

func (m *members) getCompanySignIn(ctx context.Context, q tenant.Querier, _ *http.Request, b Bound) ([]byte, error) {
	on, err := tenant.AnySignIn(ctx, q, m.Schema, b.Tenant)
	if err != nil {
		return nil, memberFailed(err, "the switch of the sign-ins was not read")
	}
	notices, err := m.noticeItems(ctx, q, b.Tenant)
	if err != nil {
		return nil, memberFailed(err, "the notices of the tenant were not read")
	}
	return json.Marshal(struct {
		AnySignIn bool         `json:"any_sign_in"`
		Notices   []noticeItem `json:"notices,omitempty"`
	}{on, notices})
}

// ofCompany tells whether identity is a sign-in of the company of t: one that proves a domain that t proved, or one of the
// provider and the company of its directory.
func (m *members) ofCompany(ctx context.Context, q tenant.Querier, t tenant.Tenant, identity authn.Identity) (bool, error) {
	if domain, ok := identity.CompanyDomain(); ok && m.Domains != nil {
		domains, err := tenant.Domains(ctx, q, m.Schema, t)
		if err != nil {
			return false, err
		}
		for _, d := range domains {
			if d.State() == tenant.DomainProved && d.Domain == domain.String() {
				return true, nil
			}
		}
	}
	if m.Directory == nil || identity.CompanyMissing() {
		return false, nil
	}
	d, err := tenant.DirectoryOf(ctx, q, m.Schema, t)
	if errors.Is(err, tenant.ErrNoDirectory) {
		return false, nil
	}
	company, _ := identity.Company()
	return err == nil && d.Issuer == identity.Issuer() && d.Company == company, err
}

// setCompanySignIn sets whether each sign-in of an account opens the places that the company gave. The way to the sign-in
// of the company only needs a sign-in of the company, so an administrator cannot lock themselves out by it.
func (m *members) setCompanySignIn(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		AnySignIn *bool `json:"any_sign_in"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	if asked.AnySignIn == nil {
		return nil, "any_sign_in", nil
	}
	identity, _ := authn.FromContext(r.Context())
	change := m.ofDirectory(SetCompanySignInCommand, CompanyResourceType, "", true)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		change.resource = t.ID()
		before, err := tenant.AnySignIn(ctx, q, m.Schema, t)
		if err != nil {
			return memberWrite{}, err
		}
		if !*asked.AnySignIn {
			of, err := m.ofCompany(ctx, q, t, identity)
			if err != nil {
				return memberWrite{}, err
			}
			if !of {
				return memberWrite{}, errCompanySignIn
			}
		}
		state := func(on bool) map[string]any { return map[string]any{"any_sign_in": on} }
		return memberWrite{before: state(before), after: state(*asked.AnySignIn), status: http.StatusOK, answer: map[string]bool{"any_sign_in": *asked.AnySignIn}, tenant: true},
			tenant.SetAnySignIn(ctx, q, m.Schema, t, *asked.AnySignIn)
	}
	return change, "", nil
}

// proofRequest reads a request of a member for a proof. The tenant check exempts it, because the sign-in of the request
// may be one that does not open the tenant.
func (m *members) proofRequest(w http.ResponseWriter, r *http.Request) (req Request, identity authn.Identity, body []byte, ok bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return req, identity, nil, false
	}
	b, err := BindCaller(r.Context(), m.SubjectType)
	if err != nil {
		m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return req, identity, nil, false
	}
	identity, _ = authn.FromContext(r.Context())
	if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody)); err != nil {
		m.rt.writeProblem(w, http.StatusBadRequest, "", "")
		return req, identity, nil, false
	}
	if b.NoAccount {
		m.proofFailed(w, r, AskProofCommand, tenant.ErrNotOpen)
		return req, identity, nil, false
	}
	if !m.Recent.Holds(identity) {
		m.Recent.Refuse(w, r, identity)
		return req, identity, nil, false
	}
	return Request{Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}, identity, body, true
}

func (m *members) proofFailed(w http.ResponseWriter, r *http.Request, command string, err error) {
	o := memberOutcome(notOpen(err))
	m.rt.unlistedOutcome(r.Context(), command, o, Bound{})
	m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
}

// proofItem is a proof in an answer. Kind says what it is for: sign_in opens the tenant to the sign-in of the request for a
// day, and admin makes the person the administrator. State is asked, waiting with At for when it is due, or done.
type proofItem struct {
	ProofID   string        `json:"proof_id"`
	TenantID  string        `json:"tenant_id"`
	Kind      string        `json:"kind"`
	State     string        `json:"state"`
	Record    *domainRecord `json:"record,omitempty"`
	At        *time.Time    `json:"at,omitempty"`
	ExpiresAt *time.Time    `json:"expires_at,omitempty"`
}

// askProof gives a member the record that proves that they act for the company. Each request that a proof would do nothing
// for gets one answer, whatever the cause, so nobody learns which tenant has no administrator.
func (m *members) askProof(w http.ResponseWriter, r *http.Request) {
	req, identity, body, ok := m.proofRequest(w, r)
	if !ok {
		return
	}
	var asked struct {
		TenantID string `json:"tenant_id"`
		Domain   string `json:"domain"`
	}
	domain, err := companydomain.Domain{}, error(nil)
	if decodeMembers(body, &asked) == nil {
		domain, err = companydomain.Parse(asked.Domain)
	}
	if err != nil || domain.Ownable() != nil {
		m.rt.writeFieldProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid, DomainField)
		return
	}
	item, err := m.newProof(r.Context(), req, identity, asked.TenantID, domain)
	if err != nil {
		m.proofFailed(w, r, AskProofCommand, err)
		return
	}
	m.answerProof(w, r, http.StatusCreated, item)
}

func (m *members) answerProof(w http.ResponseWriter, r *http.Request, status int, item proofItem) {
	response, err := memberAnswer(status, item, false)
	if err != nil {
		m.rt.writeProblem(w, http.StatusInternalServerError, "", ErrorCodeInternal)
		return
	}
	m.rt.answerChange(w, r, Result{Response: response}, tenantRevocation{})
}

func (m *members) newProof(ctx context.Context, req Request, identity authn.Identity, id string, domain companydomain.Domain) (proofItem, error) {
	// The tenants of the person come from the list, so an ID that is not one of them names nothing.
	places, err := m.Members.Places(ctx, req.Principal, "")
	if err != nil {
		return proofItem{}, memberFailed(err, "the tenants of the person were not read")
	}
	var target tenant.Tenant
	for _, p := range places {
		if p.Tenant.ID() == id {
			target = p.Tenant
		}
	}
	signIn, ok := identity.SignIn()
	if target.IsZero() || !ok {
		return proofItem{}, tenant.ErrNotOpen
	}
	challenge, err := companydomain.NewChallenge(recordLabel(m.rt.cfg.Service)+adminChallengeLabel, domain)
	if err != nil {
		return proofItem{}, internalf("the record of a proof was not made")
	}
	person := req.Principal.Subject().String()
	signed, _ := identity.CompanyDomain()
	proof := tenant.CompanyProof{ID: NewID(), Person: person, SignIn: signIn, Domain: domain, Signed: signed, Challenge: challenge}
	asked := time.Now().UTC()
	ends := asked.Add(tenant.CompanyProofLife)
	item := proofItem{ProofID: proof.ID, TenantID: target.ID(), State: "asked", Record: m.proofRecord(challenge, asked), ExpiresAt: &ends}
	err = m.changeProof(ctx, req, target, func(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant) (string, map[string]any, error) {
		if item.Kind, err = tenant.AskProof(ctx, q, m.Schema, t, proof, m.Domains.Times.Sight); err != nil {
			return "", nil, err
		}
		if item.Kind == tenant.ProofOfAdmin {
			// The members learn of the claim now, so they can object while the record is set and while the claim waits.
			if err := m.tell(ctx, tx, q, t, EventAdminClaimAsked, person, domain.String()); err != nil {
				return "", nil, err
			}
		}
		return AskProofCommand, map[string]any{"kind": item.Kind, "domain": domain.String()}, nil
	}, proof.ID)
	return item, err
}

// proofRecord is the record of a proof that was asked for at asked. A claim that waits is looked up again when it is due.
func (m *members) proofRecord(c companydomain.Challenge, asked time.Time) *domainRecord {
	return &domainRecord{Type: "TXT", Name: c.Name, Value: c.ValueUntil(asked.Add(tenant.CompanyProofLife + m.Domains.AdminClaimWait))}
}

// changeProof runs change in the transaction of the members of target, and writes its one audit row with the action and
// the state that it gives. A change with the action ClaimAdminCommand also makes the person an administrator at the
// provider.
func (m *members) changeProof(ctx context.Context, req Request, target tenant.Tenant, change func(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant) (string, map[string]any, error), id string) error {
	hooked := false
	person := req.Principal.Subject().String()
	err := tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, target, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the change of a proof has no transaction of the tenant runtime")
		}
		command, after, err := change(ctx, tx, q, t)
		if err != nil {
			return err
		}
		if err := m.record(ctx, tx, req, t, command, CompanyProofResourceType, id, nil, after); err != nil {
			return err
		}
		if command == ClaimAdminCommand {
			if _, err := m.relate(ctx, tx, req, t, memberWrite{person: person, got: []string{m.AdminRelation}}); err != nil {
				return err
			}
			if _, err := tenant.RaiseBackup(ctx, q, m.Schema, t); err != nil { // It ends the loss.
				return err
			}
		}
		hooked = true
		return nil
	}})
	m.Members.Forget(person)
	if err != nil {
		return memberChangeError(err, hooked)
	}
	return nil
}

// checkProof looks the record of a proof up, and does what the proof is for when it is there.
func (m *members) checkProof(w http.ResponseWriter, r *http.Request) {
	req, _, body, ok := m.proofRequest(w, r)
	if !ok {
		return
	}
	id, err := domainPath(r)
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		m.rt.writeProblem(w, http.StatusBadRequest, "", "")
		return
	}
	var item proofItem
	if err == nil {
		item, err = m.useProof(r.Context(), req, id)
	}
	if errors.Is(err, ErrDenied) {
		err = tenant.ErrNotOpen // No proof has another form of ID.
	}
	if err != nil {
		m.proofFailed(w, r, UseProofCommand, err)
		return
	}
	m.answerProof(w, r, http.StatusOK, item)
}

func (m *members) useProof(ctx context.Context, req Request, id string) (proofItem, error) {
	proof, err := tenant.ProofOf(ctx, m.rt.cfg.DB, m.Schema, id, req.Principal)
	if errors.Is(err, tenant.ErrNotOpen) {
		return proofItem{}, err
	}
	if err != nil {
		return proofItem{}, memberFailed(err, "the proof was not read")
	}
	target, challenge := proof.Tenant, proof.Challenge
	_, name, _ := strings.Cut(challenge.Name, ".")
	domain, err := companydomain.ParseASCII(name)
	if err != nil {
		return proofItem{}, internalf("the record of a proof names no domain")
	}
	record := m.proofRecord(challenge, proof.AskedAt)
	if sight := tenant.LookUp(ctx, m.Domains.resolver(), challenge); sight != tenant.SightSeen {
		return proofItem{ProofID: id, TenantID: target.ID(), State: "asked", Record: record}, nil
	}
	item := proofItem{ProofID: id, TenantID: target.ID(), State: "done"}
	err = m.changeProof(ctx, req, target, func(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant) (string, map[string]any, error) {
		person := req.Principal.Subject().String()
		outcome, at, first, err := tenant.SeenProof(ctx, q, m.Schema, t, id, person, domain, m.Domains.Times.Sight, m.Domains.AdminClaimWait)
		if err != nil {
			return "", nil, err
		}
		at = at.UTC()
		after := map[string]any{"kind": outcome, "domain": domain.String()}
		switch outcome {
		case tenant.ProofOfAdmin:
			item.Kind = outcome
			return ClaimAdminCommand, after, m.tell(ctx, tx, q, t, EventAdminClaimed, person, domain.String())
		case tenant.ProofWaits:
			item.Kind, item.State, item.At = tenant.ProofOfAdmin, "waiting", &at
		default:
			item.Kind, item.At = outcome, &at
			if first {
				if err := m.tell(ctx, tx, q, t, EventSignInProved, person, domain.String()); err != nil {
					return "", nil, err
				}
			}
		}
		after["until"] = at.Format(time.RFC3339)
		return UseProofCommand, after, nil
	}, id)
	return item, err
}

// claimItem is an open claim of the admin role.
type claimItem struct {
	ClaimID string     `json:"claim_id"`
	Account string     `json:"account"`
	AskedAt time.Time  `json:"asked_at"`
	SeenAt  *time.Time `json:"seen_at,omitempty"`
	DueAt   *time.Time `json:"due_at,omitempty"`
}

func (m *members) claimItems(ctx context.Context, q tenant.Querier, t tenant.Tenant) ([]claimItem, error) {
	if m.Domains == nil {
		return nil, nil
	}
	claims, err := tenant.Claims(ctx, q, m.Schema, t)
	var items []claimItem
	for _, c := range claims {
		item := claimItem{ClaimID: c.ID, Account: m.accountOf(c.Person), AskedAt: c.AskedAt.UTC(), SeenAt: given(c.SeenAt)}
		if !c.SeenAt.IsZero() {
			item.DueAt = given(c.SeenAt.Add(m.Domains.AdminClaimWait))
		}
		items = append(items, item)
	}
	return items, err
}

// refuseClaim ends the claims of the admin role, for a member who was there before the tenant lost its last administrator.
// The operator then names an administrator.
func (m *members) refuseClaim(r *http.Request, body []byte, caller string) (*memberChange, string, error) {
	id, err := domainPath(r)
	if err != nil {
		return nil, "", err
	}
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	change := &memberChange{command: RefuseClaimCommand, resourceType: CompanyProofResourceType, resource: id}
	change.read = func(context.Context, tenant.Querier, tenant.Tenant, string) ([]string, error) { return nil, nil }
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		return memberWrite{status: http.StatusOK, answer: map[string]string{"claim_id": id}}, tenant.RefuseClaims(ctx, q, m.Schema, t, id, caller)
	}
	return change, "", nil
}
