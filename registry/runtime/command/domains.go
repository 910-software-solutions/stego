package command

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/companydomain"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds how the people of a company join a tenant by the domain of the company, in a service that declares
// tenancy.members.join.domain. An administrator names a domain and proves it with a TXT record. A person whose verified
// sign-in proves the same domain then joins by their own act. The domain opens the tenant to a new member: it finds no
// account, links none and is no part of who the person is (ST-SUP-RP04-LC17).

// The actions of the audit rows of the domains and of a join, and of the outcome row of the list.
const (
	AddDomainCommand   = "add-domain"
	CheckDomainCommand = "check-domain"
	SetDomainCommand   = "set-domain"
	EndDomainCommand   = "end-domain"
	ListDomainsCommand = "list-domains"
	JoinTenantCommand  = "join-tenant"
	// JoinableCommand is the list of the tenants that the caller may join, which writes no audit row.
	JoinableCommand = "joinable-tenants"
)

// DomainResourceType is the resource type of the audit rows of a domain, by its ID.
const DomainResourceType = "domain"

// The fixed codes of the refusals of these routes.
const (
	// ErrorCodeDomainExists is a domain that the tenant has already, and ErrorCodeDomainLimit one domain too many: 409.
	ErrorCodeDomainExists = "domain.exists"
	ErrorCodeDomainLimit  = "domain.limit"
	// ErrorCodeNotOpen is the one answer to a join that the tenant does not admit, whatever the cause: 404.
	ErrorCodeNotOpen = "join.not_open"
)

const (
	// DomainField, RoleField and TitleField are members of the request bodies.
	DomainField = "domain"
	RoleField   = "role"
	TitleField  = "title"
	// DomainCheckJob is the name of the job of the controller that looks the records up again, and DomainCheckInterval how
	// often it looks for domains whose check is due (tenant.DomainTimes.CheckEvery).
	DomainCheckJob      = "domain-check"
	DomainCheckInterval = time.Hour
	// maxDomainChecks is the most domains of one run, and domainCheckers the most lookups at one time.
	maxDomainChecks = 5_000
	domainCheckers  = 16
)

// DomainJoin is how the people of a company join a tenant by its domain.
type DomainJoin struct {
	// Roles are the declared roles that a domain may give; the admin role is not one of them.
	Roles []string
	// Times are the two times of a record; a zero one is its default.
	Times tenant.DomainTimes
	// AdminClaimWait is how long a claim of the admin role by the DNS of the company waits after its record was seen, 0 to
	// tenant.MaxAdminClaimWait. Each member sees the claim at once, whatever the wait is.
	AdminClaimWait time.Duration
	// Resolver looks the records up. Nil: the resolver of the host.
	Resolver companydomain.Resolver
}

func (j *DomainJoin) check(m *members) error {
	if len(j.Roles) == 0 {
		return errors.New("command: the join by a domain needs a role")
	}
	var err error
	if j.Times, err = j.Times.Check(); err != nil {
		return err
	}
	if j.AdminClaimWait < 0 || j.AdminClaimWait > tenant.MaxAdminClaimWait {
		return errors.New("command: the wait of a claim of the admin role is out of its range")
	}
	for _, role := range j.Roles {
		if !slices.Contains(m.declared, role) {
			return fmt.Errorf("command: the join by a domain gives the role %q, which is not a declared role beside the admin role", role)
		}
	}
	if _, err := companydomain.NewChallenge(recordLabel(m.rt.cfg.Service), exampleDomain); err != nil {
		return fmt.Errorf("command: the name of the service gives no name of a TXT record: %w", err)
	}
	return nil
}

var exampleDomain = func() companydomain.Domain {
	d, err := companydomain.Parse("example.com")
	if err != nil {
		panic(err)
	}
	return d
}()

// recordLabel gives the name of the service as a part of a DNS label.
func recordLabel(service string) string {
	return strings.Trim(strings.ReplaceAll(strings.ToLower(service), "_", "-"), "-")
}

func (j *DomainJoin) resolver() companydomain.Resolver {
	if j.Resolver == nil {
		return net.DefaultResolver
	}
	return j.Resolver
}

// domainRecord is the TXT record that an administrator of the DNS of the domain sets.
type domainRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// domainItem is one domain in an answer.
type domainItem struct {
	DomainID string        `json:"domain_id"`
	Domain   string        `json:"domain"`
	State    string        `json:"state"`
	Role     roleItem      `json:"role"`
	Title    string        `json:"title,omitempty"`
	Record   *domainRecord `json:"record,omitempty"`
	MadeBy   string        `json:"made_by"`
	MadeAt   time.Time     `json:"made_at"`
	ProvedAt *time.Time    `json:"proved_at,omitempty"`
	SeenAt   *time.Time    `json:"seen_at,omitempty"`
	Missing  bool          `json:"missing,omitempty"`
	EndedAt  *time.Time    `json:"ended_at,omitempty"`
	EndCause string        `json:"end_cause,omitempty"`
}

func (m *members) domainItem(d tenant.DomainRow) domainItem {
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	item := domainItem{DomainID: d.ID, Domain: d.Domain, State: d.State(), Role: m.roleItems([]string{d.Role})[0], Title: d.Title, MadeBy: m.accountOf(d.MadeBy),
		MadeAt: d.MadeAt.UTC(), ProvedAt: at(d.ProvedAt), SeenAt: at(d.SeenAt), Missing: d.Missing && !d.ProvedAt.IsZero(), EndedAt: at(d.EndedAt), EndCause: d.EndCause}
	if d.State() != tenant.DomainEnded {
		item.Record = &domainRecord{Type: "TXT", Name: d.Challenge.Name, Value: d.Challenge.Value()}
	}
	return item
}

// domainAnswer reads the domain id again in the transaction of its change, and gives it as the answer.
func (m *members) domainAnswer(ctx context.Context, q tenant.Querier, t tenant.Tenant, id string, status int, after map[string]any) (memberWrite, error) {
	domains, err := tenant.Domains(ctx, q, m.Schema, t)
	if err != nil {
		return memberWrite{}, err
	}
	for _, d := range domains {
		if d.ID == id {
			if after == nil {
				after = map[string]any{}
			}
			after["domain"], after["state"], after["roles"] = d.Domain, d.State(), []any{d.Role}
			return memberWrite{after: after, status: status, answer: m.domainItem(d)}, nil
		}
	}
	return memberWrite{}, tenant.ErrNoDomain
}

// ofDomain is a change of the domains, decided on the permission that gives the admin role: who opens the tenant to a
// company decides who comes in, so only an administrator does.
func (m *members) ofDomain(command, id string, recent bool) *memberChange {
	change := &memberChange{command: command, resourceType: DomainResourceType, resource: id, recent: recent, gives: []string{m.AdminRelation}}
	change.read = func(context.Context, tenant.Querier, tenant.Tenant, string) ([]string, error) {
		return m.givenBy(change.gives), nil
	}
	return change
}

// badDomainField gives the field that is not good: a role that no domain may give, or a title; else none.
func (m *members) badDomainField(role, title string) string {
	switch {
	case !slices.Contains(m.Domains.Roles, role):
		return RoleField
	case !tenant.GoodDomainTitle(title):
		return TitleField
	}
	return ""
}

// addDomain names a domain, and answers with the record that proves it. The record is no secret, so a replay gives it too.
func (m *members) addDomain(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		Domain string `json:"domain"`
		Role   string `json:"role"`
		Title  string `json:"title"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	domain, err := companydomain.Parse(asked.Domain)
	if err != nil || domain.Ownable() != nil {
		return nil, DomainField, nil
	}
	if field := m.badDomainField(asked.Role, asked.Title); field != "" {
		return nil, field, nil
	}
	challenge, err := companydomain.NewChallenge(recordLabel(m.rt.cfg.Service), domain)
	if errors.Is(err, companydomain.ErrLabel) {
		return nil, DomainField, nil
	}
	if err != nil {
		return nil, "", err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", err
	}
	change := m.ofDomain(AddDomainCommand, id.String(), true)
	change.gives = append(change.gives, asked.Role)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		if err := tenant.AddDomain(ctx, q, m.Schema, t, tenant.NewDomain{ID: id.String(), Domain: domain, Challenge: challenge, Role: asked.Role,
			Title: asked.Title, Person: caller}); err != nil {
			return memberWrite{}, err
		}
		return m.domainAnswer(ctx, q, t, id.String(), http.StatusCreated, nil)
	}
	return change, "", nil
}

// domainPath gives the ID of the domain in the path of r, or ErrDenied: no domain has another form of ID.
func domainPath(r *http.Request) (string, error) {
	id, err := uuid.Parse(r.PathValue(InvitationPathValue))
	if err != nil {
		return "", ErrDenied
	}
	return id.String(), nil
}

// checkDomain looks the record up now, after the decision and before any lock, and writes what it saw. It gives nobody
// anything but the open way that the administrator asked for when they added the domain, so it needs no recent sign-in.
func (m *members) checkDomain(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	id, err := domainPath(r)
	if err != nil {
		return nil, "", err
	}
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	change := m.ofDomain(CheckDomainCommand, id, false)
	var challenge companydomain.Challenge
	sight := tenant.SightUnknown
	change.read = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) ([]string, error) {
		d, err := tenant.DomainOf(ctx, q, m.Schema, t, id)
		if err != nil && !errors.Is(err, tenant.ErrNoDomain) {
			return nil, err
		}
		challenge = d.Challenge
		return m.givenBy(change.gives), nil
	}
	change.between = func(ctx context.Context) error {
		if challenge.Token == "" {
			return ErrDenied
		}
		sight = tenant.LookUp(ctx, m.Domains.resolver(), challenge)
		return nil
	}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		if _, err := tenant.CheckedDomain(ctx, q, m.Schema, t, id, challenge.Token, sight, m.Domains.Times.Lapse); err != nil {
			return memberWrite{}, err
		}
		written, err := m.domainAnswer(ctx, q, t, id, http.StatusOK, map[string]any{"sight": string(sight)})
		if item, ok := written.answer.(domainItem); ok {
			written.answer = struct {
				domainItem
				Sight tenant.Sight `json:"sight"`
			}{item, sight}
		}
		return written, err
	}
	return change, "", nil
}

// setDomain sets the role and the title of a domain, for who joins from then on.
func (m *members) setDomain(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	id, err := domainPath(r)
	if err != nil {
		return nil, "", err
	}
	var asked struct {
		Role  string `json:"role"`
		Title string `json:"title"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	if field := m.badDomainField(asked.Role, asked.Title); field != "" {
		return nil, field, nil
	}
	change := m.ofDomain(SetDomainCommand, id, true)
	change.gives = append(change.gives, asked.Role)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		if err := tenant.SetDomain(ctx, q, m.Schema, t, id, asked.Role, asked.Title); err != nil {
			return memberWrite{}, err
		}
		return m.domainAnswer(ctx, q, t, id, http.StatusOK, nil)
	}
	return change, "", nil
}

// endDomain closes the way of a domain. It takes away only, so it needs no recent sign-in. The members stay.
func (m *members) endDomain(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	id, err := domainPath(r)
	if err != nil {
		return nil, "", err
	}
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	change := m.ofDomain(EndDomainCommand, id, false)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		if err := tenant.EndDomain(ctx, q, m.Schema, t, id); err != nil {
			return memberWrite{}, err
		}
		return m.domainAnswer(ctx, q, t, id, http.StatusOK, map[string]any{"cause": tenant.DomainEndedByAdministrator})
	}
	return change, "", nil
}

// listDomains gives the domains of the tenant, with the record of each live one.
func (m *members) listDomains(ctx context.Context, q tenant.Querier, _ *http.Request, b Bound) ([]byte, error) {
	rows, err := tenant.Domains(ctx, q, m.Schema, b.Tenant)
	if err != nil {
		return nil, memberFailed(err, "the domains were not read")
	}
	items := make([]domainItem, len(rows))
	for i, row := range rows {
		items[i] = m.domainItem(row)
	}
	return query.EncodePage(items, "")
}

// joiner gives the verified person of the request and the company domain that their sign-in proves, which is zero for none.
func (m *members) joiner(r *http.Request) (tenant.Joiner, Bound, authn.Identity, error) {
	b, err := BindCaller(r.Context(), m.SubjectType)
	if err != nil {
		return tenant.Joiner{}, Bound{}, authn.Identity{}, err
	}
	identity, _ := authn.FromContext(r.Context())
	domain, _ := identity.CompanyDomain()
	j := tenant.Joiner{Domain: domain, SignIn: signInDigest(identity)}
	if !b.NoAccount {
		j.Person = b.Principal.Subject().String()
	}
	return j, b, identity, nil
}

// joinableItem is one tenant that the caller may join. By is the way: domain, with the domain and its title, or directory.
type joinableItem struct {
	TenantID string     `json:"tenant_id"`
	By       string     `json:"by"`
	Title    string     `json:"title,omitempty"`
	Domain   string     `json:"domain,omitempty"`
	Roles    []roleItem `json:"roles"`
}

// openTo gives each tenant that the caller may join and is not in: by its directory, and else by the domain of the
// company, but for a tenant whose directory alone says who comes.
func (m *members) openTo(ctx context.Context, joiner tenant.Joiner, identity authn.Identity) ([]joinableItem, error) {
	items := []joinableItem{}
	seen := map[string]bool{}
	if m.Directory != nil {
		open, err := tenant.JoinableByDirectory(ctx, m.rt.cfg.DB, m.Schema, directoryJoiner(joiner.Person, identity), m.Directory.Roles)
		if err != nil {
			return nil, err
		}
		for _, o := range open {
			if seen[o.Tenant.ID()] = true; !o.Member {
				items = append(items, joinableItem{TenantID: o.Tenant.ID(), By: string(tenant.ByDirectory), Roles: m.roleItems(o.Roles)})
			}
		}
	}
	if m.Domains == nil {
		return items, nil
	}
	open, err := tenant.JoinableTenants(ctx, m.rt.cfg.DB, m.Schema, joiner, m.Domains.Roles, m.Domains.Times.Sight)
	if err != nil || len(open) == 0 {
		return items, err
	}
	only := map[string]bool{}
	if m.Directory != nil {
		tenants := make([]tenant.Tenant, len(open))
		for i, o := range open {
			tenants[i] = o.Tenant
		}
		if only, err = tenant.OnlyByDirectory(ctx, m.rt.cfg.DB, m.Schema, tenants...); err != nil {
			return nil, err
		}
	}
	for _, o := range open {
		if o.Fresh && !o.Member && !seen[o.Tenant.ID()] && !only[o.Tenant.ID()] {
			items = append(items, joinableItem{TenantID: o.Tenant.ID(), By: string(tenant.ByDomain), Title: o.Title, Domain: joiner.Domain.String(), Roles: m.roleItems([]string{o.Role})})
		}
	}
	return items, nil
}

// joinable lists the tenants that the caller may join by the directory or the company domain of their verified sign-in. It
// makes no membership. A sign-in that proves neither gets an empty list.
func (m *members) joinable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet)
		m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	joiner, _, identity, err := m.joiner(r)
	if err != nil {
		m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	items, err := m.openTo(r.Context(), joiner, identity)
	if err != nil {
		o := memberOutcome(memberFailed(err, "the tenants that a person may join were not read"))
		otel.SetErrorCode(r.Context(), o.AnswerCode())
		m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	body, err := json.Marshal(struct {
		Items []joinableItem `json:"items"`
	}{items})
	if err != nil {
		m.rt.writeProblem(w, http.StatusInternalServerError, "", ErrorCodeInternal)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// joinTenant makes the caller a member of the tenant that the body names, when its directory has their verified
// sign-in, or the tenant proved the company domain of it. The tenant check exempts it, because the caller has no tenant yet. It takes no key: a second
// call changes nothing and gets the same answer. Each tenant that does not admit the caller gets one answer.
func (m *members) joinTenant(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	joiner, b, identity, err := m.joiner(r)
	if err != nil {
		m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	var asked struct {
		TenantID string `json:"tenant_id"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody))
	if err != nil || decodeMembers(body, &asked) != nil {
		m.rt.writeProblem(w, http.StatusBadRequest, "", "")
		return
	}
	req := Request{Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	result, made, err := m.join(r.Context(), req, identity, joiner, asked.TenantID)
	if err != nil {
		o := memberOutcome(err)
		m.rt.unlistedOutcome(r.Context(), JoinTenantCommand, o, Bound{})
		m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	m.rt.answerChange(w, r, result, made)
}

// join lets the caller in by the directory of the tenant id, and else by its domain. The directory is first, because the
// person then follows it from the start.
func (m *members) join(ctx context.Context, req Request, caller authn.Identity, joiner tenant.Joiner, id string) (Result, tenantRevocation, error) {
	if m.Directory != nil {
		result, made, err := m.joinByDirectory(ctx, req, caller, joiner.Person, id)
		if !errors.Is(err, tenant.ErrNotOpen) || m.Domains == nil {
			return result, made, err
		}
	}
	return m.joinByDomain(ctx, req, caller, joiner, id)
}

// directoryJoiner is the caller as a person who may come in by a directory.
func directoryJoiner(person string, identity authn.Identity) tenant.DirectoryJoiner {
	company, _ := identity.Company()
	return tenant.DirectoryJoiner{SignIn: signInDigest(identity), Company: company, Person: person}
}

// joinByDirectory finds the tenant id among those whose directory has the sign-in of the caller, and makes them a member.
// Who is a member already gets the roles of the directory beside those that they have.
func (m *members) joinByDirectory(ctx context.Context, req Request, caller authn.Identity, person, id string) (Result, tenantRevocation, error) {
	if caller.CompanyMissing() {
		return Result{}, tenantRevocation{}, tenant.ErrNotOpen
	}
	j := directoryJoiner(person, caller)
	open, err := tenant.JoinableByDirectory(ctx, m.rt.cfg.DB, m.Schema, j, m.Directory.Roles)
	if err != nil {
		return Result{}, tenantRevocation{}, memberFailed(err, "the directories that admit a person were not read")
	}
	at := slices.IndexFunc(open, func(o tenant.DirectoryJoinable) bool { return o.Tenant.ID() == id })
	if at < 0 {
		return Result{}, tenantRevocation{}, tenant.ErrNotOpen
	}
	result, made, err := m.admit(ctx, req, caller, open[at].Tenant, JoinTenantCommand, func(ctx context.Context, q tenant.Querier, t tenant.Tenant, who tenant.Newcomer) (admitted, error) {
		if j.Person, _ = seal.SubjectOf(who.Principal); j.Person == "" {
			return admitted{}, errors.New("command: the admission of a person has no principal")
		}
		gives, err := tenant.DirectoryOpens(ctx, q, m.Schema, t, j, m.Directory.Roles)
		if err != nil {
			return admitted{}, err
		}
		already, err := tenant.Admit(ctx, q, m.Schema, t, tenant.Admission{Newcomer: who, Way: tenant.ByDirectory, Source: gives.Record, Roles: gives.Roles, MaxMembers: m.MaxMembers})
		if err != nil {
			return admitted{}, err
		}
		in := admitted{roles: gives.Roles, source: map[string]any{"directory_user_id": gives.Record}, already: already}
		if already {
			// The record is bound now, so the member drifted from it, and the directory sets them right.
			tx, ok := txhold.Of(q)
			if !ok {
				return admitted{}, errors.New("command: the admission of a person has no transaction of the tenant runtime")
			}
			own := req
			if own.Principal, ok = who.Principal.(authz.Principal); !ok {
				return admitted{}, errors.New("command: the admission of a person has no principal")
			}
			_, err := m.settle(ctx, tx, q, own, callerOf(own), t)
			return in, err
		}
		if _, err := tenant.GrantByDirectory(ctx, q, m.Schema, t, j.Person, gives.Roles, true); err != nil {
			return admitted{}, err
		}
		if gives.AdminAgain && !slices.Contains(in.roles, m.AdminRelation) {
			if err := tenant.AdminAgain(ctx, q, m.Schema, t, j.Person); err != nil {
				return admitted{}, err
			}
			in.roles = append(slices.Clone(in.roles), m.AdminRelation)
		}
		return in, nil
	})
	return result, made, notOpen(err)
}

// joinByDomain finds the tenant id among those that proved the domain of joiner, looks its record up again when the last
// sight is old, and makes the person a member.
func (m *members) joinByDomain(ctx context.Context, req Request, caller authn.Identity, joiner tenant.Joiner, id string) (Result, tenantRevocation, error) {
	open, err := tenant.JoinableTenants(ctx, m.rt.cfg.DB, m.Schema, joiner, m.Domains.Roles, m.Domains.Times.Sight)
	if err != nil {
		return Result{}, tenantRevocation{}, memberFailed(err, "the tenants that a person may join were not read")
	}
	at := slices.IndexFunc(open, func(o tenant.Joinable) bool { return o.Tenant.ID() == id })
	if at < 0 {
		return Result{}, tenantRevocation{}, tenant.ErrNotOpen
	}
	target := open[at]
	if target.Stale && !target.Member {
		sight := tenant.LookUp(ctx, m.Domains.resolver(), target.Challenge)
		if _, err := m.checked(ctx, tenant.DueDomain{Tenant: target.Tenant, ID: target.DomainID, Challenge: target.Challenge}, sight); err != nil {
			return Result{}, tenantRevocation{}, notOpen(err)
		}
	}
	result, made, err := m.admit(ctx, req, caller, target.Tenant, JoinTenantCommand, func(ctx context.Context, q tenant.Querier, t tenant.Tenant, who tenant.Newcomer) (admitted, error) {
		if m.Directory != nil {
			only, err := tenant.OnlyByDirectory(ctx, q, m.Schema, t)
			if err != nil {
				return admitted{}, err
			}
			if only[t.ID()] {
				return admitted{}, tenant.ErrNotOpen
			}
		}
		source, role, err := tenant.DomainOpens(ctx, q, m.Schema, t, joiner.Domain, m.Domains.Roles, m.Domains.Times.Sight)
		if err != nil {
			return admitted{}, err
		}
		roles := []string{role}
		already, err := tenant.Admit(ctx, q, m.Schema, t, tenant.Admission{Newcomer: who, Way: tenant.ByDomain, Source: source, Roles: roles, MaxMembers: m.MaxMembers})
		return admitted{roles: roles, source: map[string]any{"domain_id": source}, already: already}, err
	})
	return result, made, notOpen(err)
}

// notOpen gives err, and ErrNotOpen for a tenant that was retired or a domain that ended since the read, and for a person
// whom an administrator removed: the answer does not tell them why.
func notOpen(err error) error {
	if errors.Is(err, tenant.ErrNotProvisioned) || errors.Is(err, tenant.ErrNoDomain) || errors.Is(err, tenant.ErrBlocked) {
		return tenant.ErrNotOpen
	}
	return err
}

// checked writes the result of a lookup of d in a transaction of its tenant, with an audit row of the system when the
// check ended the domain.
func (m *members) checked(ctx context.Context, d tenant.DueDomain, sight tenant.Sight) (tenant.DomainCheck, error) {
	var check tenant.DomainCheck
	hooked := false
	err := tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, d.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (err error) {
		if check, err = tenant.CheckedDomain(ctx, q, m.Schema, t, d.ID, d.Challenge.Token, sight, m.Domains.Times.Lapse); err != nil {
			return err
		}
		if check.State == tenant.DomainEnded {
			tx, ok := txhold.Of(q)
			if !ok {
				return errors.New("command: the check of a domain has no transaction of the tenant runtime")
			}
			if err := m.recordEnd(ctx, tx, t, d.ID, check.EndCause); err != nil {
				return err
			}
		}
		hooked = true
		return nil
	}})
	if err != nil {
		return tenant.DomainCheck{}, memberChangeError(err, hooked)
	}
	return check, nil
}

// recordEnd writes the audit row of a domain that ended because its record was not seen in time.
func (m *members) recordEnd(ctx context.Context, tx *sql.Tx, t tenant.Tenant, id, cause string) error {
	principal, err := authz.System(ReconcilePrincipal)
	if err != nil {
		return err
	}
	cfg := m.rt.cfg
	e := audit.Event{TenantID: t.ID(), ActorID: principal.Subject().String(), ActorKind: audit.ActorSystem,
		Action: EndDomainCommand, Operation: EndDomainCommand, ResourceType: DomainResourceType, ResourceID: id, Outcome: audit.OutcomeOK,
		Service: cfg.Service, ServiceVersion: cfg.ServiceVersion, DeclarationVersion: cfg.DeclarationVersion}
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		e.TraceID, e.SpanID = span.TraceID().String(), span.SpanID().String()
	}
	if err := e.SetStates(cfg.AuditSettings, memberFields, nil, map[string]any{"cause": cause}); err != nil {
		return err
	}
	_, err = cfg.Audit.Record(ctx, tx, t, []audit.Event{e})
	return err
}

// checkDomains looks up the record of each domain whose check is due, and ends each one whose record was not seen in
// time. A domain that fails does not stop the others; the error tells how many failed.
func (m *members) checkDomains(ctx context.Context) error {
	due, err := tenant.DueDomains(ctx, m.rt.cfg.DB, m.Schema, m.Domains.Times.CheckEvery(), maxDomainChecks)
	if err != nil {
		return err
	}
	var group sync.WaitGroup
	var mu sync.Mutex
	var first error
	failed, places := 0, make(chan struct{}, domainCheckers)
	for _, d := range due {
		places <- struct{}{}
		if ctx.Err() != nil {
			<-places
			break
		}
		group.Add(1)
		go func() {
			defer func() { <-places; group.Done() }()
			sight := tenant.LookUp(ctx, m.Domains.resolver(), d.Challenge)
			if ctx.Err() != nil {
				return
			}
			_, err := m.checked(ctx, d, sight)
			if err == nil || errors.Is(err, tenant.ErrNoDomain) || errors.Is(err, tenant.ErrNotProvisioned) || errors.Is(err, tenant.ErrDomainLimit) {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if failed++; first == nil {
				first = err
			}
		}()
	}
	group.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("command: the check of %d of %d domains failed: %w", failed, len(due), first)
	}
	return nil
}
