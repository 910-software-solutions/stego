package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds what the members of a tenant do with each other in a service that declares tenancy.members
// (ST-DECL-EN29): they invite a person, accept, list, give and take roles, remove a member and leave
// (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC26).

// The actions of the audit rows of the members of a tenant (ST-SUP-RC27-OC26), and of the outcome rows of its two lists.
const (
	InviteCommand          = "invite-member"
	WithdrawCommand        = "withdraw-invitation"
	AcceptCommand          = "accept-invitation"
	SetRolesCommand        = "set-member-roles"
	RemoveMemberCommand    = "remove-member"
	LeaveCommand           = "leave-tenant"
	ListMembersCommand     = "list-members"
	ListInvitationsCommand = "list-invitations"
)

// The resource types of these audit rows: a member, by the subject of the person, and an invitation, by its ID.
const (
	MemberResourceType     = "member"
	InvitationResourceType = "invitation"
)

// The fixed codes of the refusals of these routes.
const (
	// ErrorCodeLastAdmin is a change that would leave the tenant with no administrator: 409 (ST-SUP-RP04-LC15).
	ErrorCodeLastAdmin = "member.last_admin"
	// ErrorCodeMemberExists is the acceptance of an invitation by a member: 409, and the invitation stays open.
	ErrorCodeMemberExists = "member.exists"
	// ErrorCodeInvitationLimit is an invitation over the declared number of open ones: 409.
	ErrorCodeInvitationLimit = "invitation.limit"
	// ErrorCodeInvitation is the one answer to a secret that admits the caller to nothing, whatever the cause: 404
	// (ST-SUP-RC27-OC23).
	ErrorCodeInvitation = "invitation.not_valid"
)

const (
	// InvitationPrefix starts the text of the secret of an invitation, so that a scanner finds a leaked one.
	InvitationPrefix = "stgi_"
	// invitationSecretSize is the size of the random part of the secret.
	invitationSecretSize = 32
	// InvitationPathValue is the path value of the ID of an invitation.
	InvitationPathValue = "id"
	// AccountField, RolesField and SecretField are the members of the request bodies.
	AccountField = "account"
	RolesField   = "roles"
	SecretField  = "secret"
	// maxMemberBody is the largest request body of these routes.
	maxMemberBody = 16 << 10
	// memberAttempts is how often a change starts again because the roles changed between its decision and its lock.
	memberAttempts = 3
	// membersQuery is the name of the query of the cursor of the list of members.
	membersQuery = "stego-list-members"
)

// MemberRole is one role that a member of a tenant can hold: a relation of the resource type of the provisioning
// (ST-DECL-INV121).
type MemberRole struct {
	// GivenBy is the permission of a person who gives the role or takes it.
	GivenBy string
	// Givers are the roles, the admin role among them, whose relation reaches GivenBy in the schema, when no other relation
	// and no arrow reaches it; else none. After the lock, the caller must still hold one of them: the relay may not have
	// landed the delete of a role that the caller lost a moment ago.
	Givers []string
	// Label is the declared name of the role for people, or "". It is in no row, no audit row and no tuple.
	Label string
}

// MembersSpec is what the routes of the members of a tenant need.
type MembersSpec struct {
	// ResourceType, Schema, SubjectType and AdminRelation are those of the tenant provisioning (TenantSpec).
	ResourceType, Schema, SubjectType, AdminRelation string
	// Permission decides who sees the open invitations and who changes a person that has no role, and View who sees the
	// members, on the tenant-qualified service-level resource.
	Permission, View string
	// Roles are the declared roles and the admin role, by their relation.
	Roles map[string]MemberRole
	// Former are the relations of the resource type that can have been roles of an earlier release, which the schema still
	// has. A person who loses such a role loses its tuple too.
	Former []string
	// Recent is the demand of a recent sign-in, for an invitation, a change of roles and a removal.
	Recent *authn.RecentSignIn
	// Life is the life of an invitation, OpenInvitations the most open ones of a tenant, and MaxMembers the most members.
	Life                        time.Duration
	OpenInvitations, MaxMembers int
	// Accounts makes the account of a person who comes in and has none (ST-SUP-RP33-LC02).
	Accounts *account.Accounts
	// RecoveryWait is how long a recovery waits before it is good, 0 for none, so that the person can refuse one that they
	// did not ask for.
	RecoveryWait time.Duration
	// Free tells whether an account holds no permission outside a tenant, for the recovery of an account.
	Free func(ctx context.Context, account string) (bool, error)
	// Members is the reader of the list of members, which a change makes forget the person.
	Members *tenant.Members
	// Shares are the shares of a service with guests, which follow each change of the members, or nil.
	Shares *SharesSpec
	// Cursors seal the cursor of the list of members.
	Cursors MemberCursors
	// Retention is how long the answer of a key stays.
	Retention time.Duration
	// Domains is given for a service in which the people of a company join a tenant by the domain of the company. Nil: no
	// such route exists.
	Domains *DomainJoin
	// Directory is given for a service in which the directory of a company says who comes into a tenant. Nil: no such route
	// exists.
	Directory *DirectoryJoin
	// Events is the first part of the names of the events of the tenants, such as todo.tenant, for a service that sends
	// change events (ChangeEventDestination). Empty: no event is sent, and the log and the answers tell the same.
	Events string
}

// MemberCursors reads and seals the cursor of the list of members, for one tenant and one person, as the query runtime
// does (ST-SUP-RP11-LC15).
type MemberCursors interface {
	ParseCursor(q *query.Query, t tenant.Tenant, p authz.Principal, text string) (query.Cursor, error)
	CursorText(q *query.Query, t tenant.Tenant, p authz.Principal, c query.Cursor) (string, error)
}

// MemberRoutes are the handlers of the routes of the members of a tenant.
type MemberRoutes struct {
	Invite, Invitations, Withdraw, Accept, List, SetRoles, Remove, Leave http.Handler
	// MakeRecovery and RecoverAccount give a member who lost their sign-in their account back (ST-SUP-RC27-OC35).
	MakeRecovery, WithdrawRecovery, RecoverAccount, RefuseRecovery http.Handler
	// The routes of a service with MembersSpec.Domains, else nil. Joinable and Join serve a caller who may have no tenant
	// yet, so the tenant check of the service exempts them, as it does Accept.
	Domains, AddDomain, CheckDomain, SetDomain, EndDomain, Joinable, Join http.Handler
	// The routes of a service with MembersSpec.Directory, else nil. SCIM serves every path under DirectoryJoin.Path to the
	// directory itself, which has a secret and no sign-in, so neither the verifier nor the tenant check comes before it.
	Directory, ConnectDirectory, SetDirectory, EndDirectory, AddDirectorySecret, EndDirectorySecret, DirectoryUsers, DirectoryGroups, MapGroup, Backups, NameBackups, SCIM http.Handler
	// The routes of a service with one of the two. AskProof and CheckProof serve a member whose sign-in may not open the
	// tenant, so the tenant check exempts them; those and RefuseClaim need MembersSpec.Domains.
	CompanySignIn, SetCompanySignIn, AskProof, CheckProof, RefuseClaim http.Handler
	// CheckDirectories sets the members of each tenant with a directory right, for the controller, or nil.
	CheckDirectories func(context.Context) error
	// CheckDomains looks the due records up again, for the controller, or nil.
	CheckDomains func(context.Context) error
}

// members is a checked MembersSpec with its runtime.
type members struct {
	MembersSpec
	rt *Runtime
	// declared are the roles that an invitation may give, in order, and relations each relation that a change writes.
	declared  []string
	relations []authz.Relation
	cursor    *query.Query
}

// ServeMembers gives the handlers of the routes of the members of a tenant. The tenant check of the service serves each
// but Accept behind it, so the tenant of a request is a membership of its caller (ST-SUP-RC27-OC11).
func ServeMembers(rt *Runtime, spec MembersSpec) (*MemberRoutes, error) {
	switch {
	case rt == nil || rt.cfg.DB == nil:
		return nil, errors.New("command: the routes of the members need the command runtime")
	case spec.ResourceType == "" || spec.Schema == "" || spec.SubjectType == "" || spec.Permission == "" || spec.View == "":
		return nil, errors.New("command: the routes of the members need the resource type, the schema of the tenant list, the subject type and the two permissions")
	case spec.Members == nil || spec.Accounts == nil || spec.Cursors == nil || spec.Recent == nil || spec.Free == nil:
		return nil, errors.New("command: the routes of the members need the list of members, the accounts, the cursors, the demand of a recent sign-in and the reader of the permissions of an account")
	case spec.Life < tenant.MinInvitationLife || spec.Life > tenant.MaxInvitationLife || spec.OpenInvitations < 1 || spec.OpenInvitations > tenant.MaxOpenInvitations ||
		spec.MaxMembers < 1 || spec.MaxMembers > tenant.MaxMembers || spec.RecoveryWait < 0 || spec.RecoveryWait > tenant.MaxRecoveryWait:
		return nil, errors.New("command: a limit of the members is out of its range")
	}
	if err := spec.Shares.check(); err != nil {
		return nil, err
	}
	if _, ok := spec.Roles[spec.AdminRelation]; !ok || spec.AdminRelation == "" || len(spec.Roles) < 2 {
		return nil, errors.New("command: the routes of the members need the admin role and one role or more beside it")
	}
	m := &members{MembersSpec: spec, rt: rt}
	for name, role := range spec.Roles {
		if role.GivenBy == "" {
			return nil, fmt.Errorf("command: the role %s names no permission that gives it", name)
		}
		if _, err := authz.ParseRelation(spec.ResourceType + "#" + name); err != nil || name == authz.TenantRelation || strings.HasPrefix(name, WorkerRelationPrefix) {
			return nil, fmt.Errorf("command: the role %q is no relation of %s that a person may hold", name, spec.ResourceType)
		}
		m.relations = append(m.relations, authz.Relation{ResourceType: spec.ResourceType, Name: name})
		if name != spec.AdminRelation {
			m.declared = append(m.declared, name)
		}
	}
	for _, name := range spec.Former {
		if _, err := authz.ParseRelation(spec.ResourceType + "#" + name); err != nil || name == authz.TenantRelation || strings.HasPrefix(name, WorkerRelationPrefix) {
			return nil, fmt.Errorf("command: the former role %q is no relation of %s that a person may hold", name, spec.ResourceType)
		}
		m.relations = append(m.relations, authz.Relation{ResourceType: spec.ResourceType, Name: name})
	}
	slices.Sort(m.declared)
	slices.SortFunc(m.relations, func(a, b authz.Relation) int { return strings.Compare(a.Name, b.Name) })
	var err error
	if m.cursor, err = query.NewQuery(membersQuery); err != nil {
		return nil, err
	}
	routes := &MemberRoutes{Invite: m.changes(m.invite), Invitations: m.reads(ListInvitationsCommand, InvitationResourceType, spec.Permission, m.listInvitations),
		Withdraw: m.changes(m.withdraw), Accept: http.HandlerFunc(m.accept), List: m.reads(ListMembersCommand, MemberResourceType, spec.View, m.listMembers),
		SetRoles: m.changes(m.setRoles), Remove: m.changes(m.remove), Leave: m.changes(m.leave),
		MakeRecovery: m.changes(m.makeRecovery), WithdrawRecovery: m.changes(m.withdrawRecovery), RecoverAccount: http.HandlerFunc(m.recoverAccount),
		RefuseRecovery: http.HandlerFunc(m.refuseRecovery)}
	if spec.Domains != nil {
		if err := spec.Domains.check(m); err != nil {
			return nil, err
		}
		routes.Domains = m.reads(ListDomainsCommand, DomainResourceType, m.role(spec.AdminRelation).GivenBy, m.listDomains)
		routes.AddDomain, routes.CheckDomain = m.changes(m.addDomain), m.changes(m.checkDomain)
		routes.SetDomain, routes.EndDomain = m.changes(m.setDomain), m.changes(m.endDomain)
		routes.CheckDomains = m.checkDomains
	}
	if spec.Directory != nil {
		if err := spec.Directory.check(m); err != nil {
			return nil, err
		}
		admin := m.role(spec.AdminRelation).GivenBy
		routes.Directory = m.reads(GetDirectoryCommand, DirectoryResourceType, admin, m.getDirectory)
		routes.ConnectDirectory, routes.SetDirectory, routes.EndDirectory = m.changes(m.connectDirectory), m.changes(m.setDirectory), m.changes(m.endDirectory)
		routes.AddDirectorySecret, routes.EndDirectorySecret = m.changes(m.addDirectorySecret), m.changes(m.endDirectorySecret)
		routes.DirectoryUsers = m.reads(ListDirectoryUsersCommand, DirectoryUserResourceType, admin, m.listDirectoryUsers)
		routes.DirectoryGroups = m.reads(ListDirectoryGroupsCommand, DirectoryGroupResourceType, admin, m.listDirectoryGroups)
		routes.MapGroup, routes.NameBackups = m.changes(m.mapGroup), m.changes(m.nameBackups)
		routes.Backups = m.reads(GetBackupsCommand, MemberResourceType, spec.View, m.getBackups)
		routes.SCIM, routes.CheckDirectories = m.scim(), m.checkDirectories
	}
	if spec.Domains != nil || spec.Directory != nil {
		if err := spec.Members.BySignIn(spec.Schema); err != nil {
			return nil, err
		}
		routes.Joinable, routes.Join = http.HandlerFunc(m.joinable), http.HandlerFunc(m.joinTenant)
		routes.CompanySignIn = m.reads(GetCompanySignInCommand, CompanyResourceType, spec.View, m.getCompanySignIn)
		routes.SetCompanySignIn = m.changes(m.setCompanySignIn)
		if spec.Domains != nil {
			routes.AskProof, routes.CheckProof, routes.RefuseClaim = http.HandlerFunc(m.askProof), http.HandlerFunc(m.checkProof), m.changes(m.refuseClaim)
		}
	}
	return routes, nil
}

var (
	errNotRecent = errors.New("command: the sign-in of the caller is not recent")
	// errMoved ends a change whose roles changed between its decision and its lock: the change starts again.
	errMoved = errors.New("command: the roles changed since the decision")
)

// memberChange is one change of the members, as its route reads it from the request.
type memberChange struct {
	command, resourceType, resource string
	// recent tells that the change needs a recent sign-in.
	recent bool
	// read reads in a read-only transaction what the decision needs, and gives the permissions that the caller must hold,
	// all of them; none, for the leaving of a tenant, which only the caller's own row decides. It may set resource.
	read func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (needs []string, err error)
	// check, when it is not nil, asks after the decision what no statement of the database tells.
	check func(ctx context.Context) error
	// gives are the roles that the change gives or takes, which read may set.
	gives []string
	// between, when it is not nil, runs after the decision and before any lock, for a wait on the network.
	between func(ctx context.Context) error
	// write writes the change under the locks of the members, and gives its audit states and its answer.
	write func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (written memberWrite, err error)
	// finish, when it is not nil, makes the first answer, which is not stored, from the stored one.
	finish func(stored []byte) ([]byte, error)
}

// memberWrite is what a change wrote: the states of its audit row, the roles that the person person got and lost, and
// the status and body of the answer.
type memberWrite struct {
	before, after map[string]any
	person        string
	got, lost     []string
	status        int
	answer        any
	// ends are members whom the change takes out beside person, and last runs after that. settles tells that the change
	// moved what the directory means, so the members are set right after it.
	// tenant tells that the change moved which sign-ins open the tenant, for each member.
	tenant  bool
	ends    []string
	last    func(ctx context.Context) error
	settles bool
}

// changes serves a change of the members of the tenant of the request, whose route read reads the request into a
// memberChange, or a field of the body that is not good. It requires an Idempotency-Key, decides at the floor before it
// takes a lock, and then reads the roles again under the locks (ST-SUP-RP04-LC15).
func (m *members) changes(route func(r *http.Request, body []byte, caller string) (*memberChange, string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := BindIdentity(r.Context(), m.SubjectType)
		if err != nil {
			m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		identity, _ := authn.FromContext(r.Context())
		key, err := idempotency.KeyFrom(r.Header, true)
		if err != nil {
			m.rt.writeProblem(w, http.StatusBadRequest, m.rt.problemType(idempotency.Problem(err)), "")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody))
		if err != nil {
			m.rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		change, field, err := route(r, body, b.Principal.Subject().String())
		switch {
		case field != "":
			m.rt.writeFieldProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid, field)
			return
		case errors.Is(err, ErrDenied):
			m.rt.writeProblem(w, http.StatusNotFound, "", ErrorCodeDenied)
			return
		case err != nil:
			m.rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		fingerprint, err := idempotency.Fingerprint(r.Method, r.URL.Path, body)
		if err != nil {
			m.rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, Key: key, Fingerprint: fingerprint, RequestID: NewID(),
			ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(), Retention: m.Retention}
		recent := func() bool { return !change.recent || m.Recent.Holds(identity) }
		result, made, err := m.run(r.Context(), change, req, recent)
		req.Resource = change.resource
		if errors.Is(err, errNotRecent) {
			m.Recent.Refuse(w, r, identity)
			return
		}
		if err != nil {
			o := memberOutcome(err)
			_ = m.rt.RecordFailure(r.Context(), req, change.command, change.resourceType, o)
			m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		m.rt.answerChange(w, r, result, made)
	})
}

// run decides change and writes it. A change whose roles moved between the two starts again, at most memberAttempts
// times.
func (m *members) run(ctx context.Context, change *memberChange, req Request, recent func() bool) (Result, tenantRevocation, error) {
	for range memberAttempts {
		held, err := m.decide(ctx, change, req)
		if err != nil {
			return Result{}, tenantRevocation{}, err
		}
		if !recent() {
			return Result{}, tenantRevocation{}, errNotRecent
		}
		if change.between != nil {
			if err := change.between(ctx); err != nil {
				return Result{}, tenantRevocation{}, err
			}
		}
		result, made, err := m.write(ctx, change, req, held)
		if !errors.Is(err, errMoved) {
			return result, made, err
		}
	}
	return Result{}, tenantRevocation{}, ErrUndecided
}

// decide reads what the decision of change needs and decides each permission on the tenant-qualified service-level
// resource, at the floor, in a read-only transaction that holds no lock (ST-SUP-RP06-LC09). It gives the roles that the
// caller holds in the list, which the write compares under the lock.
func (m *members) decide(ctx context.Context, change *memberChange, req Request) (held []string, err error) {
	err = m.inRead(ctx, req, func(ctx context.Context, tx *sql.Tx) error {
		caller := req.Principal.Subject().String()
		if held, err = tenant.RolesOf(ctx, sqlQuerier{tx}, m.Schema, req.Tenant, caller); err != nil {
			return memberFailed(err, "the roles of the caller were not read")
		}
		if len(held) == 0 {
			return ErrDenied
		}
		needs, err := change.read(ctx, sqlQuerier{tx}, req.Tenant, caller)
		switch {
		case errors.Is(err, tenant.ErrNoInvitation):
			return ErrDenied
		case err != nil:
			return memberFailed(err, "the roles of the change were not read")
		}
		return m.allow(ctx, tx, req, needs)
	})
	if err == nil && change.check != nil {
		err = change.check(ctx)
	}
	return held, err
}

// allow decides each of permissions for the caller of req; a deny of one is ErrDenied.
func (m *members) allow(ctx context.Context, tx *sql.Tx, req Request, permissions []string) error {
	if len(permissions) == 0 {
		return nil
	}
	handle, err := m.rt.cfg.Authz.Bind(tx, req.Tenant, req.Principal, nil)
	if err != nil {
		return internalf("the authorization handle was not bound")
	}
	resource, err := authz.NewResource(req.Tenant, m.ResourceType, m.rt.cfg.Service)
	if err != nil {
		return internalf("the service-level resource of the tenant was not built")
	}
	for _, permission := range permissions {
		decision, err := handle.Evaluate(ctx, permission, resource, authz.Token{}, nil)
		logTenantDecision(ctx, tenantLogKey{service: m.rt.cfg.Service, step: "decide_members", permission: permission}, err)
		switch {
		case authz.Transient(err):
			return ErrUndecided
		case err != nil:
			return internalf("a permission of the members was not decided")
		case !decision.Allowed:
			return ErrDenied
		}
	}
	return nil
}

// inRead runs read in a read-only transaction of the tenant of req.
func (m *members) inRead(ctx context.Context, req Request, read func(ctx context.Context, tx *sql.Tx) error) error {
	tx, err := tenant.Begin(ctx, m.rt.cfg.DB, req.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return memberFailed(err, "the transaction of the members did not begin")
	}
	defer func() { _ = tx.Rollback() }()
	return read(ctx, tx)
}

// memberFailed gives the outcome of a failed statement: 503 for a database that cannot serve now, else 500.
func memberFailed(err error, text string) error {
	if unavailableDB(err) {
		return unavailablef("%s", text)
	}
	return internalf("%s", text)
}

// write runs change in the transaction of tenant.ChangeMembers, which holds the locks of the members of the tenant: the
// idempotency wrapper, the change, its one audit row and its tuples, all or nothing. held are the roles that the caller
// held at the decision.
func (m *members) write(ctx context.Context, change *memberChange, req Request, held []string) (Result, tenantRevocation, error) {
	var result Result
	var made tenantRevocation
	var persons []string
	more, everyone := false, false
	hooked, caller := false, req.Principal.Subject().String()
	keyRequest := m.rt.keyed(idempotency.Request{Tenant: req.Tenant.ID(), Principal: caller, Key: req.Key, Fingerprint: req.Fingerprint, Retention: req.Retention})
	err := tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, req.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the change of the members has no transaction of the tenant runtime")
		}
		wrapped, err := idempotency.Wrap(ctx, hookTx{q: q}, keyRequest, func(ctx context.Context) (idempotency.Response, error) {
			now, err := tenant.RolesOf(ctx, q, m.Schema, t, caller)
			if err != nil {
				return idempotency.Response{}, err
			}
			if !slices.Equal(now, held) {
				return idempotency.Response{}, errMoved
			}
			for _, role := range change.gives {
				if givers := m.role(role).Givers; len(givers) > 0 && !slices.ContainsFunc(givers, func(giver string) bool { return slices.Contains(now, giver) }) {
					return idempotency.Response{}, ErrDenied
				}
			}
			before, err := m.administrators(ctx, q, t)
			if err != nil {
				return idempotency.Response{}, err
			}
			written, err := change.write(ctx, q, t, caller)
			if err != nil {
				return idempotency.Response{}, err
			}
			if persons = nil; written.person != "" {
				persons = append(persons, written.person)
				if err := m.shares(ctx, tx, q, t, req.Principal, written.person); err != nil {
					return idempotency.Response{}, err
				}
			}
			if err := m.record(ctx, tx, req, t, change.command, change.resourceType, change.resource, written.before, written.after); err != nil {
				return idempotency.Response{}, err
			}
			if made, err = m.relate(ctx, tx, req, t, written); err != nil {
				return idempotency.Response{}, err
			}
			others, err := m.after(ctx, tx, q, req, t, written)
			if err != nil {
				return idempotency.Response{}, err
			}
			if err := m.fewer(ctx, tx, q, t, before); err != nil {
				return idempotency.Response{}, err
			}
			persons, more, everyone = append(persons, others.persons...), others.more, written.tenant
			return memberAnswer(written.status, written.answer, made.made)
		})
		if err != nil {
			return err
		}
		result = Result{Response: wrapped.Response, Problem: wrapped.Problem, Replayed: wrapped.Replayed}
		if !wrapped.Commit {
			return errAnswered
		}
		hooked = true
		return nil
	}})
	if hooked {
		// Also when the connection broke at the COMMIT, whose outcome is then not known: this replica reads the list again.
		m.Members.Forget(persons...)
		if everyone {
			m.Members.ForgetTenant(req.Tenant.ID())
		}
	}
	switch {
	case err == nil:
		if more {
			// The change stands. Whom this does not reach, the job of the controller sets right.
			if err := m.settleRest(ctx, callerOf(req), req.Tenant); err != nil {
				slog.WarnContext(ctx, "command: some members do not have the roles of the directory yet", "error", err.Error())
			}
		}
		if change.finish != nil && result.Problem == "" && !result.Replayed {
			if result.Response.Body, err = change.finish(result.Response.Body); err != nil {
				return Result{}, tenantRevocation{}, internalf("the answer was not made")
			}
		}
		return result, made, nil
	case errors.Is(err, errAnswered):
		return result, tenantRevocation{}, nil
	}
	return Result{}, tenantRevocation{}, memberChangeError(err, hooked)
}

// after does what written says beside its own member: it takes out each of ends, and sets the members right.
func (m *members) after(ctx context.Context, tx *sql.Tx, q tenant.Querier, req Request, t tenant.Tenant, written memberWrite) (settled, error) {
	var done settled
	by := callerOf(req)
	for _, person := range written.ends {
		held, err := tenant.RolesOf(ctx, q, m.Schema, t, person)
		if err != nil {
			return settled{}, err
		}
		if err := tenant.Block(ctx, q, m.Schema, t, person); err != nil {
			return settled{}, err
		}
		if err := m.endByDirectory(ctx, tx, q, req, by, t, person, held); err != nil {
			return settled{}, err
		}
		done.persons = append(done.persons, person)
	}
	if written.last != nil {
		if err := written.last(ctx); err != nil {
			return settled{}, err
		}
	}
	if written.settles {
		var err error
		if done, err = m.settle(ctx, tx, q, req, by, t); err != nil {
			return settled{}, err
		}
	}
	if written.settles || len(written.ends) > 0 {
		// Nobody but the directory ends the last administrator: a change by hand that would is refused as a whole, unless a
		// backup person took over in it.
		standing, err := tenant.StandingOf(ctx, q, m.Schema, t)
		if err != nil {
			return settled{}, err
		}
		if standing.Administrators == 0 {
			return settled{}, tenant.ErrLastAdmin
		}
	}
	return done, nil
}

// shares brings the shares of person in line with the change of their membership (ST-SUP-RP04-LC15). The tuples join the
// revocation of the transaction.
func (m *members) shares(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant, by authz.Principal, person string) error {
	_, _, err := m.Shares.settle(ctx, m.rt, tx, q, by, t, person)
	return err
}

// memberChangeError gives the outcome of a failed tenant.ChangeMembers. hooked tells that the failure is one of the COMMIT,
// whose outcome may not be known.
func memberChangeError(err error, hooked bool) error {
	for _, known := range []error{errMoved, ErrDenied, ErrUndecided, tenant.ErrNoMember, tenant.ErrLastAdmin, tenant.ErrInvitationLimit, tenant.ErrNoInvitation,
		tenant.ErrMemberExists, tenant.ErrBlocked, tenant.ErrTenantFull, tenant.ErrMemberLimit, tenant.ErrNotProvisioned, tenant.ErrNoShare,
		tenant.ErrShareExists, tenant.ErrShareLimit, tenant.ErrGuestsNotAllowed, ErrArchived,
		tenant.ErrNoDomain, tenant.ErrDomainExists, tenant.ErrDomainLimit, tenant.ErrNotOpen,
		tenant.ErrNoDirectory, tenant.ErrDirectoryExists, tenant.ErrDirectoryLimit, tenant.ErrDirectoryUser, errDirectorySignIn, errDirectoryAdmin, errVersion, errCompanySignIn,
		tenant.ErrNotAlone, tenant.ErrNoRecovery, tenant.ErrRecoveryWaits, tenant.ErrSignInTaken, tenant.ErrCompanyMember} {
		if errors.Is(err, known) {
			return known
		}
	}
	// A deadlock with the delete of a shared row, or a sign-in that moved to another account, ended this transaction, so a
	// retry can pass, as after a lock wait.
	if state := sqlState(err); startAgain(err) || errors.Is(err, tenant.ErrSignInMoved) || !hooked && (state == "55P03" || state == "40P01" || unavailableDB(err)) {
		return unavailablef("the members of the tenant were not changed")
	}
	return internalf("the members of the tenant were not changed")
}

// memberOutcome maps an error of these routes to its answer. A person who is no member is 404 denied, as a deny is, so
// the answer does not tell who belongs to the tenant.
func memberOutcome(err error) Outcome {
	conflict := func(code string) Outcome {
		return Outcome{Status: http.StatusConflict, Code: code, Audit: audit.OutcomeFailed}
	}
	switch {
	case errors.Is(err, tenant.ErrNoMember), errors.Is(err, tenant.ErrBlocked), errors.Is(err, tenant.ErrNoDomain), errors.Is(err, tenant.ErrNoShare):
		return tenantOutcome(ErrDenied)
	case errors.Is(err, tenant.ErrDomainExists):
		return conflict(ErrorCodeDomainExists)
	case errors.Is(err, tenant.ErrDomainLimit):
		return conflict(ErrorCodeDomainLimit)
	case errors.Is(err, tenant.ErrNoDirectory):
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeNoDirectory, Audit: audit.OutcomeFailed}
	case errors.Is(err, tenant.ErrDirectoryExists):
		return conflict(ErrorCodeDirectoryExists)
	case errors.Is(err, tenant.ErrDirectoryLimit):
		return conflict(ErrorCodeDirectoryLimit)
	case errors.Is(err, errCompanySignIn):
		return conflict(ErrorCodeCompanySignIn)
	case errors.Is(err, errDirectorySignIn):
		return conflict(ErrorCodeDirectorySignIn)
	case errors.Is(err, errDirectoryAdmin):
		return conflict(ErrorCodeDirectoryAdmin)
	case errors.Is(err, tenant.ErrNotOpen):
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeNotOpen, Audit: audit.OutcomeDenied}
	case errors.Is(err, ErrArchived):
		return conflict(ErrorCodeArchived)
	case errors.Is(err, tenant.ErrShareExists):
		return conflict(ErrorCodeShareExists)
	case errors.Is(err, tenant.ErrShareLimit):
		return conflict(ErrorCodeShareLimit)
	case errors.Is(err, tenant.ErrGuestsNotAllowed):
		return conflict(ErrorCodeGuestsNotAllowed)
	case errors.Is(err, tenant.ErrLastAdmin):
		return conflict(ErrorCodeLastAdmin)
	case errors.Is(err, tenant.ErrInvitationLimit):
		return conflict(ErrorCodeInvitationLimit)
	case errors.Is(err, tenant.ErrMemberExists):
		return conflict(ErrorCodeMemberExists)
	case errors.Is(err, tenant.ErrTenantFull), errors.Is(err, tenant.ErrMemberLimit):
		return conflict(ErrorCodeMemberLimit)
	case errors.Is(err, tenant.ErrNotProvisioned):
		return conflict(ErrorCodeNotProvisioned)
	case errors.Is(err, tenant.ErrNotAlone):
		return conflict(ErrorCodeNotRecoverable)
	case errors.Is(err, tenant.ErrRecoveryWaits):
		return conflict(ErrorCodeRecoveryWaits)
	case errors.Is(err, tenant.ErrSignInTaken):
		return conflict(ErrorCodeSignInTaken)
	case errors.Is(err, tenant.ErrCompanyMember):
		return conflict(ErrorCodeCompanyMember)
	case errors.Is(err, tenant.ErrNoRecovery):
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeRecovery, Audit: audit.OutcomeDenied}
	case errors.Is(err, tenant.ErrNoInvitation):
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeInvitation, Audit: audit.OutcomeDenied}
	}
	return tenantOutcome(err)
}

// role gives the role name, and for one that this release no longer declares the admin role, whose permission is the
// strongest: only an administrator changes a person who still holds it.
func (m *members) role(name string) MemberRole {
	if role, ok := m.Roles[name]; ok {
		return role
	}
	return m.Roles[m.AdminRelation]
}

// givenBy gives the permission of each of roles, once each and in order.
func (m *members) givenBy(roles []string) []string {
	var needs []string
	for _, name := range roles {
		if permission := m.role(name).GivenBy; !slices.Contains(needs, permission) {
			needs = append(needs, permission)
		}
	}
	slices.Sort(needs)
	return needs
}

// memberFields are the members of the states of these audit rows. None holds a person, an address, a title or a secret.
var memberFields = audit.Fields{"roles": audit.Plain, "expires_at": audit.Plain, "invitation_id": audit.Plain, "domain": audit.Plain, "domain_id": audit.Plain,
	"state": audit.Plain, "sight": audit.Plain, "cause": audit.Plain, "directory_user_id": audit.Plain, "domain_too": audit.Plain, "gives_admin": audit.Plain,
	"members": audit.Plain, "backups": audit.Plain, "active": audit.Plain, "added": audit.Plain, "removed": audit.Plain, "any_sign_in": audit.Plain, "kind": audit.Plain, "until": audit.Plain,
	"recovery_id": audit.Plain, "ready_at": audit.Plain, "issuer": audit.Plain, "made_by": audit.Plain, "sign_in_id": audit.Plain}

// record writes the one audit row of a change in its transaction, with the caller as the actor (ST-SUP-RC27-OC26). Its
// states hold roles, an ID and a time, and no secret, digest or name.
func (m *members) record(ctx context.Context, tx *sql.Tx, req Request, t tenant.Tenant, command, resourceType, resource string, before, after map[string]any) error {
	return m.recordBy(ctx, tx, req, callerOf(req), t, command, resourceType, resource, before, after)
}

// recordBy is record with the actor by, such as the directory of the tenant.
func (m *members) recordBy(ctx context.Context, tx *sql.Tx, req Request, by actor, t tenant.Tenant, command, resourceType, resource string, before, after map[string]any) error {
	cfg := m.rt.cfg
	e := audit.Event{
		TenantID: t.ID(), ActorID: by.id, ActorKind: by.kind,
		ActorIP: audit.Untrusted(req.ActorIP), UserAgent: audit.Untrusted(req.UserAgent),
		Action: command, Operation: command, ResourceType: resourceType, ResourceID: resource,
		Outcome: audit.OutcomeOK, RequestID: req.RequestID, IdempotencyKey: req.Key,
		Service: cfg.Service, ServiceVersion: cfg.ServiceVersion, DeclarationVersion: cfg.DeclarationVersion,
	}
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		e.TraceID, e.SpanID = span.TraceID().String(), span.SpanID().String()
	}
	if before != nil || after != nil {
		if err := e.SetStates(cfg.AuditSettings, memberFields, before, after); err != nil {
			return err
		}
	}
	_, err := cfg.Audit.Record(ctx, tx, t, []audit.Event{e})
	return err
}

// relate stages the tuples of a change: a touch of each role that the person got, and a delete of each that they lost,
// joined to the revocation of the transaction (ST-SUP-RP04-LC15).
func (m *members) relate(ctx context.Context, tx *sql.Tx, req Request, t tenant.Tenant, written memberWrite) (tenantRevocation, error) {
	if len(written.got)+len(written.lost) == 0 {
		return tenantRevocation{}, nil
	}
	resource, err := authz.NewResource(t, m.ResourceType, m.rt.cfg.Service)
	if err != nil {
		return tenantRevocation{}, err
	}
	handle, err := m.rt.cfg.Authz.Bind(tx, t, req.Principal, m.relations)
	if err != nil {
		return tenantRevocation{}, fmt.Errorf("command: the authorization handle of the roles was not bound: %w", err)
	}
	subjectType, id, _ := strings.Cut(written.person, ":")
	var revocation authz.Revocation
	for _, part := range []struct {
		roles []string
		write func(context.Context, authz.Tuple) (authz.Revocation, error)
	}{{written.got, handle.Relate}, {written.lost, handle.Unrelate}} {
		for _, role := range part.roles {
			if _, declared := m.Roles[role]; !declared && !slices.Contains(m.Former, role) {
				continue // A role of an earlier release, whose relation the schema lacks, so no tuple of it is there.
			}
			if revocation, err = part.write(ctx, authz.Tuple{Resource: resource, Relation: role, Subject: authz.Subject{Type: subjectType, ID: id}}); err != nil {
				return tenantRevocation{}, fmt.Errorf("command: the tuple %s#%s of a member was not staged: %w", m.ResourceType, role, err)
			}
		}
	}
	return tenantRevocation{tenant: t, principal: req.Principal, revocation: revocation, made: true}, nil
}

// memberAnswer is the stored answer of a change. revoked tells that it staged a tuple, whose revocation is pending.
func memberAnswer(status int, answer any, revoked bool) (idempotency.Response, error) {
	body, err := json.Marshal(answer)
	if err != nil {
		return idempotency.Response{}, err
	}
	header := http.Header{"Content-Type": {"application/json"}}
	if revoked {
		header.Set(authz.RevocationHeader, string(authz.RevocationPending))
	}
	return idempotency.Response{Status: status, Header: header, Body: body}, nil
}

// roleItem is a role in an answer: its relation, which never changes, and its declared name for people.
type roleItem struct {
	Role  string `json:"role"`
	Label string `json:"label,omitempty"`
}

func (m *members) roleItems(roles []string) []roleItem {
	items := make([]roleItem, len(roles))
	for i, role := range roles {
		items[i] = roleItem{Role: role, Label: m.Roles[role].Label}
	}
	return items
}

// states gives roles as the value of an audit state.
func states(roles []string) map[string]any {
	values := make([]any, len(roles))
	for i, role := range roles {
		values[i] = role
	}
	return map[string]any{"roles": values}
}

// decodeMembers reads body, one JSON object with the members of into and no other, into into.
func decodeMembers(body []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return ErrBadRequest
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrBadRequest
	}
	return nil
}

// goodRoles gives roles sorted, and whether they are 1 to tenant.MaxRoles of allowed, each once.
func goodRoles(roles, allowed []string) ([]string, bool) {
	roles = slices.Clone(roles)
	slices.Sort(roles)
	if len(roles) < 1 || len(roles) > tenant.MaxRoles || len(slices.Compact(slices.Clone(roles))) != len(roles) {
		return nil, false
	}
	return roles, !slices.ContainsFunc(roles, func(role string) bool { return !slices.Contains(allowed, role) })
}

// personOf gives the person of the list of members whose account a request names, and false for a text that is no account
// ID in its one form. The routes show and take the account alone: the type of the subject is of the authorization schema.
func (m *members) personOf(account string) (string, bool) {
	return m.SubjectType + ":" + account, authn.ValidAccount(account)
}

// accountOf gives the account of a person of the list of members.
func (m *members) accountOf(person string) string {
	return strings.TrimPrefix(person, m.SubjectType+":")
}

// invite makes an invitation with roles that the caller may give (ST-SUP-RC27-OC22). The secret is in the first answer
// only: the stored one holds none, so a replay gives none, and neither does any other row.
func (m *members) invite(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		Roles []string `json:"roles"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	// The admin role is not one of them: a member is raised after they joined (ST-DECL-INV121).
	roles, ok := goodRoles(asked.Roles, m.declared)
	if !ok {
		return nil, RolesField, nil
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", err
	}
	secret, err := newSecret(InvitationPrefix)
	if err != nil {
		return nil, "", err
	}
	type answer struct {
		InvitationID string     `json:"invitation_id"`
		Roles        []roleItem `json:"roles"`
		ExpiresAt    time.Time  `json:"expires_at"`
		Secret       string     `json:"secret,omitempty"`
		SecretShown  bool       `json:"secret_shown"`
	}
	change := &memberChange{command: InviteCommand, resourceType: InvitationResourceType, resource: id.String(), recent: true, gives: roles}
	change.read = func(context.Context, tenant.Querier, tenant.Tenant, string) ([]string, error) {
		return m.givenBy(roles), nil
	}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		ends, err := tenant.Invite(ctx, q, m.Schema, t, tenant.NewInvitation{ID: id.String(), Digest: sha256.Sum256([]byte(secret)), Roles: roles,
			Inviter: caller, Life: m.Life, MaxOpen: m.OpenInvitations})
		if err != nil {
			return memberWrite{}, err
		}
		after := states(roles)
		after["expires_at"] = ends.UTC().Format(time.RFC3339)
		return memberWrite{after: after, status: http.StatusCreated,
			answer: answer{InvitationID: id.String(), Roles: m.roleItems(roles), ExpiresAt: ends.UTC()}}, nil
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

// withdraw ends an open invitation; it takes power away only, so it needs no recent sign-in (ST-SUP-RC27-OC22). For one
// that ended already it changes nothing and answers its state.
func (m *members) withdraw(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	parsed, err := uuid.Parse(r.PathValue(InvitationPathValue))
	if err != nil {
		return nil, "", ErrDenied // No invitation has this ID.
	}
	id := parsed.String()
	change := &memberChange{command: WithdrawCommand, resourceType: InvitationResourceType, resource: id}
	change.read = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) ([]string, error) {
		_, roles, err := tenant.InvitationState(ctx, q, m.Schema, t, id)
		change.gives = roles
		return m.givenBy(roles), err
	}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		state, err := tenant.Withdraw(ctx, q, m.Schema, t, id)
		if errors.Is(err, tenant.ErrNoInvitation) {
			err = ErrDenied
		}
		return memberWrite{status: http.StatusOK, answer: struct {
			InvitationID string `json:"invitation_id"`
			State        string `json:"state"`
		}{id, state}}, err
	}
	return change, "", nil
}

// memberAnswerItem is the answer of a change of one member.
type memberAnswerItem struct {
	Account string     `json:"account"`
	Roles   []roleItem `json:"roles"`
}

// setRoles makes the roles of a member exactly the given ones, and is decided on the permission of each role that it
// gives or takes (ST-SUP-RC27-OC24). It makes nobody a member.
func (m *members) setRoles(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		Account string   `json:"account"`
		Roles   []string `json:"roles"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	person, known := m.personOf(asked.Account)
	roles, ok := goodRoles(asked.Roles, append([]string{m.AdminRelation}, m.declared...))
	switch {
	case !known:
		return nil, AccountField, nil
	case !ok:
		return nil, RolesField, nil
	}
	return m.ofMember(SetRolesCommand, person, roles), "", nil
}

// remove takes a member out of the tenant, and is decided on the permission of each role that the member holds
// (ST-SUP-RC27-OC24).
func (m *members) remove(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		Account string `json:"account"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	person, known := m.personOf(asked.Account)
	if !known {
		return nil, AccountField, nil
	}
	return m.ofMember(RemoveMemberCommand, person, nil), "", nil
}

// ofMember is the change of the roles of person to roles; with none the person leaves the tenant.
func (m *members) ofMember(command, person string, roles []string) *memberChange {
	change := &memberChange{command: command, resourceType: MemberResourceType, resource: person, recent: true}
	var held []string
	change.read = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (needs []string, err error) {
		if held, err = tenant.RolesOf(ctx, q, m.Schema, t, person); err != nil {
			return nil, err
		}
		change.gives = nil
		for _, role := range slices.Concat(held, roles) {
			if slices.Contains(held, role) != slices.Contains(roles, role) {
				change.gives = append(change.gives, role)
			}
		}
		if len(held) == 0 || len(change.gives) == 0 {
			// Nobody to change, or nothing: only a person who may see the invitations learns which.
			change.gives = nil
			return []string{m.Permission}, nil
		}
		return m.givenBy(change.gives), nil
	}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		now, err := tenant.RolesOf(ctx, q, m.Schema, t, person)
		switch {
		case err != nil:
			return memberWrite{}, err
		case !slices.Equal(now, held):
			return memberWrite{}, errMoved
		case len(now) == 0:
			return memberWrite{}, tenant.ErrNoMember
		}
		if command == RemoveMemberCommand {
			// Whom an administrator removes comes back only by an invitation that is made later.
			if err := tenant.Block(ctx, q, m.Schema, t, person); err != nil {
				return memberWrite{}, err
			}
		}
		return m.setMember(ctx, q, t, person, now, roles)
	}
	return change
}

// setMember writes roles as the roles of person, who holds held. A role that they have lost is deleted at the provider
// too, and with it each other role that they do not hold, so a tuple that the list does not know ends with the change.
func (m *members) setMember(ctx context.Context, q tenant.Querier, t tenant.Tenant, person string, held, roles []string) (memberWrite, error) {
	if err := tenant.SetRoles(ctx, q, m.Schema, t, person, roles); err != nil {
		return memberWrite{}, err
	}
	written := memberWrite{before: states(held), after: states(roles), person: person, got: roles, status: http.StatusOK,
		answer: memberAnswerItem{Account: m.accountOf(person), Roles: m.roleItems(roles)}}
	written.lost = m.others(held, roles)
	return written, nil
}

// leave takes the caller out of the tenant (ST-SUP-RC27-OC25). It takes no person, so it needs no permission.
func (m *members) leave(_ *http.Request, body []byte, caller string) (*memberChange, string, error) {
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	change := &memberChange{command: LeaveCommand, resourceType: MemberResourceType, resource: caller}
	change.read = func(context.Context, tenant.Querier, tenant.Tenant, string) ([]string, error) { return nil, nil }
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		held, err := tenant.RolesOf(ctx, q, m.Schema, t, caller)
		if err != nil {
			return memberWrite{}, err
		}
		written, err := m.setMember(ctx, q, t, caller, held, nil)
		written.answer = map[string]string{TenantIDField: t.ID()}
		return written, err
	}
	return change, "", nil
}

// accept makes the caller a member of the tenant of the invitation whose secret the body holds (ST-SUP-RC27-OC23). The
// tenant check exempts it, because the caller has no tenant before the secret is read, so it takes no key: the same
// person with the same secret gets the same answer. Each secret that admits the caller to nothing gets one answer and
// one counted log line, with no person and no tenant.
func (m *members) accept(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	b, err := BindCaller(r.Context(), m.SubjectType)
	if err != nil {
		m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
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
	req := Request{Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	identity, _ := authn.FromContext(r.Context())
	result, made, err := m.redeem(r.Context(), req, identity, asked.Secret)
	if err != nil {
		o := memberOutcome(err)
		m.rt.unlistedOutcome(r.Context(), AcceptCommand, o, Bound{})
		m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	m.rt.answerChange(w, r, result, made)
}

// redeem finds the tenant of the invitation of secret and lets the caller in by it.
func (m *members) redeem(ctx context.Context, req Request, caller authn.Identity, secret string) (Result, tenantRevocation, error) {
	if !invitationSecret(secret) {
		return Result{}, tenantRevocation{}, tenant.ErrNoInvitation
	}
	digest := sha256.Sum256([]byte(secret))
	target, err := tenant.Invited(ctx, m.rt.cfg.DB, tenant.GivenSecret{Schema: m.Schema, Digest: digest}, req.Principal)
	switch {
	case errors.Is(err, tenant.ErrNoInvitation):
		return Result{}, tenantRevocation{}, tenant.ErrNoInvitation
	case err != nil:
		return Result{}, tenantRevocation{}, memberFailed(err, "the invitation was not read")
	}
	result, made, err := m.admit(ctx, req, caller, target, AcceptCommand, func(ctx context.Context, q tenant.Querier, t tenant.Tenant, who tenant.Newcomer) (admitted, error) {
		accepted, err := tenant.Accept(ctx, q, m.Schema, t, digest, who, m.declared, m.MaxMembers)
		return admitted{roles: accepted.Roles, source: map[string]any{"invitation_id": accepted.Invitation}, already: accepted.Again}, err
	})
	if errors.Is(err, tenant.ErrNotProvisioned) {
		return Result{}, tenantRevocation{}, tenant.ErrNoInvitation // The tenant was retired since the read.
	}
	return result, made, err
}

// admitted is what the door of one way in did: the roles that the person got, what the audit row names as the source, and
// whether they were a member already, so nothing changed.
type admitted struct {
	roles   []string
	source  map[string]any
	already bool
}

// admit makes the caller a member of target by one way in. Each way calls it, so each one has the same transaction, all or
// nothing: the locks of the members of target, the account of the caller, which it makes when their sign-in has none
// (ST-SUP-RP33-LC02), the door of the way, one audit row with the action command and the caller as the actor, and the
// tuples of the roles. door proves under the locks that the way admits the person now, and calls tenant.Admit, or
// tenant.Accept, which does. A person who is a member already gets the answer of a member, 200 with the tenant, unless
// door gives an error; no row, no role and no audit row is then written. A person whom a way refuses has no account from
// it.
func (m *members) admit(ctx context.Context, req Request, caller authn.Identity, target tenant.Tenant, command string,
	door func(ctx context.Context, q tenant.Querier, t tenant.Tenant, who tenant.Newcomer) (admitted, error)) (Result, tenantRevocation, error) {
	var result Result
	var made tenantRevocation
	var person string
	hooked := false
	err := tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, target, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the admission of a person has no transaction of the tenant runtime")
		}
		identity, err := m.Accounts.EnsureIdentity(ctx, q, caller)
		if err != nil {
			return err
		}
		if req.Principal, err = authz.Person(m.SubjectType, identity); err != nil {
			return err
		}
		person = req.Principal.Subject().String()
		signIn, _ := identity.SignIn()
		in, err := door(ctx, q, t, tenant.Newcomer{Principal: req.Principal, SignIn: signIn, Digest: signInDigest(identity)})
		if err != nil {
			return err
		}
		if !in.already {
			if err := m.shares(ctx, tx, q, t, req.Principal, person); err != nil {
				return err
			}
			after := states(in.roles)
			maps.Copy(after, in.source)
			if err := m.record(ctx, tx, req, t, command, MemberResourceType, person, nil, after); err != nil {
				return err
			}
			if made, err = m.relate(ctx, tx, req, t, memberWrite{person: person, got: in.roles}); err != nil {
				return err
			}
		}
		result.Response, err = memberAnswer(http.StatusOK, map[string]string{TenantIDField: t.ID()}, made.made)
		hooked = err == nil
		return err
	}})
	if hooked {
		// Also when the connection broke at the COMMIT, whose outcome is then not known: this replica reads the list again.
		m.Members.Forget(person)
	}
	if err != nil {
		return Result{}, tenantRevocation{}, memberChangeError(err, hooked)
	}
	return result, made, nil
}

// signInDigest is the digest of the issuer and the subject of a verified sign-in, which a block keeps in place of both.
func signInDigest(identity authn.Identity) [tenant.SignInDigestSize]byte {
	return sha256.Sum256([]byte(identity.Issuer() + "\x00" + identity.UserID()))
}

// invitationSecret tells whether text has the form of a secret that invite makes.
func invitationSecret(text string) bool { return secretOf(InvitationPrefix, text) }

// memberItem is one member of the list of members.
type memberItem struct {
	Account      string     `json:"account"`
	Roles        []roleItem `json:"roles"`
	MemberSince  time.Time  `json:"member_since"`
	InvitationID string     `json:"invitation_id,omitempty"`
	DomainID     string     `json:"domain_id,omitempty"`
	// By is the way in which the person came in: invitation, domain or directory; empty for whom the operator named.
	By string `json:"by,omitempty"`
	Me bool   `json:"me,omitempty"`
}

// invitationItem is one open invitation of the list.
type invitationItem struct {
	InvitationID string     `json:"invitation_id"`
	Roles        []roleItem `json:"roles"`
	Inviter      string     `json:"inviter"`
	MadeAt       time.Time  `json:"made_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
}

// reads serves a list of the tenant of the request, decided on permission in the transaction that reads it.
func (m *members) reads(command, resourceType, permission string, list func(ctx context.Context, q tenant.Querier, r *http.Request, b Bound) ([]byte, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", http.MethodGet)
			m.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := BindIdentity(r.Context(), m.SubjectType)
		if err != nil {
			m.rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(), Resource: b.Tenant.ID()}
		var body []byte
		err = m.inRead(r.Context(), req, func(ctx context.Context, tx *sql.Tx) (err error) {
			if err := m.allow(ctx, tx, req, []string{permission}); err != nil {
				return err
			}
			body, err = list(ctx, sqlQuerier{tx}, r, b)
			return err
		})
		if errors.Is(err, ErrBadRequest) {
			m.rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
			return
		}
		if err != nil {
			o := memberOutcome(err)
			_ = m.rt.RecordFailure(r.Context(), req, command, resourceType, o)
			m.rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// listMembers gives one page of the members: the account, the roles, the time and the invitation of each, and no
// name, address or other tenant (ST-SUP-RC27-OC24).
func (m *members) listMembers(ctx context.Context, q tenant.Querier, r *http.Request, b Bound) ([]byte, error) {
	limit, err := query.Limit(r)
	if err != nil || limit > tenant.MaxMemberPage {
		return nil, ErrBadRequest
	}
	if limit == 0 {
		limit = DefaultTenantPage
	}
	cursor, err := m.Cursors.ParseCursor(m.cursor, b.Tenant, b.Principal, r.URL.Query().Get(query.CursorParameter))
	after, ok := cursor.Key()
	if err != nil || !ok {
		return nil, ErrBadRequest
	}
	rows, more, err := tenant.MembersOf(ctx, q, m.Schema, b.Tenant, after, limit)
	if err != nil {
		return nil, memberFailed(err, "the members were not read")
	}
	caller := b.Principal.Subject().String()
	items := make([]memberItem, len(rows))
	for i, row := range rows {
		items[i] = memberItem{Account: m.accountOf(row.Person), Roles: m.roleItems(row.Roles), MemberSince: row.AddedAt.UTC(), By: string(row.Way), Me: row.Person == caller}
		if row.Way == tenant.ByInvitation {
			items[i].InvitationID = row.Source
		}
		if row.Way == tenant.ByDomain {
			items[i].DomainID = row.Source
		}
	}
	next := ""
	if more {
		if next, err = m.Cursors.CursorText(m.cursor, b.Tenant, b.Principal, query.KeyCursor(rows[len(rows)-1].Person)); err != nil {
			return nil, internalf("the cursor of the members was not made")
		}
	}
	return query.EncodePage(items, next)
}

// listInvitations gives the open invitations, with no secret and no digest (ST-SUP-RC27-OC22).
func (m *members) listInvitations(ctx context.Context, q tenant.Querier, _ *http.Request, b Bound) ([]byte, error) {
	rows, err := tenant.OpenInvitations(ctx, q, m.Schema, b.Tenant)
	if err != nil {
		return nil, memberFailed(err, "the invitations were not read")
	}
	items := make([]invitationItem, len(rows))
	for i, row := range rows {
		items[i] = invitationItem{InvitationID: row.ID, Roles: m.roleItems(row.Roles), Inviter: m.accountOf(row.Inviter), MadeAt: row.MadeAt.UTC(), ExpiresAt: row.EndsAt.UTC()}
	}
	return query.EncodePage(items, "")
}

// sqlQuerier is a read-only transaction as tenant.Querier.
type sqlQuerier struct{ *sql.Tx }
