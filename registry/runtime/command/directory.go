package command

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds how the administrators of a tenant connect the directory of their company, in a service that declares
// tenancy.members.join.directory, and how the members of the tenant follow it. scim.go serves the directory itself.
//
// A record of the directory makes no member. The person comes in by their own verified sign-in, whose issuer is that of
// the connection and whose subject is the external ID of the record. An address finds nobody.

// The actions of the audit rows of a directory. Those from directory-add on have the connection as the actor.
const (
	ConnectDirectoryCommand    = "connect-directory"
	EndDirectoryCommand        = "end-directory"
	SetDirectoryCommand        = "set-directory"
	AddDirectorySecretCommand  = "make-directory-secret"
	EndDirectorySecretCommand  = "end-directory-secret"
	MapDirectoryGroupCommand   = "map-directory-group"
	NameBackupsCommand         = "name-backups"
	BackupBecameAdminCommand   = "backup-became-admin"
	GetDirectoryCommand        = "get-directory"
	ListDirectoryUsersCommand  = "list-directory-users"
	ListDirectoryGroupsCommand = "list-directory-groups"
	GetBackupsCommand          = "get-backups"

	DirectoryAddCommand      = "directory-add"
	DirectoryChangeCommand   = "directory-change"
	DirectoryDisableCommand  = "directory-disable"
	DirectoryEnableCommand   = "directory-enable"
	DirectoryDeleteCommand   = "directory-delete"
	DirectoryEndCommand      = "directory-end-member"
	DirectoryRolesCommand    = "directory-set-roles"
	DirectoryGroupAddCommand = "directory-group-add"
	DirectoryGroupSetCommand = "directory-group-change"
	DirectoryGroupEndCommand = "directory-group-delete"
)

// The resource types of these audit rows. Each resource is an ID and never a name.
const (
	DirectoryResourceType       = "directory"
	DirectorySecretResourceType = "directory-secret"
	DirectoryUserResourceType   = "directory-user"
	DirectoryGroupResourceType  = "directory-group"
)

// The fixed codes of the refusals of these routes.
const (
	// ErrorCodeNoDirectory is a tenant with no connection, or a secret or a group that it has not: 404.
	ErrorCodeNoDirectory = "directory.not_found"
	// ErrorCodeDirectoryExists is a second connection, and ErrorCodeDirectoryLimit one secret too many, or more members to
	// take out than one request takes: 409.
	ErrorCodeDirectoryExists = "directory.exists"
	ErrorCodeDirectoryLimit  = "directory.limit"
	// ErrorCodeDirectorySignIn is a connection by an administrator whose sign-in is of no company, such as a private
	// account at a provider of many companies: 409.
	ErrorCodeDirectorySignIn = "directory.sign_in"
	// ErrorCodeDirectoryAdmin is the admin role for a group in a tenant whose administrators did not let the directory
	// give it: 409.
	ErrorCodeDirectoryAdmin = "directory.admin_role"
)

const (
	// DirectorySecretPrefix and DirectoryTokenPrefix start a secret and a short token, so that a scanner finds a leaked one.
	DirectorySecretPrefix = "stgd_"
	DirectoryTokenPrefix  = "stgt_"
	// DirectoryCheckJob is the name of the job of the controller that sets right each member whom a request left, and
	// DirectoryCheckInterval how often it runs.
	DirectoryCheckJob      = "directory-check"
	DirectoryCheckInterval = time.Hour
	// DirectoryRate and DirectoryBurst are how many requests one connection makes on each replica: 25 in a second, as
	// Microsoft Entra sends at most, and 100 at one time. directoryConnections is how many connections are counted.
	DirectoryRate        = "25/s"
	DirectoryBurst       = 100
	directoryConnections = 10_000
	// settleBatch is the most members that one transaction sets right, and settleRounds the most transactions of a request.
	settleBatch  = 200
	settleRounds = 20
	// maxDirectoryEnd is the most members that the end of a connection takes out.
	maxDirectoryEnd = 1_000
	// directoryUsersQuery and directoryGroupsQuery are the names of the queries of the cursors of the two lists.
	directoryUsersQuery  = "stego-list-directory-users"
	directoryGroupsQuery = "stego-list-directory-groups"
)

var (
	errDirectorySignIn = errors.New("command: the sign-in of the administrator is of no company")
	errDirectoryAdmin  = errors.New("command: the directory of the tenant may not give the admin role")
)

// DirectoryJoin is how the directory of a company says who comes into a tenant.
type DirectoryJoin struct {
	// Roles are the declared roles that a directory may give, each person one by default or by a group. The admin role is
	// not one of them: a group gives it only where the administrators of the tenant switched that on.
	Roles []string
	// Path is the path of the SCIM address, such as /stego/scim/v2, with no slash at the end, and Address its URL as a
	// directory sees it, for the locations in the answers. Empty: the locations are paths.
	Path, Address string

	users, groups *query.Query
	// calls counts the requests of each connection.
	calls *limit.Rates
	// secrets looks up the secrets of the requests, and refused writes the line of those that open nothing.
	secrets secretReads
	refused refusedSecrets
}

// directoryRate is DirectoryRate with its burst.
var directoryRate = func() limit.Rate {
	rate, err := limit.ParseRate(DirectoryRate, DirectoryBurst)
	if err != nil {
		panic(err)
	}
	return rate
}()

// over tells whether the connection directory made too many requests, and after how many seconds it may go on. A directory
// waits and sends the request again (RFC 6585).
func (j *DirectoryJoin) over(directory string) (seconds string, over bool) {
	wait, outcome := j.calls.Take(directory, directoryRate)
	return strconv.Itoa(max(1, int((wait+time.Second-1)/time.Second))), outcome == limit.Over
}

func (j *DirectoryJoin) address() string { return cmp.Or(j.Address, j.Path) }

func (j *DirectoryJoin) check(m *members) (err error) {
	if len(j.Roles) == 0 || j.Path == "" || j.Path[0] != '/' || j.Path[len(j.Path)-1] == '/' {
		return errors.New("command: the join by a directory needs a role and the path of its address")
	}
	for _, role := range j.Roles {
		if !slices.Contains(m.declared, role) {
			return fmt.Errorf("command: the join by a directory gives the role %q, which is not a declared role beside the admin role", role)
		}
	}
	j.calls = limit.NewRates(directoryConnections)
	if j.users, err = query.NewQuery(directoryUsersQuery); err != nil {
		return err
	}
	j.groups, err = query.NewQuery(directoryGroupsQuery)
	return err
}

// opaqueSecret makes a new secret with prefix, and its digest, which is all that is stored.
func opaqueSecret(prefix string) (text string, digest [tenant.SecretDigestSize]byte, err error) {
	random := make([]byte, invitationSecretSize)
	if _, err := rand.Read(random); err != nil {
		return "", digest, err
	}
	text = prefix + base64.RawURLEncoding.EncodeToString(random)
	return text, sha256.Sum256([]byte(text)), nil
}

// actor is who makes a change in the audit rows, and the principal that stages its tuples.
type actor struct {
	id        string
	kind      audit.ActorKind
	principal authz.Principal
}

func callerOf(req Request) actor {
	return actor{id: req.Principal.Subject().String(), kind: actorKind(req.Principal), principal: req.Principal}
}

// directoryActor is the connection directory as an actor: the service stages the tuples for it.
func directoryActor(directory string) (actor, error) {
	principal, err := authz.System(ReconcilePrincipal)
	return actor{id: "directory:" + directory, kind: audit.ActorSystem, principal: principal}, err
}

// settled is what settle did: the persons whose place changed, and whether there may be more of them.
type settled struct {
	persons []string
	more    bool
}

// settle makes the members of t what the directory means, in the transaction of its change: it takes out whom the
// directory ended, also the last administrator, and gives and takes the roles of the groups. When no administrator is
// left, the first backup person becomes one in the same transaction. Each change has its audit row and its tuples. A
// tenant whose directory changed nobody writes nothing.
func (m *members) settle(ctx context.Context, tx *sql.Tx, q tenant.Querier, req Request, by actor, t tenant.Tenant) (settled, error) {
	drifted, err := tenant.Drift(ctx, q, m.Schema, t, m.Directory.Roles, settleBatch)
	if err != nil {
		return settled{}, err
	}
	done := settled{more: len(drifted) == settleBatch}
	for _, d := range drifted {
		if d.Out {
			err = m.endByDirectory(ctx, tx, q, req, by, t, d.Person, d.Held)
		} else {
			var now []string
			if now, err = tenant.GrantByDirectory(ctx, q, m.Schema, t, d.Person, d.Roles, false); err == nil && !slices.Equal(now, d.Held) {
				err = m.directoryRoles(ctx, tx, req, by, t, DirectoryRolesCommand, d.Person, d.Held, now)
			}
		}
		if err != nil {
			return settled{}, err
		}
		done.persons = append(done.persons, d.Person)
	}
	raised, err := m.raise(ctx, tx, q, req, by, t)
	if err != nil {
		return settled{}, err
	}
	if raised != "" {
		done.persons = append(done.persons, raised)
	}
	return done, nil
}

// endByDirectory takes person out with each role.
func (m *members) endByDirectory(ctx context.Context, tx *sql.Tx, q tenant.Querier, req Request, by actor, t tenant.Tenant, person string, held []string) error {
	if err := tenant.EndByDirectory(ctx, q, m.Schema, t, person); err != nil {
		return err
	}
	if err := m.shares(ctx, tx, q, t, by.principal, person); err != nil {
		return err
	}
	return m.directoryRoles(ctx, tx, req, by, t, DirectoryEndCommand, person, held, nil)
}

// directoryRoles writes the audit row and the tuples of a member whose roles were held and are now.
func (m *members) directoryRoles(ctx context.Context, tx *sql.Tx, req Request, by actor, t tenant.Tenant, command, person string, held, now []string) error {
	if err := m.recordBy(ctx, tx, req, by, t, command, MemberResourceType, person, states(held), states(now)); err != nil {
		return err
	}
	req.Principal = by.principal
	_, err := m.relate(ctx, tx, req, t, memberWrite{person: person, got: now, lost: m.others(held, now)})
	return err
}

// others gives each role that a member who held the roles held does not have with the roles now, so that a tuple that the
// list does not know ends with a change. One of Former, which the schema may lack, is among them only when it was held.
func (m *members) others(held, now []string) []string {
	var others []string
	for _, relation := range m.relations {
		if !slices.Contains(now, relation.Name) && (slices.Contains(held, relation.Name) || !slices.Contains(m.Former, relation.Name)) {
			others = append(others, relation.Name)
		}
	}
	return others
}

// raise makes the first backup person the administrator of a tenant that has none, and warns of a tenant with few.
func (m *members) raise(ctx context.Context, tx *sql.Tx, q tenant.Querier, req Request, by actor, t tenant.Tenant) (string, error) {
	person, err := tenant.RaiseBackup(ctx, q, m.Schema, t)
	if err != nil || person == "" {
		return "", err
	}
	roles, err := tenant.RolesOf(ctx, q, m.Schema, t, person)
	if err != nil {
		return "", err
	}
	held := slices.DeleteFunc(slices.Clone(roles), func(role string) bool { return role == m.AdminRelation })
	if err := m.tell(ctx, tx, q, t, EventBackupBecameAdmin, person, ""); err != nil {
		return "", err
	}
	return person, m.directoryRoles(ctx, tx, req, by, t, BackupBecameAdminCommand, person, held, roles)
}

// settleRest runs settle in transactions of its own until nobody is left, for a change that moved more members than one
// transaction takes. What it does not reach, the job of the controller does.
func (m *members) settleRest(ctx context.Context, by actor, t tenant.Tenant) error {
	for range settleRounds {
		var done settled
		err := tenant.ChangeMembers(ctx, m.rt.cfg.DB, m.Schema, t, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (err error) {
			tx, ok := txhold.Of(q)
			if !ok {
				return errors.New("command: the change of the members has no transaction of the tenant runtime")
			}
			before, err := m.administrators(ctx, q, t)
			if err != nil {
				return err
			}
			if done, err = m.settle(ctx, tx, q, Request{RequestID: NewID()}, by, t); err != nil {
				return err
			}
			return m.fewer(ctx, tx, q, t, before)
		}})
		for _, person := range done.persons {
			m.Members.Forget(person)
		}
		if err != nil {
			return memberChangeError(err, false)
		}
		if !done.more {
			return nil
		}
	}
	return nil
}

// checkDirectories sets right the members of each tenant with a directory, for the controller. A tenant that fails does
// not stop the others; the error tells how many failed.
func (m *members) checkDirectories(ctx context.Context) error {
	tenants, err := tenant.DirectoryTenants(ctx, m.rt.cfg.DB, m.Schema)
	if err != nil {
		return err
	}
	principal, err := authz.System(ReconcilePrincipal)
	if err != nil {
		return err
	}
	by := actor{id: principal.Subject().String(), kind: audit.ActorSystem, principal: principal}
	failed := 0
	var first error
	for _, t := range tenants {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.settleRest(ctx, by, t); err != nil && !errors.Is(err, tenant.ErrNotProvisioned) {
			if failed++; first == nil {
				first = err
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("command: the check of %d of %d directories failed: %w", failed, len(tenants), first)
	}
	return nil
}

// ofDirectory is a change of the directory, decided on the permission that gives the admin role, as each other way that
// opens the tenant to a company.
func (m *members) ofDirectory(command, resourceType, id string, recent bool) *memberChange {
	change := m.ofDomain(command, id, recent)
	change.resourceType = resourceType
	return change
}

// settling makes a change also set the members right, in its transaction.
func (m *members) settling(change *memberChange, write func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error)) {
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		written, err := write(ctx, q, t, caller)
		if err != nil {
			return memberWrite{}, err
		}
		written.settles = true
		return written, nil
	}
}

// directorySwitches are the settings of a connection in a request and an answer.
type directorySwitches struct {
	DefaultRole *string `json:"default_role"`
	DomainToo   *bool   `json:"domain_too"`
	GivesAdmin  *bool   `json:"gives_admin"`
}

// settings gives the switches over before, or the field that is not good.
func (m *members) settings(s directorySwitches, before tenant.DirectorySettings) (tenant.DirectorySettings, string) {
	if s.DefaultRole != nil {
		if before.DefaultRole = *s.DefaultRole; before.DefaultRole != "" && !slices.Contains(m.Directory.Roles, before.DefaultRole) {
			return before, "default_role"
		}
	}
	if s.DomainToo != nil {
		before.DomainToo = *s.DomainToo
	}
	if s.GivesAdmin != nil {
		before.GivesAdmin = *s.GivesAdmin
	}
	return before, ""
}

// directoryItem is the connection in an answer.
type directoryItem struct {
	DirectoryID string                `json:"directory_id"`
	Issuer      string                `json:"issuer"`
	Company     string                `json:"company,omitempty"`
	DefaultRole *roleItem             `json:"default_role,omitempty"`
	DomainToo   bool                  `json:"domain_too"`
	GivesAdmin  bool                  `json:"gives_admin"`
	MadeBy      string                `json:"made_by"`
	MadeAt      time.Time             `json:"made_at"`
	MatchedAt   *time.Time            `json:"matched_at,omitempty"`
	People      int                   `json:"people"`
	Active      int                   `json:"active"`
	Waiting     int                   `json:"waiting"`
	Groups      int                   `json:"groups"`
	Address     string                `json:"address"`
	TokenURL    string                `json:"token_address"`
	Secrets     []directorySecretItem `json:"secrets"`
}

type directorySecretItem struct {
	SecretID string     `json:"secret_id"`
	MadeBy   string     `json:"made_by"`
	MadeAt   time.Time  `json:"made_at"`
	UsedAt   *time.Time `json:"used_at,omitempty"`
}

// given gives a time for an answer, or nil for one that has not come.
func given(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func (m *members) directoryItem(ctx context.Context, q tenant.Querier, t tenant.Tenant) (directoryItem, error) {
	d, err := tenant.DirectoryOf(ctx, q, m.Schema, t)
	if err != nil {
		return directoryItem{}, err
	}
	secrets, err := tenant.DirectorySecrets(ctx, q, m.Schema, t)
	if err != nil {
		return directoryItem{}, err
	}
	base := m.Directory.address()
	item := directoryItem{DirectoryID: d.ID, Issuer: d.Issuer, Company: d.Company, DomainToo: d.DomainToo, GivesAdmin: d.GivesAdmin, MadeBy: m.accountOf(d.MadeBy), MadeAt: d.MadeAt.UTC(),
		MatchedAt: given(d.MatchedAt), People: d.Users, Active: d.Active, Waiting: d.Waiting, Groups: d.Groups, Address: base, TokenURL: base + "/token", Secrets: []directorySecretItem{}}
	if d.DefaultRole != "" {
		item.DefaultRole = &m.roleItems([]string{d.DefaultRole})[0]
	}
	for _, s := range secrets {
		item.Secrets = append(item.Secrets, directorySecretItem{SecretID: s.ID, MadeBy: m.accountOf(s.MadeBy), MadeAt: s.MadeAt.UTC(), UsedAt: given(s.UsedAt)})
	}
	return item, nil
}

// switchStates is the audit state of the switches.
func switchStates(s tenant.DirectorySettings) map[string]any {
	roles := []any{}
	if s.DefaultRole != "" {
		roles = append(roles, s.DefaultRole)
	}
	return map[string]any{"roles": roles, "domain_too": s.DomainToo, "gives_admin": s.GivesAdmin}
}

// connectDirectory makes the connection. Its issuer and its company are those of the verified sign-in of the caller, so
// nobody types them, and an administrator connects only a directory that they are in themselves.
func (m *members) connectDirectory(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked directorySwitches
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	settings, field := m.settings(asked, tenant.DirectorySettings{DomainToo: true})
	if field != "" {
		return nil, field, nil
	}
	identity, ok := authn.FromContext(r.Context())
	if !ok {
		return nil, "", ErrDenied
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", err
	}
	company, _ := identity.Company()
	change := m.ofDirectory(ConnectDirectoryCommand, DirectoryResourceType, id.String(), true)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		if identity.CompanyMissing() {
			return memberWrite{}, errDirectorySignIn
		}
		if err := tenant.ConnectDirectory(ctx, q, m.Schema, t, tenant.Directory{ID: id.String(), Issuer: identity.Issuer(), Company: company, MadeBy: caller, DirectorySettings: settings}); err != nil {
			return memberWrite{}, err
		}
		if err := tenant.SetDirectory(ctx, q, m.Schema, t, settings); err != nil {
			return memberWrite{}, err
		}
		item, err := m.directoryItem(ctx, q, t)
		return memberWrite{after: switchStates(settings), status: http.StatusCreated, answer: item}, err
	}
	return change, "", nil
}

// setDirectory sets the switches that the body holds. Each member then has what the directory means with them.
func (m *members) setDirectory(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked directorySwitches
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	if _, field := m.settings(asked, tenant.DirectorySettings{}); field != "" {
		return nil, field, nil
	}
	change := m.ofDirectory(SetDirectoryCommand, DirectoryResourceType, "", true)
	m.settling(change, func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		before, err := tenant.DirectoryOf(ctx, q, m.Schema, t)
		if err != nil {
			return memberWrite{}, err
		}
		change.resource = before.ID
		settings, _ := m.settings(asked, before.DirectorySettings)
		if err := tenant.SetDirectory(ctx, q, m.Schema, t, settings); err != nil {
			return memberWrite{}, err
		}
		item, err := m.directoryItem(ctx, q, t)
		return memberWrite{before: switchStates(before.DirectorySettings), after: switchStates(settings), status: http.StatusOK, answer: item}, err
	})
	return change, "", nil
}

// endDirectory ends the connection with each name and secret. members says what comes of who came in by it: keep, or
// remove, which takes them out as an administrator does, but for the caller. There is no default.
func (m *members) endDirectory(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		Members string `json:"members"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	if asked.Members != "keep" && asked.Members != "remove" {
		return nil, "members", nil
	}
	change := m.ofDirectory(EndDirectoryCommand, DirectoryResourceType, "", true)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		d, err := tenant.DirectoryOf(ctx, q, m.Schema, t)
		if err != nil {
			return memberWrite{}, err
		}
		change.resource = d.ID
		written := memberWrite{after: map[string]any{"members": asked.Members}, status: http.StatusOK, answer: map[string]string{"directory_id": d.ID, "members": asked.Members}}
		if asked.Members == "remove" {
			came, err := tenant.DirectoryMembers(ctx, q, m.Schema, t, "", maxDirectoryEnd+1)
			if err != nil {
				return memberWrite{}, err
			}
			if len(came) > maxDirectoryEnd {
				return memberWrite{}, tenant.ErrDirectoryLimit
			}
			written.ends = slices.DeleteFunc(came, func(person string) bool { return person == caller })
		}
		// The members of ends go first: the connection holds how they came.
		written.last = func(ctx context.Context) error { return tenant.Disconnect(ctx, q, m.Schema, t) }
		return written, nil
	}
	return change, "", nil
}

// addDirectorySecret makes a secret, which is in the first answer only.
func (m *members) addDirectorySecret(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", err
	}
	secret, digest, err := opaqueSecret(DirectorySecretPrefix)
	if err != nil {
		return nil, "", err
	}
	type answer struct {
		SecretID    string `json:"secret_id"`
		ClientID    string `json:"client_id"`
		Secret      string `json:"secret,omitempty"`
		SecretShown bool   `json:"secret_shown"`
	}
	change := m.ofDirectory(AddDirectorySecretCommand, DirectorySecretResourceType, id.String(), true)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, caller string) (memberWrite, error) {
		if err := tenant.AddDirectorySecret(ctx, q, m.Schema, t, id.String(), digest, caller); err != nil {
			return memberWrite{}, err
		}
		d, err := tenant.DirectoryOf(ctx, q, m.Schema, t)
		return memberWrite{status: http.StatusCreated, answer: answer{SecretID: id.String(), ClientID: d.ID}}, err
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

// endDirectorySecret ends a secret and each token that it gave. It takes away only, so it needs no recent sign-in.
func (m *members) endDirectorySecret(r *http.Request, body []byte, _ string) (*memberChange, string, error) {
	id, err := domainPath(r)
	if err != nil {
		return nil, "", err
	}
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	change := m.ofDirectory(EndDirectorySecretCommand, DirectorySecretResourceType, id, false)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		return memberWrite{status: http.StatusOK, answer: map[string]string{"secret_id": id}}, tenant.EndDirectorySecret(ctx, q, m.Schema, t, id)
	}
	return change, "", nil
}

// mapGroup sets the roles that a group gives its members, none to take them back. The directory sends the groups, and only
// an administrator of the tenant says what a group means here.
func (m *members) mapGroup(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		GroupID string   `json:"group_id"`
		Roles   []string `json:"roles"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	id, err := uuid.Parse(asked.GroupID)
	if err != nil {
		return nil, "group_id", nil
	}
	roles, ok := goodRoles(asked.Roles, append([]string{m.AdminRelation}, m.Directory.Roles...))
	if asked.Roles == nil || !ok && len(asked.Roles) > 0 {
		return nil, RolesField, nil
	}
	change := m.ofDirectory(MapDirectoryGroupCommand, DirectoryGroupResourceType, id.String(), true)
	change.gives = append(change.gives, roles...)
	m.settling(change, func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		d, err := tenant.DirectoryOf(ctx, q, m.Schema, t)
		if err != nil {
			return memberWrite{}, err
		}
		if slices.Contains(roles, m.AdminRelation) && !d.GivesAdmin {
			return memberWrite{}, errDirectoryAdmin
		}
		groups, _, err := tenant.DirectoryGroups(ctx, q, m.Schema, t, d.ID, tenant.DirectoryFilter{ID: id.String(), Limit: 1})
		if err != nil {
			return memberWrite{}, err
		}
		if len(groups) == 0 {
			return memberWrite{}, tenant.ErrNoDirectory
		}
		if err := tenant.SetGroupRoles(ctx, q, m.Schema, t, id.String(), roles); err != nil {
			return memberWrite{}, err
		}
		before := groups[0].Roles
		groups[0].Roles = roles
		return memberWrite{before: states(before), after: states(roles), status: http.StatusOK, answer: m.groupItem(groups[0])}, nil
	})
	return change, "", nil
}

// nameBackups names who becomes the administrator when none is left. It gives them no right before.
func (m *members) nameBackups(_ *http.Request, body []byte, _ string) (*memberChange, string, error) {
	var asked struct {
		Accounts []string `json:"accounts"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	persons := make([]string, len(asked.Accounts))
	bad := asked.Accounts == nil || len(asked.Accounts) > tenant.MaxBackups || len(asked.Accounts) == 2 && asked.Accounts[0] == asked.Accounts[1]
	for i, account := range asked.Accounts {
		person, ok := m.personOf(account)
		persons[i], bad = person, bad || !ok
	}
	if bad {
		return nil, "accounts", nil
	}
	change := m.ofDirectory(NameBackupsCommand, MemberResourceType, "", true)
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant, _ string) (memberWrite, error) {
		change.resource = t.ID()
		before, err := tenant.StandingOf(ctx, q, m.Schema, t)
		if err != nil {
			return memberWrite{}, err
		}
		if err := tenant.SetBackups(ctx, q, m.Schema, t, persons); err != nil {
			return memberWrite{}, err
		}
		after := before
		after.Backups = persons
		texts := func(persons []string) map[string]any {
			list := make([]any, len(persons))
			for i, person := range persons {
				list[i] = person
			}
			return map[string]any{"backups": list}
		}
		return memberWrite{before: texts(before.Backups), after: texts(after.Backups), status: http.StatusOK, answer: m.standingItem(after)}, nil
	}
	return change, "", nil
}

// standing is who can administer the tenant, with what an application should warn of.
type standing struct {
	Administrators int      `json:"administrators"`
	Backups        []string `json:"backups"`
	Warnings       []string `json:"warnings"`
	// Claims are the open claims of the admin role by the DNS of the company, for each member to see.
	Claims []claimItem `json:"claims,omitempty"`
	// Notices are who became an administrator with no administrator who gave the role, and which other sign-ins opened the
	// tenant, in the last 30 days.
	Notices []noticeItem `json:"notices,omitempty"`
}

func (m *members) standingItem(s tenant.Standing) standing {
	item := standing{Administrators: s.Administrators, Backups: []string{}, Warnings: []string{}}
	for _, person := range s.Backups {
		item.Backups = append(item.Backups, m.accountOf(person))
	}
	switch s.Administrators {
	case 0:
		item.Warnings = append(item.Warnings, "no_administrator")
	case 1:
		item.Warnings = append(item.Warnings, "one_administrator")
	}
	if len(s.Backups) == 0 {
		item.Warnings = append(item.Warnings, "no_backup")
	}
	return item
}

func (m *members) getBackups(ctx context.Context, q tenant.Querier, _ *http.Request, b Bound) ([]byte, error) {
	s, err := tenant.StandingOf(ctx, q, m.Schema, b.Tenant)
	if err != nil {
		return nil, memberFailed(err, "the administrators were not read")
	}
	item := m.standingItem(s)
	if s.Administrators == 0 {
		if item.Claims, err = m.claimItems(ctx, q, b.Tenant); err != nil {
			return nil, memberFailed(err, "the claims of the admin role were not read")
		}
		if len(item.Claims) > 0 {
			item.Warnings = append(item.Warnings, "admin_claim")
		}
	}
	if item.Notices, err = m.noticeItems(ctx, q, b.Tenant); err != nil {
		return nil, memberFailed(err, "the notices of the tenant were not read")
	}
	return json.Marshal(item)
}

func (m *members) getDirectory(ctx context.Context, q tenant.Querier, _ *http.Request, b Bound) ([]byte, error) {
	item, err := m.directoryItem(ctx, q, b.Tenant)
	if errors.Is(err, tenant.ErrNoDirectory) {
		return nil, err
	}
	if err != nil {
		return nil, memberFailed(err, "the directory was not read")
	}
	return json.Marshal(item)
}

// directoryUserItem is one person of the directory for the administrators of the tenant.
type directoryUserItem struct {
	UserID   string `json:"user_id"`
	UserName string `json:"user_name"`
	Name     string `json:"name,omitempty"`
	// State is waiting for one who may come in and did not yet, bound for one who did, and off.
	State   string `json:"state"`
	Account string `json:"account,omitempty"`
}

type directoryGroupItem struct {
	GroupID string     `json:"group_id"`
	Name    string     `json:"name"`
	People  int        `json:"people"`
	Roles   []roleItem `json:"roles"`
}

func (m *members) groupItem(g tenant.DirectoryGroup) directoryGroupItem {
	return directoryGroupItem{GroupID: g.ID, Name: g.Name, People: g.Members, Roles: m.roleItems(g.Roles)}
}

// directoryPage reads the page of a list of the directory from the request, and gives the answer of read with the cursor
// of the next page. The cursor holds the place of the first item, because the list is short and in the order of the IDs.
func (m *members) directoryPage(ctx context.Context, q tenant.Querier, r *http.Request, b Bound, of *query.Query,
	read func(directory string, f tenant.DirectoryFilter) (items any, count, total int, err error)) ([]byte, error) {
	limit, err := query.Limit(r)
	if err != nil || limit > tenant.MaxMemberPage {
		return nil, ErrBadRequest
	}
	if limit == 0 {
		limit = DefaultTenantPage
	}
	cursor, err := m.Cursors.ParseCursor(of, b.Tenant, b.Principal, r.URL.Query().Get(query.CursorParameter))
	after, ok := cursor.Key()
	if err != nil || !ok {
		return nil, ErrBadRequest
	}
	offset := 0
	if after != "" {
		if offset, err = strconv.Atoi(after); err != nil || offset < 0 {
			return nil, ErrBadRequest
		}
	}
	d, err := tenant.DirectoryOf(ctx, q, m.Schema, b.Tenant)
	if errors.Is(err, tenant.ErrNoDirectory) {
		return nil, err
	}
	if err != nil {
		return nil, memberFailed(err, "the directory was not read")
	}
	items, count, total, err := read(d.ID, tenant.DirectoryFilter{Offset: offset, Limit: limit})
	if err != nil {
		return nil, memberFailed(err, "a list of the directory was not read")
	}
	next := ""
	if offset+count < total && count > 0 {
		if next, err = m.Cursors.CursorText(of, b.Tenant, b.Principal, query.KeyCursor(strconv.Itoa(offset+count))); err != nil {
			return nil, internalf("the cursor of a list of the directory was not made")
		}
	}
	switch items := items.(type) {
	case []directoryUserItem:
		return query.EncodePage(items, next)
	case []directoryGroupItem:
		return query.EncodePage(items, next)
	}
	return nil, internalf("a list of the directory has no items")
}

func (m *members) listDirectoryUsers(ctx context.Context, q tenant.Querier, r *http.Request, b Bound) ([]byte, error) {
	return m.directoryPage(ctx, q, r, b, m.Directory.users, func(directory string, f tenant.DirectoryFilter) (any, int, int, error) {
		users, total, err := tenant.DirectoryUsers(ctx, q, m.Schema, b.Tenant, directory, f)
		items := make([]directoryUserItem, len(users))
		for i, u := range users {
			kept, err := keptOf(u)
			if err != nil {
				return nil, 0, 0, err
			}
			items[i] = directoryUserItem{UserID: u.ID, UserName: u.UserName, Name: kept.DisplayName, State: "waiting", Account: m.accountOf(u.Person)}
			switch {
			case !u.Active:
				items[i].State = "off"
			case u.Person != "":
				items[i].State = "bound"
			}
		}
		return items, len(items), total, err
	})
}

func (m *members) listDirectoryGroups(ctx context.Context, q tenant.Querier, r *http.Request, b Bound) ([]byte, error) {
	return m.directoryPage(ctx, q, r, b, m.Directory.groups, func(directory string, f tenant.DirectoryFilter) (any, int, int, error) {
		groups, total, err := tenant.DirectoryGroups(ctx, q, m.Schema, b.Tenant, directory, f)
		items := make([]directoryGroupItem, len(groups))
		for i, g := range groups {
			items[i] = m.groupItem(g)
		}
		return items, len(items), total, err
	})
}
