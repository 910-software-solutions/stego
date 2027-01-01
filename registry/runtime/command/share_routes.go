package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/910-software-solutions/stego/registry/runtime/internal/staging"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds the routes of the shares of a service that declares tenancy.guests (ST-DECL-EN32): a member shares one
// row by an invitation, a person accepts, each share is listed and ended, and a person lists their own shares.

// The actions of the audit rows of the shares, and of the outcome rows of their lists.
const (
	ShareRowCommand      = "share-row"
	WithdrawShareCommand = "withdraw-share"
	AcceptShareCommand   = "accept-share"
	EndShareCommand      = "end-share"
	LeaveShareCommand    = "leave-share"
	ListSharesCommand    = "list-shares"
	MySharesCommand      = "my-shares"
)

// ShareResourceType is the resource type of an outcome row of the shares that names no row of an entity.
const ShareResourceType = "share"

// The fixed codes of the refusals of these routes: 409, and the invitation stays open.
const (
	// ErrorCodeShareExists is the acceptance by a person who holds the share already.
	ErrorCodeShareExists = "share.exists"
	// ErrorCodeShareLimit is the acceptance at the limit of the row, of the tenant or of the person.
	ErrorCodeShareLimit = "share.limit"
)

const (
	// SharePrefix starts the text of the secret of an invitation to a row.
	SharePrefix = "stgs_"
	// EntityField, IDField, AsField and PersonField are the members of the request bodies and of the query.
	EntityField = "entity"
	IDField     = "id"
	AsField     = "as"
	PersonField = "account"
	// sharesQuery is the name of the query of the cursor of the list of shares.
	sharesQuery = "stego-list-shares"
)

// ShareRoutesSpec is what the routes of the shares need.
type ShareRoutesSpec struct {
	// ResourceType and SubjectType are those of the tenant provisioning (TenantSpec).
	ResourceType, SubjectType string
	// Permission, on the tenant-qualified service-level resource, lists all shares of the tenant and ends each one.
	Permission string
	// Administrator, on the same resource, is the permission or the relation of an administrator of the tenant, who alone
	// says whether the tenant allows guests.
	Administrator string
	// Shares are the entities whose rows can be shared.
	Shares *SharesSpec
	// Limits are the limits of an acceptance, OpenInvitations the most open invitations to rows of a tenant, and Life the
	// life of one.
	Limits          tenant.ShareLimits
	OpenInvitations int
	Life            time.Duration
	// Recent is the demand of a recent sign-in, for an invitation and for the end of a share of another person.
	Recent *authn.RecentSignIn
	// Accounts makes the account of a person who comes in and has none (ST-SUP-RP33-LC02).
	Accounts *account.Accounts
	// Members is the reader of the members and the guests, which a change makes forget the person.
	Members *tenant.Members
	// Cursors seal the cursor of the list of shares.
	Cursors MemberCursors
	// Retention is how long the answer of a key stays.
	Retention time.Duration
}

// ShareRoutes are the handlers of the routes of the shares.
type ShareRoutes struct {
	Invite, Withdraw, Accept, List, End, Leave, Mine, GuestSharing, SetGuestSharing http.Handler
}

// shareRoutes is a checked ShareRoutesSpec with its runtime.
type shareRoutes struct {
	ShareRoutesSpec
	rt     *Runtime
	cursor *query.Query
}

// ServeShares gives the handlers of the routes of the shares. The tenant check of the service serves each but Accept and
// Mine behind it.
func ServeShares(rt *Runtime, spec ShareRoutesSpec) (*ShareRoutes, error) {
	switch {
	case rt == nil || rt.cfg.DB == nil:
		return nil, errors.New("command: the routes of the shares need the command runtime")
	case spec.ResourceType == "" || spec.SubjectType == "" || spec.SubjectType == authz.GuestType || spec.Permission == "" || spec.Administrator == "" || spec.Shares == nil:
		return nil, errors.New("command: the routes of the shares need the resource type, the subject type, the permission of the guests, the one of an administrator and the shared entities")
	case spec.Members == nil || spec.Accounts == nil || spec.Cursors == nil || spec.Recent == nil:
		return nil, errors.New("command: the routes of the shares need the list of members, the accounts, the cursors and the demand of a recent sign-in")
	case spec.Life < tenant.MinInvitationLife || spec.Life > tenant.MaxInvitationLife || spec.OpenInvitations < 1 || spec.OpenInvitations > tenant.MaxOpenInvitations:
		return nil, errors.New("command: a limit of the invitations to rows is out of its range")
	}
	if err := errors.Join(spec.Shares.check(), spec.Limits.Check()); err != nil {
		return nil, err
	}
	s := &shareRoutes{ShareRoutesSpec: spec, rt: rt}
	for id, entity := range spec.Shares.Entities {
		if entity.LockRow == "" {
			return nil, fmt.Errorf("command: the shared entity %s needs the statement that locks a row", id)
		}
		for relation, permission := range entity.GivenBy {
			if permission == "" || !slices.Contains(entity.Relations, relation) {
				return nil, fmt.Errorf("command: the share %s of the entity %s needs its permission and must be one of its relations", relation, id)
			}
		}
	}
	var err error
	if s.cursor, err = query.NewQuery(sharesQuery); err != nil {
		return nil, err
	}
	return &ShareRoutes{Invite: s.changes(s.invite), Withdraw: s.changes(s.withdraw), Accept: http.HandlerFunc(s.accept), List: http.HandlerFunc(s.list),
		End: s.changes(s.end), Leave: s.changes(s.leave), Mine: http.HandlerFunc(s.mine),
		GuestSharing: http.HandlerFunc(s.guestSharing), SetGuestSharing: s.changes(s.setGuestSharing)}, nil
}

// shareItem is one share in a request and in an answer: the permanent ID of the
// entity, which a new name of it does not change, the ID of the row and the relation.
type shareItem struct {
	Entity string `json:"entity"`
	ID     string `json:"id"`
	As     string `json:"as"`
}

// row gives the shared row of an item of a request, or the field that is not good.
func (s *shareRoutes) row(item shareItem) (tenant.SharedRow, string) {
	entity, ok := s.Shares.Entities[item.Entity]
	if !ok {
		return tenant.SharedRow{}, EntityField
	}
	if id, err := uuid.Parse(item.ID); err != nil || id.String() != item.ID {
		return tenant.SharedRow{}, IDField
	}
	if !slices.Contains(entity.Relations, item.As) {
		return tenant.SharedRow{}, AsField
	}
	return tenant.SharedRow{Entity: item.Entity, Row: item.ID, Relation: item.As}, ""
}

// item gives a shared row as an answer has it, and false for an entity that the service no longer has.
func (s *shareRoutes) item(row tenant.SharedRow) (shareItem, bool) {
	_, ok := s.Shares.Entities[row.Entity]
	return shareItem{Entity: row.Entity, ID: row.Row, As: row.Relation}, ok
}

// account gives the account of a person of the list of shares.
func (s *shareRoutes) account(person string) string {
	return strings.TrimPrefix(person, s.SubjectType+":")
}

// person gives the person of the caller as the list of shares names them, also when they are a guest here.
func (s *shareRoutes) person(p authz.Principal) string {
	return s.SubjectType + ":" + p.Subject().ID
}

// shareChange is one change of the shares, as its route reads it from the request.
type shareChange struct {
	command string
	// row is the row whose shares change, or the zero value for a change of the whole tenant, which has a resource of its
	// own: resourceType and resource.
	row                    tenant.SharedRow
	resourceType, resource string
	recent                 bool
	// find, when it is not nil, sets row from the database before the decision.
	find func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error
	// own tells that the change ends only what is the caller's own, so nothing is decided and a guest may do it; byGuests
	// that the permission of the guests allows it too. byAdministrator tells that only an administrator of the tenant may.
	own, byGuests, byAdministrator bool
	// write writes the change under the locks of the members.
	write func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (shareWrite, error)
	// finish, when it is not nil, makes the first answer, which is not stored, from the stored one.
	finish func(stored []byte) ([]byte, error)
}

// shareWrite is what a change wrote: the states of its audit row, the person whose share ended, when there is one, and
// the status and the body of the answer. unchanged tells that it found what it was to write, so it has no audit row, and
// forgetAll that it changes which tenants a guest comes to.
type shareWrite struct {
	before, after        map[string]any
	unchanged, forgetAll bool
	ended                string
	member               bool
	status               int
	answer               any
}

// changes serves a change of the shares of the tenant of the request. It requires an Idempotency-Key and decides at the
// floor before it takes a lock.
func (s *shareRoutes) changes(route func(r *http.Request, body []byte, b Bound) (*shareChange, string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			s.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := BindIdentity(r.Context(), s.SubjectType)
		if err != nil {
			s.rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		identity, _ := authn.FromContext(r.Context())
		key, err := idempotency.KeyFrom(r.Header, true)
		if err != nil {
			s.rt.writeProblem(w, http.StatusBadRequest, s.rt.problemType(idempotency.Problem(err)), "")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody))
		if err != nil {
			s.rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		change, field, err := route(r, body, b)
		switch {
		case field != "":
			s.rt.writeFieldProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid, field)
			return
		case errors.Is(err, ErrDenied):
			s.rt.writeProblem(w, http.StatusNotFound, "", ErrorCodeDenied)
			return
		case err != nil:
			s.rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		fingerprint, err := idempotency.Fingerprint(r.Method, r.URL.Path, body)
		if err != nil {
			s.rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, Key: key, Fingerprint: fingerprint, RequestID: NewID(),
			ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(), Retention: s.Retention}
		err = s.decide(r.Context(), change, req)
		if err == nil && change.recent && !s.Recent.Holds(identity) {
			s.Recent.Refuse(w, r, identity)
			return
		}
		var result Result
		var made tenantRevocation
		if err == nil {
			result, made, err = s.write(r.Context(), change, req)
		}
		if err != nil {
			s.refuse(w, r, req, change, err)
			return
		}
		s.rt.answerChange(w, r, result, made)
	})
}

// refuse writes the outcome row and the answer of a failed request, which was to do change.
func (s *shareRoutes) refuse(w http.ResponseWriter, r *http.Request, req Request, change *shareChange, err error) {
	resourceType := ShareResourceType
	if change.resourceType != "" {
		resourceType, req.Resource = change.resourceType, change.resource
	} else if entity, ok := s.Shares.Entities[change.row.Entity]; ok {
		resourceType, req.Resource = entity.ResourceType, change.row.Row
	}
	o := memberOutcome(err)
	_ = s.rt.RecordFailure(r.Context(), req, change.command, resourceType, o)
	s.rt.writeProblem(w, o.Status, "", o.AnswerCode())
}

// inRead runs read in a read-only transaction of t.
func (s *shareRoutes) inRead(ctx context.Context, t tenant.Tenant, read func(ctx context.Context, tx *sql.Tx) error) error {
	tx, err := tenant.Begin(ctx, s.rt.cfg.DB, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return memberFailed(err, "the transaction of the shares did not begin")
	}
	defer func() { _ = tx.Rollback() }()
	return read(ctx, tx)
}

// decide decides change in a read-only transaction that holds no lock (ST-SUP-RP06-LC09).
func (s *shareRoutes) decide(ctx context.Context, change *shareChange, req Request) error {
	if change.own {
		return nil
	}
	return s.inRead(ctx, req.Tenant, func(ctx context.Context, tx *sql.Tx) error {
		if change.find != nil {
			if err := change.find(ctx, sqlQuerier{tx}, req.Tenant); err != nil {
				return err
			}
		}
		if change.byAdministrator {
			if req.Principal.IsGuest() {
				return ErrDenied
			}
			if ok, err := s.holds(ctx, tx, req.Tenant, req.Principal, s.Administrator, s.ResourceType, s.rt.cfg.Service); err != nil || ok {
				return err
			}
			return ErrDenied
		}
		var gives []string
		if permission := s.Shares.Entities[change.row.Entity].GivenBy[change.row.Relation]; permission != "" {
			gives = []string{permission}
		}
		return s.allow(ctx, tx, req.Tenant, req.Principal, change.row, gives, change.byGuests)
	})
}

// allow decides whether p holds one of gives on row, or, when byGuests is set, the permission of the guests in t. Neither
// is ErrDenied, and so is each guest: a guest gives, lists and ends no share of another person, whatever the schema says.
func (s *shareRoutes) allow(ctx context.Context, tx *sql.Tx, t tenant.Tenant, p authz.Principal, row tenant.SharedRow, gives []string, byGuests bool) error {
	if p.IsGuest() {
		return ErrDenied
	}
	for _, permission := range gives {
		if ok, err := s.holds(ctx, tx, t, p, permission, s.Shares.Entities[row.Entity].ResourceType, row.Row); err != nil || ok {
			return err
		}
	}
	if byGuests {
		if ok, err := s.holds(ctx, tx, t, p, s.Permission, s.ResourceType, s.rt.cfg.Service); err != nil || ok {
			return err
		}
	}
	return ErrDenied
}

// holds decides whether p holds permission on the resource id of resourceType in t.
func (s *shareRoutes) holds(ctx context.Context, tx *sql.Tx, t tenant.Tenant, p authz.Principal, permission, resourceType, id string) (bool, error) {
	handle, err := s.rt.cfg.Authz.Bind(tx, t, p, nil)
	if err != nil {
		return false, internalf("the authorization handle was not bound")
	}
	resource, err := authz.NewResource(t, resourceType, id)
	if err != nil {
		return false, internalf("the resource of a share was not built")
	}
	decision, err := handle.Evaluate(ctx, permission, resource, authz.Token{}, nil)
	logTenantDecision(ctx, tenantLogKey{service: s.rt.cfg.Service, step: "decide_shares", permission: permission}, err)
	switch {
	case authz.Transient(err):
		return false, ErrUndecided
	case err != nil:
		return false, internalf("a permission of the shares was not decided")
	}
	return decision.Allowed, nil
}

// write runs change in the transaction of tenant.ChangeMembers: the idempotency wrapper, the change, the tuple of a share
// that ended and the one audit row, all or nothing.
func (s *shareRoutes) write(ctx context.Context, change *shareChange, req Request) (Result, tenantRevocation, error) {
	var result Result
	var made tenantRevocation
	var ended string
	hooked, all := false, false
	keyRequest := s.rt.keyed(idempotency.Request{Tenant: req.Tenant.ID(), Principal: req.Principal.Subject().String(), Key: req.Key, Fingerprint: req.Fingerprint, Retention: req.Retention})
	err := tenant.ChangeMembers(ctx, s.rt.cfg.DB, s.Shares.Schema, req.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the change of the shares has no transaction of the tenant runtime")
		}
		wrapped, err := idempotency.Wrap(ctx, hookTx{q: q}, keyRequest, func(ctx context.Context) (idempotency.Response, error) {
			written, err := change.write(ctx, q, t)
			if err != nil {
				return idempotency.Response{}, err
			}
			all = written.forgetAll
			if ended = written.ended; ended != "" {
				if made, err = s.relate(ctx, tx, t, req.Principal, change.row, ended, !written.member, authz.OperationDelete); err != nil {
					return idempotency.Response{}, err
				}
				if !written.member {
					if err := s.closeAnswers(ctx, tx, t, ended); err != nil {
						return idempotency.Response{}, err
					}
				}
			}
			if !written.unchanged {
				if err := s.record(ctx, tx, req, t, change, written.before, written.after); err != nil {
					return idempotency.Response{}, err
				}
			}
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
	if hooked && ended != "" {
		s.Members.Forget(ended) // Also when the outcome of the COMMIT is not known.
	}
	if hooked && all {
		s.Members.ForgetAll()
	}
	switch {
	case err == nil:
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

// closeAnswers closes each stored answer of the guest person in t, so a request that they send again after the end of a
// share gives nothing of the row, also while they have another share (ST-SUP-RP07-LC14).
func (s *shareRoutes) closeAnswers(ctx context.Context, tx *sql.Tx, t tenant.Tenant, person string) error {
	_, account, _ := strings.Cut(person, ":")
	erasure := idempotency.Erasure{Tenant: t.ID(), Guests: []string{authz.GuestType + ":" + account}, Answer: s.rt.erasedAnswer()}
	if s.rt.cfg.Ring != nil {
		erasure.Sealer = answerSealer{ring: s.rt.cfg.Ring}
	}
	if err := idempotency.LockErasures(ctx, tx, t.ID(), "", true); err != nil {
		return err
	}
	_, err := idempotency.CloseAnswers(ctx, tx, erasure)
	return err
}

// relate stages the write of the tuple of the share of person on row, by the principal by.
func (s *shareRoutes) relate(ctx context.Context, tx *sql.Tx, t tenant.Tenant, by authz.Principal, row tenant.SharedRow, person string, guest bool, operation authz.Operation) (tenantRevocation, error) {
	tuple, ok, err := s.Shares.tuple(t, row, person, guest)
	if err != nil || !ok {
		return tenantRevocation{}, err
	}
	handle, err := s.rt.cfg.Authz.BindShares(staging.NewStaging(), tx, t, by, s.Shares.relations())
	if err != nil {
		return tenantRevocation{}, fmt.Errorf("command: the authorization handle of a share was not bound: %w", err)
	}
	revocation, err := handle.WriteAll(ctx, []authz.TupleWrite{{Operation: operation, Tuple: tuple}})
	if err != nil {
		return tenantRevocation{}, fmt.Errorf("command: the tuple of a share was not staged: %w", err)
	}
	return tenantRevocation{tenant: t, principal: by, revocation: revocation, made: true}, nil
}

// record writes the one audit row of a change, with the row, or for a change of the tenant the resource that it names, as
// its resource. Its states hold the permanent ID
// of the entity, the relation, the subject of the person, an ID and a time, and no secret, digest or name.
func (s *shareRoutes) record(ctx context.Context, tx *sql.Tx, req Request, t tenant.Tenant, change *shareChange, before, after map[string]any) error {
	cfg := s.rt.cfg
	resourceType, resource := s.Shares.Entities[change.row.Entity].ResourceType, change.row.Row
	if change.resourceType != "" {
		resourceType, resource = change.resourceType, change.resource
	}
	e := audit.Event{
		TenantID: t.ID(), ActorID: req.Principal.Subject().String(), ActorKind: actorKind(req.Principal),
		ActorIP: audit.Untrusted(req.ActorIP), UserAgent: audit.Untrusted(req.UserAgent),
		Action: change.command, Operation: change.command, ResourceType: resourceType, ResourceID: resource,
		Outcome: audit.OutcomeOK, RequestID: req.RequestID, IdempotencyKey: req.Key,
		Service: cfg.Service, ServiceVersion: cfg.ServiceVersion, DeclarationVersion: cfg.DeclarationVersion,
	}
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		e.TraceID, e.SpanID = span.TraceID().String(), span.SpanID().String()
	}
	if err := e.SetStates(cfg.AuditSettings, audit.Fields{"entity": audit.Plain, "relation": audit.Plain, "person": audit.Plain, "invitation_id": audit.Plain, "expires_at": audit.Plain,
		"allowed": audit.Plain, "guests": audit.Plain}, before, after); err != nil {
		return err
	}
	_, err := cfg.Audit.Record(ctx, tx, t, []audit.Event{e})
	return err
}

// shareState is the audit state of a share on row with the values of more.
func shareState(row tenant.SharedRow, more map[string]any) map[string]any {
	state := map[string]any{"entity": row.Entity, "relation": row.Relation}
	maps.Copy(state, more)
	return state
}

// lockRow locks row against its delete, and gives gone when it is not there or in the trash. A row in the archive gets no
// new share, as it gets no new relationship: ErrArchived (ST-SUP-RP10-LC73).
func (s *shareRoutes) lockRow(ctx context.Context, q tenant.Querier, t tenant.Tenant, row tenant.SharedRow, gone error) error {
	var there int
	entity := s.Shares.Entities[row.Entity]
	err := q.QueryRowContext(ctx, entity.LockRow, t.ID(), row.Row).Scan(&there)
	if errors.Is(err, sql.ErrNoRows) {
		return gone
	}
	if err != nil || entity.Marks == "" {
		return err
	}
	rows, err := q.QueryContext(ctx, entity.Marks, t.ID(), []string{row.Row})
	if err != nil {
		return err
	}
	walk, err := scanMarks(rows)
	if err != nil {
		return err
	}
	switch marks, there := walk.of(row.Row); {
	case !there, marks.InTrash():
		return gone
	case marks.InArchive():
		return ErrArchived
	}
	return nil
}

// shareInvitationItem is one invitation to a row in an answer.
type shareInvitationItem struct {
	InvitationID string     `json:"invitation_id"`
	Share        shareItem  `json:"share"`
	Inviter      string     `json:"inviter,omitempty"`
	MadeAt       *time.Time `json:"made_at,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
}

// invite makes an invitation to one row, decided on the permission that gives its relation, on that row. The secret is in
// the first answer only.
func (s *shareRoutes) invite(_ *http.Request, body []byte, b Bound) (*shareChange, string, error) {
	var asked shareItem
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	row, field := s.row(asked)
	if field == "" && s.Shares.Entities[row.Entity].GivenBy[row.Relation] == "" {
		field = AsField
	}
	if field != "" {
		return nil, field, nil
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", err
	}
	random := make([]byte, invitationSecretSize)
	if _, err := rand.Read(random); err != nil {
		return nil, "", err
	}
	secret := SharePrefix + base64.RawURLEncoding.EncodeToString(random)
	type answer struct {
		shareInvitationItem
		Secret      string `json:"secret,omitempty"`
		SecretShown bool   `json:"secret_shown"`
	}
	change := &shareChange{command: ShareRowCommand, row: row, recent: true}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (shareWrite, error) {
		if err := s.lockRow(ctx, q, t, row, ErrDenied); err != nil {
			return shareWrite{}, err
		}
		ends, err := tenant.InviteToRow(ctx, q, s.Shares.Schema, t, tenant.RowInvitation{SharedRow: row, ID: id.String(), Digest: sha256.Sum256([]byte(secret)),
			Inviter: b.Principal.Subject().String(), Life: s.Life, MaxOpen: s.OpenInvitations})
		if err != nil {
			return shareWrite{}, err
		}
		return shareWrite{after: shareState(row, map[string]any{"invitation_id": id.String(), "expires_at": ends.UTC().Format(time.RFC3339)}), status: http.StatusCreated,
			answer: answer{shareInvitationItem: shareInvitationItem{InvitationID: id.String(), Share: asked, ExpiresAt: ends.UTC()}}}, nil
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

// withdraw ends an open invitation to a row. It takes power away only, so it needs no recent sign-in.
func (s *shareRoutes) withdraw(r *http.Request, body []byte, _ Bound) (*shareChange, string, error) {
	if len(bytes.TrimSpace(body)) > 0 && !emptyObject(body) {
		return nil, "", ErrBadRequest
	}
	parsed, err := uuid.Parse(r.PathValue(InvitationPathValue))
	if err != nil {
		return nil, "", ErrDenied // No invitation has this ID.
	}
	id := parsed.String()
	change := &shareChange{command: WithdrawShareCommand, byGuests: true}
	change.find = func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		open, err := tenant.OpenInvitationsTo(ctx, q, s.Shares.Schema, t, "", "", id)
		switch {
		case err != nil:
			return memberFailed(err, "the invitation to a row was not read")
		case len(open) == 0:
			return ErrDenied
		}
		change.row = open[0].SharedRow
		return nil
	}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (shareWrite, error) {
		err := tenant.WithdrawToRow(ctx, q, s.Shares.Schema, t, id)
		if errors.Is(err, tenant.ErrNoInvitation) {
			err = ErrDenied
		}
		return shareWrite{before: shareState(change.row, map[string]any{"invitation_id": id}), status: http.StatusOK, answer: map[string]string{"invitation_id": id}}, err
	}
	return change, "", nil
}

// end ends the share of a person on a row, decided on the permission that gives its relation, on that row, or on the
// permission of the guests. It needs no row, so what is left of a row that is gone can be ended.
func (s *shareRoutes) end(_ *http.Request, body []byte, _ Bound) (*shareChange, string, error) {
	var asked struct {
		shareItem
		Account string `json:"account"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	row, field := s.row(asked.shareItem)
	if field == "" && !authn.ValidAccount(asked.Account) {
		field = PersonField
	}
	if field != "" {
		return nil, field, nil
	}
	return s.ending(EndShareCommand, row, s.SubjectType+":"+asked.Account, true), "", nil
}

// leave ends a share of the caller.
func (s *shareRoutes) leave(_ *http.Request, body []byte, b Bound) (*shareChange, string, error) {
	var asked shareItem
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	row, field := s.row(asked)
	if field != "" {
		return nil, field, nil
	}
	change := s.ending(LeaveShareCommand, row, s.person(b.Principal), false)
	change.own = true
	return change, "", nil
}

// ending is the end of the share of person on row.
func (s *shareRoutes) ending(command string, row tenant.SharedRow, person string, recent bool) *shareChange {
	return &shareChange{command: command, row: row, recent: recent, byGuests: true, write: func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (shareWrite, error) {
		member, err := tenant.EndShare(ctx, q, s.Shares.Schema, t, person, row)
		if err != nil {
			return shareWrite{}, err
		}
		item, _ := s.item(row)
		return shareWrite{before: shareState(row, map[string]any{"person": person}), ended: person, member: member, status: http.StatusOK,
			answer: shareAnswer{TenantID: t.ID(), Share: item}}, nil
	}}
}

// shareAnswer is the answer of an acceptance and of an end.
type shareAnswer struct {
	TenantID string    `json:"tenant_id"`
	Share    shareItem `json:"share"`
}

// accept gives the caller the share of the invitation whose secret the body holds. The tenant check exempts it. It takes
// no key: the same person with the same secret gets the same answer. Each secret that gives the caller nothing gets one
// answer and one counted log line, with no person and no tenant.
func (s *shareRoutes) accept(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	b, err := BindCaller(r.Context(), s.SubjectType)
	if err != nil {
		s.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	var asked struct {
		Secret string `json:"secret"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody))
	if err != nil || decodeMembers(body, &asked) != nil {
		s.rt.writeProblem(w, http.StatusBadRequest, "", "")
		return
	}
	req := Request{Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	identity, _ := authn.FromContext(r.Context())
	result, made, err := s.redeem(r.Context(), req, identity, asked.Secret)
	if err != nil {
		o := memberOutcome(err)
		s.rt.unlistedOutcome(r.Context(), AcceptShareCommand, o, Bound{})
		s.rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	s.rt.answerChange(w, r, result, made)
}

// redeem finds the invitation of secret, decides that the person who made it may still give the share, and writes the
// share in one transaction: the account of the caller, which it makes when their sign-in has none, the lock of the row,
// the share, its tuple and one audit row, all or nothing.
func (s *shareRoutes) redeem(ctx context.Context, req Request, caller authn.Identity, secret string) (Result, tenantRevocation, error) {
	none := func(err error) (Result, tenantRevocation, error) { return Result{}, tenantRevocation{}, err }
	if !secretOf(SharePrefix, secret) {
		return none(tenant.ErrNoInvitation)
	}
	invited, err := tenant.InvitedTo(ctx, s.rt.cfg.DB, tenant.GivenSecret{Schema: s.Shares.Schema, Digest: sha256.Sum256([]byte(secret))}, req.Principal)
	switch {
	case errors.Is(err, tenant.ErrNoInvitation):
		return none(tenant.ErrNoInvitation)
	case err != nil:
		return none(memberFailed(err, "the invitation to a row was not read"))
	}
	entity := s.Shares.Entities[invited.Entity]
	if entity.GivenBy[invited.Relation] == "" {
		return none(tenant.ErrNoInvitation) // This release gives the share no more.
	}
	giver, err := authz.StagingPrincipal(staging.NewStaging(), invited.Inviter)
	if err != nil {
		return none(internalf("the person who made the invitation was not read"))
	}
	err = s.inRead(ctx, invited.Tenant, func(ctx context.Context, tx *sql.Tx) error {
		return s.allow(ctx, tx, invited.Tenant, giver, invited.SharedRow, []string{entity.GivenBy[invited.Relation]}, false)
	})
	switch {
	case errors.Is(err, ErrDenied):
		return none(tenant.ErrNoInvitation)
	case err != nil:
		return none(err)
	}
	var result Result
	var made tenantRevocation
	var person string
	hooked := false
	err = tenant.ChangeMembers(ctx, s.rt.cfg.DB, s.Shares.Schema, invited.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the acceptance of a share has no transaction of the tenant runtime")
		}
		identity, err := s.Accounts.EnsureIdentity(ctx, q, caller)
		if err != nil {
			return err
		}
		principal, err := authz.Person(s.SubjectType, identity)
		if err != nil {
			return err
		}
		person = principal.Subject().String()
		if err := s.lockRow(ctx, q, t, invited.SharedRow, tenant.ErrNoInvitation); err != nil {
			return err
		}
		signIn, _ := identity.SignIn()
		member, again, err := tenant.AcceptToRow(ctx, q, s.Shares.Schema, t, invited.ID, tenant.Newcomer{Principal: principal, SignIn: signIn, Digest: signInDigest(identity)}, s.Limits)
		if err != nil {
			return err
		}
		if !again {
			if req.Principal = principal; !member {
				if req.Principal, err = authz.Guest(identity); err != nil {
					return err
				}
			}
			if made, err = s.relate(ctx, tx, t, req.Principal, invited.SharedRow, person, !member, authz.OperationTouch); err != nil {
				return err
			}
			if err := s.record(ctx, tx, req, t, &shareChange{command: AcceptShareCommand, row: invited.SharedRow}, nil, shareState(invited.SharedRow, map[string]any{"person": person, "invitation_id": invited.ID})); err != nil {
				return err
			}
		}
		item, _ := s.item(invited.SharedRow)
		result.Response, err = memberAnswer(http.StatusOK, shareAnswer{TenantID: t.ID(), Share: item}, made.made)
		hooked = err == nil
		return err
	}})
	if hooked {
		s.Members.Forget(person) // Also when the outcome of the COMMIT is not known.
	}
	if errors.Is(err, tenant.ErrNotProvisioned) {
		return none(tenant.ErrNoInvitation) // The tenant was retired since the read.
	}
	if err != nil {
		return none(memberChangeError(err, hooked))
	}
	return result, made, nil
}

// sharedWith is one share of the list of shares: the account of the person, and whether they are a guest here.
type sharedWith struct {
	Share        shareItem `json:"share"`
	Account      string    `json:"account"`
	Guest        bool      `json:"guest"`
	InvitationID string    `json:"invitation_id"`
	SharedAt     time.Time `json:"shared_at"`
}

// list gives a page of the shares of the tenant of the request. With entity and id it gives those of one row, decided on
// a permission that gives one of its shares or on the permission of the guests, and with its first page the open
// invitations to it. With neither it gives all of the tenant, decided on the permission of the guests.
func (s *shareRoutes) list(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.reading(w, r) {
		return
	}
	b, err := BindIdentity(r.Context(), s.SubjectType)
	if err != nil {
		s.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	values := r.URL.Query()
	var row tenant.SharedRow
	var gives []string
	if values.Has(EntityField) || values.Has(IDField) {
		entity, ok := s.Shares.Entities[values.Get(EntityField)]
		id, err := uuid.Parse(values.Get(IDField))
		if !ok || err != nil {
			s.rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
			return
		}
		row = tenant.SharedRow{Entity: values.Get(EntityField), Row: id.String()}
		gives = slices.Compact(slices.Sorted(maps.Values(entity.GivenBy)))
	}
	req := Request{Tenant: b.Tenant, Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(), Resource: b.Tenant.ID()}
	var body []byte
	err = s.inRead(r.Context(), b.Tenant, func(ctx context.Context, tx *sql.Tx) (err error) {
		if err := s.allow(ctx, tx, b.Tenant, b.Principal, row, gives, true); err != nil {
			return err
		}
		body, err = s.page(ctx, sqlQuerier{tx}, r, b, row)
		return err
	})
	if errors.Is(err, ErrBadRequest) {
		s.rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
		return
	}
	if err != nil {
		s.refuse(w, r, req, &shareChange{command: ListSharesCommand, row: row}, err)
		return
	}
	writeShares(w, body)
}

// page reads one page of the shares of row, or of the tenant.
func (s *shareRoutes) page(ctx context.Context, q tenant.Querier, r *http.Request, b Bound, row tenant.SharedRow) ([]byte, error) {
	limit, err := shareLimit(r)
	if err != nil {
		return nil, err
	}
	cursor, err := s.Cursors.ParseCursor(s.cursor, b.Tenant, b.Principal, r.URL.Query().Get(query.CursorParameter))
	text, ok := cursor.Key()
	if err != nil || !ok {
		return nil, ErrBadRequest
	}
	var after tenant.ShareRow
	if text != "" {
		var key [4]string
		if err := json.Unmarshal([]byte(text), &key); err != nil {
			return nil, ErrBadRequest
		}
		after = tenant.ShareRow{SharedRow: tenant.SharedRow{Entity: key[0], Row: key[1], Relation: key[3]}, Person: key[2]}
	}
	rows, more, err := tenant.SharesIn(ctx, q, s.Shares.Schema, b.Tenant, tenant.ShareFilter{Entity: row.Entity, Row: row.Row}, after, limit)
	if err != nil {
		return nil, memberFailed(err, "the shares were not read")
	}
	answer := struct {
		Items       []sharedWith          `json:"items"`
		Invitations []shareInvitationItem `json:"invitations,omitempty"`
		NextCursor  string                `json:"next_cursor,omitempty"`
	}{Items: []sharedWith{}}
	for _, share := range rows {
		if item, ok := s.item(share.SharedRow); ok {
			answer.Items = append(answer.Items, sharedWith{Share: item, Account: s.account(share.Person), Guest: !share.Member, InvitationID: share.Invitation, SharedAt: share.SharedAt.UTC()})
		}
	}
	if text == "" {
		open, err := tenant.OpenInvitationsTo(ctx, q, s.Shares.Schema, b.Tenant, row.Entity, row.Row, "")
		if err != nil {
			return nil, memberFailed(err, "the open invitations to rows were not read")
		}
		for _, i := range open {
			if item, ok := s.item(i.SharedRow); ok {
				made := i.MadeAt.UTC()
				answer.Invitations = append(answer.Invitations, shareInvitationItem{InvitationID: i.ID, Share: item, Inviter: s.account(i.Inviter), MadeAt: &made, ExpiresAt: i.EndsAt.UTC()})
			}
		}
	}
	if more {
		last := rows[len(rows)-1]
		key, err := json.Marshal([4]string{last.Entity, last.Row, last.Person, last.Relation})
		if err == nil {
			answer.NextCursor, err = s.Cursors.CursorText(s.cursor, b.Tenant, b.Principal, query.KeyCursor(string(key)))
		}
		if err != nil {
			return nil, internalf("the cursor of the shares was not made")
		}
	}
	return json.Marshal(answer)
}

// shareLimit gives the size of the page that r asks for.
func shareLimit(r *http.Request) (int, error) {
	limit, err := query.Limit(r)
	if err != nil || limit > tenant.MaxSharePage {
		return 0, ErrBadRequest
	}
	if limit == 0 {
		limit = DefaultTenantPage
	}
	return limit, nil
}

// reading answers a method that is no read.
func (s *shareRoutes) reading(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	s.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
	return false
}

func writeShares(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// ownShare is one share of the caller.
type ownShare struct {
	TenantID string    `json:"tenant_id"`
	Share    shareItem `json:"share"`
	SharedAt time.Time `json:"shared_at"`
}

// mine gives a page of the shares of the caller in each active tenant, with no name of a tenant or a row. The tenant check
// exempts it, and no decision is needed, because the answer holds what is the caller's own only. Its cursor is the key of
// the last share: the person comes from the verified sign-in, so another cursor gives only another part of their own.
func (s *shareRoutes) mine(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.reading(w, r) {
		return
	}
	b, err := BindCaller(r.Context(), s.SubjectType)
	if err != nil {
		s.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	limit, err := shareLimit(r)
	var after tenant.OwnShare
	if text := r.URL.Query().Get(query.CursorParameter); err == nil && text != "" {
		var key [4]string
		var decoded []byte
		if decoded, err = base64.RawURLEncoding.Strict().DecodeString(text); err == nil {
			err = json.Unmarshal(decoded, &key)
		}
		if after = (tenant.OwnShare{TenantID: key[0], SharedRow: tenant.SharedRow{Entity: key[1], Row: key[2], Relation: key[3]}}); after.TenantID == "" {
			err = ErrBadRequest
		}
	}
	if err != nil {
		s.rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
		return
	}
	answer := struct {
		Items      []ownShare `json:"items"`
		NextCursor string     `json:"next_cursor,omitempty"`
	}{Items: []ownShare{}}
	if !b.NoAccount {
		rows, more, err := tenant.SharesOf(r.Context(), s.rt.cfg.DB, s.Shares.Schema, b.Principal, after, limit)
		if err != nil {
			o := memberOutcome(memberFailed(err, "the shares of the caller were not read"))
			s.rt.unlistedOutcome(r.Context(), MySharesCommand, o, Bound{})
			s.rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		for _, row := range rows {
			if item, ok := s.item(row.SharedRow); ok {
				answer.Items = append(answer.Items, ownShare{TenantID: row.TenantID, Share: item, SharedAt: row.SharedAt.UTC()})
			}
		}
		if more {
			last := rows[len(rows)-1]
			key, _ := json.Marshal([4]string{last.TenantID, last.Entity, last.Row, last.Relation})
			answer.NextCursor = base64.RawURLEncoding.EncodeToString(key)
		}
	}
	body, err := json.Marshal(answer)
	if err != nil {
		s.rt.writeProblem(w, http.StatusInternalServerError, "", "")
		return
	}
	writeShares(w, body)
}
