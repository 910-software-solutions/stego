package authz

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/910-software-solutions/stego/registry/runtime/internal/authzclock"
	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/internal/staging"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Clock is the interface of a clock of the revocation retention.
//
// Deprecated: Config.Clock is no longer a way to set the clock, and New refuses a configuration that sets it. The
// type stays so the API of the module stays compatible (ST-STD-RUNTIME-R03); the tests of the runtime module set
// the clocks through an internal package (review of PR #387, L1).
type Clock interface {
	Now() time.Time
}

// WaitClock is the interface of a clock of the waits of WaitFor (ST-SUP-RP06-LC24).
//
// Deprecated: as Clock, for Config.WaitClock.
type WaitClock interface {
	// WithTimeout gives a context that ends d after it is made, or when parent ends.
	WithTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc)
	// After gives a channel that receives the time when d has passed.
	After(d time.Duration) <-chan time.Time
}

// systemClock is the clock of the revocation retention of a runtime: the real clock.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// systemWaitClock is the clock of the waits of WaitFor of a runtime: the bound of a wait and the time between two
// reads (ST-SUP-RP06-LC24) run on context.WithTimeout and a timer of the real clock.
type systemWaitClock struct{}

func (systemWaitClock) WithTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, d)
}

func (systemWaitClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// MinRetention is the shortest retention of a revocation record (ST-SUP-RP06-LC18); it is also the default.
const MinRetention = 30 * 24 * time.Hour

// Config is what the authorization runtime of a service needs.
type Config struct {
	// Provider is the decision provider, such as the SpiceDB provider. The handle never exposes it.
	Provider Decision
	// Floor gives the revocation floor to Port, for a caller with no transaction of its own. Nil is the TableFloor
	// of DB and Schema, so Port never checks below the floor. A handle reads the floor through its own transaction.
	Floor Floor
	// DB is the database of the revocation records, which Status reads in a transaction of its own.
	DB *sql.DB
	// Schema is the schema of the tables that Migration creates.
	Schema string
	// Outbox is the outbox queue of the service, as the runtime role, in which the handle enqueues the relay's
	// tuple writes.
	Outbox *outbox.Queue
	// Poll is the time between two reads of Wait, and the first time between two reads of WaitFor, which doubles
	// after each read up to MaxPoll (ST-SUP-RP06-LC24). Zero is 50 milliseconds.
	Poll time.Duration
	// Retention is how long Status answers for a revocation; after it, Status answers expired. Zero is
	// MinRetention, and a shorter one is refused.
	Retention time.Duration
	// WaitCap is the longest wait of WaitFor (ST-SUP-RP06-LC24). Zero is DefaultWaitCap.
	WaitCap time.Duration
	// Waiters is the most calls of WaitFor that wait at one time; a call over it reads the status once and does not
	// wait (ST-SUP-RP06-LC24). Zero is DefaultWaiters.
	Waiters int
	// TenantWaiters is the most calls of WaitFor of one tenant that wait at one time, inside Waiters, so the waits
	// of one tenant cannot use up the waiter limit of all (ST-SUP-RP06-LC24). Zero is DefaultTenantWaiters.
	TenantWaiters int
	// DecisionTimeout is the time limit of each call of the decision provider; a call past it is answered 503 with
	// Retry-After, or Unavailable over gRPC (walkthrough 10, B5). Zero is DefaultDecisionTimeout.
	DecisionTimeout time.Duration
	// PrincipalWaiters is the most calls of WaitFor of one principal that wait at one time, over all its tenants and inside
	// TenantWaiters, so one principal cannot use up the waiter limit of its tenant (review of PR #428, L2), nor that of
	// the replica with many tenants. Zero is DefaultPrincipalWaiters.
	PrincipalWaiters int
	// Meter gives the metric of the search results that a handle drops because they name another tenant
	// (ST-SUP-RP06-LC22). Nil records no metric; DroppedResults counts them still.
	Meter metric.MeterProvider
	// Clock must be nil: New refuses a configuration that sets it. A clock of the retention that the code of a
	// service set could keep a revocation record from expiring.
	//
	// Deprecated: the field stays only so the API of the module stays compatible (ST-STD-RUNTIME-R03).
	Clock Clock
	// WaitClock must be nil: New refuses a configuration that sets it. A wait clock that never fires could hold the
	// waiter places of WaitFor (review of PR #387, L1).
	//
	// Deprecated: the field stays only so the API of the module stays compatible (ST-STD-RUNTIME-R03).
	WaitClock WaitClock

	// clocks are the clocks of the retention and of the waits of WaitFor. They are the real clocks, except in a
	// test of the runtime module, which sets them through the internal package authzclock (review of PR #387, L1).
	clocks authzclock.Clocks
}

// The authz package gives the tests of the runtime module the clocks of a configuration, and the clock of a schema
// gate, through the internal package authzclock, so neither has a clock field that the code a service generates can
// set.
func init() {
	authzclock.Register(func(cfg any, clocks authzclock.Clocks) bool {
		switch c := cfg.(type) {
		case *Config:
			c.clocks = clocks
			return true
		case *SchemaGate:
			if clocks.Retention == nil {
				return false
			}
			c.mu.Lock()
			c.now = clocks.Retention.Now
			c.mu.Unlock()
			return true
		}
		return false
	})
}

// Runtime is the authorization runtime of one service. It binds handles and reads revocation statuses.
type Runtime struct {
	port   *Port
	db     *sql.DB
	schema string
	// guestsAllowed is the statement that tells whether the tenant $1 of a transaction allows guests (GuestsIn), or "" for a
	// runtime that was told nothing of guests.
	guestsAllowed string
	outbox        *outbox.Queue
	poll          time.Duration
	retention     time.Duration
	clock         authzclock.Clock
	waitClock     authzclock.WaitClock
	waitCap       time.Duration
	waiters       chan struct{}

	// tenantWaiters is the limit of the waits of one tenant, and waiting the waits of each tenant now.
	tenantWaiters int
	waitingMu     sync.Mutex
	waiting       map[string]int
	// principalWaiters is the limit of the waits of one principal, and waitingPrincipal the waits of each principal now,
	// over all its tenants: one person can belong to 100 tenants (ST-SUP-RP04-LC12).
	principalWaiters int
	waitingPrincipal map[string]int
	// shared holds the wait of each principal of a tenant for each revocation that waits now, by sharedKey: the
	// calls of one principal for one revocation share its one place and its one poll (decision ST-SUP-Q238 (c)).
	shared map[string]*sharedWait
	// waitReads counts the reads of WaitFor, for the test of its poll.
	waitReads atomic.Int64

	droppedMetric metric.Int64Counter
	dropped       atomic.Int64
}

// New returns the authorization runtime of cfg. It refuses a configuration that lacks a part.
func New(cfg Config) (*Runtime, error) {
	if cfg.DB == nil {
		return nil, errors.New("authz: no database")
	}
	floor := cfg.Floor
	if floor == nil {
		table, err := NewTableFloor(cfg.DB, cfg.Schema)
		if err != nil {
			return nil, err
		}
		floor = table
	}
	port, err := NewPort(cfg.Provider, floor)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.Outbox == nil:
		return nil, errors.New("authz: no outbox queue")
	case cfg.Clock != nil || cfg.WaitClock != nil:
		return nil, errors.New("authz: Config.Clock and Config.WaitClock are not used; the runtime keeps the real clocks")
	case cfg.Poll < 0:
		return nil, errors.New("authz: the poll time is negative")
	case cfg.Retention != 0 && cfg.Retention < MinRetention:
		return nil, errors.New("authz: the revocation retention is shorter than 30 days")
	case cfg.WaitCap < 0:
		return nil, errors.New("authz: the wait cap is negative")
	case cfg.Waiters < 0:
		return nil, errors.New("authz: the waiter limit is negative")
	case cfg.TenantWaiters < 0:
		return nil, errors.New("authz: the waiter limit of a tenant is negative")
	case cfg.PrincipalWaiters < 0:
		return nil, errors.New("authz: the waiter limit of a principal is negative")
	case cfg.DecisionTimeout < 0:
		return nil, errors.New("authz: the decision time limit is negative")
	}
	if cfg.DecisionTimeout > 0 {
		port.timeout = cfg.DecisionTimeout
	}
	port.clock = cfg.clocks.Decision
	schema, err := quoteName("schema", cfg.Schema)
	if err != nil {
		return nil, err
	}
	r := &Runtime{port: port, db: cfg.DB, schema: schema, outbox: cfg.Outbox, poll: cfg.Poll,
		retention: cfg.Retention, clock: cfg.clocks.Retention, waitClock: cfg.clocks.Wait}
	if r.poll == 0 {
		r.poll = 50 * time.Millisecond
	}
	if r.retention == 0 {
		r.retention = MinRetention
	}
	if r.clock == nil {
		r.clock = systemClock{}
	}
	if r.waitClock == nil {
		r.waitClock = systemWaitClock{}
	}
	r.waitCap = cfg.WaitCap
	if r.waitCap == 0 {
		r.waitCap = DefaultWaitCap
	}
	waiters := cfg.Waiters
	if waiters == 0 {
		waiters = DefaultWaiters
	}
	r.waiters = make(chan struct{}, waiters)
	r.tenantWaiters = cfg.TenantWaiters
	if r.tenantWaiters == 0 {
		r.tenantWaiters = DefaultTenantWaiters
	}
	r.waiting = map[string]int{}
	r.principalWaiters = cfg.PrincipalWaiters
	if r.principalWaiters == 0 {
		r.principalWaiters = DefaultPrincipalWaiters
	}
	r.waitingPrincipal = map[string]int{}
	r.shared = map[string]*sharedWait{}
	if cfg.Meter != nil {
		r.droppedMetric, err = cfg.Meter.Meter(instrumentation).Int64Counter("authz.search.dropped",
			metric.WithDescription("The resource search results that name another tenant or are not tenant-qualified, which a handle drops."))
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

// DecisionTimeout returns the time limit of each call of the decision provider.
func (r *Runtime) DecisionTimeout() time.Duration { return r.port.timeout }

// DroppedResults returns the number of resource search results that the handles of the runtime dropped, because
// their ID is not tenant-qualified or names another tenant than the handle's (ST-SUP-RP06-LC22).
func (r *Runtime) DroppedResults() int64 { return r.dropped.Load() }

// Port returns the runtime's decision entry point, for a worker that decides with no transaction of its own, such
// as the outbox worker's Resolve (ST-SUP-RP01-LC17). It holds no relationships port.
func (r *Runtime) Port() *Port { return r.port }

// Decide is the decision port of the outbox worker's Resolve (ST-SUP-RP01-LC17): may the subject of request, written
// type:id, do the permission on the resource, written type:id, which the outbox names by its key, such as
// outbox_destination:billing. The resource is sent to the provider in the tenant-qualified form of the request's
// tenant, the tenant of the parked message (ST-SUP-RP06-LC22), so a resolve grant in one tenant serves no other. It
// decides at the floor (ST-SUP-RP06-LC09), which it reads through the Floor of the configuration, as a worker with no
// transaction of its own does. A deny is false with no error.
func (r *Runtime) Decide(ctx context.Context, request outbox.DecisionRequest) (bool, error) {
	subjectType, subjectID, ok := strings.Cut(request.Subject, ":")
	if !ok {
		return false, errors.New("authz: the subject of the resolution is not type:id")
	}
	resourceType, key, ok := strings.Cut(request.Resource, ":")
	if !ok {
		return false, errors.New("authz: the resource of the resolution is not type:id")
	}
	resource, err := NewResource(request.Tenant, resourceType, key)
	if err != nil {
		return false, err
	}
	floor, err := r.port.currentFloor(ctx)
	if err != nil {
		return false, err
	}
	result, err := r.port.evaluate(ctx, EvaluationRequest{
		Subject:     Subject{Type: subjectType, ID: subjectID},
		Action:      Action{Name: request.Permission},
		Resource:    resource,
		Consistency: atFloor(floor, Token{}),
	}, Token{})
	if err != nil {
		return false, err
	}
	return result.Allowed, nil
}

// Relation is one relation of a resource type that a handle may write, written resource_type#relation.
type Relation struct {
	ResourceType string
	Name         string
}

// String returns the relation as resource_type#relation.
func (r Relation) String() string { return r.ResourceType + "#" + r.Name }

// ParseRelation reads resource_type#relation.
func ParseRelation(text string) (Relation, error) {
	resourceType, name, ok := strings.Cut(text, "#")
	if !ok {
		return Relation{}, errors.New("authz: the relation is not resource_type#relation")
	}
	if err := validType("resource", resourceType); err != nil {
		return Relation{}, err
	}
	if err := validType("relation", name); err != nil {
		return Relation{}, err
	}
	return Relation{ResourceType: resourceType, Name: name}, nil
}

// Handle is the authorization handle of one transaction, tenant and principal, which a slot fill gets
// (ST-SUP-RP06-LC09, ST-SUP-RP06-LC10). Its evaluations decide with the principal as subject at the floor, which it
// reads through its own transaction. Its Relate and Unrelate only enqueue tuples for the relay in the transaction's
// outbox, for the relations it was bound with. Every resource it takes has the ID of ResourceID in its own tenant,
// and it refuses any other before the provider or the outbox sees it; its Search keeps only the results of its own
// tenant (ST-SUP-RP06-LC22). It exposes no provider, no relationships port and no field.
type Handle struct {
	runtime   *Runtime
	tx        *sql.Tx
	tenant    tenant.Tenant
	principal Principal
	allowed   map[Relation]bool
	// shares is true for the handle of BindShares.
	shares bool
}

// Bind returns the handle of tx, the open transaction of tenant t, for principal p. allowed is the set of relations
// that the generated code declares the fill writes; Relate and Unrelate refuse every other relation.
func (r *Runtime) Bind(tx *sql.Tx, t tenant.Tenant, p Principal, allowed []Relation) (*Handle, error) {
	switch {
	case tx == nil:
		return nil, errors.New("authz: no transaction")
	case t.IsZero():
		return nil, tenant.ErrZero
	case p.IsZero():
		return nil, errors.New("authz: no principal")
	}
	set := make(map[Relation]bool, len(allowed))
	for _, relation := range allowed {
		if _, err := ParseRelation(relation.String()); err != nil {
			return nil, err
		}
		set[relation] = true
	}
	return &Handle{runtime: r, tx: tx, tenant: t, principal: p, allowed: set}, nil
}

// BindShares is Bind for the command runtime's writes of the shares, whose handle may write and delete a tuple with the
// subject type guest of any person: a share gives one, and its end or a new membership of its person takes it
// (ST-SUP-RP04-LC23, ST-SUP-RP04-LC15). key is the staging key, which only the command runtime makes, so no fill and no
// other package gets such a handle.
func (r *Runtime) BindShares(key staging.Staging, tx *sql.Tx, t tenant.Tenant, p Principal, allowed []Relation) (*Handle, error) {
	if !staging.Valid(key) {
		return nil, errors.New("authz: the handle of the shares needs the staging key")
	}
	h, err := r.Bind(tx, t, p, allowed)
	if err != nil {
		return nil, err
	}
	h.shares = true
	return h, nil
}

// Principal returns the principal of the handle.
func (h *Handle) Principal() Principal { return h.principal }

// key gives the row key of resource, whose ID must be the tenant-qualified form of the handle's tenant
// (ST-SUP-RP06-LC22).
func (h *Handle) key(resource Resource) (string, error) {
	if err := resource.valid(); err != nil {
		return "", err
	}
	return keyIn(h.tenant, resource.ID)
}

// floor reads the revocation floor through the handle's own transaction, never through a second connection of the
// pool (ST-SUP-RP06-LC09).
func (h *Handle) floor(ctx context.Context) (Token, error) {
	var text string
	if err := h.tx.QueryRowContext(ctx, "SELECT token FROM "+h.runtime.schema+".authz_floor WHERE only_row").Scan(&text); err != nil {
		return Token{}, failedStatement("authz: the revocation floor cannot be read in the transaction", err)
	}
	return ParseToken(text)
}

// GuestsIn tells the runtime where the tenants of the service keep whether they allow guests: schema, the schema of the
// tenant list, or "" for a service with no guests. From then on each handle of a guest gives nothing in a tenant that
// does not allow guests, and in a service with none, whatever the provider answers (ST-SUP-RP06-LC31). The service calls
// it before it serves.
func (r *Runtime) GuestsIn(schema string) error {
	if schema == "" {
		r.guestsAllowed = "SELECT $1::text IS NULL" // No tenant allows a guest.
		return nil
	}
	var err error
	r.guestsAllowed, err = tenant.GuestsAllowed(schema)
	return err
}

// shut reports whether the principal is a guest and the tenant does not allow guests now. The shares of the tenant stay,
// and so do their tuples, so the provider alone would go on to allow: a stream that runs and a message that waits for a
// worker ask nothing else again. It reads in the transaction of the handle, as floor does, and a failed read is an error.
func (h *Handle) shut(ctx context.Context) (bool, error) {
	if !h.principal.IsGuest() || h.runtime.guestsAllowed == "" {
		return false, nil
	}
	var allowed bool
	if err := h.tx.QueryRowContext(ctx, h.runtime.guestsAllowed, h.tenant.ID()).Scan(&allowed); err != nil {
		return false, failedStatement("authz: whether the tenant allows guests cannot be read in the transaction", err)
	}
	return !allowed, nil
}

// Evaluate decides action on resource, whose row holds rowToken, with the principal as subject, at least as fresh
// as the revocation floor; only while the floor is zero, at least as fresh as the row token; and fresh when the row
// has no token either (ST-SUP-RP06-LC09). A deny is a result with Allowed false and a nil error.
func (h *Handle) Evaluate(ctx context.Context, action string, resource Resource, rowToken Token, c Context) (EvaluationResult, error) {
	if _, err := h.key(resource); err != nil {
		return EvaluationResult{}, err
	}
	if shut, err := h.shut(ctx); err != nil || shut {
		return EvaluationResult{}, err
	}
	floor, err := h.floor(ctx)
	if err != nil {
		return EvaluationResult{}, err
	}
	return h.runtime.port.evaluate(ctx, EvaluationRequest{
		Subject:     h.principal.subject,
		Action:      Action{Name: action},
		Resource:    resource,
		Context:     c,
		Consistency: atFloor(floor, rowToken),
	}, Token{})
}

// Row is a resource that a list reads with the token of its row.
type Row struct {
	Resource Resource
	Token    Token
}

// EvaluateBatch decides action on each row in one batch evaluation, at least as fresh as the floor, or fresh while
// the floor is zero, and returns one result per row.
func (h *Handle) EvaluateBatch(ctx context.Context, action string, rows []Row, c Context) ([]EvaluationResult, error) {
	for _, row := range rows {
		if _, err := h.key(row.Resource); err != nil {
			return nil, err
		}
	}
	if shut, err := h.shut(ctx); err != nil {
		return nil, err
	} else if shut {
		return make([]EvaluationResult, len(rows)), nil
	}
	floor, err := h.floor(ctx)
	if err != nil {
		return nil, err
	}
	return h.batch(ctx, action, rows, c, atFloor(floor, Token{}))
}

func (h *Handle) batch(ctx context.Context, action string, rows []Row, c Context, consistency Consistency) ([]EvaluationResult, error) {
	evaluations := make([]EvaluationRequest, len(rows))
	for i, row := range rows {
		evaluations[i] = EvaluationRequest{Subject: h.principal.subject, Action: Action{Name: action},
			Resource: row.Resource, Context: c, Consistency: consistency}
	}
	return h.evaluateAll(ctx, evaluations)
}

// evaluateAll decides the evaluations in one batch and returns one result for each.
func (h *Handle) evaluateAll(ctx context.Context, evaluations []EvaluationRequest) ([]EvaluationResult, error) {
	results, err := h.runtime.port.evaluateBatch(ctx, BatchRequest{Evaluations: evaluations, Semantic: ExecuteAll}, Token{})
	if err != nil {
		return nil, err
	}
	if len(results) != len(evaluations) {
		return nil, errors.New("authz: the provider did not answer every evaluation of the batch")
	}
	return results, nil
}

// The most evaluations of one batch of EvaluateEach, and the most bytes of their names and IDs. SpiceDB refuses a
// bulk check of more than 10,000 items, and a gRPC client refuses an answer over 4 MiB; the answer holds each item
// again with its result.
const (
	maxBatchItems = 10000
	maxBatchBytes = 3 << 20
	// batchItemBytes is more than the parts of one item of an answer that are not its names and IDs.
	batchItemBytes = 64
)

// batchEnd gives the number of the first evaluations that go in one batch, at least one.
func batchEnd(evaluations []EvaluationRequest) int {
	size := 0
	for i, e := range evaluations {
		size += len(e.Resource.Type) + len(e.Resource.ID) + len(e.Action.Name) + len(e.Subject.Type) + len(e.Subject.ID) + batchItemBytes
		if i > 0 && (i == maxBatchItems || size > maxBatchBytes) {
			return i
		}
	}
	return len(evaluations)
}

// EvaluateEach decides each of permissions on each row in one batch evaluation (ST-SUP-RP11-LC27): result[i][j] is
// permissions[j] on rows[i]. It has the consistency of EvaluateBatch: at least as fresh as the floor, or fresh while
// the floor is zero, whatever the tokens of the rows are, because no two tokens are compared. The rows of a list page
// with some permissions are one provider request; only more than maxBatchItems evaluations, or more than
// maxBatchBytes of names and IDs, go in more than one, each at the same consistency.
func (h *Handle) EvaluateEach(ctx context.Context, permissions []string, rows []Row) ([][]bool, error) {
	if len(permissions) == 0 {
		return nil, errors.New("authz: the evaluation names no permission")
	}
	for _, row := range rows {
		if _, err := h.key(row.Resource); err != nil {
			return nil, err
		}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if shut, err := h.shut(ctx); err != nil {
		return nil, err
	} else if shut {
		each := make([][]bool, len(rows))
		for i := range each {
			each[i] = make([]bool, len(permissions))
		}
		return each, nil
	}
	floor, err := h.floor(ctx)
	if err != nil {
		return nil, err
	}
	consistency := atFloor(floor, Token{})
	evaluations := make([]EvaluationRequest, 0, len(rows)*len(permissions))
	for _, row := range rows {
		for _, permission := range permissions {
			evaluations = append(evaluations, EvaluationRequest{Subject: h.principal.subject, Action: Action{Name: permission},
				Resource: row.Resource, Consistency: consistency})
		}
	}
	allowed := make([]bool, 0, len(evaluations))
	for len(evaluations) > 0 {
		end := batchEnd(evaluations)
		results, err := h.evaluateAll(ctx, evaluations[:end])
		if err != nil {
			return nil, err
		}
		for _, result := range results {
			allowed = append(allowed, result.Allowed)
		}
		evaluations = evaluations[end:]
	}
	each := make([][]bool, len(rows))
	for i := range each {
		each[i] = allowed[i*len(permissions) : (i+1)*len(permissions) : (i+1)*len(permissions)]
	}
	return each, nil
}

// maxSearchCalls is the most provider pages that one Handle.Search reads to fill its page.
const maxSearchCalls = 50

// MaxSearchDropped is the number of dropped results after which one Handle.Search reads no further provider page: the
// provider cannot search one tenant only, so a principal with much access in other tenants would make it read on.
const MaxSearchDropped = 10000

// ErrSearchExhausted is the error of Handle.Search when maxSearchCalls provider pages, or MaxSearchDropped dropped
// results, give no result of the handle's tenant before the end of the search: an empty page is never returned before
// the end.
var ErrSearchExhausted = errors.New("authz: the search read its most provider pages and found no resource of the tenant")

// Search returns one page of the resources of resourceType that the principal may do action on, at least as fresh
// as the revocation floor at this page, or ErrNoSearch when the provider does not search. A later page keeps the
// first page's consistency in its page token, and the provider filters its results at this page's floor
// (ST-SUP-RP06-LC05). The page maps each result back to the key of its row, in Keys, only when the result is of
// resourceType and its ID is the tenant-qualified form of the handle's tenant; it drops and counts every other result
// (ST-SUP-RP06-LC22). Because a drop can empty a provider page, Search reads further provider pages until it has
// page.Limit results, or one result when the limit is zero, or the search ends, at most maxSearchCalls pages and until
// it dropped MaxSearchDropped results; so it never returns an empty page before the end, and returns
// ErrSearchExhausted when a bound is reached with no result, with the Next page and the Dropped count of what it read.
// With page.Single it gives each provider page as it is.
func (h *Handle) Search(ctx context.Context, action, resourceType string, c Context, page Page) (SearchResult, error) {
	if shut, err := h.shut(ctx); err != nil || shut {
		return SearchResult{}, err
	}
	floor, err := h.floor(ctx)
	if err != nil {
		return SearchResult{}, err
	}
	request := SearchRequest{Subject: h.principal.subject, Action: Action{Name: action}, ResourceType: resourceType,
		Context: c, Consistency: atFloor(floor, Token{}), Page: page, Tenant: h.tenant}
	var filled SearchResult
	for range maxSearchCalls {
		if page.Limit > 0 {
			request.Page.Limit = page.Limit - len(filled.Resources)
		}
		result, err := h.runtime.port.search(ctx, request, Token{})
		if err != nil {
			return SearchResult{}, err
		}
		mapped := h.runtime.mapSearch(ctx, h.tenant, resourceType, result)
		filled.Resources = append(filled.Resources, mapped.Resources...)
		filled.Keys = append(filled.Keys, mapped.Keys...)
		filled.Dropped += mapped.Dropped
		filled.Next, filled.Token = mapped.Next, mapped.Token
		full := len(filled.Resources) > 0 && (page.Limit == 0 || len(filled.Resources) >= page.Limit)
		if full || filled.Next.IsZero() {
			return filled, nil
		}
		if page.Single {
			return filled, nil
		}
		if filled.Dropped >= MaxSearchDropped {
			break
		}
		request.Page.Token = filled.Next
	}
	if len(filled.Resources) == 0 {
		return filled, ErrSearchExhausted
	}
	return filled, nil
}

// Grants returns one page of the keys of the rows of resourceType, of the handle's tenant, on which the principal
// itself holds relation, or ErrNoSearch when the provider reads no grants (ST-SUP-RP06-LC28). It is not a decision: a
// row that a permission, a group or a parent gives is no result, and a caller decides each row before it shows it. The
// read runs at least as fresh as the revocation floor at this page, and a later page keeps the first page's
// consistency in its page token, as in Search. The provider reads only the resource IDs that start with the prefix of
// the tenant (TenantPrefix), and the page maps each result back to the key of its row and drops and counts every
// other one, as Search does. A page can hold fewer results than page.Limit before the end, and none only at the end:
// when a drop empties a page, Grants reads the next one, at most maxSearchCalls pages, and gives ErrSearchExhausted
// after that. Each of these pages has the same limit, because SpiceDB binds the limit into its cursor.
func (h *Handle) Grants(ctx context.Context, resourceType, relation string, page Page) (SearchResult, error) {
	if shut, err := h.shut(ctx); err != nil || shut {
		return SearchResult{}, err
	}
	floor, err := h.floor(ctx)
	if err != nil {
		return SearchResult{}, err
	}
	request := GrantRequest{ResourceType: resourceType, ResourceIDPrefix: TenantPrefix(h.tenant), Relation: relation,
		Subject: h.principal.subject, Consistency: atFloor(floor, Token{}), Page: page}
	for range maxSearchCalls {
		result, err := h.runtime.port.grants(ctx, request)
		if err != nil {
			return SearchResult{}, err
		}
		mapped := h.runtime.mapSearch(ctx, h.tenant, resourceType, SearchResult{Resources: result.Resources, Next: result.Next, Token: result.Token})
		if len(mapped.Keys) > 0 || mapped.Next.IsZero() {
			return mapped, nil
		}
		request.Page.Token = mapped.Next
	}
	return SearchResult{}, ErrSearchExhausted
}

// mapSearch keeps the results of one search page that map back to a row of tenant t: a resource of resourceType
// whose ID is the tenant-qualified form of t, with its key in Keys. It drops every other result, one of another
// tenant or one that is not tenant-qualified, and counts it in DroppedResults and the metric authz.search.dropped
// (ST-SUP-RP06-LC22).
func (r *Runtime) mapSearch(ctx context.Context, t tenant.Tenant, resourceType string, result SearchResult) SearchResult {
	mapped := SearchResult{Next: result.Next, Token: result.Token}
	dropped := int64(result.Dropped)
	for _, resource := range result.Resources {
		key, err := keyIn(t, resource.ID)
		if err != nil || resource.Type != resourceType {
			dropped++
			continue
		}
		mapped.Resources = append(mapped.Resources, resource)
		mapped.Keys = append(mapped.Keys, key)
	}
	mapped.Dropped = int(dropped)
	if dropped > 0 {
		r.dropped.Add(dropped)
		if r.droppedMetric != nil {
			r.droppedMetric.Add(ctx, dropped, metric.WithAttributes(attribute.String("resource_type", resourceType)))
		}
	}
	return mapped
}

// List is a list of rows that a query pages through the database and filters by batch evaluation
// (ST-SUP-RP06-LC04). Each page runs at least as fresh as the floor read at the time of that page, so no later page
// is checked against an older state than the newest delivered revocation. A list uses batch evaluation whether or
// not the provider searches.
type List struct {
	handle  *Handle
	action  string
	context Context
}

// List starts a list of rows on which the principal may do action.
func (h *Handle) List(action string, c Context) *List {
	return &List{handle: h, action: action, context: c}
}

// Page filters one page of rows and returns the allowed rows in their order.
func (l *List) Page(ctx context.Context, rows []Row) ([]Row, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	results, err := l.handle.EvaluateBatch(ctx, l.action, rows, l.context)
	if err != nil {
		return nil, err
	}
	var allowed []Row
	for i, result := range results {
		if result.Allowed {
			allowed = append(allowed, rows[i])
		}
	}
	return allowed, nil
}

// tenantDecision is the decision that tenant.Requested takes. Only DecideTenantFor makes one, after an allow, with the
// mark of the internal seal constructor.
type tenantDecision struct {
	seal.DecisionMark
}

// DecideTenantFor decides permission, the declared permission of action, which is provision, retire, admins or open, on
// resource for the principal p, for a request that names the tenant tenantID, or an opening whose tenant ID the runtime
// made (ST-SUP-RP06-LC17, ST-DECL-EN27). p has no tenant: it is the caller of a provisioning route, such as an operator, or
// a person who opens their first tenant. So it takes no transaction and no tenant, reads the floor as Port reads it, and
// reads no table of a tenant. resource is the service-level resource of ServiceResource, such as service:todo-svc, whose ID
// is not tenant-qualified: the one exception of ST-SUP-RP06-LC22, so a grant on a resource of one tenant, such as
// service:<tenant>/todo-svc, never decides one of them. It refuses a resource whose ID is tenant-qualified with
// ErrQualifiedService. On an allow it returns the decision that tenant.Requested takes, whose mark the internal seal
// constructor makes with exactly that tenant ID and that action, so the allow serves only the one action on the one tenant,
// and true; on a deny it returns no decision and false.
func (r *Runtime) DecideTenantFor(ctx context.Context, p Principal, action tenant.RequestAction, permission, tenantID string, resource Resource) (tenant.Decision, bool, error) {
	switch action {
	case tenant.ProvisionAction, tenant.RetireAction, tenant.AdminsAction, tenant.OpenAction:
	default:
		return nil, false, errors.New("authz: the tenant action is not provision, retire, admins or open")
	}
	if tenantID == "" {
		return nil, false, errors.New("authz: the request names no tenant")
	}
	allowed, err := r.DecideServiceFor(ctx, p, permission, resource)
	if err != nil || !allowed {
		return nil, false, err
	}
	return tenantDecision{DecisionMark: seal.NewDecisionMark(tenantID, string(action))}, true, nil
}

// DecideServiceFor decides permission on the service-level resource resource for the principal p at the floor, for a
// request that names no tenant, such as the tenant list of an operator (ST-SUP-RC27-OC16), as DecideTenantFor does. It
// tells whether the permission is allowed.
func (r *Runtime) DecideServiceFor(ctx context.Context, p Principal, permission string, resource Resource) (bool, error) {
	if p.IsZero() {
		return false, errors.New("authz: no principal")
	}
	if err := validType("permission", permission); err != nil {
		return false, err
	}
	if err := resource.service(); err != nil {
		return false, err
	}
	at, err := r.port.currentFloor(ctx)
	if err != nil {
		return false, err
	}
	result, err := r.port.evaluateService(ctx, EvaluationRequest{
		Subject:     p.subject,
		Action:      Action{Name: permission},
		Resource:    resource,
		Consistency: atFloor(at, Token{}),
	}, Token{})
	if err != nil {
		return false, err
	}
	return result.Allowed, nil
}

// Revocation names the one revocation of a transaction: every tuple that the transaction enqueues joins it, touch
// or delete, through any handle bound to the transaction (ST-SUP-RP06-LC12). Its identity is known before the
// commit.
type Revocation struct {
	id uuid.UUID
}

// ID returns the identity of the revocation.
func (r Revocation) ID() uuid.UUID { return r.id }

// RevocationFromID returns the revocation of id, as the revocation status route reads it from its path.
func RevocationFromID(id uuid.UUID) Revocation { return Revocation{id: id} }

// Operation is the write of a tuple at the provider.
type Operation string

const (
	// OperationTouch writes a tuple.
	OperationTouch Operation = "touch"
	// OperationDelete removes a tuple.
	OperationDelete Operation = "delete"
	// OperationDeleteRelation removes every tuple of one relation of one resource, whatever its subject: the
	// filtered delete of a deleted row (ST-SUP-Q118). Its payload tuple has no subject.
	OperationDeleteRelation Operation = "delete_relation"
	// OperationDeleteTenant removes every relationship of one resource type whose resource ID is of one tenant: the
	// delete of the tuples of the rows of a retired tenant (ST-SUP-RC27-OC15). Its payload tuple holds the resource
	// type and, as the resource ID, the tenant prefix of TenantPrefix; it has no relation and no subject.
	OperationDeleteTenant Operation = "delete_tenant"
)

// TenantPrefix is the start of each tenant-qualified resource ID of the tenant t (ST-SUP-RP06-LC22): its tenant part
// and the separator /.
func TenantPrefix(t tenant.Tenant) string { return tenantPrefix(t.ID()) }

func tenantPrefix(tenantID string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(tenantID)) + "/"
}

// payloadVersion is the version of the relay payload. Version 2 holds tenant-qualified resource IDs
// (ST-SUP-RP06-LC22); the relay upgrades version 1, whose IDs are bare keys, with the outbox row's tenant.
const payloadVersion = 2

// payload is the outbox payload of one tuple write for the relay.
type payload struct {
	Version    int       `json:"v"`
	Operation  Operation `json:"op"`
	Revocation uuid.UUID `json:"revocation"`
	Tuple      tupleJSON `json:"tuple"`
}

type tupleJSON struct {
	ResourceType    string `json:"resource_type"`
	ResourceID      string `json:"resource_id"`
	Relation        string `json:"relation"`
	SubjectType     string `json:"subject_type"`
	SubjectID       string `json:"subject_id"`
	SubjectRelation string `json:"subject_relation,omitempty"`
}

func (t tupleJSON) tuple() Tuple {
	return Tuple{Resource: Resource{Type: t.ResourceType, ID: t.ResourceID}, Relation: t.Relation,
		Subject: Subject{Type: t.SubjectType, ID: t.SubjectID}, SubjectRelation: t.SubjectRelation}
}

// tupleKey gives the row key of the tuple's resource, whose ID must be the tenant-qualified form of t
// (ST-SUP-RP06-LC22). The subject must be of t too when it is a resource: a subject set, a subject with a relation
// such as group#member, must be the tenant-qualified form of t, and a direct subject whose ID has the shape of a
// resource ID, such as the folder of an arrow parent, must be of t. A person's subject ID holds a | and a service
// account's name holds no /, so neither has that shape.
func tupleKey(t tenant.Tenant, tuple Tuple) (string, error) {
	key, err := keyIn(t, tuple.Resource.ID)
	if err != nil {
		return "", err
	}
	if err := subjectIn(t, tuple.Subject, tuple.SubjectRelation); err != nil {
		return "", err
	}
	return key, nil
}

// CheckSubject checks a direct subject of a tuple of tenant t before the tuple is built, with the checks that Relate
// and Unrelate make of it: a type and an ID that a provider can hold, no wildcard, and, when the ID has the shape of
// a tenant-qualified resource ID, the tenant t (ST-SUP-RP06-LC07, ST-SUP-RP06-LC22). It refuses a guest, whom no field of
// a row names. The command runtime checks the subject of each declared relationship of a row so before the row is
// written (ST-SUP-Q118).
func CheckSubject(t tenant.Tenant, subject Subject) error {
	if err := subject.valid(); err != nil {
		return err
	}
	if subject.isGuest() {
		return errGuestSubject
	}
	return subjectIn(t, subject, "")
}

// errGuestSubject is the error of a tuple whose subject is a guest and that is not the caller's own of a create.
var errGuestSubject = errors.New("authz: a relationship cannot name a guest, except the caller of a create")

// isGuest reports whether s is a guest (GuestType). A resource type of a service can have the name guest too: its
// subjects are rows, whose IDs are tenant-qualified (ST-SUP-RP06-LC22), which the ID of a person never is.
func (s Subject) isGuest() bool { return s.Type == GuestType && !s.IsRow() }

// IsRow reports whether s is a row, whose ID is tenant-qualified (ST-SUP-RP06-LC22), and not a person, a guest or a
// service account.
func (s Subject) IsRow() bool {
	_, _, row := splitResourceID(s.ID)
	return row
}

// subjectIn checks that a subject that is a resource is of tenant t: a subject set always, a direct subject when
// its ID has the shape of a tenant-qualified resource ID.
func subjectIn(t tenant.Tenant, subject Subject, relation string) error {
	if _, _, shaped := splitResourceID(subject.ID); relation == "" && !shaped {
		return nil
	}
	_, err := keyIn(t, subject.ID)
	return err
}

// resourceKey is the outbox resource key of a tuple: its resource type and the key of its row, type:key. The outbox
// row holds the tenant, so the key need not.
func resourceKey(resourceType, key string) string { return resourceType + ":" + key }

// Relate enqueues a touch of tuple for the relay in the transaction's outbox and returns the transaction's
// revocation. It does not call the provider. It refuses a relation the handle was not bound with before it writes
// anything (ST-SUP-RP06-LC10).
func (h *Handle) Relate(ctx context.Context, tuple Tuple) (Revocation, error) {
	return h.write(ctx, OperationTouch, tuple)
}

// Unrelate enqueues a delete of tuple for the relay in the transaction's outbox and returns the transaction's
// revocation. It does not call the provider. It refuses a relation the handle was not bound with before it writes
// anything.
func (h *Handle) Unrelate(ctx context.Context, tuple Tuple) (Revocation, error) {
	return h.write(ctx, OperationDelete, tuple)
}

// revocationSetting is the transaction-local setting that holds the identity of the transaction's revocation
// (ST-SUP-RP06-LC12): the first tuple write of any handle sets it, and every later write reads it.
const revocationSetting = "stego_authz.revocation"

// revocation returns the revocation of the handle's transaction, and records it the first time.
func (h *Handle) revocation(ctx context.Context) (uuid.UUID, error) {
	var current sql.NullString
	if err := h.tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('"+revocationSetting+"', true)").Scan(&current); err != nil {
		return uuid.Nil, errors.New("authz: the revocation of the transaction cannot be read")
	}
	if current.String != "" {
		id, err := uuid.Parse(current.String)
		if err != nil {
			return uuid.Nil, errors.New("authz: the revocation setting of the transaction is not an identity")
		}
		return id, nil
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return uuid.Nil, errors.New("authz: no revocation identity can be made")
	}
	if _, err := h.tx.ExecContext(ctx, "INSERT INTO "+h.runtime.schema+
		".authz_revocations (id, tenant_id, principal) VALUES ($1, $2, $3)",
		id, h.tenant.ID(), h.principal.subject.String()); err != nil {
		return uuid.Nil, failedStatement("authz: the revocation cannot be recorded", err)
	}
	var set string
	if err := h.tx.QueryRowContext(ctx, "SELECT pg_catalog.set_config('"+revocationSetting+"', $1, true)", id.String()).Scan(&set); err != nil {
		return uuid.Nil, errors.New("authz: the revocation setting of the transaction cannot be set")
	}
	return id, nil
}

// UnrelateAll enqueues the delete of every tuple of the relation on resource, whatever its subject, for the relay in
// the transaction's outbox, and returns the transaction's revocation (ST-SUP-Q118). The filter names exactly the one
// resource type, the one resource ID, which must be of the handle's tenant, and the one relation; an empty one is
// refused. It refuses a relation the handle was not bound with before it writes anything.
func (h *Handle) UnrelateAll(ctx context.Context, resource Resource, relation string) (Revocation, error) {
	return h.unrelateAll(ctx, resource, relation, false)
}

// UnrelateDeleted is UnrelateAll for the resource of a row that the transaction deletes. No read gives that row any
// more, so the relay lets each other tuple write pass: a large delete does not hold back the relationships of a new row
// (ST-SUP-RP06-LC30). A later relationship can still name the row as its subject where no foreign key holds it, such as
// a document that a fill shares with a deleted team: until the removal lands, the former members of the team can open
// that document. A caller whose row stays calls UnrelateAll.
func (h *Handle) UnrelateDeleted(ctx context.Context, resource Resource, relation string) (Revocation, error) {
	return h.unrelateAll(ctx, resource, relation, true)
}

func (h *Handle) unrelateAll(ctx context.Context, resource Resource, relation string, deleted bool) (Revocation, error) {
	allowed := Relation{ResourceType: resource.Type, Name: relation}
	if !h.allowed[allowed] {
		return Revocation{}, fmt.Errorf("authz: the handle may not write the relation %s", allowed)
	}
	filter, err := RelationFilter(resource, relation)
	if err != nil {
		return Revocation{}, err
	}
	key, err := keyIn(h.tenant, filter.ResourceID)
	if err != nil {
		return Revocation{}, err
	}
	tuple := Tuple{Resource: resource, Relation: relation}
	return h.enqueue(ctx, OperationDeleteRelation, tuple, key, deleted)
}

// UnrelateTenant enqueues the delete of every relationship of resourceType whose resource ID is of the handle's
// tenant, for the relay in the transaction's outbox, and returns the transaction's revocation (ST-SUP-RC27-OC15). Only
// the Retire of the tenant calls it: the relay deletes in parts of TenantDeleteLimit, so the delete is bounded.
func (h *Handle) UnrelateTenant(ctx context.Context, resourceType string) (Revocation, error) {
	if err := validType("resource", resourceType); err != nil {
		return Revocation{}, err
	}
	tuple := Tuple{Resource: Resource{Type: resourceType, ID: TenantPrefix(h.tenant)}}
	return h.enqueue(ctx, OperationDeleteTenant, tuple, "", false)
}

func (h *Handle) write(ctx context.Context, operation Operation, tuple Tuple) (Revocation, error) {
	relation := Relation{ResourceType: tuple.Resource.Type, Name: tuple.Relation}
	if !h.allowed[relation] {
		return Revocation{}, fmt.Errorf("authz: the handle may not write the relation %s", relation)
	}
	if err := tuple.valid(); err != nil {
		return Revocation{}, err
	}
	if err := h.guest(operation, tuple); err != nil {
		return Revocation{}, err
	}
	key, err := tupleKey(h.tenant, tuple)
	if err != nil {
		return Revocation{}, err
	}
	return h.enqueue(ctx, operation, tuple, key, false)
}

// guest refuses a write of a tuple whose subject is a guest, which gives a guest a right: only the runtime writes one, for
// the caller of a create and, with the handle of BindShares, for a share (ST-SUP-RP06-LC07, ST-SUP-RP10-LC05).
func (h *Handle) guest(operation Operation, tuple Tuple) error {
	if tuple.Subject.isGuest() && !h.shares && (operation != OperationTouch || tuple.Subject != h.principal.subject) {
		return errGuestSubject
	}
	return nil
}

// enqueue records the tuple write in the transaction's revocation and enqueues it for the relay, under the outbox
// resource key of the row of key. The message yields when deleted is true.
func (h *Handle) enqueue(ctx context.Context, operation Operation, tuple Tuple, key string, deleted bool) (Revocation, error) {
	revocation, err := h.revocation(ctx)
	if err != nil {
		return Revocation{}, err
	}
	message, err := h.message(revocation, operation, tuple, key)
	if err != nil {
		return Revocation{}, err
	}
	message.Yields = deleted
	if _, err := h.tx.ExecContext(ctx, "INSERT INTO "+h.runtime.schema+
		".authz_revocation_tuples (message_id, revocation_id, tenant_id) VALUES ($1, $2, $3)",
		message.ID, revocation, h.tenant.ID()); err != nil {
		return Revocation{}, failedStatement("authz: the tuple of the revocation cannot be recorded", err)
	}
	if err := h.runtime.outbox.Enqueue(ctx, h.tx, message); err != nil {
		return Revocation{}, failedStatement(fmt.Sprintf("authz: the %s of %s cannot be enqueued for the relay", operation, tuple.Resource.Type+"#"+tuple.Relation), err)
	}
	return Revocation{id: revocation}, nil
}

// message makes the message of one tuple write for the relay.
func (h *Handle) message(revocation uuid.UUID, operation Operation, tuple Tuple, key string) (outbox.Message, error) {
	messageID, err := uuid.NewRandom()
	if err != nil {
		return outbox.Message{}, errors.New("authz: no message identity can be made")
	}
	body, err := json.Marshal(payload{Version: payloadVersion, Operation: operation, Revocation: revocation,
		Tuple: tupleJSON{ResourceType: tuple.Resource.Type, ResourceID: tuple.Resource.ID, Relation: tuple.Relation,
			SubjectType: tuple.Subject.Type, SubjectID: tuple.Subject.ID, SubjectRelation: tuple.SubjectRelation}})
	if err != nil {
		return outbox.Message{}, errors.New("authz: the tuple cannot be encoded")
	}
	return outbox.Message{
		ID:          messageID,
		Destination: DestinationName,
		ResourceKey: resourceKey(tuple.Resource.Type, key),
		Kind:        "authz." + string(operation),
		Payload:     body,
		OutgoingKey: messageID.String(),
		Group:       revocation.String(),
		Principal:   h.principal.subject.String(),
		MustLand:    true,
		Idempotent:  true,
	}, nil
}

// TupleWrite is one write of WriteAll: OperationTouch or OperationDelete of the tuple, or OperationDeleteRelation of
// every tuple of its relation on its resource, whatever the subject.
type TupleWrite struct {
	Operation Operation
	Tuple     Tuple
	// Deleted is true for an OperationDeleteRelation whose row the transaction deletes, as UnrelateDeleted.
	Deleted bool
}

// WriteAll enqueues many tuple writes as Relate, Unrelate and UnrelateAll enqueue one, with the same checks, and with
// one statement for each outbox.MaxBatchSize of them. It checks each write before it writes anything. When they make
// more than one batch, it writes them in the order of the locks of their resource keys, so two transactions never wait
// on each other in a cycle, and it keeps the order of the writes of one resource. No write is no revocation.
func (h *Handle) WriteAll(ctx context.Context, writes []TupleWrite) (Revocation, error) {
	if len(writes) == 0 {
		return Revocation{}, nil
	}
	writes = slices.Clone(writes)
	keys := make([]string, len(writes))
	for i, w := range writes {
		relation := Relation{ResourceType: w.Tuple.Resource.Type, Name: w.Tuple.Relation}
		if !h.allowed[relation] {
			return Revocation{}, fmt.Errorf("authz: the handle may not write the relation %s", relation)
		}
		var err error
		switch w.Operation {
		case OperationTouch, OperationDelete:
			if err = w.Tuple.valid(); err == nil {
				err = h.guest(w.Operation, w.Tuple)
			}
			if err == nil {
				keys[i], err = tupleKey(h.tenant, w.Tuple)
			}
		case OperationDeleteRelation:
			var filter Filter
			if filter, err = RelationFilter(w.Tuple.Resource, w.Tuple.Relation); err == nil {
				keys[i], err = keyIn(h.tenant, filter.ResourceID)
			}
			writes[i].Tuple = Tuple{Resource: w.Tuple.Resource, Relation: w.Tuple.Relation}
		default:
			err = fmt.Errorf("authz: %q is no write of a tuple", w.Operation)
		}
		if err == nil && w.Deleted && w.Operation != OperationDeleteRelation {
			err = fmt.Errorf("authz: the %s of a tuple is not the removal of the relationships of a deleted row", w.Operation)
		}
		if err != nil {
			return Revocation{}, err
		}
	}
	revocation, err := h.revocation(ctx)
	if err != nil {
		return Revocation{}, err
	}
	messages, ids := make([]outbox.Message, len(writes)), make([]string, len(writes))
	for i, w := range writes {
		if messages[i], err = h.message(revocation, w.Operation, w.Tuple, keys[i]); err != nil {
			return Revocation{}, err
		}
		messages[i].Yields = w.Deleted
		ids[i] = messages[i].ID.String()
	}
	if _, err := h.tx.ExecContext(ctx, "INSERT INTO "+h.runtime.schema+
		".authz_revocation_tuples (message_id, revocation_id, tenant_id) SELECT m.id, $2, $3 FROM pg_catalog.unnest($1::uuid[]) AS m(id)",
		ids, revocation, h.tenant.ID()); err != nil {
		return Revocation{}, failedStatement("authz: the tuples of the revocation cannot be recorded", err)
	}
	if len(messages) > outbox.MaxBatchSize {
		slices.SortStableFunc(messages, func(a, b outbox.Message) int {
			return cmp.Compare(outbox.LockKey(h.tenant.ID(), a.Destination, a.ResourceKey), outbox.LockKey(h.tenant.ID(), b.Destination, b.ResourceKey))
		})
	}
	for batch := range slices.Chunk(messages, outbox.MaxBatchSize) {
		if err := h.runtime.outbox.Enqueue(ctx, h.tx, batch...); err != nil {
			return Revocation{}, failedStatement("authz: the tuple writes cannot be enqueued for the relay", err)
		}
	}
	return Revocation{id: revocation}, nil
}

// RevocationState is the state of a revocation (ST-SUP-RP06-LC15).
type RevocationState string

const (
	// RevocationPending is a revocation with a tuple that the relay has not landed yet.
	RevocationPending RevocationState = "pending"
	// RevocationComplete is a revocation whose every tuple the relay landed.
	RevocationComplete RevocationState = "complete"
	// RevocationParked is a revocation with a parked tuple, which waits for a person.
	RevocationParked RevocationState = "parked"
	// RevocationFailed is a revocation with a tuple that a person discarded.
	RevocationFailed RevocationState = "failed"
	// RevocationExpired is a revocation whose record is older than the retention.
	RevocationExpired RevocationState = "expired"
)

// RevocationStatus is the status of a revocation: its identity, its state and, when it is complete, the floor that
// the transaction in which its last tuple became done read.
type RevocationStatus struct {
	ID    uuid.UUID
	State RevocationState
	Token Token
	// OverLimit is true when a call of WaitFor or WaitInTenant that asked for a wait found no place of a waiter
	// limit, so it read the status once and did not wait (ST-SUP-RP06-LC24, ST-SUP-RP06-LC26). A caller answers a
	// call whose status is then pending as a revocation that is still pending, never as the read that the revocation
	// does not yet allow (decision ST-SUP-Q238 (b)).
	OverLimit bool
}

// ErrRevocationNotFound is the error of Status for a revocation that does not exist, or that another tenant or
// another principal made: the two cases give the same answer (ST-SUP-RP06-LC15).
var ErrRevocationNotFound = errors.New("authz: the revocation is not found")

// ErrRevocationPending is the error of a read or a write that names a revocation in Authz-Revocation-After when the
// call was over a waiter limit and the revocation was still pending at its one read (decision ST-SUP-Q238 (b)). The
// read or the write did not run: its answer would not yet show the write, such as a 404 for the new object. A caller
// answers it 503 with Retry-After: RevocationPendingRetryAfter, Authz-Revocation: pending (unknown for a revocation
// that the caller did not make) and a problem of the code RevocationPendingCode, or over gRPC Unavailable with the
// code.
var ErrRevocationPending = errors.New("authz: the revocation is still pending and the call is over a waiter limit")

// RevocationPendingCode is the problem code of ErrRevocationPending (decision ST-SUP-Q238 (b)).
const RevocationPendingCode = "revocation_pending"

// RevocationPendingRetryAfter is the Retry-After of the answer of ErrRevocationPending, in seconds.
const RevocationPendingRetryAfter = "1"

// ErrWaitBeforeCommit is the error of Wait inside the transaction that made the revocation (ST-SUP-RP06-LC12).
var ErrWaitBeforeCommit = errors.New("authz: Wait is refused before the transaction commits")

// Status reads the record of the revocation id (ST-SUP-RP06-LC18) for tenant t and principal p, in a read-only
// transaction of its own, and never the outbox. It answers ErrRevocationNotFound to any other tenant and principal.
// The state is expired after the retention; otherwise failed when a person discarded a tuple, parked while a tuple
// is parked, pending until every tuple is done, and complete with the floor of the last tuple's done transaction.
func (r *Runtime) Status(ctx context.Context, t tenant.Tenant, p Principal, id uuid.UUID) (RevocationStatus, error) {
	status, _, err := r.status(ctx, t, p, id, false)
	return status, err
}

// status is Status for the principal p alone, or, when anyPrincipal is true, for any principal of tenant t; own then
// tells whether p made the write. A revocation of another tenant is never read: the statement names the tenant, and
// row-level security holds the transaction to it.
func (r *Runtime) status(ctx context.Context, t tenant.Tenant, p Principal, id uuid.UUID, anyPrincipal bool) (status RevocationStatus, own bool, err error) {
	if p.IsZero() {
		return RevocationStatus{}, false, errors.New("authz: no principal")
	}
	tx, err := tenant.Begin(ctx, r.db, t, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return RevocationStatus{}, false, err
	}
	var count sql.NullInt64
	var done, parked, discarded int64
	var token string
	var created time.Time
	query := "SELECT tuple_count, done, parked, discarded, token, created_at, principal = $3 FROM " + r.schema +
		".authz_revocations WHERE id = $1 AND tenant_id = $2"
	if !anyPrincipal {
		query += " AND principal = $3"
	}
	err = tx.QueryRowContext(ctx, query, id, t.ID(), p.subject.String()).Scan(&count, &done, &parked, &discarded, &token, &created, &own)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return RevocationStatus{}, false, ErrRevocationNotFound
	}
	if err != nil {
		_ = tx.Rollback()
		return RevocationStatus{}, false, fixed("authz: the revocation record cannot be read", err)
	}
	if err := tenant.Commit(ctx, tx, t); err != nil {
		return RevocationStatus{}, false, err
	}
	status = RevocationStatus{ID: id}
	switch {
	case created.Before(r.clock.Now().Add(-r.retention)):
		status.State = RevocationExpired
	case discarded > 0:
		status.State = RevocationFailed
	case parked > 0:
		status.State = RevocationParked
	case !count.Valid || done < count.Int64 || token == "":
		status.State = RevocationPending
	default:
		status.State = RevocationComplete
		if status.Token, err = ParseToken(token); err != nil {
			return RevocationStatus{}, false, err
		}
	}
	return status, own, nil
}

// DefaultWaitCap is the longest wait of WaitFor when Config gives none (ST-SUP-RP06-LC24).
const DefaultWaitCap = 10 * time.Second

// DefaultWaiters is the most calls of WaitFor that wait at one time when Config gives none (ST-SUP-RP06-LC24).
const DefaultWaiters = 100

// DefaultTenantWaiters is the most calls of WaitFor of one tenant that wait at one time when Config gives none
// (ST-SUP-RP06-LC24).
const DefaultTenantWaiters = 10

// DefaultPrincipalWaiters is the most calls of WaitFor of one principal that wait at one time when Config gives none:
// fewer than DefaultTenantWaiters, so one principal with its own pending revocations leaves places for
// the other principals of its tenant (review of PR #428, L2).
const DefaultPrincipalWaiters = 4

// SharedWaitCallers is the most calls of one principal of a tenant for one revocation that share its one wait at
// one time; a call past it is over the limit, as a call that finds no place of a waiter limit (decision ST-SUP-Q238
// (c); security review of PR #63, L1).
const SharedWaitCallers = 16

// MaxPoll is the longest time between two reads of WaitFor: the time starts at the poll time and doubles after each
// read up to MaxPoll, so a long wait reads about once a second (ST-SUP-RP06-LC24).
const MaxPoll = time.Second

// The headers of a revocation in HTTP (ST-SUP-RC29-OC16, ST-SUP-RP10-LC35, ST-SUP-RP11-LC21).
const (
	// RevocationHeader is the response header that gives the state of a revocation: pending on the answer of a write.
	RevocationHeader = "Authz-Revocation"
	// RevocationLocationHeader is the response header of a write that gives the path of its revocation's status.
	RevocationLocationHeader = "Authz-Revocation-Location"
	// RevocationAfterHeader is the request header of a read that names the revocation of the caller's own write,
	// which the read waits for (ST-SUP-RP11-LC21).
	RevocationAfterHeader = "Authz-Revocation-After"
	// RevocationPath is the path of the revocation status route, before the identity of the revocation.
	RevocationPath = "/authz/revocations/"
)

// The gRPC metadata of a revocation, the forms of the HTTP headers in lower case (ST-SUP-RP10-LC40,
// ST-SUP-RP11-LC22, ST-SUP-Q163).
const (
	// RevocationMetadata is the header metadata that gives the state of a revocation: pending on the answer of a
	// command, and the last state that a query read.
	RevocationMetadata = "authz-revocation"
	// RevocationLocationMetadata is the header metadata of a command answer that gives the path of its revocation.
	RevocationLocationMetadata = "authz-revocation-location"
	// RevocationAfterMetadata is the request metadata of a query that names the revocation of the caller's write.
	RevocationAfterMetadata = "authz-revocation-after"
	// PreferMetadata is the request metadata that gives the wait preference, wait=N, as the HTTP header Prefer.
	PreferMetadata = "prefer"
)

// Current returns the revocation of the handle's transaction, and true, when a tuple write of any handle bound to the
// transaction made one; it returns false when the transaction enqueued no tuple. It writes nothing, so a caller reads
// it before the commit to answer the revocation's location (ST-SUP-RP10-LC35).
func (h *Handle) Current(ctx context.Context) (Revocation, bool, error) {
	var current sql.NullString
	if err := h.tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('"+revocationSetting+"', true)").Scan(&current); err != nil {
		return Revocation{}, false, errors.New("authz: the revocation of the transaction cannot be read")
	}
	if current.String == "" {
		return Revocation{}, false, nil
	}
	id, err := uuid.Parse(current.String)
	if err != nil {
		return Revocation{}, false, errors.New("authz: the revocation setting of the transaction is not an identity")
	}
	return Revocation{id: id}, true, nil
}

// WaitFor reads the status of the revocation id for tenant t and principal p, and while it is pending reads it again
// until it is no longer pending, wait ends, the wait cap ends or ctx ends, whichever comes first
// (ST-SUP-RP06-LC24). Each read is Status, in a short transaction of its own, so it holds no transaction and no
// pooled connection between two reads; the time between two reads starts at the poll time and doubles up to
// MaxPoll. At most the waiter limit of calls, at most the waiter limit of a tenant of the calls of one tenant, and at
// most the waiter limit of a principal of the calls of one principal of a tenant wait at one time: a call over a limit
// answers the first read at once, with OverLimit set in the status. The calls of one principal for one revocation
// share one wait, which holds one place of each limit and makes one poll, so many reads of one new object make one
// wait, and at most SharedWaitCallers calls share it: a call past them is over the limit too (decision ST-SUP-Q238
// (c)). allowed is the wait that the call allowed,
// which is the cap when the cap cut wait; it is zero when wait is not positive or the call is over a limit. It
// answers ErrRevocationNotFound to any other tenant and principal, as Status does, and also when the wait ends
// before a read found the revocation of t and p: it answers pending only after a read found it.
func (r *Runtime) WaitFor(ctx context.Context, t tenant.Tenant, p Principal, id uuid.UUID, wait time.Duration) (status RevocationStatus, allowed time.Duration, err error) {
	status, _, allowed, err = r.waitFor(ctx, t, p, id, wait, false)
	return status, allowed, err
}

// WaitInTenant is WaitFor for a revocation that any principal of tenant t made, such as the revocation of the create
// of a row that its maker gave to a second user, so the command or the read of the second user that names it in
// Authz-Revocation-After is decided on the tuples of the write (decision ST-SUP-Q206 (a), recommended; walkthrough
// 22, P3-A). The identity of the revocation is a random value that only the answer of the write gives, so it acts as
// a capability to wait in its tenant, and gives nothing more: own tells whether p made the write, and a caller MUST
// NOT give p the state of a revocation that is not its own. The length of the wait still shows a holder of the
// identity when the revocation of another principal of t completes, as a wait ends then: the time of the create that
// the identity names, in the same tenant only (security review of PR #488, L1). A revocation of another tenant is
// never read, and gives ErrRevocationNotFound at once, as an identity that no write made does. The waiter limits are
// those of t and p, the caller.
func (r *Runtime) WaitInTenant(ctx context.Context, t tenant.Tenant, p Principal, id uuid.UUID, wait time.Duration) (status RevocationStatus, own bool, allowed time.Duration, err error) {
	return r.waitFor(ctx, t, p, id, wait, true)
}

// OwnWritesMax is the most pending revocations of the caller that one call of WaitForOwn waits for: the newest ones
// (ST-SUP-RP06-LC27).
const OwnWritesMax = 16

// WaitForOwn waits for the pending revocations of the own writes of principal p in tenant t, as if the request had
// named each of them in Authz-Revocation-After (ST-SUP-RP06-LC27, decision ST-SUP-Q256 (a)). It reads, in a short
// read-only transaction of its own, the revocations that p made in t that are not complete, have no parked and no
// discarded tuple, and were made within the wait cap before now, at most OwnWritesMax of them, the newest first.
// Then it waits for each one through WaitFor, with the waiter limits of t and p, all of them together at most wait
// and at most the wait cap, and it holds no transaction and no pooled connection while it waits. It reads only
// the revocations of p in t, which Status already gives to p (ST-SUP-RP06-LC15), and it gives nothing but time: it
// tells the caller nothing of the revocations, so a caller with no pending write answers as one whose writes are
// complete. A revocation that is still pending at the end of the wait is no error. A wait over a waiter limit whose
// one read found the revocation still pending gives ErrRevocationPending (decision ST-SUP-Q238 (b)). A wait that
// is not positive waits for nothing and reads nothing.
func (r *Runtime) WaitForOwn(ctx context.Context, t tenant.Tenant, p Principal, wait time.Duration) error {
	if wait <= 0 {
		return nil
	}
	if p.IsZero() {
		return errors.New("authz: no principal")
	}
	ids, err := r.ownPending(ctx, t, p)
	if err != nil || len(ids) == 0 {
		return err
	}
	allowed := min(wait, r.waitCap)
	waitCtx, cancel := r.waitClock.WithTimeout(ctx, allowed)
	defer cancel()
	for _, id := range ids {
		status, _, err := r.WaitFor(waitCtx, t, p, id, allowed)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case waitCtx.Err() != nil:
			// The wait of all of them ended: the command decides as it does with no wait.
			return nil
		case errors.Is(err, ErrRevocationNotFound):
			// The retention removed it since the read: it is pending no more.
			continue
		case err != nil:
			return err
		case status.OverLimit && status.State == RevocationPending:
			return ErrRevocationPending
		}
	}
	return nil
}

// ownPending reads the identities of the pending revocations of WaitForOwn: those of principal p in tenant t that
// are not complete, have no parked and no discarded tuple and were made within the wait cap before now, at most
// OwnWritesMax, the newest first. The partial index authz_revocations_pending serves the read.
func (r *Runtime) ownPending(ctx context.Context, t tenant.Tenant, p Principal) ([]uuid.UUID, error) {
	tx, err := tenant.Begin(ctx, r.db, t, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id FROM "+r.schema+".authz_revocations WHERE tenant_id = $1 AND principal = $2"+
		" AND completed_at IS NULL AND parked = 0 AND discarded = 0 AND created_at > $3 ORDER BY created_at DESC LIMIT $4",
		t.ID(), p.subject.String(), r.clock.Now().Add(-r.waitCap), OwnWritesMax)
	if err != nil {
		_ = tx.Rollback()
		return nil, fixed("authz: the pending revocations cannot be read", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			_ = tx.Rollback()
			return nil, fixed("authz: the pending revocations cannot be read", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = tx.Rollback()
		return nil, fixed("authz: the pending revocations cannot be read", err)
	}
	if err := tenant.Commit(ctx, tx, t); err != nil {
		return nil, err
	}
	return ids, nil
}

// waitFor is WaitFor for the principal p alone, or WaitInTenant for any principal of tenant t when anyPrincipal is
// true. The calls of one principal of t for one revocation share one wait: the first call takes the places of the
// waiter limits and starts the one poll of the wait, and each later call joins it, takes no place and makes no read
// of its own, and ends at its own wait as before (decision ST-SUP-Q238 (c)).
func (r *Runtime) waitFor(ctx context.Context, t tenant.Tenant, p Principal, id uuid.UUID, wait time.Duration, anyPrincipal bool) (status RevocationStatus, own bool, allowed time.Duration, err error) {
	if wait <= 0 {
		status, own, err = r.status(ctx, t, p, id, anyPrincipal)
		return status, own, 0, err
	}
	if p.IsZero() {
		return RevocationStatus{}, false, 0, errors.New("authz: no principal")
	}
	s, first, ok := r.joinWait(ctx, t, p, id, anyPrincipal)
	if !ok {
		// Over a waiter limit: one read, and no wait. A pending status says so, so the caller answers it as a
		// revocation that is still pending (decision ST-SUP-Q238 (b)).
		status, own, err = r.status(ctx, t, p, id, anyPrincipal)
		if err == nil && status.State == RevocationPending {
			status.OverLimit = true
		}
		return status, own, 0, err
	}
	defer r.leaveWait(s)
	allowed = min(wait, r.waitCap)
	waitCtx, cancel := r.waitClock.WithTimeout(ctx, allowed)
	defer cancel()
	if first {
		go r.pollShared(s)
	}
	for {
		read, final, changed := r.sharedResult(s, &status, &own, &err)
		if final {
			if err != nil {
				return RevocationStatus{}, false, allowed, err
			}
			return status, own, allowed, nil
		}
		select {
		case <-changed:
			continue
		case <-waitCtx.Done():
		}
		// The end of the wait and a read can come at one time, and select then takes either. The answer is that of
		// the last read before the end, so the result of s is read again here, and not taken from before the select
		// (flaky ST-SUP-RP06-LC26-T02; ST-SUP-RP06-LC24-T07).
		if read, final, _ = r.sharedResult(s, &status, &own, &err); final {
			if err != nil {
				return RevocationStatus{}, false, allowed, err
			}
			return status, own, allowed, nil
		}
		if !read {
			// The wait ended before a read found the revocation of t and p: the call cannot tell it from one that
			// is not theirs.
			if ctx.Err() != nil {
				return RevocationStatus{}, false, allowed, ctx.Err()
			}
			return RevocationStatus{}, false, allowed, ErrRevocationNotFound
		}
		if ctx.Err() == nil && allowed == r.waitCap {
			pendingPastCap(ctx, r.waitCap)
		}
		return status, own, allowed, ctx.Err()
	}
}

// sharedResult gives the result of the last read of the shared wait s: the status, own and err of that read, read
// and final as sharedWait states them, and the channel that the next read closes.
func (r *Runtime) sharedResult(s *sharedWait, status *RevocationStatus, own *bool, err *error) (read, final bool, changed chan struct{}) {
	r.waitingMu.Lock()
	defer r.waitingMu.Unlock()
	*status, *own, *err = s.status, s.own, s.err
	return s.read, s.final, s.changed
}

// sharedWait is the one wait of the calls of one principal of a tenant for one revocation (decision ST-SUP-Q238
// (c)). It holds one place of each waiter limit while a call waits on it, and one poll reads the status for all of
// them. The fields after key are guarded by the waitingMu of the runtime.
type sharedWait struct {
	key          string
	tenant       tenant.Tenant
	principal    Principal
	id           uuid.UUID
	anyPrincipal bool
	ctx          context.Context
	cancel       context.CancelFunc

	// callers counts the calls that wait on it now; the last one to leave gives back its places and stops its poll.
	callers int
	// changed is closed and made again after each read, so the waiting calls see its result.
	changed chan struct{}
	// read is true once a read found the revocation of the tenant and the principal; status and own are of the
	// last read.
	read   bool
	status RevocationStatus
	own    bool
	// final is true once a read found the revocation no longer pending, or failed with err.
	final bool
	err   error
}

// sharedKey is the key of the wait of principal p of tenant t for the revocation id in Runtime.shared.
func sharedKey(t tenant.Tenant, p Principal, id uuid.UUID, anyPrincipal bool) string {
	return waiterKey(t, p) + "\x00" + id.String() + "\x00" + strconv.FormatBool(anyPrincipal)
}

// joinWait joins the wait of principal p of tenant t for the revocation id that waits now, or else takes the places
// of a new one. first tells that the call made the wait and starts its poll; ok is false when the call is over a
// waiter limit and holds no place, or the wait has SharedWaitCallers calls.
func (r *Runtime) joinWait(ctx context.Context, t tenant.Tenant, p Principal, id uuid.UUID, anyPrincipal bool) (s *sharedWait, first, ok bool) {
	key := sharedKey(t, p, id, anyPrincipal)
	r.waitingMu.Lock()
	defer r.waitingMu.Unlock()
	if s = r.shared[key]; s != nil {
		if s.callers >= SharedWaitCallers {
			// The calls that join one wait hold no place of a limit, so this cap bounds them, and the call past
			// it is over the limit (security review of PR #63, L1).
			return nil, false, false
		}
		s.callers++
		return s, false, true
	}
	if !r.takePlaces(t, p) {
		return nil, false, false
	}
	// The poll outlives the call that started it while other calls wait on it, so it keeps the values of the
	// call's context, such as its trace, and not its end.
	pollCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s = &sharedWait{key: key, tenant: t, principal: p, id: id, anyPrincipal: anyPrincipal, ctx: pollCtx, cancel: cancel,
		callers: 1, changed: make(chan struct{})}
	r.shared[key] = s
	return s, true, true
}

// leaveWait ends the wait of one call on s; the last call stops the poll and gives back the places.
func (r *Runtime) leaveWait(s *sharedWait) {
	r.waitingMu.Lock()
	s.callers--
	last := s.callers == 0
	if last {
		s.cancel()
		if r.shared[s.key] == s {
			delete(r.shared, s.key)
		}
		r.givePlaces(s.tenant, s.principal)
	}
	r.waitingMu.Unlock()
}

// pollShared is the one poll of the shared wait s: it reads the status and, while it is pending, reads it again
// with a time between two reads that starts at the poll time and doubles up to MaxPoll, until it is no longer
// pending, a read fails or the last call of s leaves. Each read is Status, in a short transaction of its own.
func (r *Runtime) pollShared(s *sharedWait) {
	poll := r.poll
	for {
		r.waitReads.Add(1)
		status, own, err := r.status(s.ctx, s.tenant, s.principal, s.id, s.anyPrincipal)
		if s.ctx.Err() != nil {
			return
		}
		r.waitingMu.Lock()
		switch {
		case err != nil:
			s.final, s.err = true, err
		default:
			s.read, s.status, s.own = true, status, own
			s.final = status.State != RevocationPending
		}
		if s.final && r.shared[s.key] == s {
			// A call that comes now starts a wait of its own, which reads the status again.
			delete(r.shared, s.key)
		}
		close(s.changed)
		s.changed = make(chan struct{})
		final := s.final
		r.waitingMu.Unlock()
		if final {
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-r.waitClock.After(poll):
		}
		poll = nextPoll(poll)
	}
}

// nextPoll is the time between two reads of WaitFor after one of poll: twice poll, at most MaxPoll, and never less
// than poll.
func nextPoll(poll time.Duration) time.Duration {
	if poll >= MaxPoll {
		return poll
	}
	return min(2*poll, MaxPoll)
}

// pendingLog holds back the warning of a revocation that stayed pending past the wait cap to one line in each
// LogEvery.
var pendingLog = NewCauseLog(nil)

// PendingPastCapEvent is the event name of the warning that a revocation stayed pending for the whole wait cap.
const PendingPastCapEvent = "authz.revocation.pending_past_cap"

// pendingPastCap logs a warning that a wait for a revocation used the whole wait cap and the revocation is still
// pending, at most one line in each LogEvery with the count of the lines held back. Only the relay, which the worker
// mode runs, makes a revocation complete, so the line names that as the first thing to check. It holds no tenant,
// principal or identity of a revocation.
func pendingPastCap(ctx context.Context, waitCap time.Duration) {
	if ok, held := pendingLog.Allow(PendingPastCapEvent); ok {
		slog.WarnContext(ctx, "authz: a revocation stayed pending past the wait cap; check that the relay runs (the worker mode) and that the destination authz is not parked", otel.SlogEventKey, "authz.revocation.pending_past_cap",
			"event", PendingPastCapEvent, "wait_cap_seconds", waitCap.Seconds(), "held_back", held)
	}
}

// startWait takes a place of the waiter limit, of the waiter limit of tenant t and of the waiter limit of principal p,
// and tells whether it took all three; when it did not, it holds none.
func (r *Runtime) startWait(t tenant.Tenant, p Principal) bool {
	r.waitingMu.Lock()
	defer r.waitingMu.Unlock()
	return r.takePlaces(t, p)
}

// takePlaces is startWait with waitingMu held.
func (r *Runtime) takePlaces(t tenant.Tenant, p Principal) bool {
	select {
	case r.waiters <- struct{}{}:
	default:
		return false
	}
	principal := p.Subject().String()
	if r.waiting[t.ID()] >= r.tenantWaiters || r.waitingPrincipal[principal] >= r.principalWaiters {
		<-r.waiters
		return false
	}
	r.waiting[t.ID()]++
	r.waitingPrincipal[principal]++
	return true
}

// waiterKey is the key of principal p of tenant t, the start of the key of a shared wait.
func waiterKey(t tenant.Tenant, p Principal) string {
	return t.ID() + "\x00" + p.Subject().String()
}

// endWait gives back the places that startWait took for tenant t and principal p.
func (r *Runtime) endWait(t tenant.Tenant, p Principal) {
	r.waitingMu.Lock()
	defer r.waitingMu.Unlock()
	r.givePlaces(t, p)
}

// givePlaces is endWait with waitingMu held.
func (r *Runtime) givePlaces(t tenant.Tenant, p Principal) {
	if r.waiting[t.ID()]--; r.waiting[t.ID()] <= 0 {
		delete(r.waiting, t.ID())
	}
	principal := p.Subject().String()
	if r.waitingPrincipal[principal]--; r.waitingPrincipal[principal] <= 0 {
		delete(r.waitingPrincipal, principal)
	}
	<-r.waiters
}

// PreferWait reads the wait preference of RFC 7240 from the Prefer headers of a request: the seconds of the first
// wait=N, and true; false when no Prefer header holds a wait of whole, non-negative seconds.
func PreferWait(header http.Header) (time.Duration, bool) {
	for _, value := range header.Values("Prefer") {
		for _, preference := range strings.Split(value, ",") {
			token, _, _ := strings.Cut(preference, ";")
			name, seconds, ok := strings.Cut(strings.TrimSpace(token), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "wait") {
				continue
			}
			n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(seconds), `"`))
			if err != nil || n < 0 || n > 3600 {
				return 0, false
			}
			return time.Duration(n) * time.Second, true
		}
	}
	return 0, false
}

// Wait is Status that waits until the state is no longer pending or ctx ends; when ctx ends it returns the pending
// status and no error (ST-SUP-RP06-LC12). It holds no transaction between two reads. It is refused inside the
// transaction that made the revocation, before the commit.
func (h *Handle) Wait(ctx context.Context, revocation Revocation) (RevocationStatus, error) {
	var one int
	err := h.tx.QueryRowContext(ctx, "SELECT 1").Scan(&one)
	if err == nil {
		return RevocationStatus{}, ErrWaitBeforeCommit
	}
	if !errors.Is(err, sql.ErrTxDone) {
		return RevocationStatus{}, errors.New("authz: Wait cannot tell that the transaction ended")
	}
	r := h.runtime
	pending := RevocationStatus{ID: revocation.id, State: RevocationPending}
	for {
		status, err := r.Status(ctx, h.tenant, h.principal, revocation.id)
		if err != nil {
			if ctx.Err() != nil {
				return pending, nil
			}
			return RevocationStatus{}, err
		}
		if status.State != RevocationPending {
			return status, nil
		}
		timer := time.NewTimer(r.poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return status, nil
		case <-timer.C:
		}
	}
}

// quoteName quotes one SQL name, such as a schema, a table or a role, and refuses an empty name or one that holds a
// control character or is not valid UTF-8.
func quoteName(kind, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("authz: no %s", kind)
	}
	if !cleanText(name) {
		return "", fmt.Errorf("authz: the %s holds a control character or is not valid UTF-8", kind)
	}
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`, nil
}

// migrationText creates the revocation floor and the revocation records (ST-SUP-RP06-LC21). It first refuses a
// runtime role that is a member of the relay login role. The floor holds one row and no tenant: the runtime role may
// read it, and the relay login role may update it and nothing else. The revocation records are tenant-owned, with
// row-level security enabled and forced: the runtime role may read them and insert a new revocation and its tuples,
// never a count or a token. The counts and the token change only through the function authz_revocation_state, which
// the NOLOGIN outbox relay role of the service owns, apart from the relay login role, and which the outbox state hook
// calls. The outbox relay role makes both functions itself, under SET LOCAL ROLE, with CREATE on the schema only
// while it makes them, so the owner needs only SET membership in it.
// The function reads the state of the outbox message through the one relay policy of the queue table, and counts a
// change only when the message has the destination authz and is in the state the hook reports; it refuses the state
// done unless session_user is a hook role, and refuses to run under an isolation other than READ COMMITTED. Status
// never reads the outbox.
// tenantWalled gives the row-level security and the tenant policy <table>_tenant of the authorization table table in
// the schema of the text, each read in the catalog first, so a run of the migration job that changes nothing takes no
// lock on the table that conflicts with a request of the running release; a missing or changed policy is made again.
// The index and the constraint trigger of the revocation tuples are read in the catalog first in the same way.
func tenantWalled(table string) string {
	relation := "{{schema_quoted_text}} || '." + table + "'"
	return catalogfirst.Unless(catalogfirst.RowSecurity(relation), "ALTER TABLE {{schema}}."+table+" ENABLE ROW LEVEL SECURITY;\nALTER TABLE {{schema}}."+table+" FORCE ROW LEVEL SECURITY;") +
		catalogfirst.Unless(catalogfirst.Policy{Relation: relation, Name: table + "_tenant", Command: catalogfirst.EveryCommand, Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm}.Holds(),
			"DROP POLICY IF EXISTS "+table+"_tenant ON {{schema}}."+table+";\nCREATE POLICY "+table+"_tenant ON {{schema}}."+table+"\n"+
				"\tUSING (tenant_id = pg_catalog.current_setting('app.tenant', true))\n\tWITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));")
}

var migrationText = `DO $do$
DECLARE
	v_role text;
BEGIN
	FOREACH v_role IN ARRAY ARRAY[{{relay_text}}, {{outbox_relay_text}}] || {{hook_array}} LOOP
		IF pg_catalog.pg_has_role({{runtime_text}}, v_role, 'MEMBER') THEN
			RAISE EXCEPTION 'authz: the runtime role % is a member of the role %', {{runtime_text}}, v_role;
		END IF;
	END LOOP;
END $do$;

CREATE TABLE IF NOT EXISTS {{schema}}.authz_floor (
	only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
	token text NOT NULL DEFAULT '' CHECK (octet_length(token) <= 4096),
	sequence bigint NOT NULL DEFAULT 0
);
INSERT INTO {{schema}}.authz_floor (only_row) VALUES (true) ON CONFLICT (only_row) DO NOTHING;
REVOKE ALL ON {{schema}}.authz_floor FROM PUBLIC;
GRANT SELECT ON {{schema}}.authz_floor TO {{runtime_role}}, {{relay_role}}, {{outbox_relay}};
GRANT UPDATE (token, sequence) ON {{schema}}.authz_floor TO {{relay_role}};

CREATE TABLE IF NOT EXISTS {{schema}}.authz_revocations (
	id uuid PRIMARY KEY,
	tenant_id text NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 255),
	principal text NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 1200),
	tuple_count bigint CHECK (tuple_count >= 1),
	done bigint NOT NULL DEFAULT 0 CHECK (done >= 0),
	parked bigint NOT NULL DEFAULT 0 CHECK (parked >= 0),
	discarded bigint NOT NULL DEFAULT 0 CHECK (discarded >= 0),
	token text NOT NULL DEFAULT '' CHECK (octet_length(token) <= 4096),
	created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
	completed_at timestamptz
);
` + tenantWalled("authz_revocations") + `REVOKE ALL ON {{schema}}.authz_revocations FROM PUBLIC;
GRANT SELECT ON {{schema}}.authz_revocations TO {{runtime_role}}, {{outbox_relay}};
GRANT INSERT (id, tenant_id, principal, tuple_count) ON {{schema}}.authz_revocations TO {{runtime_role}};
GRANT UPDATE (tuple_count, done, parked, discarded, token, completed_at) ON {{schema}}.authz_revocations TO {{outbox_relay}};

CREATE TABLE IF NOT EXISTS {{schema}}.authz_revocation_tuples (
	message_id uuid PRIMARY KEY,
	revocation_id uuid NOT NULL REFERENCES {{schema}}.authz_revocations (id),
	tenant_id text NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 255),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'done', 'parked', 'discarded'))
);
` + catalogfirst.Unless(catalogfirst.Exists("{{schema_quoted_text}} || '.authz_revocation_tuples_revocation'"),
	"CREATE INDEX IF NOT EXISTS authz_revocation_tuples_revocation ON {{schema}}.authz_revocation_tuples (revocation_id);") + `` + tenantWalled("authz_revocation_tuples") + `REVOKE ALL ON {{schema}}.authz_revocation_tuples FROM PUBLIC;
GRANT SELECT ON {{schema}}.authz_revocation_tuples TO {{runtime_role}}, {{outbox_relay}};
GRANT INSERT (message_id, revocation_id, tenant_id) ON {{schema}}.authz_revocation_tuples TO {{runtime_role}};
GRANT UPDATE (state) ON {{schema}}.authz_revocation_tuples TO {{outbox_relay}};
GRANT USAGE ON SCHEMA {{schema}} TO {{outbox_relay}};

-- The outbox relay role makes the two functions itself, so the role that runs the text needs only SET membership in
-- it. CREATE on the schema is given for that alone and taken back below, in the same transaction.
SELECT pg_catalog.set_config('stego.authz_migration_role', CURRENT_USER, true),
	pg_catalog.set_config('stego.authz_relay_create', '', true);
DO $do$ BEGIN
	IF NOT pg_catalog.pg_has_role(CURRENT_USER, {{outbox_relay_text}}, 'SET') THEN
		RAISE EXCEPTION 'authz: the migration role % needs membership in % WITH SET TRUE', CURRENT_USER, {{outbox_relay_text}};
	END IF;
	IF NOT pg_catalog.has_schema_privilege({{outbox_relay_text}}, {{schema_text}}, 'CREATE') THEN
		EXECUTE 'GRANT CREATE ON SCHEMA ' || {{schema_quoted_text}} || ' TO {{outbox_relay}}';
		PERFORM pg_catalog.set_config('stego.authz_relay_create', 'granted', true);
	END IF;
END $do$;
SET LOCAL ROLE {{outbox_relay}};

-- A tuple row must name an authz outbox message of its own revocation, of its tenant, and both the message and the
-- revocation must be written by the same transaction as the row, so the runtime role cannot stall a revocation with
-- extra tuple rows. The check runs at the commit, after Enqueue wrote the message.
CREATE OR REPLACE FUNCTION {{schema}}.authz_revocation_tuple_check() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_epoch bigint := (pg_catalog.pg_current_xact_id()::text::bigint >> 32) << 32;
BEGIN
	PERFORM 1 FROM stego_outbox.messages AS m, {{schema}}.authz_revocations AS r
		WHERE m.id = NEW.message_id AND m.destination = 'authz' AND m.group_id = NEW.revocation_id::text
			AND m.tenant_id = NEW.tenant_id AND r.id = NEW.revocation_id AND r.tenant_id = NEW.tenant_id
			AND pg_catalog.pg_xact_status((v_epoch | m.xmin::text::bigint)::text::xid8) = 'in progress'
			AND pg_catalog.pg_xact_status((v_epoch | r.xmin::text::bigint)::text::xid8) = 'in progress';
	IF NOT FOUND THEN
		RAISE EXCEPTION 'authz: a tuple row names no authz message of its revocation from the same transaction';
	END IF;
	RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION {{schema}}.authz_revocation_tuple_check() FROM PUBLIC;

CREATE OR REPLACE FUNCTION {{schema}}.authz_revocation_state(p_message uuid, p_revocation uuid, p_state text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_tenant text := pg_catalog.current_setting('app.tenant', true);
	v_old text;
	v_count bigint;
BEGIN
	IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
		RAISE EXCEPTION 'authz_revocation_state: the transaction is not READ COMMITTED';
	END IF;
	IF p_state = 'done' AND NOT (SESSION_USER = ANY ({{hook_array}}::name[])) THEN
		RAISE EXCEPTION 'authz_revocation_state: only a hook role may report the state done';
	END IF;
	IF p_state IS NULL OR p_state NOT IN ('pending', 'done', 'parked', 'discarded') OR v_tenant IS NULL OR v_tenant = '' THEN
		RETURN false;
	END IF;
	PERFORM 1 FROM stego_outbox.messages AS m
		WHERE m.id = p_message AND m.destination = 'authz' AND m.state = p_state AND m.group_id = p_revocation::text
			AND m.tenant_id = v_tenant;
	IF NOT FOUND THEN
		RETURN false;
	END IF;
	SELECT t.state INTO v_old FROM {{schema}}.authz_revocation_tuples AS t
		WHERE t.message_id = p_message AND t.revocation_id = p_revocation AND t.tenant_id = v_tenant FOR UPDATE;
	IF NOT FOUND OR v_old = p_state OR v_old = 'done' OR v_old = 'discarded' THEN
		RETURN false;
	END IF;
	UPDATE {{schema}}.authz_revocation_tuples SET state = p_state WHERE message_id = p_message;
	SELECT pg_catalog.count(*) INTO v_count FROM {{schema}}.authz_revocation_tuples AS t
		WHERE t.revocation_id = p_revocation;
	UPDATE {{schema}}.authz_revocations AS r SET
		tuple_count = v_count,
		done = r.done + (p_state = 'done')::int,
		parked = r.parked + (p_state = 'parked')::int - (v_old = 'parked')::int,
		discarded = r.discarded + (p_state = 'discarded')::int
		WHERE r.id = p_revocation AND r.tenant_id = v_tenant;
	UPDATE {{schema}}.authz_revocations AS r SET
		token = (SELECT f.token FROM {{schema}}.authz_floor AS f WHERE f.only_row),
		completed_at = pg_catalog.now()
		WHERE r.id = p_revocation AND r.tenant_id = v_tenant AND r.done = r.tuple_count AND r.token = '';
	RETURN true;
END
$$;
REVOKE ALL ON FUNCTION {{schema}}.authz_revocation_state(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.authz_revocation_state(uuid, uuid, text) TO {{runtime_role}};
{{hook_grants}}
-- The role that runs the text makes the trigger, which needs EXECUTE on the trigger function; PostgreSQL calls a
-- trigger function only as a trigger. Then it takes its own role back and the CREATE that it gave. Both role changes
-- are local to the transaction, so the role of the session is the same after it.
DO $do$
DECLARE
	v_role text := pg_catalog.current_setting('stego.authz_migration_role');
BEGIN
	EXECUTE 'GRANT EXECUTE ON FUNCTION ' || {{schema_quoted_text}} || '.authz_revocation_tuple_check() TO ' || pg_catalog.quote_ident(v_role);
	EXECUTE pg_catalog.format('SET LOCAL ROLE %I', v_role);
	IF pg_catalog.current_setting('stego.authz_relay_create') = 'granted' THEN
		EXECUTE 'REVOKE CREATE ON SCHEMA ' || {{schema_quoted_text}} || ' FROM {{outbox_relay}}';
	END IF;
END
$do$;
` + catalogfirst.Unless(catalogfirst.Trigger{Relation: "{{schema_quoted_text}} || '.authz_revocation_tuples'", Name: "authz_revocation_tuple_check",
	Function: "{{schema_quoted_text}} || '.authz_revocation_tuple_check()'", Type: catalogfirst.Row | catalogfirst.Insert, Deferred: true}.Holds(),
	`DROP TRIGGER IF EXISTS authz_revocation_tuple_check ON {{schema}}.authz_revocation_tuples;
CREATE CONSTRAINT TRIGGER authz_revocation_tuple_check AFTER INSERT ON {{schema}}.authz_revocation_tuples
	DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {{schema}}.authz_revocation_tuple_check();`)

// Migration returns the SQL text that creates the revocation floor authz_floor, the revocation records and the
// function of the outbox state hook in schema, for the migration job to run as the owner role after the migration of
// the outbox runtime, whose table the function reads (ST-SUP-RP06-LC21). The functions belong to outboxRelayRole,
// the NOLOGIN relay role of this service alone, <service role prefix>_outbox_relay, which the outbox migration
// names; the owner role needs the membership WITH SET TRUE that the outbox migration names, and no INHERIT.
// runtimeRole is the role the service runs as; relayRole is the login role of the relay, which may update the floor
// and nothing else; hookRoles are the roles that call the outbox state hook, such as the outbox worker role, and
// only they may report the state done. It refuses a runtime role that equals the relay login role, a relay login
// role that equals a hook role, no hook role, and an outbox relay role that is not a lower-case SQL name ending
// with outbox.RelaySuffix or that equals one of the other roles; the text refuses a runtime role that is a member of
// the relay login role or of the outbox relay role before it creates anything. The text runs again with no error on a database that it made: each table and
// index is made only when it is missing, the floor row only once, each function is replaced, and row-level security,
// the trigger and each policy are read in the catalog first and made again only when they differ, so the migration
// job can run on every release and a run with nothing to change takes no strong lock on a table (ST-SUP-RP14-LC03). Run it in one
// transaction.
func Migration(schema, runtimeRole, relayRole, outboxRelayRole string, hookRoles ...string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRuntime, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	quotedRelay, err := quoteName("relay role", relayRole)
	if err != nil {
		return "", err
	}
	if runtimeRole == relayRole {
		return "", fmt.Errorf("authz: the runtime role %s and the relay role %s must be two roles", quotedRuntime, quotedRelay)
	}
	if len(hookRoles) == 0 {
		return "", errors.New("authz: the migration needs at least one hook role")
	}
	if !outboxRelayPattern.MatchString(outboxRelayRole) || !strings.HasSuffix(outboxRelayRole, outbox.RelaySuffix) ||
		outboxRelayRole == outbox.RelaySuffix[1:] {
		return "", fmt.Errorf("authz: the outbox relay role %q is not a <service role prefix>%s role", outboxRelayRole, outbox.RelaySuffix)
	}
	for _, role := range append([]string{runtimeRole, relayRole}, hookRoles...) {
		if role == outboxRelayRole {
			return "", fmt.Errorf("authz: the outbox relay role %s must be a role apart from the runtime, relay and hook roles", outboxRelayRole)
		}
	}
	for _, role := range hookRoles {
		if role == runtimeRole {
			return "", fmt.Errorf("authz: the runtime role %s and the hook role %s must be two roles", quotedRuntime, quotedRuntime)
		}
	}
	var grants strings.Builder
	var hooks []string
	for _, role := range hookRoles {
		quoted, err := quoteName("hook role", role)
		if err != nil {
			return "", err
		}
		if role == relayRole {
			return "", fmt.Errorf("authz: the relay role %s and the hook role %s must be two roles", quotedRelay, quoted)
		}
		grants.WriteString("GRANT EXECUTE ON FUNCTION " + quotedSchema + ".authz_revocation_state(uuid, uuid, text) TO " + quoted + ";\n")
		hooks = append(hooks, sqlText(role))
	}
	return strings.NewReplacer("{{schema}}", quotedSchema, "{{runtime_role}}", quotedRuntime,
		"{{relay_role}}", quotedRelay, "{{runtime_text}}", sqlText(runtimeRole), "{{relay_text}}", sqlText(relayRole),
		"{{outbox_relay}}", `"`+outboxRelayRole+`"`, "{{outbox_relay_text}}", sqlText(outboxRelayRole), "{{schema_text}}", sqlText(schema), "{{schema_quoted_text}}", sqlText(quotedSchema),
		"{{hook_array}}", "ARRAY["+strings.Join(hooks, ", ")+"]", "{{hook_grants}}", grants.String()).Replace(migrationText), nil
}

// PendingIndex is the lookup index of the pending revocations of a principal on authz_revocations, which
// WaitForOwn reads (ST-SUP-RP06-LC27, decision ST-SUP-Q256 (a)). BuildPendingIndex builds it, apart from Migration.
const PendingIndex = "authz_revocations_pending"

// pendingIndexPredicate is the predicate of PendingIndex as pg_get_expr gives it.
const pendingIndexPredicate = "((completed_at IS NULL) AND (parked = 0) AND (discarded = 0))"

// pendingIndexTail is the definition of PendingIndex after its table, as pg_get_indexdef gives it.
const pendingIndexTail = " USING btree (tenant_id, principal, created_at DESC) WHERE " + pendingIndexPredicate

// BuildPendingIndex builds PendingIndex on the table authz_revocations of schema, on conn, with CREATE INDEX
// CONCURRENTLY, so the build blocks no write, such as the revocation that each write command inserts (security
// review sec-106, L1). conn must hold no open transaction and act as the owner of the table, as the migration job
// does after Migration. It reads the catalog first: a valid index of the definition is no change, and the call then
// takes no lock. An index of that name that is not valid, which a build that failed or stopped part way left, or
// that has another definition, is dropped with DROP INDEX CONCURRENTLY and built again. When the build fails, it
// tries to drop the invalid index that the build left, and gives the error of the build; an invalid index that
// stays, such as when the end of ctx closed conn, is dropped and built again by the next run.
func BuildPendingIndex(ctx context.Context, conn *sql.Conn, schema string) error {
	quoted, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	index, table := quoted+"."+PendingIndex, quoted+".authz_revocations"
	state := func() (exists, done bool, err error) {
		var valid bool
		var definition string
		err = conn.QueryRowContext(ctx, "SELECT i.indisvalid, pg_catalog.pg_get_indexdef(i.indexrelid) FROM pg_catalog.pg_index AS i"+
			" WHERE i.indexrelid = pg_catalog.to_regclass($1) AND i.indrelid = pg_catalog.to_regclass($2)", index, table).Scan(&valid, &definition)
		if errors.Is(err, sql.ErrNoRows) {
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
		return true, valid && strings.HasSuffix(definition, pendingIndexTail), nil
	}
	exists, done, err := state()
	switch {
	case err != nil:
		return err
	case done:
		return nil
	case exists:
		if _, err := conn.ExecContext(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+index); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, "CREATE INDEX CONCURRENTLY IF NOT EXISTS "+PendingIndex+" ON "+table+
		" (tenant_id, principal, created_at DESC) WHERE completed_at IS NULL AND parked = 0 AND discarded = 0"); err != nil {
		if _, dropErr := conn.ExecContext(context.WithoutCancel(ctx), "DROP INDEX CONCURRENTLY IF EXISTS "+index); dropErr != nil {
			return errors.Join(err, dropErr)
		}
		return err
	}
	if _, done, err = state(); err != nil {
		return err
	}
	if !done {
		return fmt.Errorf("authz: the index %s does not have its definition after its build", PendingIndex)
	}
	return nil
}

// Manifest gives what the code of the revocation floor and the revocation records needs of the database that
// Migration makes in schema for the same roles (ST-SUP-RP06-LC23, ST-SUP-RP15-LC01): the tables authz_floor,
// authz_revocations and authz_revocation_tuples with their columns, checks, keys and foreign key, row-level security
// with the tenant policy for every role on the two revocation tables, the exact grants of each table and its columns,
// the trigger authz_revocation_tuple_check, and the function authz_revocation_state; both functions are SECURITY
// DEFINER with their fixed search path and owned by outboxRelayRole, and EXECUTE on authz_revocation_state goes to
// runtimeRole and the hook roles only; CREATE on schema goes to no role but its owner and the owner of the manifest.
// schema is a lower-case SQL name that needs no quotes, such as stego. Manifest
// refuses the roles that Migration refuses.
func Manifest(schema, runtimeRole, relayRole, outboxRelayRole string, hookRoles ...string) (manifest.Manifest, error) {
	if !outboxRelayPattern.MatchString(schema) {
		return manifest.Manifest{}, fmt.Errorf("authz: %q is not a schema name the manifest accepts", schema)
	}
	text, err := Migration(schema, runtimeRole, relayRole, outboxRelayRole, hookRoles...)
	if err != nil {
		return manifest.Manifest{}, err
	}
	source := func(signature string) (string, error) {
		_, rest, found := strings.Cut(text, "CREATE OR REPLACE FUNCTION \""+schema+"\"."+signature)
		_, body, opened := strings.Cut(rest, "AS $$")
		src, _, closed := strings.Cut(body, "$$")
		if !found || !opened || !closed {
			return "", fmt.Errorf("authz: the migration has no function %s", signature)
		}
		return src, nil
	}
	checkSource, err := source("authz_revocation_tuple_check()")
	if err != nil {
		return manifest.Manifest{}, err
	}
	stateSource, err := source("authz_revocation_state(")
	if err != nil {
		return manifest.Manifest{}, err
	}
	column := func(name, typ string, notNull bool) manifest.Column {
		return manifest.Column{Name: name, Type: typ, NotNull: notNull}
	}
	withDefault := func(c manifest.Column, def string) manifest.Column { c.Default = def; return c }
	check := func(table, column, definition string) manifest.Constraint {
		return manifest.Constraint{Name: table + "_" + column + "_check", Kind: manifest.KindCheck, Definition: definition}
	}
	key := func(table, column string) manifest.Constraint {
		return manifest.Constraint{Name: table + "_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (" + column + ")"}
	}
	tenant := "CHECK (((octet_length(tenant_id) >= 1) AND (octet_length(tenant_id) <= 255)))"
	token := "CHECK ((octet_length(token) <= 4096))"
	wall := "(tenant_id = current_setting('app.tenant'::text, true))"
	tenantPolicy := func(table string) []manifest.Policy {
		return []manifest.Policy{{Name: table + "_tenant", Command: manifest.CommandAll, Using: wall, WithCheck: wall}}
	}
	timestamp := "timestamp with time zone"
	config := []string{"search_path=pg_catalog, pg_temp"}
	floor := manifest.Table{Schema: schema, Name: "authz_floor",
		Columns: []manifest.Column{withDefault(column("only_row", "boolean", true), "true"), withDefault(column("token", "text", true), "''::text"),
			withDefault(column("sequence", "bigint", true), "0")},
		Constraints: []manifest.Constraint{key("authz_floor", "only_row"), check("authz_floor", "only_row", "CHECK (only_row)"), check("authz_floor", "token", token)},
		Indexes:     []manifest.Index{{Name: "authz_floor_pkey", Columns: []string{"only_row"}}},
		CheckGrants: true, Grants: []manifest.Grant{
			{Role: runtimeRole, Privileges: []string{"SELECT"}}, {Role: relayRole, Privileges: []string{"SELECT"}},
			{Role: outboxRelayRole, Privileges: []string{"SELECT"}}, {Role: relayRole, Privileges: []string{"UPDATE"}, Columns: []string{"token", "sequence"}},
		}}
	revocations := manifest.Table{Schema: schema, Name: "authz_revocations",
		Columns: []manifest.Column{column("id", "uuid", true), column("tenant_id", "text", true), column("principal", "text", true),
			column("tuple_count", "bigint", false), withDefault(column("done", "bigint", true), "0"), withDefault(column("parked", "bigint", true), "0"),
			withDefault(column("discarded", "bigint", true), "0"), withDefault(column("token", "text", true), "''::text"), withDefault(column("created_at", timestamp, true), "now()"), column("completed_at", timestamp, false)},
		Constraints: []manifest.Constraint{key("authz_revocations", "id"), check("authz_revocations", "tenant_id", tenant),
			check("authz_revocations", "principal", "CHECK (((octet_length(principal) >= 1) AND (octet_length(principal) <= 1200)))"),
			check("authz_revocations", "tuple_count", "CHECK ((tuple_count >= 1))"), check("authz_revocations", "done", "CHECK ((done >= 0))"),
			check("authz_revocations", "parked", "CHECK ((parked >= 0))"), check("authz_revocations", "discarded", "CHECK ((discarded >= 0))"),
			check("authz_revocations", "token", token)},
		// The lookup index of the pending revocations of a principal, which WaitForOwn reads and BuildPendingIndex
		// builds (ST-SUP-RP06-LC27, decision ST-SUP-Q256 (a)).
		Indexes: []manifest.Index{{Name: "authz_revocations_pkey", Columns: []string{"id"}},
			{Name: PendingIndex, Columns: []string{"tenant_id", "principal", "created_at"}, Predicate: pendingIndexPredicate, Lookup: true}},
		RowSecurity: true, Policies: tenantPolicy("authz_revocations"),
		CheckGrants: true, Grants: []manifest.Grant{
			{Role: runtimeRole, Privileges: []string{"SELECT"}}, {Role: outboxRelayRole, Privileges: []string{"SELECT"}},
			{Role: runtimeRole, Privileges: []string{"INSERT"}, Columns: []string{"id", "tenant_id", "principal", "tuple_count"}},
			{Role: outboxRelayRole, Privileges: []string{"UPDATE"}, Columns: []string{"tuple_count", "done", "parked", "discarded", "token", "completed_at"}},
		}}
	tuples := manifest.Table{Schema: schema, Name: "authz_revocation_tuples",
		Columns: []manifest.Column{column("message_id", "uuid", true), column("revocation_id", "uuid", true), column("tenant_id", "text", true),
			withDefault(column("state", "text", true), "'pending'::text")},
		Constraints: []manifest.Constraint{key("authz_revocation_tuples", "message_id"),
			{Name: "authz_revocation_tuples_revocation_id_fkey", Kind: manifest.KindForeignKey,
				Definition: "FOREIGN KEY (revocation_id) REFERENCES " + schema + ".authz_revocations(id)"},
			check("authz_revocation_tuples", "tenant_id", tenant),
			check("authz_revocation_tuples", "state", "CHECK ((state = ANY (ARRAY['pending'::text, 'done'::text, 'parked'::text, 'discarded'::text])))")},
		// The lookup index of the tuples of a revocation: a start without it alerts and starts (decision on
		// ST-SUP-Q123 (b), orchestrator under the owner's delegation, 2026-11-14).
		Indexes: []manifest.Index{{Name: "authz_revocation_tuples_pkey", Columns: []string{"message_id"}},
			{Name: "authz_revocation_tuples_revocation", Columns: []string{"revocation_id"}, Lookup: true}},
		RowSecurity: true, Policies: tenantPolicy("authz_revocation_tuples"),
		Triggers: []manifest.Trigger{{Name: "authz_revocation_tuple_check", Timing: "AFTER", Row: true, Events: []string{"INSERT"},
			Function: manifest.Function{Name: schema + ".authz_revocation_tuple_check", Language: "plpgsql", Source: checkSource,
				SecurityDefiner: true, Config: config, Owner: outboxRelayRole}}},
		CheckGrants: true, Grants: []manifest.Grant{
			{Role: runtimeRole, Privileges: []string{"SELECT"}}, {Role: outboxRelayRole, Privileges: []string{"SELECT"}},
			{Role: runtimeRole, Privileges: []string{"INSERT"}, Columns: []string{"message_id", "revocation_id", "tenant_id"}},
			{Role: outboxRelayRole, Privileges: []string{"UPDATE"}, Columns: []string{"state"}},
		}}
	state := manifest.Function{Name: schema + ".authz_revocation_state", Args: "uuid, uuid, text", Language: "plpgsql", Source: stateSource,
		SecurityDefiner: true, Config: config, Owner: outboxRelayRole, Execute: append([]string{runtimeRole}, hookRoles...), Returns: "boolean"}
	// The schema holds the objects of other packages of the runtime too, so only its CREATE is checked: no role but its
	// owner and the owner of the manifest can make a function, such as an overload of the state hook, in it.
	return manifest.Manifest{Tables: []manifest.Table{floor, revocations, tuples}, Functions: []manifest.Function{state},
		Schemas: []manifest.Schema{{Name: schema, Shared: true}}, Confined: []string{outboxRelayRole}}, nil
}

// outboxRelayPattern is a lower-case SQL name of at most 63 characters, which needs no quotes.
var outboxRelayPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// sqlText quotes text as an SQL string literal.
func sqlText(text string) string { return "'" + strings.ReplaceAll(text, "'", "''") + "'" }

// statementError is the fixed error of a statement of a handle in the caller's transaction. It keeps the SQLSTATE
// of the database error, such as 42501 for a privilege that the role lacks, so the command runtime counts the cause
// class of the failure, and no text of the database (walkthrough 8, W8-B1).
type statementError struct {
	text  string
	state string
	cause error
	// unavailable is true when the database could not serve the statement now (tenant.Unavailable), such as for a
	// lost connection, which has no SQLSTATE (walkthrough 10, B7).
	unavailable bool
}

func (e *statementError) Error() string     { return e.text }
func (e *statementError) SQLState() string  { return e.state }
func (e *statementError) Unwrap() error     { return e.cause }
func (e *statementError) Unavailable() bool { return e.unavailable }

// failedStatement gives the fixed error text of a failed statement with the SQLSTATE of err, when it has one, and
// a cancel or a deadline of err.
func failedStatement(text string, err error) error {
	var coded interface{ SQLState() string }
	state := ""
	if errors.As(err, &coded) {
		state = coded.SQLState()
	}
	return &statementError{text: text, state: state, cause: contextCause(err), unavailable: tenant.Unavailable(err)}
}
