package query

import (
	"bytes"
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/internal/unavailable"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"go.opentelemetry.io/otel/metric"
)

// instrumentation is the instrumentation scope of the metrics of the query runtime.
const instrumentation = "github.com/910-software-solutions/stego/registry/runtime/query"

// Config is what the query runtime of a service needs.
type Config struct {
	// DB is the store pool of the runtime role. It must be a pool that pgconn.Open returned (ST-SUP-RP11-LC14).
	DB *sql.DB
	// AuditDB is the pool of the audit connections (ST-SUP-RP10-LC29), apart from DB, which only the short audit
	// transactions of the reads of personal data use. It must be a pool that pgconn.Open returned. It may be nil only
	// when Audit is nil.
	AuditDB *sql.DB
	// Audit writes the read audit rows. It may be nil only for a service whose queries read no entity with a pii
	// field; Run refuses a query that reads one.
	Audit *audit.Writer
	// AuditSettings are the service's audit settings: at the change level a read row holds the redacted state.
	AuditSettings audit.Settings
	// Authz is the authorization runtime. It may be nil only for a service that binds no authorization provider;
	// Run refuses a query that reads a protected entity.
	Authz *authz.Runtime
	// Service is the service name that each audit row carries.
	Service string
	// ServiceVersion and DeclarationVersion are the version of the release and of the declaration that each audit
	// row carries, as the command runtime's rows do (walkthrough 14).
	ServiceVersion, DeclarationVersion string
	// CursorKey is the key of the MAC of the text form of a list cursor (ST-SUP-RP11-LC15): at least MinCursorKey
	// random bytes, the same in every replica of the service, and secret. Without it, a cursor has no text form.
	CursorKey []byte
	// ExtraCursorKeys are keys that open a cursor and seal none, such as the next key before every replica has it,
	// or the last key after a rotation (ST-SUP-RP11-LC23). Each holds at least MinCursorKey bytes and differs from
	// CursorKey; they need CursorKey.
	ExtraCursorKeys [][]byte
	// ProblemBase is the declared problem base of the service, error_type_base: the type of each problem response is
	// the type of its code under it (ST-SUP-RC33-OC12). Empty gives about:blank.
	ProblemBase string
	// ActivityMonths is the retention of the audit in months, for a service that serves the activity of a row, and
	// ViewersKept how long the entry of a viewer is kept, for one that serves the viewers of a row
	// (ST-SUP-RC20-OC70). Zero: the service does not serve it.
	ActivityMonths int
	ViewersKept    time.Duration
	// Meter, when it is not nil, records the metric query.list.over_bound: the count of ordered lists of an entity of
	// small expected cardinality whose resource search gave more than MaxSearchKeys keys, by entity
	// (ST-SUP-RP11-LC20); query.list.search_abandoned, the count of such lists that paged the table, because their
	// search gave MaxForeignResults results of other tenants, by entity; query.list.search_busy, the count of the lists that
	// got ErrSearchBusy, by entity (ST-SUP-RP11-LC32); and query.view.failed, the count of the views
	// that were not written, by entity (ST-SUP-RP11-LC28). Nil records no metric.
	Meter metric.MeterProvider
	// Files is the store of the file fields of the service, and Transfers holds the places for the transfers of the
	// pod, which the command runtime shares (ST-SUP-RC20-OC65). ServeDownload needs both.
	Files     *files.Store
	Transfers *files.Transfers
	// Share holds the places of DB that the tenants share: a query takes one for its tenant before its transaction, and
	// gives it back after that transaction (ST-SUP-RP11-LC29). Every command and query runtime on DB gets the same one.
	// Nil shares nothing.
	Share limit.Places
}

// Runtime is the query runtime of one service: it runs query fills, each in a READ ONLY transaction of its own.
type Runtime struct {
	db       *sql.DB
	auditDB  *sql.DB
	audit    *audit.Writer
	settings audit.Settings
	authz    *authz.Runtime
	service  string
	// version and declaration are the version of the release and of the declaration that each read audit row carries.
	version, declaration string
	dropped              atomic.Uint64
	// overBound counts the lists over MaxSearchKeys by entity; nil without a Meter.
	overBound metric.Int64Counter
	// viewsFailed counts the views that were not written, by entity; nil without a Meter (ST-SUP-RP11-LC28).
	viewsFailed metric.Int64Counter
	files       *files.Store
	transfers   *files.Transfers
	// searchAbandoned counts the lists over MaxForeignResults by entity; nil without a Meter.
	searchAbandoned metric.Int64Counter
	// searches are the places of the long searches, lists those of each person for each entity, and searchBusy counts the lists that got none (ST-SUP-RP11-LC32).
	searches   *limit.Share
	lists      *limit.Share
	searchBusy metric.Int64Counter

	cursorAEAD cipher.AEAD
	// share is Config.Share.
	share limit.Places
	// problemBase is Config.ProblemBase.
	problemBase string
	// openAEADs are the AEADs that open a cursor: of CursorKey first, then of each extra key (ST-SUP-RP11-LC23).
	openAEADs []cipher.AEAD

	// activityMonths and viewersKept are those of the Config.
	activityMonths int
	viewersKept    time.Duration

	// afterFill, when a test sets it, runs after the fill returned and the handle closed, before Run ends the
	// transaction.
	afterFill func()
}

// New returns the query runtime of cfg. It refuses a store pool or an audit pool that pgconn.Open did not return,
// so a connection that comes back to the pool with a tenant set is closed (ST-SUP-RP11-LC14, ST-SUP-RP04-LC04).
func New(cfg Config) (*Runtime, error) {
	if cfg.DB == nil {
		return nil, errors.New("query: no store pool")
	}
	if !tenant.Opened(cfg.DB) {
		return nil, errors.New("query: the store pool was not opened with pgconn.Open")
	}
	if cfg.Audit != nil {
		if cfg.AuditDB == nil {
			return nil, errors.New("query: the audit writer needs the audit connections")
		}
		if !tenant.Opened(cfg.AuditDB) {
			return nil, errors.New("query: the audit pool was not opened with pgconn.Open")
		}
		if cfg.AuditDB == cfg.DB {
			return nil, errors.New("query: the audit connections must be a pool apart from the store pool")
		}
		if cfg.Service == "" {
			return nil, errors.New("query: the audit rows need the service name")
		}
	}
	if len(cfg.CursorKey) > 0 && len(cfg.CursorKey) < MinCursorKey {
		return nil, fmt.Errorf("query: the cursor key holds fewer than %d bytes", MinCursorKey)
	}
	if len(cfg.ExtraCursorKeys) > 0 && len(cfg.CursorKey) == 0 {
		return nil, errors.New("query: an extra cursor key needs the cursor key that seals")
	}
	for i, extra := range cfg.ExtraCursorKeys {
		if len(extra) < MinCursorKey {
			return nil, fmt.Errorf("query: the extra cursor key %d holds fewer than %d bytes", i+1, MinCursorKey)
		}
		if bytes.Equal(extra, cfg.CursorKey) {
			return nil, fmt.Errorf("query: the extra cursor key %d is the cursor key", i+1)
		}
	}
	if len(cfg.CursorKey) > 0 && cfg.Service == "" {
		// The service is associated data of each cursor: without it, two services with one key read each other's.
		return nil, errors.New("query: a cursor key needs the service name")
	}
	rt := &Runtime{db: cfg.DB, auditDB: cfg.AuditDB, audit: cfg.Audit, settings: cfg.AuditSettings, authz: cfg.Authz,
		service: cfg.Service, version: cfg.ServiceVersion, declaration: cfg.DeclarationVersion, problemBase: cfg.ProblemBase,
		activityMonths: cfg.ActivityMonths, viewersKept: cfg.ViewersKept,
		files: cfg.Files, transfers: cfg.Transfers, share: cfg.Share,
		searches: longSearches(cfg.DB.Stats().MaxOpenConnections), lists: listPlaces()}
	if cfg.Meter != nil {
		counter, err := cfg.Meter.Meter(instrumentation).Int64Counter("query.list.over_bound",
			metric.WithDescription("The lists of an entity of small expected cardinality whose resource search gave more keys than the bound, by entity."))
		if err != nil {
			return nil, err
		}
		rt.overBound = counter
		if rt.viewsFailed, err = cfg.Meter.Meter(instrumentation).Int64Counter("query.view.failed",
			metric.WithDescription("The views of a row that were not written, so the viewers of the row do not show them, by entity.")); err != nil {
			return nil, err
		}
		rt.searchAbandoned, err = cfg.Meter.Meter(instrumentation).Int64Counter("query.list.search_abandoned",
			metric.WithDescription("The lists of an entity of small expected cardinality that paged the table, because their resource search mostly gave results of other tenants, by entity."))
		if err != nil {
			return nil, err
		}
		if rt.searchBusy, err = cfg.Meter.Meter(instrumentation).Int64Counter("query.list.search_busy",
			metric.WithDescription("The lists that were answered 429 rate.search_limited, because their long resource search got no place in time, by entity.")); err != nil {
			return nil, err
		}
	}
	if len(cfg.CursorKey) > 0 {
		aead, err := newCursorAEAD(cfg.CursorKey)
		if err != nil {
			return nil, err
		}
		rt.cursorAEAD = aead
		rt.openAEADs = []cipher.AEAD{aead}
		for _, extra := range cfg.ExtraCursorKeys {
			opener, err := newCursorAEAD(extra)
			if err != nil {
				return nil, err
			}
			rt.openAEADs = append(rt.openAEADs, opener)
		}
	}
	return rt, nil
}

// DroppedSends counts the messages of server streams that a deny dropped (ST-SUP-RP11-LC13).
func (rt *Runtime) DroppedSends() uint64 { return rt.dropped.Load() }

// Query is the declaration of one query as the generated code gives it to Run: its name, the entities it reads and,
// for a list query, the entity it lists with the query's declared permission.
type Query struct {
	name           string
	reads          []Readable
	listEntity     *entity
	listPermission string
}

// NewQuery makes the declaration of the query named name, which reads the entities reads. A list of one of them
// decides the permission that the entity declares for list.
func NewQuery(name string, reads ...Readable) (_ *Query, err error) {
	defer func() { err = fault.Refused("query", name, err) }()
	if name == "" {
		return nil, errors.New("query: a query needs a name")
	}
	seen := map[string]bool{}
	for _, r := range reads {
		if r == nil || r.info() == nil {
			return nil, fmt.Errorf("query: the query %s reads a nil entity", name)
		}
		if seen[r.info().spec.Name] {
			return nil, fmt.Errorf("query: the query %s reads the entity %s twice", name, r.info().spec.Name)
		}
		seen[r.info().spec.Name] = true
	}
	return &Query{name: name, reads: append([]Readable(nil), reads...)}, nil
}

// NewListQuery makes the declaration of the list query named name, which lists the entity lists on its declared
// permission and also reads the entities reads. A list of lists decides permission; a list of another entity decides
// the permission that the entity declares for list (ST-SUP-RP11-LC07).
func NewListQuery(name string, lists Readable, permission string, reads ...Readable) (_ *Query, err error) {
	defer func() { err = fault.Refused("query", name, err) }()
	if lists == nil || lists.info() == nil || permission == "" {
		return nil, fmt.Errorf("query: the list query %s needs the entity it lists and its permission", name)
	}
	q, err := NewQuery(name, append([]Readable{lists}, reads...)...)
	if err != nil {
		return nil, err
	}
	q.listEntity, q.listPermission = lists.info(), permission
	return q, nil
}

// Name is the query name.
func (q *Query) Name() string { return q.name }

// Bound is what the generated handler of one call gives Run: the verified tenant and principal, the probe call that
// it bound to the span context, the tenant, the principal and the query name, the constructor of the query's typed
// probe, which Run calls on that call's Probe, so the fill's probe is always the one of this call, and the request
// ID that the audit rows carry, which the server makes (NewRequestID); empty gets a new one.
type Bound[P any] struct {
	Tenant    tenant.Tenant
	Principal authz.Principal
	Call      *probe.Call
	Probe     func(*probe.Probe) P
	RequestID string
}

// Fill is a query fill: it gets the decoded request and the query handle, and returns the response.
type Fill[Req, Res, P any] func(ctx context.Context, req Req, h *Handle[P]) (Res, error)

// errAudit is the error of a read whose read audit row could not be made or written (ST-SUP-RP11-LC08). Its
// errors name the entity and the column, never a value.
var errAudit = errors.New("query: the read audit failed")

// The fixed cause classes of the log line query.fill.failed (ST-SUP-RP11-LC10).
const (
	fillCauseError    = "fill_error"
	fillCauseAudit    = "audit"
	fillCauseClosed   = "closed"
	fillCausePanic    = "panic"
	fillCauseDeadline = "deadline"
	fillCauseCanceled = "canceled"
)

// fillCause gives the fixed cause class of the error of a fill that ends with 500, and never its text.
func fillCause(err error) string {
	var undecided *undecidedError
	switch {
	case errors.As(err, &undecided) && undecided.canceled:
		// A read whose provider call was cancelled, while the caller was still there.
		return fillCauseCanceled
	case errors.Is(err, errPanic):
		return fillCausePanic
	case errors.Is(err, errAudit):
		return fillCauseAudit
	case errors.Is(err, ErrClosed):
		return fillCauseClosed
	case errors.Is(err, context.DeadlineExceeded):
		return fillCauseDeadline
	case errors.Is(err, context.Canceled):
		return fillCauseCanceled
	}
	return fillCauseError
}

// fillLog holds back the line query.fill.failed to one line for each query and cause class in each authz.LogEvery,
// with the number of lines that it held back.
var fillLog = authz.NewCauseLog(nil)

// logFillFailure writes the one error line query.fill.failed of a query whose fill ends with an answer of 500 and
// whose cause no other log line names (ST-SUP-RP11-LC10): the query name and the fixed cause class, and no error
// text, no value and no ID of a row or of the request. A declared refusal, a missing row, a bad request and a
// read that a retry may pass (statusOf) write no line; nor does a decision that the provider refused, which
// query.authz.undecided names, or a resource search or a read of grants over its bound, which
// query.cardinality.exceeded and query.shared.exceeded name. A fill whose caller went away (CallerGone of ctx, the context of the request) is no failure of the server: it writes the
// debug line query.caller_gone and no error line, and is answered 499 (ST-SUP-Q260). A read that wrote no
// query.authz.undecided line because its own context was cancelled, while ctx is still live, writes this line.
func logFillFailure(ctx context.Context, query string, err error) {
	var refusal *Refusal
	var undecided *undecidedError
	if statusOf(err) != http.StatusInternalServerError || errors.As(err, &refusal) || errors.Is(err, ErrTooManyKeys) {
		return
	}
	if CallerGone(ctx, err) {
		slog.DebugContext(ctx, "query: the caller went away before the query ended", otel.SlogEventKey, CallerGoneEvent,
			"query", query)
		return
	}
	if errors.As(err, &undecided) && !undecided.quiet {
		return
	}
	cause := fillCause(err)
	if ok, held := fillLog.Allow(query + "/" + cause); ok {
		slog.ErrorContext(ctx, "query: the fill failed", otel.SlogEventKey, "query.fill.failed", "query", query,
			"cause", cause, "held_back", held)
	}
}

// timedOutError is the error of a fill whose statement the database ended with SQLSTATE 57014 while the context of
// the request was still live, such as at StatementTimeout: the database cannot serve the read now. It reports
// Unavailable, so tenant.Unavailable and Transient report it too, and the read is answered 503 with Retry-After and
// the code unavailable, Unavailable over gRPC, and writes no line query.fill.failed (walkthrough 10, B7). It keeps
// err for errors.Is and errors.As.
type timedOutError struct{ err error }

func (e *timedOutError) Error() string     { return e.err.Error() }
func (e *timedOutError) Unwrap() error     { return e.err }
func (e *timedOutError) Unavailable() bool { return true }

// timedOutNow gives err as a timedOutError when it holds SQLSTATE 57014 (unavailable.QueryCanceled) and ctx, the
// context of the request, is still live, and err as it is otherwise. A cancel of a caller that went away keeps its
// answer: 499 when err holds the cancel (CallerGone), and 500 else. A failed read audit (errAudit) keeps its answer
// 500 and its line query.fill.failed with the cause audit (ST-SUP-RP11-LC08).
func timedOutNow(ctx context.Context, err error) error {
	var timedOut *timedOutError
	if err == nil || errors.As(err, &timedOut) || ctx.Err() != nil || !unavailable.QueryCanceled(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errAudit) {
		return err
	}
	return &timedOutError{err: err}
}

// errPanic is the error of a fill that panicked or did not return normally, such as one that called
// runtime.Goexit. It does not carry the panic value (ST-SUP-RP11-LC10).
var errPanic = errors.New("query: the fill panicked")

// txOptions are the options of the transaction of a query: READ ONLY, at READ COMMITTED, so each statement and each
// floor read sees the newest committed revocation.
var txOptions = &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelReadCommitted}

// StatementTimeout is the most time that one statement of a query runs, and statementTimeoutSQL its setting in the
// query's transaction.
const (
	StatementTimeout    = 5 * time.Second
	statementTimeoutSQL = "SET LOCAL statement_timeout = '5s'"
)

// Run runs one query: it opens a READ ONLY transaction of the tenant at READ COMMITTED with tenant.Begin, binds the
// handle, calls the fill once, and makes the handle and its probe invalid as soon as the fill returns, panics or
// leaves through runtime.Goexit, before it ends the transaction (ST-SUP-RP11-LC09, ST-SUP-RP11-LC11). When the fill
// returns an error or does not return normally, Run rolls the transaction back and returns no result, with an error
// that does not carry the panic value (ST-SUP-RP11-LC10). Otherwise it commits with tenant.Commit
// (ST-SUP-RP11-LC14) and returns the result. Each read of personal data has its audit row before Run returns, and a
// failed audit write gives no result (ST-SUP-RP11-LC08).
func Run[Req, Res, P any](ctx context.Context, rt *Runtime, q *Query, b Bound[P], req Req, fill Fill[Req, Res, P]) (Res, error) {
	var zero Res
	if fill == nil {
		return zero, errors.New("query: no fill")
	}
	var res Res
	err := runFill(ctx, rt, q, b, func(ctx context.Context, h *Handle[P]) error {
		var err error
		res, err = fill(ctx, req, h)
		return err
	})
	if err != nil {
		return zero, err
	}
	return res, nil
}

// runFill is the part of Run and RunStream that does not depend on the request and the response: the transaction,
// the handle, the call of the fill in body, the end of the handle and of the probe, the audit check and the end of
// the transaction. The end of the handle, of the probe and of a transaction that did not commit is in a deferred
// function, so it also runs when the fill leaves through runtime.Goexit.
func runFill[P any](ctx context.Context, rt *Runtime, q *Query, b Bound[P], body func(context.Context, *Handle[P]) error) error {
	// A statement that the database ended with SQLSTATE 57014 while the caller is still there, also of the begin, the
	// bind or the commit, is a database that cannot serve now (timedOutNow).
	return timedOutNow(ctx, runFillOnce(ctx, rt, q, b, body))
}

// runFillOnce is runFill before timedOutNow.
func runFillOnce[P any](ctx context.Context, rt *Runtime, q *Query, b Bound[P], body func(context.Context, *Handle[P]) error) error {
	switch {
	case rt == nil:
		return errors.New("query: no runtime")
	case q == nil:
		return errors.New("query: no query")
	case b.Call == nil || b.Probe == nil:
		return errors.New("query: no probe call or no probe constructor")
	}
	bound := b.Call.Probe()
	if bound.Tenant() != b.Tenant.ID() || bound.Principal() != b.Principal.Subject().String() || bound.Operation() != q.name {
		b.Call.Returned()
		b.Call.Rollback()
		return errors.New("query: the probe call is not bound to the tenant, the principal and the name of the query")
	}
	// The tenant's place comes before the connection, and goes back after the end of the transaction.
	conn, err := rt.connect(ctx, b.Tenant)
	if err != nil {
		b.Call.Returned()
		b.Call.Rollback()
		return err
	}
	var h *Handle[P]
	committed := false
	defer func() {
		if h != nil {
			h.core.life.close()
			// A list that waited for a place has another transaction now (pause).
			conn = h.core.connection
		}
		b.Call.Returned()
		conn.end()
		if !committed {
			b.Call.Rollback()
		}
	}()
	h, err = bind(ctx, rt, conn.tx, b.Tenant, b.Principal, q, b.Probe(bound))
	if err != nil {
		return err
	}
	h.core.connection = conn
	// The request ID is one that the server made; a bound call with none gets a new one (ST-SUP-RP11-LC19).
	h.core.requestID = b.RequestID
	if h.core.requestID == "" {
		h.core.requestID = NewRequestID()
	}
	fillErr := callFill(ctx, h, body)
	// The handle and the probe end as soon as the fill returns or panics, before the transaction ends.
	h.core.life.close()
	b.Call.Returned()
	if rt.afterFill != nil {
		rt.afterFill()
	}
	if h.core.lost != nil {
		fillErr = h.core.lost
	}
	if fillErr == nil {
		fillErr = h.core.audit.failure()
	}
	if fillErr == nil && h.core.nothingDecided() {
		fillErr = ErrNotFound
	}
	if fillErr != nil {
		// A stale prepared statement fails once in the process: the pools drop their prepared statements
		// (ST-SUP-RP04-LC11).
		if pgconn.StalePlan(fillErr) {
			pgconn.ResetStatements()
		}
		fillErr = timedOutNow(ctx, fillErr)
		logFillFailure(ctx, q.name, fillErr)
		return fillErr
	}
	if err := tenant.Commit(ctx, h.core.tx, b.Tenant); err != nil {
		// tenant.Commit rolled back or tried to commit; the deferred rollback finds the transaction done.
		return err
	}
	committed = true
	b.Call.Commit()
	return nil
}

// callFill calls the fill in body on a goroutine of its own and waits for it. It turns a panic, or a body that does
// not return normally, such as one that calls runtime.Goexit, into errPanic, which does not carry the panic value;
// because only the fill's goroutine ends, Run still returns (ST-SUP-RP11-LC10).
func callFill[P any](ctx context.Context, h *Handle[P], body func(context.Context, *Handle[P]) error) error {
	done := make(chan error, 1)
	go func() {
		normal := false
		var err error
		defer func() {
			if r := recover(); r != nil || !normal {
				err = errPanic
			}
			done <- err
		}()
		err = body(ctx, h)
		normal = true
	}()
	return <-done
}

// auditor writes the read audit rows of one handle: one row for each resource of an entity with a pii field that the
// fill read, all rows of one page of a list in one short transaction on the audit connections, and each other read in
// its own (ST-SUP-RP11-LC08, ST-SUP-RP05-LC02).
type auditor struct {
	rt     *Runtime
	mu     sync.Mutex
	done   map[string]bool
	failed error
}

// failure is the first audit write that failed, which makes the query give no result.
func (a *auditor) failure() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failed
}

// readRow is a row that the fill read, with the ID of its resource.
type readRow struct {
	id  string
	row Row
}

// personal tells whether a read of e is a read of personal data: e has a pii field that is no file. A file field alone
// is none (ST-SUP-RP11-LC08). A download gives nothing of its row but the file, so there the file counts.
func (c *core) personal(e *entity) bool {
	if c.download == e {
		return c.personalFile
	}
	return e.pii
}

// auditedFailure writes the read audit rows of a read of the resources ids of e that failed with the fixed error code
// code (ST-SUP-RP11-LC16), when the read is one of personal data: the action read, the outcome failed, the code and
// no state, so a row holds no error text and no data of its resource. A failed write makes Run give no result, as for
// audited.
func (c *core) auditedFailure(ctx context.Context, e *entity, code string, ids ...string) error {
	if !c.personal(e) {
		return nil
	}
	return c.audit.write(ctx, c, e, ids, "\x00"+code, func(event *audit.Event, _ int) error {
		event.ErrorCode = code
		return nil
	})
}

// audited writes the read audit rows of the resources of rows of e, when the read is one of personal data and the
// handle has not written one for a resource yet: all of them in one short transaction, or none. A row has the action
// read, the principal as the actor, the query name as the operation and, at the change level, the redacted state. A
// failed write is returned and makes Run give no result, also when the fill does not return the error.
func (c *core) audited(ctx context.Context, e *entity, rows ...readRow) error {
	// The route of a download writes the row of its file, once it knows whether it sends the file.
	if !c.personal(e) || c.download == e {
		return nil
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.id
	}
	return c.audit.write(ctx, c, e, ids, "", func(event *audit.Event, i int) error {
		// Each value is converted by the declared type of its column, so a jsonb column is a JSON value and a bytes
		// column its base64 text; a value that the declared type does not take fails the read (ST-SUP-RP11-LC08).
		state, err := rows[i].row.auditState(e.spec.Types)
		if err != nil {
			return err
		}
		return event.SetStates(c.audit.rt.settings, e.spec.Fields, state, state)
	})
}

// write writes the read events of the resources ids of e that the handle has not written yet, each completed by set.
// mark keeps the events of a failed read apart from those of a read that succeeded.
func (a *auditor) write(ctx context.Context, c *core, e *entity, ids []string, mark string, set func(event *audit.Event, i int) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failed != nil {
		return a.failed
	}
	fail := func(err error) error {
		a.failed = fmt.Errorf("%w: the row of %s: %w", errAudit, e.spec.Name, err)
		return a.failed
	}
	var events []audit.Event
	var keys []string
	for i, id := range ids {
		key := e.spec.Name + "\x00" + id + mark
		if a.done[key] || slices.Contains(keys, key) {
			continue
		}
		event := c.readEvent(e, id)
		if err := set(&event, i); err != nil {
			return fail(err)
		}
		events, keys = append(events, event), append(keys, key)
	}
	if _, err := a.rt.audit.RecordReads(ctx, a.rt.auditDB, c.tenant, events); err != nil {
		return fail(err)
	}
	for _, key := range keys {
		a.done[key] = true
	}
	return nil
}

// readEvent is the read audit event of the resource id of e: the principal as the actor and the query name as the
// operation.
func (c *core) readEvent(e *entity, id string) audit.Event {
	operation := c.query.name
	if c.download != nil {
		// Only a file that is sent is a download.
		operation = OperationDownloadCheck
	}
	return c.audit.rt.readEvent(c.principal, c.requestID, operation, e, id)
}

// readEvent is the read audit event of the operation on the resource id of e by the principal.
func (rt *Runtime) readEvent(principal authz.Principal, requestID, operation string, e *entity, id string) audit.Event {
	subject := principal.Subject()
	kind := audit.ActorUser
	if subject.Type == authz.ServiceAccountType {
		kind = audit.ActorService
	}
	resourceType := e.spec.ResourceType
	if resourceType == "" {
		resourceType = e.spec.Name
	}
	return audit.Event{ActorID: subject.String(), ActorKind: kind, Operation: operation, ResourceType: resourceType,
		ResourceID: id, Service: rt.service, ServiceVersion: rt.version, DeclarationVersion: rt.declaration, RequestID: requestID}
}
