package command

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/rowversion"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The timings of ST-SUP-RP10-LC25 and ST-SUP-RP10-LC28.
const (
	// DefaultLockTimeout is the lock timeout of a command that declares none, and of a worker.
	DefaultLockTimeout = 2 * time.Second
	// LockMargin is the time that a lock wait leaves before the deadline.
	LockMargin = 50 * time.Millisecond
	// RerunStep is the longest random wait before the first rerun; the n-th rerun waits at most n times it.
	RerunStep = 50 * time.Millisecond
	// RerunRoom is the least time left before the deadline after the wait, for a rerun to start.
	RerunRoom = 100 * time.Millisecond
)

// The operation span names of the command runtime, which the generated code registers when it starts the telemetry
// runtime: one span for each attempt of Run, each run of RunWorker and each message of RunConsumer.
const (
	AttemptSpanName  = "command.attempt"
	WorkerSpanName   = "command.worker"
	ConsumerSpanName = "command.consumer"
)

// SpanNames are the operation span names of the command runtime.
func SpanNames() []string { return []string{AttemptSpanName, WorkerSpanName, ConsumerSpanName} }

// ErrCommitUnknown is the error of a call whose COMMIT has an outcome that is not known, such as when the connection
// is lost during it or the deadline cancels it (ST-SUP-RP10-LC25, ST-SUP-RP10-LC28). It is an internal error: Run
// does not run the fill again, and the handler writes the outcome row commit_outcome_unknown.
var ErrCommitUnknown = &internalError{text: "the outcome of COMMIT is not known"}

// ErrDenied is the error of Run when the principal may not run the command on the resource that the request names,
// or the resource row is missing: the authorization handle denied the command's declared permission on it
// (ST-SUP-RP10-LC31). Run did not call the fill and wrote no key row; Serve answers it with 404, the same as a missing
// row of a read (ST-SUP-RP11-LC06), and writes the outcome row denied.
var ErrDenied = errors.New("command: the principal may not run the command on its resource")

// errPanic is the error of a fill that panicked. It holds no part of the panic value (ST-SUP-RP10-LC12).
var errPanic = &internalError{text: "the fill panicked"}

// Probes binds a probe call of a fill: the probe runtime or, in a fill test, its Recorder.
type Probes interface {
	Bind(ctx context.Context, tenant, principal, operation string) *probe.Call
}

// Config is what the command runtime of a service needs.
type Config struct {
	// DB is the main pool, which pgconn.Open returned (ST-SUP-RP10-LC30).
	DB *sql.DB
	// AuditDB is the pool of the audit connections, apart from DB, which only the short audit transactions use
	// (ST-SUP-RP10-LC29). pgconn.Open returned it too.
	AuditDB *sql.DB
	// ChargeDB is the small pool of the charges of checks of counted values, apart from DB, which only the short
	// charge transactions use (ST-SUP-RP10-LC54; security review of PR #451, L2). pgconn.Open returned it too. Nil
	// makes the charges use AuditDB.
	ChargeDB *sql.DB
	// Authz binds the authorization handle of each transaction (ST-SUP-RP10-LC04).
	Authz *authz.Runtime
	// Audit writes the audit rows (ST-SUP-RP10-LC06), and AuditSettings are the service's audit settings.
	Audit         *audit.Writer
	AuditSettings audit.Settings
	// Outbox is the outbox queue of the runtime role, in which the handle stages its effects (ST-SUP-RP10-LC07).
	Outbox *outbox.Queue
	// Probes binds the probe call of each attempt (ST-SUP-RP10-LC14).
	Probes Probes
	// Entities are the entities of the service. FromRequest makes a loaded value only of one of them
	// (ST-SUP-RP10-LC32).
	Entities []Declared
	// Children are the child entities of the entities with a trash, whose rows go with a row that is deleted from the
	// trash. One whose rows refer to rows of another one of them comes before it (ST-SUP-RP10-LC76).
	Children []Child
	// Telemetry starts the operation spans of SpanNames, or nil for none.
	Telemetry *otel.Runtime
	// Logger gives the log of an outcome row that was not written (ST-SUP-RP10-LC06). Nil logs nothing.
	Logger otellog.LoggerProvider
	// Meter records the counter command.attempts.failed of the charges of counted checks that cannot commit, by
	// action, entity and cause class (ST-SUP-RP10-LC54). Nil records no metric.
	Meter metric.MeterProvider
	// Service, ServiceVersion and DeclarationVersion name the service in its audit rows.
	Service, ServiceVersion, DeclarationVersion string
	// ProblemBase is the declared problem base of the service, error_type_base, such as
	// https://errors.example.com/orders/: the problem types of the idempotency key, such as idempotency-key-missing,
	// sit under it (ST-SUP-RC30-OC02). Empty writes the bare problem name.
	ProblemBase string
	// SchemaSteps are the IDs of the schema changes of this release whose last step is expand and that have a sync
	// trigger: each transaction that writes sets the writer marker stego.schema_step to them with SET LOCAL, so the
	// sync trigger of each copies the new column into the old one (ST-SUP-RC01-OC23, decision on finding F3,
	// orchestrator under the owner's delegation, 2026-11-13).
	SchemaSteps []string
	// Viewers tells that a collection of the service serves the viewers of a row: a delete of a row then removes the
	// entries of the row from the table of the viewers in its transaction (ST-SUP-RP11-LC28).
	Viewers bool
	// DirectorySchema is the schema of the tenant list in a service whose people join by the directory of a tenant, so that
	// ForgetPerson deletes what a directory sent of a person. Empty: the service has no directory.
	DirectorySchema string
	// Tenants, when it is not nil, tells whether a tenant is an active tenant of the tenant list, such as the tenant
	// gate of a service that declares its provisioning. RunConsumer refuses a message of a tenant that it does not
	// hold as active with a permanent refusal before the fill, so the outbox parks it (ST-SUP-RC27-OC12). Nil checks
	// no tenant: a service with no provisioning may have an empty list.
	Tenants TenantList
	// WorkerTuples, when it is not nil, reads whether SpiceDB holds the tuple of a consuming worker on the tenant of
	// a message: RunConsumer runs no fill before that tuple is there, and tries the message again with the back-off
	// of the outbox (ST-SUP-RC35-OC18). Nil checks no tuple: a schema with no definition tenant has no worker tuple.
	WorkerTuples WorkerTupleReader
	// Ring is the key ring of the secret fields (ST-SUP-RP10-LC44): it seals each readable secret that a write
	// stores and opens each one that a read of the handle scans. Nil refuses an entity with a readable secret.
	Ring *sealed.Ring
	// FileSpace is the most bytes of the files of one tenant, those of uploads that did not end yet too
	// (ST-SUP-RC20-OC65): the number of the deployment, or the declared one. Zero is files.DefaultTenantBytes. A tenant
	// with a limit of its own in the store has that one.
	FileSpace int64
	// Transfers holds the places for the transfers of files of the pod (ST-SUP-RC20-OC65), which the query runtime
	// shares. Nil gives the command runtime default places of its own.
	Transfers *files.Transfers
	// Files is the file store that the process shares, with each store outside the database that a record can name. Nil
	// makes one of Ring that knows the database only.
	Files *files.Store
	// FilesLeave tells that a store outside the database takes the files after their upload, and FilesWaiting is the most
	// bytes that wait in the database for it: above it an upload gets 503 (ST-SUP-RP31-LC04). Zero is files.WaitingBytes.
	FilesLeave   bool
	FilesWaiting int64
	// SchemaGate tells whether SpiceDB serves the schema of this release now: a reference to a row that a Create of
	// the same attempt wrote is decided by the record of that create only while it holds (ST-SUP-RP10-LC59). Nil
	// never holds, so every reference is decided at the provider.
	SchemaGate *authz.SchemaGate
	// Share holds the places of DB that the tenants share: Run takes one for the tenant of the request before the
	// transaction of each attempt, and gives it back after that transaction (ST-SUP-RP10-LC68). Every command and query
	// runtime on DB gets the same one. Nil shares nothing. The runs of workers and consumers take none.
	Share limit.Places
}

// TenantList tells whether a tenant is an active tenant of the tenant list, as tenant.Gate does.
type TenantList interface {
	Active(ctx context.Context, t tenant.Tenant) (bool, error)
}

// Runtime is the command runtime of one service.
type Runtime struct {
	cfg    Config
	logger otellog.Logger
	// attemptsFailed is the counter of the charges that cannot commit, or nil with no Meter.
	attemptsFailed metric.Int64Counter
	// schemaStep is the value of the writer marker, or empty for a release with no open sync trigger.
	schemaStep string
	// files is the store of the file fields, or nil with no key ring.
	files     *files.Store
	transfers *files.Transfers
	// uploads gives the uploads of one row their turn.
	uploads turns
	// slots is set only by New: a Runtime that New did not make, such as new(Runtime), gives a slot key that
	// FromRequest refuses (ST-SUP-RP10-LC32).
	slots           *slotSeal
	outcomeFailures atomic.Int64
	// former are the senders of each destination that an earlier release declared (AddFormerStagers).
	formerMu sync.RWMutex
	former   map[string]map[string]string
	// unlistedOutcomes counts the provisioning outcomes of callers whose tenant is not active, which write no row.
	unlistedOutcomes atomic.Int64
	// provisionWaitMu and provisionWaits count the Provision waits of each principal, over all the tenants that it
	// provisions, so one provisioner cannot hold the waiter places of all (security review of PR #434, L1).
	provisionWaitMu sync.Mutex
	provisionWaits  map[string]int
	// heldTuples keeps, for each tenant and consuming worker, when RunConsumer last read that SpiceDB holds the
	// worker's tuple (ST-SUP-RC35-OC18).
	heldTuplesMu sync.Mutex
	heldTuples   map[string]time.Time
	// missingSince and missingWarned keep, for each tenant and worker, since when its tuple is missing and when the
	// last warn line of it came (security review of PR #437, L1).
	missingSince, missingWarned map[string]time.Time
	// recorder and beforeCommit are set only by the tests of the package: the statement recorder, and a step just
	// before COMMIT.
	recorder func(query string, args []any)
	// charged, set only by the tests, gets the result of each charge of a check of a counted secret, and chargeErr
	// the error of each charge that did not commit.
	charged   func(bool)
	chargeErr func(error)
	// saturationLogged is the time, in Unix nanoseconds, of the last log that the pool of the charges is full.
	saturationLogged atomic.Int64
	// chargeSlots limits the charges of each tenant that run at one time on the pool of the charges (security review
	// of PR #481, L1), and chargeBegun, set only by the tests, gets the tenant of each charge that has its connection.
	chargeSlots tenantSlots
	// chargePoolWarned tells whether the runtime logged that the pool of the charges is too small or has no bound.
	chargePoolWarned atomic.Bool
	chargeBegun      func(tenantID string)
	beforeCommit     func(ctx context.Context, tx *sql.Tx) error
	// witnessRecordHook, when set by a test, changes the witness records of each created-by-Create record before the
	// handle keeps it (ST-SUP-RP10-LC59-T15).
	witnessRecordHook func(entity string, records []witnessRecord) []witnessRecord
	// rerun, when set by a test, gets the random wait before each rerun and the time left after it.
	rerun func(n int, wait, left time.Duration)
	// step, when set by a test, runs right after lock_timeout is set before a statement of the wrapper, the enqueue,
	// the audit record and COMMIT.
	step func(name string, tx *sql.Tx)
	// runClock, when set by a test, is the clock of the lock timeouts, of the waits before a rerun and of the deadline
	// of a run under a lease, which the test moves itself. Nil is the real clock.
	runClock runClock
}

// runClock is the clock of the time left before a deadline: the lock timeouts (ST-SUP-RP10-LC28), the waits before
// a rerun (ST-SUP-RP10-LC25, ST-SUP-RP10-LC28) and the deadline of a run under a lease (ST-SUP-RP10-LC22).
type runClock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
	WithDeadline(parent context.Context, at time.Time) (context.Context, context.CancelFunc)
}

// realRunClock is the real clock: time.Now, time.After and context.WithDeadline.
type realRunClock struct{}

func (realRunClock) Now() time.Time { return time.Now() }

func (realRunClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

func (realRunClock) WithDeadline(parent context.Context, at time.Time) (context.Context, context.CancelFunc) {
	return context.WithDeadline(parent, at)
}

// clock is the clock of the time left before a deadline: the clock that a test set, else the real clock.
func (rt *Runtime) clock() runClock {
	if rt.runClock != nil {
		return rt.runClock
	}
	return realRunClock{}
}

// New checks cfg and returns the command runtime. It refuses a configuration that lacks a part, a main pool or an
// audit pool that does not close a connection that comes back with a tenant set, as a pool that pgconn.Open
// returned does, which tenant.Opened tells (ST-SUP-RP10-LC30, ST-SUP-RP04-LC08), an audit pool that is the main pool or holds fewer than two connections
// (ST-SUP-RP10-LC29), a pool of the charges that is the main pool or that pgconn.Open did not return, and a telemetry
// runtime that does not register the names of SpanNames.
func New(ctx context.Context, cfg Config) (*Runtime, error) {
	switch {
	case cfg.DB == nil:
		return nil, errors.New("command: the runtime needs the main pool")
	case cfg.Authz == nil || cfg.Audit == nil || cfg.Outbox == nil || cfg.Probes == nil:
		return nil, errors.New("command: the runtime needs the authorization runtime, the audit writer, the outbox queue and the probes")
	case cfg.Service == "":
		return nil, errors.New("command: the runtime needs the service name")
	}
	if err := checkAuditPool(cfg.DB, cfg.AuditDB); err != nil {
		return nil, err
	}
	if !tenant.Opened(cfg.DB) || !tenant.Opened(cfg.AuditDB) {
		return nil, errors.New("command: the main pool and the audit pool must be pools that pgconn.Open returned")
	}
	if cfg.ChargeDB != nil && (cfg.ChargeDB == cfg.DB || !tenant.Opened(cfg.ChargeDB)) {
		return nil, errors.New("command: the pool of the charges must be a pool of its own, apart from the main pool, that pgconn.Open returned")
	}
	if cfg.Telemetry != nil {
		for _, name := range SpanNames() {
			if !cfg.Telemetry.Registered(name) {
				return nil, fmt.Errorf("command: the telemetry runtime does not register the span name %s", name)
			}
		}
	}
	if cfg.AuditSettings.Level == "" {
		cfg.AuditSettings.Level = audit.LevelChange
	}
	// An entity with a readable secret needs the key ring; the check comes before any entity registers, so a refused
	// runtime registers none (ST-SUP-RP10-LC44).
	for _, e := range cfg.Entities {
		if s, ok := e.(interface{ sealedEntity() bool }); ok && s.sealedEntity() && cfg.Ring == nil {
			return nil, fmt.Errorf("command: the entity %s has a readable secret field or a file field, and the runtime has no key ring", e.entityName())
		}
		if s, ok := e.(interface{ largestFile() int64 }); ok && s.largestFile() > files.MaxFileBytes && (cfg.Files == nil || !cfg.Files.Outsides()) {
			return nil, fmt.Errorf("command: the entity %s has a file field over %d bytes, which only a service with a store outside the database takes (ST-SUP-RC20-OC65)", e.entityName(), files.MaxFileBytes)
		}
	}
	if err := checkMarked(cfg.Entities); err != nil {
		return nil, err
	}
	rt := &Runtime{cfg: cfg, slots: &slotSeal{entities: map[Declared]bool{}}}
	if cfg.Ring != nil {
		store := cfg.Files
		var err error
		if store == nil {
			if store, err = files.NewStore(cfg.Ring); err != nil {
				return nil, err
			}
		}
		if cfg.FilesLeave && !store.Outsides() || cfg.FilesWaiting < 0 {
			return nil, errors.New("command: the files leave the database for no store, or the limit of the waiting ones is below 0")
		}
		rt.files, rt.transfers = store, cfg.Transfers
		if rt.transfers == nil {
			if rt.transfers, err = files.NewTransfers(0, 0, false); err != nil {
				return nil, err
			}
		}
	}
	step, err := manifest.SchemaStepValue(cfg.SchemaSteps)
	if err != nil {
		return nil, fmt.Errorf("command: %w", err)
	}
	rt.schemaStep = step
	for _, e := range cfg.Entities {
		if e == nil {
			return nil, errors.New("command: the runtime declares a nil entity")
		}
		if err := e.register(rt); err != nil {
			return nil, err
		}
		rt.slots.entities[e] = true
	}
	if cfg.Logger != nil {
		rt.logger = cfg.Logger.Logger("github.com/910-software-solutions/stego/registry/runtime/command")
	}
	if cfg.Meter != nil {
		if rt.attemptsFailed, err = cfg.Meter.Meter("github.com/910-software-solutions/stego/registry/runtime/command").Int64Counter(AttemptsFailedEvent,
			metric.WithUnit("{charge}"), metric.WithDescription(attemptsFailedDescription)); err != nil {
			return nil, fmt.Errorf("command: the counter %s: %w", AttemptsFailedEvent, err)
		}
	}
	if cfg.ChargeDB != nil {
		rt.warnSmallChargePool()
	}
	return rt, nil
}

func (rt *Runtime) stepped(name string, tx *sql.Tx) {
	if rt.step != nil {
		rt.step(name, tx)
	}
}

func (rt *Runtime) record(query string, args []any) {
	if rt.recorder != nil {
		rt.recorder(query, args)
	}
}

// span starts the operation span name of one attempt or run, or none without a telemetry runtime.
func (rt *Runtime) span(ctx context.Context, name string) (context.Context, otel.Finish) {
	if rt.cfg.Telemetry == nil {
		return ctx, func(otel.Outcome, bool, bool) {}
	}
	spanCtx, finish, err := rt.cfg.Telemetry.StartOperation(ctx, otel.Child, name)
	if err != nil {
		return ctx, func(otel.Outcome, bool, bool) {}
	}
	return spanCtx, finish
}

// workerSpan starts the operation span name of one run of the worker worker, with the attribute stego.worker
// (ST-SUP-RC35-OC09).
func (rt *Runtime) workerSpan(ctx context.Context, name, worker string) (context.Context, otel.Finish) {
	if rt.cfg.Telemetry == nil {
		return ctx, func(otel.Outcome, bool, bool) {}
	}
	spanCtx, finish, err := rt.cfg.Telemetry.StartWorkerOperation(ctx, otel.Child, name, worker)
	if err != nil {
		return ctx, func(otel.Outcome, bool, bool) {}
	}
	return spanCtx, finish
}

// CommandSpec is what the generated code declares of one command.
type CommandSpec[P any] struct {
	// Name is the command's name: the action of its audit rows and the operation of its probe.
	Name string
	// Writes are the entities that the command declares it writes (ST-SUP-RP10-LC02).
	Writes []Declared
	// Reads are the read-only declarations of the entities that the command declares it only reads (EntitySpec
	// ReadOnly), which its fill reaches through ReadRepo only, with Get and List and no lock (ST-SUP-RP10-LC53,
	// decision ST-SUP-Q257 (a)). Each row is decided with the entity's read or list permission as the caller, as a
	// query decides it (ST-SUP-RP10-LC13). No entity is in both Writes and Reads.
	Reads []Declared
	// Destinations are the outbox destinations of its effects (ST-SUP-RP10-LC07).
	Destinations []Destination
	// Relations are the relations whose tuples its fill may write (ST-SUP-RP06-LC10).
	Relations []authz.Relation
	// RetryOnConflict is the declared Retry on conflict: the most reruns after a conflict (ST-DECL-EN18).
	RetryOnConflict int
	// LockTimeout is the declared Lock timeout, or zero for DefaultLockTimeout (ST-SUP-RP10-LC28).
	LockTimeout time.Duration
	// Probe wraps the probe of one call in the command's typed probe (ST-SUP-RP10-LC14).
	Probe func(*probe.Probe) P
	// Permission is the command's declared permission, which Run decides on Resource before the fill
	// (ST-SUP-RP10-LC31). A command with a permission declares its resource, and one without declares neither.
	Permission string
	// Resource is the resource on which Run decides Permission: for a command that creates, the parent that the
	// new resource goes under.
	Resource *Resource
	// StoredPermission is the permission of a command that declares no Permission and whose fill decides it itself, with
	// Authz.Evaluate, on a stored row that it finds: the generated upsert. A guest updates only a row on which the fill
	// decided it with an allow (ST-SUP-RP10-LC78).
	StoredPermission string
	// ChangeEvents are the names of the change events of each entity that the command writes, which the generator
	// gives when the service has the kafka-producer component, or none: each create, update and delete of the
	// handle then stages its change event (ST-SUP-RC32-OC14, ST-SUP-RP10-LC36).
	ChangeEvents []ChangeEvents
	// Lists are the lists of the command's declaration, which the generator emits in the command contract from the
	// entity of the release (ST-SUP-RC32-OC16), and the generated upsert key of a collection. The command's handle
	// takes only these lists, so its fill gives no SQL text (ST-SUP-RP10-LC38). Each is a list of an entity in
	// Writes, or a list with no lock of an entity in Reads.
	Lists []AnyList
	// Resets are the counters, as <entity>.<field>, whose count of wrong attempts the fill may set to 0 with
	// ResetAttempts: the declared step-up reset of a command (ST-DECL-INV104, decision ST-SUP-Q205 (c)). Each is of an
	// entity in Writes, and the command decides its permission on a row.
	Resets []string
	// ResetGuards are the permissions on the resource type of the command of the other commands that write the
	// entities of Resets, and so may check their fields: ResetAttempts refuses a caller who holds one of them on the
	// row (security review of PR #489, second review, M2b).
	ResetGuards []string
	// WaitsForOwnWrites is the declared waits_for_own_writes of the command (ST-DECL-EN18): Serve and ServeRPC wait,
	// before Run decides the permission, for the pending revocations of the caller's own writes in its tenant, so
	// the command sees each row that the caller wrote in an earlier command (ST-SUP-RP10-LC60, decision ST-SUP-Q256
	// (a)).
	WaitsForOwnWrites bool
	// AnswerHolds is the one entity whose rows the answer of the command can hold, which the generator gives for each
	// write of a collection, whose answer is its one row: the runtime then keeps no entry for a parent or an ancestor
	// that the fill reads. Nil is an answer that can hold each row that the command read or wrote (ST-SUP-RP07-LC14).
	AnswerHolds Declared
	// CreatesWithChildren is the declared creates_with_children of the command (ST-DECL-INV108), and Witnesses the
	// witnesses of each decision of each reference among its written entities that checking proved: a reference of a
	// new row to a row that a Create of the same attempt wrote is decided by the record of that create when one of
	// them matches it (ST-SUP-RP10-LC59). NewCommand copies them, so a later change of the spec changes nothing.
	CreatesWithChildren bool
	Witnesses           []Witness
}

// Resource is the generated declaration of the resource of a command (ST-SUP-RP10-LC31): its resource type at the
// provider, the statement that reads the authorization token of its row, and the check of an ID; or, for a create
// of an entity with no parent, the service-level resource.
type Resource struct {
	// Type is the resource type at the provider, such as order, or the service-level resource type, such as service.
	Type string
	// Token reads the authz_token of the resource row: the tenant is $1 and the ID $2. It gives one text column, or
	// no row when the tenant holds no such row. With Entity it gives the version of the row too.
	Token string
	// Entity is the name of the entity of the resource when the command declares that it writes it, and empty for
	// every other command. The request then names the version of the row that it was decided on, in Match: Run
	// refuses another version before the fill, and refuses a request with no version when the fill changes the row
	// (ST-SUP-RP10-LC77).
	Entity string
	// Live tells whether the row of the ID $2 in the tenant $1 is there: it is not removed, and it follows no removed row
	// (ST-SUP-RP10-LC79). It gives one bool, false for a missing row. It is empty for an entity that follows no row and
	// that no row follows.
	Live string
	// ValidID tells whether id is a key of the resource, such as a uuid.
	ValidID func(id string) bool
	// Service is the service name of the service-level resource <Type>:<Service>, such as service:todo-svc, on which
	// Run decides a create of an entity with no parent, as Provision does (ST-SUP-RC27-OC09): no row names it, so
	// Run reads no row, and Token and ValidID are empty. It is empty for every other command.
	Service string
	// Marks is the statement Marks.Of of the entity of the resource when its rows can go to the trash or the archive, and
	// empty otherwise: a command whose resource is in the trash gets the answer of one that is not there, unless its fill
	// reads the row through a view of the trash (ST-SUP-RP10-LC72, Repository.With).
	Marks string
}

// Command is one checked command declaration.
type Command[P any] struct {
	spec   CommandSpec[P]
	writes map[Declared]bool
	// reads are the read-only entities that the command declares it reads (ST-SUP-RP10-LC53).
	reads        map[Declared]bool
	destinations map[string]Destination
	// bound are the relations that the authorization handle is bound with: the fill's own and those that the
	// runtime writes for the references of the written entities (ST-SUP-RP10-LC05); own are the fill's own.
	bound []authz.Relation
	own   map[authz.Relation]bool
	// changeEvents are the checked change events by entity name.
	changeEvents map[string]ChangeEvents
	// lists are the declared lists, which the handle takes only (ST-SUP-RP10-LC38).
	lists map[AnyList]listCopy
	// resets are the counters whose attempts the fill may reset (ST-DECL-INV104).
	resets map[string]bool
	// witnesses is the frozen witness table of a command that declares creates_with_children (ST-SUP-RP10-LC59).
	witnesses witnessTable
}

// NewCommand checks the declaration of one command.
func NewCommand[P any](spec CommandSpec[P]) (_ *Command[P], err error) {
	defer func() { err = fault.Refused("command", commandObject(spec.Name, spec.Writes), err) }()
	if spec.Name == "" || spec.Probe == nil {
		return nil, errors.New("command: a command needs a name and its probe")
	}
	if spec.RetryOnConflict < 0 || spec.LockTimeout < 0 {
		return nil, fmt.Errorf("command: %s declares a negative Retry on conflict or Lock timeout", spec.Name)
	}
	writes, err := checkWrites(spec.Name, spec.Writes)
	if err != nil {
		return nil, err
	}
	reads, err := checkReads(spec.Name, spec.Writes, spec.Reads)
	if err != nil {
		return nil, err
	}
	destinations, err := checkDestinations(spec.Name, spec.Destinations)
	if err != nil {
		return nil, err
	}
	if spec.StoredPermission != "" && spec.Permission != "" {
		return nil, fmt.Errorf("command: %s declares a permission, which Run decides, and a permission that its fill decides on a stored row", spec.Name)
	}
	if err := checkResource(spec.Name, spec.Permission, spec.Resource); err != nil {
		return nil, err
	}
	if err := checkResourceMarks(spec.Name, spec.Resource, spec.Writes, spec.Reads); err != nil {
		return nil, err
	}
	changeEvents, err := checkChangeEvents(spec.Name, spec.Writes, destinations, spec.ChangeEvents)
	if err != nil {
		return nil, err
	}
	lists, err := checkLists(spec.Name, spec.Lists, writes, reads)
	if err != nil {
		return nil, err
	}
	resets, err := checkResets(spec.Name, spec.Permission, spec.Resource, spec.Resets, spec.ResetGuards, spec.Writes)
	if err != nil {
		return nil, err
	}
	for r := range resets {
		resetCounters.Store(r, true)
	}
	witnesses, err := freezeWitnesses(bindMode{owner: spec.Name, command: true, commandPermission: spec.Permission},
		spec.CreatesWithChildren, spec.Witnesses, spec.Writes)
	if err != nil {
		return nil, err
	}
	spec.Witnesses = nil
	spec.Reads = slices.Clone(spec.Reads)
	bound, own := boundRelations(spec.Relations, spec.Writes)
	return &Command[P]{spec: spec, writes: writes, reads: reads, destinations: destinations, bound: bound, own: own,
		changeEvents: changeEvents, lists: lists, resets: resets, witnesses: witnesses}, nil
}

// commandObject names a command in a fault of the declaration: with the entity when it writes one, such as Todo.update,
// since each collection has an operation of the same name.
func commandObject(name string, writes []Declared) string {
	if len(writes) == 1 && writes[0] != nil {
		return writes[0].entityName() + "." + name
	}
	return name
}

// boundRelations gives the relations of an authorization handle: the declared ones, which the fill may write, and
// those that the runtime writes for the references of the written entities, which only the runtime writes. A
// declared relation that is the relation of a declared relationship or of a parent reference of a written entity is
// bound but is not the fill's own, as defence in depth behind the generators (ST-SUP-Q118).
func boundRelations(declared []authz.Relation, writes []Declared) ([]authz.Relation, map[authz.Relation]bool) {
	runtimeOnly := map[authz.Relation]bool{}
	for _, e := range writes {
		for _, r := range e.runtimeRelations() {
			runtimeOnly[r] = true
		}
	}
	own := make(map[authz.Relation]bool, len(declared))
	bound := slices.Clone(declared)
	for _, r := range declared {
		if !runtimeOnly[r] {
			own[r] = true
		}
	}
	seen := make(map[authz.Relation]bool, len(declared))
	for _, r := range declared {
		seen[r] = true
	}
	for _, e := range writes {
		for _, r := range e.relations() {
			if !seen[r] {
				seen[r] = true
				bound = append(bound, r)
			}
		}
	}
	return bound, own
}

func checkWrites(owner string, declared []Declared) (map[Declared]bool, error) {
	writes := make(map[Declared]bool, len(declared))
	for _, e := range declared {
		if e == nil {
			return nil, fmt.Errorf("command: %s declares a nil entity", owner)
		}
		writes[e] = true
	}
	return writes, nil
}

// checkResource refuses a permission without its resource, a resource without a permission, and a resource that
// lacks a part. Its token statement must match, as a whole, the one form
//
//	SELECT <column>[, version] FROM <table> WHERE tenant_id = $1 AND <key> = $2[::<type>] FOR <lock>[;]
//
// with plain identifiers only, so it reads one row of the tenant by its key and locks it, which makes the revocation's
// UPDATE of the row's token wait until the command's transaction ends (ST-SUP-RP10-LC31). The lock is NO KEY UPDATE for a
// command that changes the row, so two of them at one time take turns: with SHARE each would hold the lock that stops the
// write of the other, until the database ends one. It is SHARE for a command that only decides on the row. The lock comes
// before the decision, so a caller who may not change the row takes a turn on it too; SHARE stopped the writers before as
// well, and the rate limits of the caller bound it. Quotes, dollar quotes, comments and parentheses are refused, the form
// leaves no place for WITH, TABLE or VALUES but as the name of a table, such as public.values of an entity Value, and FOR
// KEY SHARE, which does not block that UPDATE, does not match.
func checkResource(owner, permission string, r *Resource) error {
	switch {
	case permission == "" && r == nil:
		return nil
	case permission == "" || r == nil:
		return fmt.Errorf("command: %s declares a permission without its resource, or a resource without a permission", owner)
	case r.Service != "" && (r.Type == "" || r.Token != "" || r.Live != "" || r.ValidID != nil || r.Entity != ""):
		return fmt.Errorf("command: the service-level resource of %s needs its type, and no statement, no ValidID and no entity", owner)
	case r.Service != "":
		return nil
	case r.Type == "" || r.ValidID == nil:
		return fmt.Errorf("command: the resource of %s needs its type and ValidID", owner)
	case r.Live != "" && (!strings.Contains(r.Live, "$1") || !strings.Contains(r.Live, "$2")):
		return fmt.Errorf("command: the statement Live of the resource of %s does not take the tenant as $1 and the ID as $2", owner)
	}
	if strings.ContainsAny(r.Token, `'"()`) || strings.Contains(r.Token, "$$") || strings.Contains(r.Token, "--") ||
		strings.Contains(r.Token, "/*") {
		return fmt.Errorf("command: the token statement of the resource of %s holds a quote, a comment or a parenthesis", owner)
	}
	form := tokenStatement.FindStringSubmatch(r.Token)
	if form == nil {
		return fmt.Errorf("command: the token statement of the resource of %s is not SELECT <column> FROM <table> WHERE tenant_id = $1 AND <key> = $2 FOR SHARE or FOR NO KEY UPDATE", owner)
	}
	if (form[1] != "") != (r.Entity != "") {
		return fmt.Errorf("command: the token statement of the resource of %s reads the version of the row, and only then, when the resource names its entity", owner)
	}
	return nil
}

// tokenStatement is the one form of the token statement of a resource.
var tokenStatement = regexp.MustCompile(`(?i)^\s*SELECT\s+[a-z_][a-z0-9_]*(\s*,\s*version)?\s+FROM\s+[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?\s+` +
	`WHERE\s+tenant_id\s*=\s*\$1\s+AND\s+[a-z_][a-z0-9_]*\s*=\s*\$2(::[a-z_][a-z0-9_]*)?\s+FOR\s+(?:SHARE|NO\s+KEY\s+UPDATE)\s*;?\s*$`)

// Request is what Run knows of one command request, from the generated handler.
type Request struct {
	// Tenant is the tenant of the verified identity, and Principal the principal that the handler decided.
	Tenant    tenant.Tenant
	Principal authz.Principal
	// Key is the inbound idempotency key, and Fingerprint the request's fingerprint (ST-SUP-RP07-LC05). An empty
	// Key runs the command without the idempotency wrapper (ST-SUP-RP10-LC11).
	Key         string
	Fingerprint string
	// Body is the request body, which Run decodes again for each attempt (ST-SUP-RP10-LC25).
	Body []byte
	// Files are the files of the request by the name of their part, for a command that declares files
	// (ST-SUP-RC20-OC66). Each attempt gets the same ones, sealed once.
	Files map[string]files.File
	// Resource is the ID of the resource that the request names, on which Run decides the command's permission
	// (ST-SUP-RP10-LC31). A command with no permission ignores it.
	Resource string
	// Match is the version of the row of Resource that the request names (Resource.Entity, ST-SUP-RP10-LC77).
	Match rowversion.Match
	// RequestID, ActorIP and UserAgent go to the audit rows.
	RequestID          string
	ActorIP, UserAgent string
	Retention          time.Duration
}

// Result is the answer of Run.
type Result struct {
	// Response is the response to send; when Problem is not empty, only its status is set.
	Response idempotency.Response
	// Problem is idempotency.ProblemInProgress or idempotency.ProblemReused when the wrapper answered without the
	// fill.
	Problem string
	// Replayed is true when Response is the stored response of a completed key.
	Replayed bool
	// Attempts is the number of calls of the fill.
	Attempts int
}

// Fill is a command fill as the generated code adapts it: it gets the decoded request and the handle, and gives
// the response to send.
type Fill[Req, P any] func(ctx context.Context, request Req, h *Handle[P]) (idempotency.Response, error)

// Run calls fill for the request req of the command cmd, inside the idempotency wrapper, or without it for an empty
// key, which leaves no key row (ST-SUP-RP10-LC11), in a transaction that it
// opens with tenant.Begin and ends with tenant.Commit or a rollback (ST-SUP-RP10-LC09, ST-SUP-RP10-LC11,
// ST-SUP-RP10-LC30). Each attempt decodes a copy of the body again with decode, binds a new handle, and calls the
// fill once; after the fill it enqueues the staged effects and records the buffered audit events as one batch, and
// commits only when the fill returns no error and met no conflict (ST-SUP-RP10-LC06, ST-SUP-RP10-LC07). A conflict
// rolls the attempt back and runs the fill again, after a random wait, while fewer reruns than the command's Retry
// on conflict have run and the deadline leaves room (ST-SUP-RP10-LC25, ST-SUP-RP10-LC28).
//
// Before the idempotency wrapper, and so before the fill and before any key row, each attempt decides the command's
// declared permission on the resource that the request names through the bound authorization handle, at the floor
// of ST-SUP-RP06-LC09 and the row's token, which it reads in the attempt's transaction; a deny ends Run with
// ErrDenied (ST-SUP-RP10-LC31).
//
// Run returns the fill's own error as it is, ErrDenied for a deny, ErrConflict after the last attempt, ErrCommitUnknown when the outcome of
// COMMIT is not known, and an internal error for a panic, which carries no part of the panic value
// (ST-SUP-RP10-LC12), and for every other fault.
func Run[Req, P any](ctx context.Context, rt *Runtime, cmd *Command[P], req Request,
	decode func(body []byte) (Req, error), fill Fill[Req, P]) (Result, error) {
	if rt == nil || cmd == nil || decode == nil || fill == nil {
		return Result{}, errors.New("command: Run needs the runtime, the command, the decoder and the fill")
	}
	if req.Tenant.IsZero() || req.Principal.IsZero() {
		return Result{}, errors.New("command: Run needs the tenant and the principal")
	}
	if req.RequestID == "" {
		req.RequestID = uuid.NewString()
	}
	// switched is 1 once a statement failed because the contract step of a seal dropped a clear column, or because
	// its prepared statement was stale: the entity took its statements after the contract, or the pools dropped their
	// prepared statements, and the call runs again once with no wait, beyond the declared Retry on conflict
	// (ST-SUP-RP10-LC49, ST-SUP-RP04-LC11).
	switched := 0
	// paid are the checks of counted values that the attempts of this call charged: a rerun checks the same request
	// again and does not charge them again (ST-SUP-RP10-LC54).
	paid := &charges{}
	for reruns := 0; ; reruns++ {
		result, err, conflict := runAttempt(ctx, rt, cmd, req, reruns, paid, decode, fill)
		result.Attempts = reruns + 1
		if conflict && switched == 0 && rerunsOnce(err) && ctx.Err() == nil {
			switched = 1
			continue
		}
		if !conflict || reruns >= cmd.spec.RetryOnConflict+switched || !waitRerun(ctx, rt, reruns+1) {
			return result, err
		}
	}
}

// waitRerun waits a random time of at most n times RerunStep before the n-th rerun, capped so at least RerunRoom is
// left before the deadline, and reports whether the rerun may start: it may not when less than RerunRoom is left
// after the wait (ST-SUP-RP10-LC28).
func waitRerun(ctx context.Context, rt *Runtime, n int) bool {
	wait := rand.N(time.Duration(n)*RerunStep + 1)
	clock := rt.clock()
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		room := deadline.Sub(clock.Now()) - RerunRoom
		if room <= 0 {
			return false
		}
		wait = min(wait, room)
	}
	select {
	case <-ctx.Done():
		return false
	case <-clock.After(wait):
	}
	if rt.rerun != nil {
		left := time.Duration(-1)
		if hasDeadline {
			left = deadline.Sub(clock.Now())
		}
		rt.rerun(n, wait, left)
	}
	return !hasDeadline || deadline.Sub(clock.Now()) >= RerunRoom
}

// fillFailure is the error of the wrapper's handler, which Wrap returns as it is: the outcome of the attempt.
type fillFailure struct {
	err      error
	conflict bool
	// logged is true when a log line of ST-SUP-RP10-LC39 already named the cause of the failure.
	logged bool
}

func (f *fillFailure) Error() string { return f.err.Error() }

// runAttempt runs one attempt in a transaction of its own and reports whether it ended in a conflict that a rerun
// may change.
func runAttempt[Req, P any](ctx context.Context, rt *Runtime, cmd *Command[P], req Request, reruns int, paid *charges,
	decode func([]byte) (Req, error), fill Fill[Req, P]) (result Result, err error, conflict bool) {
	ctx, finish := rt.span(ctx, AttemptSpanName)
	outcome := otel.OutcomeRolledBack
	defer func() { finish(outcome, reruns > 0, err != nil && !conflict) }()

	// An entity that took its statements after a seal contract takes those of the spec again when the clear column
	// and its checkpoint are back (security review of PR #452, L1), before the transaction begins.
	recheckSeals(ctx, rt, cmd.writes)
	if rt.cfg.Share != nil {
		// The place comes before the connection, so a busy tenant waits in a line of its own and not in the line of
		// the pool, where each other tenant waits too (ST-SUP-RP10-LC68). This defer runs after the one that ends the
		// transaction.
		give, err := rt.cfg.Share.Take(ctx, req.Tenant.ID())
		switch {
		case errors.Is(err, limit.ErrBusy):
			// No conflict: a rerun would only wait in the same line again.
			return Result{}, unavailablef("the tenant holds its share of the connections"), false
		case err != nil:
			return Result{}, &conflictError{text: "the tenant got no place for the transaction before the deadline"}, true
		}
		defer give()
	}
	tx, err := tenant.Begin(ctx, rt.cfg.DB, req.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		if isConflict(ctx, err) {
			return Result{}, &conflictError{text: "the transaction did not begin before the deadline"}, true
		}
		if statementUnavailable(ctx, err) {
			logUnavailable(ctx, cmd.spec.Name, "begin", err)
			return Result{}, unavailablef("the transaction did not begin"), false
		}
		return Result{}, internalf("the transaction did not begin"), false
	}
	if err := rt.markStep(ctx, tx); err != nil {
		_ = tx.Rollback()
		if isConflict(ctx, err) {
			return Result{}, &conflictError{text: "the transaction did not begin before the deadline"}, true
		}
		if statementUnavailable(ctx, err) {
			logUnavailable(ctx, cmd.spec.Name, "begin", err)
			return Result{}, unavailablef("the transaction did not begin"), false
		}
		return Result{}, internalf("the transaction did not begin"), false
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			// The attempt's audit record rolled back with it, and it holds no chain lock any more, so a read of a
			// rerun may write its own read row.
			rt.cfg.Audit.Forget(req.RequestID)
		}
	}()
	s := newState(ctx, rt, tx, req.Tenant, req.Principal, modeCommand, cmd.spec.Name, cmd.writes, cmd.destinations)
	s.reads = cmd.reads
	s.request = req
	s.witnesses = cmd.witnesses
	s.charges = paid
	s.changeEvents = cmd.changeEvents
	// The handle takes only the declared lists, and a list value RunTime takes the start of the attempt on the
	// runtime's clock (ST-SUP-RP10-LC38).
	s.lists, s.runTime = cmd.lists, rt.clock().Now()
	s.commandPermission, s.storedPermission = cmd.spec.Permission, cmd.spec.StoredPermission
	if cmd.spec.Resource != nil {
		s.versioned = cmd.spec.Resource.Entity
	}
	s.resets = cmd.resets
	s.resetGuards = cmd.spec.ResetGuards
	s.serviceLevel = cmd.spec.Resource != nil && cmd.spec.Resource.Service != ""
	if cmd.spec.AnswerHolds != nil {
		s.answerHolds = cmd.spec.AnswerHolds.auditType()
	}
	s.lockTimeout = cmd.spec.LockTimeout
	if s.lockTimeout == 0 {
		s.lockTimeout = DefaultLockTimeout
	}
	s.inbound = commandInbound(req.Key)
	if req.Key == "" {
		// A run with no key has no key of its own: its effects take the request ID, so two runs never share one.
		s.inbound = func(id string) string { return lengthPrefixed("", req.RequestID, id) }
	}
	// The first lock_timeout comes right after the tenant setting and before the key insert (ST-SUP-RP10-LC28).
	if err := s.setLockTimeout(ctx); err != nil {
		if isConflict(ctx, err) {
			return Result{}, s.fail(ctx, "lock timeout", err), true
		}
		if statementUnavailable(ctx, err) {
			logUnavailable(ctx, cmd.spec.Name, "lock timeout", err)
			return Result{}, unavailablef("the lock timeout was not set"), false
		}
		return Result{}, internalf("the lock timeout was not set"), false
	}
	if err := s.checkIsolation(ctx); err != nil {
		return Result{}, err, false
	}
	s.ownRelations = cmd.own
	if s.az, err = rt.cfg.Authz.Bind(tx, req.Tenant, req.Principal, cmd.bound); err != nil {
		return Result{}, internalf("the authorization handle was not bound"), false
	}
	if err := s.decideCommand(ctx, cmd.spec.Permission, cmd.spec.Resource, req.Resource); err != nil {
		return Result{}, err, errors.Is(err, ErrConflict)
	}
	call := rt.cfg.Probes.Bind(ctx, req.Tenant.ID(), req.Principal.Subject().String(), cmd.spec.Name)
	defer call.Rollback()
	h := &Handle[P]{st: s, probe: cmd.spec.Probe(call.Probe())}

	handler := func(ctx context.Context) (idempotency.Response, error) {
		// The stored answer of a completed key comes before this check: the change was made once. The row is locked
		// since the decision, so no other transaction gives it another version before the commit.
		err := s.checkResourceVersion()
		var request Req
		if err == nil {
			request, err = decode(bytes.Clone(req.Body))
		}
		if err != nil {
			s.close()
			call.Returned()
			if s.resourceHidden(err) {
				err = ErrDenied
			}
			return idempotency.Response{}, &fillFailure{err: err}
		}
		response, err := callFill(ctx, s, call, func(ctx context.Context) (idempotency.Response, error) {
			return fill(ctx, request, h)
		})
		if err != nil {
			return idempotency.Response{}, err
		}
		if transient(response) {
			return response, nil
		}
		if response, err = answerRevocation(ctx, s, response); err == nil {
			s.tagResource(response.Header)
		}
		return response, err
	}
	var wrapped idempotency.Result
	if req.Key == "" {
		// A command with an empty key runs without the wrapper and leaves no key row: no client can send it again
		// (ST-SUP-RP10-LC11).
		wrapped.Response, err = handler(ctx)
		wrapped.Commit = err == nil && !transient(wrapped.Response)
	} else {
		wrapped, err = idempotency.Wrap(ctx, wrapTx{s: s}, rt.keyed(idempotency.Request{Tenant: req.Tenant.ID(),
			Principal: req.Principal.Subject().String(), Key: req.Key, Fingerprint: req.Fingerprint,
			Retention: req.Retention, Erased: s.erasedAnswer}), handler)
	}
	// A check of a counted secret whose charge did not commit ran no verify: the call answers 503 and commits
	// nothing, whatever the fill returned (ST-SUP-RP10-LC54, security review of PR #451, H1).
	s.mu.Lock()
	chargeFailed := s.chargeFailed
	s.mu.Unlock()
	if chargeFailed {
		return Result{}, chargeUnavailable(), false
	}
	var failure *fillFailure
	switch {
	case errors.As(err, &failure) && !failure.conflict && !failure.logged:
		// A failure that no log line of ST-SUP-RP10-LC39 names gets its cause class, which OutcomeOf logs when it
		// answers 500 (ST-SUP-RP10-LC51).
		return Result{}, &fillFault{err: failure.err, action: cmd.spec.Name}, false
	case errors.As(err, &failure):
		return Result{}, failure.err, failure.conflict
	case err != nil && statementUnavailable(ctx, err):
		logUnavailable(ctx, cmd.spec.Name, "idempotency", err)
		return Result{}, unavailablef("the idempotency wrapper failed"), false
	case err != nil:
		// A statement of the wrapper itself failed: an internal error, never a conflict (ST-SUP-RP10-LC25).
		return Result{}, internalf("the idempotency wrapper failed"), false
	case wrapped.Problem != "" || wrapped.Replayed:
		return Result{Response: wrapped.Response, Problem: wrapped.Problem, Replayed: wrapped.Replayed}, nil, false
	case s.guest() && s.allows == 0:
		// The answer of the fill is dropped too: nothing allowed the guest to have it (ST-SUP-RP10-LC78).
		return Result{}, ErrNotFound, false
	case !wrapped.Commit:
		// A transient response of the fill: the wrapper stored nothing, and the attempt rolls back.
		return Result{Response: wrapped.Response}, nil, false
	}
	// A check that matched, and a new value of a counted field, reset the count of the row in the transaction that
	// commits (ST-SUP-RP10-LC54).
	if err := s.countAttempts(ctx); err != nil {
		return Result{}, err, errors.Is(err, ErrConflict)
	}
	if err := commit(ctx, s); err != nil {
		return Result{}, err, errors.Is(err, ErrConflict)
	}
	committed = true
	outcome = otel.OutcomeCommitted
	call.Commit()
	return Result{Response: wrapped.Response}, nil, false
}

// unavailableLog holds back the log of a step that the database could not serve to one line for each action and step
// in each authz.LogEvery.
var unavailableLog = authz.NewCauseLog(nil)

// logUnavailable logs that the database could not serve the step of the command action now, with no error text, so
// a 503 of an outage is never an answer that no log explains (walkthrough 10, B7). The line names the SQLSTATE class
// of err, such as 53 for a full disk (53100) or no memory (53200), 57 for a server that shuts down and 08 for a lost
// connection, or none for an error with no SQLSTATE, such as a refused connection; it never names the code in full or
// the message, so an alert can tell the class of resources from an outage (security review of PR #499, L1).
func logUnavailable(ctx context.Context, action, step string, err error) {
	LogUnavailable(ctx, unavailableLog, action, step, err)
}

// LogUnavailable logs the warn line of logUnavailable for a step outside Run whose 503 the database caused, such as
// the tenant gate of a service, which reads the tenant list before any command (walkthrough 29, SQL53-LOG): with no
// line there, a pool that cannot connect answered each call 503 and the page on class 53 never fired. held holds back
// the lines of the caller to one for each action and step in each authz.LogEvery, as logUnavailable does; a nil held
// is the log of logUnavailable, so a caller with no log of its own still floods no log (security review of PR #25, N1).
func LogUnavailable(ctx context.Context, held *authz.CauseLog, action, step string, err error) {
	if held == nil {
		held = unavailableLog
	}
	if ok, back := held.Allow(action + "/" + step); ok {
		slog.WarnContext(ctx, "command: the database cannot serve now", otel.SlogEventKey, "command.database.unavailable", "action", action, "step", step,
			"cause", "unavailable", "sqlstate_class", sqlStateClass(err), "held_back", back)
	}
}

// sqlStateClass gives the class of the SQLSTATE of err, its first two characters, or none when err has no SQLSTATE, and
// xx for a code that is not a SQLSTATE: two digits or upper-case letters. It gives no other part of the code.
func sqlStateClass(err error) string {
	code := sqlState(err)
	if len(code) < 2 {
		return "none"
	}
	if class := code[:2]; strings.Trim(class, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
		return class
	}
	return "xx"
}

// answerRevocation sets the revocation headers of a response that commits (ST-SUP-RP10-LC35, ST-SUP-RC29-OC16):
// when the transaction enqueued a tuple, Authz-Revocation: pending and Authz-Revocation-Location with the path of the
// revocation's status; otherwise neither header, also when the fill set one. It runs before the idempotency wrapper
// stores the response, so a replay gives the same headers byte for byte.
func answerRevocation(ctx context.Context, s *state, response idempotency.Response) (idempotency.Response, error) {
	header := response.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	header.Del(authz.RevocationHeader)
	header.Del(authz.RevocationLocationHeader)
	revocation, ok, err := s.az.Current(ctx)
	if err != nil {
		return idempotency.Response{}, &fillFailure{err: internalf("the revocation of the transaction was not read")}
	}
	if ok {
		header.Set(authz.RevocationHeader, string(authz.RevocationPending))
		header.Set(authz.RevocationLocationHeader, authz.RevocationPath+revocation.ID().String())
	}
	response.Header = header
	return response, nil
}

// decideCommand decides the command's declared permission on the resource id with the attempt's authorization
// handle, before the idempotency wrapper (ST-SUP-RP10-LC31). It reads and locks the resource row through the
// bound transaction, after lock_timeout, so no revocation can change its token before the commit, and decides at
// the revocation floor with the same consistency whether or not the row exists, so a missing row and a denied one
// cost the same calls, take the same time and give the same answer. An ID that is not a key of the resource is
// denied without a statement. A command with no permission decides nothing.
func (s *state) decideCommand(ctx context.Context, permission string, r *Resource, id string) error {
	if r == nil {
		return nil
	}
	if r.Service != "" {
		// A create of an entity with no parent names no row: Run decides on the service-level resource, with no row
		// to read, at the floor (ST-SUP-RP10-LC31).
		id = r.Service
	} else if id == "" || !r.ValidID(id) {
		return ErrDenied
	}
	live := true
	if r.Service == "" {
		if err := s.setLockTimeout(ctx); err != nil {
			return s.fail(ctx, "lock timeout", err)
		}
		var token sql.NullString
		var version sql.NullInt64
		columns := []any{&token}
		if r.Entity != "" {
			columns = append(columns, &version)
		}
		err := s.queryRow(ctx, r.Token, s.tenant.ID(), id).Scan(columns...)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return s.fail(ctx, "read the token of the resource", err)
		}
		// The row's token is not given to the decision: a missing row has none, and the floor alone gives one
		// consistency for both. While the floor is zero, the decision is fresh, which is at least as fresh as any
		// token of the row.
		_ = token
		s.resourceVersion = version.Int64
		// A removed row, and a row that follows one, is denied as a missing row is, with the same calls: its
		// relationships can still be there (ST-SUP-RP10-LC79).
		if r.Live != "" {
			if err := s.queryRow(ctx, r.Live, s.tenant.ID(), id).Scan(&live); err != nil {
				return s.fail(ctx, "read whether the resource is removed", err)
			}
		}
	}
	allowed, err := s.evaluate(ctx, s.az, permission, r.Type, id, "", nil)
	switch {
	case errors.Is(err, ErrNotFound):
		// The ID makes no resource ID at the provider (ST-SUP-RP06-LC22): no principal may act on it.
		return ErrDenied
	case errors.Is(err, ErrConflict) || errors.Is(err, ErrInternal):
		return err
	case authz.Transient(err):
		// The provider could not decide now, such as for some seconds after a schema write: 503 with Retry-After
		// (ST-SUP-Q140).
		return ErrUndecided
	case err != nil:
		return internalf("the permission of the command was not decided")
	}
	if !allowed || !live {
		return ErrDenied
	}
	if r.Service == "" {
		s.decide(r.Type, id)
	}
	return s.hideResource(ctx, r, id)
}

// checkResourceVersion refuses, after the permission of the command and before its fill, a request that names another
// version of the resource row than the row has (ST-SUP-RP10-LC77). A request that names none goes on: changesResource
// refuses it when the fill changes the row.
func (s *state) checkResourceVersion() error {
	if s.versioned == "" || !s.request.Match.Stated() {
		return nil
	}
	return s.request.Match.Check(s.resourceVersion)
}

// changesResource refuses the update or the delete of the resource row of a command whose request names no version of
// it, and ends the call, so a fill that ignores the error commits nothing (ST-SUP-RP10-LC77).
func (s *state) changesResource(entity, id string) error {
	if s.versioned == "" || entity != s.versioned || !strings.EqualFold(id, s.request.Resource) {
		return nil
	}
	if err := s.request.Match.Required(); err != nil {
		return s.breakWith(err)
	}
	return nil
}

// tagResource gives an answer the version that the resource row has at the end of the fill, so the next change can
// name it. A row that the fill deleted has none.
func (s *state) tagResource(h http.Header) {
	if s.versioned == "" {
		return
	}
	version := s.resourceVersion
	for row, written := range s.written {
		if row.entity == s.versioned && strings.EqualFold(row.id, s.request.Resource) {
			version = written
		}
	}
	if version > 0 {
		rowversion.SetTag(h, version)
	}
}

// callFill calls fill, ends the handle and the probe call when it returns or panics, and then, when the call met no
// conflict and no fault, enqueues the staged effects, closes or marks the stored answers of the rows with personal
// values (settleAnswers), counts the space of the files (settleSpace) and records the audit events. It gives the outcome of the call
// as a *fillFailure.
func callFill[R any](ctx context.Context, s *state, call *probe.Call, fill func(context.Context) (R, error)) (R, error) {
	var zero R
	ended := false
	defer func() {
		if !ended {
			// The fill ended its goroutine with runtime.Goexit, as t.FailNow does, which recover does not see: the
			// handle still closes, and the attempt's deferred rollback runs as for a panic.
			s.close()
			call.Returned()
		}
	}()
	// The fill runs on a goroutine of its own, so a fill that ends through runtime.Goexit, which recover does not
	// see, ends only that goroutine and counts as a panic (ST-SUP-RP10-LC12).
	type outcome struct {
		result   R
		err      error
		panicked bool
	}
	done := make(chan outcome, 1)
	go func() {
		o := outcome{panicked: true}
		defer func() {
			_ = recover()
			done <- o
		}()
		r, err := fill(ctx)
		o = outcome{result: r, err: err}
	}()
	o := <-done
	result, err, panicked := o.result, o.err, o.panicked
	ended = true
	s.close()
	call.Returned()
	switch {
	case panicked:
		return zero, &fillFailure{err: errPanic}
	case s.conflict != nil:
		// A fill that ignores a conflict cannot commit (ST-SUP-RP10-LC25).
		return zero, &fillFailure{err: s.conflict, conflict: true}
	case s.resourceHidden(cmp.Or(s.broken, err)):
		// The resource of the command is in the trash, so the call did not find it, whatever the fill did.
		return zero, &fillFailure{err: ErrDenied}
	case s.broken != nil:
		return zero, &fillFailure{err: s.broken, logged: s.logged}
	case err != nil:
		return zero, &fillFailure{err: err, conflict: errors.Is(err, ErrConflict)}
	}
	// The messages of the attempt itself, such as of the after slot of the delete, come after the empty ones.
	if err := s.emptyMessages(ctx); err != nil {
		return zero, &fillFailure{err: err, conflict: errors.Is(err, ErrConflict)}
	}
	if err := s.enqueue(ctx); err != nil {
		return zero, &fillFailure{err: err, conflict: errors.Is(err, ErrConflict)}
	}
	answer, stored := any(result).(idempotency.Response)
	var kept *idempotency.Response
	if stored {
		kept = &answer
	}
	if err := s.settleAnswers(ctx, kept); err != nil {
		return zero, &fillFailure{err: err, conflict: errors.Is(err, ErrConflict)}
	}
	if err := s.settleSpace(ctx); err != nil {
		return zero, &fillFailure{err: err, conflict: errors.Is(err, ErrConflict)}
	}
	if err := s.recordEvents(ctx); err != nil {
		return zero, &fillFailure{err: err, conflict: errors.Is(err, ErrConflict)}
	}
	return result, nil
}

// commit commits the attempt's transaction with tenant.Commit (ST-SUP-RP10-LC30) after it sets lock_timeout for the
// statements of COMMIT (ST-SUP-RP10-LC28). A conflict SQLSTATE from COMMIT is a conflict; a context error, a lost
// connection or any error with no SQLSTATE is an outcome that is not known (ST-SUP-RP10-LC25); any other error is an
// internal error after a rollback. An error of tenant.Commit before COMMIT is sent is a conflict when it is a
// conflict or a cancel, and an internal error otherwise: the transaction did not commit. A run whose context ended
// does not commit: database/sql refuses COMMIT on a transaction whose context is done.
func commit(ctx context.Context, s *state) error {
	if s.rt.beforeCommit != nil {
		if err := s.rt.beforeCommit(ctx, s.tx); err != nil {
			return internalf("the step before COMMIT failed")
		}
	}
	if err := s.setLockTimeout(ctx); err != nil {
		if isConflict(ctx, err) {
			return s.fail(ctx, "lock timeout", err)
		}
		return internalf("the lock timeout was not set before COMMIT")
	}
	s.rt.stepped("commit", s.tx)
	err := tenant.Commit(ctx, s.tx, s.tenant)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, tenant.ErrTenantChanged):
		return internalf("the tenant setting of the transaction changed, so it was rolled back")
	case errors.Is(err, tenant.ErrNotCommitted) && isConflict(ctx, err):
		return &conflictError{text: fmt.Sprintf("the step before COMMIT ended with SQLSTATE %q or the deadline", sqlState(err))}
	case errors.Is(err, tenant.ErrNotCommitted):
		return internalf("the step before COMMIT failed with SQLSTATE %q", sqlState(err))
	case conflictStates[sqlState(err)]:
		return &conflictError{text: fmt.Sprintf("COMMIT ended with SQLSTATE %q", sqlState(err))}
	case commitKnown(sqlState(err)):
		return internalf("COMMIT ended with SQLSTATE %q", sqlState(err))
	default:
		return ErrCommitUnknown
	}
}

// commitKnown reports whether a COMMIT that failed with the SQLSTATE code surely did not take effect: the server
// answered with an error of the transaction, not of the connection, the server or the system.
func commitKnown(code string) bool {
	if code == "" || code == "40003" {
		return false
	}
	switch code[:2] {
	case "08", "53", "57", "58", "XX":
		return false
	}
	return true
}

// checkIsolation refuses a transaction that does not run at READ COMMITTED: a locked read must see the row that
// another transaction committed after this one began, and the idempotency wrapper expects it (ST-SUP-RP07-LC03).
func (s *state) checkIsolation(ctx context.Context) error {
	var level string
	if err := s.queryRow(ctx, `SELECT pg_catalog.current_setting('transaction_isolation')`).Scan(&level); err != nil {
		return s.fail(ctx, "isolation check", err)
	}
	if level != "read committed" {
		return s.breakWith(internalf("the transaction runs at %s, not at read committed", level))
	}
	return nil
}

// errDeadline is the error of a worker run that reached its deadline under a lease: it rolls back, and the tenant
// runs again in the next tick (ST-SUP-RP10-LC22).
var errDeadline = &conflictError{text: "the run reached its deadline before the lease can expire"}

// newState makes the state of one attempt.
func newState(ctx context.Context, rt *Runtime, tx *sql.Tx, t tenant.Tenant, p authz.Principal, m mode, action string,
	writes map[Declared]bool, destinations map[string]Destination) *state {
	s := &state{rt: rt, tx: tx, tenant: t, principal: p, mode: m, action: action, writes: writes,
		destinations: destinations, stagedK: map[string]bool{}, written: map[rowKey]int64{}, changes: map[string]int{},
		sealSwitches: sealSwitches.Load()}
	if deadline, ok := ctx.Deadline(); ok {
		s.deadline = deadline
	}
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		s.traceID, s.spanID = span.TraceID().String(), span.SpanID().String()
	}
	return s
}

// wrapTx is the transaction that Run gives the idempotency wrapper: it sets lock_timeout before each statement of
// the wrapper (ST-SUP-RP10-LC28), and it cannot end the transaction.
type wrapTx struct {
	s *state
}

func (w wrapTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if err := w.s.setLockTimeout(ctx); err != nil {
		return nil, err
	}
	w.s.rt.stepped("wrapper", w.s.tx)
	return w.s.exec(ctx, query, args...)
}

func (w wrapTx) QueryRowContext(ctx context.Context, query string, args ...any) idempotency.Row {
	if err := w.s.setLockTimeout(ctx); err != nil {
		return errRow{err: err}
	}
	w.s.rt.stepped("wrapper", w.s.tx)
	return w.s.queryRow(ctx, query, args...)
}

func (w wrapTx) Rollback() error {
	return errors.New("command: the idempotency wrapper does not end the transaction")
}

// transient tells whether a response of the fill is one that the idempotency wrapper does not store, so the
// attempt rolls back: a server error, 429, or a 409 with the conflict code. A run with no key keeps the same rule.
func transient(resp idempotency.Response) bool {
	return resp.Status >= 500 || resp.Status == http.StatusTooManyRequests ||
		(resp.Status == http.StatusConflict && resp.Code == idempotency.ConflictCode)
}

// rowsTx is the transaction that settleAnswers gives the functions of the table of rows: it cannot end it.
type rowsTx struct{ s *state }

func (r rowsTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return r.s.exec(ctx, query, args...)
}

func (r rowsTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return r.s.query(ctx, query, args...)
}

// errRow is a row whose statement did not run.
type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

// statusOK is the status of a consumed message's stored response.
const statusOK = http.StatusOK

// markStepStatement sets the writer marker of the transaction only, with the function named with its schema.
const markStepStatement = "SELECT pg_catalog.set_config('" + manifest.SchemaStepSetting + "', $1, true)"

// markStep sets the writer marker stego.schema_step in the transaction tx, before its first write, when the release
// has an open change with a sync trigger (ST-SUP-RC01-OC23).
func (rt *Runtime) markStep(ctx context.Context, tx *sql.Tx) error {
	if rt.schemaStep == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, markStepStatement, rt.schemaStep)
	return err
}

// problemType gives the problem type URI of the problem name under the problem base of the service
// (ST-SUP-RC30-OC02), about:blank with no base (ST-SUP-RC32-OC19), and "" for no name.
func (rt *Runtime) problemType(name string) string {
	if name == "" {
		return name
	}
	if rt == nil || rt.cfg.ProblemBase == "" {
		// With no problem base, the type is about:blank, never a bare word (ST-SUP-RC32-OC19).
		return "about:blank"
	}
	return rt.cfg.ProblemBase + name
}
