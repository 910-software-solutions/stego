package probe

import (
	"context"
	"errors"
	"slices"
	"time"

	"go.opentelemetry.io/otel/trace"
)

// builtin makes the descriptor of one built-in observation. Its fields are enums whose values the Builtins of the
// runtime hold, and it has no emitter: only the runtime's own methods send it.
func builtin(name string, kind Kind, severity Severity, c class, fields ...string) *Observation {
	o := &Observation{name: name, signal: name, message: builtinMessages[name], kind: kind, severity: severity, counts: CountsCommitted, class: c}
	for _, f := range fields {
		o.fields = append(o.fields, field{name: f, typ: FieldEnum})
	}
	return o
}

// The built-in observations of ST-SUP-RP12-LC21 and ST-SUP-RP12-LC23, with their fixed names and severities.
var (
	telemetryStarted = builtin("telemetry.runtime.started", Event, Info, serviceClass)
	telemetryStopped = builtin("telemetry.runtime.stopped", Event, Info, serviceClass)
	serviceReady     = builtin("service.ready", Event, Info, serviceClass)
	serviceStopping  = builtin("service.stopping", Event, Info, serviceClass)
	serviceFailed    = builtin("service.failed", Event, Error, serviceClass)
	httpDiagnostic   = builtin("http.server.diagnostic", Event, Warn, serviceClass)
	// schemaMismatch is the alert of a start whose database does not satisfy the schema manifest, one for each class
	// of the faults: the service starts, and the migration job refuses the database (decision on finding F10 of the
	// schema-change research, owner, 2026-11-13).
	schemaMismatch = builtin("schema.manifest.mismatch", Event, Error, serviceClass, "class")

	// workerRunFailed has the fixed cause class of the run's error besides its outcome (ST-SUP-RC35-OC06, decision on
	// ST-SUP-Q159).
	workerRunFailed = builtin("worker.run.failed", Event, Error, workerClass, "worker", "outcome", "cause")
	// workerRunWaiting is worker.run.failed of a run that waits for the relations of a row (the cause
	// relations_pending), a WARN: the outbox dispatches the message again, and a run past the bound of the wait has
	// another cause and is an Error (walkthrough 25, L-3).
	workerRunWaiting = builtin("worker.run.failed", Event, Warn, workerClass, "worker", "outcome", "cause")
	// workerRunCompleted is a run that committed, an Info with the worker name only (decision on ST-SUP-Q210).
	workerRunCompleted = builtin("worker.run.completed", Event, Info, workerClass, "worker")
	workerTickSkipped  = builtin("worker.tick.skipped", Counter, Warn, workerClass, "worker")
	// workerTickFailed is a tick that did not read the tenant list, so it ran no tenant (security review of PR #337,
	// L2; decision on ST-SUP-Q141).
	workerTickFailed      = builtin("worker.tick.failed", Event, Error, workerClass, "worker")
	workerTenantUnreached = builtin("worker.tenant.unreached", Counter, Warn, workerClass, "worker")

	backfillRows       = builtin("schema.backfill.rows", Counter, Info, backfillClass, "change")
	backfillFailedRows = builtin("schema.backfill.failed_rows", Counter, Warn, backfillClass, "change")
	backfillDuplicates = builtin("schema.backfill.duplicate_groups", Counter, Warn, backfillClass, "change")
	backfillCompleted  = builtin("schema.backfill.completed", Event, Info, backfillClass, "change")
	backfillStalled    = builtin("schema.backfill.stalled", Event, Error, backfillClass, "change")
	backfillThrottled  = builtin("schema.backfill.throttled", Counter, Warn, backfillClass, "change", "reason")

	requestLimited   = builtin("request.limited", Counter, Warn, requestClass, "route", "limit", "outcome")
	requestOverLimit = overLimit()
)

// overLimit is request.over_limit: the fields of request.limited, and the count of the events held back.
func overLimit() *Observation {
	o := builtin("request.over_limit", Event, Warn, requestClass, "route", "limit", "outcome")
	o.fields = append(o.fields, field{name: "held_back", typ: FieldInteger})
	return o
}

// builtinMessages are the fixed messages of the console lines of the built-in observations (walkthrough 25, L-1).
var builtinMessages = map[string]string{
	"telemetry.runtime.started":        "Telemetry runtime started",
	"telemetry.runtime.stopped":        "Telemetry runtime stopped",
	"service.ready":                    "Service is ready",
	"service.stopping":                 "Service is stopping",
	"service.failed":                   "Service failed",
	"http.server.diagnostic":           "HTTP server reported a diagnostic",
	"schema.manifest.mismatch":         "The database does not satisfy the schema manifest",
	"worker.run.failed":                "A worker run did not commit",
	"worker.run.completed":             "A worker run committed",
	"worker.tick.skipped":              "A worker tick was skipped",
	"worker.tick.failed":               "A worker tick did not read the tenant list",
	"worker.tenant.unreached":          "A worker tick did not reach a tenant",
	"schema.backfill.rows":             "A backfill moved rows",
	"schema.backfill.failed_rows":      "Rows of a backfill failed the conversion",
	"schema.backfill.duplicate_groups": "A backfill found duplicate groups",
	"schema.backfill.completed":        "A backfill completed",
	"schema.backfill.stalled":          "A backfill stalled",
	"schema.backfill.throttled":        "A backfill was throttled",
	"request.limited":                  "A request was over its limit",
	"request.over_limit":               "A caller or a tenant sent more requests than its limit",
}

// builtinObservations are the built-in observations, whose names no declared observation may take.
var builtinObservations = []*Observation{telemetryStarted, telemetryStopped, serviceReady, serviceStopping, serviceFailed, httpDiagnostic, schemaMismatch, workerRunFailed, workerRunCompleted, workerTickFailed, workerTickSkipped, workerTenantUnreached, backfillRows, backfillFailedRows, backfillDuplicates, backfillCompleted, backfillStalled, backfillThrottled, requestLimited, requestOverLimit}

// builtinName tells whether name is the name of a built-in observation.
func builtinName(name string) bool {
	for _, o := range builtinObservations {
		if o.name == name {
			return true
		}
	}
	return false
}

// ServiceEvent is one fixed service event of the telemetry runtime (ST-SUP-RP12-LC21).
type ServiceEvent uint8

const (
	TelemetryStarted ServiceEvent = iota + 1
	TelemetryStopped
	ServiceReady
	ServiceStopping
	ServiceFailed
	HTTPDiagnostic
)

func (e ServiceEvent) observation() *Observation {
	switch e {
	case TelemetryStarted:
		return telemetryStarted
	case TelemetryStopped:
		return telemetryStopped
	case ServiceReady:
		return serviceReady
	case ServiceStopping:
		return serviceStopping
	case ServiceFailed:
		return serviceFailed
	case HTTPDiagnostic:
		return httpDiagnostic
	}
	return nil
}

// SchemaFaultClasses are the values of the field class of schema.manifest.mismatch: the classes of the faults of
// the schema manifest check (manifest.FaultClass), so that an operator can page on the classes that touch the
// tenant wall and the grants only.
var SchemaFaultClasses = []string{"rls", "policy", "grant", "owner", "trigger", "function", "rule", "column", "other"}

// SchemaMismatch sends schema.manifest.mismatch, an Error, with the class of the faults. A class that is not one of
// SchemaFaultClasses is dropped and counted.
func (r *Runtime) SchemaMismatch(ctx context.Context, class string) {
	r.core.builtin(ctx, schemaMismatch, 1, class)
}

// SchemaMismatch records schema.manifest.mismatch.
func (r *Recorder) SchemaMismatch(ctx context.Context, class string) {
	r.core.builtin(ctx, schemaMismatch, 1, class)
}

// WorkerOutcome is the fixed outcome of a worker run that did not commit (ST-SUP-RC35-OC09).
type WorkerOutcome string

const (
	WorkerRolledBack WorkerOutcome = "rolled_back"
	WorkerFenced     WorkerOutcome = "fenced"
	WorkerPanicked   WorkerOutcome = "panicked"
	// WorkerNotGranted is the outcome of a consumer run that the database refused for a privilege that the worker
	// role lacks (SQLSTATE 42501), whose message is parked (decision on ST-SUP-Q141).
	WorkerNotGranted WorkerOutcome = "not_granted"
	// WorkerRefused is the outcome of a consumer run that ends in a permanent refusal, such as a declared refusal of
	// the fill or the message of a tenant that is not active; WorkerDenied of a run that the decision port denies as
	// the staging principal; WorkerUndecided of a run whose provider could not decide now; and WorkerConflict of a
	// run that met a conflict and is dispatched again (ST-SUP-RC35-OC06, decision on ST-SUP-Q159).
	WorkerRefused   WorkerOutcome = "refused"
	WorkerDenied    WorkerOutcome = "denied"
	WorkerUndecided WorkerOutcome = "undecided"
	WorkerConflict  WorkerOutcome = "conflict"
)

// workerOutcomes are the values of the field outcome of worker.run.failed.
var workerOutcomes = []WorkerOutcome{WorkerRolledBack, WorkerFenced, WorkerPanicked, WorkerNotGranted, WorkerRefused,
	WorkerDenied, WorkerUndecided, WorkerConflict}

// WorkerCauses are the values of the field cause of worker.run.failed: the fixed class of the error of a run that did
// not commit, never its text (ST-SUP-RC35-OC06). invalid, not_found, refused, conflict, closed and internal are the
// errors of the handle; deadline is a run that reached its deadline; panic a fill that panicked; fill_json, fill_parse
// and fill_canceled an error of the fill whose chain holds an encoding/json error, a strconv NumError or a time
// ParseError, or context.Canceled, read from its type (decision ST-SUP-Q203 (b)); fill_error another error of the
// fill; undecided a provider that could not decide now; not_granted a
// privilege that the worker role lacks; statement a statement that the database failed, such as for an undefined
// column, a statement timeout or a lost connection; data a statement that failed on the values of the row, such as
// for a foreign key or a check; declared_refusal a declared refusal of the fill; staging_denied a deny of
// the staging principal; tenant a message of a tenant that is not active or a tenant list that was not read;
// message a message that the runtime cannot take, such as a payload that is not one JSON value; fenced a run that
// its lease fenced; create_without_parent a worker's create of a row with a resource type and no parent to decide on
// (command.ErrNoParent); relations_pending a consumer run that failed after a decision denied a row whose relations
// the relay had not written yet; and unknown a run whose class the observer did not get.
var WorkerCauses = []string{"invalid", "not_found", "refused", "conflict", "closed", "internal", "deadline", "panic",
	"fill_error", "undecided", "not_granted", "declared_refusal", "staging_denied", "tenant", "message", "fenced", "statement", "data", "unknown",
	"create_without_parent", "worker_tuple_missing", "fill_json", "fill_parse", "fill_canceled",
	"relations_pending"}

// SchemaChange is one schema change of the declaration. Open is set when its last step is expand.
type SchemaChange struct {
	ID   string
	Open bool
}

// Builtins is the part of the declaration that the built-in observations read: the declared workers, which are the
// values of the field worker, and the open schema changes, which are the values of the field change. Each is at
// most 127, so each built-in counter has at most 127 series (ST-DECL-INV64, ST-DECL-INV79).
type Builtins struct {
	workers map[string]bool
	changes []string
	open    map[string]bool
}

// NewBuiltins checks the declared worker names and the schema changes and keeps the open changes only.
func NewBuiltins(workers []string, changes []SchemaChange) (*Builtins, error) {
	b := &Builtins{workers: map[string]bool{}, open: map[string]bool{}}
	for _, name := range workers {
		if !emitterName(name) || b.workers[name] {
			return nil, errors.New("probe: the worker name " + quoted(name) + " is not well formed or is repeated")
		}
		b.workers[name] = true
	}
	if len(b.workers) > 127 {
		return nil, errors.New("probe: more than 127 workers")
	}
	seen := map[string]bool{}
	for _, change := range changes {
		if !emitterName(change.ID) || seen[change.ID] {
			return nil, errors.New("probe: the schema change " + quoted(change.ID) + " is not well formed or is repeated")
		}
		seen[change.ID] = true
		if change.Open {
			b.changes = append(b.changes, change.ID)
			b.open[change.ID] = true
		}
	}
	if len(b.changes) > 127 {
		return nil, errors.New("probe: more than 127 open schema changes")
	}
	return b, nil
}

// Changes are the values of the field change: the IDs of the open schema changes, in the order of the declaration.
func (b *Builtins) Changes() []string { return append([]string(nil), b.changes...) }

// builtin sends one built-in observation at once: it belongs to no call, so nothing holds it. The fields are the
// enum values; a value outside its set is dropped and counted.
func (c *core) builtin(ctx context.Context, o *Observation, count int64, values ...string) {
	if o == nil || len(values) != len(o.fields) || count < 0 {
		c.dropped.Add(1)
		return
	}
	r := &record{obs: o, count: count, time: time.Now()}
	r.spanCtx = trace.SpanContextFromContext(ctx)
	for i, v := range values {
		ok := false
		switch o.fields[i].name {
		case "worker":
			ok = c.builtins.workers[v]
		case "change":
			ok = c.builtins.open[v]
		case "class":
			ok = slices.Contains(SchemaFaultClasses, v)
		case "outcome":
			ok = slices.Contains(workerOutcomes, WorkerOutcome(v))
		case "cause":
			ok = slices.Contains(WorkerCauses, v)
		case "reason":
			// The reasons of schema.backfill.throttled (walkthrough 25: the field had no check, so each was dropped).
			ok = slices.Contains(BackfillThrottleReasons, v)
		}
		if !ok {
			c.dropped.Add(1)
			return
		}
		r.values = append(r.values, Enum(v))
	}
	c.send(r)
}

// Service sends one fixed service event, with the trace ID and the span ID of ctx when they are valid and no
// field. It goes to the console in every setting and to OTLP when a collector endpoint is set (ST-SUP-RP12-LC22).
func (r *Runtime) Service(ctx context.Context, event ServiceEvent) {
	r.core.builtin(ctx, event.observation(), 1)
}

// Service records one fixed service event.
func (r *Recorder) Service(ctx context.Context, event ServiceEvent) {
	r.core.builtin(ctx, event.observation(), 1)
}

// Worker is the built-in observations of one declared worker. A name that the Builtins do not hold is dropped and
// counted.
type Worker struct {
	core *core
	name string
}

// Worker gives the built-in observations of the worker.
func (r *Runtime) Worker(name string) Worker { return Worker{core: r.core, name: name} }

// Worker gives the built-in observations of the worker, recorded.
func (r *Recorder) Worker(name string) Worker { return Worker{core: r.core, name: name} }

// RunFailed sends worker.run.failed for a run that did not commit, with the worker name, the outcome and the cause
// unknown. Use RunFailedCause, which gives the cause class of the run.
func (w Worker) RunFailed(ctx context.Context, outcome WorkerOutcome) {
	w.RunFailedCause(ctx, outcome, "unknown")
}

// RunFailedCause sends worker.run.failed for a run that did not commit, with the worker name, the outcome and the
// fixed cause class of its error, one of WorkerCauses, and nothing else (ST-SUP-RC35-OC06).
// A run of the cause RelationsPendingCause is a WARN, as the outbox dispatches its message again; each other run is
// an ERROR (walkthrough 25, L-3).
func (w Worker) RunFailedCause(ctx context.Context, outcome WorkerOutcome, cause string) {
	o := workerRunFailed
	if cause == RelationsPendingCause {
		o = workerRunWaiting
	}
	w.core.builtin(ctx, o, 1, w.name, string(outcome), cause)
}

// RelationsPendingCause is the cause class of a consumer run that waits for the relations of a row that the relay
// has not written yet: its worker.run.failed is a WARN (walkthrough 25, L-3).
const RelationsPendingCause = "relations_pending"

// RunCompleted sends worker.run.completed, an Info, for a run that committed, with the worker name and nothing else
// (decision on ST-SUP-Q210). The console writes it when STEGO_LOG_LEVEL is info or debug.
func (w Worker) RunCompleted(ctx context.Context) {
	w.core.builtin(ctx, workerRunCompleted, 1, w.name)
}

// TickFailed sends worker.tick.failed for a tick that did not read the tenant list, with the worker name only.
func (w Worker) TickFailed(ctx context.Context) { w.core.builtin(ctx, workerTickFailed, 1, w.name) }

// TickSkipped adds one to worker.tick.skipped.
func (w Worker) TickSkipped() { w.core.builtin(context.Background(), workerTickSkipped, 1, w.name) }

// TenantUnreached adds one to worker.tenant.unreached.
func (w Worker) TenantUnreached() {
	w.core.builtin(context.Background(), workerTenantUnreached, 1, w.name)
}

// Backfill sends the built-in schema backfill observations of ST-SUP-RP12-LC23, each with the one field change. It
// is the observer that a backfill of the lease runtime takes. A change that is not open is dropped and counted.
type Backfill struct{ core *core }

// Backfill gives the schema backfill observations.
func (r *Runtime) Backfill() Backfill { return Backfill{core: r.core} }

// Backfill gives the schema backfill observations, recorded.
func (r *Recorder) Backfill() Backfill { return Backfill{core: r.core} }

// BackfillRows adds the moved rows to schema.backfill.rows.
func (b Backfill) BackfillRows(change string, rows int64) {
	b.core.builtin(context.Background(), backfillRows, rows, change)
}

// BackfillFailedRows adds the rows that failed the conversion to schema.backfill.failed_rows.
func (b Backfill) BackfillFailedRows(change string, rows int64) {
	b.core.builtin(context.Background(), backfillFailedRows, rows, change)
}

// BackfillDuplicateGroups adds the duplicate groups to schema.backfill.duplicate_groups.
func (b Backfill) BackfillDuplicateGroups(change string, groups int64) {
	b.core.builtin(context.Background(), backfillDuplicates, groups, change)
}

// BackfillCompleted sends schema.backfill.completed.
func (b Backfill) BackfillCompleted(change string) {
	b.core.builtin(context.Background(), backfillCompleted, 1, change)
}

// BackfillStalled sends schema.backfill.stalled.
func (b Backfill) BackfillStalled(change string) {
	b.core.builtin(context.Background(), backfillStalled, 1, change)
}

// BackfillThrottleReasons are the values of the field reason of schema.backfill.throttled.
var BackfillThrottleReasons = []string{"replica_lag", "batch_time"}

// BackfillThrottled adds one to schema.backfill.throttled, with the reason: replica_lag or batch_time.
func (b Backfill) BackfillThrottled(change, reason string) {
	b.core.builtin(context.Background(), backfillThrottled, 1, change, reason)
}
