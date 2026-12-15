package tracing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"

	"github.com/910-software-solutions/stego/registry/runtime/probe"
)

// ServiceEvent permits fixed common events. It cannot carry user data or errors.
// Domain events need a separate declaration contract.
type ServiceEvent uint8

const (
	RuntimeStarted ServiceEvent = iota + 1
	RuntimeStopped
	ServiceReady
	ServiceStopping
	ServiceFailed
	HTTPServerDiagnostic
)

func (event ServiceEvent) description() (string, string, string, otellog.Severity) {
	switch event {
	case RuntimeStarted:
		return "telemetry.runtime.started", "Telemetry runtime started", "INFO", otellog.SeverityInfo
	case RuntimeStopped:
		return "telemetry.runtime.stopped", "Telemetry runtime stopped", "INFO", otellog.SeverityInfo
	case ServiceReady:
		return "service.ready", "Service is ready", "INFO", otellog.SeverityInfo
	case ServiceStopping:
		return "service.stopping", "Service is stopping", "INFO", otellog.SeverityInfo
	case HTTPServerDiagnostic:
		return "http.server.diagnostic", "HTTP server reported a diagnostic", "ERROR", otellog.SeverityError
	case ServiceFailed:
		return "service.failed", "Service failed", "ERROR", otellog.SeverityError
	default:
		return "", "", "", 0
	}
}

// probeEvent is the built-in observation of the probe runtime that is the service event (ST-SUP-RP12-LC21).
func (event ServiceEvent) probeEvent() probe.ServiceEvent {
	switch event {
	case RuntimeStarted:
		return probe.TelemetryStarted
	case RuntimeStopped:
		return probe.TelemetryStopped
	case ServiceReady:
		return probe.ServiceReady
	case ServiceStopping:
		return probe.ServiceStopping
	case ServiceFailed:
		return probe.ServiceFailed
	case HTTPServerDiagnostic:
		return probe.HTTPDiagnostic
	}
	return 0
}

// serviceProbe is what the service events go through once they are routed: the probe runtime of the process, or a
// probe.Recorder in a test. Its Service sends one built-in observation and does not block.
type serviceProbe interface {
	Service(ctx context.Context, event probe.ServiceEvent)
}

// HeldLimit is the most service events that a routed runtime holds before RouteServiceEvents; one over it is dropped
// and counted with the local drops.
const HeldLimit = 16

// heldEvent is a service event that a routed runtime holds, with the span context of its call.
type heldEvent struct {
	event ServiceEvent
	span  trace.SpanContext
}

type serviceLogs struct {
	mu        sync.Mutex
	service   string
	logger    otellog.Logger
	local     *localLogs
	lifecycle bool
	// routed holds the service events until probe is set (NewRoutedTracingRuntime); probe is the probe runtime that
	// RouteServiceEvents gave, which then takes each service event (ST-SUP-RC17-OC31).
	routed bool
	probe  serviceProbe
	held   []heldEvent
	// windows are the budgets of the WARN and ERROR access lines, and now their clock, under mu.
	windows map[accessBudget]*accessWindow
	now     func() time.Time
	// stopWatch ends the watch of the windows, and watched is closed when it ended.
	stopWatch, watched chan struct{}
	unwatchOnce        sync.Once
}

// AccessLimit is the most WARN access lines, and in a budget of their own the most
// ERROR access lines, of one route or method and status in one AccessWindow. A
// line over it is counted, and one line with the count ends the window.
const AccessLimit = 10
const AccessWindow = time.Minute

// accessBudgets is the most budgets that the runtime follows at one time.
const accessBudgets = 64

// LocalReserve is the places of the local queue that only the service events
// and the ERROR records take, so a flood of other lines never drops them.
const LocalReserve = 64

type accessBudget struct{ event, name, status, severity string }
type accessWindow struct {
	start   time.Time
	written int
	dropped uint64
}
type localRecord struct {
	Stage        string `json:"startup.stage,omitempty"`
	DatabaseCall string `json:"stego.db.call,omitempty"`
	HTTPMethod   string `json:"http.request.method,omitempty"`
	HTTPRoute    string `json:"http.route,omitempty"`
	HTTPStatus   int    `json:"http.response.status_code,omitempty"`
	ErrorType    string `json:"error.type,omitempty"`
	// ErrorCode is the fixed error code of a refused or failed request, never a value.
	ErrorCode       string    `json:"stego.error_code,omitempty"`
	RPCMethod       string    `json:"rpc.method,omitempty"`
	RPCStatus       string    `json:"rpc.response.status_code,omitempty"`
	Time            time.Time `json:"timestamp"`
	Severity        string    `json:"severity"`
	Service         string    `json:"service.name"`
	Instance        string    `json:"service.instance.id"`
	Event           string    `json:"event.name"`
	Message         string    `json:"message"`
	TraceID         string    `json:"trace_id,omitempty"`
	SpanID          string    `json:"span_id,omitempty"`
	Operation       string    `json:"operation,omitempty"`
	Outcome         string    `json:"outcome,omitempty"`
	Retry           bool      `json:"retry,omitempty"`
	Dropped         uint64    `json:"dropped,omitempty"`
	DurationSeconds *float64  `json:"duration_seconds,omitempty"`
}
type localLogs struct {
	queue             chan localRecord
	done              chan struct{}
	dropped, failures atomic.Uint64
	// level is the rank of the lowest severity that enqueue writes, from STEGO_LOG_LEVEL.
	level int
}

// LogLevelSetting sets the lowest severity of the local JSON lines: debug, info,
// warn or error, and info when it has no value. Service events are always written.
const LogLevelSetting = "STEGO_LOG_LEVEL"

// readLogLevel gives the rank of a level. The error text is fixed and does not echo the value.
func readLogLevel(value string) (int, error) {
	switch value {
	case "debug":
		return 0, nil
	case "", "info":
		return 1, nil
	case "warn":
		return 2, nil
	case "error":
		return 3, nil
	}
	return 1, errors.New("STEGO_LOG_LEVEL must be debug, info, warn or error")
}
func severityRank(severity string) int {
	switch severity {
	case "DEBUG":
		return 0
	case "WARN":
		return 2
	case "ERROR":
		return 3
	}
	return 1
}
func newLocalLogs(writer io.Writer) *localLogs {
	local := &localLogs{queue: make(chan localRecord, QueueSize), done: make(chan struct{})}
	go func() {
		defer close(local.done)
		var line []byte
		for record := range local.queue {
			line = record.appendLine(line[:0])
			if _, err := writer.Write(line); err != nil {
				local.failures.Add(1)
			}
		}
	}()
	return local
}

// appendLine appends the one JSON line of record in the form of each line of the
// runtime (walkthrough 25, L-1): timestamp (UTC, RFC 3339 with nanoseconds),
// severity, service.name, service.instance.id, event.name, message, trace_id and
// span_id when the record has a span, and attributes: the names of the semantic
// conventions for HTTP and RPC, and each other field with the prefix stego.
func (record localRecord) appendLine(b []byte) []byte {
	text := func(b []byte, value string) []byte { encoded, _ := json.Marshal(value); return append(b, encoded...) }
	service := record.Service
	if service == "" {
		service = "unknown_service"
	}
	b = append(b, `{"timestamp":`...)
	b = text(b, record.Time.UTC().Format(time.RFC3339Nano))
	b = append(b, `,"severity":`...)
	b = text(b, record.Severity)
	b = append(b, `,"service.name":`...)
	b = text(b, service)
	if record.Instance != "" {
		b = append(b, `,"service.instance.id":`...)
		b = text(b, record.Instance)
	}
	b = append(b, `,"event.name":`...)
	b = text(b, record.Event)
	b = append(b, `,"message":`...)
	b = text(b, record.Message)
	if record.TraceID != "" && record.SpanID != "" {
		b = append(b, `,"trace_id":`...)
		b = text(b, record.TraceID)
		b = append(b, `,"span_id":`...)
		b = text(b, record.SpanID)
	}
	n := 0
	key := func(name string) {
		if n == 0 {
			b = append(b, `,"attributes":{`...)
		} else {
			b = append(b, ',')
		}
		n++
		b = text(b, name)
		b = append(b, ':')
	}
	str := func(name, value string) {
		if value != "" {
			key(name)
			b = text(b, value)
		}
	}
	str("http.request.method", record.HTTPMethod)
	str("http.route", record.HTTPRoute)
	if record.HTTPStatus != 0 {
		key("http.response.status_code")
		b = strconv.AppendInt(b, int64(record.HTTPStatus), 10)
	}
	str("error.type", record.ErrorType)
	str("stego.error_code", record.ErrorCode)
	str("rpc.method", record.RPCMethod)
	str("rpc.response.status_code", record.RPCStatus)
	str("stego.startup.stage", record.Stage)
	str("stego.db.call", record.DatabaseCall)
	str("stego.operation", record.Operation)
	str("stego.outcome", record.Outcome)
	if record.Retry {
		key("stego.retry")
		b = append(b, "true"...)
	}
	if record.Dropped != 0 {
		key("stego.dropped")
		b = strconv.AppendUint(b, record.Dropped, 10)
	}
	if d := record.DurationSeconds; d != nil && !math.IsNaN(*d) && !math.IsInf(*d, 0) {
		key("stego.duration_seconds")
		b = strconv.AppendFloat(b, *d, 'g', -1, 64)
	}
	if n > 0 {
		b = append(b, '}')
	}
	return append(b, '}', '\n')
}

// enqueue writes a record of the level of STEGO_LOG_LEVEL or higher; put writes each record.
// A record below ERROR never takes the last LocalReserve places of the queue.
func (local *localLogs) enqueue(record localRecord) {
	rank := severityRank(record.Severity)
	switch {
	case rank < local.level:
	case rank >= 3:
		local.put(record)
	case len(local.queue) >= cap(local.queue)-LocalReserve:
		local.dropped.Add(1)
	default:
		local.put(record)
	}
}
func (local *localLogs) put(record localRecord) {
	select {
	case local.queue <- record:
	default:
		local.dropped.Add(1)
	}
}
func (r *Runtime) initServiceLogs(service string, writer io.Writer, level int) {
	r.service.service = service
	r.service.local = newLocalLogs(writer)
	r.service.local.level = level
	ticker := time.NewTicker(AccessWindow / 6)
	r.watchAccess(ticker.C, ticker.Stop)
	if r.signals.logs != nil {
		r.service.logger = r.signals.logs.Logger("stego/service")
	}
}

// watchAccess closes the access windows that ended at each tick, so the line with
// the count of the dropped lines of a window comes at the end of the window also
// when no later request of its route and status comes (walkthrough 25, L-2). stop
// runs when the watch ends, at Close or unwatchAccess.
func (r *Runtime) watchAccess(ticks <-chan time.Time, stop func()) {
	r.service.stopWatch, r.service.watched, r.service.unwatchOnce = make(chan struct{}), make(chan struct{}), sync.Once{}
	stopWatch, watched := r.service.stopWatch, r.service.watched
	go func() {
		defer close(watched)
		if stop != nil {
			defer stop()
		}
		for {
			select {
			case <-ticks:
				r.service.mu.Lock()
				if !r.closed.Load() {
					r.closeAccessWindows(false)
				}
				r.service.mu.Unlock()
			case <-stopWatch:
				return
			}
		}
	}()
}

// unwatchAccess ends the watch of the access windows and waits for it.
func (r *Runtime) unwatchAccess() {
	if r.service.stopWatch == nil {
		return
	}
	r.service.unwatchOnce.Do(func() { close(r.service.stopWatch) })
	<-r.service.watched
}

// LogServiceEvent queues a declared event for local JSON output and OTLP export.
// False means the event is unknown or the runtime is closed. True does not
// guarantee delivery. Queue pressure can drop records. No global logger changes.
func (r *Runtime) LogServiceEvent(ctx context.Context, event ServiceEvent) bool {
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	if r.closed.Load() {
		return false
	}
	return r.emitServiceEvent(ctx, event)
}

// Ready sends service.ready, when the process serves.
func (r *Runtime) Ready(ctx context.Context) { r.LogServiceEvent(ctx, ServiceReady) }

// Stopping sends service.stopping, when the process begins to stop.
func (r *Runtime) Stopping(ctx context.Context) { r.LogServiceEvent(ctx, ServiceStopping) }

// RouteServiceEvents sends each service event from now on only through the probe runtime p, as its built-in
// observation: to its console sink on standard output in every setting of STEGO_PROBE_CONSOLE, and to OTLP when a
// collector endpoint is set (ST-SUP-RC17-OC31, ST-SUP-RP12-LC22). The events that the runtime holds go first, in
// order. Close then sends no telemetry.runtime.stopped of its own, as the Close of p sends it. A nil p, a second call
// and a call after Close do nothing.
func (r *Runtime) RouteServiceEvents(p *probe.Runtime) {
	if p == nil {
		return
	}
	r.routeServiceEvents(p)
}

func (r *Runtime) routeServiceEvents(p serviceProbe) {
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	if r.closed.Load() || r.service.probe != nil {
		return
	}
	r.service.probe = p
	for _, held := range r.service.held {
		p.Service(trace.ContextWithSpanContext(context.Background(), held.span), held.event.probeEvent())
	}
	r.service.held = nil
}

// stopServiceEvents ends the service events at Close; the caller holds service.mu. A runtime that the probe runtime
// took sends nothing, as the probe runtime's Close sends telemetry.runtime.stopped. A routed runtime that no probe
// runtime took writes what it holds, and each lifecycle runtime that the probe runtime did not take writes
// telemetry.runtime.stopped, on its own path.
func (r *Runtime) stopServiceEvents() {
	if r.service.probe != nil {
		return
	}
	r.service.routed = false
	for _, held := range r.service.held {
		r.emitServiceEvent(trace.ContextWithSpanContext(context.Background(), held.span), held.event)
	}
	r.service.held = nil
	if r.service.lifecycle {
		r.emitServiceEvent(context.Background(), RuntimeStopped)
	}
}

// The caller holds service.mu. The record retains no context or application data.
func (r *Runtime) emitServiceEvent(ctx context.Context, event ServiceEvent) bool {
	name, message, severity, level := event.description()
	if name == "" {
		return false
	}
	if r.service.probe != nil {
		r.service.probe.Service(ctx, event.probeEvent())
		return true
	}
	if r.service.routed {
		if len(r.service.held) >= HeldLimit {
			if r.service.local != nil {
				r.service.local.dropped.Add(1)
			}
			return true
		}
		r.service.held = append(r.service.held, heldEvent{event: event, span: trace.SpanContextFromContext(ctx)})
		return true
	}
	now := time.Now()
	local := localRecord{Time: now, Severity: severity, Service: r.service.service, Instance: r.instance, Event: name, Message: message}
	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() {
		local.TraceID = sc.TraceID().String()
		local.SpanID = sc.SpanID().String()
	}
	if r.service.local != nil {
		r.service.local.put(local)
	}
	if r.service.logger != nil {
		var record otellog.Record
		record.SetTimestamp(now)
		record.SetEventName(name)
		record.SetBody(attribute.StringValue(message))
		record.SetSeverity(level)
		record.SetSeverityText(severity)
		r.service.logger.Emit(ctx, record)
	}
	return true
}
func (r *Runtime) LocalLogDrops() uint64 {
	if r.service.local == nil {
		return 0
	}
	return r.service.local.dropped.Load()
}
func (r *Runtime) LocalLogFailures() uint64 {
	if r.service.local == nil {
		return 0
	}
	return r.service.local.failures.Load()
}

// HTTPErrorLog replaces raw server diagnostics with a fixed service event.
// The standard logger has no request context. Request signals retain correlation.
func (r *Runtime) HTTPErrorLog() *log.Logger { return log.New(httpDiagnosticWriter{runtime: r}, "", 0) }

type httpDiagnosticWriter struct{ runtime *Runtime }

func (w httpDiagnosticWriter) Write(data []byte) (int, error) {
	w.runtime.LogServiceEvent(context.Background(), HTTPServerDiagnostic)
	return len(data), nil
}
