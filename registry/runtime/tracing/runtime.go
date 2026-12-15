package tracing

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	grpccodes "google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const QueueSize = 256
const BatchSize = 32
const ExportTimeout = 2 * time.Second
const ShutdownTimeout = 3 * time.Second

// Runtime owns its tracer provider and export connection. It does not change
// global OpenTelemetry providers. Missing collector configuration disables export.
// Local service logging remains enabled.
type Runtime struct {
	authKeys                   clientSignals
	startup                    startupSignals
	browserSampleRatio         float64
	browserOnce                sync.Once
	browserPermits             chan struct{}
	database                   databaseSignals
	command                    commandSignals
	httpClient                 clientSignals
	client                     clientSignals
	instance                   string
	resource                   *resource.Resource
	controllerOnce             sync.Once
	controller                 *ControllerTelemetry
	controllerError            error
	outboxOnce                 sync.Once
	outbox                     *OutboxTelemetry
	outboxError                error
	service                    serviceLogs
	signals                    requestSignals
	grpcTracer                 trace.Tracer
	provider                   *sdktrace.TracerProvider
	tracer                     trace.Tracer
	connection                 *grpc.ClientConn
	once                       sync.Once
	closed                     atomic.Bool
	failures, shutdownFailures atomic.Uint64
}

// NewTracingRuntime gives compiler assembly a distinct dependency name. service is the declared name of the
// service, which the telemetry names when OTEL_SERVICE_NAME has no value; the otel-tracing component passes it
// from the declaration, because it varies with the declaration (ST-STD-RUNTIME-R05).
func NewTracingRuntime(service string, pools ...*sql.DB) (*Runtime, error) {
	return newTracingRuntime(service, false, pools...)
}

// NewRoutedTracingRuntime is NewTracingRuntime for a process whose service runtime starts the probe runtime
// (ST-SUP-RP12): it holds its service events, telemetry.runtime.started first, until RouteServiceEvents gives it the
// probe runtime, and then sends each of them only through the probe runtime (ST-SUP-RC17-OC31). The otel-tracing
// component emits it for a service on the runtime data path, whose NewService routes the events.
func NewRoutedTracingRuntime(service string, pools ...*sql.DB) (*Runtime, error) {
	return newTracingRuntime(service, true, pools...)
}

func newTracingRuntime(service string, routed bool, pools ...*sql.DB) (*Runtime, error) {
	if len(pools) > 1 {
		return nil, errors.New("telemetry accepts one process database pool")
	}
	runtime, err := NewRuntime(service)
	if err != nil {
		return nil, err
	}
	if len(pools) == 1 && pools[0] != nil {
		if err := runtime.observeDatabasePool(pools[0]); err != nil {
			runtime.Close()
			return nil, err
		}
	}
	runtime.service.lifecycle = true
	runtime.service.routed = routed
	runtime.LogServiceEvent(context.Background(), RuntimeStarted)
	return runtime, nil
}

// NewRuntime gives a runtime of the service with the declared name service, which the telemetry names when
// OTEL_SERVICE_NAME has no value. A name that is empty, longer than 128 bytes or holds a byte other than a letter,
// a digit, '.', '_' or '-' is refused. Its local lines go to standard output, and it writes nothing of its own to
// standard error, which stays the debug hatch of the fills (ST-SUP-RC17-OC32, ST-EXT-UC01-R06).
func NewRuntime(service string) (*Runtime, error) { return newRuntime(service, os.Stdout) }
func newRuntime(declared string, localOutput io.Writer) (*Runtime, error) {
	if !validServiceName(declared) {
		return nil, errors.New("invalid declared telemetry service name")
	}
	settings, err := readExportSettings("", declared)
	if err != nil {
		return nil, err
	}
	level, err := readLogLevel(os.Getenv(LogLevelSetting))
	if err != nil {
		return nil, err
	}
	service := settings.service
	instance, err := newInstanceID(rand.Reader)
	if err != nil {
		return nil, err
	}
	runtime := &Runtime{instance: instance, resource: serviceResource(service, instance)}
	if settings.endpoint == "" {
		runtime.initServiceLogs(service, localOutput, level)
		return runtime, nil
	}
	u := settings.origin
	roots, err := traceRoots(settings.certificate)
	if err != nil {
		return nil, err
	}
	options := []grpc.DialOption{grpc.WithNoProxy(), grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: u.Hostname()})), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<10), grpc.MaxCallSendMsgSize(1<<20))}
	if settings.token != "" {
		token, err := readTelemetryToken(settings.token)
		clear(token)
		if err != nil {
			return nil, err
		}
		options = append(options, grpc.WithPerRPCCredentials(telemetryTokenCredential{file: settings.token}))
	}
	connection, err := grpc.NewClient("passthrough:///"+u.Host, options...)
	if err != nil {
		return nil, errors.New("cannot create trace exporter connection")
	}
	exporter, err := otlptracegrpc.New(context.Background(), otlptracegrpc.WithGRPCConn(connection), otlptracegrpc.WithHeaders(map[string]string{}), otlptracegrpc.WithTimeout(ExportTimeout), otlptracegrpc.WithRetry(otlptracegrpc.RetryConfig{Enabled: false}), otlptracegrpc.WithMaxRequestSize(1<<20))
	if err != nil {
		connection.Close()
		return nil, errors.New("cannot create trace exporter")
	}
	runtime.browserSampleRatio = settings.ratio
	runtime.connection = connection
	runtime.provider = sdktrace.NewTracerProvider(sdktrace.WithResource(runtime.resource), sdktrace.WithSampler(sdktrace.TraceIDRatioBased(settings.ratio)), sdktrace.WithRawSpanLimits(sdktrace.SpanLimits{AttributeValueLengthLimit: 256, AttributeCountLimit: 8}), sdktrace.WithBatcher(&safeExporter{SpanExporter: exporter, runtime: runtime}, sdktrace.WithMaxQueueSize(QueueSize), sdktrace.WithMaxExportBatchSize(BatchSize), sdktrace.WithBatchTimeout(200*time.Millisecond), sdktrace.WithExportTimeout(ExportTimeout)))
	runtime.tracer = runtime.provider.Tracer("stego/http")
	runtime.grpcTracer = runtime.provider.Tracer("stego/grpc")
	if err := runtime.initSignals(settings); err != nil {
		runtime.Close()
		return nil, err
	}
	if err := runtime.initClientSignals(); err != nil {
		runtime.Close()
		return nil, err
	}
	if err := runtime.initHTTPClientSignals(); err != nil {
		runtime.Close()
		return nil, err
	}
	if err := runtime.initDatabaseSignals(); err != nil {
		runtime.Close()
		return nil, err
	}
	if err := runtime.initAuthKeySignals(); err != nil {
		runtime.Close()
		return nil, err
	}
	if err := runtime.initStartupSignals(); err != nil {
		runtime.Close()
		return nil, err
	}
	if err := runtime.initCommandSignals(); err != nil {
		runtime.Close()
		return nil, err
	}
	runtime.initServiceLogs(service, localOutput, level)
	return runtime, nil
}

type safeExporter struct {
	sdktrace.SpanExporter
	runtime *Runtime
}

func (e *safeExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if err := e.SpanExporter.ExportSpans(ctx, spans); err != nil {
		e.runtime.failures.Add(1)
		return errors.New("trace export failed")
	}
	return nil
}

// Instance is the random instance identity of the process that the telemetry reports, or empty for a nil runtime.
// The runtime of the service takes it, so each line of one process names one instance.
func (r *Runtime) Instance() string {
	if r == nil {
		return ""
	}
	return r.instance
}

// ExportFailures counts failed batches without retaining remote error text.
func (r *Runtime) ExportFailures() uint64 { return r.failures.Load() }
func (r *Runtime) Close() {
	r.once.Do(func() {
		r.unwatchAccess()
		r.service.mu.Lock()
		r.closed.Store(true)
		r.closeAccessWindows(true)
		r.stopServiceEvents()
		r.service.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
		defer cancel()
		var group sync.WaitGroup
		closeProvider := func(shutdown func(context.Context) error) {
			group.Add(1)
			go func() {
				defer group.Done()
				if err := shutdown(ctx); err != nil {
					r.shutdownFailures.Add(1)
				}
			}()
		}
		if r.provider != nil {
			closeProvider(r.provider.Shutdown)
		}
		if r.signals.meter != nil {
			closeProvider(r.signals.meter.Shutdown)
		}
		if r.signals.logs != nil {
			closeProvider(r.signals.logs.Shutdown)
		}
		group.Wait()
		if r.database.poolRegistration != nil {
			_ = r.database.poolRegistration.Unregister()
		}
		if r.service.local != nil {
			if r.shutdownFailures.Load() > 0 {
				r.service.local.enqueue(localRecord{Time: time.Now(), Severity: "WARN", Service: r.service.service, Instance: r.instance, Event: "telemetry.shutdown.incomplete", Message: "Telemetry shutdown did not complete"})
			}
			close(r.service.local.queue)
			select {
			case <-r.service.local.done:
			case <-ctx.Done():
				r.shutdownFailures.Add(1)
			}
		}
		if r.connection != nil {
			_ = r.connection.Close()
		}
	})
}

// ShutdownFailures counts provider shutdown errors and local output timeouts.
func (r *Runtime) ShutdownFailures() uint64 { return r.shutdownFailures.Load() }

// Handler writes one local access line for each request, with and without a
// collector: method, registered route pattern, status and duration, and for a
// status of 400 or more the fixed error code that the runtime gave the request
// (otel.SetErrorCode of the runtime library), also for an answer before the router, such as a 401 of
// the authentication or a 403 tenant.not_provisioned. Enabled tracing also
// exports them. It does not record request URLs, headers, or bodies.
func (r *Runtime) Handler(next http.Handler) http.Handler {
	if r.provider == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if r.closed.Load() {
				next.ServeHTTP(w, request)
				return
			}
			ctx := withErrorCode(r.Context(request.Context()))
			method := request.Method
			switch method {
			case "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH":
			default:
				method = "_OTHER"
			}
			start := time.Now()
			observed := &httpObservation{}
			ctx = context.WithValue(ctx, httpObservationKey{}, observed)
			responseCode := 0
			defer func() {
				route := observed.route.Load()
				pattern := ""
				if route != nil {
					pattern = *route
				}
				r.accessLine(ctx, start, time.Now(), method, pattern, responseCode)
			}()
			tracedRequest := request.WithContext(ctx)
			result := ObserveHTTP(next, w, tracedRequest)
			if pattern := safeRoute(tracedRequest.Pattern); pattern != "" {
				observed.route.Store(&pattern)
			}
			responseCode = result
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if r.closed.Load() {
			next.ServeHTTP(w, request)
			return
		}
		ctx := withErrorCode(r.Context(request.Context()))
		values := request.Header.Values("traceparent")
		if len(values) == 1 && len(values[0]) == 55 {
			ctx = (propagation.TraceContext{}).Extract(ctx, propagation.MapCarrier{"traceparent": values[0]})
		}
		method := request.Method
		switch method {
		case "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH":
		default:
			method = "_OTHER"
		}
		start := time.Now()
		ctx, span := r.tracer.Start(ctx, "HTTP "+method, trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attribute.String("http.request.method", method)), trace.WithTimestamp(start))
		observed := &httpObservation{}
		ctx = context.WithValue(ctx, httpObservationKey{}, observed)
		r.signals.httpStarted(ctx)
		responseCode := 0
		defer func() {
			end := time.Now()
			if responseCode == 0 || responseCode >= 500 {
				span.SetStatus(codes.Error, "")
			}
			if responseCode == 0 {
				span.SetAttributes(attribute.String("error.type", "panic"))
			} else if responseCode >= 500 {
				span.SetAttributes(attribute.String("error.type", strconv.Itoa(responseCode)))
			}
			route := observed.route.Load()
			pattern := ""
			if route != nil {
				pattern = *route
			}
			r.signals.httpFinished(ctx, start, end, method, pattern, responseCode)
			r.accessLine(ctx, start, end, method, pattern, responseCode)
			span.End(trace.WithTimestamp(end))
		}()
		tracedRequest := request.WithContext(ctx)
		result := ObserveHTTP(next, w, tracedRequest)
		recordRoute(span, method, tracedRequest.Pattern)
		if pattern := safeRoute(tracedRequest.Pattern); pattern != "" {
			observed.route.Store(&pattern)
		}
		span.SetAttributes(attribute.Int("http.response.status_code", result))
		if result >= 500 {
			span.SetStatus(codes.Error, "")
		}
		responseCode = result
	})
}

// Route runs inside authentication, so it can observe the matched pattern even
// when authentication copies the request. Handler runs outside authentication.
func (r *Runtime) Route(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		defer func() {
			method := request.Method
			switch method {
			case "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH":
			default:
				method = "_OTHER"
			}
			if r.provider != nil {
				recordRoute(trace.SpanFromContext(request.Context()), method, request.Pattern)
			}
			if observed, ok := request.Context().Value(httpObservationKey{}).(*httpObservation); ok {
				if pattern := safeRoute(request.Pattern); pattern != "" {
					observed.route.Store(&pattern)
				}
			}
		}()
		next.ServeHTTP(w, request)
	})
}

// errorCodeKey is the key of the place of the fixed error code of a request,
// which otel.SetErrorCode of the runtime library fills (otel.SharedErrorCodeKey).
// It is an unnamed struct type with an exported field, the same type in both
// packages, so this package needs no import of the runtime library.
type errorCodeKey = struct{ StegoErrorCode struct{} }

// withErrorCode gives ctx a place for the fixed error code of its request.
func withErrorCode(ctx context.Context) context.Context {
	return context.WithValue(ctx, errorCodeKey{}, new(atomic.Pointer[string]))
}

// errorCodeOf gives the fixed error code of the request of ctx, or "": a code of
// letters, digits, '.', '_' and '-', at most 64 bytes, as SetErrorCode takes it.
func errorCodeOf(ctx context.Context) string {
	place, ok := ctx.Value(errorCodeKey{}).(*atomic.Pointer[string])
	if !ok || place == nil {
		return ""
	}
	code := place.Load()
	if code == nil || *code == "" || len(*code) > 64 || strings.Trim(*code, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
		return ""
	}
	return *code
}

// accessLine queues the one local line of a request, http.server.request.completed:
// INFO for a normal status, WARN for 400 to 499, ERROR for 500 or higher and for a
// handler that panicked (status 0). It holds the method, the route pattern, the
// status, the error type, the fixed error code (stego.error_code) of a status of
// 400 or more or a panic, and the duration, and never a path, query, header or body.
func (r *Runtime) accessLine(ctx context.Context, start, end time.Time, method, route string, status int) {
	if r.service.local == nil {
		return
	}
	duration := end.Sub(start).Seconds()
	local := localRecord{Time: end, Service: r.service.service, Instance: r.instance, Severity: "INFO", Event: "http.server.request.completed", Message: "HTTP request completed", HTTPMethod: method, HTTPRoute: route, HTTPStatus: status, DurationSeconds: &duration}
	switch {
	case status == 0:
		local.Severity, local.ErrorType = "ERROR", "panic"
	case status >= 500:
		local.Severity, local.ErrorType = "ERROR", strconv.Itoa(status)
	case status >= 400:
		local.Severity = "WARN"
	}
	if status == 0 || status >= 400 {
		local.ErrorCode = errorCodeOf(ctx)
	}
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		local.TraceID = sc.TraceID().String()
		local.SpanID = sc.SpanID().String()
	}
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	if !r.closed.Load() && r.admitAccess(accessBudget{event: local.Event, name: route, status: strconv.Itoa(status), severity: local.Severity}, end) {
		r.service.local.enqueue(local)
	}
}

// admitAccess closes the windows that ended and tells whether the budget of key
// takes one more line. An INFO line is always taken. The caller holds service.mu.
func (r *Runtime) admitAccess(key accessBudget, at time.Time) bool {
	r.closeAccessWindows(false)
	if key.severity == "INFO" {
		return true
	}
	if r.service.windows == nil {
		r.service.windows = map[accessBudget]*accessWindow{}
	}
	w := r.service.windows[key]
	if w == nil {
		if len(r.service.windows) >= accessBudgets {
			r.service.local.dropped.Add(1)
			return false
		}
		w = &accessWindow{start: r.accessNow()}
		r.service.windows[key] = w
	}
	if w.written >= AccessLimit {
		w.dropped++
		return false
	}
	w.written++
	return true
}
func (r *Runtime) accessNow() time.Time {
	if r.service.now != nil {
		return r.service.now()
	}
	return time.Now()
}

// closeAccessWindows ends each window that ended by the clock, or each window
// when all is true, and queues one line with the count of the dropped lines of
// each that dropped lines. The caller holds service.mu.
func (r *Runtime) closeAccessWindows(all bool) {
	if len(r.service.windows) == 0 || r.service.local == nil {
		return
	}
	now := r.accessNow()
	for key, w := range r.service.windows {
		if !all && now.Sub(w.start) < AccessWindow {
			continue
		}
		if w.dropped > 0 {
			local := localRecord{Time: now, Service: r.service.service, Instance: r.instance, Severity: key.severity, Event: key.event, Message: "the local log dropped lines of this route or method and status in the last window", Dropped: w.dropped}
			status, _ := strconv.Atoi(key.status)
			if key.event == "rpc.server.call.completed" {
				local.RPCMethod, local.RPCStatus = key.name, key.status
			} else {
				local.HTTPRoute, local.HTTPStatus = key.name, status
			}
			r.service.local.enqueue(local)
		}
		delete(r.service.windows, key)
	}
}

// rpcLine queues the one local line of a gRPC call, rpc.server.call.completed:
// INFO for OK, ERROR for a server failure code and WARN for every other code.
func (r *Runtime) rpcLine(ctx context.Context, start, end time.Time, method, value string, code grpccodes.Code) {
	if r.service.local == nil {
		return
	}
	duration := end.Sub(start).Seconds()
	local := localRecord{Time: end, Service: r.service.service, Instance: r.instance, Severity: "WARN", Event: "rpc.server.call.completed", Message: "RPC call completed", RPCMethod: method, RPCStatus: value, DurationSeconds: &duration}
	switch code {
	case grpccodes.OK:
		local.Severity = "INFO"
	case grpccodes.Unknown, grpccodes.DeadlineExceeded, grpccodes.Unimplemented, grpccodes.Internal, grpccodes.Unavailable, grpccodes.DataLoss:
		local.Severity, local.ErrorType = "ERROR", value
	}
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		local.TraceID = sc.TraceID().String()
		local.SpanID = sc.SpanID().String()
	}
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	if !r.closed.Load() && r.admitAccess(accessBudget{event: local.Event, name: method, status: value, severity: local.Severity}, end) {
		r.service.local.enqueue(local)
	}
}

type httpObservationKey struct{}
type httpObservation struct{ route atomic.Pointer[string] }

// safeRoute gives the route template of a registered pattern, or empty. A colon is allowed, so a declared command
// route, a custom method such as /jobs/{job_id}/status:convert, has its template too (walkthrough 26, L-ROUTE).
func safeRoute(pattern string) string {
	if pattern == "" || pattern == "/" || len(pattern) > 256 {
		return ""
	}
	_, route, hasMethod := strings.Cut(pattern, " ")
	if !hasMethod {
		route = pattern
	}
	if strings.HasPrefix(route, "/") && strings.Trim(route, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-{}$:") == "" {
		return route
	}
	return ""
}
func recordRoute(span trace.Span, method, pattern string) {
	if route := safeRoute(pattern); route != "" {
		span.SetName(method + " " + route)
		span.SetAttributes(attribute.String("http.route", route))
	}
}

// TraceRPC starts a span for a registered gRPC method. The generated transport
// calls finish once, with its final status, after authentication and execution.
// A stream span ends when the transport ends the stream, including expiry.
func (r *Runtime) TraceRPC(ctx context.Context, fullMethod string) (context.Context, func(error)) {
	if r.closed.Load() {
		return ctx, func(error) {}
	}
	ctx = r.Context(ctx)
	method := strings.TrimPrefix(fullMethod, "/")
	service, name, found := strings.Cut(method, "/")
	if !strings.HasPrefix(fullMethod, "/") || !found || service == "" || name == "" || len(method) > 256 || strings.Contains(name, "/") || strings.Trim(service, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._") != "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
		method = "_OTHER"
	}
	if r.provider == nil {
		start := time.Now()
		var once sync.Once
		return ctx, func(err error) {
			once.Do(func() { code, value := rpcStatus(err); r.rpcLine(ctx, start, time.Now(), method, value, code) })
		}
	}
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("traceparent")
	if len(values) == 1 && len(values[0]) == 55 {
		ctx = (propagation.TraceContext{}).Extract(ctx, propagation.MapCarrier{"traceparent": values[0]})
	}
	tracer := r.grpcTracer
	if tracer == nil {
		tracer = r.provider.Tracer("stego/grpc")
	}
	start := time.Now()
	ctx, span := tracer.Start(ctx, method, trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attribute.String("rpc.system.name", "grpc"), attribute.String("rpc.method", method)), trace.WithTimestamp(start))
	r.signals.rpcStarted(ctx)
	return ctx, func(err error) {
		end := time.Now()
		code, value := rpcStatus(err)
		span.SetAttributes(attribute.String("rpc.response.status_code", value))
		switch code {
		case grpccodes.Unknown, grpccodes.DeadlineExceeded, grpccodes.Unimplemented, grpccodes.Internal, grpccodes.Unavailable, grpccodes.DataLoss:
			span.SetStatus(codes.Error, "")
			span.SetAttributes(attribute.String("error.type", value))
		}
		r.signals.rpcFinished(ctx, start, end, method, value, code)
		r.rpcLine(ctx, start, end, method, value, code)
		span.End(trace.WithTimestamp(end))
	}
}

// rpcStatus gives the code of err and its fixed name; an unknown code is UNKNOWN.
func rpcStatus(err error) (grpccodes.Code, string) {
	code := status.Code(err)
	names := [...]string{"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}
	if int64(code) >= int64(len(names)) {
		code = grpccodes.Unknown
	}
	return code, names[code]
}
