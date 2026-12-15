package tracing

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	otelcodes "go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	logcollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metriccollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	grpccodes "google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type traceCollector struct {
	collector.UnimplementedTraceServiceServer
	received chan *collector.ExportTraceServiceRequest
	logs     chan *logcollector.ExportLogsServiceRequest
	metrics  chan *metriccollector.ExportMetricsServiceRequest
	block    bool
}

func (c *traceCollector) Export(ctx context.Context, req *collector.ExportTraceServiceRequest) (*collector.ExportTraceServiceResponse, error) {
	if c.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case c.received <- req:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &collector.ExportTraceServiceResponse{}, nil
}

// testService is the declared service name that the tests give the runtimes they make.
const testService = "records"

func traceEnvironment(t testing.TB) {
	t.Helper()
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
}
func collectorFixture(t testing.TB, block bool) *traceCollector {
	t.Helper()
	traceEnvironment(t)
	certificate := httptest.NewTLSServer(http.NotFoundHandler())
	defer certificate.Close()
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: certificate.TLS.Certificates})))
	c := &traceCollector{received: make(chan *collector.ExportTraceServiceRequest, 32), logs: make(chan *logcollector.ExportLogsServiceRequest, 64), metrics: make(chan *metriccollector.ExportMetricsServiceRequest, 64), block: block}
	collector.RegisterTraceServiceServer(server, c)
	logcollector.RegisterLogsServiceServer(server, &testLogCollector{sink: c})
	metriccollector.RegisterMetricsServiceServer(server, &testMetricCollector{sink: c})
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://"+listener.Addr().String())
	t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", file)
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "1")
	return c
}

func TestTLSExportContextAndPrivacy(t *testing.T) {
	c := collectorFixture(t, false)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	runtime, err := NewRuntime(testService)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	observed := false
	handler := runtime.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed = trace.SpanContextFromContext(r.Context()).IsValid()
		w.WriteHeader(201)
		w.Write([]byte("private-response"))
	}))
	req := httptest.NewRequest("POST", "/private-resource-id?secret=private-query", strings.NewReader("private-request"))
	req.Header.Set("Authorization", "Bearer private-token")
	req.Header.Set("Baggage", "user=private-user")
	req.Header.Set("Tracestate", "vendor=private-state")
	req.Header.Set("Traceparent", "00-11111111111111111111111111111111-2222222222222222-00")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	t.Run("ST-SUP-RC17-OC02-T01 The emitted handler wrapper keeps the application status and body", func(t *testing.T) {
		if !observed || w.Code != 201 || w.Body.String() != "private-response" {
			t.Fatal("instrumentation changed response or lost context")
		}
	})
	runtime.Close()
	var result *collector.ExportTraceServiceRequest
	t.Run("ST-SUP-RC17-OC07-T01 The emitted runtime exports past dead HTTP proxy settings", func(t *testing.T) {
		select {
		case result = <-c.received:
		case <-time.After(time.Second):
			t.Fatal("trace was not exported")
		}
	})
	t.Run("ST-SUP-RC17-OC01-T01 A span from the emitted runtime holds no private request data", func(t *testing.T) {
		spans := result.ResourceSpans[0].ScopeSpans[0].Spans
		if len(spans) != 1 {
			t.Fatal("unexpected span count", len(spans))
		}
		span := spans[0]
		if span.Name != "HTTP POST" || hex.EncodeToString(span.TraceId) != "11111111111111111111111111111111" || hex.EncodeToString(span.ParentSpanId) != "2222222222222222" || len(span.Attributes) != 2 || span.TraceState != "" || len(span.Events) != 0 || len(span.Links) != 0 {
			t.Fatal("invalid trace shape", span)
		}
		data, _ := proto.Marshal(result)
		for _, private := range []string{"private-resource-id", "private-query", "private-request", "private-response", "private-token", "private-user", "private-state"} {
			if strings.Contains(string(data), private) {
				t.Fatal("trace exposed private request data")
			}
		}
	})
}

func TestDisabledAndInvalidSettings(t *testing.T) {
	traceEnvironment(t)
	runtime, err := NewRuntime(testService)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("Tracing without a collector starts no provider", func(t *testing.T) {
		next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		if runtime.provider != nil {
			t.Fatal("disabled tracing started a provider")
		}
		runtime.Close()
		_ = runtime.Handler(next)
	})
	t.Run("ST-SUP-RC17-OC03-T01 The emitted runtime refuses a collector endpoint that is not a plain HTTPS origin", func(t *testing.T) {
		for _, endpoint := range []string{"http://localhost:4317", "https://user:secret@localhost:4317", "https://localhost:4317/path", "https://localhost:4317?secret=value"} {
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
			if _, err := NewRuntime(testService); err == nil {
				t.Fatal("invalid endpoint accepted")
			}
		}
	})
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://localhost:4317")
	t.Run("ST-SUP-RC17-OC05-T01 The emitted runtime refuses a sampling ratio outside 0 to 1", func(t *testing.T) {
		for _, value := range []string{"NaN", "Inf", "-1", "1.1", "invalid"} {
			t.Setenv("OTEL_TRACES_SAMPLER_ARG", value)
			if _, err := NewRuntime(testService); err == nil {
				t.Fatal("invalid sampler accepted")
			}
		}
	})
	t.Run("ST-SUP-RC17-OC04-T01 The emitted runtime refuses an undeclared OTEL setting", func(t *testing.T) {
		t.Setenv("OTEL_TRACES_SAMPLER_ARG", "1")
		t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "private=value")
		if _, err := NewRuntime(testService); err == nil {
			t.Fatal("undeclared resource settings accepted")
		}
	})
}

func TestBlockedCollectorDoesNotBlockRequestsOrShutdown(t *testing.T) {
	collectorFixture(t, true)
	runtime, err := NewRuntime(testService)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	handler := runtime.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	started := time.Now()
	t.Run("ST-SUP-RC17-OC08-T01 A blocked collector does not change or delay a request the emitted runtime observes", func(t *testing.T) {
		for i := 0; i < QueueSize*3; i++ {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "/records", nil))
			if w.Code != 204 {
				t.Fatal("collector failure reached request")
			}
		}
		if time.Since(started) > time.Second {
			t.Fatal("export backpressure delayed requests")
		}
	})
	t.Run("ST-SUP-RC17-OC09-T01 The emitted runtime finishes shutdown inside its limit when the collector is blocked", func(t *testing.T) {
		deadline := time.Now().Add(3 * time.Second)
		for runtime.ExportFailures() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("blocked export did not reach deadline")
			}
			time.Sleep(10 * time.Millisecond)
		}
		started = time.Now()
		runtime.Close()
		if time.Since(started) > ShutdownTimeout+time.Second {
			t.Fatal("trace shutdown exceeded its limit")
		}
	})
}

func TestRegisteredRouteAndStreamingResponse(t *testing.T) {
	c := collectorFixture(t, false)
	runtime, err := NewRuntime(testService)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /records/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("first"))
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error("tracing lost flush support", err)
		}
		w.Write([]byte("second"))
	})
	result := httptest.NewRecorder()
	runtime.Handler(mux).ServeHTTP(result, httptest.NewRequest("GET", "/records/private-record-id", nil))
	if !result.Flushed || result.Body.String() != "firstsecond" {
		t.Fatal("tracing changed streaming response")
	}
	runtime.Close()
	select {
	case request := <-c.received:
		span := request.ResourceSpans[0].ScopeSpans[0].Spans[0]
		if span.Name != "GET /records/{id}" || len(span.Attributes) != 3 {
			t.Fatal("registered route was not retained")
		}
		raw, _ := proto.Marshal(request)
		if strings.Contains(string(raw), "private-record-id") {
			t.Fatal("trace used request path instead of route pattern")
		}
	case <-time.After(time.Second):
		t.Fatal("stream span was not exported")
	}
}

func TestCollectorCertificateMustBeTrusted(t *testing.T) {
	t.Run("ST-SUP-RC17-OC06-T01 The emitted runtime does not export to an untrusted collector", func(t *testing.T) {
		collector := collectorFixture(t, false)
		t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", "")
		runtime, err := NewRuntime(testService)
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close()
		runtime.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/records", nil))
		deadline := time.Now().Add(3 * time.Second)
		for runtime.ExportFailures() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("untrusted collector did not fail export")
			}
			time.Sleep(10 * time.Millisecond)
		}
		select {
		case <-collector.received:
			t.Fatal("untrusted collector received a trace")
		default:
		}
	})
}

func TestRouteSurvivesAuthenticationRequestCopy(t *testing.T) {
	c := collectorFixture(t, false)
	runtime, err := NewRuntime(testService)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /widgets/{id}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	inner := runtime.Route(mux)
	auth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		inner.ServeHTTP(w, r.WithContext(ctx))
	})
	runtime.Handler(auth).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/widgets/private-widget", nil))
	runtime.Close()
	select {
	case request := <-c.received:
		if request.ResourceSpans[0].ScopeSpans[0].Spans[0].Name != "GET /widgets/{id}" {
			t.Fatal("authentication request copy lost route pattern")
		}
	case <-time.After(time.Second):
		t.Fatal("trace not exported")
	}
}

func BenchmarkHTTPTracing(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "recording"
		}
		b.Run(name, func(b *testing.B) {
			runtime := &Runtime{}
			if enabled {
				runtime.provider = sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
				runtime.tracer = runtime.provider.Tracer("stego/http")
				defer runtime.provider.Shutdown(context.Background())
			}
			handler := runtime.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
			request := httptest.NewRequest("GET", "/records", nil)
			writer := &benchmarkWriter{header: make(http.Header)}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				handler.ServeHTTP(writer, request)
			}
		})
	}
}

type benchmarkWriter struct{ header http.Header }

func (w *benchmarkWriter) Header() http.Header         { return w.header }
func (w *benchmarkWriter) WriteHeader(int)             {}
func (w *benchmarkWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestRemoteSamplingCannotOverrideLocalZero(t *testing.T) {
	t.Run("ST-SUP-RC17-OC15-T01 A remote sampled flag cannot override the local zero ratio of the emitted runtime", func(t *testing.T) {
		c := collectorFixture(t, false)
		t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0")
		runtime, err := NewRuntime(testService)
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close()
		handler := runtime.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if trace.SpanFromContext(r.Context()).IsRecording() {
				t.Error("remote sampled flag bypassed local ratio")
			}
			w.WriteHeader(204)
		}))
		request := httptest.NewRequest("GET", "/records", nil)
		request.Header.Set("traceparent", "00-11111111111111111111111111111111-2222222222222222-01")
		handler.ServeHTTP(httptest.NewRecorder(), request)
		runtime.Close()
		select {
		case <-c.received:
			t.Fatal("zero-ratio trace was exported")
		default:
		}
	})
}

func TestInvalidParentsStartRootSpans(t *testing.T) {
	t.Run("ST-SUP-RC17-OC16-T01 An invalid trace parent starts a root span in the emitted runtime", func(t *testing.T) {
		c := collectorFixture(t, false)
		runtime, err := NewRuntime(testService)
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close()
		handler := runtime.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
		valid := "00-11111111111111111111111111111111-2222222222222222-01"
		values := [][]string{nil, {"bad"}, {"00-00000000000000000000000000000000-2222222222222222-01"}, {valid, valid}}
		for _, parent := range values {
			request := httptest.NewRequest("GET", "/records", nil)
			request.Header["Traceparent"] = parent
			handler.ServeHTTP(httptest.NewRecorder(), request)
		}
		runtime.Close()
		count := 0
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		for count < len(values) {
			select {
			case request := <-c.received:
				for _, resource := range request.ResourceSpans {
					for _, scope := range resource.ScopeSpans {
						for _, span := range scope.Spans {
							count++
							if len(span.ParentSpanId) != 0 {
								t.Fatal("invalid parent was accepted")
							}
						}
					}
				}
			case <-deadline.C:
				t.Fatal("missing root spans")
			}
		}
	})
}

func TestRPCSpanLifetimeStatusAndPrivacy(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer provider.Shutdown(context.Background())
	runtime := &Runtime{provider: provider}
	for code := grpccodes.OK; code <= grpccodes.Unauthenticated; code++ {
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("traceparent", "00-11111111111111111111111111111111-2222222222222222-01", "authorization", "Bearer private-token", "baggage", "user=private-user", "tracestate", "vendor=private-state"))
		ctx, finish := runtime.TraceRPC(ctx, "/sample.v1.Records/Watch")
		parent := trace.SpanContextFromContext(ctx)
		if !parent.IsValid() || len(recorder.Ended()) != int(code) {
			t.Fatal("span missing or ended before call completion")
		}
		finish(status.Error(code, "private-error"))
		spans := recorder.Ended()
		span := spans[len(spans)-1]
		if span.Name() != "sample.v1.Records/Watch" || span.SpanKind() != trace.SpanKindServer || span.Parent().SpanID().String() != "2222222222222222" || span.SpanContext().TraceID().String() != "11111111111111111111111111111111" || span.SpanContext().TraceState().Len() != 0 || len(span.Events()) != 0 || len(span.Links()) != 0 {
			t.Fatal("invalid RPC span")
		}
		wantError := code == grpccodes.Unknown || code == grpccodes.DeadlineExceeded || code == grpccodes.Unimplemented || code == grpccodes.Internal || code == grpccodes.Unavailable || code == grpccodes.DataLoss
		wantCount := 3
		if wantError {
			wantCount++
		}
		if len(span.Attributes()) != wantCount || (span.Status().Code == otelcodes.Error) != wantError || span.Status().Description != "" {
			t.Fatal("incorrect RPC error status")
		}
		for _, attr := range span.Attributes() {
			if strings.Contains(attr.Value.Emit(), "private") {
				t.Fatal("private data in RPC trace")
			}
		}
	}
}
func TestRPCParentValidationAndDisabledRuntime(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer provider.Shutdown(context.Background())
	runtime := &Runtime{provider: provider}
	parent := "00-11111111111111111111111111111111-2222222222222222-01"
	for _, values := range [][]string{nil, {"invalid"}, {parent, parent}, {"00-00000000000000000000000000000000-2222222222222222-01"}} {
		ctx := metadata.NewIncomingContext(context.Background(), metadata.MD{"traceparent": values})
		_, finish := runtime.TraceRPC(ctx, "/private?bad/request")
		finish(nil)
		spans := recorder.Ended()
		span := spans[len(spans)-1]
		if span.Parent().IsValid() || span.Name() != "_OTHER" {
			t.Fatal("invalid parent or method retained")
		}
	}
	for _, disabled := range []*Runtime{{}, {provider: provider}} {
		disabled.closed.Store(true)
		ctx := context.Background()
		got, finish := disabled.TraceRPC(ctx, "/sample.v1.Records/Echo")
		finish(nil)
		if got != ctx {
			t.Fatal("disabled tracing changed context")
		}
	}
}

func TestHTTPFinalStatusObservation(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer provider.Shutdown(context.Background())
	runtime := &Runtime{provider: provider, tracer: provider.Tracer("fixture")}
	for _, tc := range []struct {
		name    string
		want    int
		handler http.HandlerFunc
	}{
		{"upgrade", 101, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(101) }},
		{"hints then upgrade", 101, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(103); w.WriteHeader(101) }},
		{"readfrom then upgrade", 200, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader("data"))
			w.WriteHeader(101)
		}},
		{"empty readfrom then created", 201, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader(""))
			w.WriteHeader(201)
		}},
		{"hints then created", 201, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(103); w.WriteHeader(201) }},
		{"final then upgrade", 204, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204); w.WriteHeader(101) }},
		{"implicit then upgrade", 200, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("data")); w.WriteHeader(101) }},
		{"string then upgrade", 200, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "data"); w.WriteHeader(101) }},
		{"flush then upgrade", 200, func(w http.ResponseWriter, _ *http.Request) {
			_ = http.NewResponseController(w).Flush()
			w.WriteHeader(101)
		}},
		{"empty", 200, func(http.ResponseWriter, *http.Request) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.want == 101 {
					w.Header().Set("Upgrade", "websocket")
					w.Header().Set("Connection", "Upgrade")
				}
				runtime.Handler(tc.handler).ServeHTTP(w, r)
				close(done)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.Start()
			defer server.Close()
			client := &http.Client{Timeout: 2 * time.Second}
			defer client.CloseIdleConnections()
			response, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("wire status: got %d, want %d", response.StatusCode, tc.want)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("handler did not finish")
			}
			spans := recorder.Ended()
			span := spans[len(spans)-1]
			got := 0
			for _, attribute := range span.Attributes() {
				if attribute.Key == "http.response.status_code" {
					got = int(attribute.Value.AsInt64())
				}
			}
			if got != tc.want {
				t.Fatalf("response status: got %d, want %d", got, tc.want)
			}
		})
	}
}
