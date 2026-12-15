package servicecheck

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	logcollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metriccollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracecollector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
)

// The texts that the fill untested-fill writes for the SKU debugSKU: one line with log.Printf, whose text goes on
// with the SKU, and one with slog.Info, whose SKU is an attribute.
const (
	debugText   = "reserve failed"
	debugSKU    = "SKU-7731"
	debugPrintf = debugText + " for " + debugSKU
)

// receiver is an in-process OTLP receiver on the loopback address with a test certificate, the local stand-in of a
// collector (ST-STD-LOCAL). It keeps the text of each export of each signal, with every name, body and attribute.
type receiver struct {
	mu      sync.Mutex
	exports map[string][]string
	env     []string
}

func (r *receiver) keep(signal string, request proto.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exports[signal] = append(r.exports[signal], prototext.Format(request))
}

// got gives the exports of the signal.
func (r *receiver) got(signal string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.exports[signal]...)
}

type receivedLogs struct {
	logcollector.UnimplementedLogsServiceServer
	r *receiver
}

func (s receivedLogs) Export(_ context.Context, request *logcollector.ExportLogsServiceRequest) (*logcollector.ExportLogsServiceResponse, error) {
	s.r.keep("log record", request)
	return &logcollector.ExportLogsServiceResponse{}, nil
}

type receivedMetrics struct {
	metriccollector.UnimplementedMetricsServiceServer
	r *receiver
}

func (s receivedMetrics) Export(_ context.Context, request *metriccollector.ExportMetricsServiceRequest) (*metriccollector.ExportMetricsServiceResponse, error) {
	s.r.keep("metric", request)
	return &metriccollector.ExportMetricsServiceResponse{}, nil
}

type receivedSpans struct {
	tracecollector.UnimplementedTraceServiceServer
	r *receiver
}

func (s receivedSpans) Export(_ context.Context, request *tracecollector.ExportTraceServiceRequest) (*tracecollector.ExportTraceServiceResponse, error) {
	s.r.keep("span", request)
	return &tracecollector.ExportTraceServiceResponse{}, nil
}

// startReceiver starts the receiver and stops it when the test ends. Its env points a service at it, with the sample
// ratio 1, so the span of each request arrives.
func startReceiver(t *testing.T) *receiver {
	t.Helper()
	// The certificate is the one that httptest makes for the loopback address.
	certificate := httptest.NewTLSServer(http.NotFoundHandler())
	certificate.Close()
	authority := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	r := &receiver{exports: map[string][]string{}}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: certificate.TLS.Certificates})))
	logcollector.RegisterLogsServiceServer(server, receivedLogs{r: r})
	metriccollector.RegisterMetricsServiceServer(server, receivedMetrics{r: r})
	tracecollector.RegisterTraceServiceServer(server, receivedSpans{r: r})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	r.env = []string{"OTEL_EXPORTER_OTLP_ENDPOINT=https://" + listener.Addr().String(), "OTEL_EXPORTER_OTLP_CERTIFICATE=" + writeFile(t, "collector.pem", authority),
		"OTEL_TRACES_SAMPLER_ARG=1"}
	return r
}

// TestFillDebugLog sends one create request to the collection org-users, at /users of its entity User. Its
// before_create fill writes with log.Printf and slog.Info. The test reads where the two lines go once the service
// stopped, so each signal is exported.
func TestFillDebugLog(t *testing.T) {
	t.Run("ST-EXT-UC01-R06-T01 A fill's standard logger output reaches standard error only, and no signal", func(t *testing.T) {
		collector := startReceiver(t)
		s := startWith(t, os.Getenv("STEGO_TEST_SPICEDB"), collector.env...)
		created := s.send(s.as("u1", "tenant-debug-log"), http.MethodPost, "/users", "", `{"email":"u1@example.com"}`)
		if created.status != http.StatusCreated {
			t.Fatalf("the create gave %s, want 201", created)
		}
		s.stop()

		printf, info := 0, 0
		for _, line := range strings.Split(s.stderr.String(), "\n") {
			switch {
			case strings.Contains(line, debugPrintf):
				printf++
			case strings.Contains(line, debugText) && strings.Contains(line, debugSKU):
				info++
			}
		}
		if printf != 1 || info != 1 {
			t.Errorf("standard error holds the line of log.Printf %d times and the line of slog.Info %d times, want once each:\n%s", printf, info, s.stderr)
		}
		if stdout := s.stdout.String(); strings.Contains(stdout, debugText) || strings.Contains(stdout, debugSKU) {
			t.Errorf("standard output holds the output of the standard logger:\n%s", stdout)
		}
		// The console and the receiver got the signals of the service itself, so an absent text is not an absent signal.
		if !strings.Contains(s.stdout.String(), `"event.name":"service.ready"`) {
			t.Errorf("standard output holds no service.ready, so the check reads no console:\n%s", s.stdout)
		}
		for _, signal := range []string{"log record", "metric", "span"} {
			exports := collector.got(signal)
			if len(exports) == 0 {
				t.Errorf("the receiver got no %s of the service, so the check reads no such signal", signal)
			}
			for _, export := range exports {
				if strings.Contains(export, debugText) || strings.Contains(export, debugSKU) {
					t.Errorf("a %s that the receiver got holds the output of the standard logger:\n%s", signal, export)
				}
			}
		}
	})
}
