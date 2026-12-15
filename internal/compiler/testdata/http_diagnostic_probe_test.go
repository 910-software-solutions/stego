package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	logcollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metriccollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracecollector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// The service of this module is the emitted main with the otel-tracing component on the runtime data path, whose
// telemetry runtime is the routed one, and a component that starts the probe runtime and routes the service events
// through it, as the NewService of the runtime data path does. It serves /panic, a handler that panics with a private
// value, and / .

// serviceEvents are the fixed service events that one start and stop of the service sends.
var serviceEvents = []string{"telemetry.runtime.started", "service.ready", "service.stopping", "telemetry.runtime.stopped"}

// hatchEvents are the lines of main's own log/slog calls, the debug hatch of ST-EXT-UC01-R06 with no contract on
// its form, which standard error may carry.
var hatchEvents = regexp.MustCompile(`event\.name=(service\.listening|service\.start\.stage|service\.start\.completed)( |$)`)

func TestProbeServiceChild(t *testing.T) {
	if os.Getenv("STEGO_PROBE_SERVICE_CHILD") != "1" {
		return
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
}

// probeRun is one start and stop of the service: its standard output and its standard error.
type probeRun struct{ stdout, stderr string }

// runProbeService starts the service with the environment entries extra, calls /panic and then /, stops it with
// SIGTERM and gives what it wrote.
func runProbeService(t *testing.T, extra ...string) probeRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProbeServiceChild$")
	cmd.Env = append(cleanTelemetryEnv(), append([]string{"STEGO_PROBE_SERVICE_CHILD=1", "PORT=0"}, extra...)...)
	var stdout syncBuffer
	cmd.Stdout = &stdout
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	var stderr syncBuffer
	address := make(chan string, 1)
	listening := regexp.MustCompile(`service\.listening.*address[=":]+([^"\s]+)`)
	read := make(chan struct{})
	go func() {
		defer close(read)
		scanner := bufio.NewScanner(stderrPipe)
		for scanner.Scan() {
			line := scanner.Text()
			stderr.Write([]byte(line + "\n"))
			if match := listening.FindStringSubmatch(line); match != nil {
				address <- match[1]
			}
		}
	}()
	var addr string
	select {
	case addr = <-address:
	case <-time.After(10 * time.Second):
		t.Fatalf("the service did not listen:\n%s\n%s", stdout.String(), stderr.String())
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	if response, err := client.Get("http://127.0.0.1:" + port + "/panic"); err == nil {
		response.Body.Close()
		t.Fatal("the handler that panics answered")
	}
	response, err := client.Get("http://127.0.0.1:" + port + "/")
	if err != nil {
		t.Fatalf("the service did not serve after the panic: %v", err)
	}
	response.Body.Close()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	<-read
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the service did not stop successfully: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	return probeRun{stdout: stdout.String(), stderr: stderr.String()}
}

// events counts the lines of standard output by their event name, and fails the test on a line that is not one JSON
// object of the one form of the lines of the runtime, or that holds the private value.
func (r probeRun) events(t *testing.T) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(r.stdout), "\n") {
		if strings.HasPrefix(line, "=== ") || strings.HasPrefix(line, "--- ") || line == "PASS" || strings.HasPrefix(line, "ok ") || line == "" {
			continue
		}
		if strings.Contains(line, "private-http-fault") || strings.Contains(line, "goroutine") {
			t.Fatalf("a line of standard output holds the text of the diagnostic: %s", line)
		}
		if err := CheckLine([]byte(line + "\n")); err != nil {
			t.Fatalf("a line of standard output is not of the one form of the lines of the runtime: %v: %s", err, line)
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		name, _ := record["event.name"].(string)
		counts[name]++
	}
	return counts
}

// runtimeErrors are the lines of standard error that are not the debug hatch of main's own log/slog calls.
func (r probeRun) runtimeErrors() []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(r.stderr), "\n") {
		if line != "" && !hatchEvents.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

func TestProbeServiceEvents(t *testing.T) {
	t.Run("ST-SUP-RC17-OC31-T01 The service events of the emitted runtime are always on standard output, and on OTLP with a collector", func(t *testing.T) {
		collector := startLogCollector(t)
		withCollector := runProbeService(t, collector.env...)
		withoutCollector := runProbeService(t, "STEGO_PROBE_CONSOLE=off")
		for name, run := range map[string]probeRun{"with a collector": withCollector, "with no collector and the console off": withoutCollector} {
			counts := run.events(t)
			for _, event := range serviceEvents {
				if counts[event] != 1 {
					t.Errorf("%s: standard output holds %s %d times, want once:\n%s", name, event, counts[event], run.stdout)
				}
			}
		}
		received := collector.eventNames()
		for _, event := range serviceEvents {
			if received[event] != 1 {
				t.Errorf("the collector got %s %d times, want once: %v", event, received[event], received)
			}
		}
	})
	t.Run("ST-SUP-RC17-OC32-T01 The emitted runtime writes nothing of its own to standard error", func(t *testing.T) {
		run := runProbeService(t)
		if lines := run.runtimeErrors(); len(lines) != 0 {
			t.Fatalf("standard error holds lines of the runtime:\n%s", strings.Join(lines, "\n"))
		}
		counts := run.events(t)
		if counts["service.ready"] != 1 || counts["http.server.diagnostic"] != 1 {
			t.Fatalf("standard output does not hold service.ready and http.server.diagnostic once each: %v", counts)
		}
	})
	t.Run("ST-SUP-RC10-OC34-T01 A server diagnostic is one built-in event on standard output and nothing on standard error", func(t *testing.T) {
		run := runProbeService(t)
		counts := run.events(t)
		if counts["http.server.diagnostic"] != 1 {
			t.Fatalf("standard output holds http.server.diagnostic %d times, want once:\n%s", counts["http.server.diagnostic"], run.stdout)
		}
		if strings.Contains(run.stderr, "private-http-fault") || strings.Contains(run.stderr, "http.server.diagnostic") || len(run.runtimeErrors()) != 0 {
			t.Fatalf("standard error holds the diagnostic or a line of the runtime:\n%s", run.stderr)
		}
	})
}

// cleanTelemetryEnv is the environment of the test with no telemetry or probe setting.
func cleanTelemetryEnv() []string {
	var out []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "OTEL_") || strings.HasPrefix(name, "STEGO_") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// syncBuffer is a buffer that two goroutines may write and read.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// logCollector is an in-process OTLP log receiver on loopback with a test certificate, the local stand-in of a
// collector (ST-STD-LOCAL). env points a service at it.
type logCollector struct {
	logcollector.UnimplementedLogsServiceServer
	mu     sync.Mutex
	events map[string]int
	env    []string
}

func (c *logCollector) Export(_ context.Context, request *logcollector.ExportLogsServiceRequest) (*logcollector.ExportLogsServiceResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, resource := range request.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			for _, record := range scope.LogRecords {
				c.events[record.EventName]++
			}
		}
	}
	return &logcollector.ExportLogsServiceResponse{}, nil
}

func (c *logCollector) eventNames() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for name, n := range c.events {
		out[name] = n
	}
	return out
}

func startLogCollector(t *testing.T) *logCollector {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	server.Close()
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &logCollector{events: map[string]int{}}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: server.TLS.Certificates})))
	logcollector.RegisterLogsServiceServer(grpcServer, c)
	tracecollector.RegisterTraceServiceServer(grpcServer, acceptTraces{})
	metriccollector.RegisterMetricsServiceServer(grpcServer, acceptMetrics{})
	go grpcServer.Serve(listener)
	t.Cleanup(grpcServer.Stop)
	c.env = []string{"OTEL_EXPORTER_OTLP_ENDPOINT=https://" + listener.Addr().String(), "OTEL_EXPORTER_OTLP_CERTIFICATE=" + file}
	return c
}

// acceptTraces and acceptMetrics take each export of the service's spans and metrics, which these tests do not read.
type acceptTraces struct {
	tracecollector.UnimplementedTraceServiceServer
}

func (acceptTraces) Export(context.Context, *tracecollector.ExportTraceServiceRequest) (*tracecollector.ExportTraceServiceResponse, error) {
	return &tracecollector.ExportTraceServiceResponse{}, nil
}

type acceptMetrics struct {
	metriccollector.UnimplementedMetricsServiceServer
}

func (acceptMetrics) Export(context.Context, *metriccollector.ExportMetricsServiceRequest) (*metriccollector.ExportMetricsServiceResponse, error) {
	return &metriccollector.ExportMetricsServiceResponse{}, nil
}
