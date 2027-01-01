package controller

import (
	"context"
	"errors"
	"fmt"
	stegocontroller "github.com/910-software-solutions/stego/registry/runtime/controller"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestProcessProbesDoNotStartApplication(t *testing.T) {
	t.Run("ST-SUP-RC05-OC26-T01 Probe commands start no application work", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/livez" && r.URL.Path != "/readyz" {
				t.Error("wrong probe path")
			}
			w.Write([]byte("ok\n"))
		}))
		defer server.Close()
		address := strings.TrimPrefix(server.URL, "http://")
		run := func(context.Context, *stegocontroller.Metrics) error {
			t.Error("probe started application")
			return nil
		}
		for _, arg := range []string{"--stego-probe=live", "--stego-probe=ready"} {
			if code := controllerProcess(context.Background(), []string{arg}, address, run); code != 0 {
				t.Fatal("probe failed", code)
			}
		}
		for _, args := range [][]string{{"secret"}, {"--stego-probe=metrics"}, {"--stego-probe=live", "extra"}} {
			if code := controllerProcess(context.Background(), args, address, run); code != 2 {
				t.Fatal("unknown argument accepted")
			}
		}
		for _, address := range []string{"localhost:9081", "0.0.0.0:9081", "127.0.0.1:0", "127.0.0.1:09081", "127.0.0.1:9081/elsewhere"} {
			if code := controllerProcess(context.Background(), nil, address, run); code != 2 {
				t.Fatal("invalid probe address accepted")
			}
		}
	})
}

func TestProcessProbeRejectsRedirectsAndInvalidBodies(t *testing.T) {
	for _, body := range []string{"", "ok\nx", strings.Repeat("x", 8192)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		if err := controllerProbe(context.Background(), strings.TrimPrefix(server.URL, "http://"), "/livez"); err == nil {
			t.Error("invalid probe body accepted")
		}
		server.Close()
	}
	var followed atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Store(true); w.Write([]byte("ok\n")) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redirect.Close()
	if err := controllerProbe(context.Background(), strings.TrimPrefix(redirect.URL, "http://"), "/livez"); err == nil || followed.Load() {
		t.Fatal("probe followed redirect")
	}
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer blocked.Close()
	started := time.Now()
	if err := controllerProbe(context.Background(), strings.TrimPrefix(blocked.URL, "http://"), "/livez"); err == nil || time.Since(started) > 2*time.Second {
		t.Fatal("probe has no time bound")
	}
}

// processRuns counts the runs of the callback in the child, which come one after the other.
var processRuns int

func TestProcessChild(t *testing.T) {
	mode := os.Getenv("STEGO_TEST_PROCESS_CHILD")
	if mode == "" {
		return
	}
	os.Args = []string{os.Args[0]}
	Main(func(ctx context.Context, m *stegocontroller.Metrics) error {
		defer os.WriteFile(os.Getenv("STEGO_TEST_PROCESS_MARKER"), []byte("closed"), 0600)
		switch mode {
		case "panic":
			panic("private-domain-credential")
		case "nil-panic", "legacy-nil-panic":
			panic(nil)
		case "goexit":
			runtime.Goexit()
		case "defer-panic":
			defer func() { panic("private-domain-credential") }()
			return nil
		}
		if mode == "failure" {
			return errors.New("private-domain-credential")
		}
		outage := fmt.Errorf("private-domain-credential: %w", syscall.ECONNREFUSED)
		if processRuns++; mode == "outage" && processRuns <= 2 {
			return outage
		}
		// A ready keyed queue on the collector until the context ends. The collector's attach is not exported
		// since the controller runtime moved to registry/runtime/controller, so a keyed controller attaches it.
		source := stegocontroller.KeyedSource[string]{
			Observe: func(ctx context.Context, sink *stegocontroller.KeySink[string]) error {
				sink.SetReady(true)
				if mode == "outage-after-ready" {
					return outage
				}
				<-ctx.Done()
				return nil
			},
			Scan: func(context.Context, func(string) error) error { return nil },
		}
		options := stegocontroller.KeyedOptions{Metrics: m, Capacity: 1, ResyncInterval: time.Hour, Timeout: time.Second, RetryMin: time.Millisecond, RetryMax: time.Millisecond, Terminal: func(error) bool { return mode == "outage-after-ready" }}
		if err := stegocontroller.RunKeyed(ctx, source, func(context.Context, string) error { return nil }, options); err != nil {
			return err
		}
		return os.WriteFile(os.Getenv("STEGO_TEST_PROCESS_MARKER"), []byte("closed"), 0600)
	})
}

func TestProcessSignalAndErrorPrivacy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM process check")
	}
	proof := func(t *testing.T) {
		for _, mode := range []string{"signal", "outage", "failure", "outage-after-ready", "panic", "nil-panic", "legacy-nil-panic", "goexit", "defer-panic"} {
			t.Run(mode, func(t *testing.T) {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				address := listener.Addr().String()
				listener.Close()
				marker := t.TempDir() + "/closed"
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessChild$")
				command.Env = append(os.Environ(), "STEGO_TEST_PROCESS_CHILD="+mode, "STEGO_CONTROLLER_MONITOR_ADDR="+address, "STEGO_TEST_PROCESS_MARKER="+marker, "OTEL_EXPORTER_OTLP_ENDPOINT=")
				if mode == "legacy-nil-panic" {
					command.Env = append(command.Env, "GODEBUG=panicnil=1")
				}
				if mode != "signal" && mode != "outage" {
					output, err := command.CombinedOutput()
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != 1 || strings.Count(string(output), "controller.process.failed") != 1 || !strings.Contains(string(output), `"stego.stage":"process.run"`) || strings.Contains(string(output), "private-domain-credential") || strings.Contains(string(output), "goroutine ") {
						t.Fatal("process error contract failed", err)
					}
					if data, err := os.ReadFile(marker); err != nil || string(data) != "closed" {
						t.Fatal("callback cleanup did not finish", err)
					}
					return
				}
				var logs strings.Builder
				command.Stderr = &logs
				if err := command.Start(); err != nil {
					t.Fatal(err)
				}
				joined := false
				defer func() {
					if !joined {
						command.Process.Kill()
						command.Wait()
					}
				}()
				for controllerProbe(ctx, address, "/readyz") != nil {
					if ctx.Err() != nil {
						t.Fatal("process did not become ready")
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err := command.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				err = command.Wait()
				joined = true
				if err != nil {
					t.Fatal("signal shutdown failed", err)
				}
				if waited := strings.Contains(logs.String(), `"event.name":"service.start.waiting"`) && strings.Contains(logs.String(), `"stego.cause":"connection_refused"`); waited != (mode == "outage") || strings.Contains(logs.String(), "private-domain-credential") {
					t.Fatal("wrong lines of the wait", logs.String())
				}
				if data, err := os.ReadFile(marker); err != nil || string(data) != "closed" {
					t.Fatal("callback cleanup did not finish", err)
				}
			})
		}
	}
	t.Run("ST-SUP-RC05-OC13-T01 The emitted process keeps domain text and goroutine dumps out of its output", proof)
	t.Run("ST-SUP-RC05-OC14-T04 The emitted process waits for an outage until it was ready once, and ends for one after it", proof)
	t.Run("ST-SUP-RC05-OC14-T01 The emitted process exits with code 1 and one fixed failure record after its cleanup", proof)
}

func TestMonitorAbortClosesListenerAndPreservesErrors(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, mode := range []string{"panic", "goexit", "error"} {
			t.Run(fmt.Sprintf("%t/%s", enabled, mode), func(t *testing.T) {
				sentinel := errors.New("ordinary error")
				var cleaned atomic.Bool
				var address string
				var listener net.Listener
				if enabled {
					var err error
					listener, err = net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					address = listener.Addr().String()
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				done := make(chan error, 1)
				run := func(context.Context, *stegocontroller.Metrics) error {
					defer cleaned.Store(true)
					switch mode {
					case "panic":
						panic("private value")
					case "goexit":
						runtime.Goexit()
					}
					return sentinel
				}
				go func() {
					if enabled {
						done <- monitorListener(ctx, listener, run)
					} else {
						done <- Monitor(ctx, "", run)
					}
				}()
				var err error
				select {
				case err = <-done:
				case <-ctx.Done():
					t.Fatal("monitor lost the callback result")
				}
				want := stegocontroller.ErrRunAborted
				if mode == "error" {
					want = sentinel
				}
				if !errors.Is(err, want) || !cleaned.Load() {
					t.Fatal("monitor lost failure or cleanup", err)
				}
				if enabled {
					connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
					if err == nil {
						connection.Close()
						t.Fatal("monitor retained its listener")
					}
				}
			})
		}
	}
}

// The test helpers that the tests kept here share with the tests that moved to registry/runtime/controller, as
// they were in runtime_test.go, keyed_test.go, metrics_test.go and sweep_test.go.

var denied = errors.New("denied")

func options() stegocontroller.Options {
	return stegocontroller.Options{QueueCapacity: 4, ResyncInterval: 5 * time.Millisecond, ReconcileTimeout: 100 * time.Millisecond, ReconnectDelay: time.Millisecond, Terminal: func(err error) bool { return errors.Is(err, denied) }}
}

func idle[T any](ctx context.Context) (func() (T, error), error) {
	return func() (T, error) { <-ctx.Done(); var zero T; return zero, ctx.Err() }, nil
}

func keyOptions() stegocontroller.KeyedOptions {
	return stegocontroller.KeyedOptions{Capacity: 8, ResyncInterval: time.Hour, Timeout: time.Second, RetryMin: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond, Terminal: func(err error) bool { return errors.Is(err, denied) }}
}

func awaitMetrics(t *testing.T, m *stegocontroller.Metrics, check func(stegocontroller.MetricsSnapshot) bool) stegocontroller.MetricsSnapshot {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		s := m.Snapshot()
		if check(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatal("metrics did not reach expected state", s)
		}
		time.Sleep(time.Millisecond)
	}
}

func sweepOptions() stegocontroller.SweepOptions {
	return stegocontroller.SweepOptions{Workers: 2, PageSize: 10, MaxPagesPerCycle: 100, PassTimeout: 20 * time.Millisecond, Interval: time.Millisecond, Terminal: func(err error) bool { return errors.Is(err, denied) }}
}
