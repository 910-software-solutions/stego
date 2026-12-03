package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

// heldHealth is a SpiceDB stand-in that serves only the health check: it tells when a check arrived, and answers
// SERVING only when ready gives a value within its wait.
type heldHealth struct {
	healthpb.UnimplementedHealthServer
	calls   atomic.Int32
	arrived chan struct{}
	ready   <-chan struct{}
	wait    time.Duration
}

func (h *heldHealth) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	h.calls.Add(1)
	select {
	case h.arrived <- struct{}{}:
	default:
	}
	select {
	case <-h.ready:
		return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
	case <-time.After(h.wait):
		return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_NOT_SERVING}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// startHeldHealth serves h on a loopback port and gives its address.
func startHeldHealth(t *testing.T, h *heldHealth) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	healthpb.RegisterHealthServer(server, h)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

// stageLines gives the duration of each line service.start.stage of the JSON log text by its stage, and the count of
// the lines service.start.runtime; begins gives the start of each stage.
func stageLines(t *testing.T, logs string) (map[string]float64, int) {
	stages, totals, _ := stageTimes(t, logs)
	return stages, totals
}

func stageTimes(t *testing.T, logs string) (map[string]float64, int, map[string]float64) {
	t.Helper()
	stages, totals, begins := map[string]float64{}, 0, map[string]float64{}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) != nil {
			continue
		}
		switch record["event.name"] {
		case StartStageEvent:
			name, _ := record["stage"].(string)
			took, ok := record["duration_ms"].(float64)
			began, started := record["start_ms"].(float64)
			if name == "" || !ok || took < 0 || !started || began < 0 {
				t.Fatalf("the stage line %s has no stage or no duration", line)
			}
			if _, twice := stages[name]; twice {
				t.Fatalf("the stage %s is logged twice", name)
			}
			stages[name], begins[name] = took, began
		case StartTotalEvent:
			if _, ok := record["duration_ms"].(float64); !ok {
				t.Fatalf("the line %s has no duration", line)
			}
			totals++
		}
	}
	return stages, totals, begins
}

// TestStartTimes proves that New logs the duration of each stage of the start, runs the steps that wait on the
// network at the same time, and gives the error of the first step in the order of the steps (API startup time).
func TestStartTimes(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	signing := authntest.NewKey(t, "k1")
	settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}

	t.Run("ST-SUP-RP14-LC02-T02 New logs one line with the duration of each stage of the start and one with its total", func(t *testing.T) {
		var logs bytes.Buffer
		before := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		svc, err := New(context.Background(), settings, parts(nil, nil))
		slog.SetDefault(before)
		if err != nil {
			t.Fatal(err)
		}
		_ = svc.Close()
		stages, totals := stageLines(t, logs.String())
		for _, want := range []string{StageMainPool, StageSchemaManifest, StageAuditPool, StageChargesPool, StageSpiceDB, StageKeySet, StageKeyDocument} {
			if _, ok := stages[want]; !ok {
				t.Errorf("New logged no line for the stage %s: %v", want, stages)
			}
		}
		if totals != 1 {
			t.Errorf("New logged %d lines %s, want 1", totals, StartTotalEvent)
		}
		if strings.Contains(logs.String(), f.runtimeURL()) || strings.Contains(logs.String(), key) {
			t.Error("a stage line holds a value of a setting")
		}
	})

	t.Run("ST-SUP-RP14-LC02-T03 New runs the key set beside the steps of the database and the SpiceDB check beside the key set", func(t *testing.T) {
		// The key URL answers only after the health check of SpiceDB arrived, and SpiceDB answers its health check only
		// after the request of the key URL arrived: New passes only when it runs the two at the same time.
		provider := authntest.NewServer(t)
		provider.Publish(signing)
		release := provider.Hold()
		health := &heldHealth{arrived: make(chan struct{}, 1), ready: provider.Arrived(), wait: 3 * time.Second}
		go func() {
			select {
			case <-health.arrived:
			case <-time.After(10 * time.Second):
			}
			release()
		}()
		held := settings
		held.KeysFile, held.KeysURL, held.CAFile = "", provider.URL(), provider.CAFile(t)
		held.SpiceDB.Endpoint = startHeldHealth(t, health)
		var logs bytes.Buffer
		before := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		svc, err := New(context.Background(), held, parts(nil, nil))
		slog.SetDefault(before)
		if err != nil {
			t.Fatalf("New with a key URL and a SpiceDB that each wait for the other gave %v", err)
		}
		_ = svc.Close()
		stages, _, begins := stageTimes(t, logs.String())
		if _, ok := stages[StageKeyDocument]; !ok {
			t.Errorf("New logged no line for the load of the key document: %v", stages)
		}
		// The SpiceDB check held its answer until the key request came, and the pools opened beside it: the check
		// began before the pool of the charges ended, and the key set before the main pool ended.
		if begins[StageSpiceDB] >= begins[StageChargesPool]+stages[StageChargesPool] || begins[StageSpiceDB] >= begins[StageAuditPool]+stages[StageAuditPool] {
			t.Errorf("the SpiceDB check began after the pools opened: %v %v", begins, stages)
		}
		if begins[StageKeySet] >= begins[StageMainPool]+stages[StageMainPool] {
			t.Errorf("the key set began after the main pool opened: %v %v", begins, stages)
		}
	})

	t.Run("ST-SUP-RP14-LC02-T04 A start whose steps fail at the same time gives the error of the first step in their order and stops the others", func(t *testing.T) {
		// A SpiceDB that no process serves, and a key URL that never answers: the start fails at SpiceDB, which comes
		// before the key set in the order of New, at once, and stops the load of the key set.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closed := listener.Addr().String()
		_ = listener.Close()
		provider := authntest.NewServer(t)
		provider.Publish(signing)
		provider.Hang()
		down := settings
		down.KeysFile, down.KeysURL, down.CAFile = "", provider.URL(), provider.CAFile(t)
		down.SpiceDB.Endpoint = closed
		began := time.Now()
		_, err = New(context.Background(), down, parts(nil, nil))
		if stage := StartStage(err); stage != "service.start.spicedb" {
			t.Fatalf("New with SpiceDB down and a held key URL gave %v at the stage %q, want service.start.spicedb", err, stage)
		}
		if took := time.Since(began); took > 3*time.Second {
			t.Errorf("New gave its error after %s: it waited for the key set that it does not take", took)
		}
		// The load of the key set that New did not take ended with New: its request is given up at once.
		for deadline := time.Now().Add(2 * time.Second); provider.Abandoned() != 1 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		}
		if provider.Abandoned() != 1 {
			t.Errorf("the request of the key set that New did not take was not given up (%d given up)", provider.Abandoned())
		}
		// A key URL that refuses, and SpiceDB down: the error is of SpiceDB, the earlier step, as in the order of New.
		provider.Fail(500)
		_, err = New(context.Background(), down, parts(nil, nil))
		if stage := StartStage(err); stage != "service.start.spicedb" {
			t.Fatalf("New with SpiceDB down and a refused key URL gave %v at the stage %q, want service.start.spicedb", err, stage)
		}
		// With SpiceDB up, the refused key URL is the error.
		up := down
		up.SpiceDB.Endpoint = endpoint
		_, err = New(context.Background(), up, parts(nil, nil))
		if stage := StartStage(err); stage != "service.start.authn.keys" {
			t.Fatalf("New with a refused key URL gave %v at the stage %q, want service.start.authn.keys", err, stage)
		}
	})
}

// countingProxy is a TCP proxy to the PostgreSQL server of a connection string: it counts the connections that it
// accepts and passes the first allow of them (all when allow is 0); it closes each later one at once.
type countingProxy struct {
	accepted atomic.Int32
	addr     string
}

// startCountingProxy starts a proxy to the host of dsn and gives the connection string through it.
func startCountingProxy(t *testing.T, dsn string, allow int32) (*countingProxy, string) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	target := u.Host
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &countingProxy{addr: listener.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if n := p.accepted.Add(1); allow > 0 && n > allow {
				_ = conn.Close()
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				upstream, err := net.Dial("tcp", target)
				if err != nil {
					_ = conn.Close()
					return
				}
				go func() { _, _ = io.Copy(upstream, conn); _ = upstream.Close() }()
				_, _ = io.Copy(conn, upstream)
				_ = conn.Close()
			}()
		}
	}()
	u.Host = p.addr
	return p, u.String()
}

// runtimeSessions gives the count of the sessions of the role in the database of the fixture.
func runtimeSessions(t *testing.T, f *fixture) int {
	t.Helper()
	var n int
	if err := f.admin.QueryRow(`SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usename = $1`, f.runtime).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestStartOrder proves that the steps of New that run at the same time keep the order of the start: none of them
// opens before the schema check passed, a refusal names the first step in the order that failed, and a refused start
// leaves no session and no goroutine (security review sec-100, S1 to S3).
func TestStartOrder(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	signing := authntest.NewKey(t, "k1")
	settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
	capture := func(start func()) string {
		var logs bytes.Buffer
		before := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		defer slog.SetDefault(before)
		start()
		return logs.String()
	}

	t.Run("ST-SUP-RP14-LC06-T05 A start that the schema check refuses opens no audit pool, no pool of the charges and no SpiceDB connection", func(t *testing.T) {
		// Parts that give no manifest of the audit record fail the check. The main pool opens one connection, which
		// each step before the check uses in turn; a pool that opened before the check would open another.
		proxy, dsn := startCountingProxy(t, f.runtimeURL(), 0)
		health := &heldHealth{arrived: make(chan struct{}, 1), ready: make(chan struct{}), wait: time.Second}
		refused := settings
		refused.DatabaseURL = dsn
		refused.SpiceDB.Endpoint = startHeldHealth(t, health)
		broken := parts(nil, nil)
		broken.Workers.AnchorPeriod = 0
		var err error
		logs := capture(func() { _, err = New(context.Background(), refused, broken) })
		if err == nil || !strings.Contains(err.Error(), "the manifest of the audit record") {
			t.Fatalf("New with parts that give no manifest gave %v, want the refusal of the schema check", err)
		}
		stages, _ := stageLines(t, logs)
		for _, after := range []string{StageAuditPool, StageChargesPool, StageSpiceDB, StageSchemaManifest} {
			if _, ok := stages[after]; ok {
				t.Errorf("a start that the schema check refused logged the stage %s", after)
			}
		}
		if _, ok := stages[StageMainPool]; !ok {
			t.Errorf("the start logged no stage of the main pool: %v", stages)
		}
		if n := proxy.accepted.Load(); n != 1 {
			t.Errorf("a start that the schema check refused opened %d connections to the database, want the one of the main pool", n)
		}
		if n := health.calls.Load(); n != 0 {
			t.Errorf("a start that the schema check refused checked SpiceDB %d times", n)
		}
	})

	t.Run("ST-SUP-RP14-LC02-T05 A start whose audit pool fails while SpiceDB is down gives the database fault and leaves no session and no goroutine", func(t *testing.T) {
		// The proxy passes only the connection of the main pool, so the audit pool and the pool of the charges fail
		// after the schema check passed; SpiceDB is on a closed port. The audit pool comes first in the order of New.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closed := listener.Addr().String()
		_ = listener.Close()
		_, dsn := startCountingProxy(t, f.runtimeURL(), 1)
		down := settings
		down.DatabaseURL = dsn
		down.SpiceDB.Endpoint = closed
		for deadline := time.Now().Add(5 * time.Second); runtimeSessions(t, f) != 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		}
		goroutines := runtime.NumGoroutine()
		logs := capture(func() { _, err = New(context.Background(), down, parts(nil, nil)) })
		if stage := StartStage(err); stage != "service.start.database" {
			t.Fatalf("New with the audit pool refused and SpiceDB down gave %v at the stage %q, want service.start.database", err, stage)
		}
		stages, _ := stageLines(t, logs)
		if _, ok := stages[StageSchemaManifest]; !ok {
			t.Fatalf("the start did not pass the schema check on the one connection of the proxy: %v", stages)
		}
		// What New opened is closed when it returns: no session of the runtime role stays, and no goroutine of a
		// step outlives it (a closed pool or connection ends its goroutines within a moment).
		for deadline := time.Now().Add(2 * time.Second); runtimeSessions(t, f) != 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		}
		if n := runtimeSessions(t, f); n != 0 {
			t.Errorf("a refused start left %d sessions of the runtime role", n)
		}
		for deadline := time.Now().Add(2 * time.Second); runtime.NumGoroutine() > goroutines && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		}
		if n := runtime.NumGoroutine(); n > goroutines {
			t.Errorf("a refused start left %d goroutines, %d before it", n, goroutines)
		}
	})
}

// TestStepAbandon proves that a step that New does not take is waited for and that what it opened is released, also
// when the step does not end with its context.
func TestStepAbandon(t *testing.T) {
	t.Run("ST-SUP-RP14-LC02-T06 Abandon ends the context of a step, waits for it and releases what it opened, once", func(t *testing.T) {
		stages := newStartStages()
		release := make(chan struct{})
		cancelled := make(chan struct{})
		var freed atomic.Int32
		value := new(int)
		st := runStep(context.Background(), stages, "test", func(ctx context.Context) (*int, error) {
			<-ctx.Done()
			close(cancelled)
			<-release // the step ignores its context for a while, as a connect can
			return value, nil
		}, func(v *int) {
			if v == value {
				freed.Add(1)
			}
		})
		done := make(chan struct{})
		go func() { st.abandon(); close(done) }()
		select {
		case <-cancelled:
		case <-time.After(2 * time.Second):
			t.Fatal("abandon did not end the context of the step")
		}
		select {
		case <-done:
			t.Fatal("abandon returned before the step ended")
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("abandon did not return after the step ended")
		}
		st.abandon()
		if freed.Load() != 1 {
			t.Fatalf("abandon released the value of the step %d times, want once", freed.Load())
		}
		// A step that New took is not released.
		taken := runStep(context.Background(), stages, "taken", func(context.Context) (*int, error) { return value, nil }, func(*int) { freed.Add(1) })
		if v, err := taken.take(context.Background()); v != value || err != nil {
			t.Fatal("take did not give the value of the step")
		}
		taken.abandon()
		if freed.Load() != 1 {
			t.Fatal("abandon released the value of a step that New took")
		}
	})
}
