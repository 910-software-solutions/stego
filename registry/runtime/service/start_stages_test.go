package service

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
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
	arrived chan struct{}
	ready   <-chan struct{}
	wait    time.Duration
}

func (h *heldHealth) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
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
