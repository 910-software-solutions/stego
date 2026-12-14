package modes

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

// The proof of ST-STD-TXN-R16 (modes are component sets in one binary): each part of the rule in one test, on the
// runtime's modes, readiness and shutdown sequencer as the generated main uses them.

// flakyDB is a database ping that fails while down is set.
type flakyDB struct {
	mu   sync.Mutex
	down bool
}

func (p *flakyDB) PingContext(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return errors.New("dial tcp 10.0.0.9:5432: connect: connection refused")
	}
	return nil
}

func (p *flakyDB) set(down bool) { p.mu.Lock(); p.down = down; p.mu.Unlock() }

// trail records the steps of a run, in order.
type trail struct {
	mu   sync.Mutex
	list []string
}

func (s *trail) add(step string) { s.mu.Lock(); s.list = append(s.list, step); s.mu.Unlock() }

func (s *trail) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.list...)
}

// recordingClock is a shutdown clock whose delay passes at once and is recorded.
type trailClock struct{ steps *trail }

func (c trailClock) After(d time.Duration) <-chan time.Time {
	c.steps.add("api: wait " + d.String())
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func TestModesStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R16-T01 One binary runs the api, worker and controller component sets that a repeatable flag selects, all by default, each with its own readiness and shutdown", func(t *testing.T) {
		// One registry, as one binary holds it: each mode is the named set of components registered for it.
		ran := &trail{}
		component := func(name string) Component {
			return Component{Name: name, Run: func(ctx context.Context) error { ran.add(name); return nil }}
		}
		registry := NewRegistry()
		sets := map[Mode][]string{API: {"http-server"}, Worker: {"outbox-worker", "interval-worker"}, Controller: {"controller-loop"}}
		for _, m := range []Mode{API, Worker, Controller} {
			var cs []Component
			for _, name := range sets[m] {
				cs = append(cs, component(name))
			}
			if err := registry.Register(m, cs...); err != nil {
				t.Fatal(err)
			}
		}
		if err := registry.Register(All, component("bundle")); err == nil {
			t.Fatal("the registry took a component set for all, want a refusal: all is no bundle of its own")
		}
		run := func(args []string, stegoMode string) []string {
			t.Helper()
			selection, err := Parse(args, env(map[string]string{EnvironmentName: stegoMode}))
			if err != nil {
				t.Fatalf("Parse(%v, %q): %v", args, stegoMode, err)
			}
			ran.mu.Lock()
			ran.list = nil
			ran.mu.Unlock()
			running, err := registry.Start(context.Background(), selection)
			if err != nil {
				t.Fatal(err)
			}
			if err := running.Wait(); err != nil {
				t.Fatal(err)
			}
			got := ran.got()
			slices.Sort(got)
			return got
		}

		// The default is all: one process runs the components of the three modes.
		if got, want := run(nil, ""), []string{"controller-loop", "http-server", "interval-worker", "outbox-worker"}; !slices.Equal(got, want) {
			t.Fatalf("with no mode option the binary ran %v, want every set %v", got, want)
		}
		// The flag is repeatable and selects exactly its modes; with a flag given, STEGO_MODE is ignored; with none,
		// STEGO_MODE selects.
		if got, want := run([]string{"--mode=api", "--mode", "controller"}, "worker"), []string{"controller-loop", "http-server"}; !slices.Equal(got, want) {
			t.Fatalf("--mode=api --mode controller ran %v, want %v", got, want)
		}
		if got, want := run(nil, "worker"), []string{"interval-worker", "outbox-worker"}; !slices.Equal(got, want) {
			t.Fatalf("STEGO_MODE=worker ran %v, want %v", got, want)
		}
		if _, err := Parse([]string{"--mode=batch"}, nil); err == nil {
			t.Fatal("Parse took the unknown mode batch, want a refusal at startup")
		}
		// A mode is the set registered for it, never a fixed bundle: a new set for the worker mode runs in place of
		// the old one, and a mode with no set runs nothing.
		if err := registry.Register(Worker, component("kafka-consumer")); err != nil {
			t.Fatal(err)
		}
		if got := run([]string{"--mode=worker"}, ""); !slices.Equal(got, []string{"kafka-consumer"}) {
			t.Fatalf("the worker mode ran %v after its set changed, want [kafka-consumer]", got)
		}
		empty := NewRegistry()
		if running, err := empty.Start(context.Background(), Selection{All}); err != nil || running.Wait() != nil || len(empty.Components(Selection{All})) != 0 {
			t.Fatal("a registry with no set ran a component, want none")
		}

		// Each mode has its own readiness: api by its server, worker and controller by the database, controller also
		// by its queue; a probe of a selection answers for its modes only.
		db := &flakyDB{}
		readiness := NewReadiness(db)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
		served := make(chan error, 1)
		go func() { served <- server.Serve(readiness.Listener(ln)) }()
		ctx := context.Background()
		deadline := time.Now().Add(5 * time.Second)
		for readiness.Ready(ctx, API) != nil && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if err := readiness.Ready(ctx, API); err != nil {
			t.Fatalf("the api mode is not ready while its server accepts: %v", err)
		}
		if err := readiness.Ready(ctx, Controller); !errors.Is(err, ErrNotReady) {
			t.Fatalf("the controller mode with no queue is ready (%v), want not ready", err)
		}
		readiness.WatchQueue(readyQueue{})
		db.set(true)
		for _, m := range []Mode{Worker, Controller} {
			if err := readiness.Ready(ctx, m); !errors.Is(err, ErrNotReady) {
				t.Fatalf("the %s mode is ready with no database (%v), want not ready", m, err)
			}
		}
		if err := readiness.Ready(ctx, API); err != nil {
			t.Fatalf("the api mode follows the database of the worker mode: %v", err)
		}
		probe := func(selection Selection) int {
			w := httptest.NewRecorder()
			readiness.Handler(selection).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			return w.Code
		}
		if api, all := probe(Selection{API}), probe(Selection{All}); api != http.StatusOK || all != http.StatusServiceUnavailable {
			t.Fatalf("the probes answer %d for api and %d for all with no database, want 200 and 503", api, all)
		}
		db.set(false)
		if all := probe(Selection{All}); all != http.StatusOK {
			t.Fatalf("the probe of all answers %d with every mode ready, want 200", all)
		}

		// Each mode shuts down in its own order, and only the selected modes do: readiness fails first, the api
		// waits the propagation delay and drains, the worker stops claiming and then finishes, the controller
		// flushes and then releases its lease.
		order := &trail{}
		sequencer := &Sequencer{
			Readiness: readiness,
			Clock:     trailClock{steps: order},
			API:       &APIShutdown{Server: server, PropagationDelay: 5 * time.Second},
			Worker: &WorkerShutdown{StopClaiming: func() { order.add("worker: stop claiming") },
				Finish: func(context.Context) error { order.add("worker: finish"); return nil }},
			Controller: &ControllerShutdown{Flush: func(context.Context) error { order.add("controller: flush"); return nil },
				Release: func(context.Context) error { order.add("controller: release"); return nil }},
		}
		if err := sequencer.Shutdown(ctx, Selection{Worker, Controller}); err != nil {
			t.Fatal(err)
		}
		got := order.got()
		before := func(a, b string) bool {
			return slices.Index(got, a) >= 0 && slices.Index(got, a) < slices.Index(got, b)
		}
		if !before("worker: stop claiming", "worker: finish") || !before("controller: flush", "controller: release") || slices.Contains(got, "api: wait 5s") {
			t.Fatalf("the shutdown of worker and controller ran %v, want stop claiming then finish, flush then release, and no api step", got)
		}
		if err := readiness.Ready(ctx, API); !errors.Is(err, ErrNotReady) {
			t.Fatalf("the replica is still ready after its shutdown began: %v", err)
		}
		order.mu.Lock()
		order.list = nil
		order.mu.Unlock()
		if err := sequencer.Shutdown(ctx, Selection{API}); err != nil {
			t.Fatal(err)
		}
		if got := order.got(); !slices.Equal(got, []string{"api: wait 5s"}) {
			t.Fatalf("the shutdown of the api mode ran %v, want only its propagation delay before the drain", got)
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("the server of the api mode ended with %v, want the drain of Shutdown", err)
		}
	})
}
