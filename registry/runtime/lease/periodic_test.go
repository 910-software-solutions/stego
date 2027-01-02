package lease

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/modes"
)

func TestPeriodic(t *testing.T) {
	t.Run("ST-SUP-RP09-LC13-T03 A degraded job is named in the health with its reason and stays healthy", func(t *testing.T) {
		reason := ""
		p, err := NewPeriodic(PeriodicConfig{Lease: func() *Held { return nil }, Jobs: []Job{
			{Name: "worker-tuples", Interval: time.Hour, Run: func(context.Context, *Held) error { return nil },
				Degraded: func() string { return reason }},
			{Name: "audit-anchor", Interval: time.Hour, Run: func(context.Context, *Held) error { return nil }},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if ok, got := p.Health(); !ok || got != "" {
			t.Fatalf("Health with no degraded job gave %v %q, want true and no reason", ok, got)
		}
		reason = "fenced: identity row a/1 is not b/2"
		if ok, got := p.Health(); !ok || got != "the periodic job worker-tuples is degraded: fenced: identity row a/1 is not b/2" {
			t.Fatalf("Health with a degraded job gave %v %q, want true and the job with its reason", ok, got)
		}
	})

	t.Run("ST-SUP-RP09-LC13-T01 A periodic job runs at its interval only while the lease is held", func(t *testing.T) {
		d := openDatabase(t)
		ctx := context.Background()
		if err := Declare(ctx, d.db, "stego.controller"); err != nil {
			t.Fatal(err)
		}
		client := newClient(t, d.db, "stego.controller", "controller-a", Settings{})
		held := acquire(t, client)
		var current atomic.Pointer[Held]
		current.Store(held)
		clock := newFakeClock()
		var runs, withLease atomic.Int64
		p, err := NewPeriodic(PeriodicConfig{Lease: current.Load, Clock: clock, Retry: 100 * time.Millisecond,
			Jobs: []Job{{Name: "audit-anchor", Interval: time.Second, Run: func(ctx context.Context, h *Held) error {
				n := runs.Add(1)
				if h == current.Load() && h.Err() == nil {
					withLease.Add(1)
				}
				// Each run takes 300 ms of the process clock: the next start is 1 s after this start.
				clock.Advance(300 * time.Millisecond)
				if n == 2 {
					return errors.New("the sink is down")
				}
				return nil
			}}}})
		if err != nil {
			t.Fatal(err)
		}
		registry := modes.NewRegistry()
		if err := registry.Register(modes.Controller, modes.Component{Name: PeriodicName, Run: p.Run}); err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithCancel(ctx)
		running, err := registry.Start(runCtx, modes.Selection{modes.Controller})
		if err != nil {
			t.Fatal(err)
		}
		stats := func() JobStats {
			s, ok := p.Stats("audit-anchor")
			if !ok {
				t.Fatal("no counts of the job")
			}
			return s
		}

		clock.waitWaiters(t, 1)
		if n := runs.Load(); n != 1 {
			t.Fatalf("%d runs at start, want one", n)
		}
		for i := 2; i <= 4; i++ {
			// The last run started 1 s ago less 1 ms: 300 ms of it went in the run, so 699 ms are left to wait.
			clock.Advance(699 * time.Millisecond)
			time.Sleep(20 * time.Millisecond)
			if n := runs.Load(); n != int64(i-1) {
				t.Fatalf("%d runs before the interval from the last start passed, want %d", n, i-1)
			}
			clock.Advance(time.Millisecond)
			clock.waitWaiters(t, 1)
			if n := runs.Load(); n != int64(i) {
				t.Fatalf("%d runs after %d intervals, want %d", n, i-1, i)
			}
			if i == 2 {
				if ok, why := p.Health(); ok || why == "" {
					t.Fatal("the failed run is not reported in the health")
				}
			}
		}
		if s := stats(); s.Runs != 4 || s.Failures != 1 || s.Skipped != 0 || s.LastFailed {
			t.Fatalf("the counts are %+v, want 4 runs, 1 failure and no skip", s)
		}
		if ok, _ := p.Health(); !ok {
			t.Fatal("the health still reports the job after a run that succeeded")
		}
		if withLease.Load() != 4 {
			t.Fatalf("%d runs got the held lease, want 4", withLease.Load())
		}

		// Another holder takes the lease: the renew fails, the holder stops, and the job runs no more.
		d.exec(t, "UPDATE stego.leases SET holder = 'controller-b', token = token + 1 WHERE name = 'stego.controller'")
		if err := held.Renew(ctx); !errors.Is(err, ErrLost) {
			t.Fatalf("the renew gave %v, want ErrLost", err)
		}
		clock.Advance(700 * time.Millisecond)
		clock.waitWaiters(t, 1)
		// After a skip the job tries again at the retry period, not at the interval.
		for range 2 {
			clock.Advance(100 * time.Millisecond)
			clock.waitWaiters(t, 1)
		}
		if s := stats(); runs.Load() != 4 || s.Skipped != 3 {
			t.Fatalf("after the lease was lost the counts are %+v with %d runs, want no run and 3 skips", s, runs.Load())
		}
		// The controller acquires the lease again: the job runs at the next retry, not one interval later.
		d.expire(t, "stego.controller")
		again := acquire(t, client)
		current.Store(again)
		clock.Advance(100 * time.Millisecond)
		clock.waitWaiters(t, 1)
		if n := runs.Load(); n != 5 || withLease.Load() != 5 {
			t.Fatalf("%d runs (%d with the lease) after the lease was acquired again, want 5", n, withLease.Load())
		}
		cancel()
		if err := running.Wait(); err != nil {
			t.Fatalf("the component ended with %v", err)
		}
		if _, err := NewPeriodic(PeriodicConfig{Lease: current.Load, Jobs: []Job{{Name: "x", Run: func(context.Context, *Held) error { return nil }}}}); err == nil {
			t.Fatal("a job with no interval was accepted")
		}
	})

	t.Run("ST-SUP-RP09-LC13-T04 A failed run runs again after a short wait that doubles, at most the interval, and the health comes back with the next run that succeeds", func(t *testing.T) {
		d := openDatabase(t)
		ctx := context.Background()
		if err := Declare(ctx, d.db, "stego.controller"); err != nil {
			t.Fatal(err)
		}
		held := acquire(t, newClient(t, d.db, "stego.controller", "controller-a", Settings{}))
		// An hourly job fails twice in a row, succeeds, fails once more and succeeds; a job of 7 s fails at each run.
		clock := newFakeClock()
		var runs, shortRuns atomic.Int64
		p, err := NewPeriodic(PeriodicConfig{Lease: func() *Held { return held }, Clock: clock,
			Jobs: []Job{{Name: "audit-anchor", Interval: time.Hour, Run: func(context.Context, *Held) error {
				if n := runs.Add(1); n <= 2 || n == 4 {
					return errors.New("the database is down")
				}
				return nil
			}}}})
		if err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() { _ = p.Run(runCtx) }()
		clock.waitWaiters(t, 1)
		step := func(d time.Duration, want int64, what string) {
			t.Helper()
			clock.Advance(d)
			time.Sleep(20 * time.Millisecond)
			clock.waitWaiters(t, 1)
			if n := runs.Load(); n != want {
				t.Fatalf("%s: %d runs, want %d", what, n, want)
			}
		}
		if ok, _ := p.Health(); ok || runs.Load() != 1 {
			t.Fatalf("after the failed first run the health is %v with %d runs, want not healthy and 1 run", ok, runs.Load())
		}
		step(DefaultFailRetry-time.Millisecond, 1, "1 ms before the first retry")
		step(time.Millisecond, 2, "at the first retry, 5 s after the failed run")
		step(2*DefaultFailRetry-time.Millisecond, 2, "1 ms before the second retry")
		step(time.Millisecond, 3, "at the second retry, 10 s after the second failed run")
		if ok, why := p.Health(); !ok {
			t.Fatalf("after the run that succeeded the health is not healthy: %s", why)
		}
		step(time.Hour-time.Millisecond, 3, "1 ms before the interval after the run that succeeded")
		step(time.Millisecond, 4, "one interval after the run that succeeded")
		// A run that succeeds ends the row: the next failed run waits 5 s again, not 20 s.
		step(DefaultFailRetry-time.Millisecond, 4, "1 ms before the retry of a new row of failures")
		step(time.Millisecond, 5, "at the retry of a new row of failures, 5 s after its failed run")
		if s, _ := p.Stats("audit-anchor"); s.Runs != 5 || s.Failures != 3 || s.LastFailed {
			t.Fatalf("the counts are %+v, want 5 runs and 3 failures", s)
		}
		cancel()

		// The wait doubles up to the interval: 5 s, then 7 s, and 7 s again.
		short := newFakeClock()
		q, err := NewPeriodic(PeriodicConfig{Lease: func() *Held { return held }, Clock: short,
			Jobs: []Job{{Name: "worker-tuples", Interval: 7 * time.Second, Run: func(context.Context, *Held) error {
				shortRuns.Add(1)
				return errors.New("fenced")
			}}}})
		if err != nil {
			t.Fatal(err)
		}
		shortCtx, stop := context.WithCancel(ctx)
		defer stop()
		go func() { _ = q.Run(shortCtx) }()
		short.waitWaiters(t, 1)
		for i, wait := range []time.Duration{5 * time.Second, 7 * time.Second, 7 * time.Second} {
			short.Advance(wait - time.Millisecond)
			time.Sleep(20 * time.Millisecond)
			if n := shortRuns.Load(); n != int64(i+1) {
				t.Fatalf("%d runs 1 ms before wait %v, want %d", n, wait, i+1)
			}
			short.Advance(time.Millisecond)
			short.waitWaiters(t, 1)
			if n := shortRuns.Load(); n != int64(i+2) {
				t.Fatalf("%d runs after wait %v, want %d", n, wait, i+2)
			}
		}
		if _, err := NewPeriodic(PeriodicConfig{Lease: func() *Held { return held }, FailRetry: -time.Second,
			Jobs: []Job{{Name: "x", Interval: time.Second, Run: func(context.Context, *Held) error { return nil }}}}); err == nil {
			t.Fatal("a negative retry of a failed job was accepted")
		}
	})

	t.Run("ST-SUP-RP09-LC13-T02 A run follows the renewed expiry of the lease", func(t *testing.T) {
		d := openDatabase(t)
		ctx := context.Background()
		if err := Declare(ctx, d.db, "stego.controller"); err != nil {
			t.Fatal(err)
		}
		leaseClock := newFakeClock()
		held := acquire(t, newClient(t, d.db, "stego.controller", "controller-a", Settings{TTL: 15 * time.Second, Renew: 10 * time.Second, Clock: leaseClock}))
		started, ended := make(chan struct{}, 4), make(chan error, 4)
		p, err := NewPeriodic(PeriodicConfig{Lease: func() *Held { return held }, Clock: newFakeClock(),
			Jobs: []Job{{Name: "long", Interval: time.Hour, Run: func(ctx context.Context, _ *Held) error {
				started <- struct{}{}
				<-ctx.Done()
				ended <- ctx.Err()
				return ctx.Err()
			}}}})
		if err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() { _ = p.Run(runCtx) }()
		<-started
		leaseClock.waitWaiters(t, 1)
		// A renew after 10 s moves the expiry to 25 s: at 20 s, past the first expiry, the run goes on.
		leaseClock.Advance(10 * time.Second)
		leaseClock.waitWaiters(t, 1)
		if err := held.Renew(ctx); err != nil {
			t.Fatal(err)
		}
		leaseClock.Advance(10 * time.Second)
		leaseClock.waitWaiters(t, 1)
		select {
		case err := <-ended:
			t.Fatalf("the run ended with %v at the first expiry, after the lease was renewed", err)
		case <-time.After(50 * time.Millisecond):
		}
		// With no renew, the run ends at the renewed expiry.
		leaseClock.Advance(5 * time.Second)
		select {
		case err := <-ended:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("the run ended with %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the run went on past the lease's expiry")
		}
	})
}
