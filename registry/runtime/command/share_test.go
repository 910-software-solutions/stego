package command

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

// countedPlaces counts the places that a runtime takes, and refuses each call with err when it is set.
type countedPlaces struct {
	limit.Places
	err         error
	taken, held atomic.Int64
}

func (p *countedPlaces) Take(ctx context.Context, tenant string) (func(), error) {
	p.taken.Add(1)
	if p.err != nil {
		return nil, p.err
	}
	give, err := p.Places.Take(ctx, tenant)
	if err != nil {
		return nil, err
	}
	p.held.Add(1)
	return func() { p.held.Add(-1); give() }, nil
}

func TestShare(t *testing.T) {
	e := newEnv(t, func(c *envConfig) { c.mainConns = 4 })
	cmd := e.command("reserve", nil, e.reservationE)
	nothing := fillOf(func(context.Context, *Handle[testProbe]) error { return nil })

	t.Run("ST-SUP-RP10-LC68-T01 A tenant whose calls hold its places and wait does not delay a call of another tenant", func(t *testing.T) {
		// starve runs 12 calls of the tenant t1 that hold what they get, and then one call of the tenant t2.
		starve := func(share limit.Places, prefix string, hold int) error {
			rt := e.runtime(func(c *Config) { c.Share = share })
			release, holding := make(chan struct{}), make(chan struct{}, 12)
			var calls sync.WaitGroup
			for i := range 12 {
				calls.Add(1)
				go func() {
					defer calls.Done()
					if _, err := e.runOn(rt, cmd, e.request("t1", u7(t), prefix+strconv.Itoa(i), `{}`),
						fillOf(func(context.Context, *Handle[testProbe]) error { holding <- struct{}{}; <-release; return nil })); err != nil {
						t.Errorf("a call of the busy tenant gave %v", err)
					}
				}()
			}
			defer calls.Wait()
			defer close(release)
			for range hold {
				<-holding
			}
			ctx, cancel := context.WithTimeout(e.ctx, 2*time.Second)
			defer cancel()
			_, err := Run(ctx, rt, cmd, e.request("t2", u7(t), prefix+"quiet", `{}`), noBody,
				func(ctx context.Context, _ struct{}, h *Handle[testProbe]) (r idempotency.Response, err error) {
					return nothing(ctx, h)
				})
			return err
		}
		// Without a share, the calls of t1 hold the 4 connections of the pool and the call of t2 gets none.
		if err := starve(nil, "none", 4); err == nil {
			t.Fatal("the call of the quiet tenant passed with no share, so this test proves nothing of the share")
		}
		if err := starve(limit.NewShare(4, 3), "share", 3); err != nil {
			t.Fatalf("the call of the quiet tenant gave %v beside a tenant that holds its share", err)
		}
	})

	t.Run("ST-SUP-RP10-LC68-T08 A tenant that is alone holds each connection, and a call of the next tenant gets the first one that comes free", func(t *testing.T) {
		rt := e.runtime(func(c *Config) { c.Share = limit.NewShare(4, 3).Lend(0) })
		release, holding := make(chan struct{}), make(chan struct{}, 8)
		var calls sync.WaitGroup
		for i := range 8 {
			calls.Go(func() {
				if _, err := e.runOn(rt, cmd, e.request("t1", u7(t), "alone"+strconv.Itoa(i), `{}`),
					fillOf(func(context.Context, *Handle[testProbe]) error { holding <- struct{}{}; <-release; return nil })); err != nil {
					t.Errorf("a call of the tenant that was alone gave %v", err)
				}
			})
		}
		for range 4 {
			<-holding
		}
		quiet := make(chan error, 1)
		go func() {
			_, err := e.runOn(rt, cmd, e.request("t2", u7(t), "alone-next", `{}`), nothing)
			quiet <- err
		}()
		select {
		case err := <-quiet:
			t.Errorf("the call of the next tenant gave %v while the other one held each connection", err)
		case <-time.After(200 * time.Millisecond):
		}
		// One call ends. Its connection goes to the next tenant, before the calls of the first one that wait longer, and then
		// the first one holds its part.
		release <- struct{}{}
		if err := <-quiet; err != nil {
			t.Errorf("the call of the next tenant gave %v", err)
		}
		if len(holding) != 0 {
			t.Error("the first tenant got a connection over its part")
		}
		close(release)
		calls.Wait()
	})

	t.Run("ST-SUP-RP10-LC68-T02 A panic, a rerun, a refusal and a cancel give the place back", func(t *testing.T) {
		e.seedOrg("t1", "o-share", 1)
		e.seedUser("t1", "u-share", "o-share", false, 0, 1)
		places := &countedPlaces{Places: limit.NewShare(4, 1)}
		rt := e.runtime(func(c *Config) { c.Share = places })
		users := e.command("change-user", func(s *CommandSpec[testProbe]) { s.RetryOnConflict = 1 }, e.users)
		ctx, cancel := context.WithCancel(e.ctx)
		defer cancel()
		conflicts := 0
		for name, c := range map[string]struct {
			taken int64
			fill  func(context.Context, *Handle[testProbe]) error
		}{
			"panic":  {1, func(context.Context, *Handle[testProbe]) error { panic("no") }},
			"error":  {1, func(context.Context, *Handle[testProbe]) error { return errors.New("no") }},
			"cancel": {1, func(ctx context.Context, _ *Handle[testProbe]) error { cancel(); <-ctx.Done(); return ctx.Err() }},
			"rerun": {2, func(ctx context.Context, h *Handle[testProbe]) error {
				if conflicts++; conflicts == 1 {
					return e.conflictOn(ctx, h, "u-share")
				}
				return nil
			}},
		} {
			before := places.taken.Load()
			run := e.ctx
			if name == "cancel" {
				run = ctx
			}
			_, err := Run(run, rt, users, e.request("t1", u7(t), "k-share-"+name, `{}`), noBody,
				func(ctx context.Context, _ struct{}, h *Handle[testProbe]) (idempotency.Response, error) {
					if places.held.Load() != 1 {
						t.Errorf("%s: the attempt runs with %d places", name, places.held.Load())
					}
					return fillOf(c.fill)(ctx, h)
				})
			if (err == nil) != (name == "rerun") {
				t.Errorf("%s gave %v", name, err)
			}
			if taken := places.taken.Load() - before; taken != c.taken || places.held.Load() != 0 {
				t.Errorf("%s took %d places, want %d, and holds %d after its end", name, taken, c.taken, places.held.Load())
			}
		}
	})

	t.Run("ST-SUP-RP10-LC68-T03 A tenant that gets no place is answered 503 unavailable with no rerun", func(t *testing.T) {
		places := &countedPlaces{err: limit.ErrBusy}
		rt := e.runtime(func(c *Config) { c.Share = places })
		again := e.command("reserve-again", func(s *CommandSpec[testProbe]) { s.RetryOnConflict = 3 }, e.reservationE)
		_, err := e.runOn(rt, again, e.request("t1", u7(t), "k-busy", `{}`), nothing)
		if got := OutcomeOf(err); got.Status != http.StatusServiceUnavailable || got.Code != ErrorCodeUnavailable || RPCCode(got.Status) != codes.Unavailable {
			t.Errorf("the busy error gave %+v, want 503 unavailable, and UNAVAILABLE over gRPC", got)
		}
		if places.taken.Load() != 1 || e.keyRows("k-busy") != 0 {
			t.Errorf("the call asked %d times for a place and left %d keys, want one time and no key", places.taken.Load(), e.keyRows("k-busy"))
		}
	})

	t.Run("ST-SUP-RP10-LC68-T04 A worker run takes no place", func(t *testing.T) {
		e.exec(`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o-share', 'new')`)
		places := &countedPlaces{err: limit.ErrBusy}
		rt := e.runtime(func(c *Config) { c.Share = places })
		w := e.worker("sync-share", "sync", nil, e.orders)
		if err := RunWorker(e.ctx, rt, w, tick, mustTenant(t, "t1"), nil, tickFill(func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := updateOrder(ctx, h, e.orders, "o-share", "synced")
			return err
		})); err != nil {
			t.Fatalf("the worker run gave %v beside a busy tenant", err)
		}
		if places.taken.Load() != 0 {
			t.Errorf("the worker run asked %d times for a place, want none", places.taken.Load())
		}
	})
}
