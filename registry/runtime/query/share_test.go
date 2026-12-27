package query

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

// busyPlaces refuses each call.
type busyPlaces struct{}

func (busyPlaces) Take(context.Context, string) (func(), error) { return nil, limit.ErrBusy }

func TestShare(t *testing.T) {
	t.Run("ST-SUP-RP11-LC29-T01 A tenant whose lists and streams hold its places and wait does not delay a list of another tenant", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total, authz_token) VALUES ('t1', 'o-1', 1, 'r1'), ('t2', 'o-1', 1, 'r1')")
		e.db.SetMaxOpenConns(4)
		orders := orderEntity(t, false)
		q := mustListQuery(t, "list-orders", orders, "list_orders")
		runtime := func(share limit.Places) *Runtime {
			az, err := authz.New(authz.Config{Provider: &fakeDecision{decide: allowAll}, DB: e.db, Schema: "authz", Outbox: e.queue})
			if err != nil {
				t.Fatal(err)
			}
			rt, err := New(Config{DB: e.db, AuditDB: e.auditDB, Audit: e.writer, AuditSettings: audit.Settings{Level: audit.LevelChange},
				Authz: az, Service: "shop", Share: share})
			if err != nil {
				t.Fatal(err)
			}
			return rt
		}
		list := func(ctx context.Context, rt *Runtime, tenant string, hold func()) error {
			_, err := Run(ctx, rt, q, bound(t, tenant, "user:u-7", "list-orders"), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (int, error) {
					repo, err := Repo(h, orders)
					if err != nil {
						return 0, err
					}
					page, err := repo.List(ctx, ListRequest{})
					hold()
					return len(page.Items), err
				})
			return err
		}
		stream := func(ctx context.Context, rt *Runtime, tenant string, hold func()) error {
			_, err := RunStream(ctx, rt, q, bound(t, tenant, "user:u-7", "list-orders"), struct{}{}, orders, func(Order) error { return nil },
				func(context.Context, struct{}, *Stream[Order, noProbe]) error { hold(); return nil })
			return err
		}
		starve := func(share limit.Places, holds int) error {
			rt := runtime(share)
			release, holding := make(chan struct{}), make(chan struct{}, 12)
			hold := func() { holding <- struct{}{}; <-release }
			var calls sync.WaitGroup
			for i := range 12 {
				calls.Add(1)
				go func() {
					defer calls.Done()
					run := list
					if i%2 == 1 {
						run = stream
					}
					if err := run(context.Background(), rt, "t1", hold); err != nil {
						t.Errorf("a call of the busy tenant gave %v", err)
					}
				}()
			}
			defer calls.Wait()
			defer close(release)
			for range holds {
				<-holding
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return errors.Join(list(ctx, rt, "t2", func() {}), stream(ctx, rt, "t2", func() {}))
		}
		if err := starve(nil, 4); err == nil {
			t.Fatal("the list of the quiet tenant passed with no share, so this test proves nothing of the share")
		}
		if err := starve(limit.NewShare(4, 3), 3); err != nil {
			t.Fatalf("the list of the quiet tenant gave %v beside a tenant that holds its share", err)
		}
		// A call that gets no place is answered 503 unavailable, and its fill does not run.
		err := list(context.Background(), runtime(busyPlaces{}), "t1", func() { t.Error("the fill ran with no place") })
		if status, code := answerOf(context.Background(), err, nil); status != http.StatusServiceUnavailable || code != ErrorCodeUnavailable {
			t.Errorf("a busy tenant gave %d %q of %v, want 503 unavailable", status, code, err)
		}
	})
}
