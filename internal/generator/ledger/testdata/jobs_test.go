package ledger

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/lease"
	rtledger "github.com/910-software-solutions/stego/registry/runtime/ledger"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// jobs returns the emitted jobs of acme under a controller lease that this replica holds.
func (f *fixture) jobs(period time.Duration) *rtledger.Jobs {
	f.t.Helper()
	client, err := lease.New(f.runtime, leaseName, "replica-1", lease.Settings{TTL: time.Minute, Renew: 30 * time.Second})
	if err != nil {
		f.t.Fatal(err)
	}
	held, err := client.Acquire(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	t := f.tn()
	j, err := Jobs(func() *lease.Held { return held }, func(context.Context) ([]tenant.Tenant, error) { return []tenant.Tenant{t}, nil }, f.runtime, period)
	if err != nil {
		f.t.Fatal(err)
	}
	return j
}

// readyQueue is a controller queue that runs and is ready.
type readyQueue struct{}

func (readyQueue) QueueReady() bool { return true }

func names(components []modes.Component) []string {
	var out []string
	for _, c := range components {
		out = append(out, c.Name)
	}
	return out
}

func TestJobs(t *testing.T) {
	t.Run("ST-SUP-RC31-OC12-T01 The snapshot and ledger_check jobs register in controller mode", func(t *testing.T) {
		f := newFixture(t)
		j := f.jobs(100 * time.Millisecond)
		var ran atomic.Int32
		idle := func(ctx context.Context) error { ran.Add(1); <-ctx.Done(); return ctx.Err() }
		r := modes.NewRegistry()
		if err := r.Register(modes.API, modes.Component{Name: "http", Run: idle}); err != nil {
			t.Fatal(err)
		}
		if err := r.Register(modes.Worker, modes.Component{Name: "outbox", Run: idle}); err != nil {
			t.Fatal(err)
		}
		if err := Register(r, []modes.Component{{Name: "controller-queue", Run: idle}}, j, nil); err != nil {
			t.Fatal(err)
		}
		jobNames := []string{rtledger.SnapshotJob, rtledger.CheckJob, rtledger.SweepJob}
		for _, c := range []struct {
			mode modes.Mode
			want []string
		}{
			{modes.API, []string{"http"}},
			{modes.Worker, []string{"outbox"}},
			{modes.Controller, append([]string{"controller-queue"}, jobNames...)},
		} {
			if got := names(r.Components(modes.Selection{c.mode})); !slices.Equal(got, c.want) {
				t.Fatalf("the components of the mode %s are %v, want %v", c.mode, got, c.want)
			}
		}
		// The controller mode runs the jobs: after four entries on each account of a transfer the snapshot job
		// writes a snapshot (snapshot every 3), and the check passes.
		for i, key := range []string{"k1", "k2"} {
			f.mustWallet(func(w Port) (rtledgerTransfer, error) {
				return w.Post(f.ctx, posting(key, dr("st", eur(int64(5+i))), dr("st", eur(1)), cr("cw", eur(int64(6+i)))))
			})
		}
		for _, mode := range []modes.Mode{modes.API, modes.Worker} {
			ctx, cancel := context.WithTimeout(f.ctx, 500*time.Millisecond)
			running, err := r.Start(ctx, modes.Selection{mode})
			if err != nil {
				t.Fatal(err)
			}
			_ = running.Wait()
			cancel()
			if n := f.count("balance_snapshots"); n != 0 {
				t.Fatalf("the mode %s wrote %d snapshots, want none: it runs no ledger job", mode, n)
			}
		}
		ctx, cancel := context.WithCancel(f.ctx)
		running, err := r.Start(ctx, modes.Selection{modes.Controller})
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for f.count("balance_snapshots") == 0 {
			if time.Now().After(deadline) {
				cancel()
				t.Fatal("the controller mode wrote no snapshot in 60s")
			}
			time.Sleep(100 * time.Millisecond)
		}
		// The check of the controller passes on the sound ledger.
		for {
			ok, reason := j.Health()
			if ok {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("the health of the controller is %q, want healthy", reason)
			}
			time.Sleep(100 * time.Millisecond)
		}
		cancel()
		_ = running.Wait()
	})

	t.Run("ST-SUP-RC31-OC12-T02 A failed ledger_check makes the service report unhealthy", func(t *testing.T) {
		f := newFixture(t)
		j := f.jobs(0)
		readiness := modes.NewReadiness(f.runtime)
		readiness.WatchQueue(readyQueue{})
		WatchHealth(readiness, j)
		probe := func() (int, string) {
			rec := httptest.NewRecorder()
			readiness.Handler(modes.Selection{modes.Controller}).ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
			return rec.Code, rec.Body.String()
		}
		tr := f.post("k1", 10)
		if err := j.Check(f.ctx); err != nil {
			t.Fatalf("ledger_check of a sound ledger: %v", err)
		}
		if status, body := probe(); status != http.StatusOK {
			t.Fatalf("the readiness after a passed check: %d %s, want 200", status, body)
		}
		f.inTx(f.owner, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(f.ctx, "ALTER TABLE stego.entries DISABLE TRIGGER entries_balance"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(f.ctx, `INSERT INTO stego.entries (tenant_id, ledger_id, transfer_id, seq, account_id, side, amount, currency, pending, effective_at, posted_at)
 SELECT tenant_id, ledger_id, id, 9, 'cw', 'credit', 4, currency, false, effective_at, posted_at FROM stego.transfers WHERE id = $1::uuid`, tr.ID); err != nil {
				return err
			}
			_, err := tx.ExecContext(f.ctx, "ALTER TABLE stego.entries ENABLE TRIGGER entries_balance")
			return err
		})
		deadline := time.Now().Add(60 * time.Second)
		for j.Check(f.ctx) == nil {
			// Check reads below the oldest running transaction of the server; another test's transaction can hold it
			// back for a moment.
			if time.Now().After(deadline) {
				t.Fatal("ledger_check passed for 60s with an unbalanced entry")
			}
			time.Sleep(100 * time.Millisecond)
		}
		status, body := probe()
		if status != http.StatusServiceUnavailable || !strings.Contains(body, rtledger.CheckJob+" failed") || !strings.Contains(body, "wallet") {
			t.Fatalf("the readiness after a failed check: %d %s, want 503 with a reason that names ledger_check and the ledger wallet", status, body)
		}
	})
}
