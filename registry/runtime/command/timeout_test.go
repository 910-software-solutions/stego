package command

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

func TestStatementTimeout(t *testing.T) {
	t.Run("ST-SUP-RP10-LC43-T09 A command statement that the database ends at its statement timeout while the caller waits is 503 unavailable and Unavailable over gRPC, and a caller that went away keeps the conflict", func(t *testing.T) {
		e := newEnv(t)
		e.exec(`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o-a', 'new')`)
		cmd := e.command("hold-order", nil, e.orders)
		// Session A holds the row, so the read for update of the fill waits; the statement timeout of the fill, 50 ms,
		// ends the wait before the lock timeout of the call.
		a := e.session()
		a.exec(`SELECT 1 FROM orders WHERE tenant_id = 't1' AND id = 'o-a' FOR UPDATE`)
		fill := func(ctx context.Context, h *Handle[testProbe]) error {
			if _, err := h.st.tx.ExecContext(ctx, "SET LOCAL statement_timeout = '50ms'"); err != nil {
				return err
			}
			_, err := repo(t, h, e.orders).GetForUpdate(ctx, "o-a")
			return err
		}
		_, err := e.run(cmd, e.request("t1", u7(t), "k-lc43-t09", `{}`), fillOf(fill))
		o := OutcomeOf(err)
		if !errors.Is(err, ErrUnavailable) || o.Status != http.StatusServiceUnavailable || o.Code != ErrorCodeUnavailable ||
			RPCCode(o.Status) != codes.Unavailable {
			t.Fatalf("the statement timeout gave %v and the outcome %+v, want ErrUnavailable and 503 unavailable", err, o)
		}
		// A caller that goes away during the wait ends the statement with its own cancel: a conflict, as before.
		ctx, cancel := context.WithTimeout(e.ctx, 30*time.Millisecond)
		defer cancel()
		_, err = Run(ctx, e.rt, cmd, e.request("t1", u7(t), "k-lc43-t09-gone", `{}`), noBody,
			func(ctx context.Context, _ struct{}, h *Handle[testProbe]) (idempotency.Response, error) {
				_, err := repo(t, h, e.orders).GetForUpdate(ctx, "o-a")
				return idempotency.Response{}, err
			})
		if !errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
			t.Fatalf("a caller that went away gave %v, want the conflict", err)
		}
		a.commit()
		// The 57014 of a statement counts only while the context of the call is live.
		timedOut := unavailableState{"57014", "canceling statement due to statement timeout"}
		gone, end := context.WithCancel(context.Background())
		end()
		if !statementUnavailable(context.Background(), timedOut) || statementUnavailable(gone, timedOut) ||
			statementUnavailable(context.Background(), unavailableState{"57P04", "x"}) {
			t.Fatal("statementUnavailable does not count 57014 with a live context only")
		}
	})
}
