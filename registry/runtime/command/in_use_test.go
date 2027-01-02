package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestDeleteInUse proves the answer of a delete of a row that other rows refer to, which the foreign key of the table
// refuses.
func TestDeleteInUse(t *testing.T) {
	e := newEnv(t)
	referenceEntities(e)
	e.exec(`ALTER TABLE placed_orders ADD CONSTRAINT placed_orders_customer_id_fkey FOREIGN KEY (tenant_id, customer_id) REFERENCES customers (tenant_id, id)`,
		`INSERT INTO customers (tenant_id, id, name, email) VALUES ('t1', 'c1', 'C1', 'c1@example.com'), ('t1', 'c2', 'C2', 'c2@example.com'), ('t1', 'c3', 'C3', 'c3@example.com')`,
		`INSERT INTO placed_orders (tenant_id, id, customer_id, product_id) VALUES ('t1', 'secret-order', 'c1', 'p1')`)
	var allowed []string
	for _, id := range []string{"c1", "c2", "c3"} {
		allowed = append(allowed, relation(t, "user:u-7", "view", "t1", "customer", id), relation(t, "user:u-7", "remove", "t1", "customer", id))
	}
	allowed = append(allowed, relation(t, "user:u-7", "remove", "t1", "service", "orders"))
	e.decision.setRelations(allowed...)
	runs := 0
	cmd := e.command("remove-customer", func(s *CommandSpec[testProbe]) {
		s.Permission, s.Resource, s.RetryOnConflict = "remove", &Resource{Type: "service", Service: "orders"}, 2
	}, e.customerE)
	// remove deletes the Customer id; drop is a fill that goes on as if the delete worked.
	remove := func(key, id string, drop bool) error {
		_, err := e.run(cmd, e.request("t1", u7(t), key, `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
			runs++
			from, err := repo(t, h, e.customerE).GetForDelete(ctx, id)
			if err != nil {
				return err
			}
			if err := repo(t, h, e.customerE).Delete(ctx, from); err != nil && !drop {
				return err
			}
			return nil
		}))
		return err
	}
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		o := OutcomeOf(err)
		if o.Status != http.StatusConflict || o.Code != "reference.in_use" || o.Audit != "failed" || o.Field != "" || errors.Is(err, ErrInternal) || errors.Is(err, ErrConflict) {
			t.Fatalf("%s gave %v (%+v), want 409 reference.in_use", what, err, o)
		}
		if st := status.Convert(o.RPCStatus()); st.Code() != codes.FailedPrecondition || st.Message() != "reference.in_use" || len(st.Details()) != 0 {
			t.Fatalf("the gRPC status of %s is %v, want FailedPrecondition reference.in_use", what, st)
		}
		for _, text := range []string{"placed", "Order", "order", "fkey"} {
			if strings.Contains(err.Error(), text) {
				t.Fatalf("the error of %s names the row or the entity that refers to the row: %q", what, err)
			}
		}
	}

	t.Run("ST-SUP-RP10-LC69-T01 A delete of a row that another row refers to is 409 reference.in_use, runs once and changes nothing", func(t *testing.T) {
		tuples, events := len(e.tuples()), e.auditRows("t1", "remove-customer")
		for _, drop := range []bool{false, true} {
			key := "k-lc69-a"
			if drop {
				key = "k-lc69-b"
			}
			runs = 0
			refused(t, "the delete", remove(key, "c1", drop))
			if runs != 1 {
				t.Fatalf("the fill ran %d times, want once: a rerun gives the same answer", runs)
			}
			if e.count(`SELECT count(*) FROM customers WHERE id = 'c1' AND version = 1`) != 1 || len(e.tuples()) != tuples ||
				e.auditRows("t1", "remove-customer") != events || e.keyRows(key) != 0 {
				t.Fatal("the refused delete left a change, a tuple, an audit row or a key row")
			}
		}
		// The same request works once no row refers to the row, since the refusal left no key.
		e.exec(`DELETE FROM placed_orders WHERE id = 'secret-order'`)
		if err := remove("k-lc69-a", "c1", false); err != nil || e.count(`SELECT count(*) FROM customers WHERE id = 'c1'`) != 0 {
			t.Fatalf("the delete with no row that refers to it gave %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC69-T02 A delete that waits for a transaction that adds a row under the row gets the same answer", func(t *testing.T) {
		tx, err := e.admin.BeginTx(e.ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(e.ctx, `INSERT INTO placed_orders (tenant_id, id, customer_id, product_id) VALUES ('t1', 'late', 'c2', 'p1')`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- remove("k-lc69-c", "c2", false) }()
		e.waitLockWaits(1)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			refused(t, "the delete at the same moment", err)
		case <-time.After(20 * time.Second):
			t.Fatal("the delete did not end")
		}
		if e.count(`SELECT count(*) FROM customers WHERE id = 'c2'`) != 1 || e.count(`SELECT count(*) FROM placed_orders WHERE id = 'late'`) != 1 {
			t.Fatal("the refused delete changed a row")
		}
	})

	t.Run("ST-SUP-RP10-LC69-T04 A DeleteAll and a DeleteSome with one row that another row refers to give the same answer and change nothing", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		for _, id := range []string{"p0", "p1", "p2"} {
			f.add(id)
		}
		f.exec(`CREATE TABLE frames (tenant_id text NOT NULL, picture_id text NOT NULL, FOREIGN KEY (tenant_id, picture_id) REFERENCES pictures (tenant_id, id))`,
			`INSERT INTO frames (tenant_id, picture_id) VALUES ('t1', 'p1')`)
		remove := func(some int, drop bool) error {
			return f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) (err error) {
				if some > 0 {
					_, _, err = r.DeleteSome(ctx, f.ofOrder.With("o1"), some, nil)
				} else {
					_, err = r.DeleteAll(ctx, f.ofOrder.With("o1"), nil)
				}
				if drop {
					return nil
				}
				return err
			})
		}
		stored, tuples, events := f.stored(), len(f.tuples()), f.count(`SELECT count(*) FROM stego.audit_event`)
		for _, some := range []int{0, 2} {
			for _, drop := range []bool{false, true} {
				refused(t, fmt.Sprintf("a delete of the list with the part %d", some), remove(some, drop))
			}
		}
		if n := f.count(`SELECT count(*) FROM pictures`); n != 3 || f.stored() != stored || len(f.tuples()) != tuples || f.count(`SELECT count(*) FROM stego.audit_event`) != events {
			t.Fatalf("the refused deletes left %d rows, %v in the store, %d tuples", n, f.stored(), len(f.tuples()))
		}
		f.exec(`DELETE FROM frames`)
		if err := remove(0, false); err != nil || f.count(`SELECT count(*) FROM pictures`) != 0 {
			t.Fatalf("the delete with no row that refers to one gave %v", err)
		}
	})

	t.Run("ST-SUP-RC35-OC06-T12 A worker's delete of a row that another row refers to keeps its cause class data", func(t *testing.T) {
		if err := remove("k-lc69-d", "c2", false); causeOf(err) != "data" {
			t.Fatalf("the cause class of the refused delete is %s, want data", causeOf(err))
		}
	})
}
