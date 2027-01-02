package auditoutbox

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The proof of ST-STD-TXN-R06 (the audit table is append-only and copied out) on one database of the local
// PostgreSQL server, with the audit runtime's DDL and the outbox runtime's queue: each part of the rule in one test.

// tablePrivileges are the privileges of PostgreSQL on a table, as has_table_privilege names them.
var tablePrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

// runtimeRoleOf gives the name of the runtime role of the env: the role of its runtime connections.
func (e *env) runtimeRoleOf(t *testing.T) string {
	t.Helper()
	var role string
	if err := e.runtime.QueryRowContext(context.Background(), "SELECT current_user").Scan(&role); err != nil {
		t.Fatal(err)
	}
	return role
}

// auditRelations gives the audit table and each of its partitions.
func (e *env) auditRelations(t *testing.T) []string {
	t.Helper()
	rows, err := e.admin.QueryContext(context.Background(), `SELECT $1::text UNION ALL
SELECT c.oid::regclass::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = $1::regclass`, audit.RecordSchema+"."+audit.EventsTable)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

// refusedBy reports whether err is the refusal of PostgreSQL with the code; with text, the message must hold it.
func refusedBy(err error, code, text string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code && strings.Contains(pgErr.Message, text)
}

func TestAuditStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R06-T03 The audit table takes only SELECT and INSERT, refuses every change, and each row goes to the sink keyed by its event ID", func(t *testing.T) {
		e := newEnv(t)
		ctx := context.Background()
		runtimeRole := e.runtimeRoleOf(t)
		relations, table := e.auditRelations(t), audit.RecordSchema+"."+audit.EventsTable
		if len(relations) < 2 {
			t.Fatalf("the audit table has the relations %v, want the table and at least one partition", relations)
		}

		// Part 1: the runtime role holds SELECT and INSERT only, on the table and on each partition.
		for _, relation := range relations {
			for _, privilege := range tablePrivileges {
				var held bool
				if err := e.admin.QueryRowContext(ctx, "SELECT has_table_privilege($1, $2::regclass, $3)", runtimeRole, relation, privilege).Scan(&held); err != nil {
					t.Fatal(err)
				}
				if want := privilege == "SELECT" || privilege == "INSERT"; relation == table && held != want {
					t.Errorf("the runtime role holds %s on %s: %t, want %t", privilege, relation, held, want)
				} else if relation != table && held && privilege != "SELECT" && privilege != "INSERT" {
					t.Errorf("the runtime role holds %s on the partition %s, want SELECT and INSERT at most", privilege, relation)
				}
			}
			var columnWrite bool
			if err := e.admin.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = $2::regclass
  AND a.attnum > 0 AND NOT a.attisdropped AND has_column_privilege($1, $2::regclass, a.attnum, 'UPDATE'))`, runtimeRole, relation).Scan(&columnWrite); err != nil {
				t.Fatal(err)
			}
			if columnWrite {
				t.Errorf("the runtime role may UPDATE a column of %s, want no column UPDATE", relation)
			}
		}

		// Part 3, with the row that parts 1 and 2 then act on: Record writes the audit row and its outbox message
		// for the audit sink in the caller's transaction, keyed by the event ID; a rollback leaves neither.
		queue, err := outbox.New(e.runtime, outbox.Options{PayloadLimits: PayloadLimits()})
		if err != nil {
			t.Fatal(err)
		}
		adapter, err := NewQueue(queue)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := audit.NewWriter(adapter, nil)
		if err != nil {
			t.Fatal(err)
		}
		t1 := mustTenant(t, "t1")
		record := func(requestID string, outcome audit.Outcome) (*sql.Tx, audit.Event) {
			tx, err := tenant.Begin(ctx, e.runtime, t1, nil)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := writer.Record(ctx, tx, t1, []audit.Event{{TenantID: "t1", ActorID: "user:u-7",
				ActorKind: audit.ActorUser, Action: "update", ResourceType: "order", ResourceID: "o1",
				Outcome: outcome, RequestID: requestID, Service: "orders"}})
			if err != nil {
				t.Fatal(err)
			}
			return tx, stored[0]
		}
		tx, _ := record("r-rolled-back", audit.OutcomeOK)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, "SELECT count(*) FROM stego_outbox.messages") + e.count(t, "SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable); n != 0 {
			t.Fatalf("a rolled back Record left %d audit and outbox rows, want none", n)
		}
		var events []audit.Event
		for _, c := range []struct {
			request string
			outcome audit.Outcome
		}{{"r-ok", audit.OutcomeOK}, {"r-denied", audit.OutcomeDenied}} {
			tx, stored := record(c.request, c.outcome)
			if err := tenant.Commit(ctx, tx, t1); err != nil {
				t.Fatal(err)
			}
			events = append(events, stored)
		}
		for _, stored := range events {
			var key, destination, tenantID, xminRow, xminEvent string
			var idempotent bool
			if err := e.admin.QueryRowContext(ctx, `SELECT id::text, destination, tenant_id, idempotent, xmin::text
FROM stego_outbox.messages WHERE id = $1::uuid`, stored.ID.String()).Scan(&key, &destination, &tenantID, &idempotent, &xminRow); err != nil {
				t.Fatalf("no outbox message keyed by the audit event ID %s: %v", stored.ID, err)
			}
			if err := e.admin.QueryRowContext(ctx, "SELECT xmin::text FROM "+audit.RecordSchema+"."+audit.EventsTable+" WHERE id = $1", stored.ID.String()).Scan(&xminEvent); err != nil {
				t.Fatal(err)
			}
			if destination != audit.SinkDestination || tenantID != "t1" || !idempotent {
				t.Errorf("the outbox message of %s goes to %q for %q, idempotent %t; want the audit sink for t1, idempotent", stored.ID, destination, tenantID, idempotent)
			}
			if xminRow != xminEvent {
				t.Errorf("the outbox message of %s was written in transaction %s and its audit row in %s, want one", stored.ID, xminRow, xminEvent)
			}
		}
		if n := e.count(t, "SELECT count(*) FROM stego_outbox.messages WHERE destination = '"+audit.SinkDestination+"'"); n != len(events) {
			t.Fatalf("%d audit sink messages, want one for each of the %d audit rows", n, len(events))
		}

		// Part 1, by its effect: the runtime role may read and add rows, and every change is refused.
		var seen int
		if err := tenantTx(ctx, e.runtime, t1, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, "SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable).Scan(&seen)
		}); err != nil || seen != len(events) {
			t.Fatalf("the runtime role reads %d audit rows (%v), want %d: SELECT serves the entity history query", seen, err, len(events))
		}
		changes := []string{
			"UPDATE " + audit.RecordSchema + "." + audit.EventsTable + " SET action = 'edited'",
			"DELETE FROM " + audit.RecordSchema + "." + audit.EventsTable,
			"TRUNCATE " + audit.RecordSchema + "." + audit.EventsTable,
		}
		for _, change := range changes {
			err := tenantTx(ctx, e.runtime, t1, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, change); return err })
			if !refusedBy(err, "42501", "") {
				t.Errorf("the runtime role ran %q: %v, want a refusal for want of the privilege", change, err)
			}
		}

		// Part 2: the trigger refuses UPDATE, DELETE and TRUNCATE also for a role that holds every privilege, on
		// the table and on each partition, and the rows stay as they were.
		before := e.count(t, "SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable+" WHERE action = 'update'")
		for _, relation := range relations {
			for _, op := range []string{"UPDATE", "DELETE", "TRUNCATE"} {
				statement := map[string]string{
					"UPDATE":   "UPDATE " + relation + " SET action = 'edited'",
					"DELETE":   "DELETE FROM " + relation,
					"TRUNCATE": "TRUNCATE " + relation,
				}[op]
				if _, err := e.admin.ExecContext(ctx, statement); !refusedBy(err, "42501", "the audit table rejects "+op) {
					t.Errorf("the owner ran %q: %v, want the refusal of the trigger", statement, err)
				}
			}
		}
		if after := e.count(t, "SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable+" WHERE action = 'update'"); after != before || before != len(events) {
			t.Fatalf("the audit table holds %d rows after the refused changes, want the %d rows as they were", after, before)
		}

		// Part 3, at the sink: the destination delivers each message through the Sink port, and a second delivery of
		// the same event ID is a success that adds nothing, so the sink is idempotent.
		sink := &recordingSink{}
		auditDestination, err := audit.NewDestination(sink)
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewSink(auditDestination)
		if err != nil {
			t.Fatal(err)
		}
		workerQueue, err := outbox.New(e.workerDB, outbox.Options{})
		if err != nil {
			t.Fatal(err)
		}
		config := outbox.DefaultWorkerConfig()
		config.PollInterval = 20 * time.Millisecond
		worker, err := outbox.NewWorker(workerQueue, config)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.Register(s.Destination()); err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- worker.Run(runCtx) }()
		deadline := time.Now().Add(10 * time.Second)
		for e.count(t, "SELECT count(*) FROM stego_outbox.messages WHERE state = 'done'") < len(events) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("the worker ended with %v", err)
		}
		got := sink.got()
		if len(got) != len(events) {
			t.Fatalf("the sink got %d events, want %d", len(got), len(events))
		}
		// Each message is keyed by its own event ID and the worker claims across keys in parallel, so the order
		// at the sink is not defined: the rule asks for each event once, so compare the IDs as a set.
		delivered := map[audit.UUID]int{}
		for _, event := range got {
			delivered[event.ID]++
		}
		for _, stored := range events {
			if n := delivered[stored.ID]; n != 1 {
				t.Errorf("the sink got the event %s %d times, want once", stored.ID, n)
			}
			delete(delivered, stored.ID)
		}
		for id, n := range delivered {
			t.Errorf("the sink got the event %s %d times, which the audit table does not hold", id, n)
		}
		if err := s.Deliver(ctx, nil, outbox.Delivery{Tenant: t1, Message: outbox.Message{Payload: sinkPayload(t, got[0])}}); err != nil {
			t.Fatalf("a second delivery of the event %s gave %v, want a success", got[0].ID, err)
		}
		if len(sink.got()) != len(events) {
			t.Fatalf("a second delivery of one event ID added a row at the sink: %d events, want %d", len(sink.got()), len(events))
		}
	})
}

// tenantTx runs fn in a transaction of the tenant on db and commits it, or rolls it back when fn fails.
func tenantTx(ctx context.Context, db *sql.DB, tn tenant.Tenant, fn func(tx *sql.Tx) error) error {
	tx, err := tenant.Begin(ctx, db, tn, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tenant.Commit(ctx, tx, tn)
}
