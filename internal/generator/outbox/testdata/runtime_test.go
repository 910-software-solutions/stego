package outbox

// The tests of the outbox wiring on the runtime (ST-SUP-RC18-OC30). They run in the generated package of a service
// with the audit-log and idempotency components, against the PostgreSQL server that STEGO_TEST_POSTGRES_DSN names,
// a superuser URL (ST-STD-LOCAL). Each test makes a database of its own, owned by an owner role that is a member of
// the relay role, applies the emitted migrations there as the owner, and drops the database at the end.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	stegoidempotency "github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"example.com/orders/internal/auditlog"
	"example.com/orders/internal/eventsoutbox"
)

const rolePassword = "stego-outbox-test"

// env is one database with the roles of the service: owner, runtime and worker.
type env struct {
	t                       *testing.T
	ctx                     context.Context
	cfg                     *pgx.ConnConfig
	name                    string
	runtimeRole, workerRole string
	purgeRole, relayRole    string
	owner, runtime, worker  *sql.DB
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("STEGO_REQUIRE_POSTGRES") == "1" {
			t.Fatal("the PostgreSQL tests need STEGO_TEST_POSTGRES_DSN")
		}
		t.Skip("set STEGO_TEST_POSTGRES_DSN to run the PostgreSQL tests")
	}
	ctx := context.Background()
	base, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*base)
	t.Cleanup(func() { admin.Close() })
	var suffix [5]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	tag := hex.EncodeToString(suffix[:])
	e := &env{t: t, ctx: ctx, cfg: base, name: "outbox_" + tag,
		runtimeRole: "ob_runtime_" + tag, workerRole: "ob_worker_" + tag}
	ownerRole := "ob_owner_" + tag
	exec := func(statement string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	for _, role := range []string{ownerRole, e.runtimeRole, e.workerRole} {
		exec(fmt.Sprintf("CREATE ROLE %s LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT PASSWORD '%s'", role, rolePassword))
		t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+role) })
	}
	// The outbox relay role is one role of this service; the owner makes the relay functions as it with SET ROLE, as
	// the tenancy role migration allows (SET TRUE, INHERIT FALSE; ST-SUP-RP01-LC19).
	e.relayRole = "ob_" + tag + outbox.RelaySuffix
	exec("CREATE ROLE " + e.relayRole + " NOLOGIN NOINHERIT")
	exec("GRANT " + e.relayRole + " TO " + ownerRole + " WITH SET TRUE, INHERIT FALSE")
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+e.relayRole) })
	// The idempotency purge role is one role of this service; the owner makes the purge function as it with SET
	// ROLE, as the tenancy role migration allows (SET TRUE, INHERIT FALSE; ST-SUP-RP07-LC11).
	e.purgeRole = "ob_" + tag + "_idempotency_purge"
	exec("CREATE ROLE " + e.purgeRole + " NOLOGIN NOINHERIT")
	exec("GRANT " + e.purgeRole + " TO " + ownerRole + " WITH SET TRUE, INHERIT FALSE")
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+e.purgeRole) })
	exec("CREATE DATABASE " + e.name + " OWNER " + ownerRole)
	// The drop gets 30 seconds, and a drop that fails is logged: the cleanup alone never fails the test.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+e.name+" WITH (FORCE)"); err != nil {
			t.Logf("pgtest: cleanup failed: drop the database %s: %v", e.name, err)
		}
	})
	e.owner = e.open(ownerRole, rolePassword)
	e.runtime = e.open(e.runtimeRole, rolePassword)
	e.worker = e.open(e.workerRole, rolePassword)
	return e
}

func (e *env) open(role, password string) *sql.DB {
	cfg := e.cfg.Copy()
	cfg.Database, cfg.User, cfg.Password = e.name, role, password
	cfg.RuntimeParams = map[string]string{"TimeZone": "UTC"}
	db := stdlib.OpenDB(*cfg)
	e.t.Cleanup(func() { db.Close() })
	return db
}

// migrate applies the emitted outbox migration as the owner, in one transaction.
func (e *env) migrate() error {
	text, err := Migration(e.relayRole, e.runtimeRole, e.workerRole)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.owner.ExecContext(e.ctx, text)
	return err
}

// migrateAll applies every emitted migration of the service as the owner, each once: the key table of the
// idempotency component, the audit tables and their partitions, and the outbox queue.
func (e *env) migrateAll() {
	e.t.Helper()
	auditText, err := auditlog.Migration(e.runtimeRole)
	if err != nil {
		e.t.Fatal(err)
	}
	// The key table is the runtime's Migration, as the migration job applies it (01a27760-0cb1).
	keysText, err := stegoidempotency.Migration(stegoidempotency.KeySchema, e.purgeRole, e.runtimeRole)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, step := range []struct{ name, text string }{{"runtime schema", "CREATE SCHEMA stego; GRANT USAGE ON SCHEMA stego TO " + e.runtimeRole}, {"idempotency", keysText}, {"audit-log", auditText}} {
		if _, err := e.owner.ExecContext(e.ctx, step.text); err != nil {
			e.t.Fatalf("the %s migration: %v", step.name, err)
		}
	}
	if err := e.migrate(); err != nil {
		e.t.Fatalf("the outbox migration: %v", err)
	}
	for more := true; more; {
		if err := e.owner.QueryRowContext(e.ctx, "SELECT bool_or(step_left) FROM "+audit.RecordSchema+"."+audit.MaintainFunction+"()").Scan(&more); err != nil {
			e.t.Fatalf("audit_maintain: %v", err)
		}
	}
}

// value reads one value of the statement as the owner.
func (e *env) value(statement string, args ...any) string {
	e.t.Helper()
	var v sql.NullString
	if err := e.owner.QueryRowContext(e.ctx, statement, args...).Scan(&v); err != nil {
		e.t.Fatalf("%s: %v", statement, err)
	}
	return v.String
}

// messages counts the messages of every tenant in the runtime queue table that match where. The owner does not
// inherit the outbox relay role, so it reads no message as itself; it takes the role with SET ROLE, as the
// migration does.
func (e *env) messages(where string) string {
	e.t.Helper()
	tx, err := e.owner.BeginTx(e.ctx, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(e.ctx, "SET LOCAL ROLE "+e.relayRole); err != nil {
		e.t.Fatal(err)
	}
	var n string
	if err := tx.QueryRowContext(e.ctx, "SELECT count(*) FROM stego_outbox.messages WHERE "+where).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// tn returns the tenant of the ID, as the tenant runtime builds it from a column that a statement read.
func (e *env) tn(id string) tenant.Tenant {
	e.t.Helper()
	rows, err := e.owner.QueryContext(e.ctx, "SELECT $1::text", id)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		e.t.Fatal("no row")
	}
	t, err := tenant.ScanRows(rows)
	if err != nil {
		e.t.Fatal(err)
	}
	return t
}

// formerMigration is the migration of the former outbox component, which the generator test copies here.
func formerMigration(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile("testdata/former.sql")
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// runtimeColumns are columns of the runtime queue table that the former table does not have.
var runtimeColumns = []string{"tenant_id", "state", "conflicts", "outgoing_key", "parked_from", "must_land", "idempotent", "private"}

// queueShape fails the test unless stego_outbox.messages is the runtime queue table, with its policies and its
// relay functions.
func (e *env) queueShape(t *testing.T) {
	t.Helper()
	for _, column := range runtimeColumns {
		if e.value(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'stego_outbox'
			AND table_name = 'messages' AND column_name = $1`, column) != "1" {
			t.Fatalf("stego_outbox.messages has no column %s of the runtime queue table", column)
		}
	}
	if got := e.value(`SELECT string_agg(policyname, ',' ORDER BY policyname) FROM pg_policies
		WHERE schemaname = 'stego_outbox' AND tablename = 'messages'`); got != "messages_relay_delete,messages_relay_select,messages_relay_update,messages_tenant" {
		t.Fatalf("the policies of stego_outbox.messages are %s, want the tenant policy and the three relay policies", got)
	}
	if got := e.value(`SELECT string_agg(p.proname, ',' ORDER BY p.proname) FROM pg_proc p
		JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_roles r ON r.oid = p.proowner
		WHERE n.nspname = 'stego_outbox' AND r.rolname = $1 AND p.prosecdef`, e.relayRole); got != "backlog,blocked,claim,claim_ahead,claim_destination,empty_private,expire_leases,failed,free_successors,move,move,oldest,purge_done,purge_parked,release,resolve" {
		t.Fatalf("the relay functions of stego_outbox are %s, want the fifteen functions of the runtime migration (two overloads of move)", got)
	}
}

func TestMigrations(t *testing.T) {
	t.Run("ST-SUP-RC18-OC30-T01 One migration creates the queue table", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		e.queueShape(t)
		if got := e.value(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'stego_outbox' AND c.relkind = 'r'`); got != "2" {
			t.Fatalf("the schema stego_outbox holds %s tables, want only the queue table and the record of the destinations", got)
		}
		if _, err := Migration("same"+outbox.RelaySuffix, "same_role", "same_role"); err == nil {
			t.Fatal("the emitted migration took one role as the runtime role and the worker role")
		}
	})
	t.Run("ST-SUP-RC18-OC30-T02 An upgraded database gets the runtime queue table and keeps the former messages", func(t *testing.T) {
		e := newEnv(t)
		if _, err := e.owner.ExecContext(e.ctx, formerMigration(t)); err != nil {
			t.Fatalf("the former outbox migration: %v", err)
		}
		if _, err := e.owner.ExecContext(e.ctx, `INSERT INTO stego_outbox.messages (id, destination, resource_key, kind, payload)
			VALUES (gen_random_uuid(), 'kafka', 'user:1', 'user.created', '{"id":1}')`); err != nil {
			t.Fatal(err)
		}
		err := e.migrate()
		if err == nil || !strings.Contains(err.Error(), "holds messages of the former outbox component") {
			t.Fatalf("the migration over a former table that holds a message gave %v, want a refusal", err)
		}
		if e.value("SELECT count(*) FROM stego_outbox.messages") != "1" || e.value(`SELECT count(*) FROM information_schema.columns
			WHERE table_schema = 'stego_outbox' AND table_name = 'messages' AND column_name = 'tenant_id'`) != "0" {
			t.Fatal("the refused migration changed the former table or lost its message")
		}
		if _, err := e.owner.ExecContext(e.ctx, "DELETE FROM stego_outbox.messages"); err != nil {
			t.Fatal(err)
		}
		if err := e.migrate(); err != nil {
			t.Fatalf("the migration over an empty former table: %v", err)
		}
		e.queueShape(t)
		// The next generation applies the migration again, over the runtime queue table and its messages.
		t1 := e.tn("t1")
		queue, err := NewQueue(e.runtime, nil)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := tenant.Begin(e.ctx, e.runtime, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(e.ctx, tx, outbox.Message{ID: uuid.New(), Destination: "audit-sink", ResourceKey: "k",
			Kind: "k", Payload: []byte(`{"a":1}`)}); err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(e.ctx, tx, t1); err != nil {
			t.Fatal(err)
		}
		if err := e.migrate(); err != nil {
			t.Fatalf("the migration applied again: %v", err)
		}
		if e.messages("true") != "1" {
			t.Fatal("the migration applied again lost a message of the runtime queue table")
		}
	})
	t.Run("ST-SUP-RC18-OC30-T07 A writer of the former outbox that races the drop keeps its message", func(t *testing.T) {
		e := newEnv(t)
		if _, err := e.owner.ExecContext(e.ctx, formerMigration(t)); err != nil {
			t.Fatalf("the former outbox migration: %v", err)
		}
		// A writer of the former release inserts a message into the empty former table and has not committed when
		// the migration starts: the migration's check for messages cannot see the row yet.
		writer, err := e.owner.BeginTx(e.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = writer.Rollback() }()
		if _, err := writer.ExecContext(e.ctx, `INSERT INTO stego_outbox.messages (id, destination, resource_key, kind, payload)
			VALUES (gen_random_uuid(), 'kafka', 'user:1', 'user.created', '{"id":1}')`); err != nil {
			t.Fatal(err)
		}
		migrated := make(chan error, 1)
		go func() { migrated <- e.migrate() }()
		// The migration waits for a lock on the former table before it drops it.
		deadline := time.Now().Add(15 * time.Second)
		for e.value(`SELECT count(*) FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_class c ON c.oid = l.relation
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'stego_outbox' AND c.relname = 'messages' AND NOT l.granted`) == "0" {
			if time.Now().After(deadline) {
				t.Fatal("the migration did not wait for the writer of the former table")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		select {
		case err = <-migrated:
		case <-time.After(30 * time.Second):
			t.Fatal("the migration did not end after the writer committed")
		}
		if err == nil || !strings.Contains(err.Error(), "holds messages of the former outbox component") {
			t.Fatalf("the migration over the message of a racing former writer gave %v, want a refusal", err)
		}
		if e.value("SELECT count(*) FROM stego_outbox.messages") != "1" {
			t.Fatal("the migration lost the message of the racing former writer")
		}
	})
}

func TestAccess(t *testing.T) {
	t.Run("ST-SUP-RC18-OC30-T03 The roles get only the grants of the runtime migration and the tenant wall", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		table := "stego_outbox.messages"
		for _, c := range []struct {
			role, check, privilege string
			want                   bool
		}{
			{e.runtimeRole, "table", "SELECT", true},
			{e.runtimeRole, "table", "INSERT", false},
			{e.runtimeRole, "table", "UPDATE", false},
			{e.runtimeRole, "table", "DELETE", false},
			{e.runtimeRole, "column tenant_id", "INSERT", true},
			{e.runtimeRole, "column state", "INSERT", false},
			{e.runtimeRole, "column attempts", "INSERT", false},
			{e.workerRole, "table", "UPDATE", false},
			{e.workerRole, "table", "DELETE", false},
		} {
			var statement string
			if column, ok := strings.CutPrefix(c.check, "column "); ok {
				statement = fmt.Sprintf("SELECT has_column_privilege('%s', '%s', '%s', '%s')", c.role, table, column, c.privilege)
			} else {
				statement = fmt.Sprintf("SELECT has_table_privilege('%s', '%s', '%s')", c.role, table, c.privilege)
			}
			if got := e.value(statement) == "true"; got != c.want {
				t.Fatalf("%s of %s on the %s: %t, want %t", c.privilege, c.role, c.check, got, c.want)
			}
		}
		claim := "stego_outbox.claim(timestamptz, integer, uuid, bigint)"
		if e.value("SELECT has_function_privilege($1, $2, 'EXECUTE')", e.runtimeRole, claim) != "false" ||
			e.value("SELECT has_function_privilege($1, $2, 'EXECUTE')", e.workerRole, claim) != "true" {
			t.Fatal("the claim function must run for the worker role only")
		}
		if e.value(`SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'stego_outbox.messages'::regclass`) != "true" {
			t.Fatal("row-level security is not enabled and forced on stego_outbox.messages")
		}
		if got := e.value(`SELECT pg_get_indexdef('stego_outbox.messages_open_order'::regclass)`); !strings.Contains(got, "(tenant_id, destination, resource_key, sequence)") {
			t.Fatalf("the order index is %s, want the tenant, the destination and the resource key", got)
		}
		queue, err := NewQueue(e.runtime, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"t1", "t2"} {
			tn := e.tn(id)
			tx, err := tenant.Begin(e.ctx, e.runtime, tn, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := queue.Enqueue(e.ctx, tx, outbox.Message{ID: uuid.New(), Destination: "audit-sink", ResourceKey: "k",
				Kind: "k", Payload: []byte(`{"a":1}`)}); err != nil {
				t.Fatal(err)
			}
			if err := tenant.Commit(e.ctx, tx, tn); err != nil {
				t.Fatal(err)
			}
		}
		t1 := e.tn("t1")
		tx, err := tenant.Begin(e.ctx, e.runtime, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var seen string
		if err := tx.QueryRowContext(e.ctx, "SELECT string_agg(tenant_id, ',') FROM stego_outbox.messages").Scan(&seen); err != nil {
			t.Fatal(err)
		}
		if seen != "t1" {
			t.Fatalf("a transaction of t1 sees the messages of %s, want t1 only", seen)
		}
		if _, err := tx.ExecContext(e.ctx, "UPDATE stego_outbox.messages SET state = 'done'"); err == nil {
			t.Fatal("the runtime role changed the state of a message")
		}
	})
}

func TestIdentity(t *testing.T) {
	t.Run("ST-SUP-RC18-OC11-T01 A repeated message ID stops the application write", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		queue, err := NewQueue(e.runtime, nil)
		if err != nil {
			t.Fatal(err)
		}
		t1 := e.tn("t1")
		held := outbox.Message{ID: uuid.New(), Destination: "audit-sink", ResourceKey: "k", Kind: "k", Payload: []byte(`{"a":1}`)}
		tx, err := tenant.Begin(e.ctx, e.runtime, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(e.ctx, tx, held); err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(e.ctx, tx, t1); err != nil {
			t.Fatal(err)
		}
		// A second transaction writes a new message and then a message with the ID that the queue holds: the queue
		// refuses the repeated ID, and the transaction commits nothing, also not the new message.
		tx, err = tenant.Begin(e.ctx, e.runtime, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		fresh := outbox.Message{ID: uuid.New(), Destination: "audit-sink", ResourceKey: "j", Kind: "k", Payload: []byte(`{"a":2}`)}
		if err := queue.Enqueue(e.ctx, tx, fresh); err != nil {
			t.Fatal(err)
		}
		repeated := held
		repeated.Payload = []byte(`{"a":3}`)
		enqueueErr := queue.Enqueue(e.ctx, tx, repeated)
		commitErr := tenant.Commit(e.ctx, tx, t1)
		if enqueueErr == nil || commitErr == nil {
			t.Fatalf("the repeated message ID gave %v at enqueue and %v at commit, want both refused", enqueueErr, commitErr)
		}
		if got := e.messages("true"); got != "1" {
			t.Fatalf("the queue holds %s messages, want the first one only", got)
		}
		if got := e.messages(fmt.Sprintf("id = '%s' AND payload = convert_to('{\"a\":1}', 'UTF8')", held.ID)); got != "1" {
			t.Fatal("the repeated message ID changed the message that the queue holds")
		}
	})
}

// recordingSink is the audit sink that the audit-sink port binds in the test: it keeps each event it gets.
type recordingSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *recordingSink) Append(_ context.Context, events []audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range events {
		for _, held := range s.events {
			if held.ID == e.ID {
				return audit.ErrDuplicate
			}
		}
	}
	s.events = append(s.events, events...)
	return nil
}

func (s *recordingSink) Anchor(context.Context, audit.Anchor) error { return nil }

func (s *recordingSink) got() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.events...)
}

func TestDelivery(t *testing.T) {
	t.Run("ST-SUP-RC18-OC30-T04 A message reaches the outside system through the destination that the wiring registers", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		if got := strings.Join(Destinations, ","); got != audit.SinkDestination {
			t.Fatalf("the destinations of the service are %q, want %s", got, audit.SinkDestination)
		}
		if limit := PayloadLimits()[audit.SinkDestination]; limit != audit.MaxSinkMessage {
			t.Fatalf("the payload limit of %s is %d, want %d", audit.SinkDestination, limit, audit.MaxSinkMessage)
		}
		queue, err := NewQueue(e.runtime, nil)
		if err != nil {
			t.Fatal(err)
		}
		if queue.PayloadLimit(audit.SinkDestination) != audit.MaxSinkMessage || queue.PayloadLimit("other") != outbox.MaxPayloadBytes {
			t.Fatal("the queue does not take the payload limit of each destination")
		}
		enqueuer, err := AuditQueue(queue)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := audit.NewWriter(enqueuer, nil)
		if err != nil {
			t.Fatal(err)
		}
		t1 := e.tn("t1")
		tx, err := tenant.Begin(e.ctx, e.runtime, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := writer.Record(e.ctx, tx, t1, []audit.Event{{TenantID: "t1", ActorID: "user:u-7",
			ActorKind: audit.ActorUser, Action: "create", ResourceType: "Order", ResourceID: "o1",
			Outcome: audit.OutcomeOK, RequestID: "r1", Service: "orders"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(e.ctx, tx, t1); err != nil {
			t.Fatal(err)
		}

		workerQueue, err := NewQueue(e.worker, nil)
		if err != nil {
			t.Fatal(err)
		}
		config := outbox.DefaultWorkerConfig()
		config.PollInterval = 20 * time.Millisecond
		if _, err := NewWorker(workerQueue, config, Ports{}); err == nil || !strings.Contains(err.Error(), "audit-sink port") {
			t.Fatalf("the worker with no audit-sink port gave %v, want a refusal that names the port", err)
		}
		sink := &recordingSink{}
		worker, err := NewWorker(workerQueue, config, Ports{AuditSink: sink})
		if err != nil {
			t.Fatal(err)
		}
		registrations := worker.Registrations()
		if len(registrations) != 1 || registrations[0].Name != audit.SinkDestination || !registrations[0].Idempotent || !registrations[0].MustLand {
			t.Fatalf("the worker holds %+v, want audit-sink, idempotent and must land", registrations)
		}
		runCtx, cancel := context.WithCancel(e.ctx)
		done := make(chan error, 1)
		go func() { done <- worker.Run(runCtx) }()
		deadline := time.Now().Add(15 * time.Second)
		for (len(sink.got()) == 0 || e.messages("state = 'done'") != "1") && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("the worker ended with %v", err)
		}
		got := sink.got()
		if len(got) != 1 || got[0].ID != stored[0].ID || got[0].TenantID != "t1" {
			t.Fatalf("the sink got %+v, want the one event of t1; the worker %+v", got, worker.Stats())
		}
		if e.messages("state = 'done'") != "1" {
			t.Fatal("the delivered message is not done")
		}
	})
}

// sinkDown is the failure code of the failing destination of the dead letter tests (ST-SUP-RC18-OC26).
const sinkDown = "E_SINK_DOWN"

// partner is a destination that the dead letter tests register on the generated worker beside audit-sink: it does
// not have to land, so a message whose attempts reach the limit is parked. It fails each message whose resource key
// is in failing with the code E_SINK_DOWN and keeps the other messages in the order of their delivery.
type partner struct {
	mu        sync.Mutex
	failing   map[string]bool
	attempts  map[string]int
	delivered []string
	// tries holds, for each delivered message, the attempts of the failing keys at its delivery.
	tries []map[string]int
}

func newPartner(failing ...string) *partner {
	p := &partner{failing: map[string]bool{}, attempts: map[string]int{}}
	for _, key := range failing {
		p.failing[key] = true
	}
	return p
}

func (p *partner) handle(_ context.Context, _ *sql.Tx, d outbox.Delivery) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := d.Tenant.ID() + "/" + d.ResourceKey
	if p.failing[key] {
		p.attempts[key]++
		return outbox.WithFailureCode(outbox.TransientRefusal(errors.New("the partner is down")), sinkDown)
	}
	p.delivered = append(p.delivered, key+"/"+d.Kind)
	now := map[string]int{}
	for k, n := range p.attempts {
		now[k] = n
	}
	p.tries = append(p.tries, now)
	return nil
}

// tried gives the number of failed attempts of the partner for the key, a tenant ID and a resource key.
func (p *partner) tried(key string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attempts[key]
}

func (p *partner) got() ([]string, []map[string]int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.delivered...), append([]map[string]int(nil), p.tries...)
}

// enqueue writes one message of the partner destination for the tenant and the resource key, with the kind as its
// name, in a transaction of the tenant, as the runtime role.
func (e *env) enqueue(tenantID, key, kind string) uuid.UUID {
	e.t.Helper()
	queue, err := NewQueue(e.runtime, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	tn := e.tn(tenantID)
	tx, err := tenant.Begin(e.ctx, e.runtime, tn, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	m := outbox.Message{ID: uuid.New(), Destination: "partner", ResourceKey: key, Kind: kind, Payload: []byte(`{}`), Idempotent: true}
	if err := queue.Enqueue(e.ctx, tx, m); err != nil {
		_ = tx.Rollback()
		e.t.Fatal(err)
	}
	if err := tenant.Commit(e.ctx, tx, tn); err != nil {
		e.t.Fatal(err)
	}
	return m.ID
}

// runPartner runs the generated worker with the partner destination, at most four attempts for each message and
// short retry waits, until done holds or 20 seconds pass. It fails the test when done does not hold then.
func (e *env) runPartner(p *partner, done func() bool) {
	e.t.Helper()
	workerQueue, err := NewQueue(e.worker, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	config := outbox.DefaultWorkerConfig()
	config.PollInterval, config.RetryMin, config.RetryMax, config.MaxAttempts = 20*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond, 4
	worker, err := NewWorker(workerQueue, config, Ports{AuditSink: &recordingSink{}})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := worker.Register(outbox.Destination{Name: "partner", Handler: p.handle, Idempotent: true}); err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	ended := make(chan error, 1)
	go func() { ended <- worker.Run(ctx) }()
	deadline := time.Now().Add(20 * time.Second)
	for !done() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	held := done()
	cancel()
	if err := <-ended; err != nil && !errors.Is(err, context.Canceled) {
		e.t.Fatalf("the worker ended with %v", err)
	}
	if !held {
		got, _ := p.got()
		e.t.Fatalf("the worker did not reach the expected state in 20 s: delivered %v, stats %+v", got, worker.Stats())
	}
}

// deadLetters lists the dead letters of the tenant through the generated queue, in a transaction of the tenant.
func (e *env) deadLetters(tenantID string) []outbox.DeadLetter {
	e.t.Helper()
	queue, err := NewQueue(e.runtime, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	tn := e.tn(tenantID)
	tx, err := tenant.Begin(e.ctx, e.runtime, tn, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	dead, err := queue.DeadLetters(e.ctx, tx, 10)
	if err != nil {
		e.t.Fatal(err)
	}
	return dead
}

func TestDeadLetters(t *testing.T) {
	t.Run("ST-SUP-RC18-OC26-T01 The migration creates no dead-letter table", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		if got := e.value(`SELECT string_agg(table_name, ',' ORDER BY table_name) FROM information_schema.tables
			WHERE table_schema = 'stego_outbox'`); got != "destinations,messages" {
			t.Fatalf("the tables of stego_outbox are %s, want only the queue table messages and the record destinations", got)
		}
		if got := e.value(`SELECT count(*) FROM information_schema.tables WHERE table_name ILIKE '%dead%'
			OR table_name ILIKE '%dlq%' OR table_name ILIKE '%poison%'`); got != "0" {
			t.Fatalf("the database has %s dead-letter tables, want none", got)
		}
		for _, column := range []string{"state", "parked_from", "failure_code"} {
			if e.value(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'stego_outbox'
				AND table_name = 'messages' AND column_name = $1`, column) != "1" {
				t.Fatalf("the queue table has no column %s", column)
			}
		}
	})

	t.Run("ST-SUP-RC18-OC26-T02 An exhausted message is parked in the queue table and listed once as a dead letter", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		p := newPartner("t1/a")
		failed := e.enqueue("t1", "a", "a1")
		e.enqueue("t1", "b", "b1")
		e.runPartner(p, func() bool {
			got, _ := p.got()
			return len(got) == 1 && e.messages("state = 'parked'") == "1"
		})
		if got, _ := p.got(); len(got) != 1 || got[0] != "t1/b/b1" {
			t.Fatalf("the partner got %v, want the message of key b", got)
		}
		if n := p.tried("t1/a"); n != 4 {
			t.Fatalf("the failing message had %d attempts, want 4", n)
		}
		dead := e.deadLetters("t1")
		if len(dead) != 1 {
			t.Fatalf("the dead letters are %+v, want one", dead)
		}
		d := dead[0]
		if d.ID != failed || d.Destination != "partner" || d.ResourceKey != "a" || d.Kind != "a1" || d.FailureCode != sinkDown ||
			d.Cause != outbox.CauseAttemptsExhausted || d.ParkedFrom == "" || d.ParkedFrom == outbox.Parked || d.Attempts != 4 {
			t.Fatalf("the dead letter is %+v, want message %s of partner, key a, the state it left, %s and the cause attempts_exhausted", d, failed, sinkDown)
		}
		if got := e.messages(fmt.Sprintf("id = '%s' AND state = 'parked' AND failure_code = '%s' AND parked_from = '%s'", failed, sinkDown, d.ParkedFrom)); got != "1" {
			t.Fatal("the dead letter is not the parked row of the queue table")
		}
	})

	t.Run("ST-SUP-RC18-OC26-T03 A message that fails does not hold back another key", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		p := newPartner("t1/a")
		e.enqueue("t1", "a", "a1")
		e.enqueue("t1", "b", "b1")
		e.enqueue("t1", "b", "b2")
		e.runPartner(p, func() bool {
			got, _ := p.got()
			return len(got) == 2 && e.messages("state = 'parked'") == "1"
		})
		got, tries := p.got()
		if len(got) != 2 || got[0] != "t1/b/b1" || got[1] != "t1/b/b2" {
			t.Fatalf("the partner got %v, want b1 then b2", got)
		}
		// Both messages of key b reached the partner while key a still had attempts left.
		if tries[1]["t1/a"] >= 4 {
			t.Fatalf("b2 reached the partner only after key a had %d attempts", tries[1]["t1/a"])
		}
		// After key a is parked, a new message of key b is delivered too.
		e.enqueue("t1", "b", "b3")
		e.runPartner(p, func() bool {
			got, _ := p.got()
			return len(got) == 3
		})
		if got, _ := p.got(); got[2] != "t1/b/b3" {
			t.Fatalf("the partner got %v, want b3 after key a was parked", got)
		}
	})

	t.Run("ST-SUP-RC18-OC28-T03 The queue table is walled by tenant, and a parked key of one tenant does not hold back another", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		if got := e.value(`SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'stego_outbox.messages'::regclass`); got != "true" {
			t.Fatalf("row level security of the queue table is %s, want enabled and forced", got)
		}
		if got := e.value(`SELECT string_agg(policyname, ',' ORDER BY policyname) FROM pg_policies
			WHERE schemaname = 'stego_outbox' AND tablename = 'messages'`); got != "messages_relay_delete,messages_relay_select,messages_relay_update,messages_tenant" {
			t.Fatalf("the policies of the queue table are %s, want the tenant policy and the relay policies", got)
		}
		if got := e.value(`SELECT pg_get_indexdef('stego_outbox.messages_open_order'::regclass)`); !strings.Contains(got, "(tenant_id, destination, resource_key, sequence)") {
			t.Fatalf("the order index is %s, want tenant_id first", got)
		}
		p := newPartner("t1/k")
		e.enqueue("t1", "k", "t1-k1")
		e.enqueue("t2", "k", "t2-k1")
		e.runPartner(p, func() bool {
			got, _ := p.got()
			return len(got) == 1 && e.messages("state = 'parked'") == "1"
		})
		got, tries := p.got()
		if len(got) != 1 || got[0] != "t2/k/t2-k1" {
			t.Fatalf("the partner got %v, want the message of t2 on key k", got)
		}
		if tries[0]["t1/k"] >= 4 {
			t.Fatal("the message of t2 reached the partner only after the message of t1 on the same key was parked")
		}
		if dead := e.deadLetters("t2"); len(dead) != 0 {
			t.Fatalf("t2 lists %+v as dead letters, want none: the parked message is of t1", dead)
		}
		if dead := e.deadLetters("t1"); len(dead) != 1 || dead[0].Kind != "t1-k1" {
			t.Fatalf("t1 lists %+v as dead letters, want its message on key k", dead)
		}
	})
}

// testClock is the clock of the queue of the conflict test, which the test moves itself (ST-SUP-RC18-OC29).
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// queueRow is the dispatch state of one message of the queue table.
type queueRow struct {
	state, parkedFrom, cause string
	attempts, conflicts      int64
	availableAt              time.Time
}

// row reads the dispatch state of the message id as the outbox relay role, which the owner takes with SET ROLE.
func (e *env) row(id uuid.UUID) queueRow {
	e.t.Helper()
	tx, err := e.owner.BeginTx(e.ctx, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(e.ctx, "SET LOCAL ROLE "+e.relayRole); err != nil {
		e.t.Fatal(err)
	}
	var r queueRow
	var parkedFrom, cause sql.NullString
	if err := tx.QueryRowContext(e.ctx, `SELECT state, parked_from, park_cause, attempts, conflicts, available_at
		FROM stego_outbox.messages WHERE id = $1`, id).Scan(&r.state, &parkedFrom, &cause, &r.attempts, &r.conflicts, &r.availableAt); err != nil {
		e.t.Fatal(err)
	}
	r.parkedFrom, r.cause = parkedFrom.String, cause.String
	return r
}

// enqueueTo writes one message of destination for the tenant and the resource key in a transaction of the tenant,
// as the runtime role, and gives its ID.
func (e *env) enqueueTo(destination, tenantID, key string) uuid.UUID {
	e.t.Helper()
	queue, err := NewQueue(e.runtime, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	tn := e.tn(tenantID)
	tx, err := tenant.Begin(e.ctx, e.runtime, tn, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	m := outbox.Message{ID: uuid.New(), Destination: destination, ResourceKey: key, Kind: "changed", Payload: []byte(`{}`), Idempotent: true}
	if err := queue.Enqueue(e.ctx, tx, m); err != nil {
		_ = tx.Rollback()
		e.t.Fatal(err)
	}
	if err := tenant.Commit(e.ctx, tx, tn); err != nil {
		e.t.Fatal(err)
	}
	return m.ID
}

func TestConflicts(t *testing.T) {
	t.Run("ST-SUP-RC18-OC29-T01 The queue table counts conflicts apart from attempts, and conflicts back off before they count", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		for _, column := range []string{"attempts", "conflicts"} {
			if e.value(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'stego_outbox'
				AND table_name = 'messages' AND column_name = $1`, column) != "1" {
				t.Fatalf("the queue table has no column %s", column)
			}
		}
		id := e.enqueueTo("consumer", "t1", "account:1")
		clock := &testClock{now: time.Now().Add(time.Minute).Truncate(time.Microsecond)}
		workerQueue, err := NewQueue(e.worker, clock)
		if err != nil {
			t.Fatal(err)
		}
		const maxAttempts = 3
		config := outbox.DefaultWorkerConfig()
		config.PollInterval, config.MaxAttempts = 10*time.Millisecond, maxAttempts
		worker, err := NewWorker(workerQueue, config, Ports{AuditSink: &recordingSink{}})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		calls := 0
		// The consumer fill meets a conflict at each delivery, as RunConsumer marks one (ST-SUP-RP10-LC26).
		if err := worker.Register(outbox.Destination{Name: "consumer", Idempotent: true, Handler: func(context.Context, *sql.Tx, outbox.Delivery) error {
			mu.Lock()
			defer mu.Unlock()
			calls++
			return outbox.Conflict(errors.New("could not serialize access"))
		}}); err != nil {
			t.Fatal(err)
		}
		called := func() int {
			mu.Lock()
			defer mu.Unlock()
			return calls
		}
		ctx, cancel := context.WithCancel(e.ctx)
		ended := make(chan error, 1)
		go func() { ended <- worker.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-ended; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("the worker ended with %v", err)
			}
		}()
		for n := int64(1); ; n++ {
			if n > 30 {
				t.Fatal("the message did not park after 30 conflicts")
			}
			// Wait until the worker has moved the message after its conflict n.
			var r queueRow
			for deadline := time.Now().Add(15 * time.Second); ; {
				r = e.row(id)
				if r.state == "parked" || (r.state == "pending" && r.conflicts == n) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("conflict %d: the message is %+v after 15 s, %d calls", n, r, called())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := called(); got != int(n) {
				t.Fatalf("after conflict %d the consumer had %d calls", n, got)
			}
			if r.state == "parked" {
				// 20 conflicts in a row are free; each further one counts as a failed attempt, so the message parks
				// at the attempts limit.
				if n != 20+maxAttempts || r.attempts != maxAttempts || r.parkedFrom != "dispatching" || r.cause != outbox.CauseAttemptsExhausted {
					t.Fatalf("the message parked at conflict %d as %+v, want conflict %d, %d attempts, cause %s", n, r, 20+maxAttempts, maxAttempts, outbox.CauseAttemptsExhausted)
				}
				break
			}
			if want := max(n-20, 0); r.attempts != want {
				t.Fatalf("after conflict %d the message has %d attempts, want %d", n, r.attempts, want)
			}
			wait := r.availableAt.Sub(clock.Now())
			base := min(100*time.Millisecond<<(n-1), 30*time.Second)
			low, high := base, base+base/10
			if base == 30*time.Second {
				low, high = 27*time.Second, 30*time.Second
			}
			if wait < low || wait > high {
				t.Fatalf("after conflict %d the wait is %v, want %v to %v", n, wait, low, high)
			}
			// The worker polls each 10 ms; before the clock reaches the wait, it does not send the message again.
			time.Sleep(60 * time.Millisecond)
			if got := called(); got != int(n) {
				t.Fatalf("after conflict %d the message was sent again before its wait", n)
			}
			clock.Set(r.availableAt)
		}
	})
}

// crashingSink is the outside system of audit-sink in the test of idempotent destinations (ST-SUP-RC18-OC27): it
// holds each event once, as an audit store does, and counts each call. At its first call, after it stores the event,
// it ends the database sessions of the worker role that are in a transaction, so the relay loses the transaction
// that would record the delivery: the relay crashes after the handler acts and before the acknowledgment.
type crashingSink struct {
	recordingSink
	admin      *sql.DB
	role       string
	calls      []audit.UUID
	crashed    bool
	crashError error
}

func (s *crashingSink) Append(ctx context.Context, events []audit.Event) error {
	err := s.recordingSink.Append(ctx, events)
	s.mu.Lock()
	for _, e := range events {
		s.calls = append(s.calls, e.ID)
	}
	crash := !s.crashed
	s.crashed = true
	s.mu.Unlock()
	if crash {
		s.crashError = s.endWorkerTransactions()
	}
	return err
}

// endWorkerTransactions ends every session of the worker role that is in a transaction and waits until they are gone.
func (s *crashingSink) endWorkerTransactions() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var ended int
	if err := s.admin.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity
		WHERE usename = $1 AND xact_start IS NOT NULL`, s.role).Scan(&ended); err != nil {
		return err
	}
	if ended == 0 {
		return errors.New("no session of the worker role was in a transaction")
	}
	for {
		var left int
		if err := s.admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename = $1 AND xact_start IS NOT NULL`, s.role).Scan(&left); err != nil {
			return err
		}
		if left == 0 {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pendingDue gives the time that the one pending message of the queue waits for, read as the outbox relay role.
func (e *env) pendingDue() (time.Time, bool) {
	e.t.Helper()
	tx, err := e.owner.BeginTx(e.ctx, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(e.ctx, "SET LOCAL ROLE "+e.relayRole); err != nil {
		e.t.Fatal(err)
	}
	var due sql.NullTime
	if err := tx.QueryRowContext(e.ctx, "SELECT max(available_at) FROM stego_outbox.messages WHERE state = 'pending'").Scan(&due); err != nil {
		e.t.Fatal(err)
	}
	return due.Time, due.Valid
}

func (s *crashingSink) called() []audit.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.UUID(nil), s.calls...)
}

// recordAudit writes one audit event of tenant t1 through the generated audit enqueuer, as a write of the service
// does, and gives its ID.
func (e *env) recordAudit() audit.UUID {
	e.t.Helper()
	queue, err := NewQueue(e.runtime, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	enqueuer, err := AuditQueue(queue)
	if err != nil {
		e.t.Fatal(err)
	}
	writer, err := audit.NewWriter(enqueuer, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	t1 := e.tn("t1")
	tx, err := tenant.Begin(e.ctx, e.runtime, t1, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	stored, err := writer.Record(e.ctx, tx, t1, []audit.Event{{TenantID: "t1", ActorID: "user:u-7",
		ActorKind: audit.ActorUser, Action: "create", ResourceType: "Order", ResourceID: "o1",
		Outcome: audit.OutcomeOK, RequestID: "r1", Service: "orders"}})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := tenant.Commit(e.ctx, tx, t1); err != nil {
		e.t.Fatal(err)
	}
	return stored[0].ID
}

func TestIdempotentDestinations(t *testing.T) {
	t.Run("ST-SUP-RC18-OC27-T01 Each destination of the wiring is idempotent and a delivery after a relay crash makes one effect", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		admin := stdlib.OpenDB(*e.cfg)
		t.Cleanup(func() { admin.Close() })
		clock := &testClock{now: time.Now().Add(time.Minute).Truncate(time.Microsecond)}
		config := outbox.DefaultWorkerConfig()
		config.PollInterval, config.PurgeEvery, config.RetryMin, config.RetryMax = 10*time.Millisecond, time.Second, 10*time.Millisecond, 20*time.Millisecond
		sink := &crashingSink{admin: admin, role: e.workerRole}
		// start runs a worker of the generated wiring on its own pool, as one relay process does, and gives its
		// stop, which ends it as a kill does: the worker's pool goes with it.
		start := func() (*outbox.Worker, func()) {
			t.Helper()
			pool := e.open(e.workerRole, rolePassword)
			queue, err := NewQueue(pool, clock)
			if err != nil {
				t.Fatal(err)
			}
			worker, err := NewWorker(queue, config, Ports{AuditSink: sink})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(e.ctx)
			ended := make(chan error, 1)
			go func() { ended <- worker.Run(ctx) }()
			return worker, func() {
				cancel()
				<-ended
				pool.Close()
			}
		}
		// The cases of the destinations of the wiring: a destination that the wiring registers with no case here
		// fails the test, so a new destination gets its own case.
		cases := map[string]bool{audit.SinkDestination: true}
		worker, stop := start()
		registrations := worker.Registrations()
		if len(registrations) == 0 {
			t.Fatal("the generated worker registers no destination")
		}
		for _, r := range registrations {
			if !cases[r.Name] {
				t.Fatalf("the generated worker registers %s, which this test has no case for", r.Name)
			}
			if !r.Idempotent {
				t.Fatalf("the destination %s is not registered as idempotent", r.Name)
			}
		}
		// The wiring of the same service with kafka-producer declares its destinations idempotent too; the replay
		// of the Kafka destination after a crash needs a broker (ST-SUP-RC18-OC27-T02).
		for _, rules := range eventsoutbox.Rules() {
			if !rules.Idempotent {
				t.Fatalf("the wiring with kafka-producer declares %s not idempotent", rules.Name)
			}
		}
		if !slices.ContainsFunc(eventsoutbox.Rules(), func(r outbox.Rules) bool { return r.Name == "kafka" }) {
			t.Fatalf("the wiring with kafka-producer declares %v, want the destination kafka", eventsoutbox.Rules())
		}

		// audit-sink: the relay crashes after the sink stored the event and before the message is done.
		id := e.recordAudit()
		deadline := time.Now().Add(15 * time.Second)
		for len(sink.called()) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		// Let the worker meet the ended session, then kill it.
		time.Sleep(100 * time.Millisecond)
		stop()
		if sink.crashError != nil {
			t.Fatalf("the crash of the relay: %v", sink.crashError)
		}
		if got := sink.called(); len(got) != 1 || got[0] != id {
			t.Fatalf("before the restart the sink had the calls %v, want one call with the event %s", got, id)
		}
		if got := e.messages("state = 'done'"); got != "0" {
			t.Fatal("the delivery was recorded although the relay lost its transaction")
		}
		// The restarted relay takes the message back when its lease ends, and delivers it again. The clock moves past
		// the lease, and then only to the time a pending message waits for, so the new attempt keeps its lease.
		_, stop = start()
		defer stop()
		clock.Set(clock.Now().Add(config.LeaseDuration + time.Second))
		deadline = time.Now().Add(20 * time.Second)
		for e.messages("state = 'done'") != "1" && time.Now().Before(deadline) {
			if due, ok := e.pendingDue(); ok && due.After(clock.Now()) {
				clock.Set(due)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if got := e.messages("state = 'done'"); got != "1" {
			t.Fatalf("the message is not done after the restart; the sink had the calls %v", sink.called())
		}
		calls := sink.called()
		if len(calls) != 2 || calls[0] != id || calls[1] != id {
			t.Fatalf("the sink had the calls %v, want two calls with the event %s", calls, id)
		}
		if held := sink.got(); len(held) != 1 || held[0].ID != id {
			t.Fatalf("the sink holds %v, want the one event %s", held, id)
		}
	})
}

// tcpPeers gives the remote ports of the TCP connections that this process holds open or opens, read from the socket
// descriptors of the process and the TCP tables of Linux.
func tcpPeers(t *testing.T) []int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := os.Readlink("/proc/self/fd/" + fd.Name())
		if err == nil && strings.HasPrefix(link, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	var peers []int
	for _, table := range []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"} {
		text, err := os.ReadFile(table)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(text), "\n")[1:] {
			f := strings.Fields(line)
			// The states 01 established and 02 syn-sent are connections out or in; 0A is a listener.
			if len(f) < 10 || !inodes[f[9]] || (f[3] != "01" && f[3] != "02") {
				continue
			}
			var port int
			if _, err := fmt.Sscanf(f[2][strings.LastIndex(f[2], ":")+1:], "%X", &port); err != nil {
				t.Fatal(err)
			}
			peers = append(peers, port)
		}
	}
	return peers
}

func TestWorkerMode(t *testing.T) {
	t.Run("ST-SUP-RC18-OC25-T01 The worker mode dispatches a claimed message in process with no broker", func(t *testing.T) {
		e := newEnv(t)
		e.migrateAll()
		for _, name := range os.Environ() {
			if strings.Contains(strings.ToUpper(strings.SplitN(name, "=", 2)[0]), "KAFKA") {
				t.Fatalf("the test runs with the broker setting %s; the worker mode needs none", strings.SplitN(name, "=", 2)[0])
			}
		}
		// A sentinel listener on the address that a Kafka client dials when it is given no broker, 127.0.0.1:9092,
		// counts each connection it accepts: a dial that the socket tables would miss, one that ends at once, shows
		// here (security review sec-88, Y2).
		sentinel, err := net.Listen("tcp", "127.0.0.1:9092")
		if err != nil {
			t.Fatalf("the test needs the Kafka default address 127.0.0.1:9092 free for its sentinel listener: %v", err)
		}
		var dialed atomic.Int64
		go func() {
			for {
				conn, err := sentinel.Accept()
				if err != nil {
					return
				}
				dialed.Add(1)
				conn.Close()
			}
		}()
		defer sentinel.Close()
		id := e.enqueueTo("consumer", "t1", "order:1")
		workerQueue, err := NewQueue(e.worker, nil)
		if err != nil {
			t.Fatal(err)
		}
		config := outbox.DefaultWorkerConfig()
		config.PollInterval = 10 * time.Millisecond
		worker, err := NewWorker(workerQueue, config, Ports{AuditSink: &recordingSink{}})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range worker.Registrations() {
			if r.Name == "kafka" {
				t.Fatal("the worker of a service with no broker registers the Kafka destination")
			}
		}
		var mu sync.Mutex
		var got []uuid.UUID
		if err := worker.Register(outbox.Destination{Name: "consumer", Idempotent: true, Handler: func(_ context.Context, _ *sql.Tx, d outbox.Delivery) error {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, d.ID)
			return nil
		}}); err != nil {
			t.Fatal(err)
		}
		delivered := func() int {
			mu.Lock()
			defer mu.Unlock()
			return len(got)
		}
		ctx, cancel := context.WithCancel(e.ctx)
		ended := make(chan error, 1)
		go func() { ended <- worker.Run(ctx) }()
		// Each connection that the process holds while the worker claims and delivers goes to PostgreSQL.
		peers := map[int]bool{}
		deadline := time.Now().Add(15 * time.Second)
		for (delivered() == 0 || e.messages("state = 'done'") != "1") && time.Now().Before(deadline) {
			for _, port := range tcpPeers(t) {
				peers[port] = true
			}
			time.Sleep(5 * time.Millisecond)
		}
		for _, port := range tcpPeers(t) {
			peers[port] = true
		}
		cancel()
		if err := <-ended; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("the worker ended with %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		// The handler is a function of this process, so a call of it is a dispatch in the process.
		if len(got) != 1 || got[0] != id {
			t.Fatalf("the handler got %v, want the message %s once", got, id)
		}
		if n := dialed.Load(); n != 0 {
			t.Fatalf("the worker dialed the Kafka default address 127.0.0.1:9092 %d times, want none", n)
		}
		if e.messages(fmt.Sprintf("id = '%s' AND state = 'done'", id)) != "1" {
			t.Fatal("the delivered message is not acknowledged")
		}
		if len(peers) == 0 {
			t.Fatal("the process holds no TCP connection: the reading of the socket tables finds none")
		}
		for port := range peers {
			if port != int(e.cfg.Port) {
				t.Fatalf("the process holds a connection to port %d, want only PostgreSQL on %d", port, e.cfg.Port)
			}
		}
	})
}
