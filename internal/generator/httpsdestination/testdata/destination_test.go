package outbox

// The tests of the partner destinations of the https-destination component (ST-SUP-RC36). They run in the outbox
// package of a generated service, whose NewWorker registers the emitted partner destinations as the service's worker
// mode does, against the PostgreSQL server that STEGO_TEST_POSTGRES_DSN names, a superuser URL, and the emitted fake
// partner over TLS with its test CA as the only trust root, so no test reaches the network (ST-STD-LOCAL). The
// service declares three destinations: partner-orders (idempotent, the partner accepts an Idempotency-Key, status
// path, settle 1s, timeout 2s), partner-plain (the same, not idempotent) and partner-quiet (idempotent, no status
// path).

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"example.com/orders/internal/partners"
	"example.com/orders/internal/partners/partnertest"
)

const (
	rolePassword = "stego-partner-test"
	orders       = "partner-orders"
	plain        = "partner-plain"
	quiet        = "partner-quiet"
	tenantID     = "t1"
	// attemptTimeout is the attempt timeout of the worker in these tests: a lookup is due this long plus the settle
	// time after the request (ST-SUP-RP01-LC11).
	attemptTimeout = 3 * time.Second
	settle         = time.Second
	timeout        = 2 * time.Second
	// proxyChild marks the process that ST-SUP-RC36-OC03-T01 starts with a proxy in its environment.
	proxyChild = "PARTNER_TEST_PROXY_CHILD"
)

// env is one database with the roles of the service: owner, runtime, worker and outbox relay.
type env struct {
	t                             *testing.T
	ctx                           context.Context
	cfg                           *pgx.ConnConfig
	name, runtimeRole, workerRole string
	relayRole                     string
	owner, runtime, worker        *sql.DB
	// admin is the superuser pool, which sees the backends of every role.
	admin *sql.DB
	dir   string
	logs  *records
	// errs keeps the statements of the worker role that failed, with their error, so a test that fails on a
	// database failure of the worker names it: the worker counts DatabaseFailures but keeps no error text.
	errs *statementErrors
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Fatal("the partner destination tests need STEGO_TEST_POSTGRES_DSN")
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
	e := &env{t: t, ctx: ctx, cfg: base, name: "partner_" + tag, runtimeRole: "pt_runtime_" + tag, workerRole: "pt_worker_" + tag,
		relayRole: "pt_" + tag + outbox.RelaySuffix, dir: t.TempDir(), logs: &records{}, errs: &statementErrors{}}
	e.admin = admin
	ownerRole := "pt_owner_" + tag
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
	exec("CREATE ROLE " + e.relayRole + " NOLOGIN NOINHERIT")
	exec("GRANT " + e.relayRole + " TO " + ownerRole + " WITH SET TRUE, INHERIT FALSE")
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+e.relayRole) })
	exec("CREATE DATABASE " + e.name + " OWNER " + ownerRole)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+e.name+" WITH (FORCE)"); err != nil {
			t.Logf("cleanup failed: drop the database %s: %v", e.name, err)
		}
	})
	e.owner, e.runtime = e.open(ownerRole), e.open(e.runtimeRole)
	e.worker = e.openTraced(e.workerRole, e.errs)
	text, err := Migration(e.relayRole, e.runtimeRole, e.workerRole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.owner.ExecContext(ctx, text); err != nil {
		t.Fatalf("the outbox migration: %v", err)
	}
	return e
}

func (e *env) open(role string) *sql.DB { return e.openTraced(role, nil) }

// openTraced opens a pool of role whose failed statements and connects, if errs is not nil, go to errs.
func (e *env) openTraced(role string, errs *statementErrors) *sql.DB {
	cfg := e.cfg.Copy()
	cfg.Database, cfg.User, cfg.Password = e.name, role, rolePassword
	if errs != nil {
		cfg.Tracer = errs
	}
	db := stdlib.OpenDB(*cfg)
	e.t.Cleanup(func() { db.Close() })
	return db
}

// statementErrors is a pgx tracer that keeps the last failed statements of a pool and their errors, with the
// SQLSTATE, so the failure of a test names the database failure of the worker that its stats only count.
type statementErrors struct {
	mu       sync.Mutex
	text     []string
	connects atomic.Int64
	// statements and spent count the statements of the worker and their time, so a failure tells a slow database
	// from a worker that did not ask.
	statements, spent atomic.Int64
}

type statementKey struct{}

type statementStart struct {
	sql   string
	start time.Time
}

// slowStatement is the time after which a statement or a connect of the worker that did not fail is kept as well.
const slowStatement = time.Second

func (s *statementErrors) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, statementKey{}, statementStart{data.SQL, time.Now()})
}

func (s *statementErrors) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	started, _ := ctx.Value(statementKey{}).(statementStart)
	took := time.Since(started.start).Round(time.Millisecond)
	statement := strings.Join(strings.Fields(started.sql), " ")
	s.statements.Add(1)
	s.spent.Add(int64(took))
	switch {
	case data.Err != nil:
		s.add(fmt.Sprintf("%s (after %s): %s", statement, took, describe(data.Err)))
	case took >= slowStatement:
		s.add(fmt.Sprintf("%s: slow, %s", statement, took))
	}
}

func (s *statementErrors) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	return context.WithValue(ctx, statementKey{}, statementStart{"connect", time.Now()})
}

func (s *statementErrors) TraceConnectEnd(ctx context.Context, data pgx.TraceConnectEndData) {
	started, _ := ctx.Value(statementKey{}).(statementStart)
	took := time.Since(started.start).Round(time.Millisecond)
	if data.Err != nil {
		s.add(fmt.Sprintf("connect (after %s): %s", took, describe(data.Err)))
		return
	}
	s.connects.Add(1)
	if took >= slowStatement {
		s.add(fmt.Sprintf("connect: slow, %s", took))
	}
}

func (s *statementErrors) add(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.text = append(s.text, time.Now().Format("15:04:05.000")+" "+line)
	if len(s.text) > 20 {
		s.text = s.text[len(s.text)-20:]
	}
}

func (s *statementErrors) all() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := max(s.statements.Load(), 1)
	opened := fmt.Sprintf("(%d connections opened, %d statements, mean %s)", s.connects.Load(), s.statements.Load(),
		(time.Duration(s.spent.Load()) / time.Duration(n)).Round(time.Millisecond))
	if len(s.text) == 0 {
		return "none " + opened
	}
	return opened + "\n\t" + strings.Join(s.text, "\n\t")
}

// describe gives the error with its SQLSTATE, when PostgreSQL gave one.
func describe(err error) string {
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		return fmt.Sprintf("SQLSTATE %s: %v", coded.SQLState(), err)
	}
	return err.Error()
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

// rules gives the declared rules of a destination, as the emitted Rules gives them.
func rules(destination string) outbox.Rules {
	for _, r := range Rules() {
		if r.Name == destination {
			return r
		}
	}
	panic("no destination " + destination)
}

// stage writes one effect order-changed of the destination with the payload, with the outgoing key that Derive gives
// for it, in a transaction of the tenant as the runtime role, as a generated worker or command stages it.
func (e *env) stage(destination, payload string) (uuid.UUID, string) {
	e.t.Helper()
	queue, err := NewQueue(e.runtime, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	tn := e.tn(tenantID)
	key := idempotency.Derive(tenantID, "u1", uuid.NewString(), destination, "order-changed")
	r := rules(destination)
	m := outbox.Message{ID: uuid.New(), Destination: destination, ResourceKey: "order/" + uuid.NewString(), Kind: "order-changed",
		Payload: []byte(payload), OutgoingKey: key, Idempotent: r.Idempotent, MustLand: r.MustLand}
	tx, err := tenant.Begin(e.ctx, e.runtime, tn, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := queue.Enqueue(e.ctx, tx, m); err != nil {
		_ = tx.Rollback()
		e.t.Fatal(err)
	}
	if err := tenant.Commit(e.ctx, tx, tn); err != nil {
		e.t.Fatal(err)
	}
	return m.ID, key
}

// row is the state of one message in the queue table.
type row struct {
	state, code, cause string
	attempts, lookups  int64
}

// relay runs f in a transaction as the outbox relay role, which reads every tenant's messages.
func (e *env) relay(f func(tx *sql.Tx)) {
	e.t.Helper()
	tx, err := e.owner.BeginTx(e.ctx, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(e.ctx, "SET LOCAL ROLE "+e.relayRole); err != nil {
		e.t.Fatal(err)
	}
	f(tx)
}

func (e *env) row(id uuid.UUID) row {
	e.t.Helper()
	var r row
	e.relay(func(tx *sql.Tx) {
		if err := tx.QueryRowContext(e.ctx, `SELECT state, failure_code, coalesce(park_cause, ''), attempts, lookups
			FROM stego_outbox.messages WHERE id = $1`, id).Scan(&r.state, &r.code, &r.cause, &r.attempts, &r.lookups); err != nil {
			e.t.Fatal(err)
		}
	})
	return r
}

// queueRows gives the state, lease and counts of each message, for the failure of a wait.
func (e *env) queueRows() string {
	e.t.Helper()
	var text string
	e.relay(func(tx *sql.Tx) {
		if err := tx.QueryRowContext(e.ctx, `SELECT coalesce(string_agg(format('%s %s %s code=%s attempts=%s lookups=%s lease_until=%s (now %s) available_at=%s',
			m.destination, m.id, m.state, m.failure_code, m.attempts, m.lookups, m.lease_until, clock_timestamp(), m.available_at), '; ' ORDER BY m.sequence), 'empty')
			FROM stego_outbox.messages m`).Scan(&text); err != nil {
			text = "unread: " + err.Error()
		}
	})
	return text
}

// queueText gives every column of every message as text, to look for a value that must not be stored.
func (e *env) queueText() string {
	e.t.Helper()
	var text string
	e.relay(func(tx *sql.Tx) {
		if err := tx.QueryRowContext(e.ctx, `SELECT coalesce(string_agg(m::text || encode(m.payload, 'escape'), ' '), '') FROM stego_outbox.messages m`).Scan(&text); err != nil {
			e.t.Fatal(err)
		}
	})
	return text
}

// setting is the environment setting of the credential file of a destination (ST-SUP-RC36-OC06).
func setting(destination string) string {
	return "STEGO_DESTINATION_" + strings.ToUpper(strings.ReplaceAll(destination, "-", "_")) + "_CREDENTIAL_FILE"
}

// credential writes token into a file of the mode and sets the setting of every destination to it.
func (e *env) credential(token string, mode os.FileMode) string {
	e.t.Helper()
	name := filepath.Join(e.dir, "token")
	_ = os.Chmod(name, 0o600)
	if err := os.WriteFile(name, []byte(token), 0o600); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Chmod(name, mode); err != nil {
		e.t.Fatal(err)
	}
	for _, d := range partners.Names {
		e.t.Setenv(setting(d), name)
	}
	return name
}

// partner starts the fake partner of the destination, which the test closes at its end.
func (e *env) partner(destination string, untrusted bool) *partnertest.Partner {
	e.t.Helper()
	start := partnertest.New
	if untrusted {
		start = partnertest.NewUntrusted
	}
	p, err := start(destination, e.t.TempDir())
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(p.Close)
	return p
}

// records keeps the log records of the worker, the alerts of parked messages included.
type records struct {
	mu   sync.Mutex
	text []string
}

func (r *records) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (r *records) OnEmit(_ context.Context, record *sdklog.Record) error {
	var b strings.Builder
	b.WriteString(record.EventName() + " " + record.Body().Emit())
	record.WalkAttributes(func(kv attribute.KeyValue) bool {
		b.WriteString(" " + string(kv.Key) + "=" + kv.Value.Emit())
		return true
	})
	r.mu.Lock()
	r.text = append(r.text, b.String())
	r.mu.Unlock()
	return nil
}
func (r *records) Shutdown(context.Context) error   { return nil }
func (r *records) ForceFlush(context.Context) error { return nil }
func (r *records) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.text...)
}

// worker is a running delivery worker of the service.
type worker struct {
	w    *outbox.Worker
	stop func()
}

// newWorker builds the worker of the service with NewWorker, as the worker mode does, with the targets of the
// fake partners, short polls and one retry wait of retry.
func (e *env) newWorker(targets partners.Targets, retry time.Duration) (*outbox.Worker, error) {
	queue, err := NewQueue(e.worker, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	config := outbox.DefaultWorkerConfig()
	config.PollInterval, config.RetryMin, config.RetryMax, config.MaxAttempts = 20*time.Millisecond, retry, retry, 3
	config.AttemptTimeout, config.LookupBound = attemptTimeout, 2
	config.Logger = sdklog.NewLoggerProvider(sdklog.WithProcessor(e.logs))
	// The pool keeps idle the Concurrency + 2 connections that NewWorker asks of it (a slot each, the claims and the
	// purge timer), as the pool of a service keeps idle connections. With database/sql's default of two, each poll of
	// the slots closed connections and opened new ones, each a backend and a SCRAM exchange, which on a busy machine
	// took seconds and ran claims past the operation timeout of the queue (DatabaseFailures).
	e.worker.SetMaxIdleConns(config.Concurrency + 2)
	return NewWorker(queue, config, Ports{Partners: targets})
}

// run starts the worker and runs it until done holds, or fails the test after limit.
func (e *env) run(targets partners.Targets, retry, limit time.Duration, done func() bool) *outbox.Worker {
	e.t.Helper()
	w, err := e.newWorker(targets, retry)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	ended := make(chan error, 1)
	go func() { ended <- w.Run(ctx) }()
	deadline := time.Now().Add(limit)
	for !done() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	held := done()
	cancel()
	if err := <-ended; err != nil && !errors.Is(err, context.Canceled) {
		e.t.Fatalf("the worker ended with %v", err)
	}
	e.settled()
	if !held {
		e.t.Fatalf("the worker did not reach the expected state in %s: stats %+v; the queue: %s; failed or slow statements of the worker: %s",
			limit, w.Stats(), e.queueRows(), e.errs.all())
	}
	return w
}

// settled waits until the database runs no statement of the stopped worker. The cancellation of the worker ends its
// statements on the client at once, and the driver closes their connections, but on a busy machine the backend of
// such a connection can run its claim later: one leased, more than a second after the cancellation, the message that
// the next case had staged, so the worker of that case could not claim it within its wait (the leases of a claim
// whose result the worker never read expire after the lease, ST-SUP-RP01-LC04). The next case stages its message only
// when the worker role has no backend beyond the open connections of its pool, which hold no statement.
func (e *env) settled() {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var backends, active int
		if err := e.admin.QueryRowContext(e.ctx, `SELECT count(*), count(*) FILTER (WHERE state <> 'idle')
			FROM pg_catalog.pg_stat_activity WHERE datname = $1 AND usename = $2`, e.name, e.workerRole).Scan(&backends, &active); err != nil {
			e.t.Fatal(err)
		}
		if active == 0 && backends <= e.worker.Stats().OpenConnections {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("the stopped worker still has %d backends, %d of them running, after 30s", backends, active)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// targets merges the targets of fake partners.
func targets(ps ...*partnertest.Partner) partners.Targets {
	all := partners.Targets{}
	for _, p := range ps {
		for name, t := range p.Targets() {
			all[name] = t
		}
	}
	return all
}

// sends gives the requests of the destination's path, without the lookups.
func sends(p *partnertest.Partner) []partnertest.Request {
	var out []partnertest.Request
	for _, r := range p.Requests() {
		if !r.Lookup {
			out = append(out, r)
		}
	}
	return out
}

func lookups(p *partnertest.Partner) []partnertest.Request {
	var out []partnertest.Request
	for _, r := range p.Requests() {
		if r.Lookup {
			out = append(out, r)
		}
	}
	return out
}

var hexKey = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestPartnerDestinations(t *testing.T) {
	t.Run("ST-SUP-RC36-OC01-T01 A destination is registered with the delivery that it declares", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		p := e.partner(plain, false)
		w, err := e.newWorker(p.Targets(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]outbox.Registration{}
		for _, r := range w.Registrations() {
			if _, twice := got[r.Name]; twice {
				t.Fatalf("%s is registered twice", r.Name)
			}
			got[r.Name] = r
		}
		for _, want := range []outbox.Registration{
			{Name: orders, Idempotent: true, MustLand: true, HasLookup: true, SettleTime: settle},
			{Name: plain, Idempotent: false, MustLand: false, HasLookup: true, SettleTime: settle},
			{Name: quiet, Idempotent: true, MustLand: false},
		} {
			if got[want.Name] != want {
				t.Errorf("the registration of %s is %+v, want %+v", want.Name, got[want.Name], want)
			}
		}
		// Not idempotent: an attempt that the partner took and dropped is reconciled, never sent again.
		p.Answer(partnertest.Answer{Drop: true})
		id, _ := e.stage(plain, `{"id":"o-1"}`)
		e.run(p.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(id).state == "reconciling" })
		time.Sleep(500 * time.Millisecond)
		if n := len(sends(p)); n != 1 {
			t.Fatalf("the partner got %d requests of a message that is not idempotent, want 1", n)
		}
	})

	t.Run("ST-SUP-RC36-OC02-T01 Only an answer that echoes the key reconciles an unknown outcome", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		other := idempotency.Derive(tenantID, "u1", "another", plain, "order-changed")
		cases := []struct {
			name   string
			answer func(key string) partnertest.Answer
			state  string
			sends  int
		}{
			{"acted", partnertest.Acted, "done", 1},
			{"not acted", partnertest.NotActed, "done", 2},
			{"404", func(string) partnertest.Answer { return partnertest.Answer{Status: http.StatusNotFound} }, "parked", 1},
			{"another key", func(string) partnertest.Answer { return partnertest.NotActed(other) }, "parked", 1},
			{"500", func(string) partnertest.Answer { return partnertest.Answer{Status: http.StatusInternalServerError} }, "parked", 1},
		}
		for _, c := range cases {
			p := e.partner(plain, false)
			p.Answer(partnertest.Answer{Drop: true})
			p.Lookup(c.answer)
			id, key := e.stage(plain, `{"id":"o-1"}`)
			e.run(p.Targets(), 50*time.Millisecond, 30*time.Second, func() bool {
				r := e.row(id)
				return r.state == c.state && len(sends(p)) == c.sends
			})
			r := e.row(id)
			if c.state == "parked" && (r.cause != "lookups_exhausted" || r.lookups != 2) {
				t.Errorf("%s: the message is %+v, want parked after its two lookups", c.name, r)
			}
			asked := lookups(p)
			if len(asked) == 0 {
				t.Fatalf("%s: no status lookup", c.name)
			}
			// The first lookup is due the attempt timeout of the worker plus the settle time after the claim, which comes
			// a moment before the partner gets the request; OC01-T01 reads the settle time of the registration.
			if wait := asked[0].At.Sub(sends(p)[0].At); wait < attemptTimeout {
				t.Errorf("%s: the first lookup came %s after the request, want at least the attempt timeout %s", c.name, wait, attemptTimeout)
			}
			for _, l := range asked {
				if l.Method != http.MethodGet || len(l.Body) != 0 || l.Header.Get("Idempotency-Key") != key || l.Path != "/v1/orders/status" {
					t.Errorf("%s: the lookup is %s %s with the key %q and %d body bytes, want GET /v1/orders/status with the key of the message and no body",
						c.name, l.Method, l.Path, l.Header.Get("Idempotency-Key"), len(l.Body))
				}
			}
		}
	})

	t.Run("ST-SUP-RC36-OC03-T01 An unverified partner gets no request and a redirect is not followed", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		// A proxy that HTTPS_PROXY or HTTP_PROXY names gets no connection: the client goes only to the origin. net/http
		// reads the proxy environment once per process, so the check runs in a new process of this test binary that
		// starts with the environment set. The origin is a name that does not resolve, so a client that follows the
		// environment would connect to the proxy and one that does not ends the attempt as not sent.
		if os.Getenv(proxyChild) != "" {
			elsewhere := partners.Targets{orders: {Origin: "https://partner.invalid:8443", CAFile: e.partner(orders, false).Targets()[orders].CAFile}}
			id, _ := e.stage(orders, `{"id":"o-0"}`)
			e.run(elsewhere, time.Hour, 10*time.Second, func() bool { return e.row(id).code != "" })
			if r := e.row(id); r.state != "pending" || r.code != "delivery-not-sent" {
				t.Fatalf("the message to an origin that does not resolve is %+v, want pending as not sent", r)
			}
			return
		}
		proxy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		var proxied atomic.Int32
		go func() {
			for {
				c, err := proxy.Accept()
				if err != nil {
					return
				}
				proxied.Add(1)
				c.Close()
			}
		}()
		child := exec.Command(os.Args[0], "-test.run=^TestPartnerDestinations$/^ST-SUP-RC36-OC03-T01", "-test.count=1", "-test.v")
		child.Env = append(os.Environ(), proxyChild+"=1", "NO_PROXY=", "no_proxy=")
		for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
			child.Env = append(child.Env, name+"=http://"+proxy.Addr().String())
		}
		out, err := child.CombinedOutput()
		if n := proxied.Load(); n != 0 {
			t.Fatalf("the proxy of the environment got %d connections, want none", n)
		}
		if err != nil {
			t.Fatalf("the test process with a proxy in its environment failed: %v\n%s", err, out)
		}
		untrusted := e.partner(orders, true)
		id, _ := e.stage(orders, `{"id":"o-1"}`)
		e.run(untrusted.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(id).code == "delivery-refused" })
		if r := e.row(id); r.state != "pending" || len(untrusted.Requests()) != 0 {
			t.Fatalf("the message to an untrusted partner is %+v with %d requests, want pending as refused and no request", r, len(untrusted.Requests()))
		}
		p := e.partner(orders, false)
		p.Answer(partnertest.Answer{Status: http.StatusFound, Header: http.Header{"Location": {"/v1/elsewhere"}}})
		id, _ = e.stage(orders, `{"id":"o-2"}`)
		e.run(p.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(id).state == "parked" })
		if r := e.row(id); r.cause != "refused" || len(p.Requests()) != 1 || p.Requests()[0].Path != "/v1/orders" {
			t.Fatalf("the redirected message is %+v after %d requests, want parked as refused after one request", r, len(p.Requests()))
		}
	})

	t.Run("ST-SUP-RC36-OC04-T01 A slow partner ends the attempt at the timeout as an unknown outcome", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		p := e.partner(orders, false)
		p.Answer(partnertest.Answer{Hold: 5 * time.Second}, partnertest.Answer{Status: http.StatusCreated})
		id, key := e.stage(orders, `{"id":"o-1"}`)
		// started is before the worker starts, so before the client starts the timeout of the first attempt.
		started := time.Now()
		w := e.run(p.Targets(), time.Hour, 15*time.Second, func() bool { return e.row(id).state == "done" })
		got := p.Requests()
		if len(got) != 2 || got[1].Header.Get("Idempotency-Key") != key || w.Stats().UnknownOutcomes != 1 {
			t.Fatalf("the held message got %d requests and %d unknown outcomes, want two requests with one key after one unknown outcome", len(got), w.Stats().UnknownOutcomes)
		}
		// The first attempt ends at the destination's timeout of 2s, not at the 5s hold of the partner. The client starts
		// the timeout before it connects, and the partner records At only after the TLS handshake, so the lower bound is
		// from started, which is before the attempt starts: the second request comes only after the first attempt ends.
		// The gap between the two requests that the partner got gives the upper bound.
		if since := got[1].At.Sub(started); since < timeout {
			t.Fatalf("the second request came %s after the worker started, want at least the timeout of 2s", since)
		}
		if gap := got[1].At.Sub(got[0].At); gap >= 5*time.Second {
			t.Fatalf("the second request came %s after the first, want less than the 5s hold", gap)
		}
		// A refused connection: no byte reaches the partner, so the attempt is marked as not sent.
		closed, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := closed.Addr().String()
		closed.Close()
		refused := partners.Targets{orders: {Origin: "https://" + address, CAFile: p.Targets()[orders].CAFile}}
		id, _ = e.stage(orders, `{"id":"o-2"}`)
		e.run(refused, time.Hour, 10*time.Second, func() bool { return e.row(id).code == "delivery-not-sent" })
		if r := e.row(id); r.state != "pending" {
			t.Fatalf("the message to a refused connection is %+v, want pending as not sent", r)
		}
	})

	t.Run("ST-SUP-RC36-OC05-T01 The partner's body and headers reach no record or log", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		p := e.partner(orders, false)
		big := bytes.Repeat([]byte("b"), 1<<20)
		p.Answer(partnertest.Answer{Status: http.StatusBadRequest, Body: []byte("secret-body-7"), Header: http.Header{"X-Debug": {"secret-header-7"}}},
			partnertest.Answer{Status: http.StatusOK, Body: big})
		refused, _ := e.stage(orders, `{"id":"o-1"}`)
		e.run(p.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(refused).state == "parked" })
		done, _ := e.stage(orders, `{"id":"o-2"}`)
		e.run(p.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(done).state == "done" })
		if r := e.row(refused); r.cause != "refused" {
			t.Fatalf("the message answered 400 is %+v, want parked as refused", r)
		}
		logs := e.logs.all()
		if len(logs) == 0 {
			t.Fatal("the parked message gave no alert")
		}
		stored := e.queueText() + strings.Join(logs, "\n")
		for _, secret := range []string{"secret-body-7", "secret-header-7"} {
			if strings.Contains(stored, secret) {
				t.Fatalf("%s reached the queue or a log record", secret)
			}
		}
		// The client reads at most 64 KiB of an answer body and discards the rest.
		p.Answer(partnertest.Answer{Status: http.StatusOK, Body: big})
		client, err := httpclient.New(httpclient.Options{BaseURL: p.Targets()[orders].Origin, CAFile: p.Targets()[orders].CAFile, Timeout: timeout, IdempotencyKey: httpclient.KeyAllowed, Partner: true})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		response, err := client.Do(e.ctx, http.MethodPost, "/v1/orders", http.Header{"Content-Type": {"application/json"}}, []byte(`{}`))
		if err != nil || response.StatusCode != http.StatusOK || len(response.Body) > httpclient.MaxPartnerResponseBytes {
			t.Fatalf("the client read %d bytes of a 1 MiB answer (%v), want at most %d", len(response.Body), err, httpclient.MaxPartnerResponseBytes)
		}
	})

	t.Run("ST-SUP-RC36-OC06-T01 A credential is read from a private mounted file on each request", func(t *testing.T) {
		e := newEnv(t)
		name := e.credential("t-1", 0o400)
		p := e.partner(orders, false)
		first, _ := e.stage(orders, `{"id":"o-1"}`)
		w, err := e.newWorker(p.Targets(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(e.ctx)
		ended := make(chan error, 1)
		go func() { ended <- w.Run(ctx) }()
		wait := func(id uuid.UUID, done func(row) bool) {
			t.Helper()
			deadline := time.Now().Add(10 * time.Second)
			for !done(e.row(id)) {
				if time.Now().After(deadline) {
					t.Fatalf("the message is %+v", e.row(id))
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		wait(first, func(r row) bool { return r.state == "done" })
		e.credential("t-2", 0o400)
		second, _ := e.stage(orders, `{"id":"o-2"}`)
		wait(second, func(r row) bool { return r.state == "done" })
		if err := os.Chmod(name, 0o644); err != nil {
			t.Fatal(err)
		}
		third, _ := e.stage(orders, `{"id":"o-3"}`)
		wait(third, func(r row) bool { return r.code == "delivery-refused" })
		cancel()
		<-ended
		got := p.Requests()
		if len(got) != 2 || got[0].Header.Get("Authorization") != "Bearer t-1" || got[1].Header.Get("Authorization") != "Bearer t-2" {
			t.Fatalf("the partner got %d requests, want two with Bearer t-1 then Bearer t-2", len(got))
		}
		if r := e.row(third); r.state != "pending" {
			t.Fatalf("the message with a credential file of mode 0644 is %+v, want pending and not sent", r)
		}
		// The worker does not start with a file that is not private, a file of more than 8 KiB, nor with no setting.
		for _, c := range []struct {
			name  string
			setup func()
		}{{"mode 0644", func() {}}, {"more than 8 KiB", func() {
			// A token that passes its pattern after the trim, in a file one byte over the bound of 8 KiB.
			name := e.credential("t-2", 0o600)
			if err := os.WriteFile(name, append([]byte("t-2"), bytes.Repeat([]byte(" "), 8<<10-2)...), 0o600); err != nil {
				t.Fatal(err)
			}
		}}, {"no setting", func() {
			for _, d := range partners.Names {
				t.Setenv(setting(d), "")
			}
		}}} {
			c.setup()
			_, err := e.newWorker(p.Targets(), time.Hour)
			if err == nil || !strings.Contains(err.Error(), setting(orders)) || strings.Contains(err.Error(), "t-2") {
				t.Fatalf("%s: the worker start gave %v, want a refusal that names %s and not the token", c.name, err, setting(orders))
			}
		}
	})

	t.Run("ST-SUP-RC36-OC07-T01 Each partner answer moves the message to the state that the outbox gives it", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		cases := []struct {
			destination string
			answers     []int
			state       string
			cause       string
			sends       int
		}{
			{orders, []int{201}, "done", "", 1},
			{orders, []int{429}, "pending", "", 1},
			{orders, []int{503}, "pending", "", 1},
			{orders, []int{409}, "pending", "", 1},
			{orders, []int{422}, "parked", "refused", 1},
			{orders, []int{301}, "parked", "refused", 1},
			{orders, []int{500, 201}, "done", "", 2},
			{orders, []int{408}, "pending", "", 1},
			{orders, []int{425}, "pending", "", 1},
			{orders, []int{502}, "pending", "", 1},
			{orders, []int{504}, "pending", "", 1},
			{plain, []int{409}, "parked", "refused", 1},
			// A gateway answer at a destination that is not idempotent is an unknown outcome: the status lookup
			// (which answers 404 here) decides, and the message parks after two lookups, never sent again.
			{plain, []int{502}, "parked", "lookups_exhausted", 1},
			{plain, []int{504}, "parked", "lookups_exhausted", 1},
			{plain, []int{503}, "pending", "", 1},
		}
		for _, c := range cases {
			p := e.partner(c.destination, false)
			for _, status := range c.answers {
				answer := partnertest.Answer{Status: status}
				if status == 301 {
					answer.Header = http.Header{"Location": {"/v1/elsewhere"}}
				}
				p.Answer(answer)
			}
			// The previous worker stopped while a claim could still be
			// in flight. Keep its cancelled connections out of this
			// case. Wait for their backends before staging the message.
			// newWorker sets the usual pool size for the entire case.
			e.worker.SetMaxIdleConns(0)
			e.settled()
			if open := e.worker.Stats().OpenConnections; open != 0 {
				t.Fatalf("a stopped worker still has %d open connections", open)
			}
			before := len(e.logs.all())
			id, key := e.stage(c.destination, `{"id":"o-1"}`)
			// An unknown outcome waits the retry wait before each lookup, so the cases that end after two lookups
			// wait 50ms, where a resend would show at once.
			retry, limit := time.Hour, 10*time.Second
			if c.cause == "lookups_exhausted" {
				retry, limit = 50*time.Millisecond, 30*time.Second
			}
			e.run(p.Targets(), retry, limit, func() bool {
				r := e.row(id)
				return r.state == c.state && len(sends(p)) == c.sends && (c.state != "pending" || r.code != "")
			})
			time.Sleep(300 * time.Millisecond)
			r := e.row(id)
			got := sends(p)
			if r.state != c.state || r.cause != c.cause || len(got) != c.sends {
				t.Errorf("%s answered %v: the message is %+v after %d requests, want %s (%s) after %d", c.destination, c.answers, r, len(got), c.state, c.cause, c.sends)
			}
			for _, request := range got {
				if request.Header.Get("Idempotency-Key") != key {
					t.Errorf("%s answered %v: a request carries another key", c.destination, c.answers)
				}
			}
			if c.state == "parked" && len(e.logs.all()) == before {
				t.Errorf("%s answered %v: the parked message gave no alert", c.destination, c.answers)
			}
		}
	})

	t.Run("ST-SUP-RC36-OC08-T01 The emitted fake partner records requests and plays each answer", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		p := e.partner(plain, false)
		if host, _, _ := net.SplitHostPort(p.Addr().String()); host != "127.0.0.1" {
			t.Fatalf("the fake partner listens on %s, want the loopback address", p.Addr())
		}
		p.Lookup(partnertest.Acted)
		p.Answer(partnertest.Answer{Status: http.StatusCreated}, partnertest.Answer{Hold: 3 * time.Second}, partnertest.Answer{Drop: true})
		for i, want := range []string{"done", "done", "done"} {
			id, key := e.stage(plain, fmt.Sprintf(`{"n":%d}`, i))
			e.run(p.Targets(), time.Hour, 20*time.Second, func() bool { return e.row(id).state == want })
			got := sends(p)
			if len(got) != i+1 || got[i].Header.Get("Idempotency-Key") != key || string(got[i].Body) != fmt.Sprintf(`{"n":%d}`, i) {
				t.Fatalf("request %d is not recorded with its key and its body", i)
			}
			if i > 0 && (len(lookups(p)) < i || e.row(id).attempts != 1) {
				t.Fatalf("message %d: the hold or the drop did not end in an unknown outcome that the lookup reconciled as acted: %+v", i, e.row(id))
			}
		}
	})

	t.Run("ST-SUP-RC36-OC09-T01 Every attempt and every lookup carry the same derived key", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		p := e.partner(orders, false)
		p.Answer(partnertest.Answer{Drop: true}, partnertest.Answer{Status: http.StatusCreated})
		id, key := e.stage(orders, `{"id":"o-1"}`)
		e.run(p.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(id).state == "done" })
		got := sends(p)
		if len(got) != 2 || !hexKey.MatchString(key) || got[0].Header.Get("Idempotency-Key") != key || got[1].Header.Get("Idempotency-Key") != key {
			t.Fatalf("the idempotent destination got %d requests, want two with the derived key %s", len(got), key)
		}
		q := e.partner(plain, false)
		q.Answer(partnertest.Answer{Drop: true})
		q.Lookup(partnertest.Acted)
		id, key = e.stage(plain, `{"id":"o-2"}`)
		e.run(q.Targets(), time.Hour, 15*time.Second, func() bool { return e.row(id).state == "done" })
		all := q.Requests()
		if len(sends(q)) != 1 || len(lookups(q)) == 0 {
			t.Fatalf("the destination that is not idempotent got %d requests and %d lookups, want one request and a lookup", len(sends(q)), len(lookups(q)))
		}
		for _, r := range all {
			if r.Header.Get("Idempotency-Key") != key {
				t.Fatalf("a request or a lookup carries %q, want the derived key %s", r.Header.Get("Idempotency-Key"), key)
			}
		}
	})

	t.Run("ST-SUP-RC36-OC10-T01 A request carries the effect payload as canonical JSON", func(t *testing.T) {
		e := newEnv(t)
		e.credential("t-1", 0o400)
		p := e.partner(orders, false)
		id, _ := e.stage(orders, `{"qty": 2, "id": "o-1"}`)
		e.run(p.Targets(), time.Hour, 10*time.Second, func() bool { return e.row(id).state == "done" })
		got := p.Requests()
		if len(got) != 1 || got[0].Method != http.MethodPost || got[0].Path != "/v1/orders" ||
			got[0].Header.Get("Content-Type") != "application/json" || string(got[0].Body) != `{"id":"o-1","qty":2}` {
			t.Fatalf("the partner got %+v, want one POST /v1/orders of application/json with the body {\"id\":\"o-1\",\"qty\":2}", got)
		}
	})
}
