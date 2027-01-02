package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/google/uuid"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/audit/auditoutbox"
	"github.com/910-software-solutions/stego/registry/runtime/audit/auditsink"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn/pgadapter"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// recordingSink is the audit sink of the test: it keeps each event and each anchor that the outbox delivers.
type recordingSink struct {
	mu      sync.Mutex
	events  []audit.Event
	anchors []audit.Anchor
}

func (s *recordingSink) Append(_ context.Context, events []audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, events...)
	return nil
}

func (s *recordingSink) Anchor(_ context.Context, a audit.Anchor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.anchors = append(s.anchors, a)
	return nil
}

func (s *recordingSink) counts() (events, anchors int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events), len(s.anchors)
}

// deliveries are the effects that the destination notify of the test got, each with its tenant.
type deliveries struct {
	mu      sync.Mutex
	tenants []string
	// given is the audit sink that Start gave NewWorker, the system of the worker settings.
	given audit.Sink
}

func (d *deliveries) handler(_ context.Context, _ *sql.Tx, delivery outbox.Delivery) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tenants = append(d.tenants, delivery.Tenant.ID())
	return nil
}

func (d *deliveries) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.tenants...)
}

// workerParts are the parts of the worker and controller modes of the test service, as the generated outbox,
// authorization and audit packages give them.
func workerParts(sink audit.Sink, notify *deliveries) WorkerParts {
	return WorkerParts{
		NewWorker: func(queue *outbox.Queue, config outbox.WorkerConfig, given audit.Sink) (*outbox.Worker, error) {
			notify.mu.Lock()
			notify.given = given
			notify.mu.Unlock()
			w, err := outbox.NewWorker(queue, config)
			if err != nil {
				return nil, err
			}
			destination, err := audit.NewDestination(sink)
			if err != nil {
				return nil, err
			}
			adapter, err := auditoutbox.NewSink(destination)
			if err != nil {
				return nil, err
			}
			if err := w.Register(adapter.Destination()); err != nil {
				return nil, err
			}
			return w, w.Register(outbox.Destination{Name: "notify", Idempotent: true, Handler: notify.handler})
		},
		NewRelay: func(ctx context.Context, db *sql.DB, relationships authz.Relationships, w *outbox.Worker,
			meter metric.MeterProvider, logger otellog.LoggerProvider) (*authz.Relay, error) {
			relay, err := authz.NewRelay(authz.RelayConfig{Name: "authz-relay", Relations: relayRelations, Relationships: relationships, DB: db,
				Schema: "stego", Owners: map[string]authz.Owner{"order": {Schema: "public", Table: "orders", Key: "id"}}, Meter: meter, Logger: logger})
			if err != nil {
				return nil, err
			}
			if err := relay.Check(ctx); err != nil {
				return nil, err
			}
			return relay, w.Register(relay.Destination())
		},
		WatchInterval: time.Second,
		AuditJobs: func(of audit.LeaseOf, tenants audit.TenantsOf, db *sql.DB, q audit.Enqueuer) (*audit.Anchorer, *audit.Maintainer, error) {
			anchorer, err := audit.NewAnchorer(audit.AnchorConfig{Period: time.Hour, Lease: of, Tenants: tenants, DB: db, Outbox: q})
			if err != nil {
				return nil, nil, err
			}
			maintainer, err := audit.NewMaintainer(audit.MaintainConfig{Lease: of, DB: db, Outbox: q})
			return anchorer, maintainer, err
		},
		AnchorPeriod: time.Hour, RetentionMonths: 12,
		TenantSchema: "stego",
	}
}

// loginURL is the URL of a login of role on the database of the fixture.
func (f *fixture) loginURL(role string) string {
	u := mustURL(f.t, f.database)
	u.User = url.UserPassword(role, rolePassword)
	return u.String()
}

// eventually waits until ok holds, at most 30 s.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("after 30 s: %s", what)
}

func TestWorkers(t *testing.T) {
	t.Run("ST-SUP-RP14-LC04-T01 Start runs the workers of the selected modes, and Shutdown stops them once", func(t *testing.T) {
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
			t.Fatal(err)
		}
		// What the tenancy component's role migration gives, and a provisioned tenant: logins of the worker and the
		// relay roles, the worker role's grant on the token column of the protected table, and the tenant t1 in the
		// tenant list that Migrate made.
		for _, statement := range []string{
			"ALTER ROLE " + f.worker + " LOGIN PASSWORD '" + rolePassword + "'",
			"ALTER ROLE " + f.relay + " LOGIN PASSWORD '" + rolePassword + "'",
			"GRANT SELECT, UPDATE (authz_token) ON public.orders TO " + f.worker,
			"INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1')",
			"INSERT INTO public.orders (tenant_id, id, status) VALUES ('t1', 'o1', 'open')",
		} {
			if _, err := f.admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		relate(t, f, endpoint, key, "order", "o1", "owner", "user:u-7")
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		sink, notify := &recordingSink{}, &deliveries{}
		orders := orderEntity(t)
		p := parts([]command.Declared{orders}, nil)
		p.Workers = workerParts(sink, notify)
		svc, err := New(ctx, settings, p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		workerSettings := WorkerSettings{WorkerDatabaseURL: f.loginURL(f.worker), RelayDatabaseURL: f.loginURL(f.relay)}
		fast := outbox.DefaultWorkerConfig()
		fast.PollInterval = 20 * time.Millisecond
		leases := lease.Settings{TTL: 3 * time.Second, Renew: time.Second, Retry: 200 * time.Millisecond}

		// A selection that runs the worker mode with no connection string of the worker role is refused by its name.
		if _, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Worker}}); err == nil || !strings.Contains(err.Error(), WorkerDatabaseURLSetting) || strings.Contains(err.Error(), rolePassword) {
			t.Fatalf("Start of the worker mode with no worker role gave %v", err)
		}
		// A worker mode whose audit sink setting is not valid is refused by the setting's name (ST-SUP-RP05-LC17).
		badSink := workerSettings
		badSink.AuditSink = auditsink.Settings{TokenFile: "/run/token"}
		if _, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Worker}, Workers: badSink}); err == nil || !strings.Contains(err.Error(), auditsink.TokenFileSetting) {
			t.Fatalf("Start of the worker mode with a bad audit sink setting gave %v", err)
		}
		// The api mode alone starts no worker and holds no lease.
		api, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.API}})
		if err != nil {
			t.Fatal(err)
		}
		if api.Worker() != nil || api.Relay() != nil || api.Periodic() != nil || api.Holds() {
			t.Fatal("the api mode started a component of another mode")
		}
		if err := api.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}

		// One command with an effect and a tuple write, before any worker runs: its messages wait in the outbox.
		cmd, err := command.NewCommand(command.CommandSpec[struct{}]{Name: "share-order", Writes: []command.Declared{orders},
			Probe:        func(*probe.Probe) struct{} { return struct{}{} },
			Destinations: []command.Destination{{Name: "notify", Idempotent: true, Effects: []string{"order.shared"}}},
			Relations:    []authz.Relation{{ResourceType: "order", Name: "owner"}},
			Permission:   "view", Resource: &command.Resource{Type: "order",
				Token:   "SELECT authz_token FROM public.orders WHERE tenant_id = $1 AND id = $2 FOR SHARE",
				ValidID: func(id string) bool { return id != "" }}})
		if err != nil {
			t.Fatal(err)
		}
		t1 := mustTenant(t, "t1")
		fingerprint, err := idempotency.Fingerprint("POST", "/orders/o1/share", []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := command.Run(ctx, svc.Commands(), cmd, command.Request{Tenant: t1, Principal: mustPrincipal(t, "user:u-7"),
			Key: "k-share", Fingerprint: fingerprint, Body: []byte(`{}`), Resource: "o1"},
			func([]byte) (struct{}, error) { return struct{}{}, nil },
			func(ctx context.Context, _ struct{}, h *command.Handle[struct{}]) (idempotency.Response, error) {
				repo, err := command.Repo(h, orders)
				if err != nil {
					return idempotency.Response{}, err
				}
				o1, err := repo.GetForUpdate(ctx, "o1")
				if err != nil {
					return idempotency.Response{}, err
				}
				if _, err := repo.Update(ctx, o1, order{ID: "o1", Status: "shared"}); err != nil {
					return idempotency.Response{}, err
				}
				resource, err := authz.NewResource(t1, "order", "o1")
				if err != nil {
					return idempotency.Response{}, err
				}
				if _, err := h.Authz().Relate(ctx, o1, authz.Tuple{Resource: resource, Relation: "owner",
					Subject: authz.Subject{Type: "user", ID: "u-8"}}); err != nil {
					return idempotency.Response{}, err
				}
				payload, _ := json.Marshal(map[string]string{"order": "o1"})
				if err := h.Effects().Stage(ctx, "notify", "order.shared", o1, payload); err != nil {
					return idempotency.Response{}, err
				}
				return idempotency.Response{Status: 200, Body: []byte(`{}`)}, nil
			}); err != nil {
			t.Fatalf("the command gave %v", err)
		}
		// A partition of the default sink is missing, as when a month passed since the migration.
		const sinkMonths = `SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
			WHERE i.inhparent = 'stego_audit_sink.entries'::regclass AND c.relname ~ '^entries_p[0-9]{6}$'`
		if _, err := f.admin.ExecContext(ctx, `DO $$ BEGIN EXECUTE 'DROP TABLE stego_audit_sink.entries_p' || to_char((now() AT TIME ZONE 'UTC') + interval '2 months', 'YYYYMM'); END $$`); err != nil {
			t.Fatal(err)
		}
		// All modes: the outbox worker on the worker role's pool, the relay on the relay role's pool, and the audit
		// jobs under the controller lease.
		all, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.All}, Workers: workerSettings,
			Holder: "replica-a", LeaseSettings: leases, WorkerConfig: &fast})
		if err != nil {
			t.Fatal(err)
		}
		// With no sink URL the worker gets the default sink, the table in the service database (ST-SUP-RP05-LC15).
		notify.mu.Lock()
		given := notify.given
		notify.mu.Unlock()
		if _, ok := given.(*auditsink.TableSink); !ok {
			t.Fatalf("Start gave NewWorker the audit sink %T, want the default table", given)
		}
		shutdownDone := false
		t.Cleanup(func() {
			if !shutdownDone {
				_ = all.Shutdown(ctx)
			}
		})
		var role string
		if err := all.workerDB.QueryRowContext(ctx, "SELECT current_user").Scan(&role); err != nil || role != f.worker {
			t.Fatalf("the outbox worker connects as %q, want the worker role %s: %v", role, f.worker, err)
		}
		if err := all.relayDB.QueryRowContext(ctx, "SELECT current_user").Scan(&role); err != nil || role != f.relay {
			t.Fatalf("the relay connects as %q, want the relay role %s: %v", role, f.relay, err)
		}
		eventually(t, "the replica holds the controller lease", all.Holds)
		// The api mode is ready only once its server accepts: the readiness names it until then.
		if err := all.Ready(ctx); err == nil || !strings.Contains(err.Error(), "api") || strings.Contains(err.Error(), "worker:") {
			t.Fatalf("the readiness before the server accepts gave %v, want only the api mode not ready", err)
		}
		server := httptest.NewUnstartedServer(all.Handler())
		server.Listener = all.Readiness().Listener(server.Listener)
		server.Start()
		t.Cleanup(server.Close)
		eventually(t, "every selected mode is ready", func() bool { return all.Ready(ctx) == nil })
		response, err := server.Client().Get(server.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != 200 || strings.TrimSpace(string(body)) != "ready" {
			t.Fatalf("/readyz gave %d %s", response.StatusCode, body)
		}

		// The effect is delivered, the relay writes the relationship to SpiceDB and stores its token on the row, the
		// audit row reaches the sink, and the anchor job anchors the tenant's chain.
		eventually(t, "the effect is delivered in the tenant t1", func() bool {
			got := notify.list()
			return len(got) == 1 && got[0] == "t1"
		})
		conn, err := DialSpiceDB(spice)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		o1, err := authz.ResourceID(t1, "o1")
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, "the relay writes order:o1#owner@user:u-8 to SpiceDB", func() bool {
			answer, err := v1.NewPermissionsServiceClient(conn).CheckPermission(ctx, &v1.CheckPermissionRequest{
				Consistency: &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
				Resource:    &v1.ObjectReference{ObjectType: "order", ObjectId: o1}, Permission: "view",
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: "u-8"}}})
			return err == nil && answer.GetPermissionship() == v1.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION
		})
		eventually(t, "the relay stores the token on the row", func() bool {
			var token string
			return f.admin.QueryRowContext(ctx, "SELECT authz_token FROM public.orders WHERE tenant_id = 't1' AND id = 'o1'").Scan(&token) == nil && token != ""
		})
		eventually(t, "the audit row of the command reaches the sink", func() bool { events, _ := sink.counts(); return events >= 1 })
		// The chain of t1 holds the command's row and no stored boundary, so the run of the anchor job at the start
		// of the lease anchors it at once.
		eventually(t, "the anchor job anchors the chain of t1", func() bool { _, anchors := sink.counts(); return anchors >= 1 })
		sink.mu.Lock()
		anchored := sink.anchors[0]
		sink.mu.Unlock()
		if anchored.Tenant != "t1" || anchored.Count < 1 {
			t.Fatalf("the anchor is %+v, want one of t1 with the row count", anchored)
		}
		if stats, ok := all.Periodic().Stats(AnchorJobName); !ok || stats.Runs < 1 {
			t.Fatalf("the periodic component ran the anchor job %d times, want at least once at start", stats.Runs)
		}
		// The two jobs start at once, so the maintenance may end after the anchor that the test waited for.
		eventually(t, "the periodic component runs the maintenance once at start", func() bool {
			stats, ok := all.Periodic().Stats(MaintainJobName)
			return ok && stats.Runs >= 1
		})
		if stats, _ := all.Periodic().Stats(MaintainJobName); stats.LastFailed {
			t.Fatal("the last maintenance failed")
		}
		// The same job keeps the default sink: it made the partition that was missing at the start (ST-SUP-RP05-LC15).
		var partitions int
		if err := f.admin.QueryRowContext(ctx, sinkMonths).Scan(&partitions); err != nil || partitions != 4 {
			t.Fatalf("the default sink has %d partitions of months after the maintenance: %v, want 4", partitions, err)
		}

		// A second replica of the controller mode does not take the lease while the first holds it.
		other, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Controller}, Holder: "replica-b", LeaseSettings: leases})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Shutdown(ctx) })
		time.Sleep(time.Second)
		if other.Holds() {
			t.Fatal("two replicas hold the controller lease")
		}
		if stats, _ := other.Periodic().Stats(AnchorJobName); stats.Runs != 0 {
			t.Fatalf("the replica with no lease ran the anchor job %d times", stats.Runs)
		}

		// A stopped worker makes the worker mode not ready, and names the component.
		worker := all.Worker()
		worker.StopClaiming()
		eventually(t, "the readiness names the stopped outbox worker", func() bool {
			err := all.Ready(ctx)
			return err != nil && strings.Contains(err.Error(), "worker:") && strings.Contains(err.Error(), OutboxWorkerName)
		})

		// Shutdown stops every component once and releases the lease, which the other replica then takes.
		first := all.Shutdown(ctx)
		shutdownDone = true
		if first != nil {
			t.Fatalf("Shutdown gave %v", first)
		}
		if err := all.Shutdown(ctx); !errors.Is(err, first) && err != first {
			t.Fatalf("a second Shutdown gave %v, want the first result", err)
		}
		if all.Holds() {
			t.Fatal("the replica holds the lease after Shutdown")
		}
		for _, c := range all.components {
			if c.running.Load() {
				t.Fatalf("the component %s runs after Shutdown", c.name)
			}
		}
		if err := all.workerDB.PingContext(ctx); err == nil {
			t.Fatal("the worker role's pool is open after Shutdown")
		}
		if err := all.Ready(ctx); err == nil {
			t.Fatal("the replica is ready after Shutdown")
		}
		eventually(t, "the other replica takes the released lease", other.Holds)
	})

	t.Run("ST-SUP-RP14-LC04-T01 ReadWorkerSettings reads the worker and relay connection strings by their fixed names", func(t *testing.T) {
		t.Setenv(WorkerDatabaseURLSetting, "postgres://worker:marker-w@db/x")
		t.Setenv(RelayDatabaseURLSetting, "postgres://relay:marker-r@db/x")
		s, err := ReadWorkerSettings(true)
		if err != nil || s.WorkerDatabaseURL != "postgres://worker:marker-w@db/x" || s.RelayDatabaseURL != "postgres://relay:marker-r@db/x" {
			t.Fatalf("ReadWorkerSettings gave %+v, %v", s, err)
		}
		file := writeFile(t, "worker.url", []byte("postgres://worker:marker-f@db/x\n"))
		t.Setenv(WorkerDatabaseURLSetting, "")
		t.Setenv(WorkerDatabaseURLFileSetting, file)
		t.Setenv(RelayDatabaseURLSetting, "")
		if s, err := ReadWorkerSettings(false); err != nil || s.WorkerDatabaseURL != "postgres://worker:marker-f@db/x" || s.RelayDatabaseURL != "" {
			t.Fatalf("ReadWorkerSettings from the file gave %+v, %v", s, err)
		}
		if _, err := ReadWorkerSettings(true); err == nil || !strings.Contains(err.Error(), RelayDatabaseURLSetting) {
			t.Fatalf("ReadWorkerSettings with no relay setting gave %v", err)
		}
		// The audit sink settings are read with the worker settings, and a bad one is refused by its name.
		t.Setenv(auditsink.URLSetting, "http://collector.test/v1/logs")
		if _, err := ReadWorkerSettings(false); err == nil || !strings.Contains(err.Error(), auditsink.URLSetting) {
			t.Fatalf("ReadWorkerSettings with an http sink URL gave %v", err)
		}
		t.Setenv(auditsink.URLSetting, "")
		t.Setenv(WorkerDatabaseURLFileSetting, "")
		if _, err := ReadWorkerSettings(false); err == nil || !strings.Contains(err.Error(), WorkerDatabaseURLSetting) || strings.Contains(err.Error(), "marker") {
			t.Fatalf("ReadWorkerSettings with no worker setting gave %v", err)
		}
	})
}

// relayRelations are the relations that the relay of the tests may write: those of spiceSchema.
var relayRelations = []authz.Relation{{ResourceType: "order", Name: "owner"}, {ResourceType: "service", Name: "operator"},
	{ResourceType: "outbox_destination", Name: "operator"}}

func TestWorkerPoolIdle(t *testing.T) {
	t.Run("ST-SUP-RP14-LC04-T04 The worker role's pool keeps its connections between the poll cycles under steady load", func(t *testing.T) {
		// The pool bounds of the adapter's defaults: no bound variable of the process reaches the test.
		for _, name := range []string{"STEGO_DATABASE_MAX_OPEN_CONNECTIONS", maxIdleConnectionsSetting} {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			"ALTER ROLE " + f.worker + " LOGIN PASSWORD '" + rolePassword + "'",
			"INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1')",
		} {
			if _, err := f.admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		var delivered atomic.Int64
		p := parts([]command.Declared{orderEntity(t)}, nil)
		// The pool bounds that the PostgreSQL adapter reads from the process environment, as pgadapter.TenantConfig
		// gives them: an open bound of 16 and an idle bound of 4 when no variable is set.
		p.TenantConfig = func(dsn string) (pgconn.Config, error) {
			bounds, err := pgadapter.ReadPoolSettings()
			if err != nil {
				return pgconn.Config{}, err
			}
			return pgconn.Config{DSN: dsn, InsecureLoopback: true, Pool: pgconn.PoolBounds{MaxOpen: bounds.MaxOpen,
				MaxIdle: bounds.MaxIdle, MaxLifetime: bounds.MaxLifetime, MaxIdleTime: bounds.MaxIdleTime}}, nil
		}
		p.Workers = WorkerParts{
			NewWorker: func(queue *outbox.Queue, config outbox.WorkerConfig, _ audit.Sink) (*outbox.Worker, error) {
				w, err := outbox.NewWorker(queue, config)
				if err != nil {
					return nil, err
				}
				return w, w.Register(outbox.Destination{Name: "notify", Idempotent: true,
					Handler: func(context.Context, *sql.Tx, outbox.Delivery) error {
						time.Sleep(5 * time.Millisecond)
						delivered.Add(1)
						return nil
					}})
			},
			AnchorPeriod: time.Hour, RetentionMonths: 12, TenantSchema: "stego",
		}
		svc, err := New(ctx, settings, p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		t1 := mustTenant(t, "t1")

		// run starts the worker mode with 8 claim slots, enqueues 8 messages each 20 ms for 3 s, waits until each
		// is delivered, and gives the pool statistics of the worker role's pool and the distinct backends of the
		// worker role that pg_stat_activity showed meanwhile.
		run := func(name string) (sql.DBStats, int) {
			config := outbox.DefaultWorkerConfig()
			config.Concurrency, config.PollInterval = 8, 20*time.Millisecond
			w, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Worker},
				Workers: WorkerSettings{WorkerDatabaseURL: f.loginURL(f.worker)}, WorkerConfig: &config})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			defer func() { _ = w.Shutdown(ctx) }()
			backends := map[string]bool{}
			stop := make(chan struct{})
			sampled := make(chan struct{})
			go func() {
				defer close(sampled)
				for {
					select {
					case <-stop:
						return
					case <-time.After(5 * time.Millisecond):
					}
					rows, err := f.admin.QueryContext(ctx, `SELECT pid::text || '@' || backend_start::text FROM pg_catalog.pg_stat_activity WHERE usename = $1`, f.worker)
					if err != nil {
						continue
					}
					for rows.Next() {
						var b string
						if rows.Scan(&b) == nil {
							backends[b] = true
						}
					}
					rows.Close()
				}
			}()
			start, sent := delivered.Load(), int64(0)
			for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				tx, err := tenant.Begin(ctx, svc.pool, t1, nil)
				if err != nil {
					t.Fatal(err)
				}
				messages := make([]outbox.Message, 8)
				for i := range messages {
					id := uuid.New()
					messages[i] = outbox.Message{ID: id, Destination: "notify", ResourceKey: id.String(), Kind: "order.shared",
						Payload: json.RawMessage(`{}`), Idempotent: true}
				}
				if err := svc.Queue().Enqueue(ctx, tx, messages...); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				sent += int64(len(messages))
			}
			eventually(t, name+": each message is delivered", func() bool { return delivered.Load()-start >= sent })
			close(stop)
			<-sampled
			return w.workerDB.Stats(), len(backends)
		}

		// With no idle setting, the idle bound follows the open bound: no connection is closed for the idle bound,
		// and the worker opens no more backends than its open bound over the whole run.
		stats, backends := run("the default idle bound")
		if stats.MaxOpenConnections != 16 {
			t.Fatalf("the worker role's pool has the open bound %d, want the adapter's 16", stats.MaxOpenConnections)
		}
		if stats.MaxIdleClosed != 0 || backends > stats.MaxOpenConnections {
			t.Fatalf("under steady load the worker role's pool closed %d connections for its idle bound and opened %d backends, want 0 and at most the open bound %d",
				stats.MaxIdleClosed, backends, stats.MaxOpenConnections)
		}

		// An idle bound that the operator sets still bounds the pool, also below the claim slots.
		t.Setenv(maxIdleConnectionsSetting, "2")
		if stats, _ := run("an idle bound of 2"); stats.MaxIdleClosed == 0 {
			t.Fatal("with STEGO_DATABASE_MAX_IDLE_CONNECTIONS=2 the worker role's pool closed no connection for its idle bound, want the setting to bound it")
		}
	})

	t.Run("ST-SUP-RP14-LC04-T04 The idle bound of the worker role's pool follows its open bound unless the operator sets it", func(t *testing.T) {
		t.Setenv(maxIdleConnectionsSetting, "")
		os.Unsetenv(maxIdleConnectionsSetting)
		for _, c := range []struct{ open, adapter, slots, want int }{
			{16, 4, 8, 16}, {10, 4, 8, 10}, {0, 4, 8, 10}, {0, 2, 1, 3},
		} {
			if got := workerIdleLimit(c.open, c.adapter, c.slots); got != c.want {
				t.Errorf("unset: workerIdleLimit(%d, %d, %d) = %d, want %d", c.open, c.adapter, c.slots, got, c.want)
			}
		}
		t.Setenv(maxIdleConnectionsSetting, "set")
		for _, c := range []struct{ open, adapter, slots, want int }{
			{16, 4, 8, 4}, {16, 0, 8, 0}, {10, 32, 8, 10}, {0, 6, 8, 6}, {0, 64, 8, 10},
		} {
			if got := workerIdleLimit(c.open, c.adapter, c.slots); got != c.want {
				t.Errorf("set: workerIdleLimit(%d, %d, %d) = %d, want %d", c.open, c.adapter, c.slots, got, c.want)
			}
		}
	})
}

// slotPort is a relationships port of a relay that delivers nothing.
type slotPort struct{ authz.Relationships }

func TestWorkerSlots(t *testing.T) {
	t.Run("ST-SUP-RP01-LC34-T08 The worker mode gives the relay its extra slots within the pool of the worker role, and runs every destination on a small pool", func(t *testing.T) {
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
			t.Fatal(err)
		}
		for _, role := range []string{f.worker, f.relay} {
			if _, err := f.admin.ExecContext(ctx, "ALTER ROLE "+role+" LOGIN PASSWORD '"+rolePassword+"'"); err != nil {
				t.Fatal(err)
			}
		}
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		for _, c := range []struct {
			name string
			// open is the bound that the operator sets, and others are the destinations beside those of the relay.
			open, others, slots, short, pool int
		}{
			{"the default pool holds all eight", 16, 2, 11, 0, 16},
			{"a pool of 12 holds one less", 12, 2, 10, 1, 12},
			{"a small pool gives none and does not grow for them", 4, 2, 4, 7, 6},
			{"a small pool grows for the own slot of each destination, the relay and its clean-up included", 4, 4, 6, 7, 8},
		} {
			p := parts([]command.Declared{orderEntity(t)}, nil)
			p.TenantConfig = func(dsn string) (pgconn.Config, error) {
				return pgconn.Config{DSN: dsn, InsecureLoopback: true, Pool: pgconn.PoolBounds{MaxOpen: c.open, MaxIdle: min(4, c.open)}}, nil
			}
			p.Workers = WorkerParts{
				NewWorker: func(queue *outbox.Queue, config outbox.WorkerConfig, _ audit.Sink) (*outbox.Worker, error) {
					w, err := outbox.NewWorker(queue, config)
					if err != nil {
						return nil, err
					}
					for _, name := range []string{"audit-sink", "rest-api.after-slots", "kafka", "work_orders"}[:c.others] {
						if err := w.Register(outbox.Destination{Name: name, Idempotent: true,
							Handler: func(context.Context, *sql.Tx, outbox.Delivery) error { return nil }}); err != nil {
							return nil, err
						}
					}
					return w, nil
				},
				NewRelay: func(_ context.Context, db *sql.DB, _ authz.Relationships, worker *outbox.Worker, _ metric.MeterProvider, _ otellog.LoggerProvider) (*authz.Relay, error) {
					relay, err := authz.NewRelay(authz.RelayConfig{Name: "authz-relay", Relations: relayRelations, Relationships: slotPort{}, DB: db, Schema: "stego"})
					if err != nil {
						return nil, err
					}
					return relay, worker.Register(relay.Destination())
				},
				WatchInterval: time.Hour, AnchorPeriod: time.Hour, RetentionMonths: 12, TenantSchema: "stego",
			}
			svc, err := New(ctx, settings, p)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			w, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Worker},
				Workers: WorkerSettings{WorkerDatabaseURL: f.loginURL(f.worker), RelayDatabaseURL: f.loginURL(f.relay)}})
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			slots, short := w.Worker().Slots()
			if pool := w.workerDB.Stats().MaxOpenConnections; slots != c.slots || short != c.short || pool != c.pool {
				t.Errorf("%s: %d slots, %d short, on a pool of %d; want %d, %d and %d", c.name, slots, short, pool, c.slots, c.short, c.pool)
			}
			// Run refuses a pool that is too small for the slots, so the worker would be a stopped component.
			eventually(t, c.name+": the outbox worker runs", func() bool { return w.workerDB.Stats().Idle > 0 || w.workerDB.Stats().InUse > 0 })
			if err := w.Readiness().Ready(ctx, modes.Worker); err != nil {
				t.Errorf("%s: the worker mode is not ready: %v", c.name, err)
			}
			if err := w.Shutdown(ctx); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			_ = svc.Close()
		}
	})
}
