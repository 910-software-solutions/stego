package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// clearedEnvironment sets the process environment to CheckEnvironment, as the process of the check does, and gives the
// test process its environment back at the end of the test.
func clearedEnvironment(t *testing.T, subscriptions ...string) {
	t.Helper()
	before := os.Environ()
	t.Cleanup(func() {
		os.Clearenv()
		for _, entry := range before {
			name, value, _ := strings.Cut(entry, "=")
			_ = os.Setenv(name, value)
		}
	})
	os.Clearenv()
	for name, value := range CheckEnvironment(subscriptions...) {
		if err := os.Setenv(name, value); err != nil {
			t.Fatal(err)
		}
	}
}

// checkedService is the check of the test service with every mode, as the generated code gives it. It needs no server.
func checkedService(t *testing.T) CheckConfig {
	t.Helper()
	f := &fixture{t: t, owner: "svc_owner", runtime: "svc_rt", worker: "svc_worker", relay: "svc_relay", purge: "svc_idempotency_purge", outboxRelay: "svc" + outbox.RelaySuffix}
	fixtureOwner, fixtureWorker, fixtureOutboxRelay, fixtureRelay, fixturePurge = f.owner, f.worker, f.outboxRelay, f.relay, f.purge
	declared := parts([]command.Declared{orderEntity(t)}, nil)
	declared.Schema = ordersManifest()
	declared.Workers = workerParts(&recordingSink{}, &deliveries{})
	declared.Definitions = []string{"user", "service", "order", "outbox_destination", "stego_floor"}
	job := f.migration(nil)
	job.Parts = &declared
	return CheckConfig{Parts: declared, Migration: job,
		Start: StartConfig{Selection: modes.Selection{modes.Worker, modes.Controller}, LeaseSettings: lease.Settings{Renew: 5 * time.Second}}}
}

// remedyForm is the form of a remedy or a reason that the failure record takes.
var remedyForm = regexp.MustCompile(`^[\x20-\x7e]{1,512}$`)

func TestCheck(t *testing.T) {
	t.Run("ST-SUP-RP14-LC27-T01 The check makes every part of the start with no setting, no database and no SpiceDB", func(t *testing.T) {
		t.Setenv("DATABASE_URL", secretValue)
		t.Setenv("STEGO_KAFKA_TOKEN_FILE", secretValue)
		clearedEnvironment(t, "order-changes")
		for _, entry := range os.Environ() {
			if strings.Contains(entry, secretValue) {
				t.Errorf("the check keeps the variable %s", strings.SplitN(entry, "=", 2)[0])
			}
		}
		if os.Getenv("STEGO_KAFKA_CONSUMER_ORDER_CHANGES_TOPIC") == "" {
			t.Error("the topic of the subscription has no stand-in")
		}
		c := checkedService(t)
		destinations := 0
		register := c.Parts.Workers.NewWorker
		c.Parts.Workers.NewWorker = func(queue *outbox.Queue, config outbox.WorkerConfig, given audit.Sink) (*outbox.Worker, error) {
			w, err := register(queue, config, given)
			if err == nil {
				destinations = len(w.Registrations())
			}
			return w, err
		}
		svc, err := Check(context.Background(), c)
		if err != nil {
			t.Fatalf("the check of a sound declaration gave %v", err)
		}
		if svc.Verifier() == nil || svc.Commands() == nil || svc.Queries() == nil || svc.Probes() == nil || svc.Authz() == nil || svc.Writer() == nil || svc.parked == nil {
			t.Error("the check did not make each runtime")
		}
		if destinations != 2 {
			t.Errorf("the check registered %d destinations before the relay, want 2", destinations)
		}
		if err := svc.pool.PingContext(context.Background()); !errors.Is(err, errClosed) {
			t.Errorf("the pool of the check gave %v, want the refusal of a connection", err)
		}
		if _, err := authz.ReadSchemaText(context.Background(), svc.spice); err == nil {
			t.Error("the connection of the check reached a SpiceDB")
		}
		if err := svc.Close(); err != nil {
			t.Errorf("closing the checked service gave %v", err)
		}
	})

	t.Run("ST-SUP-RP14-LC27-T02 Each refusal of the check has the stage, a fault class, an object, a remedy and a reason", func(t *testing.T) {
		clearedEnvironment(t)
		many := func(n int) func(*command.Runtime, *outbox.Worker, func(string) command.WorkerObserver) error {
			return func(_ *command.Runtime, w *outbox.Worker, _ func(string) command.WorkerObserver) error {
				for i := range n {
					if err := w.Register(outbox.Destination{Name: fmt.Sprintf("d%d", i), Idempotent: true, Handler: func(context.Context, *sql.Tx, outbox.Delivery) error { return nil }}); err != nil {
						return err
					}
				}
				return nil
			}
		}
		const start = "component.stego-runtime.constructor[0]"
		for name, c := range map[string]struct {
			change               func(*CheckConfig)
			stage, class, object string
			reason               string
		}{
			"a role claim that the verifier refuses": {func(c *CheckConfig) { c.Auth.RoleClaim = "a..b" }, start, "declaration.authentication", "auth_provider.role_claim", "claim path"},
			"a rate limit with no such mode":         {func(c *CheckConfig) { c.Parts.Limits.Mode = "maybe" }, start, "declaration.rate_limits", "rate_limits", "enforce, report or none"},
			"parts with no tenant list":              {func(c *CheckConfig) { c.Parts.Workers.TenantSchema = "" }, start, "declaration.tenancy", "tenant_list", "tenant list"},
			"a scan of a field that is no file": {func(c *CheckConfig) {
				c.Parts.Files = &FileParts{ObjectStorage: true, Scans: []command.CheckedField{{Entity: "Order", Field: "total", Provider: "clamav"}}}
			}, "service.run", "declaration.start", "service", "scan"},
			"a problem type base with a user":    {func(c *CheckConfig) { c.Parts.ProblemType = "https://u@host.example/x/" }, start, "declaration.authentication", "error_type_base", "problem type base"},
			"a problem type base that is no URL": {func(c *CheckConfig) { c.Parts.ProblemType = "urn:problem:x/" }, start, "declaration.authentication", "error_type_base", "problem type base"},
			"a header that is no field name":     {func(c *CheckConfig) { c.Auth.Header = "X Bad" }, start, "declaration.authentication", "auth_provider.header", "header name"},
			"an algorithm twice":                 {func(c *CheckConfig) { c.Auth.Algorithms = []string{"RS256", "RS256"} }, start, "declaration.authentication", "auth_provider.algorithms", "algorithm"},
			"a key ID with no key file":          {func(c *CheckConfig) { c.Auth.KeyID = "k1" }, start, "declaration.authentication", "key_source", "key ID"},
			"a declared issuer that is no URL":   {func(c *CheckConfig) { c.Auth.Issuer = "not a url" }, start, "declaration.start", "service", "issuer"},
			"parts with no grant":                {func(c *CheckConfig) { c.Parts.Grants = nil }, start, "declaration.parts", "service", "GRANT"},
			"a table of the runtime as an entity": {func(c *CheckConfig) {
				table := ordersManifest().Tables[0]
				table.Schema, table.Name, table.TenantKey = "public", "authz_floor", nil
				c.Migration.Parts.Schema.Tables = append(c.Migration.Parts.Schema.Tables, table)
			}, "migrate.settings", "declaration.schema_manifest", "tables", "authz_floor"},
			"a seal change that is no change ID": {func(c *CheckConfig) { c.Migration.SealLeases = []string{"Not An ID"} }, "migrate.settings", "declaration.migration", "seal_changes", "kebab"},
			"a backfill of no table": {func(c *CheckConfig) {
				c.Migration.Service, c.Migration.Backfills = "todo-svc", []Backfill{{Change: "rename-a", Table: "nothing"}}
			}, "migrate.settings", "declaration.migration", "backfills", "nothing"},
			"more destinations than the worker holds": {func(c *CheckConfig) {
				c.Parts.WorkerEntities, c.Parts.Workers.Consumers = []command.Declared{orderEntity(t)}, many(30)
				c.Migration.Parts.Workers.Consumers = c.Parts.Workers.Consumers
			}, "service.run", "declaration.destinations", "outbox_worker", "at most 32"},
			"a schema with no floor marker": {func(c *CheckConfig) { c.Parts.Definitions = []string{"user", "order"} }, "service.run", "declaration.start", "service", "stego_floor"},
			"a consumer with no entities":   {func(c *CheckConfig) { c.Parts.Workers.Consumers = many(1) }, "service.run", "declaration.start", "service", "command runtime"},
		} {
			config := checkedService(t)
			c.change(&config)
			svc, err := Check(context.Background(), config)
			if err == nil {
				_ = svc.Close()
				t.Errorf("%s passed the check", name)
				continue
			}
			var fault interface {
				FaultClass() string
				FaultObject() string
				FaultRemedy() string
				FaultReason() string
			}
			if !errors.As(err, &fault) {
				t.Errorf("%s gave %v with no fault", name, err)
				continue
			}
			if StartStage(err) != c.stage || fault.FaultClass() != c.class || fault.FaultObject() != c.object {
				t.Errorf("%s gave the stage %q, the class %q and the object %q (%v), want %q, %q and %q", name, StartStage(err), fault.FaultClass(), fault.FaultObject(), err, c.stage, c.class, c.object)
			}
			if !remedyForm.MatchString(fault.FaultRemedy()) || !remedyForm.MatchString(fault.FaultReason()) || !strings.Contains(fault.FaultReason(), c.reason) {
				t.Errorf("%s gave the remedy %q and the reason %q, which must name %q", name, fault.FaultRemedy(), fault.FaultReason(), c.reason)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC27-T03 New and Migrate refuse the same declaration as the check, before they open anything", func(t *testing.T) {
		fault := func(err error) string {
			var f interface {
				FaultClass() string
				FaultObject() string
			}
			if !errors.As(err, &f) {
				return ""
			}
			return f.FaultClass() + " " + f.FaultObject()
		}
		// No server listens at the address: a call that opened it would give another fault.
		const nowhere = "postgres://u:" + secretValue + "@127.0.0.1:1/d"
		c := checkedService(t)
		calls := 0
		c.Parts.TenantConfig, c.Parts.ProblemType = tenantConfig(&calls), "urn:problem:x/"
		_, err := New(context.Background(), Settings{DatabaseURL: nowhere, Issuer: "https://issuer.example", Audience: "todo"}, c.Parts)
		if got := fault(err); got != "declaration.authentication error_type_base" || calls != 0 {
			t.Errorf("New gave %q (%v) after %d connection configurations, want the fault of the problem type base after none", got, err, calls)
		}
		c = checkedService(t)
		table := manifest.Table{Schema: "public", Name: "orders"}
		c.Migration.Parts.Schema.Tables = append(slices.Clone(c.Migration.Parts.Schema.Tables), table)
		c.Migration.TenantConfig = tenantConfig(&calls)
		err = Migrate(context.Background(), MigrationSettings{DatabaseURL: nowhere}, c.Migration)
		if got := fault(err); got != "declaration.schema_manifest tables" || Stage(err) != "migrate.settings" || calls != 0 {
			t.Errorf("Migrate gave %q at %s (%v) after %d connection configurations, want the fault of the tables at migrate.settings after none", got, Stage(err), err, calls)
		}
	})
}
