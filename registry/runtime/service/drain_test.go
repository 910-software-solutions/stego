package service

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// withWorker adds the type tenant to the schema of the fixture, with the relation of the worker nightly and those of
// workers.
func withWorker(workers ...string) string {
	schema := spiceSchema + "\ndefinition service_account {}\ndefinition tenant {\n\trelation worker_nightly: service_account\n"
	for _, name := range workers {
		schema += "\trelation " + strings.ReplaceAll("worker_"+name, "-", "_") + ": service_account\n"
	}
	return schema + "}\n"
}

func TestMigrateRemovesJob(t *testing.T) {
	t.Run("ST-SUP-RP14-LC03-T36 A job goes in two releases: the job of the second one stops while messages are open, changes nothing, and goes on when they are worked off", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		settings := MigrationSettings{DatabaseURL: f.database, SpiceDB: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
		ctx := context.Background()
		conn, err := DialSpiceDB(settings.SpiceDB)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		spice, err := authz.NewSpiceDB(conn)
		if err != nil {
			t.Fatal(err)
		}
		const destination = "order-placed"
		tuple := func(relation string) authz.Tuple {
			return authz.Tuple{Resource: authz.Resource{Type: "tenant", ID: "t1/self"}, Relation: relation, Subject: authz.Subject{Type: "service_account", ID: relation}}
		}
		// release gives the job of one release: with the worker or not, and with its sender or not.
		release := func(worker, sends bool) Migration {
			m := f.migration(nil)
			schema := withWorker()
			m.Parts.WorkerNames, m.Parts.Senders = []string{"nightly"}, []outbox.Declared{}
			if worker {
				schema = withWorker("send-emails")
				m.Parts.WorkerNames = []string{"nightly", "send-emails"}
				job := outbox.Declared{Destination: destination, Worker: "send-emails"}
				if sends {
					job.Senders = map[string]string{"place-order": "order_place"}
				}
				m.Parts.Senders = append(m.Parts.Senders, job)
			}
			m.WriteSchema = func(ctx context.Context, conn grpc.ClientConnInterface) error {
				_, err := v1.NewSchemaServiceClient(conn).WriteSchema(ctx, &v1.WriteSchemaRequest{Schema: schema})
				return err
			}
			return m
		}
		stops := func(m Migration, want string) {
			t.Helper()
			var ran []string
			stepped = func(step string, _ *sql.Conn) { ran = append(ran, step) }
			defer func() { stepped = nil }()
			err := Migrate(ctx, settings, m)
			var refused *outbox.NotDrainedError
			if !errors.As(err, &refused) || Stage(err) != "migrate."+StepJobsDrained || !strings.Contains(refused.Refusal(), want) {
				t.Fatalf("the job gave %v, want a refusal with %q", err, want)
			}
			if ran[len(ran)-1] != StepJobsDrained {
				t.Fatalf("the job went on after the refusal: %v", ran)
			}
			relations, err := spice.RelationsOf(ctx, "tenant")
			if err != nil || !slices.Contains(relations, "worker_send_emails") {
				t.Fatalf("the refused job changed the authorization schema: %v %v", relations, err)
			}
		}
		goes := func(m Migration) {
			t.Helper()
			if err := Migrate(ctx, settings, m); err != nil {
				t.Fatal(err)
			}
		}

		goes(release(true, true))
		if _, err := spice.Touch(ctx, []authz.Tuple{tuple("worker_send_emails"), tuple("worker_nightly")}, nil); err != nil {
			t.Fatal(err)
		}
		// Three messages wait and one failed; one more is of a retired tenant.
		if _, err := f.admin.Exec(`INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1'); INSERT INTO public.stego_tenants (tenant_id, retired_at) VALUES ('gone', now())`); err != nil {
			t.Fatal(err)
		}
		pool, err := sql.Open("pgx", f.runtimeURL())
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		queue, err := outbox.New(pool, outbox.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []struct{ tenant, key string }{{"t1", "one"}, {"t1", "two"}, {"t1", "three"}, {"t1", "failed"}, {"gone", "late"}} {
			tn := mustTenant(t, m.tenant)
			tx, err := tenant.Begin(ctx, pool, tn, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := queue.Enqueue(ctx, tx, outbox.Message{ID: uuid.New(), Destination: destination, ResourceKey: m.key, Kind: "order.placed", Payload: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
			if err := tenant.Commit(ctx, tx, tn); err != nil {
				t.Fatal(err)
			}
		}
		change := func(statement string) {
			t.Helper()
			if _, err := f.admin.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		change(`UPDATE stego_outbox.messages SET state = 'parked', parked_from = 'dispatching', parked_at = now() WHERE resource_key = 'failed'`)

		// An environment that skips the first release is stopped.
		stops(release(false, false), "the last release of this environment still sends to it")
		// The first release: the job stays and nothing sends to it.
		goes(release(true, false))
		stops(release(false, false), "3 waiting, 1 failed, 1 of retired tenants stay as they are")
		change(`UPDATE stego_outbox.messages SET state = 'done', done_at = now() WHERE resource_key IN ('one', 'two', 'three')`)
		stops(release(false, false), "0 waiting, 1 failed")
		change(`UPDATE stego_outbox.messages SET state = 'discarded', parked_from = NULL, parked_at = NULL WHERE resource_key = 'failed'`)

		// The second release goes on now, and its access in SpiceDB goes in the same release, also when the controller
		// of the running release writes it once more.
		m, again := release(false, false), 0
		write := m.WriteSchema
		m.WriteSchema = func(ctx context.Context, conn grpc.ClientConnInterface) error {
			if again++; again == 1 {
				if _, err := spice.Touch(ctx, []authz.Tuple{tuple("worker_send_emails")}, nil); err != nil {
					return err
				}
			}
			return write(ctx, conn)
		}
		goes(m)
		if again != 3 {
			t.Fatalf("the schema was written %d times, want one refused write, one again and one in the last step", again)
		}
		relations, err := spice.RelationsOf(ctx, "tenant")
		if err != nil || !slices.Equal(relations, []string{"worker_nightly"}) {
			t.Fatalf("the relations are %v, %v", relations, err)
		}
		if held, err := spice.Exists(ctx, authz.FilterOf(tuple("worker_nightly"))); err != nil || !held {
			t.Fatalf("the relationship of the other worker went too: %v", err)
		}
		var left int
		if err := f.admin.QueryRow(`SELECT (SELECT count(*) FROM stego_outbox.destinations WHERE destination = $1 AND declared) * 10 +
			(SELECT count(*) FROM stego_outbox.messages WHERE tenant_id = 'gone' AND state = 'pending')`, destination).Scan(&left); err != nil || left != 1 {
			t.Fatalf("the record and the message of the retired tenant give %d, %v", left, err)
		}
		// The release after it runs too: the message of the retired tenant holds nothing back.
		goes(release(false, false))
	})
}
