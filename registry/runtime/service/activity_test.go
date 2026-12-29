package service

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
)

func TestMigrateActivityIndex(t *testing.T) {
	t.Run("ST-SUP-RC28-OC10-T04 The migration job gives the index and the release reports to a service that serves activity only, and drops the index when no process that serves it reports itself", func(t *testing.T) {
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		// migrate runs the job of a release that serves activity, or that serves none, and tells whether it ran the
		// step of the index and whether the index is there.
		migrate := func(when string, activity bool) (step, index bool) {
			t.Helper()
			m := f.migration(nil)
			m.Parts.Activity = activity
			// The ledger row of the release, which New reads (ST-SUP-RP14-LC07).
			ledger := m.Ledger
			m.Ledger = func(ctx context.Context, conn *sql.Conn) error {
				if err := ledger(ctx, conn); err != nil {
					return err
				}
				_, err := conn.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS stego_schema; GRANT USAGE ON SCHEMA stego_schema TO `+f.runtime+`;
CREATE TABLE IF NOT EXISTS stego_schema.migrations (version text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
GRANT SELECT ON stego_schema.migrations TO `+f.runtime+`;
INSERT INTO stego_schema.migrations (version, digest) VALUES ('001_initial', 'd') ON CONFLICT DO NOTHING`)
				return err
			}
			s := &steps{backends: map[int]bool{}}
			stepped = s.record(t)
			defer func() { stepped = nil }()
			if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, m); err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			if err := f.admin.QueryRow("SELECT to_regclass('public.audit_event_activity') IS NOT NULL").Scan(&index); err != nil {
				t.Fatal(err)
			}
			return slices.Contains(s.names, StepAuditActivityIndex), index
		}
		reports := func() (there bool) {
			t.Helper()
			if err := f.admin.QueryRow("SELECT to_regprocedure('stego_schema.release_beat(text,text,text,integer)') IS NOT NULL").Scan(&there); err != nil {
				t.Fatal(err)
			}
			return there
		}
		if step, index := migrate("a release that serves none", false); step || index || reports() {
			t.Fatalf("a release that serves no activity ran the step (%v), has the index (%v) or the release reports (%v)", step, index, reports())
		}
		for _, when := range []string{"the first release that serves activity", "the same release again"} {
			if step, index := migrate(when, true); !step || !index || !reports() {
				t.Fatalf("%s: the step ran %v, the index is there %v and the reports %v, want all", when, step, index, reports())
			}
		}

		// A process of the release reports that it serves activity, so the job of a later release that serves none
		// keeps the index, and drops it after the process stopped.
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		start := func(activity bool) *Service {
			t.Helper()
			declared := parts(nil, nil)
			declared.Schema, declared.Release, declared.Activity = ordersManifest(), "001_initial", activity
			svc, err := New(ctx, settings, declared)
			if err != nil {
				t.Fatal(err)
			}
			return svc
		}
		labels := func() string {
			t.Helper()
			var labels string
			if err := f.admin.QueryRow("SELECT coalesce(string_agg(version, '; ' ORDER BY version), '') FROM stego_schema.releases").Scan(&labels); err != nil {
				t.Fatal(err)
			}
			return labels
		}
		serving, other := start(true), start(false)
		defer func() { _ = other.Close() }()
		if got := labels(); got != "1.0.0; 1.0.0 serves:activity" {
			t.Fatalf("the reports of the processes have the labels %q, want one that names activity and one that names nothing", got)
		}
		if step, index := migrate("a later release that serves none, while a process serves activity", false); !step || !index {
			t.Fatalf("while a process serves activity the step ran %v and the index is there %v, want it kept", step, index)
		}
		if err := serving.Close(); err != nil {
			t.Fatal(err)
		}
		// Another session holds the table past the lock timeout: the job ends with no error and the next one drops it.
		held, err := f.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := held.Exec("LOCK TABLE public.audit_event IN ACCESS SHARE MODE"); err != nil {
			t.Fatal(err)
		}
		if step, index := migrate("a later release that serves none, beside a long read", false); !step || !index {
			t.Fatalf("beside a long read the step ran %v and the index is there %v, want it kept for the next run", step, index)
		}
		if err := held.Rollback(); err != nil {
			t.Fatal(err)
		}
		if step, index := migrate("a later release that serves none", false); !step || index {
			t.Fatalf("after the last process that serves activity the step ran %v and the index is there %v, want it dropped", step, index)
		}
		if step, index := migrate("a later release that serves none, again", false); step || index {
			t.Fatalf("after the drop the step ran %v and the index is there %v, want neither", step, index)
		}
	})
}

func TestMigrateViewers(t *testing.T) {
	t.Run("ST-SUP-RP11-LC28-T10 The migration job makes the table of the viewers for a service that serves them only, its controller cleans it, and the table goes when no process that serves them reports itself", func(t *testing.T) {
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		const kept = 30 * 24 * time.Hour
		migrate := func(when string, kept time.Duration) (step, table bool) {
			t.Helper()
			m := f.migration(nil)
			m.Parts.ViewersKept = kept
			s := &steps{backends: map[int]bool{}}
			stepped = s.record(t)
			defer func() { stepped = nil }()
			if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, m); err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			if err := f.admin.QueryRow("SELECT to_regnamespace('stego_viewers') IS NOT NULL").Scan(&table); err != nil {
				t.Fatal(err)
			}
			return slices.Contains(s.names, StepViewers), table
		}
		if step, table := migrate("a release that serves none", 0); step || table {
			t.Fatalf("a release that serves no viewers ran the step (%v) or has the table (%v)", step, table)
		}
		for _, when := range []string{"the first release that serves viewers", "the same release again"} {
			if step, table := migrate(when, kept); !step || !table {
				t.Fatalf("%s: the step ran %v and the table is there %v, want both", when, step, table)
			}
		}

		// The controller mode removes the entries past the kept time and no other.
		if _, err := f.admin.Exec(`INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1');
INSERT INTO stego_viewers.entries VALUES ('t1', 'order', 'o1', 'user:a', now() - interval '40 days', now() - interval '31 days'),
 ('t1', 'order', 'o1', 'user:b', now() - interval '40 days', now() - interval '29 days')`); err != nil {
			t.Fatal(err)
		}
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		declared := parts(nil, nil)
		declared.Schema, declared.ViewersKept, declared.Workers.TenantSchema = ordersManifest(), kept, "public"
		svc, err := New(ctx, settings, declared)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = svc.Close() }()
		w, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Controller}})
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, "the job of the viewers runs once at the start of the lease", func() bool {
			stats, ok := w.Periodic().Stats(ViewersJobName)
			return ok && stats.Runs >= 1
		})
		var left string
		if err := f.admin.QueryRow("SELECT string_agg(actor_id, ',') FROM stego_viewers.entries").Scan(&left); err != nil || left != "user:b" {
			t.Errorf("the clean-up left the entries of %q (%v), want those of user:b only", left, err)
		}
		if err := w.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		declared.Workers.TenantSchema = ""
		// Each service needs that schema for its accounts, so New refuses the parts before a mode starts.
		if bare, err := New(ctx, settings, declared); err == nil {
			t.Error("a service that serves viewers starts with no schema of the tenant list")
			_ = bare.Close()
		} else if !strings.Contains(err.Error(), "schema of the tenant list") {
			t.Errorf("the parts with no schema of the tenant list gave %v", err)
		}

		// While a process that serves viewers reports itself, the job of a release that serves none keeps the table.
		if _, err := f.admin.Exec("INSERT INTO stego_schema.releases VALUES ('h', '001_initial', '1.0.0 serves:activity,viewers', 10000, now())"); err != nil {
			t.Fatal(err)
		}
		if step, table := migrate("a later release that serves none, while a process serves viewers", 0); !step || !table {
			t.Fatalf("while a process serves viewers the step ran %v and the table is there %v, want it kept", step, table)
		}
		if _, err := f.admin.Exec("DELETE FROM stego_schema.releases"); err != nil {
			t.Fatal(err)
		}
		if step, table := migrate("a later release that serves none", 0); !step || table {
			t.Fatalf("after the last process that serves viewers the step ran %v and the table is there %v, want it dropped", step, table)
		}
		if got := (Parts{Activity: true, ViewersKept: kept}).serves(); !slices.Equal(got, []string{"activity", "viewers"}) {
			t.Errorf("the parts of a service that serves both name %v", got)
		}
	})
}
