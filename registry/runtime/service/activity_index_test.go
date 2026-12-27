package service

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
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
