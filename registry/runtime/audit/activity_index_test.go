package audit

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// buildIndex runs BuildActivityIndex on a connection of the owner role, as the migration job does.
func (f *pgFixture) buildIndex(ctx context.Context) error {
	conn, err := f.owner.Conn(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return BuildActivityIndex(ctx, conn, func(run func(tx *sql.Tx) error) error {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
			return err
		}
		if err := run(tx); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// hold takes the lock of an open write on the partition, until the call of the function that it gives.
func (f *pgFixture) hold(partition string) func() {
	f.t.Helper()
	tx, err := f.owner.BeginTx(f.ctx, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := tx.ExecContext(f.ctx, "LOCK TABLE stego."+partition+" IN ROW EXCLUSIVE MODE"); err != nil {
		f.t.Fatal(err)
	}
	return func() { _ = tx.Rollback() }
}

// awaitBuild waits until the build of an index waits for a lock.
func (f *pgFixture) awaitBuild() {
	f.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var waits bool
		if err := f.owner.QueryRowContext(f.ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_progress_create_index WHERE datname = current_database() AND phase LIKE 'waiting%')").Scan(&waits); err != nil {
			f.t.Fatal(err)
		}
		if waits {
			return
		}
	}
	f.t.Fatal("the build of the index does not wait for the open write")
}

// activityIndexes gives each index of the activity as "name oid valid", by name: the one of the table, those that are
// part of it, which PostgreSQL names on a partition that is made later, and those of the build that no index holds.
func (f *pgFixture) activityIndexes() []string {
	f.t.Helper()
	rows, err := f.owner.QueryContext(f.ctx, `SELECT c.relname || ' ' || c.oid || ' ' || i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid
 WHERE c.relname LIKE 'audit\_event%\_activity' OR EXISTS (SELECT 1 FROM pg_inherits h WHERE h.inhrelid = c.oid AND h.inhparent = to_regclass('stego.audit_event_activity')) ORDER BY c.relname COLLATE "C"`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// partitions gives the names of the partitions of the audit table.
func (f *pgFixture) partitions() []string {
	f.t.Helper()
	var names []string
	rows, err := f.owner.QueryContext(f.ctx, "SELECT c.relname FROM pg_inherits p JOIN pg_class c ON c.oid = p.inhrelid WHERE p.inhparent = 'stego.audit_event'::regclass ORDER BY 1")
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		names = append(names, s)
	}
	return names
}

// checkIndexed fails unless the table and each of its partitions have the valid index of the activity, and the
// schema manifest of a service that serves activity holds.
func (f *pgFixture) checkIndexed(when string) {
	f.t.Helper()
	indexes, partitions := f.activityIndexes(), f.partitions()
	if len(indexes) != len(partitions)+1 || slices.ContainsFunc(indexes, func(s string) bool { return !strings.HasSuffix(s, " true") }) {
		f.t.Fatalf("%s: the indexes are %v of the partitions %v, want a valid one of the table and of each partition", when, indexes, partitions)
	}
	var loose int
	if err := f.owner.QueryRowContext(f.ctx, `SELECT count(*) FROM pg_class c WHERE c.relname LIKE 'audit\_event\_p%\_activity' AND NOT EXISTS
 (SELECT 1 FROM pg_inherits h WHERE h.inhrelid = c.oid AND h.inhparent = 'stego.audit_event_activity'::regclass)`).Scan(&loose); err != nil || loose != 0 {
		f.t.Fatalf("%s: %d indexes of a partition are not part of the index of the table (%v)", when, loose, err)
	}
	if err := f.checkManifest(true); err != nil {
		f.t.Fatalf("%s: the schema manifest of a service that serves activity gives %v", when, err)
	}
}

// checkManifest checks the database against the audit manifest of a service that serves activity, or of one that
// does not.
func (f *pgFixture) checkManifest(activity bool) error {
	m, err := Manifest(Config{RuntimeRole: runtimeRole, RetentionMonths: testRetention, AnchorPeriod: time.Hour, Activity: activity})
	if err != nil {
		f.t.Fatal(err)
	}
	return manifest.Check(f.ctx, f.runtime, m)
}

// guideSQL gives the statements of the code block of the guide that starts with the text start.
func guideSQL(t *testing.T, path, start string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(data), "```sql\n"+start)
	block, _, closed := strings.Cut(block, "```")
	if !found || !closed {
		t.Fatalf("%s has no code block that starts with %q", path, start)
	}
	return start + block
}

func TestActivityIndex(t *testing.T) {
	t.Run("ST-SUP-RC28-OC10-T01 The index of the activity is built with no block of a write, on each partition and on each later one, and a run again changes nothing", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		f.recordN(w, "t1", 3)
		if err := f.checkManifest(true); err == nil || !strings.Contains(err.Error(), "audit_event_activity is missing") {
			t.Fatalf("the manifest of a service that serves activity gives %v on a database without the index, want that it is missing", err)
		}
		// An open write holds a partition: the build waits for it, and no command waits for the build.
		release := f.hold(f.partitions()[0])
		built := make(chan error, 1)
		go func() { built <- f.buildIndex(f.ctx) }()
		f.awaitBuild()
		if err := f.inTx(f.runtime, "t2", func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(f.ctx, "SET LOCAL lock_timeout = '1s'"); err != nil {
				return err
			}
			_, err := w.Record(f.ctx, tx, f.tn("t2"), []Event{sampleEvent("t2", "beside")})
			return err
		}); err != nil {
			t.Fatalf("a command beside the build gave %v, want no wait", err)
		}
		release()
		if err := <-built; err != nil {
			t.Fatal(err)
		}
		f.checkIndexed("after the build")
		// The statement of the activity reads the index.
		if err := f.inTx(f.runtime, "t1", func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(f.ctx, "SET LOCAL enable_seqscan = off"); err != nil {
				return err
			}
			rows, err := tx.QueryContext(f.ctx, `EXPLAIN SELECT id FROM stego.audit_event WHERE tenant_id = 't1' AND resource_type = 'item' AND resource_id = 'i-1'
 AND `+ActivityPredicate+` ORDER BY recorded_at DESC, seq DESC LIMIT 50`)
			if err != nil {
				return err
			}
			defer rows.Close()
			var plan strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					return err
				}
				plan.WriteString(line + "\n")
			}
			if !strings.Contains(plan.String(), "_activity") || strings.Contains(plan.String(), "Sort") {
				t.Errorf("the plan of the activity does not read the index in its order:\n%s", plan.String())
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		// A run again changes nothing, and waits for no write.
		before := f.activityIndexes()
		open := f.begin("t1")
		if _, err := w.Record(f.ctx, open, f.tn("t1"), []Event{sampleEvent("t1", "open")}); err != nil {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		defer cancel()
		if err := f.buildIndex(short); err != nil || !slices.Equal(f.activityIndexes(), before) {
			t.Fatalf("a run again beside an open command gave %v and the indexes %v, want no wait and no change of %v", err, f.activityIndexes(), before)
		}
		if err := f.commit(open, "t1"); err != nil {
			t.Fatal(err)
		}
		// A partition that the maintenance function makes later has its index.
		f.createMonth(time.Now().UTC().AddDate(1, 0, 0))
		f.checkIndexed("after a later partition")
	})

	t.Run("ST-SUP-RC28-OC10-T02 A build that stopped goes on, keeps the index of each finished partition, and builds again one that is invalid or has another definition", func(t *testing.T) {
		f := newPG(t)
		f.recordN(f.writer(), "t1", 2)
		partitions := f.partitions()
		if len(partitions) < 3 {
			t.Fatalf("the test needs three partitions, and has %v", partitions)
		}
		// The build stops while it waits for an open write on the first partition.
		release := f.hold(partitions[0])
		built := make(chan error, 1)
		go func() { built <- f.buildIndex(f.ctx) }()
		f.awaitBuild()
		if _, err := f.owner.ExecContext(f.ctx, "SELECT pg_terminate_backend(pid) FROM pg_stat_progress_create_index WHERE datname = current_database()"); err != nil {
			t.Fatal(err)
		}
		if err := <-built; err == nil {
			t.Fatal("a build whose session ended gave no error")
		}
		release()
		if indexes := f.activityIndexes(); len(indexes) == 0 || !strings.HasSuffix(indexes[0], " false") {
			t.Fatalf("the stopped build left the indexes %v, want an invalid one of the table", indexes)
		}
		// A partition that is made between the two runs has its index from the index of the table.
		f.createMonth(time.Now().UTC().AddDate(1, 0, 0))
		if err := f.buildIndex(f.ctx); err != nil {
			t.Fatal(err)
		}
		f.checkIndexed("after the second run")

		// A run that stopped later: the first partition has its attached index, the second one an index that a build
		// left invalid, and the third one an index of another definition.
		exec := func(statements ...string) {
			t.Helper()
			for _, s := range statements {
				if _, err := f.owner.ExecContext(f.ctx, s); err != nil {
					t.Fatalf("%s: %v", s, err)
				}
			}
		}
		first, second, third := partitions[0], partitions[1], partitions[2]
		exec("DROP INDEX stego.audit_event_activity",
			"CREATE INDEX audit_event_activity ON ONLY stego.audit_event"+activityKeys,
			"CREATE INDEX "+first+"_activity ON stego."+first+activityKeys,
			"ALTER INDEX stego.audit_event_activity ATTACH PARTITION stego."+first+"_activity",
			"CREATE INDEX "+third+"_activity ON stego."+third+" (tenant_id, resource_id)")
		release = f.hold(second)
		stopped := make(chan error, 1)
		go func() {
			_, err := f.owner.ExecContext(f.ctx, "CREATE INDEX CONCURRENTLY "+second+"_activity ON stego."+second+activityKeys)
			stopped <- err
		}()
		f.awaitBuild()
		exec("SELECT pg_cancel_backend(pid) FROM pg_stat_progress_create_index WHERE datname = current_database()")
		if err := <-stopped; err == nil {
			t.Fatal("the build beside the held partition did not stop")
		}
		release()
		index := func(name string) string {
			for _, s := range f.activityIndexes() {
				if strings.HasPrefix(s, name+"_activity ") {
					return s
				}
			}
			return ""
		}
		kept, invalid, other := index(first), index(second), index(third)
		if !strings.HasSuffix(invalid, " false") {
			t.Fatalf("the stopped build of the second partition left the index %q, want an invalid one", invalid)
		}
		if err := f.buildIndex(f.ctx); err != nil {
			t.Fatal(err)
		}
		f.checkIndexed("after the run that went on")
		if index(first) != kept {
			t.Errorf("the finished index of the first partition was %q and is %q, want it kept", kept, index(first))
		}
		if index(second) == invalid || index(third) == other {
			t.Errorf("the invalid index %q or the one of another definition %q was kept", invalid, other)
		}
		// An index of the table with another definition is replaced too.
		exec("DROP INDEX stego.audit_event_activity", "CREATE INDEX audit_event_activity ON stego.audit_event (tenant_id, resource_id)")
		if err := f.checkManifest(false); err == nil {
			t.Error("the manifest of a service that serves no activity accepts an index of the name with another definition")
		}
		if err := f.buildIndex(f.ctx); err != nil {
			t.Fatal(err)
		}
		f.checkIndexed("after an index of another definition")
	})

	t.Run("ST-SUP-RC28-OC10-T03 The drop of the index takes the index of the table and of each partition, also of a build that stopped, and the manifest of a service with no activity accepts the index", func(t *testing.T) {
		f := newPG(t)
		f.recordN(f.writer(), "t1", 1)
		if err := f.checkManifest(false); err != nil {
			t.Fatalf("the manifest of a service that serves no activity gives %v with no index", err)
		}
		drop := func(when string) {
			t.Helper()
			for range 2 {
				if err := f.inTx(f.owner, "t1", func(tx *sql.Tx) error { return DropActivityIndex(f.ctx, tx) }); err != nil {
					t.Fatalf("the drop after %s: %v", when, err)
				}
			}
			if left := f.activityIndexes(); len(left) != 0 {
				t.Fatalf("the drop after %s left %v", when, left)
			}
			if err := f.checkManifest(false); err != nil {
				t.Fatalf("the manifest after the drop after %s gives %v", when, err)
			}
		}
		if err := f.buildIndex(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := f.checkManifest(false); err != nil {
			t.Fatalf("the manifest of a service that serves no activity gives %v on the index of an earlier release", err)
		}
		drop("a complete build")
		partition := f.partitions()[0]
		for _, s := range []string{"CREATE INDEX audit_event_activity ON ONLY stego.audit_event" + activityKeys, "",
			"CREATE INDEX " + partition + "_activity ON stego." + partition + activityKeys} {
			if s == "" {
				// A build that has made the index of the table alone is no fault for the running release.
				if err := f.checkManifest(false); err != nil {
					t.Fatalf("the manifest of a service that serves no activity gives %v on an index that is not complete", err)
				}
				continue
			}
			if _, err := f.owner.ExecContext(f.ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		// An operator rolls back with the statements of the upgrade guide. The first one alone leaves the index of the
		// partition, which a STEGO that does not know the index refuses, and the next job must see that it is there.
		// The guide is for a release that has the audit record in public, and this database has it in RecordSchema.
		guide := strings.ReplaceAll(guideSQL(t, "../../../docs/upgrade.md", "DROP INDEX IF EXISTS public.audit_event_activity;"), "public.", RecordSchema+".")
		first, rest, found := strings.Cut(guide, "\n")
		if !found {
			t.Fatal("the upgrade guide has one statement for the rollback, want one for the partitions too")
		}
		run := func(statement string) {
			t.Helper()
			if _, err := f.owner.ExecContext(f.ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
		has := func(want bool, when string) {
			t.Helper()
			if err := f.inTx(f.owner, "t1", func(tx *sql.Tx) error {
				got, err := HasActivityIndex(f.ctx, tx)
				if got != want {
					t.Errorf("%s: the job sees an index of the activity: %v, want %v", when, got, want)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		has(true, "after the stopped build")
		run(first)
		if left := f.activityIndexes(); len(left) != 1 || !strings.HasPrefix(left[0], partition+"_activity ") {
			t.Fatalf("the first statement of the guide left %v, want the index of %s", left, partition)
		}
		has(true, "after the first statement of the guide")
		run(rest)
		if left := f.activityIndexes(); len(left) != 0 {
			t.Fatalf("the statements of the guide left %v", left)
		}
		has(false, "after the statements of the guide")
		if err := f.checkManifest(false); err != nil {
			t.Fatal(err)
		}
		run(first + rest) // Again, with nothing to remove.
		run("CREATE INDEX " + partition + "_activity ON stego." + partition + activityKeys)
		drop("a stopped build whose index of the table is gone")
		run("CREATE INDEX audit_event_activity ON ONLY stego.audit_event" + activityKeys)
		run("CREATE INDEX " + partition + "_activity ON stego." + partition + activityKeys)
		drop("a stopped build")
		// The runtime role can drop no index.
		if err := f.buildIndex(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := f.inTx(f.runtime, "t1", func(tx *sql.Tx) error { return DropActivityIndex(f.ctx, tx) }); err == nil {
			t.Error("the runtime role dropped the index")
		}
	})
}
