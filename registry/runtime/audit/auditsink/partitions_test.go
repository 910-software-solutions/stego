package auditsink

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// formerTable is the table of the default sink as the releases before the partitions made it (runtime v0.265.0).
const formerTable = `CREATE SCHEMA IF NOT EXISTS stego_audit_sink;
CREATE TABLE stego_audit_sink.entries (
	entry_id    text        PRIMARY KEY CHECK (entry_id <> ''),
	kind        text        NOT NULL CHECK (kind IN ('event', 'anchor')),
	tenant_id   text        NOT NULL CHECK (tenant_id <> ''),
	hash        bytea       NOT NULL,
	prev_hash   bytea,
	body        bytea       NOT NULL,
	received_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
GRANT USAGE ON SCHEMA stego_audit_sink TO {worker};
GRANT SELECT, INSERT ON TABLE stego_audit_sink.entries TO {worker};
`

// month is the first day of the UTC month n months from now.
func month(n int) time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month()+time.Month(n), 1, 0, 0, 0, 0, time.UTC)
}

func partition(m time.Time) string { return monthPrefix + m.Format("200601") }

// eventID is an event ID of the time at.
func eventID(t *testing.T, at time.Time) string {
	t.Helper()
	id, err := audit.NewID(at)
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}

// insert writes one entry as the worker role with the statement of the sink, which is the one of each release.
func (e *env) insert(t *testing.T, id string) int64 {
	t.Helper()
	kind := KindEvent
	if strings.HasPrefix(id, "anchor-") {
		kind = KindAnchor
	}
	result, err := e.worker.Exec("INSERT INTO stego_audit_sink.entries (entry_id, kind, tenant_id, hash, prev_hash, body) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (entry_id) DO NOTHING",
		id, kind, "t1", []byte{1}, nil, []byte("body of "+id))
	if err != nil {
		t.Fatalf("the insert of %s: %v", id, err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// place gives the partition that holds the entry, or an empty text.
func (e *env) place(t *testing.T, id string) string {
	t.Helper()
	var name string
	if err := e.admin.QueryRow("SELECT coalesce(max(tableoid::regclass::text), '') FROM stego_audit_sink.entries WHERE entry_id = $1", id).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(name, "stego_audit_sink.")
}

// partitions gives the names of the partitions in their order.
func (e *env) partitions(t *testing.T) []string {
	t.Helper()
	rows, err := e.admin.Query("SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'stego_audit_sink.entries'::regclass ORDER BY 1")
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

// months gives the names of the partitions of the months from first to last, from now, with more names, in order.
func months(first, last int, more ...string) []string {
	names := slices.Clone(more)
	for n := first; n <= last; n++ {
		names = append(names, partition(month(n)))
	}
	slices.Sort(names)
	return names
}

// maintainAt puts the clock of the maintenance function n months ahead, runs it as the runtime role until no step is
// left, and gives the number of calls. The function of the migration comes back after the test.
func (e *env) maintainAt(t *testing.T, n int) int {
	t.Helper()
	text, err := maintainFunction(e.runtimeRole, retention, "(TIMESTAMPTZ '"+month(n).Add(time.Hour).Format(time.RFC3339)+"')")
	if err != nil {
		t.Fatal(err)
	}
	e.asOwner(t, text)
	for calls := 1; calls <= 1000; calls++ {
		var more bool
		if err := e.runtime.QueryRow("SELECT " + MaintainFunction + "()").Scan(&more); err != nil {
			t.Fatalf("the maintenance: %v", err)
		}
		if !more {
			return calls
		}
	}
	t.Fatal("the maintenance always reports a step left")
	return 0
}

func TestPartitions(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP05-LC15-T05 The table has a partition for this month and the next three, takes a resend once, and gives no role a right to remove an entry", func(t *testing.T) {
		e := newEnv(t)
		if got, want := e.partitions(t), months(0, 3, anchorPartition, otherPartition); !slices.Equal(got, want) {
			t.Fatalf("the partitions are %v, want %v", got, want)
		}
		for id, want := range map[string]string{eventID(t, time.Now()): partition(month(0)), eventID(t, month(1)): partition(month(1)),
			eventID(t, month(1).Add(-time.Millisecond)): partition(month(0)), eventID(t, month(4)): otherPartition, eventID(t, month(-1)): otherPartition,
			"anchor-" + strings.Repeat("0", 64): anchorPartition, uuid.NewString(): otherPartition} {
			if a, b := e.insert(t, id), e.insert(t, id); a != 1 || b != 0 {
				t.Errorf("the entry %s was stored %d times and its resend %d times", id, a, b)
			}
			if got := e.place(t, id); got != want {
				t.Errorf("the entry %s is in %s, want %s", id, got, want)
			}
		}
		denied := func(name, statement string, err error) {
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Errorf("the %s role ran %q: %v, want permission denied (42501)", name, statement, err)
			}
		}
		for _, table := range append(e.partitions(t), Table) {
			for _, statement := range []string{"DELETE FROM " + Schema + "." + table, "UPDATE " + Schema + "." + table + " SET body = 'x'",
				"TRUNCATE " + Schema + "." + table, "DROP TABLE " + Schema + "." + table} {
				_, err := e.worker.Exec(statement)
				denied("worker", statement, err)
				_, err = e.runtime.Exec(statement)
				denied("runtime", statement, err)
			}
			if table != Table {
				statement := "SELECT * FROM " + Schema + "." + table
				_, err := e.worker.Exec(statement)
				denied("worker", statement, err)
			}
		}
		for _, call := range []string{MaintainFunction + "()", Schema + ".add_month('2020-01-01')"} {
			_, err := e.worker.Exec("SELECT " + call)
			denied("worker", call, err)
		}
		_, err := e.runtime.Exec("SELECT " + Schema + ".add_month('2020-01-01')")
		denied("runtime", "add_month", err)
		m, err := Manifest(e.runtimeRole, retention)
		if err != nil {
			t.Fatal(err)
		}
		m.Owner = e.ownerRole
		if err := manifest.Check(ctx, e.admin, m); err != nil {
			t.Errorf("the database does not satisfy the manifest: %v", err)
		}
	})
	t.Run("ST-SUP-RP05-LC15-T06 An entry goes with its month when the retention of the audit ends and not before, and the check of the audit chain still passes", func(t *testing.T) {
		e := newEnv(t)
		sink, err := NewTableSink(e.worker)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, request := range []string{"r1", "r2", "r3"} {
			event := e.record(t, "t1", request, nil)
			if err := sink.Append(ctx, []audit.Event{event}); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, event.ID.String())
		}
		anchor := audit.Anchor{Tenant: "t1", Kind: audit.AnchorPeriodic, Head: bytes.Repeat([]byte{7}, 32), Count: 1}
		if err := sink.Anchor(ctx, anchor); err != nil {
			t.Fatal(err)
		}
		stray := uuid.NewString()
		e.insert(t, stray)
		verify := func(when string) {
			t.Helper()
			tn := mustTenant(t, "t1")
			tx, err := tenant.Begin(ctx, e.runtime, tn, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if findings, err := audit.Verify(ctx, tx, tn, nil); err != nil || len(findings) != 0 {
				t.Errorf("the check of the chain %s gave %v, %v", when, findings, err)
			}
		}
		verify("before the maintenance")
		// The month of the entries ends one month before its last day of retention: after 12 more months it is kept.
		e.maintainAt(t, retention)
		if n := e.count(t, "SELECT count(*) FROM stego_audit_sink.entries"); n != 5 {
			t.Fatalf("%d entries are left while the retention runs, want 5", n)
		}
		e.maintainAt(t, retention+1)
		for _, id := range ids {
			if got := e.place(t, id); got != "" {
				t.Errorf("the entry of an event is still in %s after its retention", got)
			}
		}
		if n := e.count(t, "SELECT count(*) FROM stego_audit_sink.entries"); n != 0 {
			t.Errorf("%d entries are left after the retention, want none, also no anchor", n)
		}
		if got := e.partitions(t); slices.Contains(got, partition(month(0))) || !slices.Contains(got, partition(month(1))) || !slices.Contains(got, partition(month(retention+4))) {
			t.Errorf("the partitions are %v, want no %s, and the months after it up to %s", got, partition(month(0)), partition(month(retention+4)))
		}
		verify("after the maintenance")
	})
	t.Run("ST-SUP-RP05-LC15-T07 The table of an earlier release becomes a partition with every entry, takes the inserts of that release, and its old entries go", func(t *testing.T) {
		e := newEnv(t)
		e.asOwner(t, "DROP TABLE stego_audit_sink.entries; DROP FUNCTION stego_audit_sink.add_month(date), stego_audit_sink.first_id(date), "+MaintainFunction+"()")
		e.asOwner(t, strings.ReplaceAll(formerTable, "{worker}", e.workerRole))
		kept, old, ahead, far := eventID(t, time.Now()), eventID(t, month(-retention).Add(-time.Hour)), eventID(t, month(1)), eventID(t, month(9))
		anchorID, random := "anchor-"+strings.Repeat("a", 64), "f"+uuid.NewString()[1:]
		all := []string{kept, old, ahead, far, anchorID, random}
		for _, id := range all {
			e.insert(t, id)
		}
		// More old entries than one call removes.
		if _, err := e.admin.Exec(`INSERT INTO stego_audit_sink.entries (entry_id, kind, tenant_id, hash, body)
			SELECT left($1, 14) || substr(gen_random_uuid()::text, 15), 'event', 't1', '\x01', 'old' FROM generate_series(1, $2)`, old, expireBatch+10); err != nil {
			t.Fatal(err)
		}
		before := e.count(t, "SELECT count(*) FROM stego_audit_sink.entries")
		sum := "SELECT ('x' || left(md5(string_agg(e::text, ',' ORDER BY entry_id)), 7))::bit(28)::int FROM stego_audit_sink.entries AS e"
		digest := e.count(t, sum)
		e.migrate(t)
		if after := e.count(t, "SELECT count(*) FROM stego_audit_sink.entries"); after != before || e.count(t, sum) != digest {
			t.Fatalf("%d entries before the migration and %d after, or another content", before, after)
		}
		if got, want := e.partitions(t), months(1, 3, anchorPartition, formerPartition, otherPartition); !slices.Equal(got, want) {
			t.Errorf("the partitions are %v, want %v", got, want)
		}
		for id, want := range map[string]string{kept: formerPartition, old: formerPartition, ahead: partition(month(1)), far: otherPartition, anchorID: anchorPartition, random: otherPartition} {
			if got := e.place(t, id); got != want {
				t.Errorf("the entry %s is in %s, want %s", id, got, want)
			}
			// The statement of the earlier release finds the entry, so its resend stores nothing new.
			if n := e.insert(t, id); n != 0 {
				t.Errorf("a resend of %s stored it again", id)
			}
		}
		if n := e.insert(t, eventID(t, time.Now())); n != 1 {
			t.Errorf("a new entry of this month was stored %d times", n)
		}
		for _, statement := range []string{"SELECT * FROM", "DELETE FROM"} {
			if _, err := e.worker.Exec(statement + " stego_audit_sink." + formerPartition); err == nil {
				t.Errorf("the worker role ran %s on the former table", statement)
			}
		}
		// The migration runs again and changes nothing.
		names := e.partitions(t)
		e.migrate(t)
		if got := e.partitions(t); !slices.Equal(got, names) {
			t.Errorf("a second migration made %v of %v", got, names)
		}
		// The entries whose retention ended go in batches; each other one stays until the former table goes whole.
		calls := e.maintainAt(t, 0)
		if n := e.count(t, "SELECT count(*) FROM stego_audit_sink.entries WHERE body = 'old'"); n != 0 || e.place(t, old) != "" || calls != 2 {
			t.Errorf("%d old entries are left after %d calls, want none after 2", n, calls)
		}
		if got := e.place(t, kept); got != formerPartition {
			t.Errorf("the entry of this month is in %q after the maintenance, want %s", got, formerPartition)
		}
		e.maintainAt(t, retention+1)
		if got := e.partitions(t); slices.Contains(got, formerPartition) || e.place(t, kept) != "" || e.place(t, ahead) != partition(month(1)) {
			t.Errorf("after the retention of this month the partitions are %v, want no %s and the entry of the next month", got, formerPartition)
		}
	})
	t.Run("ST-SUP-RP05-LC15-T08 The partition of a month takes the entries that came before it was made", func(t *testing.T) {
		e := newEnv(t)
		early, other := eventID(t, month(5)), eventID(t, month(40))
		e.insert(t, early)
		e.insert(t, other)
		if got := e.place(t, early); got != otherPartition {
			t.Fatalf("the entry of a month with no partition is in %q", got)
		}
		e.maintainAt(t, 2)
		if a, b := e.place(t, early), e.place(t, other); a != partition(month(5)) || b != otherPartition {
			t.Errorf("the two entries are in %q and %q, want %s and %s", a, b, partition(month(5)), otherPartition)
		}
		if n := e.insert(t, early); n != 0 {
			t.Error("a resend stored the moved entry again")
		}
	})
	t.Run("ST-SUP-RP05-LC15-T09 A migration run again waits for no running insert, and the maintenance ends when the lease is lost", func(t *testing.T) {
		e := newEnv(t)
		tx, err := e.worker.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("INSERT INTO stego_audit_sink.entries (entry_id, kind, tenant_id, hash, body) VALUES ($1, 'event', 't1', '\\x01', 'x')", eventID(t, time.Now())); err != nil {
			t.Fatal(err)
		}
		e.migrate(t)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := e.admin.Exec(lease.LeasesTable + "; INSERT INTO public.leases (name) VALUES ('controller'); GRANT SELECT, INSERT, UPDATE ON public.leases TO " + e.runtimeRole); err != nil {
			t.Fatal(err)
		}
		client, err := lease.New(e.runtime, "controller", "holder-1", lease.Settings{})
		if err != nil {
			t.Fatal(err)
		}
		held, err := client.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := Maintain(ctx, e.runtime, held); err != nil || n != 1 {
			t.Errorf("the maintenance with nothing to do ran %d calls: %v, want 1", n, err)
		}
		if _, err := e.admin.Exec("UPDATE public.leases SET holder = 'holder-2', token = token + 1; DROP TABLE stego_audit_sink." + partition(month(3))); err != nil {
			t.Fatal(err)
		}
		if _, err := Maintain(ctx, e.runtime, held); err == nil {
			t.Error("the maintenance ran with a lease that another process holds")
		}
		if got := e.partitions(t); slices.Contains(got, partition(month(3))) {
			t.Error("the maintenance made a partition with a lost lease")
		}
		if _, err := Maintain(ctx, e.runtime, nil); err == nil {
			t.Error("the maintenance ran with no lease")
		}
	})
	t.Run("ST-SUP-RP05-LC15-T10 The maintenance function takes no role that is not a SQL name and no retention below one month", func(t *testing.T) {
		for _, c := range []struct {
			role   string
			months int
		}{{"", 12}, {`shop"; DROP TABLE x; --`, 12}, {"shop_runtime", 0}, {"shop_runtime", -1}} {
			if _, err := MaintainMigration(c.role, c.months); err == nil {
				t.Errorf("MaintainMigration(%q, %d) gave no error", c.role, c.months)
			}
			if _, err := Manifest(c.role, c.months); err == nil {
				t.Errorf("Manifest(%q, %d) gave no error", c.role, c.months)
			}
		}
		text, err := MaintainMigration("shop_runtime", 7)
		if err != nil || !strings.Contains(text, "make_interval(months => 7)") || !strings.Contains(text, fmt.Sprintf(`GRANT EXECUTE ON FUNCTION %s() TO "shop_runtime"`, MaintainFunction)) {
			t.Errorf("the maintenance does not hold the retention and the role: %v\n%s", err, text)
		}
	})

	t.Run("ST-SUP-RP05-LC15-T11 A role that read the table of an earlier release, with a plain or a quoted name, reads the partitioned table and not the former one", func(t *testing.T) {
		e := newEnv(t)
		e.asOwner(t, "DROP TABLE stego_audit_sink.entries; DROP FUNCTION stego_audit_sink.add_month(date), stego_audit_sink.first_id(date), "+MaintainFunction+"()")
		e.asOwner(t, strings.ReplaceAll(formerTable, "{worker}", e.workerRole))
		suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
		plain, quoted, columns, given, other := "reader_"+suffix, "Audit-Reader@"+suffix+".example", "columns_"+suffix, "given-"+suffix, "other_"+suffix
		for _, role := range []string{plain, quoted, columns, given, other} {
			name := `"` + role + `"`
			if _, err := e.admin.Exec("CREATE ROLE " + name + " NOLOGIN; GRANT USAGE ON SCHEMA stego_audit_sink TO " + name); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := e.admin.Exec("DROP OWNED BY " + name + "; DROP ROLE " + name); err != nil {
					t.Errorf("drop the role %s: %v", role, err)
				}
			})
		}
		// One reader gave its right on, so a revoke from it alone would fail.
		e.asOwner(t, `GRANT SELECT ON stego_audit_sink.entries TO `+plain+`; GRANT SELECT ON stego_audit_sink.entries TO "`+quoted+`" WITH GRANT OPTION;
			GRANT SELECT (entry_id, "hash") ON stego_audit_sink.entries TO `+columns+`; GRANT INSERT ON stego_audit_sink.entries TO `+other)
		if _, err := e.admin.Exec(`SET ROLE "` + quoted + `"; GRANT SELECT ON stego_audit_sink.entries TO "` + given + `"; RESET ROLE`); err != nil {
			t.Fatal(err)
		}
		id := eventID(t, time.Now())
		e.insert(t, id)
		e.migrate(t)
		read := func(role, what, table string) error {
			tx, err := e.admin.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`SET LOCAL ROLE "` + role + `"`); err != nil {
				t.Fatal(err)
			}
			var n int
			if err := tx.QueryRow("SELECT count("+what+") FROM stego_audit_sink."+table+" WHERE entry_id = $1", id).Scan(&n); err != nil {
				return err
			}
			if n != 1 {
				t.Errorf("the role %s reads %d entries, want 1", role, n)
			}
			return nil
		}
		for role, what := range map[string]string{plain: "body", quoted: "body", given: "body", columns: "hash"} {
			if err := read(role, what, "entries"); err != nil {
				t.Errorf("the role %s lost its access to the entries: %v", role, err)
			}
			if err := read(role, "entry_id", formerPartition); err == nil {
				t.Errorf("the role %s still reads the former table itself", role)
			}
		}
		if err := read(columns, "body", "entries"); err == nil {
			t.Error("a role that read two columns reads the body now")
		}
		if err := read(other, "entry_id", "entries"); err == nil {
			t.Error("a role that could not read the former table reads the entries now")
		}
		if n := e.count(t, "SELECT count(*) FROM pg_class c, aclexplode(c.relacl) a WHERE c.oid = 'stego_audit_sink."+formerPartition+"'::regclass AND a.grantee <> c.relowner"); n != 0 {
			t.Errorf("%d rights of other roles are left on the former table", n)
		}
	})
}
