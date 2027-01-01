package query

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// viewersEnv is an env with the table of the viewers, the grants of the runtime role on the orders that the wiring of
// a service gives it, and a query runtime whose metrics the test reads.
type viewersEnv struct {
	*env
	rt     *Runtime
	reader *sdkmetric.ManualReader
	orders *Entity[Order]
}

func newViewersEnv(t *testing.T) *viewersEnv {
	t.Helper()
	e := newEnv(t)
	text, err := ViewersMigration(e.runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{text, "GRANT UPDATE, DELETE ON app.orders TO " + e.runtime} {
		e.insert(t, statement)
	}
	t.Cleanup(func() { _, _ = e.admin.Exec("DROP SCHEMA IF EXISTS stego_viewers CASCADE") })
	reader := sdkmetric.NewManualReader()
	az, err := authz.New(authz.Config{Provider: &fakeDecision{decide: allowAll}, DB: e.db, Schema: "authz", Outbox: e.queue})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := New(Config{DB: e.db, AuditDB: e.auditDB, Audit: e.writer, Authz: az, Service: "shop",
		Meter: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))})
	if err != nil {
		t.Fatal(err)
	}
	return &viewersEnv{env: e, rt: rt, reader: reader, orders: orderEntity(t, false)}
}

func (e *viewersEnv) order(t *testing.T, tenantID, id string) {
	t.Helper()
	e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ($1, $2, 1)", tenantID, id)
}

// view records a view of the order as the generated read handler does after its answer.
func (e *viewersEnv) view(t *testing.T, ctx context.Context, tenantID, subject, id string) {
	t.Helper()
	b := bound(t, tenantID, subject, "read-order")
	e.rt.RecordView(ctx, b.Tenant, b.Principal, e.orders, id)
}

// entries gives each entry as "tenant type/id actor first last" with the two times as their age in minutes.
func (e *viewersEnv) entries(t *testing.T) []string {
	t.Helper()
	rows, err := e.admin.Query(`SELECT tenant_id || ' ' || resource_type || '/' || resource_id || ' ' || actor_id || ' ' ||
 (extract(epoch FROM now() - first_viewed_at) / 60)::int || ' ' || (extract(epoch FROM now() - last_viewed_at) / 60)::int FROM stego_viewers.entries ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (e *viewersEnv) want(t *testing.T, when string, want ...string) {
	t.Helper()
	if got := e.entries(t); !slices.Equal(got, want) {
		t.Fatalf("%s: the entries are %q, want %q", when, got, want)
	}
}

// age moves the times of every entry back by the minutes.
func (e *viewersEnv) age(t *testing.T, minutes int) {
	t.Helper()
	e.insert(t, "UPDATE stego_viewers.entries SET first_viewed_at = first_viewed_at - $1 * interval '1 minute', last_viewed_at = last_viewed_at - $1 * interval '1 minute'", minutes)
}

// failed gives the count of the views that were not written, and fails for an attribute other than the entity.
func (e *viewersEnv) failed(t *testing.T) int64 {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := e.reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "query.view.failed" {
				for _, point := range sum.DataPoints {
					total += point.Value
					if value, _ := point.Attributes.Value("entity"); point.Attributes.Len() != 1 || value.AsString() != "order" {
						t.Errorf("a data point of query.view.failed has the attributes %v, want the entity only", point.Attributes.ToSlice())
					}
				}
			}
		}
	}
	return total
}

// hold runs the statement as the superuser in a transaction that stays open until the call of the function given, or
// until the test ends, so that a test that fails does not hold its own clean-up.
func (e *viewersEnv) hold(t *testing.T, statement string) func() {
	t.Helper()
	tx, err := e.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.Exec(statement); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
	return func() { _ = tx.Rollback() }
}

// countRemoved makes a trigger that counts the entries that each transaction removes, for mostRemoved.
func countRemoved(t *testing.T, e *viewersEnv) {
	t.Helper()
	e.insert(t, `CREATE TABLE public.removed (xid text, n int); GRANT INSERT ON public.removed TO `+e.runtime+`;
CREATE FUNCTION public.count_removed() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN INSERT INTO public.removed SELECT pg_current_xact_id()::text, count(*) FROM gone; RETURN NULL; END$$;
CREATE TRIGGER removed AFTER DELETE ON stego_viewers.entries REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION public.count_removed()`)
}

// mostRemoved gives the most entries that one transaction removed.
func mostRemoved(t *testing.T, e *viewersEnv) int {
	t.Helper()
	var most int
	if err := e.admin.QueryRow("SELECT max(n) FROM (SELECT sum(n) AS n FROM public.removed GROUP BY xid) s").Scan(&most); err != nil {
		t.Fatal(err)
	}
	return most
}

func TestViewers(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP11-LC28-T01 A view makes one entry for each person and row, a view within 15 minutes changes nothing, and a later one moves only the latest time", func(t *testing.T) {
		e := newViewersEnv(t)
		e.order(t, "t1", "o1")
		e.order(t, "t1", "o2")
		e.order(t, "t2", "o1")
		e.view(t, ctx, "t1", "user:kim", "o1")
		e.want(t, "after the first view", "t1 order/o1 user:kim 0 0")
		e.age(t, 14)
		e.view(t, ctx, "t1", "user:kim", "o1")
		e.want(t, "after a view 14 minutes later", "t1 order/o1 user:kim 14 14")
		e.age(t, 2)
		e.view(t, ctx, "t1", "user:kim", "o1")
		e.want(t, "after a view 16 minutes later", "t1 order/o1 user:kim 16 0")
		e.view(t, ctx, "t1", "user:lee", "o1")
		e.view(t, ctx, "t1", "user:kim", "o2")
		e.view(t, ctx, "t2", "user:kim", "o1")
		e.want(t, "after the views of others", "t1 order/o1 user:kim 16 0", "t1 order/o1 user:lee 0 0", "t1 order/o2 user:kim 0 0", "t2 order/o1 user:kim 0 0")
		if n := e.failed(t); n != 0 {
			t.Errorf("%d views count as failed, want none", n)
		}
	})

	t.Run("ST-SUP-RP11-LC28-T02 A service account, a row that is not there and a row of another tenant make no entry", func(t *testing.T) {
		e := newViewersEnv(t)
		e.order(t, "t1", "o1")
		e.view(t, ctx, "t1", "service_account:sync", "o1")
		e.view(t, ctx, "t1", "user:kim", "o9")
		e.view(t, ctx, "t2", "user:kim", "o1")
		var none *Runtime
		b := bound(t, "t1", "user:kim", "read-order")
		none.RecordView(ctx, b.Tenant, b.Principal, e.orders, "o1")
		e.rt.RecordView(ctx, b.Tenant, b.Principal, nil, "o1")
		e.want(t, "after the views that do not count")
		if n := e.failed(t); n != 0 {
			t.Errorf("%d views count as failed, want none", n)
		}
	})

	t.Run("ST-SUP-RP11-LC28-T03 A view waits for no lock: it passes over a row that a delete holds, an entry that another transaction holds and a view of the same person, and an update of the row does not stop it", func(t *testing.T) {
		e := newViewersEnv(t)
		for _, id := range []string{"o1", "o2", "o3", "o4", "o5"} {
			e.order(t, "t1", id)
		}
		e.view(t, ctx, "t1", "user:kim", "o3")
		e.view(t, ctx, "t1", "user:kim", "o4")
		e.age(t, 20)
		releases := []func(){
			e.hold(t, "SELECT 1 FROM app.orders WHERE id = 'o1' FOR UPDATE"),
			e.hold(t, "UPDATE app.orders SET total = 2 WHERE id = 'o2'"),
			e.hold(t, "UPDATE stego_viewers.entries SET last_viewed_at = last_viewed_at WHERE resource_id = 'o3'"),
			// The clean-up job that has not committed yet.
			e.hold(t, "DELETE FROM stego_viewers.entries WHERE resource_id = 'o4'"),
			// Another view of the same person that has not committed yet.
			e.hold(t, "SELECT pg_advisory_xact_lock(hashtextextended('stego.view:' || jsonb_build_array('t1', 'order', 'o5', 'user:kim')::text, 0)); INSERT INTO stego_viewers.entries VALUES ('t1', 'order', 'o5', 'user:kim', now(), now())"),
		}
		for _, id := range []string{"o1", "o2", "o3", "o4", "o5"} {
			start := time.Now()
			e.view(t, ctx, "t1", "user:kim", id)
			if took := time.Since(start); took > ViewTimeout {
				t.Errorf("the view of %s beside the held lock took %v", id, took)
			}
		}
		e.want(t, "beside the held locks", "t1 order/o2 user:kim 0 0", "t1 order/o3 user:kim 20 20", "t1 order/o4 user:kim 20 20")
		// The three views that were left out are counted, and the one that says the same as the open view is not.
		if n := e.failed(t); n != 3 {
			t.Errorf("%d views count as failed, want those of o1, o3 and o4", n)
		}
		for _, release := range releases {
			release()
		}
	})

	t.Run("ST-SUP-RP11-LC28-T04 A view that cannot be written ends within its time, counts as failed and stops nothing, and a caller that went away does not stop a view", func(t *testing.T) {
		e := newViewersEnv(t)
		e.order(t, "t1", "o1")
		gone, cancel := context.WithCancel(ctx)
		cancel()
		e.view(t, gone, "t1", "user:kim", "o1")
		e.want(t, "after the view of a caller that went away", "t1 order/o1 user:kim 0 0")
		release := e.hold(t, "LOCK TABLE stego_viewers.entries IN ACCESS EXCLUSIVE MODE")
		start := time.Now()
		e.view(t, ctx, "t1", "user:lee", "o1")
		if took := time.Since(start); took > ViewTimeout+200*time.Millisecond {
			t.Errorf("the view of a table that a change holds took %v, want at most %v", took, ViewTimeout)
		}
		release()
		if n := e.failed(t); n != 1 {
			t.Errorf("%d views count as failed, want 1", n)
		}
		e.insert(t, "REVOKE INSERT ON stego_viewers.entries FROM "+e.runtime)
		e.view(t, ctx, "t1", "user:lee", "o1")
		if n := e.failed(t); n != 2 {
			t.Errorf("%d views count as failed, want 2", n)
		}
		e.want(t, "after the failed views", "t1 order/o1 user:kim 0 0")
	})

	t.Run("ST-SUP-RP11-LC28-T05 No entry of a row stays after its delete committed, also when persons view the row at the same time", func(t *testing.T) {
		e := newViewersEnv(t)
		b := bound(t, "t1", "user:kim", "delete-order")
		seen := 0
		for round := range 100 {
			id := fmt.Sprintf("o-%d", round)
			e.order(t, "t1", id)
			var viewers sync.WaitGroup
			start := make(chan struct{})
			for n := range 4 {
				viewers.Go(func() {
					<-start
					time.Sleep(time.Duration(n) * time.Millisecond)
					e.view(t, ctx, "t1", fmt.Sprintf("user:v%d", n), id)
				})
			}
			close(start)
			time.Sleep(time.Duration(round%6) * time.Millisecond)
			tx, err := tenant.Begin(ctx, e.db, b.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM app.orders WHERE tenant_id = 't1' AND id = $1", id); err != nil {
				t.Fatal(err)
			}
			var before int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM stego_viewers.entries WHERE resource_id = $1", id).Scan(&before); err != nil {
				t.Fatal(err)
			}
			seen += before
			if err := ForgetViews(ctx, tx, b.Tenant, "order", id); err != nil {
				t.Fatal(err)
			}
			if err := tenant.Commit(ctx, tx, b.Tenant); err != nil {
				t.Fatal(err)
			}
			viewers.Wait()
			if left := e.entries(t); len(left) != 0 {
				t.Fatalf("round %d: after the delete the entries are %q, want none", round, left)
			}
		}
		if seen == 0 || seen == 400 {
			t.Errorf("the deletes found %d entries of 400 views, so the views and the deletes did not run at the same time", seen)
		}
	})

	t.Run("ST-SUP-RP11-LC28-T06 The viewers of a row are given in pages, the latest view first, only of that row, that tenant and the kept time", func(t *testing.T) {
		e := newViewersEnv(t)
		now := time.Now().UTC().Truncate(time.Microsecond)
		add := func(tenantID, id, actor string, last time.Time) {
			e.insert(t, "INSERT INTO stego_viewers.entries VALUES ($1, 'order', $2, $3, $4, $5)", tenantID, id, actor, last.Add(-time.Hour), last)
		}
		// Two entries of one time, and an ID that itself holds a separator.
		add("t1", "o1", "user:a", now.Add(-3*time.Minute))
		add("t1", "o1", "user:issuer|b:c.d", now.Add(-2*time.Minute))
		add("t1", "o1", "user:B", now.Add(-2*time.Minute))
		add("t1", "o1", "user:old", now.Add(-48*time.Hour))
		add("t1", "o2", "user:x", now)
		add("t2", "o1", "user:y", now)
		b := bound(t, "t1", "user:kim", "viewers")
		read := func(tn tenant.Tenant, since time.Time, after ViewerPosition, limit int) ([]Viewer, ViewerPosition, error) {
			tx, err := tenant.Begin(ctx, e.db, b.Tenant, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			return Viewers(ctx, tx, tn, "order", "o1", since, after, limit)
		}
		since := ViewersSince(now, 24*time.Hour)
		if !since.Equal(now.Add(-24 * time.Hour)) {
			t.Errorf("the viewers of a day are kept since %v, want %v", since, now.Add(-24*time.Hour))
		}
		var got []string
		var after ViewerPosition
		for page := 0; ; page++ {
			viewers, next, err := read(b.Tenant, since, after, 1)
			if err != nil || len(viewers) != 1 {
				t.Fatalf("page %d gave %v, %v", page, viewers, err)
			}
			v := viewers[0]
			if !v.FirstViewed.Equal(v.LastViewed.Add(-time.Hour)) || v.Actor.Type != "user" {
				t.Errorf("the entry %+v does not have the times and the type of its row", v)
			}
			got = append(got, v.Actor.ID+" "+now.Sub(v.LastViewed).String())
			if next.IsZero() {
				break
			}
			// The position goes on from its text form, as a cursor carries it.
			if after, err = ParseViewerPosition(next.Text()); err != nil || after != next {
				t.Fatalf("the position %v reads back as %v, %v", next, after, err)
			}
		}
		if want := []string{"issuer|b:c.d 2m0s", "B 2m0s", "a 3m0s"}; !slices.Equal(got, want) {
			t.Errorf("the pages gave %q, want %q", got, want)
		}
		if viewers, next, err := read(b.Tenant, since, ViewerPosition{}, 3); err != nil || len(viewers) != 3 || !next.IsZero() {
			t.Errorf("a page of exactly the entries gave %d, the position %v and %v, want 3 and no position", len(viewers), next, err)
		}
		// The wall of the database holds also when the caller names another tenant than that of the transaction.
		other := bound(t, "t2", "user:kim", "viewers").Tenant
		if viewers, _, err := read(other, since, ViewerPosition{}, 3); err != nil || len(viewers) != 0 {
			t.Errorf("the viewers of another tenant gave %v, %v, want none", viewers, err)
		}
		for _, limit := range []int{0, MaxViewers + 1} {
			if _, _, err := read(b.Tenant, since, ViewerPosition{}, limit); err == nil {
				t.Errorf("a page of %d entries is not refused", limit)
			}
		}
		for _, text := range []string{"x", "1", "1.", "x.user:a", "."} {
			if p, err := ParseViewerPosition(text); err == nil {
				t.Errorf("the text %q reads as the position %v", text, p)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC28-T07 The clean-up removes each entry past its time, of a retired tenant too, at most 1,000 in one transaction, and keeps the others", func(t *testing.T) {
		e := newViewersEnv(t)
		list, err := tenant.Migration("public", e.runtime)
		if err != nil {
			t.Fatal(err)
		}
		e.insert(t, list)
		e.insert(t, "INSERT INTO public.stego_tenants (tenant_id, retired_at) VALUES ('t1', NULL), ('t2', now())")
		e.insert(t, "INSERT INTO stego_viewers.entries SELECT 't1', 'order', 'o' || n, 'user:a', now() - interval '91 days', now() - interval '91 days' FROM generate_series(1, 1500) n")
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t2', 'order', 'o1', 'user:a', now() - interval '91 days', now() - interval '91 days')")
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t1', 'order', 'o1', 'user:b', now() - interval '91 days', now() - interval '89 days'), ('t2', 'order', 'o1', 'user:b', now(), now())")
		countRemoved(t, e)
		// An entry that another transaction holds is passed over, and goes with the next run.
		release := e.hold(t, "SELECT 1 FROM stego_viewers.entries WHERE resource_id = 'o7' FOR UPDATE")
		const kept = 90 * 24 * time.Hour
		if n, err := CleanViewers(ctx, e.db, "public", kept); err != nil || n != 1500 {
			t.Fatalf("the clean-up removed %d entries (%v), want the 1,500 that nothing holds", n, err)
		}
		release()
		if n, err := CleanViewers(ctx, e.db, "public", kept); err != nil || n != 1 {
			t.Fatalf("the next clean-up removed %d entries (%v), want the one that was held", n, err)
		}
		e.want(t, "after the clean-up", "t1 order/o1 user:b 131040 128160", "t2 order/o1 user:b 0 0")
		if most := mostRemoved(t, e); most != ViewersBatch {
			t.Errorf("the largest transaction removed %d entries, want %d", most, ViewersBatch)
		}
		if _, err := CleanViewers(ctx, e.db, "public", time.Hour); err == nil {
			t.Error("a clean-up of entries that are kept for an hour is not refused")
		}
	})

	t.Run("ST-SUP-RP11-LC28-T14 An erased person is off each list from the commit, by one row and in one tenant, comes back only with a later view, and the mark goes when each entry that it hides is out of its time", func(t *testing.T) {
		e := newViewersEnv(t)
		for _, id := range []string{"o1", "o2"} {
			e.order(t, "t1", id)
			e.order(t, "t2", id)
			for _, tenantID := range []string{"t1", "t2"} {
				e.view(t, ctx, tenantID, "user:sam", id)
				e.view(t, ctx, tenantID, "user:kim", id)
			}
		}
		b := bound(t, "t1", "user:sam", "viewers")
		sam := authz.Subject{Type: "user", ID: "sam"}
		// read gives the lists of an order in t1 as "actor" and of the erased persons as "actor erased".
		read := func(id string) []string {
			t.Helper()
			tx, err := tenant.Begin(ctx, e.db, b.Tenant, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			var out []string
			for name, list := range map[string]func(context.Context, *sql.Tx, tenant.Tenant, string, string, time.Time, ViewerPosition, int) ([]Viewer, ViewerPosition, error){"": Viewers, " erased": ErasedViewers} {
				got, _, err := list(ctx, tx, b.Tenant, "order", id, time.Now().Add(-24*time.Hour), ViewerPosition{}, 10)
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range got {
					if v.Erased.IsZero() != (name == "") || v.FirstViewed.After(v.LastViewed) {
						t.Errorf("the entry%s is %+v", name, v)
					}
					out = append(out, v.Actor.ID+name)
				}
			}
			slices.Sort(out)
			return out
		}
		forget := func(commit bool) {
			t.Helper()
			tx, err := tenant.Begin(ctx, e.db, b.Tenant, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			// The mark takes its own time, not the one of the start of the transaction.
			if _, err := tx.Exec("SELECT now()"); err != nil {
				t.Fatal(err)
			}
			e.view(t, ctx, "t1", "user:sam", "o1")
			if err := ForgetViewer(ctx, tx, b.Tenant, sam); err != nil {
				t.Fatal(err)
			}
			if got := read("o1"); !slices.Equal(got, []string{"kim", "sam"}) {
				t.Errorf("before the commit the lists give %v", got)
			}
			if commit {
				if err := tenant.Commit(ctx, tx, b.Tenant); err != nil {
					t.Fatal(err)
				}
			}
		}
		e.age(t, 20)
		forget(false)
		if got := read("o1"); !slices.Equal(got, []string{"kim", "sam"}) {
			t.Errorf("after an erasure that rolled back the lists give %v", got)
		}
		e.age(t, 20)
		forget(true)
		for _, id := range []string{"o1", "o2"} {
			if got := read(id); !slices.Equal(got, []string{"kim", "sam erased"}) {
				t.Errorf("after the erasure the lists of %s give %v, want sam among the erased persons alone", id, got)
			}
		}
		var marks int
		if err := e.admin.QueryRow("SELECT count(*) FROM stego_viewers.forgotten").Scan(&marks); err != nil || marks != 1 || len(e.entries(t)) != 8 {
			t.Errorf("%d marks (%v) and the entries %q, want one mark and the 8 entries", marks, err, e.entries(t))
		}
		// A view after the erasure is written at once, also inside the 15 minutes, and shows no time from before.
		e.view(t, ctx, "t1", "user:sam", "o1")
		if got := read("o1"); !slices.Equal(got, []string{"kim", "sam"}) {
			t.Errorf("after a later view the lists give %v, want sam back", got)
		}
		tx, err := tenant.Begin(ctx, e.db, b.Tenant, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := Viewers(ctx, tx, b.Tenant, "order", "o1", time.Now().Add(-24*time.Hour), ViewerPosition{}, 1)
		_ = tx.Rollback()
		if err != nil || len(got) != 1 || got[0].Actor != sam || !got[0].FirstViewed.Equal(got[0].LastViewed) {
			t.Errorf("the entry of the person who came back is %+v (%v), want no time from before the erasure", got, err)
		}
		// Another tenant never knew of it.
		b = bound(t, "t2", "user:kim", "viewers")
		if got := read("o1"); !slices.Equal(got, []string{"kim", "sam"}) {
			t.Errorf("in another tenant the lists give %v", got)
		}
		// The clean-up keeps the mark as long as it hides an entry that is in its time.
		list, err := tenant.Migration("public", e.runtime)
		if err != nil {
			t.Fatal(err)
		}
		e.insert(t, list)
		e.insert(t, "INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1'), ('t2')")
		for _, c := range []struct{ hours, want int }{{23, 1}, {25, 0}} {
			hours, want := c.hours, c.want
			e.insert(t, "UPDATE stego_viewers.forgotten SET forgotten_at = now() - $1 * interval '1 hour'", hours)
			if want == 0 {
				e.insert(t, "UPDATE stego_viewers.entries SET first_viewed_at = first_viewed_at - interval '26 hours', last_viewed_at = last_viewed_at - interval '26 hours' WHERE actor_id = 'user:sam'")
			}
			if _, err := CleanViewers(ctx, e.db, "public", 24*time.Hour); err != nil {
				t.Fatal(err)
			}
			if err := e.admin.QueryRow("SELECT count(*) FROM stego_viewers.forgotten").Scan(&marks); err != nil || marks != want {
				t.Errorf("the clean-up of a day left %d marks of %d hours (%v), want %d", marks, hours, err, want)
			}
			if want == 0 && strings.Contains(strings.Join(e.entries(t), " "), "sam") {
				t.Errorf("the clean-up left %q", e.entries(t))
			}
		}
	})

	t.Run("ST-SUP-RP11-LC28-T13 The statement of the operations guide removes each entry of one person in one tenant, at most 1,000 in one transaction, waits for no request, and can run again", func(t *testing.T) {
		data, err := os.ReadFile("../../../docs/operations.md")
		if err != nil {
			t.Fatal(err)
		}
		_, statement, found := strings.Cut(string(data), "   DO $$DECLARE n bigint; BEGIN\n")
		statement, _, closed := strings.Cut(statement, "   ```")
		if !found || !closed || !strings.Contains(statement, "stego_viewers.entries") {
			t.Fatal("docs/operations.md has no statement that removes the entries of a person")
		}
		statement = strings.NewReplacer("<tenant ID>", "t1", "<ID>", "issuer|b").Replace("DO $$DECLARE n bigint; BEGIN\n" + statement)
		e := newViewersEnv(t)
		e.insert(t, "INSERT INTO stego_viewers.entries SELECT 't1', 'order', 'o' || n, 'user:issuer|b', now(), now() FROM generate_series(1, 2500) n")
		others := []string{"t1 order/o1 service_account:issuer|b 0 0", "t1 order/o1 user:issuer|b2 0 0", "t2 order/o1 user:issuer|b 0 0"}
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t1', 'order', 'o1', 'service_account:issuer|b', now(), now()), ('t1', 'order', 'o1', 'user:issuer|b2', now(), now()), ('t2', 'order', 'o1', 'user:issuer|b', now(), now())")
		countRemoved(t, e)
		release := e.hold(t, "SELECT 1 FROM stego_viewers.entries WHERE resource_id = 'o7' FOR UPDATE")
		e.insert(t, statement)
		e.want(t, "after the statement beside a held entry", slices.Insert(slices.Clone(others), 2, "t1 order/o7 user:issuer|b 0 0")...)
		release()
		// Row-level security holds for an administrator who is not a superuser: the statement names the tenant to it.
		for range 2 {
			if _, err := e.db.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
			e.want(t, "after the statement again", others...)
		}
		if most := mostRemoved(t, e); most != 1000 {
			t.Errorf("the largest transaction removed %d entries, want 1,000", most)
		}
	})

	t.Run("ST-SUP-RP11-LC28-T08 The table of the viewers is walled to its tenant and to the runtime role, and its migration runs again with no change and no strong lock", func(t *testing.T) {
		e := newViewersEnv(t)
		m, err := ViewersManifest(e.runtime)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.admin.QueryRow("SELECT current_user").Scan(&m.Owner); err != nil {
			t.Fatal(err)
		}
		if err := manifest.Check(ctx, e.db, m); err != nil {
			t.Fatalf("the manifest of the viewers gives %v on the database of the migration", err)
		}
		text, err := ViewersMigration(e.runtime)
		if err != nil {
			t.Fatal(err)
		}
		release := e.hold(t, "LOCK TABLE stego_viewers.entries IN ROW EXCLUSIVE MODE")
		if _, err := e.admin.Exec("SET lock_timeout = '1s'; " + text + "; RESET lock_timeout"); err != nil {
			t.Errorf("a run again beside a write gave %v", err)
		}
		release()
		// The table of the release before has no marks and no download: the text adds both, and keeps the entries.
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t2', 'order', 'o0', 'user:a', now(), now())")
		e.insert(t, "DROP TABLE stego_viewers.forgotten; ALTER TABLE stego_viewers.entries DROP COLUMN last_downloaded_at")
		e.insert(t, text)
		if err := manifest.Check(ctx, e.db, m); err != nil {
			t.Errorf("after the migration of the table of the release before, the manifest gives %v", err)
		}
		e.want(t, "after the migration of the table of the release before", "t2 order/o0 user:a 0 0")
		// No mark of t2 can be read or written as t1.
		e.insert(t, "INSERT INTO stego_viewers.forgotten VALUES ('t2', 'user:a', now())")
		marks, err := tenant.Begin(ctx, e.db, bound(t, "t1", "user:kim", "viewers").Tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = marks.Rollback() }()
		var seen int
		if err := marks.QueryRow("SELECT count(*) FROM stego_viewers.forgotten").Scan(&seen); err != nil || seen != 0 {
			t.Errorf("the tenant t1 reads %d marks of another tenant (%v)", seen, err)
		}
		if _, err := marks.Exec("INSERT INTO stego_viewers.forgotten VALUES ('t2', 'user:b', now())"); err == nil {
			t.Error("the tenant t1 writes a mark of another tenant")
		}
		_ = marks.Rollback()
		// As the runtime role of tenant t1, no entry of t2 can be read, written or removed.
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t2', 'order', 'o1', 'user:a', now(), now())")
		b := bound(t, "t1", "user:kim", "viewers")
		tx, err := tenant.Begin(ctx, e.db, b.Tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM stego_viewers.entries").Scan(&n); err != nil || n != 0 {
			t.Errorf("the tenant t1 reads %d entries of another tenant (%v)", n, err)
		}
		if result, err := tx.Exec("DELETE FROM stego_viewers.entries"); err != nil {
			t.Error(err)
		} else if n, _ := result.RowsAffected(); n != 0 {
			t.Errorf("the tenant t1 removes %d entries of another tenant", n)
		}
		if _, err := tx.Exec("INSERT INTO stego_viewers.entries VALUES ('t2', 'order', 'o2', 'user:a', now(), now())"); err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Errorf("the tenant t1 writes an entry of another tenant: %v", err)
		}
		for _, role := range []string{"", "Bad-Role", `x"; DROP TABLE y`} {
			if _, err := ViewersMigration(role); err == nil {
				t.Errorf("the migration takes the role %q", role)
			}
			if _, err := ViewersManifest(role); err == nil {
				t.Errorf("the manifest takes the role %q", role)
			}
		}
	})
}

func TestAnswerNow(t *testing.T) {
	t.Run("ST-SUP-RP11-LC28-T12 The client has the whole answer before the view is written, and the answer is the one of a read with no viewers", func(t *testing.T) {
		value := map[string]any{"id": "1", "title": "a <b> & c"}
		release := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			AnswerNow(w, value)
			// The view would be written here: the handler goes on until the client has read its answer.
			select {
			case <-release:
			case <-time.After(10 * time.Second):
				t.Error("the client did not get its answer while the handler goes on")
			}
		}))
		defer server.Close()
		response, err := http.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		got, err := io.ReadAll(response.Body)
		close(release)
		if err != nil {
			t.Fatal(err)
		}
		var want bytes.Buffer
		if err := json.NewEncoder(&want).Encode(value); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" || !bytes.Equal(got, want.Bytes()) {
			t.Errorf("the answer is %d %s %q, want %q", response.StatusCode, response.Header.Get("Content-Type"), got, want.Bytes())
		}
	})
}
