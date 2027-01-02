package command

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// tenantsOf is a tenant list in which the retired tenants are not active.
type tenantsOf map[string]bool

func (r tenantsOf) Active(_ context.Context, t tenant.Tenant) (bool, error) { return !r[t.ID()], nil }

func TestPurgeTrash(t *testing.T) {
	purges := func(e *markEnv) []TrashPurge {
		return []TrashPurge{{Entity: e.nodes, Deleted: "orders.node.deleted"}, {Entity: e.projects, Deleted: "orders.project.deleted"}}
	}
	old := func(table, id string, age string) string {
		return `UPDATE ` + table + ` SET trashed_at = now() - interval '` + age + `', trashed_by = 'u-7' WHERE id = '` + id + `'`
	}

	t.Run("ST-SUP-RP10-LC76-T01 A row whose time has ended goes as a delete of it, by the service and for who put it in the trash, and no other row", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("due#1", "young", "live")
		e.exec(`INSERT INTO mark_projects (tenant_id, id, name) SELECT 't1', 'p' || lpad(i::text, 3, '0'), 'p' || i FROM generate_series(1, 230) i`,
			`INSERT INTO mark_projects (tenant_id, id, name) VALUES ('t2', 'other', 'other')`,
			`UPDATE mark_projects SET trashed_at = now() - interval '31 days', trashed_by = 'u-9' WHERE id <> 'p230'`,
			old("mark_nodes", "due", "30 days 1 minute"), old("mark_nodes", "young", "29 days 23 hours"))
		report, err := PurgeTrash(e.ctx, e.rt, "stego", nil, purges(e)...)
		if err != nil || report.Deleted != 1+229+1 || len(report.Late) != 0 {
			t.Fatalf("the purge gave %+v and %v", report, err)
		}
		e.wantState("live young-")
		if got := e.text(`SELECT string_agg(id, ',') FROM mark_projects`); got != "p230" {
			t.Errorf("the projects are %q", got)
		}
		if got := e.text(`SELECT concat_ws(' ', actor_id, actor_kind, action, on_behalf_of, before::jsonb ->> 'trashed_by', before::jsonb ? 'trashed_at', after IS NULL) FROM stego.audit_event WHERE resource_id = 'due'`); got != "service_account:trash-purge service trash-purge u-7 u-7 t t" {
			t.Errorf("the audit row says %q", got)
		}
		if got := e.events("due"); got != "deleted" {
			t.Errorf("the events are %q", got)
		}
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = $1 AND convert_from(payload, 'UTF8') LIKE '%' || $2 || '%'`, authz.DestinationName, "node"); n == 0 {
			t.Error("the relationships of the row stay")
		}
		if report, err = PurgeTrash(e.ctx, e.rt, "stego", nil, purges(e)...); err != nil || report.Deleted != 0 {
			t.Errorf("a second purge gave %+v and %v", report, err)
		}
	})

	t.Run("ST-SUP-RP10-LC76-T02 A row that another one refers to stays in the trash, does not keep the others, is tried again, and is late 24 hours past its end", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.exec(`INSERT INTO mark_projects (tenant_id, id, name) VALUES ('t1', 'used', 'used'), ('t1', 'free', 'free')`,
			`INSERT INTO mark_tasks (tenant_id, id, project_id) VALUES ('t1', 'k', 'used')`,
			old("mark_projects", "used", "30 days 23 hours"), old("mark_projects", "free", "30 days 1 hour"))
		run := func(want int64, late ...string) {
			t.Helper()
			report, err := PurgeTrash(e.ctx, e.rt, "stego", nil, purges(e)...)
			if err != nil || report.Deleted != want || !slices.Equal(report.Late, late) {
				t.Fatalf("the purge gave %+v and %v, want %d rows and late %v", report, err, want, late)
			}
		}
		run(1)
		if got := e.text(`SELECT string_agg(id || ' ' || (trashed_at IS NOT NULL), ',') FROM mark_projects`); got != "used true" {
			t.Fatalf("the projects are %q", got)
		}
		e.exec(old("mark_projects", "used", "31 days 1 minute"))
		run(0, "Project")
		// A row that another transaction holds is tried again too.
		e.exec(`DELETE FROM mark_tasks`)
		run(1)
	})

	t.Run("ST-SUP-RP10-LC76-T09 The rows of a child entity go with the row in the trash that they are in: at its end, by a delete of a person, and below a folder, each with its audit row and its event", func(t *testing.T) {
		// The notes refer to the nodes, so the tree is not Removable.
		e := newMarkEnv(t, func(spec *EntitySpec[markNode]) { spec.Tree.Removable, spec.Tree.LeavesTrash = false, true })
		e.seed("due", "f", "f1<f", "f2<f1", "gone", "live", "listed", "top", "top1<top")
		e.exec(`INSERT INTO mark_notes (tenant_id, id, node_id, text) SELECT 't1', n || '-' || i, n, 'x' FROM unnest(ARRAY['f', 'f2', 'gone', 'live', 'listed']) n, generate_series(1, 2) i`,
			`INSERT INTO mark_notes (tenant_id, id, node_id, text) SELECT 't1', 'due-' || i, 'due', 'x' FROM generate_series(1, 250) i`,
			old("mark_nodes", "due", "31 days"), old("mark_nodes", "f", "31 days"), old("mark_nodes", "gone", "1 day"), old("mark_nodes", "listed", "1 day"))
		left := func(want string) {
			t.Helper()
			if got := e.text(`SELECT coalesce(string_agg(node_id || ':' || n, ' ' ORDER BY node_id), '') FROM (SELECT node_id, count(*) AS n FROM mark_notes GROUP BY node_id) t`); got != want {
				t.Fatalf("the notes are %q, want %q", got, want)
			}
		}
		rt := e.runtime(func(c *Config) { c.Tenants, c.Children = tenantsOf{}, e.rt.cfg.Children })
		if report, err := PurgeTrash(e.ctx, rt, "stego", nil, purges(e)...); err != nil || report.Deleted != 2 || len(report.Late) != 0 {
			t.Fatalf("the purge gave %+v and %v", report, err)
		}
		left("f:2 f2:2 gone:2 listed:2 live:2")
		te := &treeEnv{env: e.env}
		e.removeBelow(rt, te.removal())
		left("gone:2 listed:2 live:2")
		e.wantState("gone- listed- live top top1<top")
		if got := e.text(`SELECT count(*)::text FROM stego.audit_event WHERE before::jsonb ? 'node_id' AND action = 'trash-purge' AND after IS NULL`); got != "254" {
			t.Errorf("%s deletes of a note are audited, want 254", got)
		}
		if got := e.events("due-1"); got != "deleted" {
			t.Errorf("the events of a note are %q", got)
		}
		e.must(e.remove("gone", Trashed))
		// The rows in a live row still keep it.
		if err := e.do(e.remove("live", 0)); !errors.Is(err, ErrInUse) {
			t.Errorf("the delete of a live row with a note gave %v", err)
		}
		if err := e.do(e.remove("top", 0)); !errors.Is(err, ErrTreeNotEmpty) {
			t.Errorf("the delete of a live folder gave %v", err)
		}
		e.exec(`DELETE FROM mark_notes WHERE node_id = 'live'`, `DELETE FROM mark_nodes WHERE id = 'top1'`, `DELETE FROM mark_nodes WHERE id = 'top'`)
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := e.repo(h, Trashed).DeleteAll(ctx, e.all, nil)
			if err == nil && n != 2 {
				err = fmt.Errorf("%d rows are deleted", n)
			}
			return err
		})
		left("")
		e.wantState("")
	})

	t.Run("ST-SUP-RP10-LC76-T03 A folder goes with the rows below it: through the message of an active tenant, and in steps of the purge for a retired one", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2")
		e.exec(`INSERT INTO mark_nodes (tenant_id, id, parent_id, name) VALUES ('t2', 'r', NULL, 'r'), ('t2', 'r1', 'r', 'r')`,
			`INSERT INTO mark_nodes (tenant_id, id, parent_id, name) SELECT 't2', 'q' || i, 'r1', 'q' FROM generate_series(1, 450) i`,
			old("mark_nodes", "n1", "31 days"), old("mark_nodes", "r", "31 days"))
		rt := e.runtime(func(c *Config) { c.Tenants = tenantsOf{"t2": true} })
		if report, err := PurgeTrash(e.ctx, rt, "stego", nil, purges(e)...); err != nil || report.Deleted != 2 {
			t.Fatalf("the purge gave %+v and %v", report, err)
		}
		e.wantState("n1-! n2<n1 n3<n2")
		if n := e.count(`SELECT count(*) FROM mark_nodes WHERE tenant_id = 't2'`); n != 0 {
			t.Errorf("%d rows of the retired tenant stay", n)
		}
		if a, b := e.outboxRows("t1", TreeRemovalDestination), e.outboxRows("t2", TreeRemovalDestination); a != 1 || b != 0 {
			t.Errorf("the purge staged %d messages for the active tenant and %d for the retired one, want 1 and 0", a, b)
		}
		if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = 't2' AND action = 'trash-purge' AND on_behalf_of = 'u-7'`); n != 452 {
			t.Errorf("%d rows of the retired tenant are audited, want 452", n)
		}
		// The next run finds the folder that left the tree and lets the worker go on.
		if report, err := PurgeTrash(e.ctx, rt, "stego", nil, purges(e)...); err != nil || report.Deleted != 0 || len(report.Late) != 0 {
			t.Errorf("a second purge gave %+v and %v", report, err)
		}
		te := &treeEnv{env: e.env}
		d := te.removal()
		if d.Principal != "service_account:trash-purge" {
			t.Errorf("the message names %q", d.Principal)
		}
		e.removeBelow(rt, d)
		e.wantState("")
	})

	t.Run("ST-SUP-RP10-LC79-T19 The end of the time in the trash takes the rows that follow with the row: through the message of an active tenant, and in steps of the purge for a retired one", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.exec(`ALTER TABLE mark_projects ADD COLUMN removed_at timestamptz`,
			`CREATE TABLE mark_steps (tenant_id text NOT NULL, id text NOT NULL, project_id text NOT NULL, name text NOT NULL, removed_at timestamptz, version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id), FOREIGN KEY (tenant_id, project_id) REFERENCES mark_projects (tenant_id, id))`,
			`CREATE TABLE mark_parts (tenant_id text NOT NULL, id text NOT NULL, step_id text NOT NULL, name text NOT NULL, version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id), FOREIGN KEY (tenant_id, step_id) REFERENCES mark_steps (tenant_id, id))`)
		for _, table := range []string{"mark_steps", "mark_parts"} {
			e.exec("ALTER TABLE "+table+" ENABLE ROW LEVEL SECURITY", "ALTER TABLE "+table+" FORCE ROW LEVEL SECURITY",
				"CREATE POLICY "+table+"_tenant ON "+table+" USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
				"GRANT SELECT, INSERT, UPDATE, DELETE ON "+table+" TO "+e.roles[0])
		}
		project, step, part := e.projects.spec, belowSpec("Step", "mark_steps", "project_id"), belowSpec("Part", "mark_parts", "step_id")
		mark, marked := removalMark("mark_projects")
		project.Removal = &Removal{SelectRemoved: project.Select, Event: "marks.project.deleted", Mark: mark, SelectMarked: marked, Below: []Follower{follower("Step", "mark_steps", "project_id", "")},
			InUse: []Use{{Has: "SELECT EXISTS (SELECT 1 FROM mark_tasks WHERE tenant_id = $1 AND project_id = $2)"}}}
		mark, marked = removalMark("mark_steps")
		step.Removal = &Removal{SelectRemoved: step.Select, Event: "marks.step.deleted", Mark: mark, SelectMarked: marked, Below: []Follower{follower("Part", "mark_parts", "step_id", "")}}
		part.Removal = &Removal{SelectRemoved: part.Select, Event: "marks.part.deleted"}
		trees := map[string]TreeEntity{}
		projects, err := NewEntity(project)
		if err != nil {
			t.Fatal(err)
		}
		trees["Project"] = projects
		for name, spec := range map[string]EntitySpec[treeNote]{"Step": step, "Part": part} {
			if trees[name], err = NewEntity(spec); err != nil {
				t.Fatal(err)
			}
		}
		for _, tenant := range []string{"t1", "t2"} {
			e.exec(`INSERT INTO mark_projects (tenant_id, id, name) SELECT '`+tenant+`', n, n FROM unnest(ARRAY['due', 'used', 'young']) n`,
				`INSERT INTO mark_steps (tenant_id, id, project_id, name) SELECT '`+tenant+`', p.id || i, p.id, 'step' FROM mark_projects p, generate_series(1, 3) i WHERE p.tenant_id = '`+tenant+`'`,
				`INSERT INTO mark_parts (tenant_id, id, step_id, name) SELECT '`+tenant+`', s.id || '-' || i, s.id, 'part' FROM mark_steps s, generate_series(1, 80) i WHERE s.tenant_id = '`+tenant+`'`,
				`INSERT INTO mark_tasks (tenant_id, id, project_id) VALUES ('`+tenant+`', 'k', 'used')`)
		}
		e.exec(old("mark_projects", "due", "31 days"), old("mark_projects", "used", "33 days"), old("mark_projects", "young", "1 day"))
		rt := e.runtime(func(c *Config) { c.Tenants = tenantsOf{"t2": true} })
		purge := func(want int64) {
			t.Helper()
			report, err := PurgeTrash(e.ctx, rt, "stego", trees, TrashPurge{Entity: projects, Deleted: "marks.project.deleted"})
			if err != nil || report.Deleted != want || !slices.Equal(report.Late, []string{"Project"}) {
				t.Fatalf("the purge gave %+v and %v, want %d rows and the project late that a task refers to", report, err, want)
			}
		}
		rows := func(tenant string) string {
			t.Helper()
			return e.text(`SELECT string_agg(p.id || ':' || (SELECT count(*) FROM mark_steps s WHERE s.tenant_id = p.tenant_id AND s.project_id = p.id) || ':' || (SELECT count(*) FROM mark_parts a JOIN mark_steps s USING (tenant_id) WHERE a.step_id = s.id AND s.tenant_id = p.tenant_id AND s.project_id = p.id), ' ' ORDER BY p.id) FROM mark_projects p WHERE p.tenant_id = '` + tenant + `'`)
		}
		purge(2)
		if a, b := rows("t1"), rows("t2"); a != "due:3:240 used:3:240 young:3:240" || b != "used:3:240 young:3:240" {
			t.Errorf("the purge left %q of the active tenant and %q of the retired one", a, b)
		}
		purge(0)
		if a, b := e.outboxRows("t1", TreeRemovalDestination), e.outboxRows("t2", TreeRemovalDestination); a != 1 || b != 0 {
			t.Errorf("the purge staged %d messages for the active tenant and %d for the retired one, want 1 and 0", a, b)
		}
		d := (&treeEnv{env: e.env}).removal()
		for range 4 {
			tx, err := tenant.Begin(e.ctx, e.workerDB, d.Tenant, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(RemoveBelow(e.ctx, rt, trees, tx, d), tx.Commit()); err != nil {
				t.Fatal(err)
			}
		}
		if got := rows("t1"); got != "used:3:240 young:3:240" {
			t.Errorf("the worker left %q", got)
		}
		for _, tenant := range []string{"t1", "t2"} {
			if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = '` + tenant + `' AND action = 'trash-purge' AND on_behalf_of = 'u-7' AND after IS NULL`); n != 244 {
				t.Errorf("%d deletes of the tenant %s are audited, want 244", n, tenant)
			}
		}
		for id, want := range map[string]string{"due": "deleted deleted", "due1": "deleted deleted", "due1-1": "deleted deleted"} {
			if got := e.events(id); got != want {
				t.Errorf("the events of %s are %q, want one delete in each tenant", id, got)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC76-T04 A row that is restored at the time of the purge stays, also when it goes to the trash again, and an entity with no time is refused", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2")
		// The second row is restored and goes to the trash again in one call, so its time begins again.
		for id, change := range map[string]markFill{"n1": e.restore("n1", ""), "n2": func(ctx context.Context, h *Handle[testProbe]) error {
			if err := e.restore("n2", "")(ctx, h); err != nil {
				return err
			}
			return e.trash("n2")(ctx, h)
		}} {
			e.exec(old("mark_nodes", id, "31 days"))
			paused, done, release := held(change)
			var wg sync.WaitGroup
			var changed, purged error
			var report TrashReport
			wg.Go(func() { changed = e.do(paused) })
			<-done
			wg.Go(func() { report, purged = PurgeTrash(e.ctx, e.rt, "stego", nil, purges(e)...) })
			e.waitLockWaits(1)
			close(release)
			wg.Wait()
			if changed != nil || purged != nil || report.Deleted != 0 {
				t.Fatalf("the change of %s gave %v, and the purge %+v and %v", id, changed, report, purged)
			}
		}
		e.wantState("n1 n2-")
		s := markNodeSpec()
		s.Marks.Trash.KeepFor, s.Marks.Trash.Due = 0, ""
		keeps, err := NewEntity(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := PurgeTrash(e.ctx, e.rt, "stego", nil, TrashPurge{Entity: keeps}); err == nil {
			t.Error("the purge of an entity with no time is taken")
		}
	})

	t.Run("ST-SUP-RP10-LC72-T06 An upload to a row in the trash gets the answer of a missing row, the files of the row stay and count, and they go with the purge", func(t *testing.T) {
		u := newUploadsOf(t, nil, markedPicture)
		u.exec(`ALTER TABLE pictures ADD COLUMN trashed_at timestamptz, ADD COLUMN trashed_by text, ADD COLUMN archived_at timestamptz, ADD COLUMN archived_by text`,
			`CREATE TABLE stego.stego_tenants (tenant_id text PRIMARY KEY, retired_at timestamptz)`, `INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1')`, "GRANT SELECT ON stego.stego_tenants TO "+u.roles[0])
		body := bytes.Repeat([]byte("x"), 2*files.SmallBytes)
		if a := u.put("p1", "extra", "text/plain", body, nil); a.status != http.StatusCreated {
			t.Fatalf("the upload gave %+v", a)
		}
		before := u.stored()
		u.decision.setAllow(func(_, _, resource string) bool { return resource != "picture:gone" })
		if err := u.edit("k-trash", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			p, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			_, err = r.Trash(ctx, p)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got := u.stored(); got != before {
			t.Errorf("the trash changed the stored files from %v to %v", before, got)
		}
		for _, field := range []string{"content", "extra"} {
			gone, there := u.put("gone", field, "image/png", body[:50], nil), u.put("p1", field, "image/png", body[:50], nil)
			if gone.status != http.StatusNotFound || there.status != gone.status || there.code() != gone.code() || there.code() != ErrorCodeDenied {
				t.Errorf("an upload to %s of a row in the trash gave %+v, and of a missing row %+v", field, there, gone)
			}
		}
		u.exec(`UPDATE pictures SET trashed_at = now() - interval '31 days' WHERE id = 'p1'`)
		if report, err := PurgeTrash(u.ctx, u.rt, "stego", nil, TrashPurge{Entity: u.pictures}); err != nil || report.Deleted != 1 {
			t.Fatalf("the purge gave %+v and %v", report, err)
		}
		if got := u.stored(); got != ([3]int{}) {
			t.Errorf("the purge left the stored files %v", got)
		}
	})
}

// removeBelow runs the message d of a removal as the outbox worker does.
func (e *markEnv) removeBelow(rt *Runtime, d outbox.Delivery) {
	e.t.Helper()
	tx, err := tenant.Begin(e.ctx, e.workerDB, d.Tenant, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := RemoveBelow(e.ctx, rt, map[string]TreeEntity{"Node": e.nodes}, tx, d); err != nil {
		e.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		e.t.Fatal(err)
	}
}
