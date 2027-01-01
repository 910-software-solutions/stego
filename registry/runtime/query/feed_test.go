package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

type note struct{ ID, Folder string }

// feedEnv is an env with a table of notes, which a folder holds, the table of the viewers, and a runtime that serves
// both feeds. Its decision port allows what grants names, as "permission type:id subject".
type feedEnv struct {
	*env
	rt       *Runtime
	provider *fakeDecision
	notes    *Entity[note]
	grants   map[string]bool
	activity *Query
	viewers  *Query
	feed     *Feed
}

const (
	folderA = "00000000-0000-4000-8000-00000000000a"
	folderB = "00000000-0000-4000-8000-00000000000b"
	noteOne = "00000000-0000-4000-8000-000000000001"
	noteTwo = "00000000-0000-4000-8000-000000000002"
)

func newFeedEnv(t *testing.T, change func(*FeedSpec)) *feedEnv {
	t.Helper()
	e := &feedEnv{env: newEnv(t), grants: map[string]bool{}}
	text, err := ViewersMigration(e.runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{text,
		"CREATE TABLE app.notes (tenant_id text NOT NULL, id uuid NOT NULL, folder uuid NOT NULL, title text, body text, code text, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id))",
		"ALTER TABLE app.notes ENABLE ROW LEVEL SECURITY; ALTER TABLE app.notes FORCE ROW LEVEL SECURITY",
		"CREATE POLICY notes_tenant ON app.notes USING (tenant_id = current_setting('app.tenant', true))",
		"GRANT SELECT ON app.notes TO " + e.runtime} {
		e.insert(t, statement)
	}
	t.Cleanup(func() { _, _ = e.admin.Exec("DROP SCHEMA IF EXISTS stego_viewers CASCADE") })
	e.provider = &fakeDecision{decide: func(r authz.EvaluationRequest) bool {
		return e.grants[r.Action.Name+" "+r.Resource.Type+":"+r.Resource.ID+" "+r.Subject.String()]
	}}
	az, err := authz.New(authz.Config{Provider: e.provider, DB: e.db, Schema: "authz", Outbox: e.queue})
	if err != nil {
		t.Fatal(err)
	}
	if e.rt, err = New(Config{DB: e.db, AuditDB: e.auditDB, Audit: e.writer, AuditSettings: audit.Settings{Level: audit.LevelChange}, Authz: az,
		Service: "shop", CursorKey: []byte(strings.Repeat("k", 32)), ActivityMonths: 13, ViewersKept: 90 * 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if e.notes, err = NewEntity(Spec{Name: "Note", Schema: "app", Table: "notes", Key: "id", Columns: []string{"id", "folder", "title"},
		ResourceType: "note", ReadPermission: "view", ListPermission: "view", Fields: audit.Fields{"body": audit.PII, "code": audit.Secret}, ValidID: ValidUUID,
		Types: map[string]ColumnType{"id": ColumnText, "folder": ColumnText, "title": ColumnText}},
		func(r Row) (note, error) { id, err := r.Text("id"); return note{ID: id}, err }); err != nil {
		// Fields names columns that the test entity does not load, which an entity may.
		t.Fatal(err)
	}
	spec := FeedSpec{Activity: "see_history", Viewers: "see_viewers", AfterDelete: "see_deleted", ViewersAfterErasure: "see_erased", ServiceType: "service", ServiceName: "shop",
		Fields: []FeedField{{"folder", "folder"}, {"title", "heading"}, {"body", "body"}}}
	if change != nil {
		change(&spec)
	}
	if e.feed, err = NewFeed(e.notes, spec); err != nil {
		t.Fatal(err)
	}
	e.activity, e.viewers = mustQuery(t, "activity", e.notes), mustQuery(t, "viewers", e.notes)
	return e
}

// grant lets the subject have the permission on the resource of the tenant.
func (e *feedEnv) grant(t *testing.T, permission, tenantID, resourceType, id, subject string) {
	t.Helper()
	r := resourceIn(t, tenantID, resourceType, id)
	e.grants[permission+" "+r.Type+":"+r.ID+" "+subject] = true
}

func (e *feedEnv) note(t *testing.T, tenantID, id, folder string) {
	t.Helper()
	e.insert(t, "INSERT INTO app.notes (tenant_id, id, folder, title) VALUES ($1, $2, $3, 'a')", tenantID, id, folder)
}

// record writes one audited change of a note with the states.
func (e *feedEnv) record(t *testing.T, tenantID, id, actor, operation string, before, after map[string]any) {
	t.Helper()
	event := audit.Event{ActorID: actor, ActorKind: audit.ActorUser, Action: operation, Operation: operation, ResourceType: "note", ResourceID: id,
		Outcome: audit.OutcomeOK, OccurredAt: time.Now(), Service: "shop", RequestID: uuid.NewString()}
	if err := event.SetStates(audit.Settings{Level: audit.LevelChange}, audit.Fields{"body": audit.PII, "code": audit.Secret}, before, after); err != nil {
		t.Fatal(err)
	}
	tn := mustTenant(t, tenantID)
	tx, err := tenant.Begin(context.Background(), e.db, tn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := e.writer.Record(context.Background(), tx, tn, []audit.Event{event}); err != nil {
		t.Fatal(err)
	}
	if err := tenant.Commit(context.Background(), tx, tn); err != nil {
		t.Fatal(err)
	}
}

// decisions gives the decisions since the last call, as "permission type:id".
func (e *feedEnv) decisions() []string {
	e.provider.mu.Lock()
	defer e.provider.mu.Unlock()
	var out []string
	for _, c := range e.provider.calls {
		out = append(out, c.Action.Name+" "+c.Resource.Type+":"+c.Resource.ID)
	}
	e.provider.calls = nil
	return out
}

// reads gives the read audit rows of the tenant since the last call, as "actor operation resource outcome stated".
func (e *feedEnv) reads(t *testing.T) []string {
	t.Helper()
	rows, err := e.admin.Query("SELECT actor_id || ' ' || operation || ' ' || resource_type || '/' || resource_id || ' ' || outcome || ' ' || (before IS NOT NULL OR after IS NOT NULL) FROM public.audit_event WHERE action = 'read' ORDER BY seq")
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

func (e *feedEnv) readActivity(t *testing.T, tenantID, subject string, request FeedRequest) (FeedPage[ActivityItem], error) {
	t.Helper()
	if request.Limit == 0 {
		request.Limit = DefaultFeedPage
	}
	return Run(context.Background(), e.rt, e.activity, bound(t, tenantID, subject, "activity"), request,
		func(ctx context.Context, r FeedRequest, h *Handle[noProbe]) (FeedPage[ActivityItem], error) {
			return ReadActivity(ctx, h, e.feed, r)
		})
}

func (e *feedEnv) readViewers(t *testing.T, tenantID, subject string, request FeedRequest) (FeedPage[ViewerItem], error) {
	t.Helper()
	if request.Limit == 0 {
		request.Limit = DefaultFeedPage
	}
	return Run(context.Background(), e.rt, e.viewers, bound(t, tenantID, subject, "viewers"), request,
		func(ctx context.Context, r FeedRequest, h *Handle[noProbe]) (FeedPage[ViewerItem], error) {
			return ReadViewers(ctx, h, e.feed, r)
		})
}

func within(folder string) []Equal { return []Equal{{Field: "folder", Value: folder}} }

func TestFeed(t *testing.T) {
	state := func(folder, title string) map[string]any {
		return map[string]any{"id": noteOne, "folder": folder, "title": title, "body": "mark-body", "code": "mark-code"}
	}
	service := func(tenantID string) string {
		return "see_deleted service:" + resourceIn(t, tenantID, "service", "shop").ID
	}
	on := func(permission, tenantID, id string) string {
		return permission + " note:" + resourceIn(t, tenantID, "note", id).ID
	}

	t.Run("ST-SUP-RP10-LC72-T26 The activity and the viewers of a row in the trash are those of a missing row, for who may read them and for who may read those of a deleted row, and an archived row has both", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.insert(t, "ALTER TABLE app.notes ADD COLUMN trashed_at timestamptz, ADD COLUMN archived_at timestamptz")
		spec := e.notes.e.spec
		spec.Marks = &Marks{Trashed: "trashed_at", Archived: "archived_at", RestorePermission: "restore"}
		notes, err := NewEntity(spec, e.notes.load)
		if err != nil {
			t.Fatal(err)
		}
		if e.feed, err = NewFeed(notes, e.feed.spec); err != nil {
			t.Fatal(err)
		}
		e.activity, e.viewers = mustQuery(t, "activity", notes), mustQuery(t, "viewers", notes)
		const live, bin, old = "01999999-0000-7000-8000-000000000001", "01999999-0000-7000-8000-000000000002", "01999999-0000-7000-8000-000000000003"
		for _, id := range []string{live, bin, old} {
			e.note(t, "t1", id, live)
			e.record(t, "t1", id, "user:lee", "create", nil, map[string]any{"folder": live})
			for _, permission := range []string{"see_history", "see_viewers"} {
				e.grant(t, permission, "t1", "note", id, "user:lee")
			}
		}
		for _, permission := range []string{"see_deleted", "see_erased"} {
			e.grant(t, permission, "t1", "service", "shop", "user:lee")
		}
		e.insert(t, "UPDATE app.notes SET trashed_at = now() WHERE id = $1", bin)
		e.insert(t, "UPDATE app.notes SET archived_at = now() WHERE id = $1", old)
		for id, want := range map[string]error{live: nil, old: nil, bin: ErrNotFound} {
			if page, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: id}); !errors.Is(err, want) || (want == nil) != (len(page.Items) == 1) {
				t.Errorf("the activity of %s gives %d items and %v, want %v", id, len(page.Items), err, want)
			}
			if _, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: id}); !errors.Is(err, want) {
				t.Errorf("the viewers of %s give %v, want %v", id, err, want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC70-T01 Each feed is decided on its own permission before anything is read, and a deny, a missing row and a malformed ID give the same not found after one decision", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.note(t, "t1", noteOne, folderA)
		e.record(t, "t1", noteOne, "user:kim", "create", nil, state(folderA, "a"))
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t1', 'note', $1, 'user:kim', now(), now())", noteOne)
		// kim may do everything with the note but see its feeds; lee may see the activity, and max the viewers.
		for _, p := range []string{"view", "edit", "delete"} {
			e.grant(t, p, "t1", "note", noteOne, "user:kim")
		}
		e.grant(t, "see_history", "t1", "note", noteOne, "user:lee")
		e.grant(t, "see_viewers", "t1", "note", noteOne, "user:max")
		for _, c := range []struct {
			subject, id       string
			activity, viewers bool
			decided           [2]string
		}{
			{"user:kim", noteOne, false, false, [2]string{on("see_history", "t1", noteOne), on("see_viewers", "t1", noteOne)}},
			{"user:lee", noteOne, true, false, [2]string{on("see_history", "t1", noteOne), on("see_viewers", "t1", noteOne)}},
			{"user:max", noteOne, false, true, [2]string{on("see_history", "t1", noteOne), on("see_viewers", "t1", noteOne)}},
			{"user:lee", noteTwo, false, false, [2]string{service("t1"), on("see_viewers", "t1", noteTwo)}},
			{"user:lee", "x", false, false, [2]string{service("t1"), on("see_viewers", "t1", "x")}},
		} {
			before := len(e.reads(t))
			page, err := e.readActivity(t, "t1", c.subject, FeedRequest{ID: c.id})
			if decided := e.decisions(); len(decided) != 1 || decided[0] != c.decided[0] {
				t.Errorf("the activity of %s for %s made the decisions %v, want %s", c.id, c.subject, decided, c.decided[0])
			}
			if c.activity != (err == nil) || !c.activity && (!errors.Is(err, ErrNotFound) || err.Error() != ErrNotFound.Error()) || c.activity && len(page.Items) != 1 {
				t.Errorf("the activity of %s for %s gave %d items and %v", c.id, c.subject, len(page.Items), err)
			}
			viewers, err := e.readViewers(t, "t1", c.subject, FeedRequest{ID: c.id})
			if decided := e.decisions(); len(decided) != 1 || decided[0] != c.decided[1] {
				t.Errorf("the viewers of %s for %s made the decisions %v, want %s", c.id, c.subject, decided, c.decided[1])
			}
			if c.viewers != (err == nil) || !c.viewers && (!errors.Is(err, ErrNotFound) || err.Error() != ErrNotFound.Error()) || c.viewers && len(viewers.Items) != 1 {
				t.Errorf("the viewers of %s for %s gave %d items and %v", c.id, c.subject, len(viewers.Items), err)
			}
			// Only an answer has a read audit row.
			answers := 0
			for _, answered := range []bool{c.activity, c.viewers} {
				if answered {
					answers++
				}
			}
			if after := len(e.reads(t)); after != before+answers {
				t.Errorf("the feeds of %s for %s wrote %d read audit rows, want %d", c.id, c.subject, after-before, answers)
			}
		}
		// A person of another tenant with the same ID gets nothing, also with the grant on the ID in their tenant.
		e.grant(t, "see_history", "t2", "note", noteOne, "user:lee")
		if _, err := e.readActivity(t, "t2", "user:lee", FeedRequest{ID: noteOne}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the activity of a note of another tenant gave %v, want not found", err)
		}
		// A provider that is down is no answer and no not found.
		e.provider.down = true
		if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne}); !errors.Is(err, ErrUndecided) {
			t.Errorf("the activity with a provider that is down gave %v, want undecided", err)
		}
		if _, err := e.readViewers(t, "t1", "user:max", FeedRequest{ID: noteOne}); !errors.Is(err, ErrUndecided) {
			t.Errorf("the viewers with a provider that is down gave %v, want undecided", err)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T02 The activity of a deleted row is given only on the tenant-wide permission that the entity names, and the viewers of one never", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.record(t, "t1", noteOne, "user:kim", "create", nil, state(folderA, "a"))
		e.record(t, "t1", noteOne, "user:kim", "delete", state(folderA, "a"), nil)
		// lee had each permission on the note itself, and holds the tenant-wide permission in another tenant.
		for _, p := range []string{"view", "see_history", "see_viewers", "see_deleted"} {
			e.grant(t, p, "t1", "note", noteOne, "user:lee")
		}
		e.grant(t, "see_deleted", "t2", "service", "shop", "user:lee")
		e.grant(t, "see_deleted", "t1", "service", "shop", "user:admin")
		e.grant(t, "see_viewers", "t1", "note", noteOne, "user:admin")
		if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the activity of a deleted note for one with no tenant-wide permission gave %v, want not found", err)
		}
		page, err := e.readActivity(t, "t1", "user:admin", FeedRequest{ID: noteOne})
		if err != nil || len(page.Items) != 2 || page.Items[0].Action != "deleted" || page.Items[1].Action != "created" {
			t.Errorf("the activity of a deleted note gave %+v, %v, want deleted and created", page.Items, err)
		}
		if _, err := e.readActivity(t, "t1", "user:admin", FeedRequest{ID: noteTwo}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the activity of a note that never was gave %v, want not found", err)
		}
		if _, err := e.readActivity(t, "t2", "user:lee", FeedRequest{ID: noteOne}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the activity of a deleted note of another tenant gave %v, want not found", err)
		}
		if _, err := e.readViewers(t, "t1", "user:admin", FeedRequest{ID: noteOne}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the viewers of a deleted note gave %v, want not found", err)
		}
		// The tenant-wide permission gives nothing on a row that is there.
		e.note(t, "t1", noteTwo, folderA)
		e.record(t, "t1", noteTwo, "user:kim", "create", nil, state(folderA, "a"))
		if _, err := e.readActivity(t, "t1", "user:admin", FeedRequest{ID: noteTwo}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the activity of a note that is there for one with only the permission after a delete gave %v, want not found", err)
		}
		// An entity that names no such permission gives it to nobody, after a decision on the note.
		bare := newFeedEnv(t, func(s *FeedSpec) { s.AfterDelete = "" })
		bare.record(t, "t1", noteOne, "user:kim", "delete", state(folderA, "a"), nil)
		for _, r := range []string{"see_history", "see_deleted"} {
			bare.grant(t, r, "t1", "note", noteOne, "user:admin")
			bare.grant(t, r, "t1", "service", "shop", "user:admin")
		}
		if _, err := bare.readActivity(t, "t1", "user:admin", FeedRequest{ID: noteOne}); !errors.Is(err, ErrNotFound) {
			t.Errorf("the activity of a deleted note with no permission after a delete gave %v, want not found", err)
		}
		if decided := bare.decisions(); !slices.Equal(decided, []string{on("see_history", "t1", noteOne)}) {
			t.Errorf("the decisions are %v, want the one on the note", decided)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T24 A row below a deleted row of its tree has no activity and no viewers from the delete on, also for who had a permission on it, and only the tenant-wide permission shows the activity", func(t *testing.T) {
		for _, afterDelete := range []string{"see_deleted", ""} {
			e := newFeedEnv(t, nil)
			// The notes form a tree: one is the top, and two is below it.
			e.insert(t, "ALTER TABLE app.notes ADD COLUMN parent uuid, ADD COLUMN tree_removed_at timestamptz")
			tree, err := NewEntity(Spec{Name: "Note", Schema: "app", Table: "notes", Key: "id", Columns: []string{"id", "folder", "title", "parent"},
				ResourceType: "note", ReadPermission: "view", ListPermission: "view", ValidID: ValidUUID,
				Types: map[string]ColumnType{"id": ColumnText, "folder": ColumnText, "title": ColumnText, "parent": ColumnText},
				Tree:  &Tree{Parent: "parent", Removed: "tree_removed_at", MaxDepth: 4, MaxRows: 100}},
				func(r Row) (note, error) { id, err := r.Text("id"); return note{ID: id}, err })
			if err != nil {
				t.Fatal(err)
			}
			if e.feed, err = NewFeed(tree, FeedSpec{Activity: "see_history", Viewers: "see_viewers", AfterDelete: afterDelete, ServiceType: "service", ServiceName: "shop",
				Fields: []FeedField{{"title", "heading"}}}); err != nil {
				t.Fatal(err)
			}
			e.activity, e.viewers = mustQuery(t, "activity", tree), mustQuery(t, "viewers", tree)
			e.note(t, "t1", noteOne, folderA)
			e.note(t, "t1", noteTwo, folderA)
			e.insert(t, "UPDATE app.notes SET parent = $1 WHERE id = $2", noteOne, noteTwo)
			for _, id := range []string{noteOne, noteTwo} {
				e.record(t, "t1", id, "user:kim", "create", nil, state(folderA, "a"))
				e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t1', 'note', $1, 'user:kim', now(), now())", id)
				for _, p := range []string{"view", "see_history", "see_viewers"} {
					e.grant(t, p, "t1", "note", id, "user:lee")
				}
			}
			e.grant(t, "see_deleted", "t1", "service", "shop", "user:admin")
			for _, id := range []string{noteOne, noteTwo} {
				activity, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: id, Within: within(folderA)})
				viewers, errViewers := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: id, Within: within(folderA)})
				if err != nil || errViewers != nil || len(activity.Items) != 1 || len(viewers.Items) != 1 {
					t.Fatalf("before the delete the feeds of %s gave %d and %d entries, %v, %v", id, len(activity.Items), len(viewers.Items), err, errViewers)
				}
			}
			// The delete of the top marks it, and its relationships and the row below stay until the worker removed them.
			e.insert(t, "UPDATE app.notes SET tree_removed_at = now() WHERE id = $1", noteOne)
			for _, id := range []string{noteOne, noteTwo} {
				e.decisions()
				if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: id}); !errors.Is(err, ErrNotFound) {
					t.Errorf("the activity of %s below the deleted row gave %v, want not found", id, err)
				}
				if _, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: id}); !errors.Is(err, ErrNotFound) {
					t.Errorf("the viewers of %s below the deleted row gave %v, want not found", id, err)
				}
				first := on("see_history", "t1", id)
				if afterDelete != "" {
					first = service("t1")
				}
				if decided := e.decisions(); !slices.Equal(decided, []string{first, on("see_viewers", "t1", id)}) {
					t.Errorf("the decisions on %s are %v, want the two of a row that is not there", id, decided)
				}
				page, err := e.readActivity(t, "t1", "user:admin", FeedRequest{ID: id})
				if afterDelete != "" && (err != nil || len(page.Items) != 1) || afterDelete == "" && !errors.Is(err, ErrNotFound) {
					t.Errorf("the activity of %s for one with the permission after a delete gave %d entries, %v, with the permission %q named", id, len(page.Items), err, afterDelete)
				}
			}
		}
	})

	t.Run("ST-SUP-RC20-OC70-T20 The erased viewers of a row are given only on the tenant-wide permission that the entity names, after one decision, and the list never holds them", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.note(t, "t1", noteOne, folderA)
		e.insert(t, `INSERT INTO stego_viewers.entries SELECT 't1', 'note', $1, actor, now() - interval '2 hours', now() - interval '1 hour' FROM unnest(ARRAY['user:sam', 'user:kim']) actor`, noteOne)
		e.insert(t, "INSERT INTO stego_viewers.forgotten VALUES ('t1', 'user:sam', now()), ('t2', 'user:kim', now())")
		for _, p := range []string{"view", "see_viewers", "see_erased", "see_deleted"} {
			e.grant(t, p, "t1", "note", noteOne, "user:lee")
		}
		e.grant(t, "see_deleted", "t1", "service", "shop", "user:lee")
		e.grant(t, "see_erased", "t2", "service", "shop", "user:lee")
		e.grant(t, "see_erased", "t1", "service", "shop", "user:admin")
		e.decisions()
		page, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteOne})
		if err != nil || len(page.Items) != 1 || page.Items[0].Actor.ID != "kim" || page.Items[0].Erased != nil {
			t.Errorf("the viewers gave %+v, %v, want kim alone", page.Items, err)
		}
		page, err = e.readViewers(t, "t1", "user:admin", FeedRequest{ID: noteOne, Erased: true, Within: within(folderA)})
		if err != nil || len(page.Items) != 1 || page.Items[0].Actor.ID != "sam" || page.Items[0].Erased == nil || !page.Items[0].FirstViewed.Before(page.Items[0].LastViewed) {
			t.Errorf("the erased viewers gave %+v, %v, want sam alone with the time of the erasure", page.Items, err)
		}
		if decided := e.decisions(); !slices.Equal(decided, []string{on("see_viewers", "t1", noteOne), "see_erased service:" + resourceIn(t, "t1", "service", "shop").ID}) {
			t.Errorf("the decisions are %v, want one on the note and one on the service", decided)
		}
		if got := e.reads(t); len(got) != 2 {
			t.Errorf("the two answers have the read audit rows %v, want one each", got)
		}
		for name, refused := range map[string]struct {
			subject string
			request FeedRequest
		}{
			"one with each permission on the note":  {"user:lee", FeedRequest{ID: noteOne, Erased: true}},
			"the auditor, the list":                 {"user:admin", FeedRequest{ID: noteOne}},
			"the auditor, a note that is not there": {"user:admin", FeedRequest{ID: noteTwo, Erased: true}},
			"the auditor, another parent":           {"user:admin", FeedRequest{ID: noteOne, Erased: true, Within: within(folderB)}},
		} {
			if _, err := e.readViewers(t, "t1", refused.subject, refused.request); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: %v, want not found", name, err)
			}
			if decided := e.decisions(); len(decided) != 1 {
				t.Errorf("%s: the decisions are %v, want one", name, decided)
			}
		}
		// An entity that names no such permission gives them to nobody, before any decision.
		bare := newFeedEnv(t, func(s *FeedSpec) { s.ViewersAfterErasure = "" })
		if _, err := bare.readViewers(t, "t1", "user:admin", FeedRequest{ID: noteOne, Erased: true}); err == nil || errors.Is(err, ErrNotFound) || len(bare.decisions()) != 0 {
			t.Errorf("the erased viewers of an entity with no permission for them gave %v", err)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T03 On a scoped collection the row, or the before of its deleted entry, is of the parent of the path, and the ancestors are checked after the decision and before the read", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.note(t, "t1", noteOne, folderA)
		e.record(t, "t1", noteOne, "user:kim", "create", nil, state(folderA, "a"))
		// noteTwo was deleted in folderB, after a move from folderA.
		e.record(t, "t1", noteTwo, "user:kim", "patch", state(folderA, "a"), state(folderB, "a"))
		e.record(t, "t1", noteTwo, "user:kim", "delete", state(folderB, "a"), nil)
		for _, p := range []string{"see_history", "see_viewers"} {
			e.grant(t, p, "t1", "note", noteOne, "user:lee")
		}
		e.grant(t, "see_deleted", "t1", "service", "shop", "user:lee")
		for _, c := range []struct {
			id, folder string
			ok         bool
		}{{noteOne, folderA, true}, {noteOne, folderB, false}, {noteTwo, folderB, true}, {noteTwo, folderA, false}} {
			if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: c.id, Within: within(c.folder)}); c.ok != (err == nil) || !c.ok && !errors.Is(err, ErrNotFound) {
				t.Errorf("the activity of %s in the folder %s gave %v, want an answer: %v", c.id, c.folder, err, c.ok)
			}
			if n := len(e.decisions()); n != 1 {
				t.Errorf("the activity of %s in the folder %s made %d decisions, want 1", c.id, c.folder, n)
			}
			if _, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: c.id, Within: within(c.folder)}); (c.ok && c.id == noteOne) != (err == nil) {
				t.Errorf("the viewers of %s in the folder %s gave %v", c.id, c.folder, err)
			}
			if n := len(e.decisions()); n != 1 {
				t.Errorf("the viewers of %s in the folder %s made %d decisions, want 1", c.id, c.folder, n)
			}
		}
		rows := len(e.reads(t))
		checked := 0
		wrong := func(context.Context) error { checked++; return ErrNotFound }
		if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne, Ancestors: wrong}); !errors.Is(err, ErrNotFound) || checked != 1 {
			t.Errorf("the activity under a wrong ancestor gave %v after %d checks", err, checked)
		}
		if _, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteOne, Ancestors: wrong}); !errors.Is(err, ErrNotFound) || checked != 2 {
			t.Errorf("the viewers under a wrong ancestor gave %v after %d checks", err, checked)
		}
		if _, err := e.readActivity(t, "t1", "user:none", FeedRequest{ID: noteOne, Ancestors: wrong}); !errors.Is(err, ErrNotFound) || checked != 2 {
			t.Errorf("a denied activity gave %v and checked the ancestors %d times, want no check", err, checked-2)
		}
		if after := len(e.reads(t)); after != rows {
			t.Errorf("the refused feeds wrote %d read audit rows, want none", after-rows)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T04 A page is the cursor envelope with the time from which entries are kept, its entries hold no value, and its cursor serves only the same feed of the same row and person", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.note(t, "t1", noteOne, folderA)
		e.note(t, "t1", noteTwo, folderA)
		e.record(t, "t1", noteOne, "service_account:import", "create", nil, state(folderA, "mark-1"))
		changed := state(folderA, "mark-2")
		changed["body"] = "mark-other"
		e.record(t, "t1", noteOne, "user:iss|kim", "rename", state(folderA, "mark-1"), changed)
		secret := state(folderA, "mark-2")
		secret["code"] = "mark-new"
		e.record(t, "t1", noteOne, "user:iss|kim", "patch", state(folderA, "mark-2"), secret)
		e.insert(t, "INSERT INTO stego_viewers.entries VALUES ('t1', 'note', $1, 'user:a', '2026-12-01Z', now()), ('t1', 'note', $1, 'user:b', '2026-12-02Z', now() - interval '1 hour'), ('t1', 'note', $1, 'user:old', '2026-01-01Z', now() - interval '91 days')", noteOne)
		for _, subject := range []string{"user:lee", "user:max"} {
			for _, id := range []string{noteOne, noteTwo} {
				e.grant(t, "see_history", "t1", "note", id, subject)
				e.grant(t, "see_viewers", "t1", "note", id, subject)
			}
		}
		lee, max := mustPrincipal(t, "user:lee"), mustPrincipal(t, "user:max")
		tn := mustTenant(t, "t1")
		page, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne, Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		body, err := FeedBody(e.rt, e.activity, tn, lee, "NoteActivityList", page)
		if err != nil {
			t.Fatal(err)
		}
		text, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(text), "mark") {
			t.Errorf("the body holds a value: %s", text)
		}
		var got struct {
			Kind  string
			Size  int
			Since time.Time
			Next  string
			Items []map[string]any
		}
		if err := json.Unmarshal(text, &got); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		if got.Kind != "NoteActivityList" || got.Size != 2 || got.Next == "" || !got.Since.Equal(time.Date(now.Year(), now.Month()-13, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("the envelope is %s", text)
		}
		want := `[map[action:updated actor:map[id:iss|kim type:user] fields:[] operation:patch] map[action:updated actor:map[id:iss|kim type:user] fields:[heading body] operation:rename]]`
		for _, item := range got.Items {
			if id, _ := item["id"].(string); uuid.Validate(id) != nil {
				t.Errorf("the entry has the ID %v", item["id"])
			}
			if at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(item["time"])); err != nil || now.Sub(at).Abs() > time.Minute {
				t.Errorf("the entry has the time %v", item["time"])
			}
			delete(item, "id")
			delete(item, "time")
		}
		if fmt.Sprint(got.Items) != want {
			t.Errorf("the entries are %v, want %s", got.Items, want)
		}
		// The next page has the last entry, with no fields member, and no cursor.
		after, err := e.rt.ParseCursor(e.activity, tn, lee, got.Next)
		if err != nil {
			t.Fatal(err)
		}
		last, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne, Limit: 2, After: after})
		if err != nil || last.More || len(last.Items) != 1 {
			t.Fatalf("the last page is %+v, %v", last, err)
		}
		if text, _ := json.Marshal(last.Items[0]); strings.Contains(string(text), "fields") || strings.Contains(string(text), "on_behalf_of") || !strings.Contains(string(text), `"actor":{"type":"service_account","id":"import"}`) {
			t.Errorf("the created entry is %s", text)
		}
		// The cursor of a person, of a feed and of a row serves no other.
		if _, err := e.rt.ParseCursor(e.activity, tn, max, got.Next); !errors.Is(err, ErrBadCursor) {
			t.Errorf("the cursor of another person gave %v", err)
		}
		if _, err := e.rt.ParseCursor(e.viewers, tn, lee, got.Next); !errors.Is(err, ErrBadCursor) {
			t.Errorf("the cursor of another feed gave %v", err)
		}
		e.decisions()
		for name, cursor := range map[string]Cursor{"another row": after, "a list": {after: "x", started: true, order: "id asc,"}, "no position": KeyCursor("note " + noteTwo + " "), "a bad position": KeyCursor("note " + noteTwo + " x")} {
			if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteTwo, After: cursor}); !errors.Is(err, ErrBadCursor) {
				t.Errorf("the activity with the cursor of %s gave %v, want a bad cursor", name, err)
			}
			if _, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteTwo, After: cursor}); name != "another row" && !errors.Is(err, ErrBadCursor) {
				t.Errorf("the viewers with the cursor of %s gave %v, want a bad cursor", name, err)
			}
		}
		viewers, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteOne, Limit: 1})
		if err != nil || !viewers.More || len(viewers.Items) != 1 {
			t.Fatalf("the first page of the viewers is %+v, %v", viewers, err)
		}
		if age := time.Since(viewers.Since); age < 90*24*time.Hour-time.Minute || age > 90*24*time.Hour+time.Minute {
			t.Errorf("the viewers are given since %v, want 90 days ago", viewers.Since)
		}
		if text, _ := json.Marshal(viewers.Items[0]); !strings.HasPrefix(string(text), `{"actor":{"type":"user","id":"a"},"first_viewed":"2026-12-01T00:00:00Z","last_viewed":"`) {
			t.Errorf("the first viewer is %s", text)
		}
		if viewers, err = e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteOne, Limit: 1, After: viewers.Next}); err != nil || viewers.More || len(viewers.Items) != 1 || viewers.Items[0].Actor.ID != "b" {
			t.Errorf("the last page of the viewers is %+v, %v, want only b: an entry past the kept time is not shown", viewers, err)
		}
		// A row with no entry yet is an empty page, not a missing row.
		if empty, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteTwo}); err != nil || empty.Items == nil || len(empty.Items) != 0 {
			t.Errorf("the activity of a row with no entry gave %+v, %v, want an empty page", empty, err)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T05 A page has one read audit row with its operation and no state, gives no answer when that row cannot be written, and does not count as a view", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		e.note(t, "t1", noteOne, folderA)
		e.record(t, "t1", noteOne, "user:kim", "create", nil, state(folderA, "a"))
		e.grant(t, "see_history", "t1", "note", noteOne, "user:lee")
		e.grant(t, "see_viewers", "t1", "note", noteOne, "user:lee")
		if _, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteOne}); err != nil {
			t.Fatal(err)
		}
		want := []string{"user:lee activity note/" + noteOne + " ok false", "user:lee viewers note/" + noteOne + " ok false"}
		if got := e.reads(t); !slices.Equal(got, want) {
			t.Errorf("the read audit rows are %q, want %q", got, want)
		}
		// The read rows are in no activity, and no view was written.
		if page, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne}); err != nil || len(page.Items) != 1 {
			t.Errorf("after the reads the activity has %d entries (%v), want the create only", len(page.Items), err)
		}
		var views int
		if err := e.admin.QueryRow("SELECT count(*) FROM stego_viewers.entries").Scan(&views); err != nil || views != 0 {
			t.Errorf("the feeds wrote %d views (%v), want none", views, err)
		}
		e.insert(t, "REVOKE INSERT ON public.audit_event FROM "+e.runtime)
		if page, err := e.readActivity(t, "t1", "user:lee", FeedRequest{ID: noteOne}); !errors.Is(err, errAudit) || page.Items != nil {
			t.Errorf("an activity whose audit row fails gave %+v, %v, want no answer", page, err)
		}
		if page, err := e.readViewers(t, "t1", "user:lee", FeedRequest{ID: noteOne}); !errors.Is(err, errAudit) || page.Items != nil {
			t.Errorf("viewers whose audit row fails gave %+v, %v, want no answer", page, err)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T06 The page size is 50 when omitted and at most 100, and every parameter but pageSize and cursor is refused by name", func(t *testing.T) {
		for query, want := range map[string]struct {
			limit          int
			cursor, detail string
		}{
			"":                                    {50, "", ""},
			"pageSize=1&cursor=abc":               {1, "abc", ""},
			"pageSize=100":                        {100, "", ""},
			"pageSize=5000":                       {100, "", ""},
			"pageSize=0":                          {0, "", "pageSize must be a whole number of at least 1"},
			"pageSize=x":                          {0, "", "pageSize must be a whole number of at least 1"},
			"pageSize=99999999999999999999":       {0, "", "pageSize must be a whole number of at least 1"},
			"a;b":                                 {0, "", "the query string is not valid"},
			"orderBy=mark&PageSize=2":             {0, "", `the request does not read the query parameter "PageSize", "orderBy"; it reads only pageSize and cursor`},
			strings.Repeat("é", 40) + "=1":        {0, "", `the request does not read the query parameter "` + strings.Repeat("é", 32) + `"; it reads only pageSize and cursor`},
			"a=&b=&c=&d=&e=&f=&g=&h=&i=&j=&k=&l=": {0, "", `the request does not read the query parameter "a", "b", "c", "d", "e", "f", "g", "h", "i", "j" and 2 more; it reads only pageSize and cursor`},
		} {
			r := httptest.NewRequest("GET", "/x", nil)
			r.URL.RawQuery = query
			if limit, cursor, detail := FeedParameters(r); limit != want.limit || cursor != want.cursor || detail != want.detail {
				t.Errorf("the query %q gave %d, %q, %q, want %+v", query, limit, cursor, detail, want)
			}
		}
		// The viewers of an entity with erased viewers take erased too.
		for query, want := range map[string]struct {
			limit  int
			cursor string
			erased bool
			detail string
		}{
			"":                               {50, "", false, ""},
			"erased=true&cursor=abc":         {50, "abc", true, ""},
			"erased=false&pageSize=2":        {2, "", false, ""},
			"erased=":                        {0, "", false, "erased must be true or false"},
			"erased=True":                    {0, "", false, "erased must be true or false"},
			"erased=false&erased=true":       {0, "", false, "erased must be true or false"},
			"erased=true&pageSize=0":         {0, "", false, "pageSize must be a whole number of at least 1"},
			"erased=true&Erased=true&mark=x": {0, "", false, `the request does not read the query parameter "Erased", "mark"; it reads only pageSize, cursor and erased`},
		} {
			r := httptest.NewRequest("GET", "/x", nil)
			r.URL.RawQuery = query
			if limit, cursor, erased, detail := ViewersParameters(r); limit != want.limit || cursor != want.cursor || erased != want.erased || detail != want.detail {
				t.Errorf("the query %q of the viewers gave %d, %q, %t, %q, want %+v", query, limit, cursor, erased, detail, want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC70-T07 A feed that could not be decided or that names a secret field is refused when it is made, and a bad page before any decision", func(t *testing.T) {
		e := newFeedEnv(t, nil)
		full := FeedSpec{Activity: "a", Viewers: "v", AfterDelete: "d", ServiceType: "service", ServiceName: "shop"}
		erased := func(s *FeedSpec) { s.AfterDelete, s.ViewersAfterErasure = "", "e" }
		for name, change := range map[string]func(*FeedSpec){
			"no permission":               func(s *FeedSpec) { *s = FeedSpec{} },
			"a delete with no activity":   func(s *FeedSpec) { s.Activity = "" },
			"a delete with no service":    func(s *FeedSpec) { s.ServiceName = "" },
			"a delete with no type":       func(s *FeedSpec) { s.ServiceType = "" },
			"an erasure with no viewers":  func(s *FeedSpec) { erased(s); s.Viewers = "" },
			"an erasure with no service":  func(s *FeedSpec) { erased(s); s.ServiceName = "" },
			"an erasure with no type":     func(s *FeedSpec) { erased(s); s.ServiceType = "" },
			"a secret field":              func(s *FeedSpec) { s.Fields = []FeedField{{"code", "code"}} },
			"a field that is named twice": func(s *FeedSpec) { s.Fields = []FeedField{{"title", "a"}, {"title", "b"}} },
			"a field with no name":        func(s *FeedSpec) { s.Fields = []FeedField{{"title", ""}} },
		} {
			spec := full
			change(&spec)
			if _, err := NewFeed(e.notes, spec); err == nil {
				t.Errorf("a feed with %s is not refused", name)
			}
		}
		if _, err := NewFeed(reservationEntity(t), full); err == nil {
			t.Error("a feed of an entity with no resource type is not refused")
		}
		if _, err := NewFeed(nil, full); err == nil {
			t.Error("a feed of no entity is not refused")
		}
		for name, request := range map[string]FeedRequest{"no row": {}, "a page of 101": {ID: noteOne, Limit: 101}, "a negative page": {ID: noteOne, Limit: -1},
			"an empty parent": {ID: noteOne, Within: within("")}, "an unknown column": {ID: noteOne, Within: []Equal{{Field: "id) OR (true", Value: "x"}}}} {
			if _, err := e.readActivity(t, "t1", "user:lee", request); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("an activity with %s gave %v", name, err)
			}
		}
		if decided := e.decisions(); len(decided) != 0 {
			t.Errorf("the refused requests made the decisions %v", decided)
		}
		// A query that does not declare the entity cannot read its feed.
		other := mustQuery(t, "other", reservationEntity(t))
		if _, err := Run(context.Background(), e.rt, other, bound(t, "t1", "user:lee", "other"), FeedRequest{ID: noteOne, Limit: 1},
			func(ctx context.Context, r FeedRequest, h *Handle[noProbe]) (FeedPage[ActivityItem], error) {
				return ReadActivity(ctx, h, e.feed, r)
			}); !errors.Is(err, ErrNotRead) {
			t.Errorf("the feed of an entity that the query does not read gave %v", err)
		}
	})
}
