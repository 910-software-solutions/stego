package servicecheck

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// made creates a row and gives its ID.
func (n tree) made(path, body string) string {
	n.t.Helper()
	r := n.request(http.MethodPost, path, body)
	if r.status != http.StatusCreated {
		n.t.Fatalf("the create at %s gave %s, want 201", path, r)
	}
	return r.member(n.t, "id")
}

// work is a project with a row of each kind that goes with it.
type work struct{ project, task, comment, folder, inner, paper string }

func (n tree) work(name string) work {
	n.t.Helper()
	w := work{project: n.made("/projects", `{"name":"`+name+`"}`)}
	w.task = n.made("/projects/"+w.project+"/tasks", `{"name":"`+name+`"}`)
	w.comment = n.made("/projects/"+w.project+"/tasks/"+w.task+"/comments", `{"name":"`+name+`"}`)
	w.folder = n.made("/projects/"+w.project+"/folders", `{"name":"`+name+`"}`)
	w.inner = n.made("/projects/"+w.project+"/folders", `{"name":"`+name+`","parent_id":"`+w.folder+`"}`)
	w.paper = n.made("/papers", `{"name":"`+name+`","folder_id":"`+w.inner+`"}`)
	return w
}

// tuples counts the relationships of a row in SpiceDB.
func (n tree) tuples(kind, id string) (found int) {
	n.t.Helper()
	resourceID, err := authz.ResourceID(n.who.tenant, id)
	must(n.t, err)
	stream, err := v1.NewPermissionsServiceClient(n.spice).ReadRelationships(n.t.Context(), &v1.ReadRelationshipsRequest{
		Consistency:        &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: kind, OptionalResourceId: resourceID}})
	must(n.t, err)
	for {
		_, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return found
		}
		must(n.t, err)
		found++
	}
}

// lists gives each list that holds a row of the project, by its path, with the kind of the row.
func lists(w work) map[string]string {
	folders := "/projects/" + w.project + "/folders"
	return map[string]string{"/projects": "project", "/projects/" + w.project + "/tasks": "task", "/projects/" + w.project + "/tasks/" + w.task + "/comments": "comment", folders: "folder",
		folders + "/" + w.folder + "/children": "inner", folders + "/" + w.inner + "/path": "inner", "/papers": "paper"}
}

// listed tells whether the list at path holds a row with the name.
func (n tree) listed(path, name string) bool {
	n.t.Helper()
	r := n.request(http.MethodGet, path, "")
	if r.status != http.StatusOK {
		n.t.Fatalf("GET %s gave %s, want 200", path, r)
	}
	return strings.Contains(string(r.body), `"name":"`+name+`"`)
}

func TestFollows(t *testing.T) {
	s := start(t)
	owner, friend := s.as("owner", "tenant-follows"), s.as("friend", "tenant-follows")
	n := tree{service: s, who: owner, after: new(string), t: t}
	mark := func(table, column, id string, at any) {
		t.Helper()
		_, err := s.admin.Exec(`UPDATE `+table+` SET `+column+` = $2 WHERE id = $1`, id, at)
		must(t, err)
	}

	t.Run("ST-SUP-RP10-LC79-T01 A built service answers each read, list and write of a removed row and of each row that follows it with 404 or leaves it out, also for a caller with a relationship on that row itself", func(t *testing.T) {
		n.t = t
		gone, kept := n.work("gone"), n.work("kept")
		for kind, id := range map[string]string{"task": gone.task, "comment": gone.comment, "paper": gone.paper} {
			n.relate(friend, kind, id, "viewer")
		}
		n.work("after the shares")
		for _, c := range []struct {
			name, table, column, id string
			// below are the rows that go with it, and beside the ones that stay.
			below, beside []string
		}{
			{"the project", "projects", "removed_at", gone.project, []string{"project", "task", "comment", "folder", "inner", "paper"}, nil},
			{"the task", "tasks", "removed_at", gone.task, []string{"task", "comment"}, []string{"project", "folder", "inner", "paper"}},
			{"the folder", "folders", "tree_removed_at", gone.folder, []string{"folder", "inner", "paper"}, []string{"project", "task", "comment"}},
		} {
			rows := func(w work) map[string]string {
				return map[string]string{"project": "/projects/" + w.project, "task": "/projects/" + w.project + "/tasks/" + w.task, "comment": "/projects/" + w.project + "/tasks/" + w.task + "/comments/" + w.comment,
					"folder": "/projects/" + w.project + "/folders/" + w.folder, "inner": "/projects/" + w.project + "/folders/" + w.inner, "paper": "/papers/" + w.paper}
			}
			mark(c.table, c.column, c.id, time.Now())
			for _, kind := range c.below {
				path := rows(gone)[kind]
				n.wants("the read of the "+kind+" with "+c.name+" removed", n.request(http.MethodGet, path, ""), http.StatusNotFound, "")
				n.wants("the patch of the "+kind+" with "+c.name+" removed", n.request(http.MethodPatch, path, `{"name":"new"}`), http.StatusNotFound, "")
				n.wants("the delete of the "+kind+" with "+c.name+" removed", n.request(http.MethodDelete, path, ""), http.StatusNotFound, "")
				if kind == "task" || kind == "paper" {
					for _, feed := range []string{"/activity", "/viewers"} {
						n.wants("the "+feed+" of the "+kind+" with "+c.name+" removed", n.request(http.MethodGet, path+feed, ""), http.StatusNotFound, "")
						n.by(friend).wants("the "+feed+" of the "+kind+" by its viewer with "+c.name+" removed", n.by(friend).request(http.MethodGet, path+feed, ""), http.StatusNotFound, "")
					}
				}
				if kind == "task" || kind == "comment" || kind == "paper" {
					n.by(friend).wants("the read of the "+kind+" by its viewer with "+c.name+" removed", n.by(friend).request(http.MethodGet, path, ""), http.StatusNotFound, "")
				}
			}
			for _, kind := range c.beside {
				n.wants("the read of the "+kind+" beside "+c.name, n.request(http.MethodGet, rows(gone)[kind], ""), http.StatusOK, "")
			}
			for kind, path := range rows(kept) {
				n.wants("the read of another "+kind+" with "+c.name+" removed", n.request(http.MethodGet, path, ""), http.StatusOK, "")
			}
			for path, kind := range lists(gone) {
				r := n.request(http.MethodGet, path, "")
				if named := strings.Contains(string(r.body), `"name":"gone"`); named == slices.Contains(c.below, kind) || r.status != http.StatusOK && r.status != http.StatusNotFound {
					t.Errorf("the list %s of each %s gave %s with %s removed", path, kind, r, c.name)
				}
			}
			for path, kind := range lists(kept) {
				if !n.listed(path, "kept") {
					t.Errorf("the list %s leaves out a %s that stays with %s removed", path, kind, c.name)
				}
			}
			if r := n.request(http.MethodGet, "/projects/"+gone.project+"/folders/"+gone.folder+"/size", ""); (r.status == http.StatusNotFound) != slices.Contains(c.below, "folder") {
				t.Errorf("the size of the folder gave %s with %s removed", r, c.name)
			}
			mark(c.table, c.column, c.id, nil)
			for kind, path := range rows(gone) {
				n.wants("the read of the "+kind+" after the mark went", n.request(http.MethodGet, path, ""), http.StatusOK, "")
				if kind == "task" || kind == "paper" {
					n.by(friend).wants("the activity of the "+kind+" after the mark went", n.by(friend).request(http.MethodGet, path+"/activity", ""), http.StatusOK, "")
					n.by(friend).wants("the viewers of the "+kind+" after the mark went", n.by(friend).request(http.MethodGet, path+"/viewers", ""), http.StatusOK, "")
				}
			}
		}
	})

	t.Run("ST-SUP-RP10-LC79-T02 A built service creates no row below a removed row and moves none there, also when the row is removed while the request runs", func(t *testing.T) {
		n.t = t
		gone, kept := n.work("gone"), n.work("kept")
		creates := func(w work) map[string][2]string {
			return map[string][2]string{"a task": {"/projects/" + w.project + "/tasks", `{"name":"late"}`}, "a comment": {"/projects/" + w.project + "/tasks/" + w.task + "/comments", `{"name":"late"}`},
				"a folder": {"/projects/" + w.project + "/folders", `{"name":"late"}`}, "a paper": {"/papers", `{"name":"late","folder_id":"` + w.inner + `"}`}}
		}
		mark("projects", "removed_at", gone.project, time.Now())
		for what, c := range creates(gone) {
			n.wants("the create of "+what+" below a removed project", n.request(http.MethodPost, c[0], c[1]), http.StatusNotFound, "")
		}
		n.wants("the move of a paper below a removed project", n.request(http.MethodPut, "/papers/"+kept.paper, `{"name":"late","folder_id":"`+gone.inner+`"}`), http.StatusNotFound, "")
		mark("projects", "removed_at", gone.project, nil)

		// The delete holds the project while the create runs: the create waits for it, and then finds it removed.
		hold, err := s.admin.Begin()
		must(t, err)
		defer func() { _ = hold.Rollback() }()
		_, err = hold.Exec(`SELECT 1 FROM projects WHERE id = $1 FOR UPDATE`, gone.project)
		must(t, err)
		_, err = hold.Exec(`UPDATE projects SET removed_at = now() WHERE id = $1`, gone.project)
		must(t, err)
		answer := make(chan reply, 1)
		go func() {
			answer <- n.request(http.MethodPost, "/projects/"+gone.project+"/tasks", `{"name":"late"}`)
		}()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			var waiting bool
			must(t, s.admin.QueryRow(`SELECT EXISTS (SELECT FROM pg_catalog.pg_locks WHERE NOT granted)`).Scan(&waiting))
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the create does not wait for the delete of its project")
			}
		}
		must(t, hold.Commit())
		n.wants("the create that waited for the delete", <-answer, http.StatusNotFound, "")
		var late int
		must(t, s.admin.QueryRow(`SELECT (SELECT count(*) FROM tasks WHERE name = 'late') + (SELECT count(*) FROM folders WHERE name = 'late') + (SELECT count(*) FROM papers WHERE name = 'late') + (SELECT count(*) FROM comments WHERE name = 'late')`).Scan(&late))
		if late != 0 {
			t.Errorf("%d rows are below a removed project", late)
		}
	})

	stored := func(w work) (rows int) {
		t.Helper()
		must(t, s.admin.QueryRow(`SELECT (SELECT count(*) FROM projects WHERE id = $1) + (SELECT count(*) FROM tasks WHERE project_id = $1) + (SELECT count(*) FROM folders WHERE project_id = $1)
 + (SELECT count(*) FROM comments WHERE id = $2) + (SELECT count(*) FROM papers WHERE id = $3)`, w.project, w.comment, w.paper).Scan(&rows))
		return rows
	}

	t.Run("ST-SUP-RP10-LC79-T03 A built service deletes a row with every row that follows it: all are gone for each caller at once, and then from the tables and from SpiceDB, each with one record of its delete", func(t *testing.T) {
		n.t = t
		gone, kept := n.work("deleted"), n.work("kept too")
		for kind, id := range map[string]string{"task": gone.task, "comment": gone.comment, "paper": gone.paper} {
			n.relate(friend, kind, id, "viewer")
		}
		n.wants("the read of the paper", n.request(http.MethodGet, "/papers/"+gone.paper, ""), http.StatusOK, "")
		n.wants("the read of the task", n.request(http.MethodGet, "/projects/"+gone.project+"/tasks/"+gone.task, ""), http.StatusOK, "")
		viewed := func() (count int) {
			must(t, s.admin.QueryRow(`SELECT count(*) FROM stego_viewers.entries WHERE resource_id = ANY($1::text[])`, []string{gone.task, gone.paper}).Scan(&count))
			return count
		}
		for deadline := time.Now().Add(10 * time.Second); viewed() != 2; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the two reads left %d viewers after 10 seconds", viewed())
			}
		}
		// The folder is deleted first and waits for the worker with its rows, and then its project goes.
		hold, err := s.admin.Begin()
		must(t, err)
		defer func() { _ = hold.Rollback() }()
		_, err = hold.Exec(`SELECT 1 FROM papers WHERE id = $1 FOR UPDATE`, gone.paper)
		must(t, err)
		_, err = hold.Exec(`SELECT 1 FROM comments WHERE id = $1 FOR UPDATE`, gone.comment)
		must(t, err)
		n.wants("the delete of the folder", n.request(http.MethodDelete, "/projects/"+gone.project+"/folders/"+gone.folder, ""), http.StatusNoContent, "")
		n.wants("the delete of the project", n.request(http.MethodDelete, "/projects/"+gone.project, ""), http.StatusNoContent, "")
		if left := stored(gone); left != 6 {
			t.Fatalf("%d rows are stored, and the check needs all 6 below the deleted project", left)
		}
		for _, path := range []string{"/projects/" + gone.project, "/projects/" + gone.project + "/tasks/" + gone.task, "/projects/" + gone.project + "/tasks/" + gone.task + "/comments/" + gone.comment,
			"/projects/" + gone.project + "/folders/" + gone.inner, "/papers/" + gone.paper} {
			n.wants("the read of "+path+" after the delete", n.request(http.MethodGet, path, ""), http.StatusNotFound, "")
			n.by(friend).wants("the read of "+path+" by the friend after the delete", n.by(friend).request(http.MethodGet, path, ""), http.StatusNotFound, "")
		}
		for _, path := range []string{"/projects/" + gone.project, "/projects/" + gone.project + "/tasks/" + gone.task, "/projects/" + gone.project + "/folders/" + gone.inner} {
			n.wants("the second delete of "+path, n.request(http.MethodDelete, path, ""), http.StatusNotFound, "")
		}
		if n.listed("/papers", "deleted") || n.listed("/projects", "deleted") {
			t.Error("a list holds a row of the deleted project")
		}
		must(t, hold.Rollback())
		for deadline := time.Now().Add(60 * time.Second); stored(gone) != 0; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d rows are left 60 seconds after the delete", stored(gone))
			}
		}
		if count := viewed(); count != 0 {
			t.Errorf("%d viewers of the deleted rows are still stored", count)
		}
		if left := stored(kept); left != 6 {
			t.Errorf("%d rows of the other project are left, want 6", left)
		}
		for kind, id := range map[string]string{"project": gone.project, "task": gone.task, "comment": gone.comment, "folder": gone.folder, "inner": gone.inner, "paper": gone.paper} {
			var deletes int
			must(t, s.admin.QueryRow(`SELECT count(*) FROM public.audit_event WHERE resource_id = $1 AND before IS NOT NULL AND after IS NULL`, id).Scan(&deletes))
			if deletes != 1 {
				t.Errorf("the audit holds %d deletes of the %s, want one", deletes, kind)
			}
		}
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			var waiting int
			must(t, s.admin.QueryRow(`SELECT count(*) FROM stego_outbox.messages WHERE state <> 'done'`).Scan(&waiting))
			if waiting == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d messages wait 60 seconds after the removal", waiting)
			}
		}
		for kind, id := range map[string]string{"task": gone.task, "comment": gone.comment, "folder": gone.inner, "paper": gone.paper} {
			if left := n.tuples(kind, id); left != 0 {
				t.Errorf("SpiceDB holds %d relationships of the deleted %s", left, kind)
			}
		}
		if n.tuples("paper", kept.paper) == 0 {
			t.Error("the check finds no relationship of a paper that stays, so it proves nothing")
		}
	})

	t.Run("ST-SUP-RP10-LC79-T04 A built service refuses the delete of a row with rows that follow it while another row refers to it, and then changes nothing", func(t *testing.T) {
		n.t = t
		w := n.work("billed")
		invoice := n.made("/invoices", `{"name":"billed","project_id":"`+w.project+`"}`)
		n.wants("the delete of the project with an invoice", n.request(http.MethodDelete, "/projects/"+w.project, ""), http.StatusConflict, "reference.in_use")
		n.wants("the read of the paper after the refused delete", n.request(http.MethodGet, "/papers/"+w.paper, ""), http.StatusOK, "")
		mark("projects", "removed_at", w.project, time.Now())
		n.wants("the create of an invoice for a removed project", n.request(http.MethodPost, "/invoices", `{"name":"late","project_id":"`+w.project+`"}`), http.StatusNotFound, "")
		mark("projects", "removed_at", w.project, nil)
		n.wants("the delete of the invoice", n.request(http.MethodDelete, "/invoices/"+invoice, ""), http.StatusNoContent, "")
		n.wants("the delete of the project", n.request(http.MethodDelete, "/projects/"+w.project, ""), http.StatusNoContent, "")

		// A project that names another one keeps it too, and none names one that is being deleted.
		w = n.work("copied")
		first := n.made("/projects", `{"name":"copy","copied_from":"`+w.project+`"}`)
		n.wants("the delete of the project with a copy", n.request(http.MethodDelete, "/projects/"+w.project, ""), http.StatusConflict, "reference.in_use")
		n.wants("the read of the paper after the refused delete", n.request(http.MethodGet, "/papers/"+w.paper, ""), http.StatusOK, "")
		mark("projects", "removed_at", w.project, time.Now())
		n.wants("the create of a copy of a removed project", n.request(http.MethodPost, "/projects", `{"name":"late","copied_from":"`+w.project+`"}`), http.StatusNotFound, "")
		mark("projects", "removed_at", w.project, nil)
		n.wants("the delete of the copy", n.request(http.MethodDelete, "/projects/"+first, ""), http.StatusNoContent, "")
		n.wants("the delete of the project with no copy left", n.request(http.MethodDelete, "/projects/"+w.project, ""), http.StatusNoContent, "")
		for deadline := time.Now().Add(60 * time.Second); stored(w) != 0; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d rows of the project are left 60 seconds after the delete", stored(w))
			}
		}
	})
}
