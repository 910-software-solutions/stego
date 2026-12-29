package servicecheck

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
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
}
