package servicecheck

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// named sends a change of the row at path that names its version in If-Match, or asks the service for it when it is empty.
func (n tree) named(method, path, action, version, body string) reply {
	n.t.Helper()
	if version == "" {
		version = `"1"`
		if read := n.request(http.MethodGet, path, ""); read.status == http.StatusOK {
			version = read.header.Get("Etag")
		}
	}
	request, err := http.NewRequest(method, n.base+base+path+action, strings.NewReader(body))
	must(n.t, err)
	for name, value := range map[string]string{"Authorization": "Bearer " + n.who.token, tenant.Header: n.who.tenant.ID(), "If-Match": version, "Content-Type": "application/json", "Authz-Revocation-After": *n.after} {
		if value != "" {
			request.Header.Set(name, value)
		}
	}
	response, err := http.DefaultClient.Do(request)
	must(n.t, err)
	defer response.Body.Close()
	if at := response.Header.Get("Authz-Revocation-Location"); at != "" {
		*n.after = at
	}
	data, err := io.ReadAll(response.Body)
	must(n.t, err)
	return reply{status: response.StatusCode, header: response.Header, body: data}
}

// TestTrashFollows runs the trash of a project whose tasks, folders and papers go with it, and of a pair, which goes with
// each of its two projects. It starts the service with no controller, as TestTrashEnd does.
func TestTrashFollows(t *testing.T) {
	serveModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { serveModes = nil }()
	s := start(t)
	owner, friend := s.as("owner", "tenant-trash-follows"), s.as("friend", "tenant-trash-follows")
	n := tree{service: s, who: owner, after: new(string), t: t}
	rows := func(w work) map[string]string {
		return map[string]string{"project": "/projects/" + w.project, "task": "/projects/" + w.project + "/tasks/" + w.task, "comment": "/projects/" + w.project + "/tasks/" + w.task + "/comments/" + w.comment,
			"folder": "/projects/" + w.project + "/folders/" + w.folder, "inner": "/projects/" + w.project + "/folders/" + w.inner, "paper": "/papers/" + w.paper}
	}
	trash := func(what, path string) string {
		t.Helper()
		r := n.named(http.MethodPost, path, "/trash", "", "{}")
		n.wants("the trash of "+what, r, http.StatusOK, "")
		return r.header.Get("Etag")
	}
	pair := func(left, right work) string {
		t.Helper()
		return "/pairs/" + n.made("/pairs", `{"name":"pair","left_id":"`+left.project+`","right_id":"`+right.project+`"}`)
	}
	count := func(query string, args ...any) (rows int) {
		t.Helper()
		must(t, s.admin.QueryRow(query, args...).Scan(&rows))
		return rows
	}
	stored := func(w work) int {
		t.Helper()
		return count(`SELECT (SELECT count(*) FROM projects WHERE id = $1) + (SELECT count(*) FROM tasks WHERE project_id = $1) + (SELECT count(*) FROM folders WHERE project_id = $1)
 + (SELECT count(*) FROM comments WHERE id = $2) + (SELECT count(*) FROM papers WHERE id = $3) + (SELECT count(*) FROM pairs WHERE $1 IN (left_id, right_id))`, w.project, w.comment, w.paper)
	}
	goes := func(w work) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); stored(w) != 0; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d rows of the project are left after a minute", stored(w))
			}
		}
	}

	t.Run("ST-SUP-RP10-LC79-T17 A row that follows one in the trash of a built service is away with it for each read, list and write, also one that follows two rows with either of them, and comes back with it", func(t *testing.T) {
		n.t = t
		gone, kept := n.work("gone"), n.work("kept")
		both := pair(gone, kept)
		for kind, id := range map[string]string{"task": gone.task, "comment": gone.comment, "paper": gone.paper} {
			n.relate(friend, kind, id, "viewer")
		}
		// A task that went to the trash by itself before stays there when its project comes back.
		alone := "/projects/" + gone.project + "/tasks/" + n.made("/projects/"+gone.project+"/tasks", `{"name":"alone"}`)
		aloneTag := trash("the task alone", alone)
		tag := trash("the project", "/projects/"+gone.project)
		for kind, path := range rows(gone) {
			for what, r := range map[string]reply{
				"read":   n.request(http.MethodGet, path, ""),
				"patch":  n.named(http.MethodPatch, path, "", "", `{"name":"new"}`),
				"delete": n.named(http.MethodDelete, path, "", "", ""),
			} {
				if kind != "project" || what != "delete" {
					n.wants("the "+what+" of the "+kind+" with its project in the trash", r, http.StatusNotFound, "")
				}
			}
			if kind == "task" || kind == "paper" {
				for _, feed := range []string{"/activity", "/viewers"} {
					n.by(friend).wants("the "+feed+" of the "+kind+" by its viewer", n.by(friend).request(http.MethodGet, path+feed, ""), http.StatusNotFound, "")
				}
			}
			if kind != "project" && kind != "folder" && kind != "inner" {
				n.by(friend).wants("the read of the "+kind+" by its viewer", n.by(friend).request(http.MethodGet, path, ""), http.StatusNotFound, "")
			}
		}
		for path := range lists(gone) {
			if r := n.request(http.MethodGet, path, ""); strings.Contains(string(r.body), `"name":"gone"`) || r.status != http.StatusOK && r.status != http.StatusNotFound {
				t.Errorf("the list %s with the project in the trash gave %s", path, r)
			}
		}
		if r := n.request(http.MethodGet, "/projects/trash", ""); r.status != http.StatusOK || strings.Count(string(r.body), `"id"`) != 1 || !strings.Contains(string(r.body), gone.project) {
			t.Errorf("the trash of the projects is %s, want the project alone", r)
		}
		for what, c := range map[string][2]string{"a task": {"/projects/" + gone.project + "/tasks", `{"name":"late"}`}, "a comment": {"/projects/" + gone.project + "/tasks/" + gone.task + "/comments", `{"name":"late"}`},
			"a folder": {"/projects/" + gone.project + "/folders", `{"name":"late"}`}, "a paper": {"/papers", `{"name":"late","folder_id":"` + gone.inner + `"}`},
			"a pair": {"/pairs", `{"name":"late","left_id":"` + kept.project + `","right_id":"` + gone.project + `"}`}} {
			n.wants("the create of "+what+" with the project in the trash", n.request(http.MethodPost, c[0], c[1]), http.StatusNotFound, "")
		}
		n.wants("the trash of a task with the project in the trash", n.named(http.MethodPost, rows(gone)["task"], "/trash", `"1"`, "{}"), http.StatusNotFound, "")
		n.wants("the restore of a task with the project in the trash", n.named(http.MethodPost, alone, "/restore", aloneTag, "{}"), http.StatusNotFound, "")
		n.wants("the pair with its left project in the trash", n.request(http.MethodGet, both, ""), http.StatusNotFound, "")
		for kind, path := range rows(kept) {
			n.wants("the read of another "+kind, n.request(http.MethodGet, path, ""), http.StatusOK, "")
		}

		n.wants("the restore of the project", n.named(http.MethodPost, "/projects/"+gone.project, "/restore", tag, "{}"), http.StatusOK, "")
		for kind, path := range rows(gone) {
			n.wants("the read of the "+kind+" after the restore", n.request(http.MethodGet, path, ""), http.StatusOK, "")
			if kind == "task" || kind == "paper" {
				n.by(friend).wants("the activity of the "+kind+" after the restore", n.by(friend).request(http.MethodGet, path+"/activity", ""), http.StatusOK, "")
			}
		}
		for path := range lists(gone) {
			if !n.listed(path, "gone") {
				t.Errorf("the list %s leaves out its row after the restore", path)
			}
		}
		n.wants("the pair after the restore", n.request(http.MethodGet, both, ""), http.StatusOK, "")
		n.wants("the task alone after the restore of its project", n.request(http.MethodGet, alone, ""), http.StatusNotFound, "")
		n.wants("its own restore", n.named(http.MethodPost, alone, "/restore", aloneTag, "{}"), http.StatusOK, "")
		// With both projects in the trash the restore of one brings nothing of the pair back.
		left, right := trash("the left project", "/projects/"+gone.project), trash("the other project", "/projects/"+kept.project)
		n.wants("the restore of the left project alone", n.named(http.MethodPost, "/projects/"+gone.project, "/restore", left, "{}"), http.StatusOK, "")
		n.wants("the pair with one project still in the trash", n.request(http.MethodGet, both, ""), http.StatusNotFound, "")
		if r := n.request(http.MethodGet, "/pairs", ""); r.status != http.StatusOK || strings.Contains(string(r.body), `"name":"pair"`) {
			t.Errorf("the list of the pairs with one project still in the trash is %s", r)
		}
		n.wants("the restore of the other project", n.named(http.MethodPost, "/projects/"+kept.project, "/restore", right, "{}"), http.StatusOK, "")
		n.wants("the pair after both restores", n.request(http.MethodGet, both, ""), http.StatusOK, "")
		tag = trash("the right project", "/projects/"+kept.project)
		n.wants("the pair with its right project in the trash", n.request(http.MethodGet, both, ""), http.StatusNotFound, "")
		n.wants("the restore of the right project", n.named(http.MethodPost, "/projects/"+kept.project, "/restore", tag, "{}"), http.StatusOK, "")
		n.wants("the pair after both came back", n.request(http.MethodGet, both, ""), http.StatusOK, "")
	})

	t.Run("ST-SUP-RP10-LC79-T18 A row that leaves the trash of a built service for good takes each row that follows it, also one that follows two rows and one in the trash itself, for a delete and at the end of the time, and a row that does not follow keeps it", func(t *testing.T) {
		n.t = t
		deleted, ended, billed, kept := n.work("deleted"), n.work("ended"), n.work("billed"), n.work("kept")
		pairs := []string{pair(deleted, kept), pair(kept, ended)}
		stays := pair(kept, n.work("other"))
		trash("a task of the project", "/projects/"+deleted.project+"/tasks/"+deleted.task)
		bill := n.made("/invoices", `{"name":"billed","project_id":"`+billed.project+`"}`)
		tags := map[string]string{}
		for _, w := range []work{deleted, ended, billed} {
			tags[w.project] = trash("a project", "/projects/"+w.project)
		}
		n.wants("the delete of a project with an invoice in the trash", n.named(http.MethodDelete, "/projects/"+billed.project, "", tags[billed.project], ""), http.StatusConflict, "reference.in_use")
		n.wants("the delete of a project in the trash", n.named(http.MethodDelete, "/projects/"+deleted.project, "", tags[deleted.project], ""), http.StatusNoContent, "")
		goes(deleted)
		for _, w := range []work{ended, billed} {
			_, err := s.admin.Exec(`UPDATE projects SET trashed_at = trashed_at - interval '31 days' WHERE id = $1`, w.project)
			must(t, err)
		}
		s.run("--mode", "controller")
		goes(ended)
		for i, path := range pairs {
			n.wants([]string{"the pair of the deleted project", "the pair of the ended project"}[i], n.request(http.MethodGet, path, ""), http.StatusNotFound, "")
		}
		if left := stored(billed); left != 6 {
			t.Errorf("%d rows of the project with an invoice are left, want 6", left)
		}
		n.wants("the restore of the project with an invoice", n.named(http.MethodPost, "/projects/"+billed.project, "/restore", tags[billed.project], "{}"), http.StatusOK, "")
		n.wants("its invoice", n.request(http.MethodGet, "/invoices/"+bill, ""), http.StatusOK, "")
		n.wants("the pair that stays", n.request(http.MethodGet, stays, ""), http.StatusOK, "")
		if left := stored(kept); left != 7 {
			t.Errorf("%d rows of the other project are left, want 7", left)
		}
		for _, id := range []string{deleted.project, deleted.task, deleted.paper, ended.project, ended.comment, ended.inner} {
			if deletes := count(`SELECT count(*) FROM public.audit_event WHERE resource_id = $1 AND before IS NOT NULL AND after IS NULL`, id); deletes != 1 {
				t.Errorf("the audit holds %d deletes of the row %s, want one", deletes, id)
			}
		}
	})
}
