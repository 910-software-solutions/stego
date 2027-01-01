package servicecheck

import (
	"net/http"
	"testing"
	"time"
)

// TestUnfollows checks the first of the two releases that take follows off the references of the tasks and the folders
// to their project.
func TestUnfollows(t *testing.T) {
	s := start(t)
	n := tree{service: s, who: s.as("owner", "tenant-unfollows"), after: new(string), t: t}
	stored := func(w work) (rows int) {
		t.Helper()
		must(t, s.admin.QueryRow(`SELECT (SELECT count(*) FROM projects WHERE id = $1) + (SELECT count(*) FROM tasks WHERE project_id = $1) + (SELECT count(*) FROM folders WHERE project_id = $1)
 + (SELECT count(*) FROM comments WHERE id = $2) + (SELECT count(*) FROM papers WHERE id = $3)`, w.project, w.comment, w.paper).Scan(&rows))
		return rows
	}
	until := func(w work, want int, what string) {
		t.Helper()
		for deadline := time.Now().Add(60 * time.Second); stored(w) != want; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d rows are left 60 seconds after %s, want %d", stored(w), what, want)
			}
		}
	}

	t.Run("ST-SUP-RP10-LC81-T03 A built service at the expand step refuses the delete of a row with rows of the ending reference and changes nothing, and each other delete still takes its rows with it", func(t *testing.T) {
		n.t = t
		w := n.work("kept")
		project, task, folder := "/projects/"+w.project, "/projects/"+w.project+"/tasks/"+w.task, "/projects/"+w.project+"/folders/"+w.folder
		n.wants("the delete of the project", n.request(http.MethodDelete, project, ""), http.StatusConflict, "reference.in_use")
		for _, path := range []string{project, task, task + "/comments/" + w.comment, folder, "/papers/" + w.paper} {
			n.wants("the read of "+path+" after the refused delete", n.request(http.MethodGet, path, ""), http.StatusOK, "")
		}
		n.wants("the delete of the task", n.request(http.MethodDelete, task, ""), http.StatusNoContent, "")
		until(w, 4, "the delete of the task")
		n.wants("the delete of the project with a folder", n.request(http.MethodDelete, project, ""), http.StatusConflict, "reference.in_use")
		n.wants("the delete of the folder", n.request(http.MethodDelete, folder, ""), http.StatusNoContent, "")
		until(w, 1, "the delete of the folder")
		n.wants("the delete of the project with no row left", n.request(http.MethodDelete, project, ""), http.StatusNoContent, "")
		if left := stored(w); left != 0 {
			t.Errorf("%d rows are left", left)
		}
	})

	t.Run("ST-SUP-RP10-LC81-T04 A built service at the expand step hides the rows of a delete that the release before began, lets no row in below it, and deletes them", func(t *testing.T) {
		n.t = t
		gone, other := n.work("gone"), n.work("other")
		// The worker waits at the comment of the other task, so its message is there to copy.
		hold, err := s.admin.Begin()
		must(t, err)
		defer func() { _ = hold.Rollback() }()
		_, err = hold.Exec(`SELECT 1 FROM comments WHERE id = ANY($1::uuid[]) FOR UPDATE`, []string{other.comment, gone.comment})
		must(t, err)
		n.wants("the delete of the other task", n.request(http.MethodDelete, "/projects/"+other.project+"/tasks/"+other.task, ""), http.StatusNoContent, "")
		// What the release before commits for the delete of a project with rows: the mark and the message.
		begin, err := s.admin.Begin()
		must(t, err)
		defer func() { _ = begin.Rollback() }()
		_, err = begin.Exec(`UPDATE projects SET removed_at = now(), version = version + 1 WHERE id = $1`, gone.project)
		must(t, err)
		made, err := begin.Exec(`INSERT INTO stego_outbox.messages OVERRIDING USER VALUE SELECT (pg_catalog.jsonb_populate_record(m, pg_catalog.jsonb_build_object('id', pg_catalog.gen_random_uuid(), 'resource_key', 'Project:' || $1::text,
 'payload', pg_catalog.convert_to('{"version":1,"entity":"Project","root":"' || $1::text || '"}', 'UTF8')::text))).* FROM stego_outbox.messages AS m WHERE m.resource_key = 'Task:' || $2::text AND m.destination = 'command.tree-removals'`, gone.project, other.task)
		must(t, err)
		if copies, err := made.RowsAffected(); err != nil || copies != 1 {
			t.Fatalf("the check made %d messages (%v), want one", copies, err)
		}
		must(t, begin.Commit())
		for _, path := range []string{"/projects/" + gone.project, "/projects/" + gone.project + "/tasks/" + gone.task, "/projects/" + gone.project + "/tasks/" + gone.task + "/comments/" + gone.comment,
			"/projects/" + gone.project + "/folders/" + gone.inner, "/papers/" + gone.paper} {
			n.wants("the read of "+path, n.request(http.MethodGet, path, ""), http.StatusNotFound, "")
		}
		if n.listed("/papers", "gone") || n.listed("/projects", "gone") {
			t.Error("a list holds a row of the deleted project")
		}
		n.wants("the create of a task below it", n.request(http.MethodPost, "/projects/"+gone.project+"/tasks", `{"name":"late"}`), http.StatusNotFound, "")
		must(t, hold.Rollback())
		until(gone, 0, "the worker went on")
		until(other, 4, "the delete of the other task")
	})
}
