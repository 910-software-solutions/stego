package servicecheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// shelf is a folder a with the folder b in it, and below b the leaf c with a file and a code, which is unique in the
// tenant. The friend holds viewer on a.
type shelf struct {
	tree
	friend  caller
	a, b, c string
}

func newShelf(t *testing.T, trees tree, friend caller, code string) shelf {
	n := shelf{tree: trees.newSpace(t, "shelf"), friend: friend}
	n.a = n.add("", "folder", "a")
	n.b = n.add(n.a, "folder", "b")
	n.c = n.coded(n.b, "c", code)
	n.wants("the upload", n.put(n.c, "", []byte("the text")), http.StatusCreated, "")
	n.share(friend, n.a, "viewer")
	return n
}

// coded creates a leaf with a code and gives its ID.
func (n tree) coded(parent, name, code string) string {
	n.t.Helper()
	body := map[string]any{"variant": "leaf", "name": name, "code": code}
	if parent != "" {
		body["parent_id"] = parent
	}
	r := n.call(http.MethodPost, "", text(body))
	if r.status != http.StatusCreated {
		n.t.Fatalf("the create of %s with the code %s gave %s", name, code, r)
	}
	return r.member(n.t, "id")
}

// mark sends a change of the marks of a row with the version that it names in If-Match, or with none when it is empty.
func (n tree) mark(id, action, version, body string) reply {
	n.t.Helper()
	return n.transfer(http.MethodPost, id, "/"+action, []byte(body), "If-Match", version, "Content-Type", "application/json")
}

// line asks for a line, a row of a child entity, in the row.
func (n tree) line(id string) reply {
	n.t.Helper()
	return n.send(n.who, http.MethodPost, "/nodes/"+id+"/lines", uuid.NewString(), text(map[string]any{"text": "a line"}))
}

// version reads the version of a row that is there.
func (n tree) version(id string) string {
	n.t.Helper()
	r := n.call(http.MethodGet, "/"+id, "")
	if r.status != http.StatusOK {
		n.t.Fatalf("the read of %s gave %s", id, r)
	}
	return r.header.Get("Etag")
}

// object reads the JSON object of an answer with the status 200.
func (n tree) object(what string, r reply) map[string]any {
	n.t.Helper()
	var out map[string]any
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil {
		n.t.Fatalf("%s gave %s, want 200 and an object", what, r)
	}
	return out
}

// at reads a time member of an object.
func at(o map[string]any, name string) time.Time {
	s, _ := o[name].(string)
	when, _ := time.Parse(time.RFC3339Nano, s)
	return when
}

func (n shelf) gone(what string) {
	n.t.Helper()
	for _, who := range []caller{n.who, n.friend} {
		for _, id := range []string{n.a, n.b, n.c} {
			for _, path := range []string{"", "/children", "/path", "/size"} {
				n.wants(what+": GET "+id+path, n.by(who).call(http.MethodGet, "/"+id+path, ""), http.StatusNotFound, "")
			}
		}
		n.wants(what+": the file", n.by(who).transfer(http.MethodGet, n.c, "/content", nil), http.StatusNotFound, "")
	}
	if got := names(n.page("?search=variant+%3D+%27folder%27")); got != "" {
		n.t.Errorf("%s: the list gives the folders %q", what, got)
	}
	if got := names(n.by(n.friend).page("/shared")); got != "" {
		n.t.Errorf("%s: the shared rows of the friend are %q", what, got)
	}
}

// TestTrash runs the trash, the archive and the end of a row in the trash against the built service, its database, its
// permissions and its controller.
func TestTrash(t *testing.T) {
	s := start(t)
	owner, friend := s.as("owner", "tenant-trash"), s.as("friend", "tenant-trash")
	trees := tree{service: s, who: owner, after: new(string)}

	t.Run("ST-SUP-RC20-OC75-T53 A built service takes a folder to the trash with its rows, files and shares, gives its unique values to others, and brings all of it back with a new value for a taken one", func(t *testing.T) {
		n := newShelf(t, trees, friend, "C-1")
		n.wants("a trash with no version", n.mark(n.a, "trash", "", "{}"), http.StatusPreconditionRequired, "row.version_required")
		n.wants("a trash with an old version", n.mark(n.a, "trash", `"99"`, "{}"), http.StatusPreconditionFailed, "row.version_changed")
		n.wants("a trash by the friend, who may only read", n.by(friend).mark(n.a, "trash", n.version(n.a), "{}"), http.StatusNotFound, "")
		put := n.mark(n.a, "trash", n.version(n.a), "{}")
		row := n.object("the trash", put)
		if left := at(row, "purge_time").Sub(at(row, "trash_time")); left != 30*24*time.Hour || time.Since(at(row, "trash_time")) > time.Hour {
			t.Errorf("the row in the trash is %s, want a purge_time 30 days after its trash_time", put.body)
		}
		n.gone("in the trash")
		// Only the folder can be taken: a row in it is not there, whatever version the request names.
		for _, version := range []string{`"1"`, `"2"`, `"99"`} {
			for what, r := range map[string]reply{"a delete": n.transfer(http.MethodDelete, n.c, "", nil, "If-Match", version), "a restore": n.mark(n.b, "restore", version, "{}")} {
				n.wants(what+" of a row in a folder in the trash, version "+version, r, http.StatusNotFound, "")
			}
		}
		if got := n.page("/trash"); names(got) != "a" || at(got.Items[0], "trash_time").IsZero() {
			t.Errorf("the trash holds %s, want a alone", text(got))
		}
		n.wants("the trash for the friend", n.by(friend).call(http.MethodGet, "/trash", ""), http.StatusNotFound, "")
		n.wants("a create in the trash", n.call(http.MethodPost, "", node(n.a, "leaf", "late")), http.StatusNotFound, "")

		other := n.coded("", "other", "C-1")
		tag := put.header.Get("Etag")
		taken := n.mark(n.a, "restore", tag, "{}")
		n.wants("a restore of a taken code", taken, http.StatusConflict, "row.taken")
		if !strings.Contains(string(taken.body), fmt.Sprintf(`"id":%q`, n.c)) || strings.Contains(string(taken.body), other) || strings.Contains(string(taken.body), "C-1") {
			t.Errorf("the refusal is %s, want the row c and neither the row that has its code nor the code", taken.body)
		}
		n.gone("after a refused restore")
		back := n.mark(n.a, "restore", tag, `{"rows":[{"id":"`+n.c+`","code":"C-2"}]}`)
		if row := n.object("the restore", back); row["trash_time"] != nil || row["purge_time"] != nil {
			t.Errorf("the restored row is %s", back.body)
		}
		if row := n.object("the read of c", n.call(http.MethodGet, "/"+n.c, "")); row["code"] != "C-2" {
			t.Errorf("c came back as %s, want the code C-2", text(row))
		}
		if file := n.by(friend).transfer(http.MethodGet, n.c, "/content", nil); file.status != http.StatusOK || string(file.body) != "the text" {
			t.Errorf("the friend gets the file of c as %s", file)
		}
		if got := names(n.by(friend).page("/shared")); got != "a" {
			t.Errorf("the shared rows of the friend are %q after the restore, want a", got)
		}
		n.wants("a second restore", n.mark(n.a, "restore", n.version(n.a), "{}"), http.StatusConflict, "row.not_in_trash")
		if got := names(n.page("/trash")); got != "" {
			t.Errorf("the trash holds %q after the restore", got)
		}
	})

	t.Run("ST-SUP-RC20-OC75-T54 A built service gives an archived folder and its rows to who may read them, leaves them out of the lists, and refuses each change of them, and a row of a child entity in them, until the folder is unarchived", func(t *testing.T) {
		n := newShelf(t, trees, friend, "A-1")
		n.wants("an archive by the friend, who may only read", n.by(friend).mark(n.a, "archive", n.version(n.a), "{}"), http.StatusNotFound, "")
		if row := n.object("the archive", n.mark(n.a, "archive", n.version(n.a), "{}")); at(row, "archive_time").IsZero() || row["archive_inherited"] != nil {
			t.Errorf("the archived row is %s", text(row))
		}
		for _, who := range []caller{owner, friend} {
			if row := n.object("the read of c", n.by(who).call(http.MethodGet, "/"+n.c, "")); at(row, "archive_time").IsZero() || row["archive_inherited"] != true {
				t.Errorf("c below the archived folder is %s", text(row))
			}
			if file := n.by(who).transfer(http.MethodGet, n.c, "/content", nil); file.status != http.StatusOK {
				t.Errorf("the file of c is %s", file)
			}
		}
		if top, in, kept := names(n.page("/children")), names(n.page("/"+n.a+"/children")), names(n.page("/archive")); top != "" || in != "b" || kept != "a" {
			t.Errorf("the top level, the folder a and the archive hold %q, %q and %q, want nothing, b and a", top, in, kept)
		}
		tag := n.version(n.c)
		for what, r := range map[string]reply{
			"a patch":                n.transfer(http.MethodPatch, n.c, "", []byte(`{"name":"new"}`), "If-Match", tag, "Content-Type", "application/json"),
			"an upload":              n.put(n.c, n.transfer(http.MethodGet, n.c, "/content", nil).header.Get("Etag"), []byte("more")),
			"a create in the folder": n.call(http.MethodPost, "", node(n.b, "leaf", "late")),
			"a line of the row":      n.line(n.c),
		} {
			n.wants(what, r, http.StatusConflict, "row.archived")
		}
		n.wants("an unarchive of a row below", n.mark(n.c, "unarchive", tag, "{}"), http.StatusConflict, "row.archived")
		// The code of an archived row stays taken.
		if r := n.call(http.MethodPost, "", text(map[string]any{"variant": "leaf", "name": "d", "code": "A-1"})); r.status != http.StatusConflict {
			t.Errorf("a create with the code of an archived row gave %s", r)
		}
		// An archived row goes to the trash and comes back archived.
		gone := n.mark(n.a, "trash", n.version(n.a), "{}")
		n.object("the trash of an archived row", gone)
		n.gone("archived and in the trash")
		if row := n.object("the restore", n.mark(n.a, "restore", gone.header.Get("Etag"), "{}")); at(row, "archive_time").IsZero() {
			t.Errorf("the row came back as %s, want it in the archive", text(row))
		}
		n.object("the unarchive", n.mark(n.a, "unarchive", n.version(n.a), "{}"))
		n.object("a patch after it", n.transfer(http.MethodPatch, n.c, "", []byte(`{"name":"new"}`), "If-Match", n.version(n.c), "Content-Type", "application/json"))
		n.wants("a second unarchive", n.mark(n.a, "unarchive", n.version(n.a), "{}"), http.StatusConflict, "row.not_archived")
		if got := names(n.page("/children")); got != "a" {
			t.Errorf("the top level holds %q after the unarchive, want a", got)
		}
	})
}

// TestTrashEnd starts the service with no controller, so that a check can move a row in the trash past its end before the
// first run of the job.
func TestTrashEnd(t *testing.T) {
	serveModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { serveModes = nil }()
	s := start(t)
	owner, friend := s.as("owner", "tenant-trash-end"), s.as("friend", "tenant-trash-end")
	trees := tree{service: s, who: owner, after: new(string)}

	t.Run("ST-SUP-RC20-OC75-T55 The controller of a built service deletes a folder whose time in the trash has ended, with its rows, their files and the rows of a child entity in them, and keeps one whose time has not", func(t *testing.T) {
		n := newShelf(t, trees, friend, "E-1")
		kept := n.add("", "folder", "kept")
		n.add(kept, "leaf", "in it")
		for _, id := range []string{n.a, n.c, n.c} {
			n.wants("a line", n.line(id), http.StatusCreated, "")
		}
		// A command names no position of the permissions, so a line of a new row can wait for its relationships.
		for end := time.Now().Add(20 * time.Second); n.line(kept).status != http.StatusCreated; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the new row gets no line")
			}
		}
		for _, id := range []string{n.a, kept} {
			n.object("the trash", n.mark(id, "trash", n.version(id), "{}"))
		}
		_, err := s.admin.Exec(`UPDATE nodes SET trashed_at = trashed_at - interval '31 days' WHERE id = $1`, n.a)
		must(t, err)
		s.run("--mode", "controller")
		count := func(query string, args ...any) (rows int) {
			t.Helper()
			must(t, s.admin.QueryRow(query, args...).Scan(&rows))
			return rows
		}
		left := func() int { return count(`SELECT count(*) FROM nodes WHERE id IN ($1, $2, $3)`, n.a, n.b, n.c) }
		for end := time.Now().Add(time.Minute); left() > 0; time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d of the three rows are there a minute after the start of the controller", left())
			}
		}
		n.wants("a line in the trash", n.line(kept), http.StatusNotFound, "")
		if got := count(`SELECT count(*) FROM lines WHERE node_id = $1`, kept); got != 1 || count(`SELECT count(*) FROM lines WHERE node_id <> $1`, kept) != 0 {
			t.Errorf("the row with time left has %d lines, and %d other lines are there", got, count(`SELECT count(*) FROM lines WHERE node_id <> $1`, kept))
		}
		if got := count(`SELECT count(*) FROM nodes WHERE id = $1`, kept); got != 1 || names(n.page("/trash")) != "kept" {
			t.Errorf("the row with time left is there %d times, and the trash holds %q", got, names(n.page("/trash")))
		}
		n.wants("a restore after the end", n.mark(n.a, "restore", `"2"`, "{}"), http.StatusNotFound, "")
	})
}

// TestTrashShared runs a service whose lines name two rows: the order that they are in and an item of another person.
func TestTrashShared(t *testing.T) {
	serveModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { serveModes = nil }()
	s := start(t)
	seller, keeper := s.as("seller", "tenant-trash-shared"), s.as("keeper", "tenant-trash-shared")

	t.Run("ST-SUP-RC20-OC75-T60 A row of a child entity that names two rows keeps each of them in the trash of a built service, for a delete and at the end of the time, and no such row is lost", func(t *testing.T) {
		orders := tree{service: s, who: seller, after: new(string)}.newSpace(t, "orders")
		items := tree{service: s, who: keeper, after: new(string)}.newSpace(t, "items")
		order, item, free := orders.add("", "leaf", "order"), items.add("", "leaf", "item"), items.add("", "leaf", "free")
		items.share(seller, item, "viewer")
		line := text(map[string]any{"text": "3 chairs", "item_id": item})
		for end := time.Now().Add(20 * time.Second); orders.send(seller, http.MethodPost, "/nodes/"+order+"/lines", uuid.NewString(), line).status != http.StatusCreated; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the order gets no line")
			}
		}
		count := func(query string, args ...any) (rows int) {
			t.Helper()
			must(t, s.admin.QueryRow(query, args...).Scan(&rows))
			return rows
		}
		items.wants("a delete of the live item", items.transfer(http.MethodDelete, item, "", nil, "If-Match", items.version(item)), http.StatusConflict, "reference.in_use")
		for _, id := range []string{item, free} {
			items.object("the trash", items.mark(id, "trash", items.version(id), "{}"))
		}
		items.wants("a delete of the item in the trash", items.transfer(http.MethodDelete, item, "", nil, "If-Match", `"2"`), http.StatusConflict, "reference.in_use")
		_, err := s.admin.Exec(`UPDATE nodes SET trashed_at = trashed_at - interval '31 days' WHERE id IN ($1, $2)`, item, free)
		must(t, err)
		s.run("--mode", "controller")
		// The job takes the rows in the order of their marks, so the item had its turn when the free one is gone.
		for end := time.Now().Add(time.Minute); count(`SELECT count(*) FROM nodes WHERE id = $1`, free) != 0; time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the row that nothing names is there a minute after the start of the controller")
			}
		}
		if item, lines := count(`SELECT count(*) FROM nodes WHERE id = $1`, item), count(`SELECT count(*) FROM lines WHERE node_id = $1`, order); item != 1 || lines != 1 {
			t.Errorf("after the end of the time the item is there %d times and the order has %d lines, want one of each", item, lines)
		}
		items.object("the restore of the item", items.mark(item, "restore", `"2"`, "{}"))
	})
}

// TestTrashNamed runs a service whose nodes have papers, which follow, and lines, which a clip of any node can name.
func TestTrashNamed(t *testing.T) {
	serveModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { serveModes = nil }()
	s := start(t)
	t.Run("ST-SUP-RP10-LC79-T24 A row of a tree of a built service with rows that follow it leaves the trash in steps when another entity can name the rows of its child entity, and one with such a row, or with rows below it, stays", func(t *testing.T) {
		n := tree{service: s, who: s.as("owner", "tenant-trash-named"), after: new(string)}.newSpace(t, "named")
		trashed := func(name string) string {
			id := n.add("", "folder", name)
			if r := n.request(http.MethodPost, "/papers", text(map[string]any{"name": name, "node_id": id})); r.status != http.StatusCreated {
				t.Fatalf("the create of a paper in %s gave %s", name, r)
			}
			return id
		}
		free, named, folder := trashed("free"), trashed("named"), trashed("folder")
		n.add(folder, "leaf", "below")
		for end := time.Now().Add(20 * time.Second); n.line(named).status != http.StatusCreated; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the row gets no line")
			}
		}
		_, err := s.admin.Exec(`INSERT INTO clips (id, tenant_id, node_id, line_id) SELECT gen_random_uuid(), tenant_id, $1, id FROM lines WHERE node_id = $2`, folder, named)
		must(t, err)
		left := func(id string) (rows [3]int) {
			t.Helper()
			must(t, s.admin.QueryRow(`SELECT (SELECT count(*) FROM nodes WHERE $1 IN (id, parent_id)), (SELECT count(*) FROM papers WHERE node_id = $1), (SELECT count(*) FROM lines WHERE node_id = $1)`, id).Scan(&rows[0], &rows[1], &rows[2]))
			return rows
		}
		gone := func(id string) reply {
			n.object("the trash", n.mark(id, "trash", n.version(id), "{}"))
			return n.transfer(http.MethodDelete, id, "", nil, "If-Match", `"2"`)
		}
		n.wants("the delete of a row whose line a clip names", gone(named), http.StatusConflict, "reference.in_use")
		n.wants("the delete of a row with a row below it", gone(folder), http.StatusConflict, "tree.not_empty")
		n.wants("the delete of a row with a paper alone", gone(free), http.StatusNoContent, "")
		for end := time.Now().Add(time.Minute); left(free) != [3]int{}; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the rows %v of the deleted row, its papers and its lines are there after a minute", left(free))
			}
		}
		if a, b := left(named), left(folder); a != [3]int{1, 1, 1} || b != [3]int{2, 1, 0} {
			t.Errorf("the rows that stay are %v and %v, want the row, its paper and its line, and the folder, the row below it and its paper", a, b)
		}
	})
}
