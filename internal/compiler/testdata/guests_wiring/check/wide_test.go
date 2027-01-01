package opencheck

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// wide is the service with the files, the history, the upsert and the worker. ann is the administrator of the tenant, and
// gus is a partner of the document shown, and has no right on hidden.
type wide struct {
	*fixture
	firm, shown, hidden, hiddenNote string
}

func (w *wide) in(base, sub, method, path, body string, headers ...string) answer {
	w.t.Helper()
	return w.send(base, sub, method, path, body, append([]string{tenantOf(w.firm), "Prefer: wait=20"}, headers...)...)
}

func (w *wide) ok(sub, method, path, body string, headers ...string) answer {
	w.t.Helper()
	a := w.in(w.a, sub, method, path, body, headers...)
	if a.status >= 300 {
		w.t.Fatalf("%s %s by %s answered %d %s", method, path, sub, a.status, a.text)
	}
	return a
}

// document makes a document of ann, and waits until ann can read it on the other replica.
func (w *wide) document(title string) string {
	w.t.Helper()
	id := w.ok("ann", http.MethodPost, "/documents", fmt.Sprintf(`{"title":%q}`, title)).body.ID
	w.eventually("ann reads "+title, func() bool { return w.in(w.b, "ann", http.MethodGet, "/documents/"+id, "").status == http.StatusOK })
	return id
}

func shareOf(id, more string) string {
	return fmt.Sprintf(`{"entity":"Document","id":%q,"as":"partner"%s}`, id, more)
}

// give makes sub a partner of the document, by an invitation of ann.
func (w *wide) give(sub, id string) {
	w.t.Helper()
	var made struct {
		Secret string `json:"secret"`
	}
	must(w.t, json.Unmarshal([]byte(w.ok("ann", http.MethodPost, "/stego/share-invitations", shareOf(id, "")).text), &made))
	if a := w.send(w.a, sub, http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, made.Secret), "Prefer: wait=20"); a.status != http.StatusOK {
		w.t.Fatalf("%s accepts: %d %s", sub, a.status, a.text)
	}
}

func (w *wide) end(sub, id string) {
	w.t.Helper()
	w.ok("ann", http.MethodPost, "/stego/shares/end", shareOf(id, fmt.Sprintf(`,"account":%q`, w.subject(sub))))
}

// qualified gives the ID of a row at the provider.
func qualified(tenant, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(tenant)) + "/" + base64.RawURLEncoding.EncodeToString([]byte(id))
}

func TestWideGuests(t *testing.T) {
	w := &wide{fixture: start(t)}
	w.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	w.eventually("the grant to open a tenant", func() bool { return w.open(w.b, "zoe").status == http.StatusCreated })
	opened := w.open(w.a, "ann", "Prefer: wait=20")
	if opened.status != http.StatusCreated {
		t.Fatalf("the opening answered %d %s", opened.status, opened.text)
	}
	w.firm = opened.body.TenantID
	w.eventually("the administrator creates", func() bool {
		a := w.in(w.a, "ann", http.MethodPost, "/documents", `{"title":"plan"}`)
		w.shown = a.body.ID
		return a.status == http.StatusCreated
	})
	w.eventually("ann reads the plan", func() bool {
		return w.in(w.b, "ann", http.MethodGet, "/documents/"+w.shown, "").status == http.StatusOK
	})
	w.hidden = w.document("hush")
	const bytesType = "Content-Type: application/octet-stream"
	w.ok("ann", http.MethodPut, "/documents/"+w.shown+"/scan", "the scan of the plan", bytesType)
	w.ok("ann", http.MethodPut, "/documents/"+w.hidden+"/scan", "the hush scan", bytesType)
	w.hiddenNote = w.ok("ann", http.MethodPost, "/documents/"+w.hidden+"/notes", `{"text":"hush note","label":"one"}`).body.ID
	w.ok("ann", http.MethodPost, "/documents/"+w.shown+"/notes", `{"text":"of ann","label":"ann"}`)
	w.give("gus", w.shown)

	t.Run("ST-SUP-RP04-LC23-T11 A guest reads the file of the shared row, writes one of their own row, and gets no byte of another row or after the end", func(t *testing.T) {
		own := w.ok("gus", http.MethodPost, "/documents/"+w.shown+"/notes", `{"text":"proof","label":"gus"}`).body.ID
		proof := "/documents/" + w.shown + "/notes/" + own + "/proof"
		w.eventually("the guest writes the file of their note", func() bool { return w.in(w.b, "gus", http.MethodPut, proof, "bytes of gus", bytesType).status < 300 })
		for _, base := range []string{w.a, w.b} {
			if a := w.in(base, "gus", http.MethodGet, "/documents/"+w.shown+"/scan", ""); a.status != http.StatusOK || a.text != "the scan of the plan" {
				t.Errorf("the file of the shared row answered %d %s", a.status, a.text)
			}
			if a := w.in(base, "gus", http.MethodGet, proof, ""); a.status != http.StatusOK || a.text != "bytes of gus" {
				t.Errorf("the own file answered %d %s", a.status, a.text)
			}
			if a := w.in(base, "gus", http.MethodGet, "/documents/"+w.hidden+"/scan", ""); a.status != http.StatusNotFound || strings.Contains(a.text, "hush") {
				t.Errorf("the file of the other row answered %d %s", a.status, a.text)
			}
			if a := w.in(base, "gus", http.MethodPut, "/documents/"+w.shown+"/scan", "other bytes", bytesType); a.status != http.StatusNotFound {
				t.Errorf("the guest wrote the file of a row that they may only read: %d %s", a.status, a.text)
			}
		}
		gone := w.document("short")
		w.ok("ann", http.MethodPut, "/documents/"+gone+"/scan", "for an hour", bytesType)
		w.give("gus", gone)
		w.ok("gus", http.MethodGet, "/documents/"+gone+"/scan", "")
		w.end("gus", gone)
		for _, base := range []string{w.a, w.b} {
			w.eventually("the end of the file", func() bool {
				return w.in(base, "gus", http.MethodGet, "/documents/"+gone+"/scan", "").status == http.StatusNotFound
			})
		}
	})

	t.Run("ST-SUP-RP04-LC23-T12 A guest reads who changed the shared row only when their share opens it, and who viewed it never, and is a viewer of the row", func(t *testing.T) {
		for _, base := range []string{w.a, w.b} {
			a := w.in(base, "gus", http.MethodGet, "/documents/"+w.shown+"/activity", "")
			if a.status != http.StatusOK || len(a.body.Items) == 0 || strings.Contains(a.text, w.hidden) || strings.Contains(a.text, "hush") {
				t.Errorf("who changed the shared row answered %d %s", a.status, a.text)
			}
			for _, path := range []string{"/documents/" + w.hidden + "/activity", "/documents/" + w.hidden + "/viewers", "/documents/" + w.shown + "/viewers"} {
				if a := w.in(base, "gus", http.MethodGet, path, ""); a.status != http.StatusNotFound {
					t.Errorf("%s answered %d %s", path, a.status, a.text)
				}
			}
		}
		w.eventually("the guest is a viewer of the row", func() bool {
			return strings.Contains(w.in(w.b, "ann", http.MethodGet, "/documents/"+w.shown+"/viewers", "").text, w.subject("gus"))
		})
	})

	t.Run("ST-SUP-RP04-LC23-T13 An upsert and a command of a guest write under the shared row only, and a message that they left does nothing after the share ended", func(t *testing.T) {
		put := func(under, text string, headers ...string) answer {
			return w.in(w.b, "gus", http.MethodPut, "/documents/"+under+"/notes", fmt.Sprintf(`{"text":%q,"label":"again"}`, text), headers...)
		}
		made := put(w.shown, "first", "If-None-Match: *")
		if made.status != http.StatusCreated {
			t.Fatalf("the upsert answered %d %s", made.status, made.text)
		}
		w.eventually("the upsert changes the note of the guest", func() bool {
			a := put(w.shown, "second")
			return a.status == http.StatusOK && a.body.ID == made.body.ID
		})
		if a := w.in(w.a, "gus", http.MethodPut, "/documents/"+w.shown+"/notes", `{"text":"mine","label":"ann"}`); a.status != http.StatusNotFound {
			t.Errorf("the upsert of the note of ann answered %d %s", a.status, a.text)
		}
		if a := w.in(w.a, "gus", http.MethodPut, "/documents/"+w.hidden+"/notes", `{"text":"mine","label":"one"}`); a.status != http.StatusNotFound {
			t.Errorf("the upsert under the other row answered %d %s", a.status, a.text)
		}
		sign := func(id, by string) answer {
			return w.in(w.a, "gus", http.MethodPost, "/documents/"+id+"/sign", fmt.Sprintf(`{"text":%q}`, by))
		}
		if a := sign(w.hidden, "no"); a.status != http.StatusNotFound {
			t.Errorf("the command on the other row answered %d %s", a.status, a.text)
		}
		if a := sign(w.shown, "gus"); a.status >= 300 {
			t.Fatalf("the command answered %d %s", a.status, a.text)
		}
		title := func(id string) string {
			var body struct {
				Title string `json:"title"`
			}
			must(t, json.Unmarshal([]byte(w.ok("ann", http.MethodGet, "/documents/"+id, "").text), &body))
			return body.Title
		}
		w.eventually("the worker takes the message of the guest", func() bool { return title(w.shown) == "plan +gus" })
		// The worker asks for this message again until the title changes, and the share ends before that.
		late := w.document("wait")
		w.give("gus", late)
		if a := sign(late, "late"); a.status >= 300 {
			t.Fatalf("the command answered %d %s", a.status, a.text)
		}
		tries := func() (n int, state string) {
			must(t, w.admin.QueryRow("SELECT attempts, state FROM stego_outbox.messages WHERE destination = 'signs' ORDER BY sequence DESC LIMIT 1").Scan(&n, &state))
			return n, state
		}
		w.eventually("the first try of the worker", func() bool { n, _ := tries(); return n > 0 })
		w.end("gus", late)
		w.ok("ann", http.MethodPut, "/documents/"+late, `{"title":"go on"}`)
		w.eventually("the end of the message", func() bool { _, state := tries(); return state == "parked" || state == "done" })
		if n, state := tries(); title(late) != "go on" || state != "parked" {
			t.Errorf("after the share ended the message gave the title %q, and is %s after %d tries", title(late), state, n)
		}
	})

	t.Run("ST-SUP-RC27-OC43-T03 An administrator switches the sharing with guests off and on: a guest is out on each replica, a message that they left does nothing, no invitation is made or accepted, and each share is back after", func(t *testing.T) {
		const path, off, on = "/stego/guest-sharing", `{"allowed":false}`, `{"allowed":true}`
		late := w.document("wait")
		w.give("gus", late)
		var older struct {
			Secret string `json:"secret"`
		}
		must(t, json.Unmarshal([]byte(w.ok("ann", http.MethodPost, "/stego/share-invitations", shareOf(late, "")).text), &older))
		if a := w.in(w.a, "gus", http.MethodGet, path, ""); a.status != http.StatusNotFound {
			t.Errorf("the guest reads the choice: %d %s", a.status, a.text)
		}
		if a := w.in(w.a, "gus", http.MethodPost, path, off); a.status != http.StatusNotFound {
			t.Errorf("the guest changes the choice: %d %s", a.status, a.text)
		}
		before := w.ok("ann", http.MethodGet, path, "").text
		if !strings.HasPrefix(before, `{"allowed":true,"guests":`) {
			t.Fatalf("the administrator reads %s", before)
		}
		// The worker asks for this message again until the title changes, and the switch comes before that.
		if a := w.in(w.a, "gus", http.MethodPost, "/documents/"+late+"/sign", `{"text":"late"}`); a.status >= 300 {
			t.Fatalf("the command answered %d %s", a.status, a.text)
		}
		tries := func() (n int, state string) {
			must(t, w.admin.QueryRow("SELECT attempts, state FROM stego_outbox.messages WHERE destination = 'signs' ORDER BY sequence DESC LIMIT 1").Scan(&n, &state))
			return n, state
		}
		w.eventually("the first try of the worker", func() bool { n, _ := tries(); return n > 0 })

		if a := w.ok("ann", http.MethodPost, path, off); !strings.Contains(a.text, `"allowed":false`) {
			t.Fatalf("the change answered %s", a.text)
		}
		// At once the authorization gives the guest nothing on each replica, and within seconds the tenant check neither.
		for _, base := range []string{w.a, w.b} {
			for _, id := range []string{late, w.shown} {
				if a := w.in(base, "gus", http.MethodGet, "/documents/"+id, ""); a.status != http.StatusNotFound && a.status != http.StatusForbidden {
					t.Errorf("right after the change the guest gets %d %s", a.status, a.text)
				}
			}
			w.eventually("the tenant check refuses the guest", func() bool {
				a := w.in(base, "gus", http.MethodGet, "/documents/"+w.shown, "")
				return a.status == http.StatusForbidden && strings.Contains(a.text, "tenant.not_provisioned")
			})
		}
		w.ok("ann", http.MethodPut, "/documents/"+late, `{"title":"go on"}`)
		w.eventually("the end of the message", func() bool { _, state := tries(); return state == "parked" || state == "done" })
		if n, state := tries(); state != "parked" || !strings.Contains(w.ok("ann", http.MethodGet, "/documents/"+late, "").text, `"title":"go on"`) {
			t.Errorf("the message of the guest is %s after %d tries, and the document is %s", state, n, w.ok("ann", http.MethodGet, "/documents/"+late, "").text)
		}
		if a := w.in(w.b, "ann", http.MethodPost, "/stego/share-invitations", shareOf(late, "")); a.status != http.StatusConflict || !strings.Contains(a.text, "share.guests_not_allowed") {
			t.Errorf("a new invitation answered %d %s", a.status, a.text)
		}
		if a := w.send(w.b, "zoe", http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, older.Secret)); a.status != http.StatusNotFound || !strings.Contains(a.text, "invitation.not_valid") {
			t.Errorf("the older invitation answered %d %s", a.status, a.text)
		}

		if after := w.ok("ann", http.MethodPost, path, on).text; !strings.HasPrefix(after, strings.TrimSuffix(strings.Split(before, `,"open_invitations"`)[0], "}")) {
			t.Errorf("before the switch the choice was %s, and after it is %s", before, after)
		}
		for _, base := range []string{w.a, w.b} {
			w.eventually("the guest reads both documents again", func() bool {
				return w.in(base, "gus", http.MethodGet, "/documents/"+late, "").status == http.StatusOK && w.in(base, "gus", http.MethodGet, "/documents/"+w.shown, "").status == http.StatusOK
			})
		}
		w.end("gus", late)
	})

	t.Run("ST-SUP-RP04-LC23-T14 A list of a guest is the same with 1,100 hidden rows and with 12,000 rows elsewhere, with a filter, an order and a page size", func(t *testing.T) {
		second := w.document("second plan")
		w.give("gus", second)
		lists := []string{"", "?pageSize=1", "?pageSize=2", "?orderBy=title", "?orderBy=title%20desc&pageSize=1", "?search=" + url.QueryEscape("title = 'second plan'"), "?search=" + url.QueryEscape("title = 'hush'"),
			"?search=" + url.QueryEscape("title = 'second plan'") + "&orderBy=title&pageSize=1"}
		// read gives each page of each list. The text of a cursor is sealed anew each time, so the next page stands for it.
		read := func() (texts []string) {
			for _, query := range lists {
				text, next := "", ""
				for page := 0; page == 0 || next != ""; page++ {
					target := "/documents" + query
					if next != "" {
						target += map[bool]string{true: "?", false: "&"}[query == ""] + "cursor=" + url.QueryEscape(next)
					}
					a := w.in([]string{w.a, w.b}[page%2], "gus", http.MethodGet, target, "")
					var body struct {
						Next string `json:"next"`
					}
					must(t, json.Unmarshal([]byte(a.text), &body))
					if text, next = text+strings.Replace(a.text, `"`+body.Next+`"`, "NEXT", 1), body.Next; page > 5 {
						t.Fatalf("the list %s does not end: %s", query, text)
					}
				}
				texts = append(texts, text)
			}
			return texts
		}
		before := read()
		if !strings.Contains(before[0], "second plan") || strings.Count(before[0], `"title"`) != 2 || strings.Contains(before[6], `"title"`) || !strings.Contains(before[5], "second plan") {
			t.Fatalf("the lists are %q", before)
		}
		execAll(t, w.admin, `INSERT INTO documents SELECT (jsonb_populate_record(d, jsonb_build_object('id', gen_random_uuid(), 'title', CASE WHEN g % 2 = 0 THEN 'second plan' ELSE 'hush' END))).*
			FROM documents d, generate_series(1, 1100) g WHERE d.id = '`+w.hidden+`'`)
		for n := range 12 {
			var updates []*v1.RelationshipUpdate
			for i := range 1000 {
				updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{
					Resource: &v1.ObjectReference{ObjectType: "document", ObjectId: qualified("another-firm", fmt.Sprintf("row-%d-%d", n, i))}, Relation: "reader",
					Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "guest", ObjectId: w.subject("gus")}}}})
			}
			_, err := w.spice.WriteRelationships(w.ctx, &v1.WriteRelationshipsRequest{Updates: updates})
			must(t, err)
		}
		for i, after := range read() {
			if after != before[i] {
				t.Errorf("the list %q was\n%s\nand is now\n%s", lists[i], before[i], after)
			}
		}
	})

	t.Run("ST-SUP-RP04-LC23-T15 In a service with members, files, the history, an upsert and a command, no operation gives a guest anything of another row or tells that it is there", func(t *testing.T) {
		w.wall(t, w.firm, "gus", w.hidden, w.hiddenNote, []string{"hush"})
		// The parked messages of a destination are for the operators, and no answer tells which destinations there are.
		for _, destination := range []string{"signs", "none"} {
			if a := w.in(w.a, "gus", http.MethodGet, "/stego/outbox/"+destination+"/parked", ""); a.status != http.StatusForbidden || a.body.Code != "denied" {
				t.Errorf("the parked messages of %s answered %d %s", destination, a.status, a.text)
			}
		}
	})
}
