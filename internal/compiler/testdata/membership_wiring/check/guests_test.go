package opencheck

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

func TestGuests(t *testing.T) {
	f := start(t)
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	f.eventually("the grant to open a tenant", func() bool { return f.open(f.b, "zoe").status == http.StatusCreated })
	openTenant := func(sub string) string {
		a := f.open(f.a, sub, "Prefer: wait=20")
		if a.status != http.StatusCreated {
			t.Fatalf("the opening of %s answered %d %s", sub, a.status, a.text)
		}
		return a.body.TenantID
	}
	firm, client := openTenant("ann"), openTenant("bob")
	in := func(base, sub, method, path, body string) answer {
		t.Helper()
		return f.send(base, sub, method, path, body, tenantOf(firm), "Prefer: wait=20")
	}
	document := func(title string) string {
		t.Helper()
		var a answer
		f.eventually("the create of "+title, func() bool {
			a = in(f.a, "ann", http.MethodPost, "/documents", fmt.Sprintf(`{"title":%q}`, title))
			return a.status == http.StatusCreated
		})
		f.eventually("ann reads "+title, func() bool {
			return in(f.b, "ann", http.MethodGet, "/documents/"+a.body.ID, "").status == http.StatusOK
		})
		return a.body.ID
	}
	shown, hidden := document("plan"), document("salaries")
	share := func(id, more string) string {
		return fmt.Sprintf(`{"entity":"Document","id":%q,"as":"reader"%s}`, id, more)
	}
	invite := func(base, sub, id string) (secret string, a answer) {
		t.Helper()
		a = in(base, sub, http.MethodPost, "/stego/share-invitations", share(id, ""))
		var made struct {
			Secret string `json:"secret"`
		}
		if a.status == http.StatusCreated {
			must(t, json.Unmarshal([]byte(a.text), &made))
		}
		return made.Secret, a
	}
	accept := func(base, sub, secret string) answer {
		t.Helper()
		return f.send(base, sub, http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, secret), "Prefer: wait=20")
	}

	t.Run("ST-SUP-RC27-OC39-T04 A person of another tenant accepts one row, reads it and nothing else on any route, and the end takes it away, with the relay and a real SpiceDB", func(t *testing.T) {
		secret, a := invite(f.a, "ann", shown)
		if a.status != http.StatusCreated || !strings.HasPrefix(secret, "stgs_") {
			t.Fatalf("the invitation answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "bob", http.MethodGet, "/documents/"+shown, ""); a.status != http.StatusForbidden {
			t.Errorf("before the acceptance bob reads the row: %d %s", a.status, a.text)
		}
		if a := accept(f.b, "bob", secret); a.status != http.StatusOK || a.body.TenantID != firm || !strings.Contains(a.text, shown) {
			t.Fatalf("the acceptance answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			if a := in(base, "bob", http.MethodGet, "/documents/"+shown, ""); a.status != http.StatusOK || !strings.Contains(a.text, "plan") {
				t.Errorf("the guest reads the row: %d %s", a.status, a.text)
			}
			if a := in(base, "bob", http.MethodGet, "/documents", ""); len(a.body.Items) != 1 || strings.Contains(a.text, "salaries") {
				t.Errorf("the guest lists %d %s", a.status, a.text)
			}
			for _, r := range []struct{ method, path, body string }{
				{http.MethodGet, "/documents/" + hidden, ""}, {http.MethodGet, "/documents/" + hidden + "/card", ""}, {http.MethodPost, "/documents", `{"title":"x"}`},
				{http.MethodPut, "/documents/" + shown, `{"title":"x"}`}, {http.MethodDelete, "/documents/" + shown, ""},
				{http.MethodPost, "/documents/" + shown + "/viewers", fmt.Sprintf(`{"user_id":%q}`, f.subject("eve"))},
				{http.MethodGet, "/stego/shares", ""}, {http.MethodGet, "/stego/shares?entity=Document&id=" + shown, ""},
				{http.MethodPost, "/stego/share-invitations", share(shown, "")}, {http.MethodPost, "/stego/shares/end", share(shown, fmt.Sprintf(`,"account":%q`, f.subject("bob")))},
			} {
				if a := in(base, "bob", r.method, r.path, r.body); a.status < 400 || a.status >= 500 {
					t.Errorf("the guest has %s %s: %d %s", r.method, r.path, a.status, a.text)
				}
			}
			// The share is of this tenant only, and the tenant of the guest stays their own.
			if a := f.send(base, "bob", http.MethodGet, "/documents/"+shown, "", tenantOf(client)); a.status != http.StatusNotFound {
				t.Errorf("in the other tenant the row answered %d %s", a.status, a.text)
			}
			if a := f.send(base, "bob", http.MethodGet, "/stego/my-shares", ""); len(a.body.Items) != 1 || !strings.Contains(a.text, firm) || strings.Contains(a.text, "plan") {
				t.Errorf("the own shares are %d %s", a.status, a.text)
			}
			if a := f.send(base, "bob", http.MethodGet, "/stego/my-tenants", ""); strings.Contains(a.text, firm) {
				t.Errorf("the tenants of the guest hold the one of the share: %s", a.text)
			}
		}
		if a := in(f.b, "ann", http.MethodGet, "/stego/shares?entity=Document&id="+shown, ""); len(a.body.Items) != 1 || !strings.Contains(a.text, `"guest":true`) || strings.Contains(a.text, "stgs_") {
			t.Errorf("the shares of the row are %d %s", a.status, a.text)
		}
		if a := in(f.a, "ann", http.MethodPost, "/stego/shares/end", share(shown, fmt.Sprintf(`,"account":%q`, f.subject("bob")))); a.status != http.StatusOK {
			t.Fatalf("the end answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			f.eventually("the refusal of the guest", func() bool {
				return in(base, "bob", http.MethodGet, "/documents/"+shown, "").status == http.StatusForbidden
			})
		}
		if a := accept(f.a, "bob", secret); a.status != http.StatusNotFound || a.body.Code != "invitation.not_valid" {
			t.Errorf("the used secret answered %d %s", a.status, a.text)
		}
	})

	t.Run("ST-SUP-RC27-OC40-T02 A delete of the row ends its shares and its open invitations, a caller guesses 10 secrets in a minute, and no row holds a secret", func(t *testing.T) {
		secret, _ := invite(f.a, "ann", hidden)
		open, _ := invite(f.a, "ann", hidden)
		if a := accept(f.a, "cid", secret); a.status != http.StatusOK {
			t.Fatalf("the acceptance answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "ann", http.MethodDelete, "/documents/"+hidden, ""); a.status >= 300 {
			t.Fatalf("the delete answered %d %s", a.status, a.text)
		}
		var left, secrets int
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM stego_shares WHERE row_id = $1) + (SELECT count(*) FROM stego_share_invitations WHERE row_id = $1 AND digest IS NOT NULL)", hidden).Scan(&left))
		if a := accept(f.a, "dan", open); a.status != http.StatusNotFound || left != 0 {
			t.Errorf("after the delete %d shares and invitations stay, and the open one answered %d %s", left, a.status, a.text)
		}
		limited := 0
		for range 12 {
			if a := accept(f.b, "eve", open); a.status == http.StatusTooManyRequests && a.body.Code == "rate.caller_limited" {
				limited++
			}
		}
		if limited != 2 {
			t.Errorf("%d of 12 guesses were limited, want 2", limited)
		}
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM audit_event WHERE audit_event::text LIKE '%stgs%') + (SELECT count(*) FROM idempotency_keys WHERE idempotency_keys::text LIKE '%stgs%') + (SELECT count(*) FROM stego_share_invitations i WHERE i::text LIKE '%stgs%')").Scan(&secrets))
		if secrets != 0 {
			t.Errorf("%d rows hold a secret", secrets)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T08 A guest gets nothing of another row by any operation of the document, also after one of two shares ended and with a wildcard of the members, and writes under their own row", func(t *testing.T) {
		note := func(base, sub, under, text string) answer {
			t.Helper()
			return in(base, sub, http.MethodPost, "/documents/"+under+"/notes", fmt.Sprintf(`{"text":%q}`, text))
		}
		first, second, closed := document("first"), document("second"), document("hush-row")
		secretNote := note(f.a, "ann", closed, "hush-note")
		annsNote := note(f.a, "ann", first, "by ann")
		if secretNote.status != http.StatusCreated || annsNote.status != http.StatusCreated {
			t.Fatalf("the notes of ann answered %d %s and %d %s", secretNote.status, secretNote.text, annsNote.status, annsNote.text)
		}
		give := func(sub, id, as string) {
			t.Helper()
			body := strings.Replace(share(id, ""), `"as":"reader"`, fmt.Sprintf(`"as":%q`, as), 1)
			a := in(f.a, "ann", http.MethodPost, "/stego/share-invitations", body)
			var made struct {
				Secret string `json:"secret"`
			}
			must(t, json.Unmarshal([]byte(a.text), &made))
			if a := accept(f.a, sub, made.Secret); a.status != http.StatusOK {
				t.Fatalf("%s accepts: %d %s", sub, a.status, a.text)
			}
		}
		give("gus", first, "partner")
		give("gil", first, "partner")
		give("gil", second, "reader")
		// Each member of the tenant may now view the closed row, by the wildcard of their type.
		_, err := f.spice.WriteRelationships(f.ctx, &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
			Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "document", ObjectId: f.resource("document", closed)}, Relation: "viewer",
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: "*"}}}}}})
		must(t, err)

		// A partner writes under the row, changes their own note and not that of another person.
		own := note(f.b, "gus", first, "by gus")
		if own.status != http.StatusCreated {
			t.Fatalf("the note of the guest answered %d %s", own.status, own.text)
		}
		f.eventually("the guest changes their note", func() bool {
			return in(f.a, "gus", http.MethodPut, "/documents/"+first+"/notes/"+own.body.ID, `{"text":"again"}`).status == http.StatusOK
		})
		if a := in(f.a, "gus", http.MethodPut, "/documents/"+first+"/notes/"+annsNote.body.ID, `{"text":"mine"}`); a.status != http.StatusNotFound {
			t.Errorf("the guest changes the note of ann: %d %s", a.status, a.text)
		}
		if a := in(f.a, "ann", http.MethodPost, "/stego/shares/end", strings.Replace(share(first, fmt.Sprintf(`,"account":%q`, f.subject("gil"))), "reader", "partner", 1)); a.status != http.StatusOK {
			t.Fatalf("the end of one share answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			f.eventually("the end of the first share", func() bool {
				return in(base, "gil", http.MethodGet, "/documents/"+first, "").status == http.StatusNotFound
			})
			if a := in(base, "gil", http.MethodGet, "/documents/"+second, ""); a.status != http.StatusOK {
				t.Errorf("the second share answered %d %s", a.status, a.text)
			}
		}
		f.wall(t, firm, "gus", closed, secretNote.body.ID, []string{"hush", "second"})
		f.wall(t, firm, "gil", closed, secretNote.body.ID, []string{"hush", `"first"`, "by ann", "again"})
		f.wall(t, firm, "gil", first, annsNote.body.ID, []string{"hush", `"first"`, "by ann", "again"})
	})
}

// resource gives the ID of the row id of the type at the provider, from a tuple that is there.
func (f *fixture) resource(resourceType, id string) string {
	f.t.Helper()
	for _, tuple := range f.related(resourceType) {
		if name, _, _ := strings.Cut(tuple, "#"); strings.HasSuffix(name, "/"+id) || strings.HasSuffix(name, "/"+base64.RawURLEncoding.EncodeToString([]byte(id))) {
			return name
		}
	}
	f.t.Fatalf("no tuple of %s %s", resourceType, id)
	return ""
}

// related gives each tuple of the type, as id#relation@type:subject.
func (f *fixture) related(resourceType string) (out []string) {
	f.t.Helper()
	stream, err := f.spice.ReadRelationships(f.ctx, &v1.ReadRelationshipsRequest{Consistency: &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: resourceType}})
	must(f.t, err)
	for {
		r, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			slices.Sort(out)
			return out
		}
		must(f.t, err)
		out = append(out, r.Relationship.Resource.ObjectId+"#"+r.Relationship.Relation+"@"+r.Relationship.Subject.Object.ObjectType+":"+r.Relationship.Subject.Object.ObjectId)
	}
}

// unrelated are the tables that change with no act of a guest, or that say that a guest was refused: the audit of each
// refusal and its copies, the leases, the running releases and what the relay did.
var unrelated = []string{"public.audit_", "stego_audit_sink.", "public.leases", "stego_outbox.destinations", "stego_schema."}

// state gives a digest of each other table, and each tuple, that an act of a guest could change: also the messages, the
// stored answers, the files and who viewed a row.
func (f *fixture) state() map[string]string {
	f.t.Helper()
	rows, err := f.admin.Query("SELECT schemaname, tablename FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')")
	must(f.t, err)
	out := map[string]string{"tuples": strings.Join(f.related("document"), ";") + strings.Join(f.related("note"), ";") + strings.Join(f.tuples(), ";")}
	for rows.Next() {
		var schema, table, digest string
		must(f.t, rows.Scan(&schema, &table))
		name := schema + "." + table
		if slices.ContainsFunc(unrelated, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
			continue
		}
		where := ""
		if name == "stego_outbox.messages" {
			where = " WHERE destination <> 'audit-sink'"
		}
		must(f.t, f.admin.QueryRow("SELECT md5(coalesce(string_agg(t::text, ';' ORDER BY t::text), '')) || ' of ' || count(*) FROM "+quote(schema)+"."+quote(table)+" AS t"+where).Scan(&digest))
		out[name] = digest
	}
	must(f.t, rows.Err())
	return out
}

// settled gives the state once it stays the same for half a second: the relay, the workers and the copies of the audit run
// on after an answer.
func (f *fixture) settled() (state map[string]string) {
	f.t.Helper()
	state = f.state()
	f.eventually("a state that stays", func() bool {
		before := state
		time.Sleep(500 * time.Millisecond)
		state = f.state()
		return maps.Equal(before, state)
	})
	return state
}

// timestamp is the time of a problem answer, which is the one part of it that changes from call to call.
var timestamp = regexp.MustCompile(`"timestamp":"[^"]*"`)

// place is a row and a note under it that a request names.
type place struct{ row, note string }

// wall sends each operation of the document that selects a tenant as sub, with the row and the note, which sub has no
// share of, in each place of its path, its query and its body. It expects each to be refused, or to be a list with
// nothing of them, no word of hidden in an answer, and no change. The same operation with a row and a note that are not there
// has the same answer, so none tells that the row is there.
func (f *fixture) wall(t *testing.T, tenant, sub, row, note string, hidden []string) {
	t.Helper()
	data, err := os.ReadFile("../internal/api/openapi.json")
	must(t, err)
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	must(t, json.Unmarshal(data, &doc))
	shut, absent := place{row, note}, place{"0190a0a0-0000-7000-8000-00000000dead", "0190a0a0-0000-7000-8000-00000000beef"}
	before, sent := f.settled(), 0
	for path, item := range doc.Paths {
		for method, raw := range item {
			var op operation
			if json.Unmarshal(raw, &op) != nil || !slices.ContainsFunc(op.Parameters, func(p parameter) bool { return p.Name == "Stego-Tenant" }) {
				continue
			}
			method = strings.ToUpper(method)
			for _, base := range []string{f.a, f.b} {
				var texts [2]string
				for i, at := range []place{shut, absent} {
					target, body, media := f.request(data, path, op, at, sub)
					a := f.send(base, sub, method, target, body, tenantOf(tenant), "Content-Type: "+media)
					sent++
					listed := method == http.MethodGet && a.status == http.StatusOK && !strings.Contains(target, at.row)
					if !listed && a.status != http.StatusNotFound {
						t.Errorf("%s has %s %s with %s: %d %s", sub, method, target, body, a.status, a.text)
					}
					for _, word := range hidden {
						if strings.Contains(a.text, word) {
							t.Errorf("the answer of %s %s holds %q: %s", method, target, word, a.text)
						}
					}
					var names []string
					for name := range a.header {
						names = append(names, name)
					}
					slices.Sort(names)
					texts[i] = strings.NewReplacer(at.row, "ROW", at.note, "NOTE").Replace(fmt.Sprintf("%d %s %s %q", a.status, a.header.Get("Content-Type"), timestamp.ReplaceAllString(a.text, ""), names))
				}
				if texts[0] != texts[1] {
					t.Errorf("%s %s tells %s that a row is there:\n%s\n%s", method, path, sub, texts[0], texts[1])
				}
			}
		}
	}
	if sent < 60 {
		t.Errorf("the wall sent %d requests, want each operation of the document", sent)
	}
	after := f.settled()
	for name := range after {
		if after[name] != before[name] {
			t.Errorf("an act of %s changed %s: %s, and now %s", sub, name, before[name], after[name])
		}
	}
}

type parameter struct {
	Name string `json:"name"`
}

// operation is what the wall reads of one operation of the document.
type operation struct {
	Parameters []parameter `json:"parameters"`
	Body       struct {
		Content map[string]struct {
			Schema map[string]any `json:"schema"`
		} `json:"content"`
	} `json:"requestBody"`
}

// request gives the path, the body and its media type of a good request of op that names the row and the note of at.
func (f *fixture) request(document []byte, path string, op operation, at place, sub string) (target, body, media string) {
	f.t.Helper()
	target = strings.TrimPrefix(path, "/api/notes/v1")
	if target == path {
		target = "/../../.." + path
	}
	// The place after notes in a path is the note, and each other one the row.
	parts := strings.Split(target, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") {
			if parts[i] = at.row; parts[i-1] == "notes" {
				parts[i] = at.note
			}
		}
	}
	if target = strings.Join(parts, "/"); strings.HasSuffix(target, "/stego/shares") {
		target += "?entity=Document&id=" + at.row
	}
	media = "application/json"
	for name, content := range op.Body.Content {
		if name != "application/json" {
			return target, "the bytes of a file", "application/octet-stream"
		}
		value, err := json.Marshal(f.sample(document, content.Schema, at.row, sub))
		must(f.t, err)
		body = string(value)
	}
	return target, body, media
}

// sample gives a good value of a schema of the document, with row as each ID, and the account of sub as each person.
func (f *fixture) sample(document []byte, schema map[string]any, row, sub string) any {
	if name, ok := schema["$ref"].(string); ok {
		var doc struct {
			Components struct {
				Schemas map[string]map[string]any `json:"schemas"`
			} `json:"components"`
		}
		must(f.t, json.Unmarshal(document, &doc))
		return f.sample(document, doc.Components.Schemas[name[strings.LastIndex(name, "/")+1:]], row, sub)
	}
	if values, ok := schema["enum"].([]any); ok {
		return values[0]
	}
	if properties, ok := schema["properties"].(map[string]any); ok {
		out := map[string]any{}
		for name, property := range properties {
			if of, ok := property.(map[string]any); ok && of["readOnly"] != true {
				switch out[name] = f.sample(document, of, row, sub); name {
				case "account", "user_id":
					out[name] = f.subject(sub)
				case "document_id":
					out[name] = row
				}
			}
		}
		return out
	}
	switch {
	case schema["format"] == "uuid":
		return row
	case schema["type"] == "integer":
		return 1
	case schema["type"] == "boolean":
		return true
	case schema["type"] == "array":
		items, _ := schema["items"].(map[string]any)
		return []any{f.sample(document, items, row, sub)}
	}
	return "x"
}
