package opencheck

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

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

// state gives a text of each row and each tuple that an act of a guest could change.
func (f *fixture) state() string {
	f.t.Helper()
	var text string
	must(f.t, f.admin.QueryRow(`SELECT (SELECT coalesce(string_agg(d::text, ';' ORDER BY d::text), '') FROM documents d) || (SELECT coalesce(string_agg(n::text, ';' ORDER BY n::text), '') FROM notes n)
		|| (SELECT coalesce(string_agg(m::text, ';' ORDER BY m::text), '') FROM stego_members m) || (SELECT coalesce(string_agg(s::text, ';' ORDER BY s::text), '') FROM stego_shares s)
		|| (SELECT coalesce(string_agg(i::text, ';' ORDER BY i::text), '') FROM stego_share_invitations i)`).Scan(&text))
	return text + strings.Join(f.related("document"), ";") + strings.Join(f.related("note"), ";") + strings.Join(f.tuples(), ";")
}

// wall sends each operation of the document that selects a tenant as sub, with the row and the note, which sub has no
// share of, in each place of its path, its query and its body. It expects each to be refused, or to be a list with
// nothing of them, no word of hidden in an answer, and no change.
func (f *fixture) wall(t *testing.T, tenant, sub, row, note string, hidden []string) {
	t.Helper()
	data, err := os.ReadFile("../internal/api/openapi.json")
	must(t, err)
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	must(t, json.Unmarshal(data, &doc))
	before, sent := f.state(), 0
	for path, item := range doc.Paths {
		for method, raw := range item {
			var op struct {
				Parameters []struct {
					Name string `json:"name"`
				} `json:"parameters"`
				Body struct {
					Content map[string]struct {
						Schema map[string]any `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			}
			if json.Unmarshal(raw, &op) != nil || !slices.ContainsFunc(op.Parameters, func(p struct {
				Name string `json:"name"`
			}) bool {
				return p.Name == "Stego-Tenant"
			}) {
				continue
			}
			target := strings.TrimPrefix(path, "/api/notes/v1")
			if target == path {
				target = "/../../.." + path
			}
			// The last place of a path of a note is the note, and each other one the row.
			parts := strings.Split(target, "/")
			for i, part := range parts {
				if strings.HasPrefix(part, "{") {
					if parts[i] = row; parts[i-1] == "notes" {
						parts[i] = note
					}
				}
			}
			target = strings.Join(parts, "/")
			if strings.HasSuffix(target, "/stego/shares") {
				target += "?entity=Document&id=" + row
			}
			body := ""
			for _, content := range op.Body.Content {
				value, err := json.Marshal(f.sample(data, content.Schema, row, sub))
				must(t, err)
				body = string(value)
			}
			method = strings.ToUpper(method)
			for _, base := range []string{f.a, f.b} {
				a := f.send(base, sub, method, target, body, tenantOf(tenant))
				sent++
				listed := method == http.MethodGet && a.status == http.StatusOK && !strings.Contains(target, row)
				if !listed && a.status != http.StatusNotFound {
					t.Errorf("%s has %s %s with %s: %d %s", sub, method, target, body, a.status, a.text)
				}
				for _, word := range hidden {
					if strings.Contains(a.text, word) {
						t.Errorf("the answer of %s %s holds %q: %s", method, target, word, a.text)
					}
				}
			}
		}
	}
	if sent < 30 {
		t.Errorf("the wall sent %d requests, want each operation of the document", sent)
	}
	if after := f.state(); after != before {
		t.Errorf("an act of %s changed something:\n%s\n%s", sub, before, after)
	}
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
		return []any{}
	}
	return "x"
}
