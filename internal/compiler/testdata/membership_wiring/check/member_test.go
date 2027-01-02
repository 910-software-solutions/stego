package opencheck

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// The people of the check: ann and bob share a tenant, eve has one of their own, and op is the operator.

// memberTuples gives the subjects of the relation admin in the tenant id, and the persons of the list of members.
func (f *fixture) memberTuples(id string) (tuples, members []string) {
	f.t.Helper()
	for _, tuple := range f.tuples() {
		resource, rest, _ := strings.Cut(tuple, "#")
		if subject, ok := strings.CutPrefix(rest, "admin@"); ok && strings.HasPrefix(resource, base64.RawURLEncoding.EncodeToString([]byte(id))+"/") {
			tuples = append(tuples, subject)
		}
	}
	rows, err := f.admin.Query("SELECT person FROM stego.stego_members WHERE tenant_id = $1", id)
	must(f.t, err)
	defer rows.Close()
	for rows.Next() {
		var person string
		must(f.t, rows.Scan(&person))
		members = append(members, strings.TrimPrefix(person, "user:"))
	}
	must(f.t, rows.Err())
	slices.Sort(tuples)
	slices.Sort(members)
	return tuples, members
}

// subjects gives the sorted subject IDs of people.
func (f *fixture) subjects(people ...string) (out []string) {
	for _, sub := range people {
		out = append(out, f.subject(sub))
	}
	slices.Sort(out)
	return out
}

// setAdmins changes the administrators of the tenant id as sub.
func (f *fixture) setAdmins(base, sub, id string, people ...string) answer {
	f.t.Helper()
	var admins []string
	for _, p := range people {
		admins = append(admins, fmt.Sprintf(`{"subject":%q}`, p))
	}
	return f.send(base, sub, http.MethodPost, "/stego/tenants/"+id+"/admins", `{"admins":[`+strings.Join(admins, ",")+`]}`)
}

func TestMembers(t *testing.T) {
	f := start(t)
	f.settle(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	f.settle(v1.RelationshipUpdate_OPERATION_TOUCH, "operator", f.subject("op"))
	if a := f.open(f.b, "zoe"); a.status != http.StatusCreated {
		t.Fatalf("the opening of zoe answered %d %s", a.status, a.text)
	}
	tenantID := func(sub string) string {
		t.Helper()
		a := f.open(f.a, sub, "Prefer: wait=20")
		if a.status != http.StatusCreated || len(a.body.TenantID) != 36 || strings.Contains(a.body.TenantID, sub) {
			t.Fatalf("the opening of %s answered %d %s, want 201 with a random tenant ID", sub, a.status, a.text)
		}
		return a.body.TenantID
	}
	shop, eves := tenantID("ann"), tenantID("eve")
	f.eventually("the operator adds bob", func() bool { return f.setAdmins(f.b, "op", shop, "ann", "bob").status == http.StatusOK })
	f.eventually("the grant of bob", func() bool {
		tuples, _ := f.memberTuples(shop)
		return slices.Equal(tuples, f.subjects("ann", "bob"))
	})

	shared := t.Run("ST-SUP-RC27-OC20-T02 Two people work in one tenant, and no crossed tenant ID or row ID gives anyone anything on any route", func(t *testing.T) {
		own := tenantID("bob")
		mine := func(sub string) (ids []string) {
			for _, item := range f.send(f.b, sub, http.MethodGet, "/stego/my-tenants", "").body.Items {
				ids = append(ids, strings.TrimSuffix(strings.TrimPrefix(string(item), `{"tenant_id":"`), `"}`))
			}
			return ids
		}
		both := []string{shop, own}
		slices.Sort(both)
		if a, b := mine("ann"), mine("bob"); !slices.Equal(a, []string{shop}) || !slices.Equal(b, both) {
			t.Fatalf("ann has the tenants %v and bob %v, want %s and %v", a, b, shop, both)
		}
		create := func(sub, id, title string) string {
			var a answer
			// A decision of the create can be behind the grant of the tenant for some seconds.
			f.eventually("the create of "+title, func() bool {
				a = f.send(f.a, sub, http.MethodPost, "/documents", fmt.Sprintf(`{"title":%q}`, title), tenantOf(id))
				return a.status == http.StatusCreated
			})
			return a.body.ID
		}
		anns, bobs, evil := create("ann", shop, "plan"), create("bob", shop, "budget"), create("eve", eves, "secret")
		private := create("bob", own, "private")
		// The relay lands the owner of the new document before ann may share it.
		f.eventually("ann shares a document with bob", func() bool {
			return f.send(f.b, "ann", http.MethodPost, "/documents/"+anns+"/viewers", fmt.Sprintf(`{"user_id":%q}`, f.subject("bob")), tenantOf(shop)).status < 300
		})
		for _, path := range []string{"/documents/" + anns, "/documents/" + anns + "/card"} {
			f.eventually("bob reads "+path, func() bool {
				a := f.send(f.b, "bob", http.MethodGet, path, "", tenantOf(shop))
				return a.status == http.StatusOK && strings.Contains(a.text, "plan")
			})
		}
		if a := f.send(f.b, "bob", http.MethodGet, "/documents", "", tenantOf(shop)); len(a.body.Items) != 2 {
			t.Errorf("bob lists %s, want the two documents of the tenant that they may see", a.text)
		}
		if a := f.send(f.b, "bob", http.MethodGet, "/documents", "", tenantOf(own)); len(a.body.Items) != 1 || !strings.Contains(a.text, "private") {
			t.Errorf("bob lists %s in their own tenant, want the one document of it", a.text)
		}

		// Each tenant route, with a row of ann.
		routes := func(id string) []struct{ method, path, body string } {
			return []struct{ method, path, body string }{
				{http.MethodGet, "/documents", ""}, {http.MethodPost, "/documents", `{"title":"x"}`},
				{http.MethodGet, "/documents/" + id, ""}, {http.MethodPut, "/documents/" + id, `{"title":"x"}`}, {http.MethodDelete, "/documents/" + id, ""},
				{http.MethodPost, "/documents/" + id + "/viewers", fmt.Sprintf(`{"user_id":%q}`, f.subject("eve"))},
				{http.MethodPost, "/documents/" + id + "/unshare", fmt.Sprintf(`{"user_id":%q}`, f.subject("bob"))},
				{http.MethodGet, "/documents/" + id + "/card", ""},
				{http.MethodGet, "/../../../authz/revocations/0b8a9f1e-3c55-4c1e-9d55-6c3a0f6f7a10", ""},
			}
		}
		rows := func() (n int) {
			must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM stego.audit_event) + (SELECT count(*) FROM stego.idempotency_keys)").Scan(&n))
			return n
		}
		before, first := rows(), ""
		for _, r := range routes(anns) {
			for _, base := range []string{f.a, f.b} {
				// eve belongs to no tenant of ann, ann to none of eve, and neither to one that does not exist.
				for _, c := range []struct{ sub, tenant string }{{"eve", shop}, {"ann", eves}, {"ann", own}, {"eve", "00000000-0000-4000-8000-000000000000"}, {"nobody", shop}, {"ann", strings.ToUpper(shop)}} {
					a := f.send(base, c.sub, r.method, r.path, r.body, tenantOf(c.tenant))
					if first == "" {
						first = a.text
					}
					if a.status != http.StatusForbidden || a.body.Code != "tenant.not_provisioned" || a.text != first || a.header.Get("Vary") != "Stego-Tenant" {
						t.Errorf("%s %s of %s in the tenant %s answered %d %s, want the one 403", r.method, r.path, c.sub, c.tenant, a.status, a.text)
					}
				}
				if a := f.send(base, "ann", r.method, r.path, r.body); a.status != http.StatusBadRequest || a.body.Code != "tenant.required" || !strings.Contains(a.text, "Stego-Tenant") {
					t.Errorf("%s %s with no tenant answered %d %s, want 400 tenant.required", r.method, r.path, a.status, a.text)
				}
			}
		}
		// The tenant check refuses before a decision, a key and an audit row.
		if after := rows(); after != before {
			t.Errorf("the refused requests left %d audit rows and keys", after-before)
		}
		for _, r := range routes(anns) {
			if !strings.Contains(r.path, anns) {
				continue
			}
			// The row of another tenant is not there, also for bob, who may read it in the other tenant.
			for _, c := range []struct{ sub, tenant string }{{"eve", eves}, {"bob", own}} {
				if a := f.send(f.a, c.sub, r.method, r.path, r.body, tenantOf(c.tenant)); a.status != http.StatusNotFound || strings.Contains(a.text, "plan") {
					t.Errorf("%s %s of %s in their own tenant answered %d %s, want 404", r.method, r.path, c.sub, a.status, a.text)
				}
			}
		}
		for sub, id := range map[string]string{"ann": evil, "bob": evil} {
			if a := f.send(f.a, sub, http.MethodGet, "/documents/"+id, "", tenantOf(shop)); a.status != http.StatusNotFound {
				t.Errorf("%s reads the document of eve: %d %s", sub, a.status, a.text)
			}
		}
		if a := f.send(f.a, "ann", http.MethodPost, "/documents", `{"title":"x","tenant_id":"`+eves+`"}`, tenantOf(shop)); a.status != http.StatusBadRequest {
			t.Errorf("a create that names a tenant in its body answered %d %s, want 400", a.status, a.text)
		}
		// The administrators of a tenant are not operators, with or without the header.
		for _, r := range []struct{ method, path, body string }{{http.MethodPost, "/stego/tenants/" + shop + "/admins", `{"admins":[{"subject":"eve"}]}`},
			{http.MethodPost, "/stego/tenants/" + shop + "/retire", ""}, {http.MethodGet, "/stego/tenants", ""}, {http.MethodPost, "/stego/tenants", `{"tenant_id":"x","admins":[{"subject":"ann"}]}`}} {
			for _, headers := range [][]string{nil, {tenantOf(shop)}} {
				if a := f.send(f.a, "ann", r.method, r.path, r.body, headers...); a.status != http.StatusNotFound {
					t.Errorf("%s %s of ann answered %d %s, want 404", r.method, r.path, a.status, a.text)
				}
			}
		}
		for sub, c := range map[string][2]string{"ann": {shop, anns}, "bob": {own, private}, "eve": {eves, evil}} {
			if a := f.send(f.b, sub, http.MethodGet, "/documents/"+c[1], "", tenantOf(c[0])); a.status != http.StatusOK {
				t.Errorf("%s reads their document: %d %s", sub, a.status, a.text)
			}
		}
		if a := f.send(f.b, "bob", http.MethodGet, "/documents/"+bobs, "", tenantOf(shop)); a.status != http.StatusOK {
			t.Errorf("bob reads their document in the shared tenant: %d %s", a.status, a.text)
		}
	})
	if !shared {
		return
	}

	t.Run("ST-SUP-RC27-OC34-T05 A person adds a sign-in and takes the first one off on two replicas of a generated service, and a fill gets the same person", func(t *testing.T) {
		fay := tenantID("fay")
		person := f.subject("fay")
		var made answer
		f.eventually("the create of fay", func() bool {
			made = f.send(f.a, "fay", http.MethodPost, "/documents", `{"title":"garden"}`, tenantOf(fay))
			return made.status == http.StatusCreated
		})
		// card gives the answer of a fill, which holds the caller that the fill sees.
		card := func(base, sub string) answer {
			return f.send(base, sub, http.MethodGet, "/documents/"+made.body.ID+"/card", "", tenantOf(fay))
		}
		f.eventually("the card of fay", func() bool { return card(f.a, "fay").status == http.StatusOK })
		if a := card(f.b, "fay-new"); a.status != http.StatusForbidden {
			t.Fatalf("a sign-in with no account reads the card: %d %s", a.status, a.text)
		}
		if a := f.send(f.a, "fay", http.MethodPost, "/stego/my-account/sign-ins", `{"token":"`+f.token("fay-new")+`"}`); a.status != http.StatusCreated {
			t.Fatalf("the addition answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			for _, sub := range []string{"fay", "fay-new"} {
				if a := card(base, sub); a.status != http.StatusOK || !strings.Contains(a.text, `"caller":"user:`+person+`"`) {
					t.Errorf("the fill gets for %s %d %s, want the caller user:%s", sub, a.status, a.text, person)
				}
			}
		}
		own := f.send(f.b, "fay-new", http.MethodGet, "/stego/my-account", "")
		var held struct {
			SignIns []struct {
				ID      string `json:"id"`
				ThisOne bool   `json:"this_one"`
			} `json:"sign_ins"`
		}
		must(t, json.Unmarshal([]byte(own.text), &held))
		if own.status != http.StatusOK || len(held.SignIns) != 2 || held.SignIns[0].ThisOne || !held.SignIns[1].ThisOne {
			t.Fatalf("the account answered %d %s", own.status, own.text)
		}
		first := "/stego/my-account/sign-ins/" + held.SignIns[0].ID + "/detach"
		if a := f.send(f.a, "bob", http.MethodPost, first, ""); a.status != http.StatusNotFound {
			t.Errorf("another person ends a sign-in: %d %s", a.status, a.text)
		}
		if a := f.send(f.b, "fay-new", http.MethodPost, first, ""); a.status != http.StatusOK {
			t.Fatalf("the end of the first sign-in answered %d %s", a.status, a.text)
		}
		ended := time.Now()
		for _, base := range []string{f.b, f.a} {
			f.eventually("the refusal of the sign-in that was taken off", func() bool { return card(base, "fay").status == http.StatusForbidden })
		}
		if d := time.Since(ended); d > 7*time.Second {
			t.Errorf("a replica admitted the sign-in for %s, want at most the 5 s of the cache", d)
		}
		if a := card(f.a, "fay-new"); a.status != http.StatusOK || !strings.Contains(a.text, person) {
			t.Errorf("the sign-in that stays gets %d %s", a.status, a.text)
		}
	})

	t.Run("ST-SUP-RC27-OC21-T06 The administrators are exactly those of the last call, with the relay and a real SpiceDB, while who stays is never refused", func(t *testing.T) {
		list := func(base, sub string) int {
			return f.send(base, sub, http.MethodGet, "/documents", "", tenantOf(shop)).status
		}
		settled := func(what string, people []string) {
			t.Helper()
			f.eventually(what, func() bool {
				tuples, members := f.memberTuples(shop)
				if !slices.Equal(members, people) {
					t.Fatalf("the members are %v, want %v", members, people)
				}
				return slices.Equal(tuples, people)
			})
		}
		// The second call comes at once after the first, whose grant of cid and delete of ann can still be in the outbox.
		if a := f.setAdmins(f.a, "op", shop, "bob", "cid"); a.status != http.StatusOK {
			t.Fatalf("the first change answered %d %s", a.status, a.text)
		}
		if a := f.setAdmins(f.b, "op", shop, "bob", "dan"); a.status != http.StatusOK {
			t.Fatalf("the second change answered %d %s", a.status, a.text)
		}
		if a := list(f.b, "bob"); a != http.StatusOK {
			t.Errorf("bob, who stays, got %d", a)
		}
		settled("the persons of the second change", f.subjects("bob", "dan"))
		removed := time.Now()
		for _, base := range []string{f.a, f.b} {
			f.eventually("the refusal of ann, who is taken out", func() bool { return list(base, "ann") == http.StatusForbidden })
		}
		if d := time.Since(removed); d > 7*time.Second {
			t.Errorf("a replica admitted ann for %s after the change, want at most the 5 s of the cache", d)
		}
		// Changes at one time on both replicas, each of which keeps bob.
		var wait sync.WaitGroup
		answers := make([]answer, 8)
		for i := range answers {
			wait.Go(func() {
				answers[i] = f.setAdmins([]string{f.a, f.b}[i%2], "op", shop, "bob", fmt.Sprintf("p%d", i))
			})
		}
		wait.Wait()
		for i, a := range answers {
			if a.status != http.StatusOK && a.status != http.StatusServiceUnavailable {
				t.Errorf("the change %d answered %d %s", i, a.status, a.text)
			}
		}
		_, members := f.memberTuples(shop)
		if len(members) != 2 || !slices.Contains(members, f.subject("bob")) {
			t.Fatalf("after the changes at one time the members are %v, want bob and the person of one change", members)
		}
		settled("the persons of the last change", members)
		time.Sleep(2 * time.Second)
		settled("the same persons after the relay had time to land each tuple", members)
		if a := list(f.a, "bob"); a != http.StatusOK {
			t.Errorf("bob, who stays, got %d", a)
		}
		// A retired tenant has no member, and its ID opens nothing.
		if a := f.send(f.a, "op", http.MethodPost, "/stego/tenants/"+shop+"/retire", ""); a.status != http.StatusOK {
			t.Fatalf("the retire answered %d %s", a.status, a.text)
		}
		if _, members := f.memberTuples(shop); len(members) != 0 {
			t.Errorf("the retired tenant has the members %v", members)
		}
		f.eventually("the refusal in the retired tenant on the other replica", func() bool { return list(f.b, "bob") == http.StatusForbidden })
		if a := f.setAdmins(f.a, "op", shop, "bob"); a.status != http.StatusConflict || a.body.Code != "tenant.not_provisioned" {
			t.Errorf("a change of a retired tenant answered %d %s, want 409", a.status, a.text)
		}
	})
}
