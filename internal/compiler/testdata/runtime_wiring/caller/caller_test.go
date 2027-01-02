package check

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const (
	addressOfAna = "ana@example.com"
	addressOfBen = "ben@example.com"
)

// call sends one request of c to the release at base and gives the status, the members of the answer and its text. A
// change of one order reads it first and names its version.
func (s *service) call(t *testing.T, base string, c caller, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	request, err := http.NewRequest(method, base+"/api/shop/v1"+path, strings.NewReader(body))
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set(tenant.Header, c.tenant.ID())
	request.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		request.Header.Set("Idempotency-Key", `"k-`+uuid.NewString()+`"`)
	}
	if method == http.MethodPut || method == http.MethodPatch {
		read := path
		if path == "/orders" {
			var upsert struct{ ID string }
			must(t, json.Unmarshal([]byte(body), &upsert))
			read += "/" + upsert.ID
		}
		_, row, _ := s.call(t, base, c, http.MethodGet, read, "")
		request.Header.Set("If-Match", fmt.Sprintf(`"%v"`, row["version"]))
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(t, err)
	var document map[string]any
	_ = json.Unmarshal(data, &document)
	return response.StatusCode, document, string(data)
}

// twoOwners gives ana and ben of one new tenant, whose tokens hold the address that the provider verified.
func (s *service) twoOwners(t *testing.T) (ana, ben caller) {
	t.Helper()
	tenantID := "org-w" + uuid.NewString()[:8]
	s.email = addressOfAna
	ana = s.as("ana-"+uuid.NewString()[:8], tenantID)
	s.email = addressOfBen
	ben = s.as("ben-"+uuid.NewString()[:8], tenantID)
	s.email = ""
	s.provisioned(t, tenantID)
	s.join(&ana)
	s.join(&ben)
	return ana, ben
}

// newOrder makes an order as ana through the release at base, and gives ana and ben the right to change it.
func (s *service) newOrder(t *testing.T, base string, ana, ben caller) (string, map[string]any) {
	t.Helper()
	status, row, text := s.call(t, base, ana, http.MethodPost, "/orders", `{"sku":"s-`+uuid.NewString()[:8]+`","qty":1}`)
	if status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, text)
	}
	id, _ := row["id"].(string)
	// own raises the revocation floor to the relation, so the next check of the service sees it and nothing waits.
	s.own(ana, id)
	s.own(ben, id)
	return id, row
}

// TestCaller checks the fields of a service that names its people by ID from the start.
func TestCaller(t *testing.T) {
	s := start(t)
	ana, ben := s.twoOwners(t)
	expect := func(t *testing.T, step string, row map[string]any, created, updated string) {
		t.Helper()
		if row["created_by"] != created || row["updated_by"] != updated {
			t.Errorf("%s: created_by is %v and updated_by is %v, want %s and %s", step, row["created_by"], row["updated_by"], created, updated)
		}
		id, _ := row["id"].(string)
		var actor string
		must(t, s.admin.QueryRow(`SELECT actor_id FROM stego.audit_event WHERE resource_type = 'order' AND resource_id = $1 AND outcome = 'ok' AND after IS NOT NULL ORDER BY seq DESC LIMIT 1`, id).Scan(&actor))
		if _, subject, _ := strings.Cut(actor, ":"); subject != updated {
			t.Errorf("%s: the audit has the actor %s, and the row %s", step, actor, updated)
		}
	}
	if ana.subject == ben.subject || strings.Contains(ana.subject, "@") {
		t.Fatalf("the two people are %q and %q", ana.subject, ben.subject)
	}
	id, row := s.newOrder(t, s.base, ana, ben)
	sku, _ := row["sku"].(string)

	t.Run("ST-SUP-RP10-LC70-T12 The fields of a built service hold the ID that the audit has as the actor, for a create, an update, a patch and an upsert of each person", func(t *testing.T) {
		expect(t, "create", row, ana.subject, ana.subject)
		change := func(step string, c caller, method, path, body string) {
			t.Helper()
			status, _, text := s.call(t, s.base, c, method, path, body)
			if status != http.StatusOK {
				t.Fatalf("%s: %d %s", step, status, text)
			}
			_, row, _ := s.call(t, s.base, ana, http.MethodGet, "/orders/"+id, "")
			expect(t, step, row, ana.subject, c.subject)
		}
		change("update", ben, http.MethodPut, "/orders/"+id, `{"sku":"`+sku+`","qty":2}`)
		change("patch", ana, http.MethodPatch, "/orders/"+id, `{"qty":3}`)
		change("upsert", ben, http.MethodPut, "/orders", `{"id":"`+id+`","sku":"`+sku+`","qty":4}`)
		change("patch of a later sign-in", ana, http.MethodPatch, "/orders/"+id, `{"qty":5}`)
	})
	t.Run("ST-SUP-RP10-LC70-T13 No client gives the fields a value, and no row, audit row or event of the service holds the address of a caller", func(t *testing.T) {
		for _, c := range []struct{ method, path, body string }{
			{http.MethodPost, "/orders", `{"sku":"m-` + uuid.NewString()[:8] + `","qty":1,"created_by":"mallory","updated_by":"mallory"}`},
			{http.MethodPut, "/orders/" + id, `{"sku":"` + sku + `","qty":6,"created_by":"mallory","updated_by":"mallory"}`},
			{http.MethodPatch, "/orders/" + id, `{"qty":7,"updated_by":"mallory"}`},
		} {
			if _, _, text := s.call(t, s.base, ana, c.method, c.path, c.body); strings.Contains(text, `"mallory"`) {
				t.Errorf("%s %s took the value of a client: %s", c.method, c.path, text)
			}
		}
		for table, rows := range s.textOfAllRows(t) {
			for _, text := range rows {
				if strings.Contains(text, addressOfAna) || strings.Contains(text, addressOfBen) || strings.Contains(text, "mallory") {
					t.Errorf("the table %s holds an address or the value of a client: %s", table, text)
				}
			}
		}
	})
	t.Run("ST-SUP-RP10-LC70-T14 A change of a worker names the worker, and the person who made the row stays", func(t *testing.T) {
		// The worker sync-partner-orders changes the order of this one ID at each tick, once the check grants it.
		const synced = "5b7c2f0e-3a1d-4c8e-9f60-1d2e3f4a5b6c"
		_, err := s.admin.Exec(`INSERT INTO orders (tenant_id, id, sku, qty, created_by, updated_by) VALUES ($1, $2, 'synced', 0, $3, $3)`, ana.tenant.ID(), synced, ana.subject)
		must(t, err)
		s.own(ana, synced)
		resourceID, err := authz.ResourceID(ana.tenant, synced)
		must(t, err)
		s.writeRelation(&v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
			Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "order", ObjectId: resourceID}, Relation: "syncer",
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "service_account", ObjectId: "sync-partner-orders"}}}})
		s.eventually(t, "the worker changes the order", func() bool {
			return count(t, s.admin, `SELECT coalesce(sum(qty), 0) FROM orders WHERE tenant_id = $1 AND id = $2`, ana.tenant.ID(), synced) >= 1
		})
		_, row, _ := s.call(t, s.base, ana, http.MethodGet, "/orders/"+synced, "")
		expect(t, "worker", row, ana.subject, "sync-partner-orders")
	})
	t.Run("ST-SUP-RP10-LC70-T21 A program that signs in with a token of its own is named by its account ID, for a row that it makes and for a change of the row of a person, and never by its client ID", func(t *testing.T) {
		// The token of a program has the client ID as its subject, and no address (RFC 9068 section 2.2).
		client := "reports-" + uuid.NewString()[:8]
		s.client = client
		program := s.as(client, ana.tenant.ID())
		s.client = ""
		s.join(&program)
		if _, err := uuid.Parse(program.subject); err != nil || program.subject == ana.subject {
			t.Fatalf("the account of the program is %q", program.subject)
		}
		made, row := s.newOrder(t, s.base, program, ana)
		expect(t, "create of the program", row, program.subject, program.subject)
		patch := func(step string, c caller, id, maker string) {
			t.Helper()
			if status, _, text := s.call(t, s.base, c, http.MethodPatch, "/orders/"+id, `{"qty":8}`); status != http.StatusOK {
				t.Fatalf("%s: %d %s", step, status, text)
			}
			_, row, text := s.call(t, s.base, ana, http.MethodGet, "/orders/"+id, "")
			expect(t, step, row, maker, c.subject)
			if strings.Contains(text, client) {
				t.Errorf("%s: the answer holds the client ID: %s", step, text)
			}
		}
		patch("patch of a person", ana, made, program.subject)
		s.own(program, id)
		patch("patch of the program", program, id, ana.subject)
	})
}

// TestCallerMove runs the release before, which fills created_by and updated_by by their name, and the release that
// puts created_by_id and updated_by_id beside them, on one database: one after the other, beside each other, and after
// a step back. With STEGO_WIRING_HIDDEN the new release also hides the old fields, for an app with guests.
func TestCallerMove(t *testing.T) {
	hidden := os.Getenv("STEGO_WIRING_HIDDEN") != ""
	var ana, ben caller
	var old, untouched string
	beforeNext = func(t *testing.T, s *service) {
		ana, ben = s.twoOwners(t)
		old, _ = s.newOrder(t, s.base, ana, ben)
		untouched, _ = s.newOrder(t, s.base, ana, ben)
		for _, id := range []string{old, untouched} {
			if status, _, text := s.call(t, s.base, ben, http.MethodPatch, "/orders/"+id, `{"qty":2}`); status != http.StatusOK {
				t.Fatalf("patch: %d %s", status, text)
			}
		}
		// An earlier version of STEGO wrote the verified address of the caller. The release before of this test writes the
		// ID, so the check puts the addresses there.
		_, err := s.admin.Exec(`UPDATE orders SET created_by = $1, updated_by = $2 WHERE created_by = $3 AND updated_by = $4`, addressOfAna, addressOfBen, ana.subject, ben.subject)
		must(t, err)
	}
	s := start(t)
	if s.nextRelease.err != nil {
		t.Fatalf("the migration job of the release with the new fields: %v\n%s", s.nextRelease.err, s.nextRelease.output)
	}
	before := s.base
	after, stop := s.beside(t, os.Getenv("STEGO_WIRING_NEXT_BINARY"))
	t.Cleanup(func() { stop() })
	// running is the address of each release that runs now.
	running := map[string]string{"before": before, "after": after}
	// stored gives the four values of the row, with none for no value.
	stored := func(id string) string {
		t.Helper()
		var text string
		must(t, s.admin.QueryRow(`SELECT concat_ws(' ', quote_nullable(created_by), quote_nullable(updated_by), quote_nullable(created_by_id), quote_nullable(updated_by_id)) FROM orders WHERE id = $1`, id).Scan(&text))
		return text
	}
	quoted := func(values ...string) string {
		for i, v := range values {
			if v != "NULL" {
				values[i] = "'" + v + "'"
			}
		}
		return strings.Join(values, " ")
	}
	expect := func(step, id string, values ...string) {
		t.Helper()
		if got, want := stored(id), quoted(values...); got != want {
			t.Errorf("%s: the row holds %s, want %s", step, got, want)
		}
		for which, base := range running {
			status, row, text := s.call(t, base, ben, http.MethodGet, "/orders/"+id, "")
			if status != http.StatusOK {
				t.Errorf("%s: the release %s reads %d %s", step, which, status, text)
				continue
			}
			names := []string{"created_by", "updated_by", "created_by_id", "updated_by_id"}
			for i, name := range names {
				value, held := row[name]
				if which == "before" && i > 1 || which == "after" && hidden && i < 2 {
					if held {
						t.Errorf("%s: the release %s answers %s: %v", step, which, name, value)
					}
					continue
				}
				if want := strings.Trim(strings.Fields(quoted(values...))[i], "'"); want == "NULL" && value != nil || want != "NULL" && value != want {
					t.Errorf("%s: the release %s answers %s: %v, want %s", step, which, name, value, want)
				}
			}
		}
	}
	patch := func(step, base string, c caller, id string) {
		t.Helper()
		if status, _, text := s.call(t, base, c, http.MethodPatch, "/orders/"+id, `{"qty":9}`); status != http.StatusOK {
			t.Fatalf("%s: %d %s", step, status, text)
		}
	}
	// byBefore gives what the release before writes for a caller.
	byBefore := func(c caller, id, column string) string {
		t.Helper()
		var text string
		must(t, s.admin.QueryRow(`SELECT `+column+` FROM orders WHERE id = $1`, id).Scan(&text))
		if address := map[string]string{ana.subject: addressOfAna, ben.subject: addressOfBen}[c.subject]; text != c.subject && text != address {
			t.Errorf("the release before wrote %q into %s, want %s or %s", text, column, c.subject, address)
		}
		return text
	}
	listed := func(step, base string, ids ...string) {
		t.Helper()
		status, _, text := s.call(t, base, ana, http.MethodGet, "/orders?pageSize=100", "")
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", step, status, text)
		}
		for _, id := range ids {
			if !strings.Contains(text, id) {
				t.Errorf("%s: the list does not hold %s", step, id)
			}
		}
		if base == after && hidden && strings.Contains(text, "@example.com") {
			t.Errorf("%s: the list shows an address: %s", step, text)
		}
	}
	var made, olderMade string
	// empty is what the release after stores in the old fields of a new row.
	empty := ""
	t.Run("ST-DECL-INV119-T A release with the fields of the IDs beside the old ones runs beside the release before, and no old value changes", func(t *testing.T) {
		expect("the row of before, not changed since", old, addressOfAna, addressOfBen, "NULL", "NULL")
		patch("the new release changes a row of before", after, ben, old)
		expect("the row of before, changed by the new release", old, addressOfAna, addressOfBen, "NULL", ben.subject)
		made, _ = s.newOrder(t, after, ana, ben)
		expect("a row of the new release", made, empty, empty, ana.subject, ana.subject)
		olderMade, _ = s.newOrder(t, before, ana, ben)
		expect("a row that the release before makes in the rollout", olderMade, byBefore(ana, olderMade, "created_by"), byBefore(ana, olderMade, "updated_by"), "NULL", "NULL")
		patch("the release before changes a row of the new one", before, ben, made)
		// The release before does not know the new field, so it keeps the last person whom the new release stored.
		expect("a row of the new release, changed by the release before", made, empty, byBefore(ben, made, "updated_by"), ana.subject, ana.subject)
		patch("the new release changes it again", after, ben, made)
		expect("the row after that", made, empty, byBefore(ben, made, "updated_by"), ana.subject, ben.subject)
		listed("the release before", before, old, untouched, made, olderMade)
		listed("the new release", after, old, untouched, made, olderMade)
	})
	t.Run("ST-DECL-INV119-T After a step back the release before makes, reads and changes the rows of both, and the new release goes on from there", func(t *testing.T) {
		stop()
		delete(running, "after")
		patch("the release before alone changes a row of the new one", before, ana, made)
		patch("the release before alone changes a row of before", before, ana, old)
		last, _ := s.newOrder(t, before, ana, ben)
		listed("the release before alone", before, old, untouched, made, olderMade, last)
		runBinary = os.Getenv("STEGO_WIRING_NEXT_BINARY")
		s.restart(t)
		after = s.base
		running = map[string]string{"after": after}
		for _, c := range []struct {
			id     string
			values []string
		}{
			{untouched, []string{addressOfAna, addressOfBen, "NULL", "NULL"}},
			{old, []string{addressOfAna, byBefore(ana, old, "updated_by"), "NULL", ben.subject}},
			{made, []string{empty, byBefore(ana, made, "updated_by"), ana.subject, ben.subject}},
			{last, []string{byBefore(ana, last, "created_by"), byBefore(ana, last, "updated_by"), "NULL", "NULL"}},
		} {
			expect("the new release once more", c.id, c.values...)
		}
		patch("the new release changes the last row", after, ben, last)
		if got := stored(last); !strings.HasSuffix(got, " NULL '"+ben.subject+"'") {
			t.Errorf("the last row holds %s", got)
		}
		listed("the new release once more", after, old, untouched, made, olderMade, last)
	})
}
