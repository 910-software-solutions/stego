package opencheck

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// TestManyRows runs many lists of persons who hold many documents in another tenant, while ann reads one document.
func TestManyRows(t *testing.T) {
	f := start(t)
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "operator", f.subject("op"))
	heavy := []string{"hal", "ida", "jon", "kim", "lea"}
	t.Run("ST-SUP-RP11-LC32-T06 The reads of a person stay fast and none fails, while persons with many rows in another tenant run many lists at one time", func(t *testing.T) {
		shop := ""
		f.eventually("the tenant of ann", func() bool {
			a := f.open(f.a, "ann", "Prefer: wait=20")
			shop = a.body.TenantID
			return a.status == http.StatusCreated
		})
		for _, person := range heavy {
			f.subject(person)
		}
		f.eventually("the administrators", func() bool {
			return f.setAdmins(f.a, "op", shop, append([]string{"ann"}, heavy...)...).status == http.StatusOK
		})
		in := func(sub, method, path, body string) answer {
			return f.send(f.a, sub, method, path, body, tenantOf(shop), "Prefer: wait=20")
		}
		var document string
		f.eventually("the document", func() bool {
			a := in("ann", http.MethodPost, "/documents", `{"title":"one"}`)
			document = a.body.ID
			return a.status == http.StatusCreated
		})
		read := func() int { return in("ann", http.MethodGet, "/documents/"+document, "").status }
		f.eventually("the read of ann", func() bool { return read() == http.StatusOK })
		for _, person := range heavy {
			f.grow("user", "owner", person, 5_000)
		}
		time.Sleep(staleness)
		list := func(person string) answer { return in(person, http.MethodGet, "/documents", "") }
		f.eventually("the list of hal", func() bool { return list("hal").status == http.StatusOK })

		// A person with several pages open at one time gets each list.
		var pages sync.WaitGroup
		for range 6 {
			pages.Go(func() {
				if a := list("hal"); a.status != http.StatusOK {
					t.Errorf("one of six lists of hal at one time answers %d %s", a.status, a.text)
				}
			})
		}
		pages.Wait()

		for _, load := range []struct {
			persons []string
			each    int
		}{{heavy[:1], 60}, {heavy, 60}} {
			lists := map[string]func() answer{}
			for _, person := range load.persons {
				lists[person] = func() answer { return list(person) }
			}
			f.besides(t, read, func() int { return list("ann").status }, lists, load.each)
		}
	})
}

// TestGuestManyRows runs many lists of a guest who holds many documents in another tenant, while ann reads one document.
func TestGuestManyRows(t *testing.T) {
	f := start(t)
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	t.Run("ST-SUP-RP11-LC31-T05 The reads of a person stay fast and none fails, while a guest with 19,000 rows in another tenant runs 20 lists at one time", func(t *testing.T) {
		firm := ""
		f.eventually("the tenant of ann", func() bool {
			a := f.open(f.a, "ann", "Prefer: wait=20")
			firm = a.body.TenantID
			return a.status == http.StatusCreated
		})
		in := func(sub, method, path, body string) answer {
			return f.send(f.a, sub, method, path, body, tenantOf(firm), "Prefer: wait=20")
		}
		var document string
		f.eventually("the document", func() bool {
			a := in("ann", http.MethodPost, "/documents", `{"title":"one"}`)
			document = a.body.ID
			return a.status == http.StatusCreated
		})
		f.eventually("the read of ann", func() bool { return in("ann", http.MethodGet, "/documents/"+document, "").status == http.StatusOK })
		var made struct {
			Secret string `json:"secret"`
		}
		f.eventually("the invitation", func() bool {
			a := in("ann", http.MethodPost, "/stego/share-invitations", fmt.Sprintf(`{"entity":"Document","id":%q,"as":"reader"}`, document))
			return a.status == http.StatusCreated && json.Unmarshal([]byte(a.text), &made) == nil
		})
		if a := f.send(f.a, "hal", http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, made.Secret), "Prefer: wait=20"); a.status != http.StatusOK {
			t.Fatalf("the acceptance answered %d %s", a.status, a.text)
		}
		f.grow("guest", "reader", "hal", 19_000)
		time.Sleep(staleness)
		list := func() answer { return in("hal", http.MethodGet, "/documents", "") }
		if a := list(); a.status != http.StatusOK || len(a.body.Items) != 1 {
			t.Fatalf("one list of the guest answers %d %s", a.status, a.text)
		}
		f.besides(t, func() int { return in("ann", http.MethodGet, "/documents/"+document, "").status },
			func() int { return in("ann", http.MethodGet, "/documents", "").status }, map[string]func() answer{"hal": list}, 20)
	})
}

// grow gives the person the relation on so many documents of a tenant that is not in the test, with the subject type.
func (f *fixture) grow(subjectType, relation, person string, documents int) {
	f.t.Helper()
	part, account := base64.RawURLEncoding.EncodeToString, f.subject(person)
	for first := 0; first < documents; first += 1000 {
		var updates []*v1.RelationshipUpdate
		for i := range 1000 {
			updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{
				Resource: &v1.ObjectReference{ObjectType: "document", ObjectId: part([]byte("another")) + "/" + part([]byte(person+strconv.Itoa(first+i)))}, Relation: relation,
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: subjectType, ObjectId: account}}}})
		}
		_, err := f.spice.WriteRelationships(f.ctx, &v1.WriteRelationshipsRequest{Updates: updates})
		must(f.t, err)
	}
}

// staleness is longer than the time for which SpiceDB may answer from a state before the last write.
const staleness = 7 * time.Second

// besides runs each of the lists so many times at one time, again and again, and meanwhile 40 reads one after another. Each
// read must pass, and half of them within 250 ms, and so must 10 short lists, half of them within 500 ms. A list must give its rows or the answer that names its long wait.
func (f *fixture) besides(t *testing.T, read, short func() int, lists map[string]func() answer, each int) {
	t.Helper()
	stop := make(chan struct{})
	var running sync.WaitGroup
	for person, list := range lists {
		for range each {
			running.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					if a := list(); a.status != http.StatusOK && !(a.status == http.StatusTooManyRequests && strings.Contains(a.text, "rate.search_limited") && a.header.Get("Retry-After") != "") {
						t.Errorf("a list of %s answers %d %s", person, a.status, a.text)
						return
					}
				}
			})
		}
	}
	timed := func(what string, call func() int) time.Duration {
		began := time.Now()
		if status := call(); status != http.StatusOK {
			t.Errorf("a %s beside the lists answers %d", what, status)
		}
		return time.Since(began)
	}
	var times, shorts []time.Duration
	for i := range 40 {
		times = append(times, timed("read", read))
		if i%4 == 3 {
			shorts = append(shorts, timed("short list", short))
		}
	}
	close(stop)
	running.Wait()
	slices.Sort(times)
	slices.Sort(shorts)
	result := fmt.Sprintf("with %d lists of each of %d persons, half of the reads end within %v and the slowest one in %v, half of the short lists within %v and the slowest one in %v",
		each, len(lists), times[20], times[39], shorts[5], shorts[9])
	t.Log(result)
	if times[20] > 250*time.Millisecond || shorts[5] > 500*time.Millisecond {
		t.Error(result)
	}
}
