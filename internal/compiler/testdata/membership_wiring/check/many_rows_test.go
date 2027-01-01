package opencheck

import (
	"encoding/base64"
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
		read := func() (int, time.Duration) {
			began := time.Now()
			status := in("ann", http.MethodGet, "/documents/"+document, "").status
			return status, time.Since(began)
		}
		f.eventually("the read of ann", func() bool { status, _ := read(); return status == http.StatusOK })
		part := base64.RawURLEncoding.EncodeToString
		for _, person := range heavy {
			for first := range 5 {
				var updates []*v1.RelationshipUpdate
				for i := range 1000 {
					updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{
						Resource: &v1.ObjectReference{ObjectType: "document", ObjectId: part([]byte("another")) + "/" + part([]byte(person+strconv.Itoa(1000*first+i)))}, Relation: "owner",
						Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: f.subject(person)}}}})
				}
				_, err := f.spice.WriteRelationships(f.ctx, &v1.WriteRelationshipsRequest{Updates: updates})
				must(t, err)
			}
		}
		// SpiceDB may answer from a state some seconds before the last write.
		time.Sleep(7 * time.Second)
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
			stop := make(chan struct{})
			var lists sync.WaitGroup
			for _, person := range load.persons {
				for range load.each {
					lists.Go(func() {
						for {
							select {
							case <-stop:
								return
							default:
							}
							if a := list(person); a.status != http.StatusOK && !(a.status == http.StatusTooManyRequests && strings.Contains(a.text, "rate.search_limited") && a.header.Get("Retry-After") != "") {
								t.Errorf("a list of %s answers %d %s", person, a.status, a.text)
								return
							}
						}
					})
				}
			}
			time.Sleep(time.Second)
			var times, short []time.Duration
			for range 40 {
				status, took := read()
				if status != http.StatusOK {
					t.Errorf("a read of ann answers %d beside the lists", status)
				}
				times = append(times, took)
				if len(times)%4 == 0 {
					began := time.Now()
					if a := list("ann"); a.status != http.StatusOK {
						t.Errorf("a short list of ann answers %d %s", a.status, a.text)
					}
					short = append(short, time.Since(began))
				}
			}
			close(stop)
			lists.Wait()
			slices.Sort(times)
			slices.Sort(short)
			result := fmt.Sprintf("with %d lists of each of %d persons, half of the reads of ann end within %v and the slowest one in %v, half of the short lists of ann within %v and the slowest one in %v",
				load.each, len(load.persons), times[20], times[39], short[5], short[9])
			t.Log(result)
			if times[20] > 250*time.Millisecond || short[5] > 500*time.Millisecond {
				t.Error(result)
			}
		}
	})
}
