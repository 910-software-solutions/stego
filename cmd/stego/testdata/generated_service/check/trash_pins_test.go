package servicecheck

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// pinned is a tree whose projects have pairs, which follow, and pins, which are rows of a child entity.
type pinned struct{ tree }

// startPinned starts the service with no controller, as TestTrashFollows does.
func startPinned(t *testing.T, tenant string) (p pinned, friend caller) {
	s := start(t)
	return pinned{tree{service: s, who: s.as("owner", tenant), after: new(string), t: t}}, s.as("friend", tenant)
}

// sends sends a request with the headers, each a name and its value, and names no version itself.
func (p pinned) sends(method, path, body string, headers ...string) reply {
	p.t.Helper()
	request, err := http.NewRequest(method, p.base+base+path, bytes.NewReader([]byte(body)))
	must(p.t, err)
	request.Header.Set("Authorization", "Bearer "+p.who.token)
	request.Header.Set(tenant.Header, p.who.tenant.ID())
	request.Header.Set("Content-Type", "application/json")
	if *p.after != "" {
		request.Header.Set("Authz-Revocation-After", *p.after)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}
	response, err := http.DefaultClient.Do(request)
	must(p.t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(p.t, err)
	return reply{status: response.StatusCode, header: response.Header, body: data}
}

func (p pinned) project(name string) string { return p.made("/projects", `{"name":"`+name+`"}`) }

func (p pinned) pair(name, left, right string) string {
	return p.made("/pairs", `{"name":"`+name+`","left_id":"`+left+`","right_id":"`+right+`"}`)
}

func (p pinned) pin(project string) {
	p.t.Helper()
	p.wants("the create of a pin", p.sends(http.MethodPost, "/projects/"+project+"/pins", `{"text":"pin"}`, "Idempotency-Key", `"`+uuid.NewString()+`"`), http.StatusCreated, "")
}

// act takes a row to the trash or back, and gives its new version.
func (p pinned) act(path, action, version string) string {
	p.t.Helper()
	r := p.named(http.MethodPost, path, "/"+action, version, "{}")
	p.wants("the "+action+" of "+path, r, http.StatusOK, "")
	return r.header.Get("Etag")
}

// left counts the stored rows of a project: itself, its pairs and its pins.
func (p pinned) left(project string) (rows [3]int) {
	p.t.Helper()
	must(p.t, p.admin.QueryRow(`SELECT (SELECT count(*) FROM projects WHERE id = $1), (SELECT count(*) FROM pairs WHERE $1 IN (left_id, right_id)), (SELECT count(*) FROM pins WHERE project_id = $1)`, project).Scan(&rows[0], &rows[1], &rows[2]))
	return rows
}

// goes waits until the worker deleted each row of the project.
func (p pinned) goes(what, project string) {
	p.t.Helper()
	for end := time.Now().Add(time.Minute); p.left(project) != [3]int{}; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			p.t.Fatalf("%s leaves the rows %v of its project, its pairs and its pins after a minute", what, p.left(project))
		}
	}
}

func TestTrashPins(t *testing.T) {
	serveModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { serveModes = nil }()
	p, friend := startPinned(t, "tenant-trash-pins")
	byFriend := p
	byFriend.who = friend

	t.Run("ST-SUP-RP10-LC79-T21 No request of a built service reaches a row that follows two rows while either of them is in the trash, not its file, its feeds, a list of any form or a write, and the row comes back as it was with the last of them", func(t *testing.T) {
		p.t, byFriend.t = t, t
		left, right, other := p.project("left"), p.project("right"), p.project("other")
		id := p.pair("hidden", left, right)
		path := "/pairs/" + id
		p.wants("the upload", p.sends(http.MethodPut, path+"/content", "the bytes", "Content-Type", "application/octet-stream", "If-Match", p.request(http.MethodGet, path, "").header.Get("Etag")), http.StatusCreated, "")
		p.relate(friend, "pair", id, "viewer")
		version := p.request(http.MethodGet, path, "").header.Get("Etag")
		away := func(state string) {
			t.Helper()
			for who, by := range map[string]pinned{"the owner": p, "a viewer": byFriend} {
				for _, part := range []string{"", "/content", "/activity", "/viewers"} {
					by.wants(state+": the read of "+part+" by "+who, by.sends(http.MethodGet, path+part, ""), http.StatusNotFound, "")
				}
				for _, form := range []string{"", "?pageSize=1", "?orderBy=name", "?search=name%20=%20'hidden'", "/trash"} {
					if r := by.sends(http.MethodGet, "/pairs"+form, ""); r.status != http.StatusOK || strings.Contains(string(r.body), "hidden") {
						t.Errorf("%s: the list %s by %s gave %s", state, form, who, r)
					}
				}
			}
			for what, r := range map[string]reply{
				"patch":   p.sends(http.MethodPatch, path, `{"name":"new"}`, "If-Match", version),
				"move":    p.sends(http.MethodPut, path, `{"name":"new","left_id":"`+other+`","right_id":"`+left+`"}`, "If-Match", version),
				"upload":  p.sends(http.MethodPut, path+"/content", "new", "Content-Type", "application/octet-stream", "If-Match", version),
				"delete":  p.sends(http.MethodDelete, path, "", "If-Match", version),
				"trash":   p.sends(http.MethodPost, path+"/trash", "{}", "If-Match", version),
				"restore": p.sends(http.MethodPost, path+"/restore", "{}", "If-Match", version),
			} {
				p.wants(state+": the "+what, r, http.StatusNotFound, "")
			}
		}
		leftTag := p.act("/projects/"+left, "trash", "")
		away("the left project in the trash")
		rightTag := p.act("/projects/"+right, "trash", "")
		away("both projects in the trash")
		p.act("/projects/"+left, "restore", leftTag)
		away("the right project in the trash")
		p.act("/projects/"+right, "restore", rightTag)
		if r := byFriend.sends(http.MethodGet, path+"/content", ""); r.status != http.StatusOK || string(r.body) != "the bytes" {
			t.Errorf("the viewer gets the file as %s after both came back", r)
		}
		if r := p.request(http.MethodGet, path, ""); r.status != http.StatusOK || r.header.Get("Etag") != version || !strings.Contains(string(r.body), "hidden") {
			t.Errorf("the row is %s after both came back, want the version %s", r, version)
		}

		// A row in the trash by itself stays there, and nobody reaches it there while its project is in the trash.
		own := p.act(path, "trash", version)
		leftTag = p.act("/projects/"+left, "trash", "")
		if r := p.sends(http.MethodGet, "/pairs/trash", ""); r.status != http.StatusOK || strings.Contains(string(r.body), "hidden") {
			t.Errorf("the trash with the project there too is %s", r)
		}
		p.wants("the restore of the row below its project in the trash", p.sends(http.MethodPost, path+"/restore", "{}", "If-Match", own), http.StatusNotFound, "")
		p.wants("the delete of the row below its project in the trash", p.sends(http.MethodDelete, path, "", "If-Match", own), http.StatusNotFound, "")
		p.act("/projects/"+left, "restore", leftTag)
		p.wants("the row after its project came back", p.request(http.MethodGet, path, ""), http.StatusNotFound, "")
		p.act(path, "restore", own)

		// No row moves below one in the trash.
		loose := "/pairs/" + p.pair("loose", other, left)
		rightTag = p.act("/projects/"+right, "trash", "")
		p.wants("the move below a row in the trash", p.named(http.MethodPut, loose, "", "", `{"name":"loose","left_id":"`+other+`","right_id":"`+right+`"}`), http.StatusNotFound, "")
		p.act("/projects/"+right, "restore", rightTag)
	})

	t.Run("ST-SUP-RP10-LC79-T22 A row with rows that follow it and rows of a child entity leaves the trash of a built service with both, also when it has no child row and when others make rows below it at that time, and a row that does not follow keeps all of them", func(t *testing.T) {
		p.t = t
		kept := p.project("kept")
		p.pin(kept)
		mixed := func(name string, pins bool) string {
			id := p.project(name)
			p.pair(name, id, kept)
			if pins {
				p.pin(id)
			}
			return id
		}
		deleted, ended, bare, bareEnded, billed, live := mixed("deleted", true), mixed("ended", true), mixed("bare", false), mixed("bare ended", false), mixed("billed", true), mixed("live", false)
		p.wants("the live delete of a row with a child row", p.request(http.MethodDelete, "/projects/"+deleted, ""), http.StatusConflict, "reference.in_use")
		p.wants("the live delete of a row with none", p.request(http.MethodDelete, "/projects/"+live, ""), http.StatusNoContent, "")
		p.goes("the live delete", live)
		for what, id := range map[string]string{"the delete in the trash": deleted, "the delete in the trash of a row with no pin": bare} {
			version := p.act("/projects/"+id, "trash", "")
			p.wants(what, p.named(http.MethodDelete, "/projects/"+id, "", version, ""), http.StatusNoContent, "")
			p.goes(what, id)
		}
		p.made("/invoices", `{"name":"billed","project_id":"`+billed+`"}`)
		version := p.act("/projects/"+billed, "trash", "")
		p.wants("the delete of a row with an invoice", p.named(http.MethodDelete, "/projects/"+billed, "", version, ""), http.StatusConflict, "reference.in_use")
		p.act("/projects/"+ended, "trash", "")
		p.act("/projects/"+bareEnded, "trash", "")
		_, err := p.admin.Exec(`UPDATE projects SET trashed_at = trashed_at - interval '31 days' WHERE id IN ($1, $2, $3)`, ended, bareEnded, billed)
		must(t, err)
		p.run("--mode", "controller")
		p.goes("the end of the time", ended)
		p.goes("the end of the time of a row with no pin", bareEnded)
		if got := p.left(billed); got != [3]int{1, 1, 1} {
			t.Errorf("the rows of the project with an invoice are %v, want one each", got)
		}

		for range 4 {
			busy := p.project("busy")
			done := make(chan []int, 4)
			for range 4 {
				go func() {
					var got []int
					for range 4 {
						r, err := p.create(kept, busy)
						if err != nil {
							r = -1
						}
						got = append(got, r)
					}
					done <- got
				}()
			}
			version := p.act("/projects/"+busy, "trash", "")
			p.wants("the delete beside the creates", p.named(http.MethodDelete, "/projects/"+busy, "", version, ""), http.StatusNoContent, "")
			for range 4 {
				for _, status := range <-done {
					if status != http.StatusCreated && status != http.StatusNotFound && status != http.StatusConflict {
						t.Errorf("a create beside the trash and the delete of its project gave %d", status)
					}
				}
			}
			p.goes("the delete beside the creates", busy)
		}
		// Each pair was of this project too, and the project, its pin and the pair of the billed one are as before.
		if got := p.left(kept); got != [3]int{1, 1, 1} {
			t.Errorf("the rows of the project that stays are %v, want itself, one pair and one pin", got)
		}
	})
}

// create makes a pair of two projects from a goroutine, and gives its status.
func (p pinned) create(left, right string) (int, error) {
	request, err := http.NewRequest(http.MethodPost, p.base+base+"/pairs", strings.NewReader(`{"name":"beside","left_id":"`+left+`","right_id":"`+right+`"}`))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+p.who.token)
	request.Header.Set(tenant.Header, p.who.tenant.ID())
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	return response.StatusCode, nil
}

// TestTrashPinsNamed is TestTrashPins for projects whose pins a clip of any project can name.
func TestTrashPinsNamed(t *testing.T) {
	serveModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { serveModes = nil }()
	p, _ := startPinned(t, "tenant-trash-clips")
	t.Run("ST-SUP-RP10-LC79-T23 A row of a child entity that another row can name keeps its row in the trash of a built service, which then changes nothing, and a row with none goes with the rows that follow it", func(t *testing.T) {
		p.t = t
		kept, named, free := p.project("kept"), p.project("named"), p.project("free")
		p.pair("named", named, kept)
		p.pair("free", free, kept)
		p.pin(named)
		_, err := p.admin.Exec(`INSERT INTO clips (id, tenant_id, project_id, pin_id) SELECT gen_random_uuid(), tenant_id, $1, id FROM pins WHERE project_id = $2`, kept, named)
		must(t, err)
		version := p.act("/projects/"+named, "trash", "")
		p.wants("the delete of a project whose pin a clip of another one names", p.named(http.MethodDelete, "/projects/"+named, "", version, ""), http.StatusConflict, "reference.in_use")
		freeVersion := p.act("/projects/"+free, "trash", "")
		p.wants("the delete of a project with no pin", p.named(http.MethodDelete, "/projects/"+free, "", freeVersion, ""), http.StatusNoContent, "")
		p.goes("the delete of a project with no pin", free)
		if got := p.left(named); got != [3]int{1, 1, 1} {
			t.Errorf("the rows of the project with the named pin are %v, want one each", got)
		}
		p.act("/projects/"+named, "restore", version)
		if !p.listed("/pairs", "named") {
			t.Error("the pair did not come back with its project")
		}
	})
}
