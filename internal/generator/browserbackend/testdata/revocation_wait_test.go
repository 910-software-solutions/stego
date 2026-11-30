package browser

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// revocation and secondRevocation are the Authz-Revocation-After of two writes.
const (
	revocation       = "/authz/revocations/0b8a9f1e-3c55-4c1e-9d55-6c3a0f6f7a10"
	secondRevocation = "/authz/revocations/5d2c7a40-81f3-4b6e-a0c9-2f4e8b1d9c37"
)

// requireRevocationPending requires the answer of the proxy to a request that got no slot of the wait pool while its
// revocation is pending: 503 with Retry-After: 1, Authz-Revocation state and the problem code revocation_pending, as
// the service answers over its waiter limits (decision ST-SUP-Q238 (b)).
func requireRevocationPending(t *testing.T, w *httptest.ResponseRecorder, state, what string) {
	t.Helper()
	var problem struct {
		Status int    `json:"status"`
		Code   string `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &problem)
	require(t, w.Code == 503 && w.Header().Get("Retry-After") == "1" && w.Header().Get("Authz-Revocation") == state &&
		w.Header().Get("Content-Type") == "application/problem+json" && problem.Status == 503 && problem.Code == "revocation_pending",
		what+" answered "+strconv.Itoa(w.Code)+" "+w.Header().Get("Authz-Revocation")+" "+w.Body.String()+", want 503 revocation_pending with "+state)
}

func TestReadsThatWait(t *testing.T) {
	t.Run("ST-SUP-RC02-OC07-T03 A read that waits for a revocation asks for a wait below the proxy timeout and holds only a slot of its own pool", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		last := func() http.Header {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.requests[len(f.requests)-1]
		}
		// The proxy sends only wait=N, at most maxWait, and wait=maxWait for a read that waits and gives none.
		for _, test := range []struct{ prefer, after, want string }{
			{"", revocation, "wait=4"},
			{"wait=99", revocation, "wait=4"},
			{"return=minimal, wait=2", revocation, "wait=2"},
			{"wait=abc", revocation, "wait=4"},
			{"respond-async, handling=lenient", "", ""},
			{"wait=7", "", "wait=4"},
		} {
			headers := http.Header{}
			if test.prefer != "" {
				headers.Set("Prefer", test.prefer)
			}
			if test.after != "" {
				headers.Set("Authz-Revocation-After", test.after)
			}
			w := send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, headers)
			require(t, w.Code == 201, "the read failed")
			sent := last()
			require(t, len(sent.Values("Prefer")) <= 1 && sent.Get("Prefer") == test.want, "Prefer "+test.prefer+" reached the API as "+sent.Get("Prefer")+", want "+test.want)
		}

		// A pending revocation keeps each waiting request at the API. Its share of MaxWaitingReads holds their pool, a
		// session holds at most MaxWaitsPerSession slots, one for each revocation, and a request that gets no slot is
		// never sent with wait=0 while its revocation is pending: the proxy reads the state once and answers 503
		// revocation_pending itself (decision ST-SUP-Q238 (b); security review of PR #63, M1). A read that does not
		// wait still passes. The API of api_prefix has its share of MaxWaitingReads (ST-SUP-RC02-OC58).
		waits := cap(f.backend.main.waits)
		require(t, waits >= 1 && waits <= MaxWaitingReads && MaxWaitsPerSession == 1, "the waiting requests of the API have no pool of their own")
		sessions := make([]*http.Cookie, waits)
		for i := range sessions {
			sessions[i], _ = login(t, f)
		}
		f.mu.Lock()
		f.hold, f.held, f.revocationState = make(chan struct{}), make(chan struct{}, waits+2), "pending"
		f.mu.Unlock()
		var group sync.WaitGroup
		codes := make(chan int, waits)
		for _, session := range sessions {
			group.Add(1)
			go func() {
				defer group.Done()
				codes <- send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{session}, http.Header{"Authz-Revocation-After": {revocation}}).Code
			}()
		}
		for range waits {
			<-f.held
		}
		// The pool is full: a read of another session gets 503 revocation_pending with the state that the status
		// route of the API gives the session, pending for its maker and unknown otherwise, and the read never runs.
		for _, test := range []struct{ state, want string }{{"pending", "pending"}, {"", "unknown"}} {
			f.mu.Lock()
			f.revocationState = test.state
			reads := len(f.paths)
			f.mu.Unlock()
			w := send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, http.Header{"Authz-Revocation-After": {revocation}})
			requireRevocationPending(t, w, test.want, "a waiting read past the full pool")
			f.mu.Lock()
			sent := f.paths[reads:]
			f.mu.Unlock()
			require(t, len(sent) == 1 && sent[0] == "/authz/revocations/0b8a9f1e-3c55-4c1e-9d55-6c3a0f6f7a10" && last().Get("Prefer") == "wait=0", "the proxy sent the read past the full pool to the API, or did not read the state once")
		}
		// A revocation that is complete goes on at once with wait=0, as its read shows the write.
		f.mu.Lock()
		f.revocationState = "complete"
		f.mu.Unlock()
		w := send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, http.Header{"Authz-Revocation-After": {revocation}})
		require(t, w.Code == 201 && last().Get("Prefer") == "wait=0", "a read past the full pool of a complete revocation was refused or waited")
		f.mu.Lock()
		f.revocationState = "pending"
		f.mu.Unlock()
		close(f.hold)
		group.Wait()
		close(codes)
		for code := range codes {
			require(t, code == 201, "a waiting request did not get its answer")
		}
		// One session that waits for one revocation holds one slot: its request for a second revocation gets 503
		// revocation_pending, never a read with wait=0, and another session still waits in the pool.
		f.mu.Lock()
		f.hold, f.held = make(chan struct{}), make(chan struct{}, waits+2)
		f.mu.Unlock()
		first := make(chan int, 1)
		go func() {
			first <- send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{sessions[0]}, http.Header{"Authz-Revocation-After": {revocation}}).Code
		}()
		<-f.held
		w = send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{sessions[0]}, http.Header{"Authz-Revocation-After": {secondRevocation}})
		requireRevocationPending(t, w, "pending", "a waiting request of one session for a second revocation")
		if waits > 1 {
			other := make(chan int, 1)
			go func() {
				other <- send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, http.Header{"Authz-Revocation-After": {revocation}}).Code
			}()
			<-f.held
			close(f.hold)
			require(t, <-other == 201, "another session did not get its wait")
		} else {
			close(f.hold)
		}
		require(t, <-first == 201, "the waiting request of the session did not get its answer")
		w = send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, nil)
		require(t, w.Code == 201, "the waiting requests took the slots of a read that does not wait")
		f.mu.Lock()
		f.hold, f.held, f.revocationState = nil, nil, ""
		f.mu.Unlock()

		// Authz-Revocation-Location is returned only as the path of a revocation.
		for _, location := range []string{"https://internal.example.test/authz/revocations/0b8a9f1e-3c55-4c1e-9d55-6c3a0f6f7a10", "/authz/revocations/x", "/other"} {
			f.mu.Lock()
			f.revocationLocation = location
			f.mu.Unlock()
			w = send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, nil)
			require(t, w.Code == 201 && w.Header().Get("Authz-Revocation-Location") == "", "the proxy returned the Authz-Revocation-Location "+location)
		}
	})
}

func TestReadsOfANewObject(t *testing.T) {
	t.Run("ST-SUP-RC02-OC07-T04 Six concurrent reads of a new object by one session share one wait and answer after the relay, never 404", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		const reads = 6
		require(t, MaxReadsPerWait == reads, "the reads of one session for one revocation do not share one slot")
		// Each read holds a permit of the API while it waits; past its share of the permits the proxy answers 503
		// at once, as for any request.
		permits := cap(f.backend.main.permits)
		f.mu.Lock()
		f.hold, f.held, f.revocationState = make(chan struct{}), make(chan struct{}, reads), "pending"
		f.mu.Unlock()
		answers := make(chan *httptest.ResponseRecorder, reads)
		for range reads {
			go func() {
				answers <- send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, http.Header{"Authz-Revocation-After": {revocation}})
			}()
		}
		// The relay makes the revocation complete once the reads wait at the API.
		kept := 0
		for timeout := time.After(10 * time.Second); kept < min(reads, permits); kept++ {
			select {
			case <-f.held:
				continue
			case <-timeout:
			}
			break
		}
		f.mu.Lock()
		f.revocationState = "complete"
		f.mu.Unlock()
		close(f.hold)
		ok := 0
		for range reads {
			w := <-answers
			switch {
			case w.Code == 201:
				ok++
			case w.Code == 503 && permits < reads:
			default:
				require(t, false, "a read of the new object answered "+strconv.Itoa(w.Code)+" "+w.Header().Get("Authz-Revocation")+" "+w.Body.String()+", want 201 after the relay")
			}
		}
		require(t, kept == min(reads, permits) && ok == min(reads, permits), "the reads of one session for one revocation did not share one wait: "+strconv.Itoa(kept)+" waited and "+strconv.Itoa(ok)+" answered")
		f.mu.Lock()
		f.hold, f.held, f.revocationState = nil, nil, ""
		f.mu.Unlock()
		// The slot is given back: the session waits again for another revocation.
		f.mu.Lock()
		f.hold, f.held, f.revocationState = make(chan struct{}), make(chan struct{}, 1), "pending"
		f.mu.Unlock()
		done := make(chan int, 1)
		go func() {
			done <- send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, http.Header{"Authz-Revocation-After": {secondRevocation}}).Code
		}()
		<-f.held
		close(f.hold)
		require(t, <-done == 201, "the slot of the session was not given back")
		f.mu.Lock()
		f.hold, f.held, f.revocationState = nil, nil, ""
		f.mu.Unlock()
	})
}
