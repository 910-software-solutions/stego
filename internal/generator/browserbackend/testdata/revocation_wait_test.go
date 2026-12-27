package browser

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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
		active := person(t, f)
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
			sessions[i] = person(t, f)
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
		active := person(t, f)
		const reads = 6
		require(t, MaxReadsPerWait == reads, "the reads of one session for one revocation do not share one slot")
		// Each read holds a permit of the API while it waits; past its share of the permits the proxy answers 503
		// at once, as for any request. The requests that wait on the API are at most half of its permits: a read past
		// that limit is a request with no slot (security review of PR #63, L5). The reads of one slot keep a waiting
		// place for each other free place of the wait pool (security review of PR #72, L7).
		permits, waits := cap(f.backend.main.permits), cap(f.backend.main.waits)
		limit := max(1, permits/2) - (waits - 1)
		want := min(reads, permits, limit)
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
		for timeout := time.After(10 * time.Second); kept < want; kept++ {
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
			case w.Code == 503 && w.Header().Get("Authz-Revocation") == "pending" && limit < reads:
			default:
				require(t, false, "a read of the new object answered "+strconv.Itoa(w.Code)+" "+w.Header().Get("Authz-Revocation")+" "+w.Body.String()+", want 201 after the relay")
			}
		}
		require(t, kept == want && ok >= want, "the reads of one session for one revocation did not share one wait: "+strconv.Itoa(kept)+" waited and "+strconv.Itoa(ok)+" answered")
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

// sendWaiting sends a read of the session that waits for the revocation after, and gives its answer, or nil and the
// channel of its answer when the test API keeps it, as it keeps each request that the proxy sends to wait.
func sendWaiting(t *testing.T, f *fixture, session *http.Cookie, after string) (*httptest.ResponseRecorder, <-chan *httptest.ResponseRecorder) {
	t.Helper()
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		answer <- send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{session}, http.Header{"Authz-Revocation-After": {after}})
	}()
	select {
	case w := <-answer:
		return w, nil
	case <-f.held:
		return nil, answer
	case <-time.After(10 * time.Second):
		t.Fatal("a waiting read got no answer and was not kept at the API")
		return nil, nil
	}
}

// requireNotSent requires that the request that what names, sent while f.paths had reads entries, sent only the one
// state read of the revocation to the API, and never the read itself.
func requireNotSent(t *testing.T, f *fixture, reads int, revocation, what string) {
	t.Helper()
	f.mu.Lock()
	sent := append([]string(nil), f.paths[reads:]...)
	f.mu.Unlock()
	require(t, len(sent) == 1 && sent[0] == revocation, what+" was sent to the API, or the proxy did not read the state once: "+strings.Join(sent, " "))
}

// sendCancellable sends a read of the session that waits for the revocation after with a context that cancel ends,
// and requires that the test API keeps it.
func sendCancellable(t *testing.T, f *fixture, session *http.Cookie, after string) (context.CancelFunc, <-chan *httptest.ResponseRecorder) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRequest("GET", origin+apiPrefix+"/records/record-1", nil).WithContext(ctx)
		r.AddCookie(session)
		r.Header.Set("Authz-Revocation-After", after)
		w := httptest.NewRecorder()
		f.backend.ServeHTTP(w, r)
		answer <- w
	}()
	select {
	case w := <-answer:
		cancel()
		require(t, false, "a waiting read that the test cancels later answered "+strconv.Itoa(w.Code)+" and was not kept at the API")
	case <-f.held:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("a waiting read got no answer and was not kept at the API")
	}
	return cancel, answer
}

func TestWaitingRequestsOfAnAPI(t *testing.T) {
	t.Run("ST-SUP-RC02-OC07-T05 The requests that wait on one API stay at most half of its permits, and a read past MaxReadsPerWait on one slot gets 503 revocation_pending and is never sent", func(t *testing.T) {
		f := setup(t)
		first := person(t, f)
		second := person(t, f)
		other := person(t, f)
		// The share of an API with more APIs beside it, whose limit is under MaxReadsPerWait.
		poolAPIs(8*(1+len(f.backend.apis)), &f.backend.main, f.backend.apis)
		permits, waits := cap(f.backend.main.permits), cap(f.backend.main.waits)
		limit := max(1, permits/2)
		// The reads of one session for one revocation share one slot, so they keep a waiting place for each other
		// free place of the wait pool (security review of PR #72, L7).
		shared := limit - (waits - 1)
		require(t, waits >= 2 && shared >= 2 && limit < MaxReadsPerWait, "the API of the fixture has no room to show the limit of its waiting requests")
		f.mu.Lock()
		f.hold, f.held, f.revocationState = make(chan struct{}), make(chan struct{}, 2*MaxReadsPerWait), "pending"
		f.mu.Unlock()
		var answers []<-chan *httptest.ResponseRecorder
		// One session sends as many waiting reads for one revocation as the limit of the API. They wait until the
		// waiting requests and the free places of the wait pool are at the limit; the others get 503 at once.
		kept := 0
		for range limit {
			w, answer := sendWaiting(t, f, first, revocation)
			if w == nil {
				kept++
				answers = append(answers, answer)
				continue
			}
			requireRevocationPending(t, w, "pending", "a read of the session past the waiting places of its slot")
		}
		// While the wait pool has a place, a waiting read of another session gets it: the reads of the first session
		// cannot take the whole limit of the API (security review of PR #72, L7).
		w, answer := sendWaiting(t, f, second, revocation)
		require(t, w == nil, "a waiting read of another session was refused while the wait pool had a place")
		answers = append(answers, answer)
		require(t, kept == shared, "the session kept "+strconv.Itoa(kept)+" waiting reads on its slot, want "+strconv.Itoa(shared))
		// At the limit, a further read of the slot and a read of another session get 503 revocation_pending after one
		// state read, and are never sent: the waiting requests cannot hold the permits of the other users (security
		// review of PR #63, L5).
		for _, test := range []struct {
			session *http.Cookie
			what    string
		}{{first, "a read of the session past half of the permits"}, {second, "a read of another session past half of the permits"}} {
			f.mu.Lock()
			reads := len(f.paths)
			f.mu.Unlock()
			w, _ := sendWaiting(t, f, test.session, revocation)
			require(t, w != nil, test.what+" was sent to the API to wait")
			requireRevocationPending(t, w, "pending", test.what)
			requireNotSent(t, f, reads, revocation, test.what)
		}
		// The other half of the permits stays for the requests that do not wait.
		w = send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{other}, nil)
		require(t, w.Code == 201, "the waiting requests took the permits of a read that does not wait")
		close(f.hold)
		for _, answer := range answers {
			w := <-answer
			require(t, w.Code == 201, "a waiting read did not get its answer")
		}

		// A waiting read that its client cancels gives its waiting place back: with the limit of waiting reads held
		// and then cancelled, a new waiting read of another session waits at the API (security review of PR #72, L8).
		f.mu.Lock()
		f.hold = make(chan struct{})
		f.mu.Unlock()
		var cancels []context.CancelFunc
		answers = nil
		for _, session := range []*http.Cookie{first, second} {
			for range limit {
				if len(cancels) == shared && session == first || len(cancels) == limit {
					break
				}
				cancel, answer := sendCancellable(t, f, session, revocation)
				cancels, answers = append(cancels, cancel), append(answers, answer)
			}
		}
		f.mu.Lock()
		before := len(f.paths)
		f.mu.Unlock()
		w, _ = sendWaiting(t, f, other, revocation)
		require(t, w != nil, "a read past the limit of waiting reads was sent to the API to wait")
		requireRevocationPending(t, w, "pending", "a read past the limit of waiting reads")
		requireNotSent(t, f, before, revocation, "a read past the limit of waiting reads")
		for _, cancel := range cancels {
			cancel()
		}
		for _, answer := range answers {
			select {
			case <-answer:
			case <-time.After(10 * time.Second):
				t.Fatal("a cancelled waiting read did not end")
			}
		}
		w, answer = sendWaiting(t, f, other, revocation)
		require(t, w == nil, "the cancelled waiting reads did not give their waiting places back: a new waiting read was refused")
		close(f.hold)
		require(t, (<-answer).Code == 201, "the waiting read after the cancelled ones did not get its answer")

		// One slot holds at most MaxReadsPerWait reads: with permits and room for more waiting requests on the API, a
		// further read of the session for the revocation gets 503 revocation_pending and is never sent (security
		// review of PR #63, L6).
		f.mu.Lock()
		f.hold, f.held = make(chan struct{}), make(chan struct{}, 2*MaxReadsPerWait)
		f.mu.Unlock()
		f.backend.main.permits, f.backend.main.people = make(chan struct{}, 2*MaxReadsPerWait+2), personShare(2*MaxReadsPerWait+2)
		f.backend.main.sessions.mu.Lock()
		f.backend.main.sessions.limit = MaxReadsPerWait + waits
		f.backend.main.sessions.mu.Unlock()
		answers = nil
		for i := range MaxReadsPerWait {
			w, answer := sendWaiting(t, f, first, revocation)
			require(t, w == nil, "waiting read "+strconv.Itoa(i+1)+" of the slot was not kept at the API")
			answers = append(answers, answer)
		}
		f.mu.Lock()
		reads := len(f.paths)
		f.mu.Unlock()
		w, _ = sendWaiting(t, f, first, revocation)
		require(t, w != nil, "the read past MaxReadsPerWait on one slot was sent to the API to wait")
		requireRevocationPending(t, w, "pending", "the read past MaxReadsPerWait on one slot")
		requireNotSent(t, f, reads, revocation, "the read past MaxReadsPerWait on one slot")
		close(f.hold)
		for _, answer := range answers {
			w := <-answer
			require(t, w.Code == 201, "a waiting read of the slot did not get its answer")
		}
		f.mu.Lock()
		f.hold, f.held, f.revocationState = nil, nil, ""
		f.mu.Unlock()
	})
}

func TestRevocationStateOfAnotherID(t *testing.T) {
	t.Run("ST-SUP-RC02-OC07-T06 A request with no slot whose state read answers for another revocation gets 503 revocation_pending unknown and is never sent", func(t *testing.T) {
		f := setup(t)
		active := person(t, f)
		f.mu.Lock()
		f.hold, f.held, f.revocationState = make(chan struct{}), make(chan struct{}, 2), "complete"
		f.mu.Unlock()
		// The session holds its one slot with a read for the first revocation, so its read for the second revocation
		// has no slot and the proxy reads the state of the second revocation.
		w, first := sendWaiting(t, f, active, revocation)
		require(t, w == nil, "the first waiting read was not kept at the API")
		// A 200 complete for another revocation tells nothing of this one: unknown, never a read with wait=0
		// (security review of PR #63, I6). The answer for its own id lets the read go on with wait=0.
		for _, test := range []struct{ id, what string }{
			{strings.TrimPrefix(revocation, "/authz/revocations/"), "a read whose state read answered complete for another revocation"},
			{"", ""},
		} {
			f.mu.Lock()
			f.revocationID = test.id
			reads := len(f.paths)
			f.mu.Unlock()
			w, _ := sendWaiting(t, f, active, secondRevocation)
			require(t, w != nil, "a read with no slot was sent to the API to wait")
			if test.id != "" {
				requireRevocationPending(t, w, "unknown", test.what)
				requireNotSent(t, f, reads, secondRevocation, test.what)
				continue
			}
			f.mu.Lock()
			prefer := f.requests[len(f.requests)-1].Get("Prefer")
			f.mu.Unlock()
			require(t, w.Code == 201 && prefer == "wait=0", "a read with no slot of a complete revocation was refused or waited")
		}
		close(f.hold)
		require(t, (<-first).Code == 201, "the first waiting read did not get its answer")
		f.mu.Lock()
		f.hold, f.held, f.revocationState, f.revocationID = nil, nil, "", ""
		f.mu.Unlock()
	})
}
