package browser

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// stalled is a request body that never comes.
type stalled struct {
	reads chan struct{}
	stop  chan struct{}
}

func (s stalled) Read([]byte) (int, error) {
	s.reads <- struct{}{}
	<-s.stop
	return 0, io.EOF
}

// sessionsOf gives n sessions of one person.
func sessionsOf(t *testing.T, f *fixture, n int, change func(*session)) []*http.Cookie {
	t.Helper()
	// All sign-ins of the fixture are of one person, and the store limits the sessions of one person too.
	f.backend.store.perPerson = max(MaxSessionsPerPerson, 2*n)
	var all []*http.Cookie
	for range n {
		c, _ := login(t, f)
		changeSession(t, f, c, func(value *session) {
			value.Subject = "busy"
			if change != nil {
				change(value)
			}
		})
		all = append(all, c)
	}
	return all
}

func TestOnePerson(t *testing.T) {
	t.Run("ST-SUP-RC02-OC67-T01 One person who sends slowly in many sessions shuts out nobody else", func(t *testing.T) {
		for _, alone := range []bool{true, false} {
			f := setup(t)
			other, _ := login(t, f)
			places := cap(f.backend.permits)
			want := places - places/8
			if !alone {
				want = places * 3 / 4
				require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{other}, nil).Code == 201, "the other person got no answer")
			}
			busy := sessionsOf(t, f, 4, nil)
			body := stalled{reads: make(chan struct{}, slowClients), stop: make(chan struct{})}
			answers := make(chan *httptest.ResponseRecorder, slowClients)
			tokens := map[*http.Cookie]string{}
			for _, c := range busy {
				tokens[c] = csrfOf(t, f, c)
			}
			for i := range slowClients {
				c := busy[i%len(busy)]
				r := httptest.NewRequest("POST", origin+apiPrefix+"/records", body)
				r.ContentLength = 100
				r.AddCookie(c)
				r.Header.Set("Origin", origin)
				r.Header.Set(CSRFHeader, tokens[c])
				go func() {
					w := httptest.NewRecorder()
					f.backend.ServeHTTP(w, r)
					answers <- w
				}()
				// Each one waits for its body or got its refusal before the next one comes.
				eventually(t, func() bool { return len(body.reads)+len(answers) == i+1 }, "a request of the busy person got no answer and no place")
			}
			require(t, len(body.reads) == want, fmt.Sprintf("one person, alone %t, holds %d places and not %d", alone, len(body.reads), want))
			others(t, f, other, "slow bodies of one person")
			require(t, send(f.backend, "GET", "/auth/session", "", busy[:1], nil).Code == 200, "the busy person got no answer from the reserve")
			for range len(answers) {
				unavailable(t, "a request of the busy person above their share", <-answers)
			}
			close(body.stop)
			for range len(body.reads) {
				<-answers
			}
			require(t, send(f.backend, "GET", apiPrefix+"/records", "", busy[:1], nil).Code == 201, "the places of the busy person did not come back")
		}
	})
	t.Run("ST-SUP-RC02-OC67-T02 One person does not take each place of a slow API, and not each place of the reads that wait", func(t *testing.T) {
		f := setup(t)
		other, _ := login(t, f)
		busy := sessionsOf(t, f, cap(f.backend.main.permits), nil)
		// The other person is there, so the busy one has the part of a person beside others.
		require(t, send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{other}, nil).Code == 201, "the other person got no answer")
		f.mu.Lock()
		f.slow, f.slowGot = make(chan struct{}), make(chan struct{}, slowClients)
		f.mu.Unlock()
		answers := make(chan int, len(busy))
		for i, c := range busy {
			go func() {
				answers <- send(f.backend, "GET", apiPrefix+"/records/slow", "", []*http.Cookie{c}, nil).Code
			}()
			eventually(t, func() bool { return len(f.slowGot)+len(answers) == i+1 }, "a request to the slow API got no answer and no place")
		}
		require(t, len(f.slowGot) == cap(f.backend.main.permits)*3/4, "one person holds another number of places of an API than three quarters")
		require(t, send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{other}, nil).Code == 201, "a slow API of one person shut out another person")
		close(f.slow)
		for range busy {
			<-answers
		}
		f.mu.Lock()
		f.slow = nil
		f.hold, f.held, f.revocationState = make(chan struct{}), make(chan struct{}, slowClients), "pending"
		f.mu.Unlock()
		waits := cap(f.backend.main.waits)
		kept := 0
		var waiting []<-chan *httptest.ResponseRecorder
		for _, c := range busy[:waits] {
			if w, answer := sendWaiting(t, f, c, revocation); w == nil {
				kept++
				waiting = append(waiting, answer)
			}
		}
		require(t, kept == max(1, waits*3/4) && kept < waits, "one person holds each place of the reads that wait")
		w, answer := sendWaiting(t, f, other, revocation)
		require(t, w == nil, "a read that waits of another person found no place")
		close(f.hold)
		for _, a := range append(waiting, answer) {
			require(t, (<-a).Code == 201, "a read that waited got no answer")
		}
	})
	t.Run("ST-SUP-RC02-OC67-T03 One person with many slow renewals and made-up codes stops no renewal of another person", func(t *testing.T) {
		// Without the codes the person reaches the renewals from the places of the session route too.
		for _, made := range []int{MaxLoginExchanges, 0} {
			f := setup(t)
			other := dueSession(t, f)
			busy := sessionsOf(t, f, 2*MaxRenewals, func(value *session) {
				value.Refresh, value.AccessExpires = "limited", time.Now().Add(-time.Minute).Unix()
			})
			hold := make(chan struct{})
			f.oidc.mu.Lock()
			f.oidc.limited, f.oidc.holdCodes = map[string]time.Duration{"limited": 3 * time.Second}, hold
			f.oidc.mu.Unlock()
			codes, _, _ := f.oidc.counts()
			callbacks := make(chan int, made)
			for range made {
				c, target := startLogin(t, f)
				go func() { callbacks <- comeBack(f.backend, withCode(target, "made-up"), c).Code }()
			}
			eventually(t, func() bool { n, _, _ := f.oidc.counts(); return n == codes+made }, "the callbacks did not reach the provider")
			_, before, _ := f.oidc.counts()
			answers := make(chan int, len(busy))
			for i, c := range busy {
				path := []string{apiPrefix + "/records", "/auth/session"}[i%2]
				go func() { answers <- send(f.backend, "GET", path, "", []*http.Cookie{c}, nil).Code }()
			}
			eventually(t, func() bool { _, n, _ := f.oidc.counts(); return n > before && int(n-before)+len(answers) == len(busy) }, "the busy person got no place")
			require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{other}, nil).Code == 201, "another person could not renew")
			close(hold)
			for range made {
				require(t, <-callbacks == 502, "a made-up code did not fail")
			}
			for range busy {
				require(t, <-answers == 503, "a slow renewal of the busy person did not keep the session")
			}
		}
	})
}
