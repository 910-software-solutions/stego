package browser

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// eventually waits until the condition is true.
func eventually(t *testing.T, condition func() bool, message string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !condition(); time.Sleep(2 * time.Millisecond) {
		require(t, time.Now().Before(deadline), message)
	}
}

// unavailable checks an answer that asks the browser to try again and changes no cookie.
func unavailable(t *testing.T, name string, w *httptest.ResponseRecorder) {
	t.Helper()
	require(t, w.Code == 503 && w.Header().Get("Retry-After") == "1", name+": the answer is not 503 with Retry-After")
	require(t, len(w.Result().Cookies()) == 0, name+": the answer changed a cookie")
}

// kept checks that a session is stored as it was: not claimed, and with its refresh token.
func kept(t *testing.T, f *fixture, name string, active *http.Cookie) {
	t.Helper()
	value, state, _, err := f.backend.store.read(context.Background(), active.Value)
	require(t, err == nil && state == "active" && value.Refresh == "initial-refresh-value", name+": the session was removed, claimed or changed")
}

// person gives a session of a person of its own.
func person(t *testing.T, f *fixture) *http.Cookie {
	t.Helper()
	active, _ := login(t, f)
	subject, _ := randomValue()
	changeSession(t, f, active, func(value *session) { value.Subject = subject })
	return active
}

// dueSession gives a session of a person of its own, whose next request renews the token.
func dueSession(t *testing.T, f *fixture) *http.Cookie {
	t.Helper()
	active, _ := login(t, f)
	subject, _ := randomValue()
	changeSession(t, f, active, func(value *session) {
		value.Subject, value.AccessExpires = subject, time.Now().Add(-time.Minute).Unix()
	})
	return active
}

func changeSession(t *testing.T, f *fixture, active *http.Cookie, change func(*session)) {
	t.Helper()
	value, _, _, err := f.backend.store.read(context.Background(), active.Value)
	require(t, err == nil, "the session cannot be read")
	change(&value)
	payload, err := f.backend.store.seal(active.Value, value)
	require(t, err == nil, "the session cannot be sealed")
	hash, _ := sessionHash(active.Value)
	_, err = f.db.Exec("UPDATE public.stego_browser_sessions SET payload=$2 WHERE id_hash=$1", hash, payload)
	require(t, err == nil, "the session cannot be stored")
}

// holdRenewals fills each place that an instance has at the provider with the renewal of a session, and gives the
// function that ends them.
func holdRenewals(t *testing.T, f *fixture, b *Backend) func() {
	t.Helper()
	var due []*http.Cookie
	for range MaxRenewals {
		due = append(due, dueSession(t, f))
	}
	_, before, _ := f.oidc.counts()
	_, release := f.oidc.pauseRefresh()
	answers := make(chan int, len(due))
	for _, c := range due {
		go func() { answers <- send(b, "GET", "/auth/session", "", []*http.Cookie{c}, nil).Code }()
	}
	eventually(t, func() bool { _, refreshes, _ := f.oidc.counts(); return refreshes == before+MaxRenewals }, "the renewals did not reach the provider")
	return func() {
		t.Helper()
		close(release)
		for range due {
			require(t, <-answers == 200, "a renewal that waited failed")
		}
	}
}

// endPauses does what the time does: no renewal waits any more (ST-SUP-RC02-OC64-T05 to T07).
func endPauses(b *Backend) {
	b.away.mu.Lock()
	defer b.away.mu.Unlock()
	b.away.until = time.Time{}
	clear(b.away.people)
}

// holdProvider fills each place that an instance has at the provider, and gives the function that ends the requests.
func holdProvider(t *testing.T, f *fixture, b *Backend) func() {
	t.Helper()
	_, before, _ := f.oidc.counts()
	_, release := f.oidc.pauseRefresh()
	answers := make(chan error, ProviderRequests)
	for range ProviderRequests {
		go func() {
			_, err := b.provider.tokens(context.Background(), url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"initial-refresh-value"}})
			answers <- err
		}()
	}
	eventually(t, func() bool { _, refreshes, _ := f.oidc.counts(); return refreshes == before+ProviderRequests }, "the requests did not reach the provider")
	return func() {
		t.Helper()
		close(release)
		for range ProviderRequests {
			require(t, <-answers == nil, "a request that waited failed")
		}
	}
}

func withCode(target, code string) string {
	u, _ := url.Parse(target)
	q := u.Query()
	q.Set("code", code)
	u.RawQuery = q.Encode()
	return u.RequestURI()
}

func TestRenewalNotSent(t *testing.T) {
	t.Run("ST-SUP-RC02-OC64-T01 A renewal that finds no place at the provider keeps the session", func(t *testing.T) {
		f := setup(t)
		mine := dueSession(t, f)
		end := holdRenewals(t, f, f.backend)
		_, before, _ := f.oidc.counts()
		for _, path := range []string{"/auth/session", apiPrefix + "/records"} {
			unavailable(t, path, send(f.backend, "GET", path, "", []*http.Cookie{mine}, nil))
			kept(t, f, path, mine)
		}
		end()
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{mine}, nil).Code == 201, "the session did not go on")
		_, after, _ := f.oidc.counts()
		require(t, after == before+1, "the kept session did not renew one time")
	})
	t.Run("ST-SUP-RC02-OC64-T02 A renewal that the provider did not take keeps the session", func(t *testing.T) {
		f := setup(t)
		closed := httptest.NewTLSServer(http.NotFoundHandler())
		closed.Close()
		// A listener that never answers the TLS handshake.
		silent, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		options, metadata := f.backend.provider.options, f.backend.provider.metadata
		for name, change := range map[string]func(){
			"no connection": func() { f.backend.provider.metadata.Token = closed.URL + "/token" },
			// The test certificate names 127.0.0.1 and not localhost.
			"another certificate": func() {
				f.backend.provider.metadata.Token = strings.Replace(metadata.Token, "127.0.0.1", "localhost", 1)
			},
			"no client secret":   func() { f.backend.provider.options.SecretFile = t.TempDir() + "/none" },
			"too many requests":  func() { f.oidc.setMode("status-429") },
			"a 502 of a proxy":   func() { f.oidc.setMode("status-502") },
			"a 503 of a proxy":   func() { f.oidc.setMode("status-503") },
			"the caller is gone": func() { f.backend.provider.metadata.Token = "https://" + silent.Addr().String() + "/token" },
			"no CA certificates": func() {
				f.backend.provider.transport.mu.Lock()
				defer f.backend.provider.transport.mu.Unlock()
				f.backend.provider.transport.ca = t.TempDir() + "/none"
				f.backend.provider.metadata.Token = strings.Replace(metadata.Token, "127.0.0.1", "[::1]", 1)
			},
		} {
			mine := dueSession(t, f)
			_, before, _ := f.oidc.counts()
			change()
			ctx, cancel := context.WithCancel(context.Background())
			if name == "the caller is gone" {
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			r := httptest.NewRequestWithContext(ctx, "GET", origin+apiPrefix+"/records", nil)
			r.AddCookie(mine)
			w := httptest.NewRecorder()
			f.backend.ServeHTTP(w, r)
			cancel()
			unavailable(t, name, w)
			kept(t, f, name, mine)
			f.backend.provider.options, f.backend.provider.metadata = options, metadata
			f.backend.provider.transport.mu.Lock()
			f.backend.provider.transport.ca = f.options.IssuerCA
			f.backend.provider.transport.mu.Unlock()
			f.oidc.setMode("")
			endPauses(f.backend)
			require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{mine}, nil).Code == 201, name+": the session did not go on")
			_, after, _ := f.oidc.counts()
			require(t, after-before <= 2, name+": the renewal went to the provider too often")
		}
	})
	t.Run("ST-SUP-RC02-OC64-T03 A renewal that was not sent brings no session back after the sign-out", func(t *testing.T) {
		f := setup(t)
		mine := dueSession(t, f)
		rows := sessionRows(t, f)
		ctx := context.Background()
		_, err := f.backend.store.claimRefresh(ctx, mine.Value)
		require(t, err == nil && f.backend.store.remove(ctx, mine.Value) == nil, "the sign-out failed")
		require(t, errors.Is(f.backend.store.releaseRefresh(ctx, mine.Value), errSession), "the release found the removed session")
		require(t, sessionRows(t, f) == rows-1, "the release brought the session back")
	})
}

func TestCutAnswer(t *testing.T) {
	t.Run("ST-SUP-RC02-OC10-T03 A renewal or a code whose answer is lost is not taken for one that was not sent", func(t *testing.T) {
		f := setup(t)
		for i, mode := range []string{"cut", "status-500", "status-504"} {
			mine := dueSession(t, f)
			c, target := startLogin(t, f)
			f.oidc.setMode(mode)
			exchanges, refreshes, _ := f.oidc.counts()
			w := comeBack(f.backend, target, c)
			require(t, w.Code == 502 && cookie(t, w, LoginCookie).MaxAge == -1, mode+": a lost answer to a code did not end the login")
			for range 2 {
				require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{mine}, nil).Code == 401, mode+": a session stays after a lost answer to its renewal")
			}
			e, r, _ := f.oidc.counts()
			require(t, e == exchanges+1 && r == refreshes+1, mode+": a request with a lost answer was sent again")
			// Only the row of the first login of each session is left (ST-SUP-RC02-OC24), and the list of the one person.
			require(t, sessionRows(t, f) == i+2, mode+": a lost answer left a row")
			f.oidc.setMode("")
		}
	})
}

func TestLoginExchangePlaces(t *testing.T) {
	t.Run("ST-SUP-RC02-OC65-T01 Made-up codes leave places for the renewals, and a login that finds none goes on later", func(t *testing.T) {
		f := setup(t)
		mine := dueSession(t, f)
		person, back := startLogin(t, f)
		type start struct {
			cookie *http.Cookie
			target string
		}
		var starts []start
		for range 20 {
			c, target := startLogin(t, f)
			starts = append(starts, start{c, withCode(target, "made-up")})
		}
		f.oidc.mu.Lock()
		hold := make(chan struct{})
		f.oidc.holdCodes = hold
		f.oidc.mu.Unlock()
		before, _, _ := f.oidc.counts()
		answers := make(chan *httptest.ResponseRecorder, len(starts))
		for _, s := range starts {
			go func() { answers <- comeBack(f.backend, s.target, s.cookie) }()
		}
		for range len(starts) - MaxLoginExchanges {
			select {
			case w := <-answers:
				unavailable(t, "a callback with no place", w)
			case <-time.After(5 * time.Second):
				t.Fatal("the callbacks take more than their places at the provider")
			}
		}
		eventually(t, func() bool { n, _, _ := f.oidc.counts(); return n == before+MaxLoginExchanges }, "the callbacks did not reach the provider")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{mine}, nil).Code == 201, "made-up codes ended the session of another person")
		unavailable(t, "the login of another person", comeBack(f.backend, back, person))
		f.oidc.mu.Lock()
		f.oidc.holdCodes = nil
		f.oidc.mu.Unlock()
		close(hold)
		for range MaxLoginExchanges {
			require(t, (<-answers).Code == 502, "a made-up code did not fail")
		}
		require(t, comeBack(f.backend, back, person).Code == 303, "the login of another person was lost")
	})
	t.Run("ST-SUP-RC02-OC65-T02 A login whose code was not sent goes on with the same callback", func(t *testing.T) {
		f := setup(t)
		c, target := startLogin(t, f)
		end := holdProvider(t, f, f.backend)
		rows := sessionRows(t, f)
		unavailable(t, "no place at the provider", comeBack(f.backend, target, c))
		require(t, sessionRows(t, f) == rows, "a login that was not sent left a row")
		end()
		for _, mode := range []string{"status-429", "status-502", "status-503"} {
			f.oidc.setMode(mode)
			unavailable(t, mode, comeBack(f.backend, target, c))
		}
		f.oidc.setMode("")
		metadata := f.backend.provider.metadata
		f.backend.provider.metadata.Token = strings.Replace(metadata.Token, "127.0.0.1", "localhost", 1)
		unavailable(t, "another certificate", comeBack(f.backend, target, c))
		f.backend.provider.metadata = metadata
		require(t, comeBack(f.backend, target, c).Code == 303, "the login did not go on")
	})
	t.Run("ST-SUP-RC02-OC65-T03 The keys of the provider load while each place is taken", func(t *testing.T) {
		f := setup(t)
		// This instance never loaded the keys.
		fresh := f.start(t)
		end := holdProvider(t, f, fresh)
		now := time.Now().Unix()
		token := oauthTokens{Access: "access", ID: f.oidc.sign(map[string]any{"iss": f.oidc.server.URL, "aud": clientID, "sub": "owner-a", "iat": now, "exp": now + 300, "nonce": "one"}), Expires: 300}
		_, err := fresh.provider.accept(context.Background(), token, "one", fresh.config.RolesClaim, nil, 0)
		end()
		require(t, err == nil, "a good identity token was refused because the keys did not load")
	})
}
