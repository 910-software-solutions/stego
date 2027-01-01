package browser

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// sessionRows counts the rows of the session store.
func sessionRows(t *testing.T, f *fixture) int {
	t.Helper()
	var count int
	if err := f.db.QueryRow("SELECT count(*) FROM public.stego_browser_sessions").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// comeBack sends the callback of the provider with the cookies of a browser.
func comeBack(b *Backend, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return send(b, "GET", target, "", cookies, http.Header{"Sec-Fetch-Site": {"cross-site"}})
}

// refused checks that a callback answers 400, sets no session cookie and sends no code to the provider.
func refused(t *testing.T, f *fixture, b *Backend, name, target string, cookies ...*http.Cookie) {
	t.Helper()
	before, _, _ := f.oidc.counts()
	w := comeBack(b, target, cookies...)
	after, _, _ := f.oidc.counts()
	require(t, w.Code == 400 && len(w.Result().Cookies()) == 0, name+": the callback was not refused")
	require(t, after == before, name+": the refused callback sent the code to the provider")
}

func loginCookie(value string) *http.Cookie { return &http.Cookie{Name: LoginCookie, Value: value} }

func TestLoginStarts(t *testing.T) {
	t.Run("ST-SUP-RC02-OC33-T01 A flood of started logins stops no other login and stores nothing", func(t *testing.T) {
		f := setup(t)
		waiting, target := startLogin(t, f)
		// A program can write Sec-Fetch-Site itself. 1,001 starts are more than the store once held.
		for i := range 1001 {
			w := send(f.backend, "GET", "/auth/login", "", nil, http.Header{"Sec-Fetch-Site": {"none"}})
			if w.Code != 302 {
				t.Fatalf("start %d of the flood got %d: a stranger stopped each new login", i+1, w.Code)
			}
		}
		require(t, sessionRows(t, f) == 0, "a started login left a row")
		// The login that waited and a new login both end well.
		require(t, comeBack(f.backend, target, waiting).Code == 303, "the flood ended a login that waited")
		login(t, f)
	})
	t.Run("ST-SUP-RC02-OC33-T02 A made-up code leaves no row, also when the caller goes away", func(t *testing.T) {
		f := setup(t)
		for range 20 {
			c, target := startLogin(t, f)
			u, _ := url.Parse(target)
			q := u.Query()
			q.Set("code", "made-up")
			u.RawQuery = q.Encode()
			require(t, comeBack(f.backend, u.RequestURI(), c).Code == 502, "a made-up code did not fail at the provider")
			require(t, sessionRows(t, f) == 0, "a made-up code left a row")
			// The caller is gone before the claim and before the exchange.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			r := httptest.NewRequestWithContext(ctx, "GET", origin+u.RequestURI(), nil)
			r.AddCookie(c)
			f.backend.ServeHTTP(httptest.NewRecorder(), r)
			require(t, sessionRows(t, f) == 0, "a caller that went away left a row")
		}
	})
	t.Run("ST-SUP-RC02-OC33-T03 The login cookie fits in a browser with the longest return path", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		for _, c := range []struct{ name, path, want string }{
			{"longest", "/records/record-1?q=" + strings.Repeat("a", 2048-20), ""},
			{"many parameters", "/records/record-1?" + strings.Repeat("a=b&", 60), ""},
			{"longer when it is encoded", "/records/record-1?" + strings.Repeat("&", 2000), "/"},
		} {
			if c.want == "" {
				c.want = c.path
			}
			require(t, f.backend.returnPath(c.path) == c.path, c.name+": the return path is not a declared route")
			w := send(f.backend, "GET", "/auth/login?"+url.Values{"return_to": {c.path}}.Encode(), "", []*http.Cookie{active}, http.Header{"Sec-Fetch-Site": {"same-origin"}})
			require(t, w.Code == 302, c.name+": the login did not start")
			for _, header := range w.Result().Header.Values("Set-Cookie") {
				require(t, len(header) <= 4096, c.name+": the login cookie is longer than a browser keeps")
			}
			_, value, err := f.backend.store.pendingLogin(context.Background(), cookie(t, w, LoginCookie).Value, "login")
			require(t, err == nil && value.ReturnTo == c.want && value.Previous == active.Value, c.name+": the login lost its return path or its session")
		}
	})
	t.Run("ST-SUP-RC02-OC33-T04 A used login takes no place from a session, and the limit of the sessions holds", func(t *testing.T) {
		f := setup(t)
		fill := func(state string, from, to int) {
			t.Helper()
			// One bounded insert reaches the fixed capacity without a request load test.
			if _, err := f.db.Exec("INSERT INTO public.stego_browser_sessions(id_hash,payload,state,expires_at) SELECT decode(md5(i::text)||md5('fixture-'||i::text),'hex'),$1,$2,CURRENT_TIMESTAMP+INTERVAL '1 minute' FROM generate_series($3::int,$4::int) AS i", []byte(usedLogin), state, from, to); err != nil {
				t.Fatal(err)
			}
		}
		fill("login", 1, 10000)
		login(t, f)
		fill("active", 10001, 19999)
		c, target := startLogin(t, f)
		rows := sessionRows(t, f)
		require(t, comeBack(f.backend, target, c).Code == 503, "the limit of the sessions does not hold")
		require(t, sessionRows(t, f) == rows+1, "the refused session left more than the row of its used login")
	})
}

func TestLoginCookie(t *testing.T) {
	t.Run("ST-SUP-RC02-OC24-T02 The callback takes only the unchanged login cookie of the browser that started", func(t *testing.T) {
		f := setup(t)
		c, target := startLogin(t, f)
		other, otherTarget := startLogin(t, f)
		id, sealed, _ := strings.Cut(c.Value, ".")
		otherID, otherSealed, _ := strings.Cut(other.Value, ".")
		require(t, len(id) == 43 && sealed != "", "the login cookie holds no sealed record")
		payload, err := base64.RawURLEncoding.DecodeString(sealed)
		if err != nil {
			t.Fatal(err)
		}
		_, value, err := f.backend.store.pendingLogin(context.Background(), c.Value, "login")
		if err != nil {
			t.Fatal(err)
		}
		for name, private := range map[string]string{"state": value.State, "verifier": value.Verifier, "nonce": value.Nonce, "return path": value.ReturnTo} {
			require(t, private != "" && !bytes.Contains(payload, []byte(private)) && !strings.Contains(c.Value, private), "the login cookie shows its "+name)
		}
		refused(t, f, f.backend, "no cookie", target)
		refused(t, f, f.backend, "another browser", target, other)
		refused(t, f, f.backend, "the first of two tabs", target, other)
		refused(t, f, f.backend, "two login cookies", target, c, c)
		refused(t, f, f.backend, "the ID alone", target, loginCookie(id))
		refused(t, f, f.backend, "the record alone", target, loginCookie("."+sealed))
		refused(t, f, f.backend, "an empty record", target, loginCookie(id+"."))
		refused(t, f, f.backend, "the ID of another login", target, loginCookie(otherID+"."+sealed))
		refused(t, f, f.backend, "the record of another login", otherTarget, loginCookie(id+"."+otherSealed))
		refused(t, f, f.backend, "an oversize record", target, loginCookie(c.Value+strings.Repeat("A", maxLoginCookie)))
		for at := range payload {
			changed := bytes.Clone(payload)
			changed[at] ^= 1
			refused(t, f, f.backend, "a changed record", target, loginCookie(id+"."+base64.RawURLEncoding.EncodeToString(changed)))
		}
		// A record that the session key sealed is not a login, and the record of a login is not a session.
		session, err := f.backend.store.seal(id, value)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, f, f.backend, "a record of the session key", target, loginCookie(id+"."+base64.RawURLEncoding.EncodeToString(session)))
		_, err = f.backend.store.open(id, payload)
		require(t, errors.Is(err, errSession), "the session key opens the record of a login")
		// Each login has a key of its own, so a flood of starts wears no key that another record has.
		otherKeys, err := f.backend.store.loginKeys(otherID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = openWith(otherKeys, id, payload)
		require(t, errors.Is(err, errSession), "the key of another login opens this one")
		value.Expires = time.Now().Unix()
		expired, err := f.backend.store.startLogin(value)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, f, f.backend, "an expired login", target, loginCookie(expired))
		value.Expires, value.Kind = time.Now().Add(time.Minute).Unix(), "active"
		kind, err := f.backend.store.startLogin(value)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, f, f.backend, "a record of another kind", target, loginCookie(kind))
		require(t, sessionRows(t, f) == 0, "a refused callback left a row")
		// No refusal used the login: each browser still ends its own.
		require(t, comeBack(f.backend, target, c).Code == 303 && comeBack(f.backend, otherTarget, other).Code == 303, "a refused callback used the login")
	})
	t.Run("ST-SUP-RC02-OC24-T03 A login that the provider accepted never comes back", func(t *testing.T) {
		f := setup(t)
		second := f.start(t)
		c, target := startLogin(t, f)
		w := comeBack(f.backend, target, c)
		require(t, w.Code == 303 && cookie(t, w, LoginCookie).MaxAge == -1, "the login failed or kept its cookie")
		active := cookie(t, w, SessionCookie)
		replay := func(name string) {
			t.Helper()
			refused(t, f, f.backend, name, target, c)
			refused(t, f, second, name+", on another instance", target, c)
		}
		replay("a replay")
		// The ID of the used login is no session and no login.
		id, _, _ := strings.Cut(c.Value, ".")
		require(t, strings.Contains(send(f.backend, "GET", "/auth/session", "", []*http.Cookie{{Name: SessionCookie, Value: id}}, nil).Body.String(), `"authenticated":false`), "the row of a used login is a session")
		refused(t, f, f.backend, "the ID of a used login", target, loginCookie(id))
		csrf := csrfOf(t, f, active)
		require(t, send(second, "POST", "/auth/logout", "", []*http.Cookie{active}, mutationHeaders(csrf)).Code == 204, "the sign-out failed")
		replay("a replay after the sign-out")
		// The row outlives the login by a margin for clocks that differ, and the sweep keeps it until then.
		var margin bool
		if err := f.db.QueryRow("SELECT bool_and(expires_at>CURRENT_TIMESTAMP+make_interval(secs=>$1)) FROM public.stego_browser_sessions WHERE state='login'", (loginLifetime + usedLoginSkew - time.Minute).Seconds()).Scan(&margin); err != nil {
			t.Fatal(err)
		}
		require(t, margin && f.backend.store.sweep(context.Background()) == nil, "the row of a used login ends too early")
		replay("a replay after the sweep")
		// The provider accepted the code, and the identity token is refused: the login is used too.
		f.oidc.setMode("nonce")
		c, target = startLogin(t, f)
		require(t, comeBack(f.backend, target, c).Code == 502, "a wrong nonce was accepted")
		f.oidc.setMode("")
		replay("a replay after a refused identity token")
	})
	t.Run("ST-SUP-RC02-OC24-T04 A login that a release before started ends once, and that release refuses a new one", func(t *testing.T) {
		f := setup(t)
		second := f.start(t)
		// The start of browser-backend 4.24.0: one row, and a cookie with only its ID.
		c, target := startLogin(t, f)
		_, value, err := f.backend.store.pendingLogin(context.Background(), c.Value, "login")
		if err != nil {
			t.Fatal(err)
		}
		id, _ := randomValue()
		hash, _ := sessionHash(id)
		payload, err := f.backend.store.seal(id, value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.Exec("INSERT INTO public.stego_browser_sessions(id_hash,payload,state,expires_at) VALUES($1,$2,'login',$3)", hash, payload, time.Unix(value.Expires, 0)); err != nil {
			t.Fatal(err)
		}
		old := loginCookie(id)
		u, _ := url.Parse(target)
		q := u.Query()
		q.Set("state", "wrong")
		u.RawQuery = q.Encode()
		refused(t, f, f.backend, "a wrong state", u.RequestURI(), old)
		require(t, comeBack(second, target, old).Code == 303, "a login of the release before failed")
		refused(t, f, f.backend, "a replay of a login of the release before", target, old)
		// 4.24.0 reads the cookie of a login with cookieID, which gives no ID for a sealed one, so it answers 400.
		r := httptest.NewRequest("GET", origin+target, nil)
		r.AddCookie(c)
		require(t, cookieID(r, LoginCookie) == "", "the release before reads a sealed login as an ID")
	})
	t.Run("ST-SUP-RC02-OC24-T05 A login survives a change of the session key while the old key stays in the ring", func(t *testing.T) {
		f := setup(t)
		oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
		withKeys := func(keys ...[]byte) *Backend {
			t.Helper()
			f.options.KeyFile = privateFile(t, "ring", keyRing(t, keys...))
			return f.start(t)
		}
		f.backend = withKeys(oldKey)
		c, target := startLogin(t, f)
		refused(t, f, withKeys(newKey), "a removed key", target, c)
		require(t, comeBack(withKeys(newKey, oldKey), target, c).Code == 303, "a key change ended a login that waited")
	})
}
