package browser

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// signInAt signs a person in at the further provider and gives the session cookie.
func (f *attachFixture) signInAt(t *testing.T, more string, cookies ...*http.Cookie) *http.Cookie {
	t.Helper()
	pending, target := f.startAt(t, more, cookies...)
	w := f.back(target, pending)
	require(t, w.Code == 303 && w.Header().Get("Location") == "/records/record-1", "the login gave "+strconv.Itoa(w.Code)+" "+w.Body.String())
	return cookie(t, w, SessionCookie)
}

func (f *attachFixture) startAt(t *testing.T, more string, cookies ...*http.Cookie) (*http.Cookie, string) {
	t.Helper()
	w := send(f.backend, "GET", "/auth/login?provider=other&return_to=%2Frecords%2Frecord-1"+more, "", cookies, http.Header{"Sec-Fetch-Site": {"same-origin"}})
	require(t, w.Code == 302 && strings.HasPrefix(w.Header().Get("Location"), f.other.server.URL+"/"), "the login did not go to the provider: "+strconv.Itoa(w.Code))
	return cookie(t, w, LoginCookie), visit(t, f.other, w.Header().Get("Location"))
}

// token gives the credential of the last request at the API.
func (f *attachFixture) token() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1].Get("Authorization")
}

func TestFurtherLogin(t *testing.T) {
	t.Run("ST-SUP-RC02-OC71-T01 A person signs in at a further provider, which renews and ends the session", func(t *testing.T) {
		f := setupAttach(t)
		active := f.signInAt(t, "")
		require(t, f.works(active) && f.token() == "Bearer "+secondToken, "the API got another token")
		expireAccess(t, f.fixture, active)
		require(t, f.works(active) && f.token() == "Bearer refreshed-access-value", "the session was not renewed")
		_, renewals, _ := f.other.counts()
		exchanges, mainRenewals, _ := f.oidc.counts()
		require(t, renewals == 1 && mainRenewals == 0 && exchanges == 0, "the main provider got a request of the other one")
		require(t, send(f.backend, "POST", "/auth/logout", "", []*http.Cookie{active}, mutationHeaders(csrfOf(t, f.fixture, active))).Code == 204, "the sign-out failed")
		_, _, revokes := f.other.counts()
		_, _, mainRevokes := f.oidc.counts()
		require(t, revokes == 1 && mainRevokes == 0 && !f.works(active), "the token was not given back to its provider")
		require(t, send(f.backend, "GET", "/auth/login?provider=main", "", nil, http.Header{"Sec-Fetch-Site": {"same-origin"}}).Code == 404, "a login went to a provider with no client")
	})

	t.Run("ST-SUP-RC02-OC71-T02 The API gets the identity token, and the access token is the one to give back", func(t *testing.T) {
		f := setupAttach(t, "  accept_id_token: true\n")
		active := f.signInAt(t, "")
		require(t, f.works(active) && strings.Count(f.token(), ".") == 2, "the API did not get the identity token")
		value, _, _, err := f.backend.store.read(t.Context(), active.Value)
		require(t, err == nil && value.Held == secondToken && value.AccessExpires <= time.Now().Add(5*time.Minute).Unix(), "the session holds the wrong token or time")
		expireAccess(t, f.fixture, active)
		require(t, !f.works(active), "a renewal with no identity token kept the session")
	})

	t.Run("ST-SUP-RC02-OC71-T03 One subject at two providers is two persons", func(t *testing.T) {
		f := setupAttach(t)
		f.backend.store.perPerson = 1
		main, _ := login(t, f.fixture)
		other := f.signInAt(t, "")
		require(t, f.works(main) && f.works(other), "the session of one person ended that of another")
		again := f.signInAt(t, "")
		require(t, f.works(main) && !f.works(other) && f.works(again), "the limit of the sessions counts the wrong person")
		// A sign-in again of the first one that comes back as the other does not get the page of the first.
		f.backend.store.perPerson = 50
		pending, target := f.startAt(t, "&max_age=900", main)
		w := f.back(target, pending)
		require(t, w.Code == 303 && w.Header().Get("Location") == "/", "another person came to the page of the first")
	})

	t.Run("ST-SUP-RC02-OC71-T04 A login ends only at the address of its own provider", func(t *testing.T) {
		f := setupAttach(t)
		pending, target := f.startAt(t, "")
		mainPending, mainTarget := startLogin(t, f.fixture)
		query, mainQuery := target[strings.Index(target, "?"):], mainTarget[strings.Index(mainTarget, "?"):]
		bare := func(query string) string {
			values, _ := url.ParseQuery(query[1:])
			values.Del("iss")
			return "?" + values.Encode()
		}
		for name, c := range map[string]struct {
			target string
			cookie *http.Cookie
		}{
			"the other one at the main address":            {"/auth/callback" + query, pending},
			"the other one there with no issuer":           {"/auth/callback" + bare(query), pending},
			"the main one at the other address":            {attachPrefix + "other" + mainQuery, mainPending},
			"the main one there with no issuer":            {attachPrefix + "other" + bare(mainQuery), mainPending},
			"a login in the cookie of an addition":         {target, &http.Cookie{Name: AttachCookie, Value: pending.Value}},
			"the other one with the login of the main one": {target, mainPending},
			"the main one with the login of the other one": {mainTarget, pending},
		} {
			w := f.back(c.target, c.cookie)
			require(t, w.Code == 400, name+" gave "+strconv.Itoa(w.Code))
		}
		exchanges, _, _ := f.other.counts()
		mainExchanges, _, _ := f.oidc.counts()
		require(t, exchanges == 0 && mainExchanges == 0, "a code went to a provider")
		require(t, f.back(target, pending).Code == 303 && f.back(mainTarget, mainPending).Code == 303, "a good login failed")
	})

	t.Run("ST-SUP-RC02-OC71-T05 A sign-in again goes to the provider of the session, and so does an addition from it", func(t *testing.T) {
		f := setupAttach(t)
		active := f.signInAt(t, "")
		f.refuse(401, oldSignIn)
		w := send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil)
		require(t, w.Code == 401 && strings.Contains(w.Body.String(), `"login_url":"/auth/login?max_age=900\u0026provider=other"`), "the link goes to another provider: "+w.Body.String())
		f.refuse(201)
		pending, address := f.begin(t, active, csrfOf(t, f.fixture, active))
		ended(t, f.back(visit(t, f.other, address), pending), "attached")
		require(t, f.by[0] == "Bearer "+secondToken && f.works(active), "the addition used another session")
	})

	t.Run("ST-SUP-RC02-OC71-T06 A provider that is away holds back only its own people, and a release before asks for a new login", func(t *testing.T) {
		f := setupAttach(t)
		main, _ := login(t, f.fixture)
		other := f.signInAt(t, "")
		value, _, _, err := f.backend.store.read(t.Context(), other.Value)
		require(t, err == nil && value.Kind != "active", "a release before would send this session to the main provider")
		expireAccess(t, f.fixture, main)
		expireAccess(t, f.fixture, other)
		f.other.setMode("status-503")
		w := send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{other}, nil)
		require(t, w.Code == 503 && w.Header().Get("Retry-After") == "1", "a provider that is away ended a session")
		require(t, f.works(main), "the people of the main provider wait for the other one")
		f.other.setMode("")
		f.backend.providers[0].away = providerAway{}
		require(t, f.works(other), "the session did not come back with its provider")
		// A provider that left the list ends its sessions, and never gives them to another one.
		f.backend.providers = nil
		require(t, f.works(other), "a session ended before its token did")
		expireAccess(t, f.fixture, other)
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{other}, nil).Code == 401, "a session of a provider that left was renewed")
	})
}
