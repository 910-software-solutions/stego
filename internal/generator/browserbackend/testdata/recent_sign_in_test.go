package browser

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const oldSignIn = `Bearer error="insufficient_user_authentication", max_age="900"`

// refuse sets the answer of the test API: the status and its challenges.
func (f *fixture) refuse(status int, challenge ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.challenge = status, challenge
}

// signInLink checks the answer to a request with an old sign-in and gives its login_url.
func signInLink(t *testing.T, w *httptest.ResponseRecorder, age string) string {
	t.Helper()
	var body struct {
		Error  string `json:"error"`
		Login  string `json:"login_url"`
		Status int    `json:"statusCode"`
	}
	require(t, w.Code == 401 && json.Unmarshal(w.Body.Bytes(), &body) == nil, "an old sign-in did not answer 401")
	require(t, body.Error == "sign_in_not_recent" && body.Login == "/auth/login?max_age="+age && body.Status == 401, "the answer to an old sign-in is "+w.Body.String())
	require(t, w.Header().Get("WWW-Authenticate") == `Bearer error="insufficient_user_authentication", max_age="`+age+`"` && w.Header().Get("Cache-Control") == "no-store", "the answer to an old sign-in has the wrong headers")
	require(t, w.Header().Get("ETag") == "" && !strings.Contains(w.Body.String(), "record-1"), "the refusal of the API reached the browser")
	require(t, len(w.Result().Cookies()) == 0, "an old sign-in changed a cookie")
	return body.Login
}

// follow opens a login link as the page does, goes to the provider and back, and gives the answer of the callback.
func follow(t *testing.T, f *fixture, link string, active *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return goBack(t, f, link, active, func() {})
}

// goBack is follow with a step between the start of the login and its callback.
func goBack(t *testing.T, f *fixture, link string, active *http.Cookie, between func()) *httptest.ResponseRecorder {
	t.Helper()
	w := send(f.backend, "GET", link, "", []*http.Cookie{active}, http.Header{"Sec-Fetch-Site": {"same-origin"}})
	require(t, w.Code == 302, "the login did not redirect")
	pending := cookie(t, w, LoginCookie)
	client := f.oidc.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Get(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	target, err := url.Parse(response.Header.Get("Location"))
	require(t, err == nil && response.StatusCode == 302, "the authorization failed")
	between()
	// The strict session cookie does not come with a redirect from the provider.
	return send(f.backend, "GET", target.RequestURI(), "", []*http.Cookie{pending}, http.Header{"Sec-Fetch-Site": {"cross-site"}})
}

func (f *fixture) asked() url.Values {
	f.oidc.mu.Lock()
	defer f.oidc.mu.Unlock()
	return f.oidc.asked
}

func TestRecentSignIn(t *testing.T) {
	t.Run("ST-SUP-RC02-OC62-T01 An API that wants a recent sign-in gets one through the login link, and the session stays", func(t *testing.T) {
		f := setup(t)
		active, csrf := login(t, f)
		require(t, !f.asked().Has("prompt") && !f.asked().Has("max_age"), "a plain login asks for an active sign-in")
		f.refuse(401, oldSignIn)
		link := signInLink(t, send(f.backend, "POST", apiPrefix+"/records", "{}", []*http.Cookie{active}, mutationHeaders(csrf)), "900")
		f.refuse(200)
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 200, "the refusal ended the session")

		w := follow(t, f, link+"&return_to=%2Frecords%2Frecord-1", active)
		require(t, f.asked().Get("prompt") == "login" && f.asked().Get("max_age") == "900", "the login does not ask for an active sign-in")
		require(t, w.Code == 303 && w.Header().Get("Location") == "/records/record-1", "the active sign-in failed")
		again := cookie(t, w, SessionCookie)
		require(t, again.Value != active.Value && send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{again}, nil).Code == 200, "the new session does not work")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 401, "the session before stays after the new sign-in")
	})

	t.Run("ST-SUP-RC02-OC62-T02 A silent sign-in with the old time does not loop, and one with no time is left to the API", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		for _, mode := range []string{"silent", "epoch"} {
			f.oidc.setMode(mode)
			_, _, before := f.oidc.counts()
			w := follow(t, f, "/auth/login?max_age=900", active)
			require(t, w.Code == 502 && strings.TrimSpace(w.Body.String()) == `{"error":"sign_in_not_recent"}` && w.Header().Get("Location") == "", "the callback took the old sign-in: "+w.Body.String())
			for _, c := range w.Result().Cookies() {
				require(t, c.Name == LoginCookie && c.MaxAge == -1, "the refused sign-in set the cookie "+c.Name)
			}
			_, _, after := f.oidc.counts()
			require(t, after == before+1, "the tokens of the refused sign-in stay valid")
			require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 201, "the refused sign-in ended the session")
		}
		// A plain login takes the session of the provider, as before.
		f.oidc.setMode("silent")
		active, _ = login(t, f)
		f.oidc.setMode("no-auth-time")
		w := follow(t, f, "/auth/login?max_age=900", active)
		require(t, w.Code == 303, "a sign-in with no auth_time was refused")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{cookie(t, w, SessionCookie)}, nil).Code == 201, "a sign-in with no auth_time gave no session")
	})

	t.Run("ST-SUP-RC02-OC62-T05 Another person who signs in again goes to the home page and not to the page of the first", func(t *testing.T) {
		f := setup(t)
		records := func(c *http.Cookie) int {
			return send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{c}, nil).Code
		}
		const page = "&return_to=%2Frecords%2Frecord-1"
		for name, between := range map[string]func(*http.Cookie){
			"with the session of the first": func(*http.Cookie) {},
			"after the session of the first ended": func(c *http.Cookie) {
				require(t, f.backend.store.remove(t.Context(), c.Value) == nil, "the session did not end")
			},
		} {
			f.oidc.setMode("")
			first, _ := login(t, f)
			f.oidc.setMode("other")
			w := goBack(t, f, "/auth/login?max_age=900"+page, first, func() { between(first) })
			require(t, w.Code == 303 && w.Header().Get("Location") == "/", name+", another person came to "+w.Header().Get("Location"))
			second := cookie(t, w, SessionCookie)
			require(t, records(second) == 201 && records(first) == 401, name+", the sessions are wrong")
			// The second person is then the one who is asked, so they come back to their page.
			w = follow(t, f, "/auth/login?max_age=900"+page, second)
			require(t, w.Code == 303 && w.Header().Get("Location") == "/records/record-1", name+", the same person came to "+w.Header().Get("Location"))
		}
		// A login that asks nobody to sign in again keeps its page.
		f.oidc.setMode("")
		first, _ := login(t, f)
		f.oidc.setMode("other")
		w := follow(t, f, "/auth/login?return_to=%2Frecords%2Frecord-1", first)
		require(t, w.Code == 303 && w.Header().Get("Location") == "/records/record-1", "a plain login lost its page")
		w = follow(t, f, "/auth/login?max_age=900"+page, &http.Cookie{Name: SessionCookie, Value: "none"})
		require(t, w.Code == 303 && w.Header().Get("Location") == "/records/record-1", "a login with no session before lost its page")
	})

	t.Run("ST-SUP-RC02-OC62-T03 Only the one challenge of an old sign-in keeps the session, and the login takes only a valid age", func(t *testing.T) {
		for _, c := range []struct{ challenge, age string }{
			{oldSignIn, "900"},
			{`bearer error=insufficient_user_authentication , max_age=60`, "60"},
			{`Bearer realm="a, b", error="insufficient_user_authentication", error_description="error=\"x", max_age="5"`, ""},
			{`Bearer realm="a, b", error="insufficient_user_authentication", error_description="sign in again", max_age="5"`, "5"},
			{`Bearer error="insufficient_user_authentication"`, "0"},
			{`Bearer error="insufficient_user_authentication", max_age="-1"`, "0"},
			{`Bearer error="insufficient_user_authentication", max_age="1&prompt=none"`, "0"},
			{`Bearer error="insufficient_user_authentication", max_age="99999999"`, "86400"},
			{`Bearer error="invalid_token", max_age="900"`, ""},
			{`Bearer error="invalid_token", error="insufficient_user_authentication"`, ""},
			{`Bearer error_description="error=insufficient_user_authentication"`, ""},
			{`Basic error="insufficient_user_authentication"`, ""},
			{`Bearer`, ""},
			{``, ""},
		} {
			age, ok := signInTooOld(http.Header{"Www-Authenticate": {c.challenge}})
			require(t, ok == (c.age != "") && age == c.age, "the challenge "+c.challenge+" gave the age "+age)
		}
		f := setup(t)
		for _, challenges := range [][]string{{oldSignIn, `Bearer error="invalid_token"`}, {`Bearer error="invalid_token"`}, nil} {
			active, _ := login(t, f)
			f.refuse(401, challenges...)
			w := send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil)
			assertReauthentication(t, w)
			require(t, cookie(t, w, SessionCookie).MaxAge == -1, "a refused token kept its session")
		}
		// Another status with the challenge is no refusal of a sign-in.
		active, _ := login(t, f)
		f.refuse(403, oldSignIn)
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 403, "a denial became a sign-in")
		for _, query := range []string{"max_age=", "max_age=-1", "max_age=01", "max_age=1.5", "max_age=100000", "max_age=1&max_age=2", "max_age=1%26prompt%3Dnone", "prompt=login", "max_age=1&other=2"} {
			require(t, send(f.backend, "GET", "/auth/login?"+query, "", nil, http.Header{"Sec-Fetch-Site": {"same-origin"}}).Code == 400, "the login took "+query)
		}
		require(t, send(f.backend, "GET", "/auth/login?max_age=900", "", nil, http.Header{"Sec-Fetch-Site": {"cross-site"}}).Code == 403, "another site started a sign-in")
		// The time that the callback asks for is the start of the login less the skew.
		w := send(f.backend, "GET", "/auth/login?max_age=900", "", nil, http.Header{"Sec-Fetch-Site": {"same-origin"}})
		_, value, err := f.backend.store.pendingLogin(t.Context(), cookie(t, w, LoginCookie).Value, "login")
		start := time.Now().Add(-signInSkew).Unix()
		require(t, err == nil && value.SignInAfter <= start && value.SignInAfter >= start-5, "the login holds the wrong start")
	})
}
