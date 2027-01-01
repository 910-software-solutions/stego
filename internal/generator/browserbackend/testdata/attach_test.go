package browser

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const secondToken = "second-access-value"

// attachFixture is a backend with a further provider, other, beside the main one, and an API with accounts.
type attachFixture struct {
	*fixture
	other *fakeOIDC
	// got holds the token that each addition gave to the API, and by the credential of the request.
	got, by []string
	// refuses, when set, is the code of a refusal of an addition with its status; status is that of a good one.
	refuses string
	status  int
	// account is the answer to a read of the account.
	account string
}

func myAccount(until time.Duration) string {
	return `{"account":"5f0c1f6e-0d3b-4c39-8f0e-0d8d8f1c2b3a","sign_ins":[],"change_until":"` + time.Now().Add(until).UTC().Format(time.RFC3339Nano) + `","sign_in_max_age":900}`
}

func setupAttach(t *testing.T, more ...string) *attachFixture {
	t.Helper()
	f := &attachFixture{fixture: setup(t), other: provider(t), status: 201, account: myAccount(14 * time.Minute)}
	f.other.callback, f.other.scope, f.other.access = attachPrefix+"other", "openid email", secondToken
	f.accounts = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" && r.URL.Path == apiPrefix+accountPath {
			io.WriteString(w, f.account)
			return
		}
		var body struct{ Token string }
		if r.Method != "POST" || r.URL.Path != apiPrefix+signInsPath || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&body) != nil {
			w.WriteHeader(400)
			return
		}
		f.got, f.by = append(f.got, body.Token), append(f.by, r.Header.Get("Authorization"))
		if f.refuses == "old" {
			w.Header().Set("WWW-Authenticate", oldSignIn)
			w.WriteHeader(401)
			return
		}
		if f.refuses != "" {
			w.WriteHeader(409)
			io.WriteString(w, `{"code":"`+f.refuses+`","detail":"private text"}`)
			return
		}
		w.WriteHeader(f.status)
		io.WriteString(w, f.account)
	}
	entry := "- {name: main, issuer: 'https://main.example', audience: records}\n" +
		"- name: other\n  issuer: " + f.other.server.URL + "\n  audience: " + clientID + "\n  ca_file: " + trust(t, f.other.server) + "\n" + strings.Join(more, "") +
		"  browser:\n    client_id: " + clientID + "\n    client_secret_file: " + privateFile(t, "other-secret", []byte(secret)) + "\n    scopes: [email]\n"
	f.options.Providers = privateFile(t, "providers.yaml", []byte(entry))
	f.backend = f.start(t)
	return f
}

// navigation is what a browser sends when the whole window goes to an address of the app from a page of the app.
var navigation = http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"document"}}

// ask starts an addition as the page does, and gives its cookie and all that a script of the page can read.
func (f *attachFixture) ask(t *testing.T, active *http.Cookie, csrf string) (*http.Cookie, string) {
	t.Helper()
	w := send(f.backend, "POST", "/auth/attach?provider=other&return_to=%2Frecords%2Frecord-1%3Ftab%3Dme", "", []*http.Cookie{active}, mutationHeaders(csrf))
	var body map[string]string
	require(t, w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &body) == nil && len(body) == 1 && body["continue_url"] == attachStartPath, "the start gave "+w.Body.String())
	return f.attachCookie(t, w), w.Body.String() + w.Header().Get("Location") + w.Header().Get("Link") + w.Header().Get("Refresh")
}

func (f *attachFixture) attachCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	pending := cookie(t, w, AttachCookie)
	require(t, len(w.Result().Cookies()) == 1 && pending.Secure && pending.HttpOnly && pending.SameSite == http.SameSiteLaxMode && pending.Path == "/" && pending.Domain == "" && pending.MaxAge == 300, "unsafe cookie of an addition")
	return pending
}

// begin starts an addition and goes on to the provider as the browser does. It gives the cookie, and the address of the
// provider, which only the window of the browser gets.
func (f *attachFixture) begin(t *testing.T, active *http.Cookie, csrf string) (*http.Cookie, string) {
	t.Helper()
	started, _ := f.ask(t, active, csrf)
	w := send(f.backend, "GET", attachStartPath, "", []*http.Cookie{active, started}, navigation)
	require(t, w.Code == 303 && w.Body.Len() == 0, "the way to the provider gave "+strconv.Itoa(w.Code)+" "+w.Body.String())
	return f.attachCookie(t, w), w.Header().Get("Location")
}

// visit signs the person in at the provider and gives the address to which it sends the browser back.
func visit(t *testing.T, provider *fakeOIDC, address string) string {
	t.Helper()
	client := provider.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	target, err := url.Parse(response.Header.Get("Location"))
	require(t, err == nil && response.StatusCode == 302, "the authorization failed: "+response.Status)
	return target.RequestURI()
}

func (f *attachFixture) back(target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return send(f.backend, "GET", target, "", cookies, http.Header{"Sec-Fetch-Site": {"cross-site"}})
}

// ended checks that the browser comes to its page with the code.
func ended(t *testing.T, w *httptest.ResponseRecorder, code string) {
	t.Helper()
	require(t, w.Code == 303 && w.Header().Get("Location") == "/records/record-1?sign_in="+code+"&tab=me", "want "+code+", got "+strconv.Itoa(w.Code)+" "+w.Header().Get("Location"))
	c := cookie(t, w, AttachCookie)
	require(t, c.MaxAge == -1 && len(w.Result().Cookies()) == 1, "the end changed another cookie, or left that of the addition")
	require(t, !strings.Contains(w.Body.String(), "access-value") && !strings.Contains(w.Body.String(), "private"), "a token or a text of the API reached the browser")
}

func (f *attachFixture) works(active *http.Cookie) bool {
	return send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 201
}

func TestAttachSignIn(t *testing.T) {
	t.Run("ST-SUP-RC02-OC70-T01 A signed-in person adds a sign-in of another provider, and no token reaches the browser or a row", func(t *testing.T) {
		f := setupAttach(t)
		active, csrf := login(t, f.fixture)
		require(t, strings.TrimSpace(send(f.backend, "GET", "/auth/providers", "", nil, nil).Body.String()) == `{"providers":["other"]}`, "the page does not see the provider")
		rows := sessionRows(t, f.fixture)
		f.ask(t, active, csrf)
		require(t, sessionRows(t, f.fixture) == rows, "a start wrote a row")
		pending, address := f.begin(t, active, csrf)
		target := visit(t, f.other, address)
		require(t, f.other.asked.Get("prompt") == "login" && f.other.asked.Get("max_age") == "900", "the second sign-in is not an active one")
		w := f.back(target, pending)
		ended(t, w, "attached")
		require(t, len(f.got) == 1 && f.got[0] == secondToken && f.by[0] == "Bearer initial-access-value", "the API got the wrong tokens")
		exchanges, _, revokes := f.other.counts()
		require(t, exchanges == 1 && revokes == 1, "the second token was not given back to its provider")
		_, _, mainRevokes := f.oidc.counts()
		require(t, f.works(active) && mainRevokes == 0, "the addition changed the session")
		var stored int
		if err := f.db.QueryRow("SELECT count(*) FROM public.stego_browser_sessions WHERE state<>'login'").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		require(t, stored == 1, "the addition made a session")

		// The same sign-in again is no fault.
		f.status = 200
		pending, address = f.begin(t, active, csrf)
		ended(t, f.back(visit(t, f.other, address), pending), "already_attached")
	})

	t.Run("ST-SUP-RC02-OC70-T02 The API gets the identity token of a provider whose access token is no token of the service", func(t *testing.T) {
		f := setupAttach(t, "  accept_id_token: true\n")
		active, csrf := login(t, f.fixture)
		pending, address := f.begin(t, active, csrf)
		ended(t, f.back(visit(t, f.other, address), pending), "attached")
		require(t, len(f.got) == 1 && strings.Count(f.got[0], ".") == 2, "the API did not get the identity token")
	})

	t.Run("ST-SUP-RC02-OC70-T03 Each refusal comes back as one fixed code, and the session stays", func(t *testing.T) {
		f := setupAttach(t)
		active, csrf := login(t, f.fixture)
		for refusal, want := range map[string]string{"account.none": "no_account", "account.sign_in_taken": "sign_in_taken", "account.sign_in_limit": "sign_in_limit",
			"account.sign_in_refused": "sign_in_refused", "account.sign_in_not_recent": "second_sign_in_not_recent", "old": "sign_in_not_recent", "x&sign_in=attached": "unavailable"} {
			f.refuses = refusal
			pending, address := f.begin(t, active, csrf)
			ended(t, f.back(visit(t, f.other, address), pending), want)
		}
		f.refuses = ""
		for mode, want := range map[string]string{"silent": "second_sign_in_not_recent", "nonce": "sign_in_refused", "issuer": "sign_in_refused", "audience": "sign_in_refused", "status-400": "sign_in_refused", "status-500": "unavailable"} {
			f.other.setMode("")
			pending, address := f.begin(t, active, csrf)
			target := visit(t, f.other, address)
			f.other.setMode(mode)
			before := len(f.got)
			ended(t, f.back(target, pending), want)
			require(t, len(f.got) == before, "the API got the token of a refused sign-in: "+mode)
		}
		f.other.setMode("")
		pending, address := f.begin(t, active, csrf)
		state, _ := url.Parse(address)
		ended(t, f.back(attachPrefix+"other?error=access_denied&state="+state.Query().Get("state"), pending), "cancelled")
		require(t, f.works(active), "a refusal ended the session")

		// A provider that takes no request keeps the addition: the browser sends the return again.
		pending, address = f.begin(t, active, csrf)
		target := visit(t, f.other, address)
		f.other.setMode("status-503")
		w := f.back(target, pending)
		require(t, w.Code == 503 && w.Header().Get("Retry-After") == "1" && len(w.Result().Cookies()) == 0, "a provider that is not ready ended the addition")
		f.other.setMode("")
		ended(t, f.back(target, pending), "attached")
	})
}

func TestAttachRefusesOtherPages(t *testing.T) {
	t.Run("ST-SUP-RC02-OC70-T04 Only a page of the app starts an addition", func(t *testing.T) {
		f := setupAttach(t)
		active, csrf := login(t, f.fixture)
		_, otherCSRF := login(t, f.fixture)
		const start = "/auth/attach?provider=other"
		here := []*http.Cookie{active}
		for name, c := range map[string]struct {
			method, target, body string
			cookies              []*http.Cookie
			headers              http.Header
			want                 int
		}{
			"no session":                   {"POST", start, "", nil, mutationHeaders(csrf), 401},
			"no CSRF value":                {"POST", start, "", here, http.Header{"Origin": {origin}}, 403},
			"the value of another session": {"POST", start, "", here, mutationHeaders(otherCSRF), 403},
			"no origin":                    {"POST", start, "", here, http.Header{CSRFHeader: {csrf}}, 403},
			"another origin":               {"POST", start, "", here, http.Header{"Origin": {"https://evil.example"}, CSRFHeader: {csrf}}, 403},
			"a cross-site request":         {"POST", start, "", here, http.Header{"Origin": {origin}, CSRFHeader: {csrf}, "Sec-Fetch-Site": {"cross-site"}}, 403},
			"a same-site request":          {"POST", start, "", here, http.Header{"Origin": {origin}, CSRFHeader: {csrf}, "Sec-Fetch-Site": {"same-site"}}, 403},
			"a link":                       {"GET", start, "", here, http.Header{"Sec-Fetch-Site": {"same-origin"}}, 405},
			"a form":                       {"POST", start, "csrf_token=" + csrf, here, http.Header{"Origin": {origin}, "Content-Type": {"application/x-www-form-urlencoded"}}, 400},
			"an unknown provider":          {"POST", "/auth/attach?provider=main", "", here, mutationHeaders(csrf), 404},
			"two providers":                {"POST", start + "&provider=other", "", here, mutationHeaders(csrf), 400},
			"another parameter":            {"POST", start + "&scope=x", "", here, mutationHeaders(csrf), 400},
			"another method":               {"PUT", start, "", here, mutationHeaders(csrf), 405},
		} {
			w := send(f.backend, c.method, c.target, c.body, c.cookies, c.headers)
			require(t, w.Code == c.want && !strings.Contains(w.Body.String(), "continue_url"), name+" gave "+strconv.Itoa(w.Code)+" "+w.Body.String())
			for _, set := range w.Result().Cookies() {
				require(t, set.Name != AttachCookie, name+" started an addition")
			}
		}
		// A page that brings a token of its own to the API is a script of somebody else.
		for _, target := range []string{apiPrefix + signInsPath, apiPrefix + signInsPath + "/"} {
			require(t, send(f.backend, "POST", target, `{"token":"of the attacker"}`, here, mutationHeaders(csrf)).Code == 403, "the proxy passed a token of a page on")
		}
		require(t, len(f.got) == 0, "the API got a token")
		require(t, send(f.backend, "GET", apiPrefix+accountPath, "", here, nil).Code == 200, "a page cannot read the account")
		w := send(f.backend, "POST", "/auth/attach?provider=other&return_to=https%3A%2F%2Fevil.example", "", here, mutationHeaders(csrf))
		_, value, err := f.backend.store.pendingLogin(t.Context(), cookie(t, w, AttachCookie).Value, "attach-start")
		require(t, err == nil && value.ReturnTo == "/", "an addition ends at another site")
	})
}

func TestAttachRefusesOtherReturns(t *testing.T) {
	t.Run("ST-SUP-RC02-OC70-T05 Only the browser and the session that started an addition finish it, one time, at its provider", func(t *testing.T) {
		f := setupAttach(t)
		victim, victimCSRF := login(t, f.fixture)
		attacker, attackerCSRF := login(t, f.fixture)
		refusedReturn := func(name string, want int, target string, cookies ...*http.Cookie) {
			t.Helper()
			exchanges, _, _ := f.other.counts()
			w := f.back(target, cookies...)
			after, _, _ := f.other.counts()
			require(t, w.Code == want && w.Header().Get("Location") == "" && after == exchanges && len(f.got) == 0, name+" gave "+strconv.Itoa(w.Code)+" "+w.Body.String())
		}
		// The attacker signs in at the other provider and gives the return address to the victim, with and without an
		// addition that the victim began.
		_, address := f.begin(t, attacker, attackerCSRF)
		target := visit(t, f.other, address)
		theirs, theirAddress := f.begin(t, victim, victimCSRF)
		refusedReturn("the return of the attacker in the browser of the victim", 400, target, victim)
		refusedReturn("the return of the attacker with an addition of the victim", 400, target, victim, theirs)
		// The victim signs in at the address of the attacker: the account of the attacker gets nothing.
		_, address = f.begin(t, attacker, attackerCSRF)
		refusedReturn("the victim at the address of the attacker", 400, visit(t, f.other, address), victim)
		// The code of the attacker with the state of the victim: the state and the cookie agree, and PKCE and the nonce do not.
		code, _ := url.Parse(target)
		state, _ := url.Parse(theirAddress)
		w := f.back(attachPrefix+"other?"+url.Values{"code": {code.Query().Get("code")}, "state": {state.Query().Get("state")}}.Encode(), theirs)
		require(t, len(f.got) == 0, "the code of another sign-in was taken")
		ended(t, w, "sign_in_refused")
		// Each cookie is for its own purpose.
		loginCookie, loginTarget := startLogin(t, f.fixture)
		pending, address := f.begin(t, victim, victimCSRF)
		good := visit(t, f.other, address)
		query := good[strings.Index(good, "?"):]
		require(t, f.back("/auth/callback"+query, &http.Cookie{Name: LoginCookie, Value: pending.Value}).Code == 400, "an addition became a login")
		refusedReturn("a login as an addition", 400, attachPrefix+"other"+loginTarget[strings.Index(loginTarget, "?"):], &http.Cookie{Name: AttachCookie, Value: loginCookie.Value})
		refusedReturn("the address of another provider", 404, attachPrefix+"main"+query, pending)
		refusedReturn("another issuer", 400, strings.Replace(good, url.QueryEscape(f.other.server.URL), url.QueryEscape(f.oidc.server.URL), 1), pending)
		refusedReturn("two cookies", 400, good, pending, pending)
		refusedReturn("a changed state", 400, good+"x", pending)
		// It works one time.
		ended(t, f.back(good, pending), "attached")
		f.got = nil
		refusedReturn("a second use", 400, good, pending)
	})

	t.Run("ST-SUP-RC02-OC70-T06 An addition ends with the session that started it", func(t *testing.T) {
		f := setupAttach(t)
		for name, end := range map[string]func(*http.Cookie, string) []*http.Cookie{
			"a sign-out": func(active *http.Cookie, csrf string) []*http.Cookie {
				require(t, send(f.backend, "POST", "/auth/logout", "", []*http.Cookie{active}, mutationHeaders(csrf)).Code == 204, "the sign-out failed")
				return nil
			},
			"another person at the browser": func(active *http.Cookie, _ string) []*http.Cookie {
				f.oidc.setMode("other")
				defer f.oidc.setMode("")
				w := follow(t, f.fixture, "/auth/login?return_to=%2F", active)
				return []*http.Cookie{cookie(t, w, SessionCookie)}
			},
			"another session in the browser": func(*http.Cookie, string) []*http.Cookie {
				other, _ := login(t, f.fixture)
				return []*http.Cookie{other}
			},
		} {
			active, csrf := login(t, f.fixture)
			pending, address := f.begin(t, active, csrf)
			target := visit(t, f.other, address)
			w := f.back(target, append(end(active, csrf), pending)...)
			ended(t, w, "signed_out")
			require(t, len(f.got) == 0, name+": the sign-in was added")
		}
	})
}

func TestAttachHidesProviderAddress(t *testing.T) {
	t.Run("ST-SUP-RC02-OC70-T10 A harmful script in the page gets nothing with which a stranger can finish the addition", func(t *testing.T) {
		f := setupAttach(t)
		active, csrf := login(t, f.fixture)
		// The script starts the addition. Nothing that it can read is of the provider.
		started, seen := f.ask(t, active, csrf)
		for _, secret := range []string{"state", "nonce", "code_challenge", f.other.server.URL} {
			require(t, !strings.Contains(seen, secret), "the page sees "+secret)
		}
		// Each request that a script, a frame or a worker can send and read gets no address and no cookie.
		with := func(name, value string) http.Header {
			h := navigation.Clone()
			h[name] = []string{value}
			return h
		}
		without := navigation.Clone()
		without.Del("Sec-Fetch-Mode")
		both := navigation.Clone()
		both.Add("Sec-Fetch-Mode", "cors")
		refused := func(name string, want int, method, target string, cookies []*http.Cookie, headers http.Header) {
			t.Helper()
			w := send(f.backend, method, target, "", cookies, headers)
			require(t, w.Code == want && w.Header().Get("Location") == "" && len(w.Result().Cookies()) == 0 && !strings.Contains(w.Body.String(), "state="), name+" gave "+strconv.Itoa(w.Code)+" "+w.Header().Get("Location"))
		}
		here := []*http.Cookie{active, started}
		refused("a fetch", 403, "GET", attachStartPath, here, http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"}})
		refused("a fetch without CORS", 403, "GET", attachStartPath, here, http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Mode": {"no-cors"}, "Sec-Fetch-Dest": {"image"}})
		refused("a frame", 403, "GET", attachStartPath, here, with("Sec-Fetch-Dest", "iframe"))
		refused("a browser that does not say what it does", 403, "GET", attachStartPath, here, without)
		refused("two modes", 403, "GET", attachStartPath, here, both)
		refused("another site", 403, "GET", attachStartPath, here, with("Sec-Fetch-Site", "cross-site"))
		refused("a parameter", 400, "GET", attachStartPath+"?provider=other", here, navigation)
		refused("another method", 405, "HEAD", attachStartPath, here, navigation)
		refused("no start", 400, "GET", attachStartPath, here[:1], navigation)
		refused("no session", 403, "GET", attachStartPath, here[1:], navigation)
		other, _ := login(t, f.fixture)
		refused("another session", 403, "GET", attachStartPath, []*http.Cookie{other, started}, navigation)
		// The start is no return, and it works one time: then the address is that of the window only.
		refused("the start as a return", 400, "GET", attachPrefix+"other?state=a&code=b", here, http.Header{"Sec-Fetch-Site": {"cross-site"}})
		w := send(f.backend, "GET", attachStartPath, "", here, navigation)
		require(t, w.Code == 303 && w.Body.Len() == 0, "the navigation of the window gave "+strconv.Itoa(w.Code))
		pending := f.attachCookie(t, w)
		refused("a second use", 400, "GET", attachStartPath, here, navigation)
		refused("a start that went on", 400, "GET", attachStartPath, []*http.Cookie{active, pending}, navigation)
		ended(t, f.back(visit(t, f.other, w.Header().Get("Location")), pending), "attached")
	})
}

func TestAttachAsksForRecentSignIn(t *testing.T) {
	t.Run("ST-SUP-RC02-OC70-T07 A sign-in that is too old for a change is renewed before the way to the other provider", func(t *testing.T) {
		f := setupAttach(t)
		active, csrf := login(t, f.fixture)
		start := func() *httptest.ResponseRecorder {
			return send(f.backend, "POST", "/auth/attach?provider=other", "", []*http.Cookie{active}, mutationHeaders(csrf))
		}
		for name, account := range map[string]string{"an old sign-in": strings.Replace(myAccount(0), `"change_until":"`, `"change_until":null,"was":"`, 1), "one that ends on the way": myAccount(4 * time.Minute)} {
			f.account = account
			require(t, signInLink(t, start(), "900") != "", name)
			require(t, f.works(active), name+" ended the session")
		}
		f.account = `{"account":null,"sign_ins":[],"change_until":null,"sign_in_max_age":900}`
		w := start()
		require(t, w.Code == 409 && strings.TrimSpace(w.Body.String()) == `{"error":"no_account"}`, "a person with no account started an addition: "+w.Body.String())
		// A short age of the API does not ask again and again.
		f.account = strings.Replace(myAccount(50*time.Second), `"sign_in_max_age":900`, `"sign_in_max_age":60`, 1)
		require(t, start().Code == 200, "a fresh sign-in is too old for an API with a short age")
	})
}

func TestAttachProviderAway(t *testing.T) {
	t.Run("ST-SUP-RC02-OC70-T08 A further provider that is away stops nobody else, and works when it is back", func(t *testing.T) {
		f := setupAttach(t)
		f.other.setMode("cookie-host")
		backend := f.start(t)
		f.backend = backend
		active, csrf := login(t, f.fixture)
		w := send(f.backend, "POST", "/auth/attach?provider=other", "", []*http.Cookie{active}, mutationHeaders(csrf))
		require(t, w.Code == 503 && w.Header().Get("Retry-After") == "1" && len(w.Result().Cookies()) == 0 && f.works(active), "a provider that cannot be used gave "+strconv.Itoa(w.Code))
		f.other.setMode("")
		f.backend.providers[0].again = time.Time{} // the pause is over
		pending, address := f.begin(t, active, csrf)
		ended(t, f.back(visit(t, f.other, address), pending), "attached")
	})

	t.Run("ST-SUP-RC02-OC70-T11 A provider that failed is asked again after a pause that grows, and no other provider has it", func(t *testing.T) {
		f := setupAttach(t)
		f.other.setMode("cookie-host")
		reads := func() int { f.other.mu.Lock(); defer f.other.mu.Unlock(); return f.other.documents }
		start := func(ctx context.Context) int {
			r := httptest.NewRequest("GET", origin+"/auth/login?provider=other", nil).WithContext(ctx)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			w := httptest.NewRecorder()
			f.backend.ServeHTTP(w, r)
			return w.Code
		}
		p := f.backend.providers[0]
		for _, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			before := reads()
			p.again = time.Time{}
			require(t, start(t.Context()) == 503 && reads() == before+1 && p.pause == want*time.Second && time.Until(p.again) > p.pause-time.Second, "the pause is "+p.pause.String())
			require(t, start(t.Context()) == 503 && reads() == before+1, "a provider was asked in its pause")
		}
		// The main provider, and another one of the list, have no pause.
		login(t, f.fixture)
		third := &signInProvider{entry: p.entry, scope: p.scope, opening: make(chan struct{}, 1)}
		f.other.setMode("")
		_, err := third.open(t.Context(), f.backend.origin)
		require(t, err == nil, "another provider waits for the one that failed")
		third.close()
		// A person who goes away is no failure: the read ends well, and the next person signs in.
		gone, leave := context.WithCancel(t.Context())
		leave()
		p.again = time.Time{}
		start(gone)
		require(t, p.opened.Load() != nil && start(t.Context()) == 302, "a person who went away made the others wait")
	})

	t.Run("ST-SUP-RC02-OC70-T09 A list that is wrong stops the start with the setting and no value, and no list turns the routes off", func(t *testing.T) {
		f := setup(t)
		file := func(text string) string { return privateFile(t, "providers.yaml", []byte(text)) }
		good := "- {name: other, issuer: 'https://other.example', audience: a, browser: {client_id: private-client, client_secret_file: " + privateFile(t, "s", []byte(secret)) + "}}"
		open := file(good)
		if err := os.Chmod(open, 0o644); err != nil {
			t.Fatal(err)
		}
		for name, providers := range map[string]string{
			"no file":             filepath.Join(t.TempDir(), "private-name"),
			"a file for all":      open,
			"no list":             file("private: value"),
			"the host of the app": file(strings.Replace(good, "https://other.example", origin+":8443", 1)),
			"no secret":           file("- {name: other, issuer: 'https://other.example', audience: a, browser: {client_id: private-client, client_secret_file: /private/none}}"),
			"no client":           file("- {name: other, issuer: 'https://other.example', audience: a, browser: {client_secret_file: /private/none}}"),
		} {
			o := f.options
			o.Providers = providers
			_, err := newBackend(t.Context(), f.db, o)
			require(t, err != nil && strings.Contains(err.Error(), providersSetting) && !strings.Contains(err.Error(), "private"), name+" was taken, or the fault shows a value")
		}
		active, csrf := login(t, f)
		require(t, send(f.backend, "POST", "/auth/attach?provider=other", "", []*http.Cookie{active}, mutationHeaders(csrf)).Code == 404, "an addition started with no list")
		require(t, send(f.backend, "GET", attachPrefix+"other?state=a&code=b", "", nil, nil).Code == 404, "a return came with no list")
		require(t, strings.TrimSpace(send(f.backend, "GET", "/auth/providers", "", nil, nil).Body.String()) == `{"providers":[]}`, "a page sees a provider with no list")
	})
}
