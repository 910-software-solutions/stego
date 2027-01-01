package browser

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	schema "example.com/browser-test/out/browser/schema"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const origin = "https://console.example.test"
const secret = "browser-fixture-secret-value"
const clientID = "browser-client"
const apiPrefix = "/api/records/v1"

type schemaFixture struct {
	owner *sql.DB
	user  string
	// runtimeURL is the connection string of the runtime login, and adminURL the one of the fixture's administrator
	// in the test database, who may take the role of the database owner: the two settings of the mode migrate.
	runtimeURL, adminURL string
}

var schemaFixtures sync.Map

func database(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("STEGO_REQUIRE_POSTGRES") == "1" {
			t.Fatal("database fixture is required")
		}
		t.Skip("database fixture is not configured")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database fixture configuration")
	}
	cfg.ConnectTimeout = 3 * time.Second
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("stego_browser_%x", suffix)
	owner, user := name+"_owner", name+"_login"
	password := fmt.Sprintf("%x%x", suffix, suffix)
	var db, ownerDB *sql.DB
	t.Cleanup(func() {
		if db != nil {
			schemaFixtures.Delete(db)
			db.Close()
		}
		if ownerDB != nil {
			ownerDB.Close()
		}
		// DROP DATABASE waits for a checkpoint of the full server. The time of
		// that checkpoint changes with the writes of all tests on the server: in
		// run 43594001349 one checkpoint took 5.2 s, and a fixed limit of 5 s
		// cancelled the drop. Thus the cleanup waits until each statement ends.
		// Only the deadline of the test binary limits the wait.
		cleanup := context.Background()
		if deadline, ok := t.Deadline(); ok {
			var cancel context.CancelFunc
			cleanup, cancel = context.WithDeadline(cleanup, deadline)
			defer cancel()
		}
		for _, query := range []string{"DROP DATABASE IF EXISTS " + name + " WITH (FORCE)", "DROP ROLE IF EXISTS " + user, "DROP ROLE IF EXISTS " + owner} {
			if _, err := admin.ExecContext(cleanup, query); err != nil {
				t.Error(err)
			}
		}
	})
	for _, query := range []string{
		"CREATE ROLE " + owner + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",
		"CREATE ROLE " + user + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '" + password + "'",
		"CREATE DATABASE " + name + " OWNER " + owner + " TEMPLATE template0",
		"REVOKE ALL ON DATABASE " + name + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + name + " TO " + user,
	} {
		if _, err := admin.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Database = name
	ownerCfg := cfg.Copy()
	ownerCfg.RuntimeParams["role"] = owner
	ownerDB = stdlib.OpenDB(*ownerCfg)
	ownerDB.SetMaxOpenConns(2)
	if _, err := ownerDB.ExecContext(ctx, "REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO "+user); err != nil {
		t.Fatal(err)
	}
	urlOf := func(user, password string) string {
		return (&url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)), Path: "/" + name, RawQuery: "sslmode=disable"}).String()
	}
	adminURL := urlOf(cfg.User, cfg.Password)
	cfg.User, cfg.Password = user, password
	cfg.RuntimeParams["search_path"] = "pg_catalog"
	db = stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	schemaFixtures.Store(db, schemaFixture{owner: ownerDB, user: user, runtimeURL: urlOf(user, password), adminURL: adminURL})
	return db
}
func migrate(t *testing.T, db *sql.DB) {
	t.Helper()
	value, ok := schemaFixtures.Load(db)
	if !ok {
		t.Fatal("schema fixture is missing")
	}
	fixture := value.(schemaFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := fixture.owner.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := schema.Bootstrap(ctx, conn, fixture.user); err != nil {
		t.Fatal(err)
	}
}

func privateFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func trust(t *testing.T, server *httptest.Server) string {
	t.Helper()
	return privateFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}
func require(t *testing.T, condition bool, message string) {
	t.Helper()
	if !condition {
		t.Fatal(message)
	}
}

type authorization struct{ nonce, challenge, redirect string }
type fakeOIDC struct {
	t                             *testing.T
	server                        *httptest.Server
	key                           *ecdsa.PrivateKey
	mu                            sync.Mutex
	codes                         map[string]authorization
	mode                          string
	exchanges, refreshes, revokes int
	// documents counts the reads of the discovery document.
	documents int
	// document, when it is set, answers in place of the discovery document, which it gets.
	document func(w http.ResponseWriter, document map[string]any)
	// asked is the query of the last authorization request.
	asked            url.Values
	entered, release chan struct{}
	// holdCodes, when it is set, keeps each exchange of a code until it is closed.
	holdCodes chan struct{}
	// holdRevokes, when it is set, keeps each revocation until it is closed, and revokeGot tells that one came. A
	// revocation that the backend breaks off does not count.
	holdRevokes, revokeGot chan struct{}
	// failRevokes makes each revocation fail.
	failRevokes bool
	// limited has refresh tokens that get 429, each after its time, as with a rate limit for one person.
	limited map[string]time.Duration
	// callback is the return address that the provider knows, and scope what it is asked for. access is the access token
	// that it gives for a code.
	callback, scope, access string
}

func provider(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{t: t, key: key, codes: map[string]authorization{}, callback: "/auth/callback", scope: "openid", access: "initial-access-value"}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.handle))
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}
func (f *fakeOIDC) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "key-1", "typ": "JWT"})
	body, _ := json.Marshal(claims)
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, f.key, digest[:])
	if err != nil {
		panic(err)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}
func (f *fakeOIDC) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		f.mu.Lock()
		f.documents++
		mode, answer := f.mode, f.document
		f.mu.Unlock()
		authorizationEndpoint := f.server.URL + "/authorize"
		if mode == "cookie-host" {
			authorizationEndpoint = origin + ":8443/authorize"
		}
		document := map[string]any{"issuer": f.server.URL, "authorization_endpoint": authorizationEndpoint, "token_endpoint": f.server.URL + "/token", "jwks_uri": f.server.URL + "/keys", "revocation_endpoint": f.server.URL + "/revoke", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"ES256"}, "code_challenge_methods_supported": []string{"S256"}}
		if answer != nil {
			answer(w, document)
			return
		}
		json.NewEncoder(w).Encode(document)
	case "/keys":
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "key-1", "x": base64.RawURLEncoding.EncodeToString(f.key.X.FillBytes(make([]byte, 32))), "y": base64.RawURLEncoding.EncodeToString(f.key.Y.FillBytes(make([]byte, 32)))}}})
	case "/authorize":
		q := r.URL.Query()
		if q.Get("scope") != f.scope || q.Get("client_id") != clientID || q.Get("response_type") != "code" || q.Get("redirect_uri") != origin+f.callback || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" || len(q.Get("code_challenge")) != 43 {
			http.Error(w, "invalid authorization request", 400)
			return
		}
		code, _ := randomValue()
		f.mu.Lock()
		f.asked = q
		f.codes[code] = authorization{q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")}
		f.mu.Unlock()
		target := q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {f.server.URL}}.Encode()
		http.Redirect(w, r, target, 302)
	case "/token", "/revoke":
		id, password, ok := r.BasicAuth()
		if !ok || id != url.QueryEscape(clientID) || password != url.QueryEscape(secret) || r.Method != "POST" {
			http.Error(w, "invalid client authentication", 401)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		if r.URL.Path == "/revoke" {
			hold, got := f.holdRevokes, f.revokeGot
			f.mu.Unlock()
			if hold != nil {
				got <- struct{}{}
				select {
				case <-hold:
				case <-r.Context().Done():
					return
				}
			}
			f.mu.Lock()
			f.revokes++
			fail := f.failRevokes
			f.mu.Unlock()
			if fail {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(200)
			return
		}
		if wait, ok := f.limited[r.Form.Get("refresh_token")]; ok {
			f.refreshes++
			f.mu.Unlock()
			time.Sleep(wait)
			w.WriteHeader(429)
			return
		}
		mode := f.mode
		status, answered := strings.CutPrefix(mode, "status-")
		if answered || mode == "cut" {
			// The provider or a proxy got the whole request. It answers a status and does not use the code or the
			// token, or its answer never arrives.
			if r.Form.Get("grant_type") == "refresh_token" {
				f.refreshes++
			} else {
				f.exchanges++
			}
			f.mu.Unlock()
			if answered {
				code, _ := strconv.Atoi(status)
				w.WriteHeader(code)
				return
			}
			panic(http.ErrAbortHandler)
		}
		if r.Form.Get("grant_type") == "refresh_token" {
			f.refreshes++
			entered, release := f.entered, f.release
			f.mu.Unlock()
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			json.NewEncoder(w).Encode(oauthTokens{Access: "refreshed-access-value", Refresh: "rotated-refresh-value", Type: "Bearer", Expires: 300})
			return
		}
		auth, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.exchanges++
		hold := f.holdCodes
		f.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("redirect_uri") != auth.redirect || base64.RawURLEncoding.EncodeToString(challenge[:]) != auth.challenge {
			w.WriteHeader(400)
			return
		}
		now := time.Now().Unix()
		claims := map[string]any{"iss": f.server.URL, "aud": clientID, "sub": "owner-a", "iat": now, "exp": now + 300, "auth_time": now, "nonce": auth.nonce, "roles": []string{"user"}, "name": "Owner A"}
		switch mode {
		case "nonce":
			claims["nonce"] = "wrong"
		case "issuer":
			claims["iss"] = "https://wrong.example"
		case "audience":
			claims["aud"] = "other-client"
		case "expired":
			claims["exp"] = now - 120
		case "old":
			claims["iat"] = now - 600
		case "auth-time":
			claims["auth_time"] = "yesterday"
		case "silent":
			// A provider that takes no notice of prompt and max_age: its own session answers, with the time of the
			// sign-in of an hour ago.
			claims["auth_time"] = now - 3600
		case "epoch":
			claims["auth_time"] = 0
		case "other":
			claims["sub"] = "owner-b"
		case "no-auth-time":
			delete(claims, "auth_time")
		case "roles":
			claims["roles"] = true
		case "at-hash":
			claims["at_hash"] = "invalid"
		}
		json.NewEncoder(w).Encode(oauthTokens{Access: f.access, Refresh: "initial-refresh-value", ID: f.sign(claims), Type: "Bearer", Expires: 300})
	default:
		w.WriteHeader(404)
	}
}
func (f *fakeOIDC) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exchanges, f.refreshes, f.revokes
}
func (f *fakeOIDC) setMode(mode string) { f.mu.Lock(); defer f.mu.Unlock(); f.mode = mode }
func (f *fakeOIDC) pauseRefresh() (chan struct{}, chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entered = make(chan struct{}, 1)
	f.release = make(chan struct{})
	return f.entered, f.release
}

type fixture struct {
	documentLogin bool
	db            *sql.DB
	oidc          *fakeOIDC
	backend       *Backend
	options       options
	upstream      *httptest.Server
	mu            sync.Mutex
	requests      []http.Header
	paths         []string
	status        int
	// second is the upstream of the declared API second, when the generated configuration declares apis
	// (ST-SUP-RC02-OC58); secondPaths are the paths that it got.
	second      *httptest.Server
	secondPaths []string
	// hold, when set, keeps each request with Authz-Revocation-After and a wait other than wait=0 at the API, as a
	// pending revocation does, until it
	// is closed; held gets one value for each read that it keeps. revocationLocation, when set, is the
	// Authz-Revocation-Location that the API answers.
	hold, held         chan struct{}
	revocationLocation string
	// slow, when set, keeps each request for the record slow at the API until it is closed; slowGot gets one value for
	// each.
	slow, slowGot chan struct{}
	// revocationState, when set, is the state of each revocation that the status route of the test API answers to
	// the session, with 200; when it is empty, the route answers 404, as for a revocation that another user made.
	// While it is pending, a request with Authz-Revocation-After and wait=0 answers 404, as the read that the API
	// runs before the grants of the write exist does (decision ST-SUP-Q238).
	revocationState string
	// revocationID, when set, is the id that the status route answers in place of the id of its path, as an answer
	// for another revocation (security review of PR #63, I6).
	revocationID string
	// limitCode, when set, is the problem code of a 429 that the API answers with Retry-After: 7, as its rate limit does.
	limitCode string
	// requireTenant, when it is not empty, is the one tenant whose requests the status route of the API takes, as the tenant
	// check of a service does on each route.
	requireTenant string
	// accounts, when set, answers the requests of the accounts under the API prefix.
	accounts http.HandlerFunc
	// challenge, when set, holds the WWW-Authenticate headers of the API.
	challenge []string
	// done is closed when the test ends, so that a test that fails while the API keeps requests ends with its FAIL
	// line, and not with a timeout of the package.
	done chan struct{}
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := database(t)
	migrate(t, db)
	f := &fixture{db: db, oidc: provider(t), status: 201, done: make(chan struct{})}
	f.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Header.Clone())
		f.paths = append(f.paths, r.URL.RequestURI())
		status, limitCode := f.status, f.limitCode
		slow, slowGot := f.slow, f.slowGot
		hold, held, revocationLocation, revocationState, revocationID := f.hold, f.held, f.revocationLocation, f.revocationState, f.revocationID
		requireTenant := f.requireTenant
		challenge, accounts := f.challenge, f.accounts
		f.mu.Unlock()
		if accounts != nil && strings.Contains(r.URL.Path, accountPath) {
			accounts(w, r)
			return
		}
		if limitCode != "" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			io.WriteString(w, `{"status":429,"code":"`+limitCode+`"}`)
			return
		}
		if slow != nil && strings.HasSuffix(r.URL.Path, "/records/slow") {
			slowGot <- struct{}{}
			select {
			case <-slow:
			case <-f.done:
			}
		}
		if id, ok := strings.CutPrefix(r.URL.Path, "/authz/revocations/"); ok {
			if requireTenant != "" && !slices.Equal(r.Header.Values("Stego-Tenant"), []string{requireTenant}) {
				http.Error(w, "tenant.required", 400)
				return
			}
			if revocationState == "" {
				http.Error(w, "not found", 404)
				return
			}
			if revocationID != "" {
				id = revocationID
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"`+id+`","state":"`+revocationState+`"}`)
			return
		}
		if revocationState == "pending" && r.Header.Get("Authz-Revocation-After") != "" && r.Header.Get("Prefer") == "wait=0" {
			http.Error(w, "not found", 404)
			return
		}
		if hold != nil && r.Header.Get("Authz-Revocation-After") != "" && r.Header.Get("Prefer") != "wait=0" {
			select {
			case held <- struct{}{}:
			case <-f.done:
			}
			select {
			case <-hold:
			case <-f.done:
			}
		}
		if revocationLocation == "" {
			revocationLocation = "/authz/revocations/0b8a9f1e-3c55-4c1e-9d55-6c3a0f6f7a10"
		}
		w.Header().Set("Set-Cookie", "upstream=secret")
		w.Header().Set("X-Private", "private")
		w.Header().Set("ETag", `"record-version"`)
		w.Header().Set("Content-Type", "application/json")
		// The response headers of the STEGO API contract: an idempotent replay and the revocation of a write.
		w.Header().Set("Idempotent-Replayed", "true")
		w.Header().Set("Authz-Revocation", "pending")
		w.Header().Set("Authz-Revocation-Location", revocationLocation)
		w.Header().Set("Preference-Applied", "wait=4")
		for _, value := range challenge {
			w.Header().Add("WWW-Authenticate", value)
		}
		w.WriteHeader(status)
		io.WriteString(w, `{"id":"record-1","name":"one"}`)
	}))
	t.Cleanup(f.upstream.Close)
	t.Cleanup(func() { close(f.done) })
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	upstreams := ""
	if strings.Contains(generatedConfiguration, `"APIs":[{`) {
		f.second = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			f.secondPaths = append(f.secondPaths, r.URL.RequestURI())
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("location") != "" {
				w.Header().Set("Location", r.URL.Query().Get("location"))
			}
			w.WriteHeader(200)
			io.WriteString(w, `{"api":"second"}`)
		}))
		t.Cleanup(f.second.Close)
		upstreams = "second=" + f.second.URL
	}
	f.options = options{Origin: origin, Upstream: f.upstream.URL, Upstreams: upstreams, UpstreamCA: trust(t, f.upstream), Issuer: f.oidc.server.URL, IssuerCA: trust(t, f.oidc.server), ClientID: clientID, SecretFile: privateFile(t, "secret", []byte(secret)), KeyFile: privateFile(t, "key", []byte(base64.StdEncoding.EncodeToString(key)))}
	f.backend = f.start(t)
	return f
}

// checkedStore makes the store of the keys and checks the database one time, with no wait.
func checkedStore(ctx context.Context, db *sql.DB, keys ...[]byte) (*sessionStore, error) {
	s, err := newStore(db, keys...)
	if err != nil {
		return nil, err
	}
	return s, s.verify(ctx)
}
func (f *fixture) start(t *testing.T) *Backend {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := newBackend(ctx, f.db, f.options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}
func send(b *Backend, method, target, body string, cookies []*http.Cookie, headers http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, origin+target, strings.NewReader(body))
	for _, c := range cookies {
		r.AddCookie(c)
	}
	for key, values := range headers {
		for _, value := range values {
			r.Header.Add(key, value)
		}
	}
	w := httptest.NewRecorder()
	b.ServeHTTP(w, r)
	return w
}
func cookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing %s cookie", name)
	return nil
}
func startLogin(t *testing.T, f *fixture) (*http.Cookie, string) {
	t.Helper()
	w := send(f.backend, "GET", "/auth/login?return_to=%2Frecords%2Frecord-1", "", nil, http.Header{"Sec-Fetch-Site": {"none"}})
	require(t, w.Code == 302, "login did not redirect")
	c := cookie(t, w, LoginCookie)
	require(t, c.Secure && c.HttpOnly && c.SameSite == http.SameSiteLaxMode && c.Path == "/" && c.Domain == "", "unsafe login cookie")
	client := f.oidc.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Get(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	require(t, response.StatusCode == 302, "authorization failed")
	target, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return c, target.RequestURI()
}
func login(t *testing.T, f *fixture) (*http.Cookie, string) {
	t.Helper()
	c, target := startLogin(t, f)
	w := send(f.backend, "GET", target, "", []*http.Cookie{c}, http.Header{"Sec-Fetch-Site": {"cross-site"}})
	if f.documentLogin {
		require(t, w.Code == 200 && w.Header().Get("Location") == "", "callback did not commit a document")
		require(t, strings.Contains(w.Body.String(), `content="0; URL=/records/record-1"`), "completion document changed the return route")
	} else {
		require(t, w.Code == 303, "callback failed")
		require(t, w.Header().Get("Location") == "/records/record-1", "return route changed")
	}
	active := cookie(t, w, SessionCookie)
	require(t, active.Secure && active.HttpOnly && active.SameSite == http.SameSiteStrictMode && active.Path == "/" && active.Domain == "", "unsafe active cookie")
	w = send(f.backend, "GET", "/auth/session", "", []*http.Cookie{active}, nil)
	require(t, w.Code == 200, "session unavailable")
	var result struct {
		Authenticated bool   `json:"authenticated"`
		CSRF          string `json:"csrf_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	require(t, result.Authenticated && result.CSRF != "", "missing authenticated session")
	require(t, !strings.Contains(w.Body.String(), "access-value") && !strings.Contains(w.Body.String(), "refresh-value"), "tokens reached the browser")
	return active, result.CSRF
}
func expireAccess(t *testing.T, f *fixture, c *http.Cookie) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	value, _, _, err := f.backend.store.read(ctx, c.Value)
	if err != nil {
		t.Fatal(err)
	}
	value.AccessExpires = time.Now().Add(-time.Minute).Unix()
	payload, err := f.backend.store.seal(c.Value, value)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := sessionHash(c.Value)
	if _, err := f.db.ExecContext(ctx, "UPDATE public.stego_browser_sessions SET payload=$2 WHERE id_hash=$1", hash, payload); err != nil {
		t.Fatal(err)
	}
}
func mutationHeaders(csrf string) http.Header {
	return http.Header{"Origin": {origin}, CSRFHeader: {csrf}, "Content-Type": {"application/json"}}
}

// csrfOf gives the CSRF value of a session.
func csrfOf(t *testing.T, f *fixture, active *http.Cookie) string {
	t.Helper()
	value, _, _, err := f.backend.store.read(context.Background(), active.Value)
	if err != nil {
		t.Fatal(err)
	}
	return value.CSRF
}
