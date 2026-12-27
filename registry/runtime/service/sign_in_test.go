package service

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSignInDocument(t *testing.T) {
	const issuer = "https://idm.example/oauth2/openid/tasks"
	for name, value := range map[string]string{DatabaseURLSetting: "postgres://rt@db/app", DatabaseURLFileSetting: "", AudienceSetting: "tasks-audience",
		IssuerSetting: issuer, KnownAsSetting: "https://idm.example/oauth2/openid/first", KnownAsForSetting: issuer,
		KeysURLSetting: "", KeysFileSetting: "", CAFileSetting: "", SpiceDBEndpointSetting: "127.0.0.1:50051",
		SpiceDBKeyFileSetting: writeFile(t, "spicedb.key", []byte("key")), SpiceDBInsecureLoopbackSetting: "", SpiceDBCAFileSetting: "", VersionSetting: "",
		CursorKeyFileSetting: writeFile(t, "cursor.key", []byte(strings.Repeat("k", 32))), ExtraCursorKeyFileSetting: ""} {
		t.Setenv(name, value)
	}
	// serve gives the routes of the generated service for the public URL and the token header.
	serve := func(t *testing.T, publicURL, header string) http.Handler {
		t.Helper()
		t.Setenv(PublicURLSetting, publicURL)
		s, err := ReadSettings(Auth{Discovery: true, Header: header, Component: "oidc-auth", Algorithms: []string{"ES256"}, RoleClaim: "groups"})
		if err != nil {
			t.Fatal(err)
		}
		document, err := newSignInDocument(s.PublicURL, s.Issuer, s.Header)
		if err != nil {
			t.Fatal(err)
		}
		handler := (&Service{signIn: document}).SignIn()
		mux := http.NewServeMux()
		mux.Handle("GET "+ProtectedResourcePath, handler)
		mux.Handle("GET "+ProtectedResourcePath+"/", handler)
		return mux
	}
	get := func(h http.Handler, path string, change func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	t.Run("ST-SUP-RP14-LC16-T01 The document names the resource and the issuer alone, at the path of the public URL", func(t *testing.T) {
		for name, c := range map[string]struct{ url, header, path, want string }{
			"a base path": {"https://api.example.com/api/tasks/v1", "", "/api/tasks/v1",
				`{"resource":"https://api.example.com/api/tasks/v1","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"]}`},
			"no path and a port": {"https://api.example.com:8443", "authorization", "",
				`{"resource":"https://api.example.com:8443","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"]}`},
			"another token header": {"https://api.example.com/v1", "X-Forwarded-Access-Token", "/v1",
				`{"resource":"https://api.example.com/v1","authorization_servers":["` + issuer + `"]}`},
			"an escaped path": {"https://api.example.com/a%2Fb", "", "/a%2Fb",
				`{"resource":"https://api.example.com/a%2Fb","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"]}`},
		} {
			w := get(serve(t, c.url, c.header), ProtectedResourcePath+c.path, nil)
			if w.Code != http.StatusOK || w.Body.String() != c.want || w.Header().Get("Content-Type") != "application/json" || !json.Valid(w.Body.Bytes()) {
				t.Errorf("%s gave %d %s, want %s", name, w.Code, w.Body, c.want)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC16-T02 A forged header changes no byte of the answer", func(t *testing.T) {
		h := serve(t, "https://api.example.com/v1", "")
		plain := get(h, ProtectedResourcePath+"/v1", nil)
		forged := get(h, ProtectedResourcePath+"/v1?resource=https://evil.example", func(r *http.Request) {
			r.Host = "evil.example"
			for name, value := range map[string]string{"X-Forwarded-Host": "evil.example", "Forwarded": "host=evil.example", "X-Forwarded-Proto": "http",
				"X-Forwarded-Prefix": "/evil", "Origin": "https://evil.example", "Authorization": "Bearer x"} {
				r.Header.Set(name, value)
			}
		})
		if plain.Code != http.StatusOK || forged.Code != plain.Code || forged.Body.String() != plain.Body.String() || len(forged.Header()) != len(plain.Header()) {
			t.Fatalf("the forged request gave %d %v %s, want %v %s", forged.Code, forged.Header(), forged.Body, plain.Header(), plain.Body)
		}
	})

	t.Run("ST-SUP-RP14-LC16-T03 With no public URL each path is 404, and a malformed one refuses the start", func(t *testing.T) {
		h := serve(t, "", "")
		for _, path := range []string{"", "/", "/api/tasks/v1"} {
			if w := get(h, ProtectedResourcePath+path, nil); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "idm.example") || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s gave %d %v %s, want 404 with no issuer", path, w.Code, w.Header(), w.Body)
			}
		}
		for _, value := range []string{"http://api.example.com", "api.example.com", "https:///v1", "https://:443/v1", "https://user@api.example.com/v1",
			"https://api.example.com/v1/", "https://api.example.com/", "https://api.example.com/v1?x=1", "https://api.example.com/v1?",
			"https://api.example.com/v1#f", "https://api.example.com/v1#", "https://api.example.com/a//b", "https://api.example.com/a/../b",
			" https://api.example.com", "https://api.example.com/a b", "https:api.example.com"} {
			t.Setenv(PublicURLSetting, value)
			_, err := ReadSettings(Auth{Discovery: true, Component: "oidc-auth"})
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != PublicURLSetting || setting.Component != "oidc-auth" || strings.Contains(err.Error(), "example.com") {
				t.Errorf("the public URL %q gave %v, want a refusal that names the setting and no value", value, err)
			}
		}
		// A process with no api mode serves no document and does not read the setting.
		if s, err := ReadModeSettings(Auth{Discovery: true, Component: "oidc-auth"}, false); err != nil || s.PublicURL != "" {
			t.Errorf("a process with no api mode read the public URL %q, %v", s.PublicURL, err)
		}
	})

	t.Run("ST-SUP-RP14-LC16-T04 A page of another origin may read the document, and a cache may keep it for 5 minutes", func(t *testing.T) {
		w := get(serve(t, "https://api.example.com/v1", ""), ProtectedResourcePath+"/v1", func(r *http.Request) { r.Header.Set("Origin", "https://app.example") })
		if w.Header().Get("Access-Control-Allow-Origin") != "*" || w.Header().Get("Access-Control-Allow-Credentials") != "" || w.Header().Get("Cache-Control") != "public, max-age=300" {
			t.Fatalf("the headers are %v", w.Header())
		}
	})

	t.Run("ST-SUP-RP14-LC16-T05 Each other path under the name is 404", func(t *testing.T) {
		h := serve(t, "https://api.example.com/api/tasks/v1", "")
		for _, path := range []string{"", "/", "/api", "/api/tasks", "/api/tasks/v1/", "/api/tasks/v1/orders", "/api/tasks/v2", "/API/tuner/v1", "/api%2Ftuner/v1"} {
			if w := get(h, ProtectedResourcePath+path, nil); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "idm.example") {
				t.Errorf("%s gave %d %s, want 404", path, w.Code, w.Body)
			}
		}
	})
}
