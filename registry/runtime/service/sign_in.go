package service

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

// ProtectedResourcePath is the well-known path of the protected resource metadata of RFC 9728. The path of the public
// URL comes after it.
const ProtectedResourcePath = "/.well-known/oauth-protected-resource"

// signInDocument is the protected resource metadata of the service (RFC 9728): the one public document that names the
// providers at which an app signs a person in (ST-SUP-RP14-LC16). New makes it once, from the settings alone. The zero
// value is no document.
type signInDocument struct {
	path string
	body []byte
}

// newSignInDocument makes the document of the public URL, or none when it is empty. It names the issuers that the
// verifier accepts, in the order of the settings, and nothing else of the trust settings: no audience, algorithm or role.
// header is the request header of the token, empty for Authorization, the one header that RFC 6750 names.
func newSignInDocument(publicURL string, issuers []string, header string) (signInDocument, error) {
	if publicURL == "" {
		return signInDocument{}, nil
	}
	location, err := url.Parse(publicURL)
	if err != nil {
		return signInDocument{}, err
	}
	document := struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Methods  []string `json:"bearer_methods_supported,omitempty"`
	}{Resource: publicURL, Servers: issuers}
	if header == "" || http.CanonicalHeaderKey(header) == "Authorization" {
		document.Methods = []string{"header"}
	}
	body, err := json.Marshal(document)
	if err != nil {
		return signInDocument{}, err
	}
	return signInDocument{path: ProtectedResourcePath + location.EscapedPath(), body: body}, nil
}

// ServeHTTP answers the document at its one path, and 404 at each other path and when there is no document. It reads
// only the path of the request, so no header, such as a forged Host, changes the answer. A page of each origin may
// read it: it is public and takes no credential.
func (d signInDocument) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if len(d.body) == 0 || r.URL.EscapedPath() != d.path {
		// A cache keeps no 404, so the document is there as soon as the deployment gives the setting.
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(d.body)
}

// SignIn answers the public document that names the sign-in providers of the service, for the generated code to serve on
// GET ProtectedResourcePath and each path under it, outside the verifier (ST-SUP-RP14-LC16).
func (svc *Service) SignIn() http.Handler { return svc.signIn }

// readPublicURL reads the public URL of the service from PublicURLSetting; it is optional.
func readPublicURL() (string, error) {
	value := os.Getenv(PublicURLSetting)
	if value == "" {
		return "", nil
	}
	location, err := url.Parse(value)
	// The value is its own normal form, and its path is clean: a router redirects each other path, so no app would get
	// the document there.
	if err != nil || location.Scheme != "https" || location.Hostname() == "" || location.User != nil || location.Opaque != "" ||
		strings.ContainsAny(value, "?#") || strings.HasSuffix(value, "/") || location.String() != value ||
		location.Path != "" && path.Clean(location.Path) != location.Path {
		return "", settingError(PublicURLSetting, "is not an HTTPS URL with a host and with no user, query, fragment or slash at its end")
	}
	return value, nil
}
