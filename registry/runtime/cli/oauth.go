package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	client "github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"github.com/coreos/go-oidc/v3/oidc"
)

const loginTimeout = 5 * time.Minute
const oauthBodyLimit = 65536

type oauthSession struct {
	Issuer         string    `json:"issuer"`
	ClientID       string    `json:"client_id"`
	CAFile         string    `json:"ca_file,omitempty"`
	AccessToken    string    `json:"access_token"`
	RefreshToken   string    `json:"refresh_token,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	RefreshAt      time.Time `json:"refresh_at"`
	Subject        string    `json:"subject"`
	Nonce          string    `json:"nonce,omitempty"`
	AuthTime       int64     `json:"auth_time,omitempty"`
	RefreshPending bool      `json:"refresh_pending,omitempty"`
}
type oauthMetadata struct {
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Keys          string   `json:"jwks_uri"`
	Device        string   `json:"device_authorization_endpoint"`
	Revoke        string   `json:"revocation_endpoint"`
	PKCE          []string `json:"code_challenge_methods_supported"`
}
type oauthProvider struct {
	provider  *oidc.Provider
	metadata  oauthMetadata
	transport *oauthTransport
	session   oauthSession
}

// The OIDC verifier uses the same bounded HTTPS transport as other clients.
// Discovery can delegate endpoints to other HTTPS origins. Each origin gets
// a separate client, and no HTTP redirect can move a credential request.
type oauthTransport struct {
	mu      sync.Mutex
	ca      string
	clients map[string]*client.Client
	closed  bool
}

func httpsURL(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || len(value) > 4096 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(value, "\r\n\x00") {
		return nil, errors.New("OIDC requires an HTTPS URL")
	}
	return u, nil
}
func (t *oauthTransport) call(ctx context.Context, method, address string, headers http.Header, body []byte) (client.Response, error) {
	u, err := httpsURL(address)
	if err != nil {
		return client.Response{}, err
	}
	origin := u.Scheme + "://" + u.Host
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return client.Response{}, errors.New("OIDC client is closed")
	}
	c := t.clients[origin]
	if c == nil {
		if len(t.clients) >= 8 {
			t.mu.Unlock()
			return client.Response{}, errors.New("OIDC endpoint limit exceeded")
		}
		c, err = newClient(ctx, origin, t.ca)
		if err != nil {
			t.mu.Unlock()
			return client.Response{}, err
		}
		t.clients[origin] = c
	}
	t.mu.Unlock()
	return c.Do(ctx, method, u.RequestURI(), headers, body)
}
func (t *oauthTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.Body != nil {
		return nil, errors.New("invalid OIDC verification request")
	}
	result, err := t.call(r.Context(), r.Method, r.URL.String(), r.Header, nil)
	if err != nil {
		return nil, err
	}
	if len(result.Body) > oauthBodyLimit || !validJSON(result.Body) {
		return nil, errors.New("invalid OIDC document")
	}
	return &http.Response{StatusCode: result.StatusCode, Header: result.Header, Body: io.NopCloser(bytes.NewReader(result.Body)), Request: r}, nil
}
func (t *oauthTransport) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for _, c := range t.clients {
		c.Close()
	}
}
func discover(ctx context.Context, s oauthSession) (*oauthProvider, error) {
	u, err := httpsURL(s.Issuer)
	if err != nil || u.RawQuery != "" || u.ForceQuery || !safeClientID(s.ClientID) {
		return nil, errors.New("invalid OIDC issuer or client ID")
	}
	transport := &oauthTransport{ca: s.CAFile, clients: map[string]*client.Client{}}
	httpClient := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, httpClient), s.Issuer)
	if err != nil {
		transport.close()
		return nil, errors.New("OIDC discovery failed")
	}
	p := &oauthProvider{provider: provider, transport: transport, session: s}
	if provider.Claims(&p.metadata) != nil {
		p.close()
		return nil, errors.New("invalid OIDC metadata")
	}
	for _, value := range []string{p.metadata.Authorization, p.metadata.Token, p.metadata.Keys} {
		if _, err := httpsURL(value); err != nil {
			p.close()
			return nil, errors.New("invalid OIDC endpoint")
		}
	}
	for _, value := range []string{p.metadata.Device, p.metadata.Revoke} {
		if value != "" {
			if _, err := httpsURL(value); err != nil {
				p.close()
				return nil, errors.New("invalid OIDC endpoint")
			}
		}
	}
	return p, nil
}
func (p *oauthProvider) close() { p.transport.close() }
func safeClientID(value string) bool {
	return plainText(value, 256) && value != "" && !strings.ContainsAny(value, " \t")
}
func plainText(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for _, r := range value {
		if r < 32 || r > 126 {
			return false
		}
	}
	return true
}
func bearer(value string) bool {
	if value == "" || len(value) > 16384 {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("-._~+/=", r)) {
			return false
		}
	}
	return true
}
func validSession(s *oauthSession) bool {
	_, err := httpsURL(s.Issuer)
	return err == nil && safeClientID(s.ClientID) && (s.CAFile == "" || filepath.IsAbs(s.CAFile)) && bearer(s.AccessToken) && plainText(s.RefreshToken, 16384) && s.Subject != "" && len(s.Subject) <= 1024 && plainText(s.Nonce, 128) && !s.ExpiresAt.IsZero() && !s.RefreshAt.IsZero() && !s.RefreshAt.After(s.ExpiresAt)
}
func oidcLogin(ctx context.Context, app Application, values map[string]string, output io.Writer) (*oauthSession, error) {
	id := values["client-id"]
	if id == "" {
		id = app.OIDCClientID
	}
	if values["issuer-url"] == "" || !safeClientID(id) {
		return nil, errors.New("OIDC login requires --issuer-url and a client ID")
	}
	s := oauthSession{Issuer: values["issuer-url"], ClientID: id}
	if name := values["issuer-ca-file"]; name != "" {
		var err error
		s.CAFile, err = filepath.Abs(name)
		if err != nil {
			return nil, errors.New("invalid issuer CA file")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	p, err := discover(ctx, s)
	if err != nil {
		return nil, err
	}
	defer p.close()
	if values["no-browser"] == "true" {
		return p.device(ctx, output)
	}
	return p.browser(ctx, output, openBrowser)
}

type oauthTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	ID      string `json:"id_token"`
	Type    string `json:"token_type"`
	Expires int64  `json:"expires_in"`
	Error   string `json:"error"`
}

func (p *oauthProvider) post(ctx context.Context, endpoint string, values url.Values) (client.Response, error) {
	body := []byte(values.Encode())
	if len(body) > oauthBodyLimit {
		return client.Response{}, errors.New("OIDC request exceeds its limit")
	}
	return p.transport.call(ctx, "POST", endpoint, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}}, body)
}
func (p *oauthProvider) tokens(ctx context.Context, values url.Values) (oauthTokens, error) {
	result, err := p.post(ctx, p.metadata.Token, values)
	if err != nil {
		return oauthTokens{}, err
	}
	var value oauthTokens
	if len(result.Body) > oauthBodyLimit || !validJSON(result.Body) || json.Unmarshal(result.Body, &value) != nil {
		return value, errors.New("invalid OIDC token response")
	}
	if result.StatusCode != 200 {
		if result.StatusCode == 400 {
			switch value.Error {
			case "authorization_pending", "slow_down", "access_denied", "expired_token":
				return oauthTokens{Error: value.Error}, nil
			}
		}
		return oauthTokens{}, errors.New("OIDC token request failed")
	}
	if value.Error != "" || !bearer(value.Access) || !strings.EqualFold(value.Type, "Bearer") || value.Expires < 1 || value.Expires > 86400 || !plainText(value.Refresh, 16384) {
		return oauthTokens{}, errors.New("invalid OIDC token response")
	}
	return value, nil
}
func (p *oauthProvider) accept(ctx context.Context, value oauthTokens, nonce string, previous *oauthSession) (*oauthSession, error) {
	if value.Error != "" {
		return nil, errors.New("OIDC authorization did not complete")
	}
	s := p.session
	if previous != nil {
		s = *previous
	}
	if previous == nil || value.ID != "" {
		parts := strings.Split(value.ID, ".")
		if len(value.ID) > 32768 || len(parts) != 3 {
			return nil, errors.New("invalid OIDC ID token")
		}
		for _, part := range parts[:2] {
			data, err := base64.RawURLEncoding.DecodeString(part)
			if err != nil || !validJSON(data) {
				return nil, errors.New("invalid OIDC ID token")
			}
		}
		id, err := p.provider.Verifier(&oidc.Config{ClientID: s.ClientID, SupportedSigningAlgs: []string{"RS256", "ES256", "PS256"}}).Verify(ctx, value.ID)
		if err != nil || id.Issuer != s.Issuer || id.Subject == "" || len(id.Subject) > 1024 || len(id.Audience) != 1 || id.IssuedAt.IsZero() || id.IssuedAt.After(time.Now().Add(30*time.Second)) || id.IssuedAt.Before(time.Now().Add(-loginTimeout)) {
			return nil, errors.New("OIDC ID token verification failed")
		}
		var claims struct {
			AuthorizedParty string `json:"azp"`
			AuthTime        int64  `json:"auth_time"`
		}
		if id.Claims(&claims) != nil || (claims.AuthorizedParty != "" && claims.AuthorizedParty != s.ClientID) {
			return nil, errors.New("invalid OIDC authorized party")
		}
		if previous == nil {
			if nonce != "" && subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 {
				return nil, errors.New("OIDC nonce mismatch")
			}
			s.Subject, s.Nonce, s.AuthTime = id.Subject, nonce, claims.AuthTime
		} else if id.Subject != s.Subject || (id.Nonce != "" && subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(s.Nonce)) != 1) || (claims.AuthTime != 0 && claims.AuthTime != s.AuthTime) {
			return nil, errors.New("OIDC refresh changed the session identity")
		}
		if id.AccessTokenHash != "" && id.VerifyAccessToken(value.Access) != nil {
			return nil, errors.New("OIDC access token hash mismatch")
		}
	}
	s.AccessToken = value.Access
	if value.Refresh != "" {
		s.RefreshToken = value.Refresh
	}
	lifetime := time.Duration(value.Expires) * time.Second
	s.ExpiresAt = time.Now().Add(lifetime)
	s.RefreshAt = s.ExpiresAt.Add(-min(30*time.Second, lifetime/10))
	s.RefreshPending = false
	return &s, nil
}
func (p *oauthProvider) device(ctx context.Context, output io.Writer) (*oauthSession, error) {
	if p.metadata.Device == "" {
		return nil, errors.New("OIDC provider does not support device login")
	}
	values := url.Values{"client_id": {p.session.ClientID}, "scope": {"openid"}}
	verifier := ""
	// Some providers require PKCE for device grants as well as browser grants.
	// Use the advertised S256 method. Other providers use the standard device flow.
	for _, method := range p.metadata.PKCE {
		if method == "S256" {
			verifier = randomToken()
			digest := sha256.Sum256([]byte(verifier))
			values.Set("code_challenge_method", "S256")
			values.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest[:]))
			break
		}
	}
	result, err := p.post(ctx, p.metadata.Device, values)
	if err != nil {
		return nil, err
	}
	var authorization struct {
		Code     string `json:"device_code"`
		UserCode string `json:"user_code"`
		URI      string `json:"verification_uri"`
		Expires  int64  `json:"expires_in"`
		Interval int64  `json:"interval"`
	}
	if result.StatusCode != 200 || len(result.Body) > oauthBodyLimit || !validJSON(result.Body) || json.Unmarshal(result.Body, &authorization) != nil || !plainText(authorization.Code, 4096) || authorization.Code == "" || !plainText(authorization.UserCode, 128) || authorization.UserCode == "" || authorization.Expires < 1 || authorization.Expires > 1800 || authorization.Interval < 0 || authorization.Interval > 300 {
		return nil, errors.New("invalid device authorization response")
	}
	if _, err := httpsURL(authorization.URI); err != nil {
		return nil, errors.New("invalid device verification URL")
	}
	if _, err := fmt.Fprintf(output, "Open %s and enter code: %s\n", authorization.URI, authorization.UserCode); err != nil {
		return nil, errors.New("cannot display device authorization")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(authorization.Expires)*time.Second)
	defer cancel()
	interval := time.Duration(authorization.Interval) * time.Second
	if interval == 0 {
		interval = 5 * time.Second
	}
	for {
		if err := waitContext(ctx, interval); err != nil {
			return nil, errors.New("device authorization ended")
		}
		poll := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "client_id": {p.session.ClientID}, "device_code": {authorization.Code}}
		if verifier != "" {
			poll.Set("code_verifier", verifier)
		}
		value, err := p.tokens(ctx, poll)
		if err != nil {
			return nil, err
		}
		switch value.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		case "access_denied", "expired_token":
			return nil, errors.New("device authorization was denied or expired")
		default:
			return p.accept(ctx, value, "", nil)
		}
	}
}
func waitContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
