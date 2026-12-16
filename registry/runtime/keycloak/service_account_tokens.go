package keycloak

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

var ErrTokenPolicy = errors.New("Keycloak service-account token policy is not confirmed")

// ServiceAccountTokenPolicy supplies the exact expected identity and role
// claims. Subject must come from saved application state. The configured
// provider fixes the issuer and signing-key endpoint. This check issues a
// short-lived access token but never returns it or a credential to the caller.
type ServiceAccountTokenPolicy struct {
	Subject                    string
	AccessTokenLifetimeSeconds int
	Audiences                  []string
	RoleClaims                 map[string][]string
}

func (p ServiceAccountTokenPolicy) validate() error {
	if !userSubject.MatchString(p.Subject) || p.AccessTokenLifetimeSeconds < 1 || p.AccessTokenLifetimeSeconds > 3600 {
		return errors.New("invalid service-account token identity or lifetime")
	}
	if len(p.Audiences) < 1 || len(p.Audiences) > MaxTokenAudiences || len(p.RoleClaims) > MaxRoleClaims+1 {
		return errors.New("invalid service-account token claim count")
	}
	seen := map[string]bool{}
	for _, aud := range p.Audiences {
		if !textValue(aud, 255) || strings.TrimSpace(aud) != aud || seen[aud] {
			return errors.New("invalid service-account token audience")
		}
		seen[aud] = true
	}
	paths := []string{}
	total := 0
	for path, roles := range p.RoleClaims {
		if !validRoleClaim(path) {
			return errors.New("invalid service-account role claim")
		}
		for _, other := range paths {
			if strings.HasPrefix(path, other+".") || strings.HasPrefix(other, path+".") {
				return errors.New("overlapping service-account role claims")
			}
		}
		paths = append(paths, path)
		if err := validateRoleNames(roles); err != nil {
			return err
		}
		total += len(roles)
	}
	if total > MaxDesiredRoles {
		return errors.New("too many service-account token roles")
	}
	return nil
}

// VerifyServiceAccountToken verifies a freshly issued client-credentials token.
// It requires an owned, enabled confidential OIDC service account with full
// scope disabled. It does not enable or repair the client, and does not replace
// the complete role, scope, mapper, or configuration checks before enablement.
func (c *Client) VerifyServiceAccountToken(ctx context.Context, b ClientBinding, p ServiceAccountTokenPolicy) error {
	if err := b.validate(); err != nil {
		return err
	}
	if err := p.validate(); err != nil {
		return err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	return c.verifyServiceAccountToken(work, b, p)
}

// VerifiedServiceAccountSecret returns the exact credential used for a fresh
// signed token check. Use Reveal only at the authorized credential response
// boundary. It has the same ownership and policy checks as token verification.
// The caller must serialize creation, rotation, and deletion for this client.
func (c *Client) VerifiedServiceAccountSecret(ctx context.Context, b ClientBinding, p ServiceAccountTokenPolicy) (Secret, error) {
	if err := b.validate(); err != nil {
		return Secret{}, err
	}
	if err := p.validate(); err != nil {
		return Secret{}, err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return Secret{}, err
	}
	defer done()
	return c.verifiedServiceAccountSecret(work, b, p)
}

func (c *Client) tokenClientGuard(ctx context.Context, b ClientBinding) error {
	value, raw, err := c.boundClient(ctx, b)
	if err != nil {
		return err
	}
	if value.Protocol != "openid-connect" || !explicitFlag(raw, "enabled", true) || !explicitFlag(raw, "publicClient", false) || !explicitFlag(raw, "serviceAccountsEnabled", true) || !explicitFlag(raw, "fullScopeAllowed", false) {
		return ErrTokenPolicy
	}
	return nil
}

func (c *Client) verifyServiceAccountToken(ctx context.Context, b ClientBinding, p ServiceAccountTokenPolicy) error {
	_, err := c.verifiedServiceAccountSecret(ctx, b, p)
	return err
}

func (c *Client) verifiedServiceAccountSecret(ctx context.Context, b ClientBinding, p ServiceAccountTokenPolicy) (Secret, error) {
	if err := c.tokenClientGuard(ctx, b); err != nil {
		return Secret{}, err
	}
	if err := c.requireUser(ctx, p.Subject, true); err != nil {
		return Secret{}, errors.Join(ErrTokenPolicy, err)
	}
	response, err := c.admin(ctx, http.MethodGet, "/clients/"+b.ID+"/client-secret", nil)
	if err != nil {
		return Secret{}, err
	}
	if response.StatusCode != http.StatusOK {
		return Secret{}, statusError(response.StatusCode)
	}
	var credential struct {
		Value string `json:"value"`
	}
	if decode(response.Body, &credential) != nil || !credentialValue(credential.Value) {
		return Secret{}, ErrResponse
	}
	// Check ownership again before the credential crosses the token endpoint.
	if err = c.tokenClientGuard(ctx, b); err != nil {
		return Secret{}, err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {b.ClientID}, "client_secret": {credential.Value}}
	started := time.Now()
	response, err = c.http.Do(ctx, http.MethodPost, "/realms/"+c.realm+"/protocol/openid-connect/token", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	if err != nil {
		return Secret{}, c.operationError(ctx, err)
	}
	if response.StatusCode != http.StatusOK {
		return Secret{}, statusError(response.StatusCode)
	}
	var grant struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"id_token"`
		Type    string `json:"token_type"`
		Expires int    `json:"expires_in"`
	}
	if decode(response.Body, &grant) != nil || !credentialValue(grant.Access) || grant.Refresh != "" || grant.ID != "" || !strings.EqualFold(grant.Type, "Bearer") || grant.Expires < 1 || grant.Expires > p.AccessTokenLifetimeSeconds {
		return Secret{}, ErrTokenPolicy
	}
	keys, err := c.http.Do(ctx, http.MethodGet, "/realms/"+c.realm+"/protocol/openid-connect/certs", nil, nil)
	if err != nil {
		return Secret{}, c.operationError(ctx, err)
	}
	if keys.StatusCode != http.StatusOK {
		return Secret{}, statusError(keys.StatusCode)
	}
	if err = verifyServiceAccountClaims(c.platform.VerifyToken, c.Issuer(), b.ClientID, p, grant.Access, keys.Body, grant.Expires, started); err != nil {
		return Secret{}, err
	}
	if err = c.tokenClientGuard(ctx, b); err != nil {
		return Secret{}, err
	}
	return Secret{credential.Value}, nil
}

func exactTokenStrings(value any, want []string, scalar bool) bool {
	actual := []string{}
	if text, ok := value.(string); ok && scalar {
		actual = append(actual, text)
	} else {
		entries, ok := value.([]any)
		if !ok {
			return false
		}
		for _, entry := range entries {
			text, ok := entry.(string)
			if !ok || text == "" {
				return false
			}
			actual = append(actual, text)
		}
	}
	actual = slices.Clone(actual)
	expected := slices.Clone(want)
	slices.Sort(actual)
	slices.Sort(expected)
	return slices.Equal(actual, expected)
}

func verifyServiceAccountClaims(verify func(issuer, audience, token string, keys []byte) error, issuer, clientID string, p ServiceAccountTokenPolicy, token string, keys []byte, expires int, started time.Time) error {
	// The verifier of the auth component (Platform.VerifyToken) checks signature, issuer, expiry, algorithm,
	// and key selection. It never uses a signing-key URL from the token.
	if err := verify(issuer, p.Audiences[0], token, keys); err != nil {
		return ErrTokenPolicy
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ErrTokenPolicy
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return ErrTokenPolicy
	}
	var claims map[string]any
	if decode(payload, &claims) != nil {
		return ErrTokenPolicy
	}
	if claims["iss"] != issuer || claims["sub"] != p.Subject || claims["azp"] != clientID || !exactTokenStrings(claims["aud"], p.Audiences, true) {
		return ErrTokenPolicy
	}
	for path, roles := range p.RoleClaims {
		var current any = claims
		missing := false
		for _, part := range strings.Split(path, ".") {
			object, ok := current.(map[string]any)
			if !ok {
				return ErrTokenPolicy
			}
			current, ok = object[part]
			if !ok {
				missing = true
				break
			}
		}
		// Keycloak omits a role claim when no role is effective. Explicit null and
		// a non-object parent are not a valid empty claim.
		if missing && len(roles) == 0 {
			continue
		}
		if !exactTokenStrings(current, roles, false) {
			return ErrTokenPolicy
		}
	}
	if _, ok := claims["iat"].(float64); !ok {
		return ErrTokenPolicy
	}
	if _, ok := claims["exp"].(float64); !ok {
		return ErrTokenPolicy
	}
	var times struct {
		Issued json.Number `json:"iat"`
		Expiry json.Number `json:"exp"`
	}
	if decode(payload, &times) != nil {
		return ErrTokenPolicy
	}
	iat, e1 := times.Issued.Int64()
	exp, e2 := times.Expiry.Int64()
	now := time.Now().Unix()
	lifetime := int64(p.AccessTokenLifetimeSeconds)
	// A lower lifetime can indicate a different policy. Allow only rounding in
	// expires_in; the signed lifetime must equal the declared lifetime exactly.
	if e1 != nil || e2 != nil || iat < started.Unix()-1 || iat > now || exp <= iat || exp-iat != lifetime || int64(expires) < lifetime-1 || int64(expires) > lifetime {
		return ErrTokenPolicy
	}
	return nil
}
