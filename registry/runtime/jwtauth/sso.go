package jwtauth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// SSOConfig is what the declaration of rh-sso-auth states for one service, which the generated package gives. The
// zero value is refused at startup: it has no issuer, no audience and no key source, and lets no path through
// without a token.
type SSOConfig struct {
	// Issuer and Audience win over STEGO_AUTH_ISSUER and STEGO_AUTH_AUDIENCE: a variable set to another value is
	// refused (ST-SUP-RC21-OC09). Empty: the variable gives the value.
	Issuer, Audience string
	// KeysURL, KeysFile and CAFile are the defaults of JWK_CERT_URL, JWK_CERT_FILE and JWK_CA_FILE: the key source of
	// JWKSConfig.
	KeysURL, KeysFile, CAFile string
	// PublicPaths are the exact request paths that pass without a token.
	PublicPaths []string
	// Header, ErrorType and ErrorCode are those of Config.
	Header, ErrorType, ErrorCode string
	// Trace is the Trace of JWKSConfig.
	Trace KeyTrace
}

// JWTHandler adds SSO claim mapping and exact public paths to the common verifier.
type JWTHandler struct {
	verifier    *JWKSVerifier
	publicPaths map[string]bool
	answer      answer
}

// NewJWTHandler validates trust and loads keys before the service accepts requests. The context bounds the initial
// key retrieval; use the service lifetime.
func NewJWTHandler(ctx context.Context, config SSOConfig) (*JWTHandler, error) {
	if ctx == nil {
		return nil, errors.New("SSO startup requires a context")
	}
	enabled := os.Getenv("AUTH_ENABLED")
	if enabled != "" && !strings.EqualFold(enabled, "true") {
		return nil, errors.New("SSO authentication cannot be disabled")
	}
	issuer, err := declaredValue("STEGO_AUTH_ISSUER", config.Issuer)
	if err != nil {
		return nil, err
	}
	audience, err := declaredValue("STEGO_AUTH_AUDIENCE", config.Audience)
	if err != nil {
		return nil, err
	}
	refusal, err := newAnswer(Config{Header: config.Header, ErrorType: config.ErrorType, ErrorCode: config.ErrorCode})
	if err != nil {
		return nil, err
	}
	verifier, err := NewJWKSVerifier(ctx, JWKSConfig{
		Trust:  Config{Issuer: issuer, Audience: audience},
		URL:    envOrDefault("JWK_CERT_URL", config.KeysURL),
		File:   envOrDefault("JWK_CERT_FILE", config.KeysFile),
		CAFile: envOrDefault("JWK_CA_FILE", config.CAFile),
		Trace:  config.Trace,
	})
	if err != nil {
		return nil, err
	}
	return &JWTHandler{verifier: verifier, publicPaths: exactPaths(config.PublicPaths), answer: refusal}, nil
}

// exactPaths gives the set of the public paths, each matched exactly.
func exactPaths(paths []string) map[string]bool {
	set := map[string]bool{}
	for _, path := range paths {
		set[path] = true
	}
	return set
}

// Build gives the middleware of the handler.
func (h *JWTHandler) Build() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if h.publicPaths[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}
			raw := h.answer.extractToken(r)
			identity, err := h.verifier.Verify(r.Context(), raw)
			if err != nil {
				h.answer.writeAuthError(w, r, "invalid authentication token")
				return
			}
			// Only the common verifier can establish trust. This parse supplies the
			// legacy SSO payload after signature, issuer, audience, and time checks.
			token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
			if err != nil {
				h.answer.writeAuthError(w, r, "invalid authentication token")
				return
			}
			token.Valid = true
			ctx := context.WithValue(r.Context(), tokenContextKey, token)
			payload := GetAuthPayloadFromContext(ctx)
			ctx = SetUsernameContext(ctx, payload.Username)
			// The verified identity holds the subject. The username can change, so it
			// stays in Identity.Username and never occupies the subject field.
			ctx = context.WithValue(ctx, identityKey, Identity{Issuer: payload.Issuer, UserID: identity.UserID, Username: payload.Username, ExpiresAt: identity.ExpiresAt,
				Attributes: map[string]string{"email": payload.Email, "first_name": payload.FirstName, "last_name": payload.LastName, "client_id": payload.ClientID, "issuer": payload.Issuer}})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// Stop stops the key source of the handler. Repeat calls are safe.
func (h *JWTHandler) Stop() {
	if h != nil {
		h.verifier.Stop()
	}
}
