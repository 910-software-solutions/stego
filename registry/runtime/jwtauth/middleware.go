package jwtauth

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/910-software-solutions/stego/registry/runtime/apiversion"
)

// Declaration is what the declaration of jwt-auth states for one service, which the generated package gives. An empty
// value states nothing: the variable of the environment gives it, as Config and the setting describe.
type Declaration struct {
	// Issuer and Audience win over STEGO_AUTH_ISSUER and STEGO_AUTH_AUDIENCE: a variable set to another value is
	// refused (ST-SUP-RC11-OC04, ST-SUP-RC21-OC09).
	Issuer, Audience string
	// PublicKeyFile and RolesClaim are the defaults of STEGO_AUTH_PUBLIC_KEY_FILE and STEGO_AUTH_ROLES_CLAIM.
	PublicKeyFile, RolesClaim string
	// KeyID is the declared key_id; no variable changes it.
	KeyID string
	// Header, ErrorType and ErrorCode are those of Config.
	Header, ErrorType, ErrorCode string
}

func (a answer) extractToken(r *http.Request) string {
	values := r.Header.Values(a.header)
	if len(values) != 1 || len(values[0]) > maxTokenBytes+7 {
		return ""
	}
	parts := strings.Fields(values[0])
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return parts[1]
	}
	if a.header != "Authorization" && len(parts) == 1 {
		return parts[0]
	}
	return ""
}

// Middleware lets a request through only with a verified identity in its context, and answers each other request
// with 401 and a problem document that holds no token.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A nil or zero Verifier answers as the zero Config would, and refuses each request in Authenticate.
		answer := answer{header: "Authorization", errorType: "about:blank"}
		if v != nil && v.answer.header != "" {
			answer = v.answer
		}
		raw := answer.extractToken(r)
		if raw == "" {
			answer.writeAuthError(w, r, "missing authentication token")
			return
		}
		ctx, err := v.Authenticate(r.Context(), raw)
		if errors.Is(err, ErrKeyID) {
			answer.writeAuthChallenge(w, r, ErrKeyID.Error(), challengeKeyID)
			return
		}
		if err != nil {
			answer.writeAuthError(w, r, "invalid authentication token")
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// declaredValue gives the value that the declaration states, or the variable name when it states none. A variable
// set to another value than the stated one is refused, so an override cannot make the service accept tokens of
// another issuer or audience: the declaration wins (ST-SUP-RC11-OC04, ST-SUP-RC21-OC09).
func declaredValue(name, stated string) (string, error) {
	value := os.Getenv(name)
	if stated == "" {
		return value, nil
	}
	if value != "" && value != stated {
		return "", errors.New(name + " differs from the value that the declaration states, which wins")
	}
	return stated, nil
}

// NewAuthMiddleware loads a public key once. Restart after a key change.
func NewAuthMiddleware(declared Declaration) (func(http.Handler) http.Handler, error) {
	verifier, err := NewVerifierFromEnvironment(declared)
	if err != nil {
		return nil, err
	}
	return verifier.Middleware, nil
}

// NewVerifierFromEnvironment loads one verifier for all application transports, from the declared values and the
// variables STEGO_AUTH_PUBLIC_KEY_FILE, STEGO_AUTH_ISSUER, STEGO_AUTH_AUDIENCE and STEGO_AUTH_ROLES_CLAIM.
func NewVerifierFromEnvironment(declared Declaration) (*Verifier, error) {
	keyFile := envOrDefault("STEGO_AUTH_PUBLIC_KEY_FILE", declared.PublicKeyFile)
	if keyFile == "" {
		return nil, errors.New("STEGO_AUTH_PUBLIC_KEY_FILE is required")
	}
	pathInfo, err := os.Stat(keyFile)
	if err != nil || !pathInfo.Mode().IsRegular() {
		return nil, errors.New("authentication key must be a regular file")
	}
	file, err := os.Open(keyFile)
	if err != nil {
		return nil, fmt.Errorf("opening authentication public key: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("authentication key must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxKeyFileBytes+1))
	if err != nil || len(data) > maxKeyFileBytes {
		return nil, errors.New("cannot read authentication public key within size limit")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || !strings.HasPrefix(strings.TrimSpace(string(data)), "-----BEGIN ") || len(strings.TrimSpace(string(rest))) != 0 || (block.Type != "PUBLIC KEY" && block.Type != "RSA PUBLIC KEY") {
		return nil, errors.New("authentication key must contain one RSA public key PEM block")
	}
	key, err := jwt.ParseRSAPublicKeyFromPEM(data)
	if err != nil {
		return nil, fmt.Errorf("invalid authentication public key: %w", err)
	}
	issuer, err := declaredValue("STEGO_AUTH_ISSUER", declared.Issuer)
	if err != nil {
		return nil, err
	}
	audience, err := declaredValue("STEGO_AUTH_AUDIENCE", declared.Audience)
	if err != nil {
		return nil, err
	}
	return NewVerifier(Config{
		Issuer:     issuer,
		Audience:   audience,
		PublicKey:  key,
		RolesClaim: envOrDefault("STEGO_AUTH_ROLES_CLAIM", declared.RolesClaim),
		KeyID:      declared.KeyID,
		Header:     declared.Header,
		ErrorType:  declared.ErrorType,
		ErrorCode:  declared.ErrorCode,
	})
}

// The WWW-Authenticate challenges of a refused token: the one fixed challenge, and the one that names a kid that is
// not the declared key ID, as the runtime middleware sends it. Neither holds a key ID.
const (
	challengeToken = `Bearer error="invalid_token"`
	challengeKeyID = `Bearer error="invalid_token", error_description="the key ID of the token is not the declared key ID"`
)

func (a answer) writeAuthError(w http.ResponseWriter, r *http.Request, detail string) {
	a.writeAuthChallenge(w, r, detail, challengeToken)
}

func (a answer) writeAuthChallenge(w http.ResponseWriter, r *http.Request, detail, challenge string) {
	response := map[string]any{
		"type": a.errorType, "title": "Unauthorized", "status": http.StatusUnauthorized,
		"detail": detail, "code": a.errorCode, "instance": apiversion.Path(r),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	// Once headers are sent, a client write error cannot change this response.
	_ = json.NewEncoder(w).Encode(response)
}
