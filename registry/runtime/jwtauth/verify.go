package jwtauth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const maxTokenBytes = 16384
const maxKeyFileBytes = 65536

// Identity contains claims from a verified token. Authorization remains a
// separate decision. A role claim alone does not grant access to a resource.
type Identity struct {
	Issuer     string            `json:"issuer"`
	UserID     string            `json:"user_id"`
	Role       string            `json:"role"`
	Attributes map[string]string `json:"attributes"`
	Username   string            `json:"username"`
	Email      string            `json:"email"`
	GivenName  string            `json:"given_name"`
	FamilyName string            `json:"family_name"`
	Roles      []string          `json:"roles"`
	ExpiresAt  time.Time         `json:"expires_at"`
}

type contextKey struct{}

var identityKey contextKey

// IdentityFromContext gives the identity that Authenticate, Middleware or the SSO handler put in the context, or the
// zero Identity.
func IdentityFromContext(ctx context.Context) Identity {
	id, _ := ctx.Value(identityKey).(Identity)
	return id
}

// Config fixes the trust rules for one token issuer and one API audience, and the answer of Middleware to a refused
// request. The zero value is refused: it has no issuer, no audience and no key.
type Config struct {
	Issuer     string
	Audience   string
	PublicKey  *rsa.PublicKey
	RolesClaim string
	// KeyID, when it is not empty, is the one kid that a token must name (key_id). Empty: the kid is not compared.
	KeyID string
	// Header is the request header that holds the credential. Empty is Authorization, which takes only the Bearer
	// scheme; another header also takes a bare token.
	Header string
	// ErrorType and ErrorCode are the type and the code of the problem document of a refusal. An empty ErrorType is
	// about:blank.
	ErrorType string
	ErrorCode string
}

// ErrKeyID is the refusal of a token that the key signed and that passes each other check, but whose kid is not
// the declared key ID. Its text holds no key ID.
var ErrKeyID = errors.New("the key ID of the token is not the declared key ID")

// Verifier can be shared by HTTP and application transport adapters.
type Verifier struct {
	parser    *jwt.Parser
	key       *rsa.PublicKey
	rolesPath []string
	keyID     string
	answer    answer
}

type jwtClaims struct {
	jwt.RegisteredClaims
	Role       string            `json:"role"`
	Attributes map[string]string `json:"attributes"`
	Username   string            `json:"preferred_username"`
	Email      string            `json:"email"`
	GivenName  string            `json:"given_name"`
	FamilyName string            `json:"family_name"`
}

func (claims jwtClaims) Validate() error {
	if strings.TrimSpace(claims.Subject) == "" {
		return errors.New("token subject is required")
	}
	if claims.IssuedAt == nil || claims.ExpiresAt == nil || !claims.IssuedAt.Before(claims.ExpiresAt.Time) {
		return errors.New("token requires a valid issue time and expiry")
	}
	return nil
}

// NewVerifier validates configuration before any requests can be accepted.
func NewVerifier(config Config) (*Verifier, error) {
	rolesPath, err := validateTrust(config)
	if err != nil {
		return nil, err
	}
	key := config.PublicKey
	if key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || key.N.Bit(0) == 0 || key.E != 65537 {
		return nil, errors.New("authentication requires a 2048 to 8192 bit RSA public key with exponent 65537")
	}
	if len(config.KeyID) > 255 || !cleanKeyID(config.KeyID) {
		return nil, errors.New("authentication key ID must be at most 255 bytes of text with no control or invisible character and no space at its ends")
	}
	answer, err := newAnswer(config)
	if err != nil {
		return nil, err
	}
	return &Verifier{
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithIssuer(config.Issuer),
			jwt.WithAudience(config.Audience),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithStrictDecoding(),
		),
		key:       &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E},
		rolesPath: rolesPath,
		keyID:     config.KeyID,
		answer:    answer,
	}, nil
}

func validateTrust(config Config) ([]string, error) {
	rolesPath, err := claimPath(config.RolesClaim)
	if err != nil {
		return nil, err
	}
	issuer, err := url.Parse(config.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Fragment != "" {
		return nil, errors.New("authentication issuer must be an HTTPS URL")
	}
	if config.Audience == "" || strings.TrimSpace(config.Audience) != config.Audience {
		return nil, errors.New("authentication audience is required")
	}
	return rolesPath, nil
}

// answer is the request header and the problem document of a refusal of one verifier.
type answer struct {
	header    string
	errorType string
	errorCode string
}

// newAnswer checks the header of a configuration: the rule of the setting header of jwt-auth, so the runtime refuses
// what generation refused. Empty is Authorization; an empty ErrorType is about:blank.
func newAnswer(config Config) (answer, error) {
	header := config.Header
	if header == "" {
		header = "Authorization"
	}
	if textproto.CanonicalMIMEHeaderKey(header) == "" || strings.ContainsAny(header, " \t\r\n:") {
		return answer{}, errors.New("invalid authentication header")
	}
	for _, ch := range header {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", ch)) {
			return answer{}, errors.New("invalid authentication header")
		}
	}
	errorType := config.ErrorType
	if errorType == "" {
		errorType = "about:blank"
	}
	return answer{header: textproto.CanonicalMIMEHeaderKey(header), errorType: errorType, errorCode: config.ErrorCode}, nil
}

// Verify checks a token before it exposes any identity claims.
func (v *Verifier) Verify(raw string) (Identity, error) {
	if v == nil || v.parser == nil || v.key == nil {
		return Identity{}, errors.New("authentication verifier is not initialized")
	}
	if len(raw) == 0 || len(raw) > maxTokenBytes {
		return Identity{}, errors.New("invalid token size")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Identity{}, errors.New("invalid token format")
	}
	for _, segment := range parts[:2] {
		data, err := base64.RawURLEncoding.Strict().DecodeString(segment)
		if err != nil {
			return Identity{}, errors.New("invalid token encoding")
		}
		if err := checkJSONObject(data); err != nil {
			return Identity{}, err
		}
	}
	claims := new(jwtClaims)
	undeclared := false
	token, err := v.parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodRS256 {
			return nil, errors.New("unsupported signing algorithm")
		}
		if kind, ok := token.Header["typ"].(string); !ok || kind != "JWT" {
			return nil, errors.New("unsupported token type")
		}
		for _, name := range []string{"crit", "jku", "jwk", "x5u"} {
			if _, present := token.Header[name]; present {
				return nil, errors.New("unsupported token header")
			}
		}
		if v.keyID != "" {
			kid, ok := token.Header["kid"].(string)
			undeclared = !ok || kid != v.keyID
		}
		return v.key, nil
	})
	if err != nil || token == nil || !token.Valid {
		return Identity{}, errors.New("invalid authentication token")
	}
	if err := accessTokenOnly(parts[1]); err != nil {
		return Identity{}, err
	}
	roles, err := v.roles(parts[1])
	if err != nil {
		return Identity{}, err
	}
	// The cause is named only for a token that the key signed and that passes each other check, so no caller
	// finds the declared key ID by trial.
	if undeclared {
		return Identity{}, ErrKeyID
	}
	return Identity{Issuer: claims.Issuer, UserID: claims.Subject, Role: claims.Role, Attributes: claims.Attributes,
		Username: claims.Username, Email: claims.Email, GivenName: claims.GivenName, FamilyName: claims.FamilyName, Roles: roles, ExpiresAt: claims.ExpiresAt.Time}, nil
}

// Authenticate supplies the same verified identity to each transport.
func (v *Verifier) Authenticate(ctx context.Context, raw string) (context.Context, error) {
	if ctx == nil {
		return nil, errors.New("authentication requires a context")
	}
	id, err := v.Verify(raw)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, identityKey, id), nil
}

func claimPath(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	parts := strings.Split(value, ".")
	if len(value) > 128 || len(parts) > 8 {
		return nil, errors.New("invalid role claim path")
	}
	for _, part := range parts {
		if part == "" {
			return nil, errors.New("invalid role claim path")
		}
		for _, ch := range part {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
				return nil, errors.New("invalid role claim path")
			}
		}
	}
	return parts, nil
}

// accessTokenOnly refuses a token that is not an access token: one that holds a claim that marks an ID token
// (at_hash, c_hash, nonce or events), or whose payload typ is present and is not the string Bearer
// (ST-SUP-RC11-OC33). It runs after the signature and claim checks, and its error names no claim.
func accessTokenOnly(encoded string) error {
	refused := errors.New("invalid authentication token")
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return refused
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(data, &claims); err != nil || claims == nil {
		return refused
	}
	for _, name := range []string{"at_hash", "c_hash", "nonce", "events"} {
		if _, present := claims[name]; present {
			return refused
		}
	}
	// The payload typ is an allow list: absent, or the JSON string Bearer of a Keycloak access token. null, another
	// type and every other kind, such as Offline, are refused.
	if kind, present := claims["typ"]; present {
		var name string
		if len(kind) == 0 || kind[0] != '"' || json.Unmarshal(kind, &name) != nil || name != "Bearer" {
			return refused
		}
	}
	return nil
}

// roles reads only the configured claim after signature and claim validation.
// An absent claim grants no roles. A malformed claim fails authentication.
func (v *Verifier) roles(encoded string) ([]string, error) {
	if len(v.rolesPath) == 0 {
		return nil, nil
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid role claim")
	}
	for _, part := range v.rolesPath {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(data, &object); err != nil || object == nil {
			return nil, errors.New("invalid role claim")
		}
		child, present := object[part]
		if !present {
			return nil, nil
		}
		data = child
	}
	var roles []string
	if len(data) == 0 || data[0] != '[' || json.Unmarshal(data, &roles) != nil || len(roles) > 128 {
		return nil, errors.New("invalid role claim")
	}
	for _, role := range roles {
		if len(role) == 0 || len(role) > 256 || strings.TrimSpace(role) != role {
			return nil, errors.New("invalid role claim")
		}
	}
	return roles, nil
}

// checkJSONObject rejects duplicate names and invalid Unicode before JWT
// decoding. This prevents different consumers from reading different claims.
func checkJSONObject(data []byte) error {
	if !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return errors.New("invalid token Unicode")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("token must contain JSON objects")
	}
	var readValue func(json.Token, int) error
	readValue = func(start json.Token, depth int) error {
		if depth > 32 {
			return errors.New("token nesting limit exceeded")
		}
		switch start {
		case json.Delim('{'):
			names := make(map[string]bool)
			for decoder.More() {
				name, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := name.(string)
				if !ok || names[key] {
					return errors.New("duplicate token member")
				}
				names[key] = true
				value, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := readValue(value, depth+1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("invalid token object")
			}
		case json.Delim('['):
			for decoder.More() {
				value, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := readValue(value, depth+1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("invalid token array")
			}
		}
		return nil
	}
	if err := readValue(first, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("extra token JSON data")
	}
	return nil
}

// validUnicodeEscapes refuses an unmatched UTF-16 surrogate escape: encoding/json replaces it, so distinct invalid
// inputs could become one value. It is the check that the generated JSON boundaries share (gen.UnicodeEscapeValidation).
func validUnicodeEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		value, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xDC00 && value <= 0xDFFF {
			return false
		}
		if value < 0xD800 || value > 0xDBFF {
			continue
		}
		if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xDC00 || low > 0xDFFF {
			return false
		}
		i += 6
	}
	return true
}

// cleanKeyID reports whether a key ID is valid UTF-8 with no space at its ends and no control character, format
// character (such as U+200B or U+FEFF), line or paragraph separator, or U+FFFD: the rule of the key set of the runtime.
func cleanKeyID(text string) bool {
	if !utf8.ValidString(text) || strings.TrimSpace(text) != text {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return false
		}
	}
	return true
}
