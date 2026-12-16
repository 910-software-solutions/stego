package jwtauth

import (
	"context"
	"net/http"
	"strings"

	jwt "github.com/golang-jwt/jwt/v5"
)

type ctxKey int

const (
	tokenContextKey ctxKey = iota
	usernameContextKey
)

// Payload represents the caller's identity extracted from JWT claims.
// Fields are populated via fallback chains to support both Red Hat SSO
// and RHD (Red Hat Developer) JWT formats.
type Payload struct {
	Username  string // from "username" -> "preferred_username" -> "sub"
	FirstName string // from "first_name" -> "given_name" -> split("name")[0]
	LastName  string // from "last_name" -> "family_name" -> split("name")[1]
	Email     string // from "email"
	ClientID  string // from "clientId"
	Issuer    string // from "iss"
}

// TokenFromContext retrieves the raw parsed JWT token from the request context.
// Returns nil if no token is present.
func TokenFromContext(ctx context.Context) *jwt.Token {
	token, _ := ctx.Value(tokenContextKey).(*jwt.Token)
	return token
}

// GetAuthPayloadFromContext extracts a Payload from the JWT claims stored
// in the context. Returns a zero Payload if no token is present.
func GetAuthPayloadFromContext(ctx context.Context) Payload {
	token := TokenFromContext(ctx)
	if token == nil {
		return Payload{}
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return Payload{}
	}
	return extractPayload(claims)
}

// GetAuthPayload is a convenience wrapper that extracts the Payload from
// an HTTP request's context.
func GetAuthPayload(r *http.Request) Payload {
	return GetAuthPayloadFromContext(r.Context())
}

// GetUsernameFromContext retrieves the username stored in the context
// by the authentication middleware.
func GetUsernameFromContext(ctx context.Context) string {
	username, _ := ctx.Value(usernameContextKey).(string)
	return username
}

// SetUsernameContext returns a new context with the username stored.
func SetUsernameContext(ctx context.Context, username string) context.Context {
	return context.WithValue(ctx, usernameContextKey, username)
}

// extractPayload builds a Payload from JWT MapClaims using fallback chains.
func extractPayload(claims jwt.MapClaims) Payload {
	p := Payload{
		Username: claimString(claims, "username", "preferred_username", "sub"),
		Email:    claimString(claims, "email"),
		ClientID: claimString(claims, "clientId"),
		Issuer:   claimString(claims, "iss"),
	}

	// FirstName fallback chain.
	p.FirstName = claimString(claims, "first_name", "given_name")
	if p.FirstName == "" {
		if name := claimString(claims, "name"); name != "" {
			parts := strings.SplitN(name, " ", 2)
			p.FirstName = parts[0]
		}
	}

	// LastName fallback chain.
	p.LastName = claimString(claims, "last_name", "family_name")
	if p.LastName == "" {
		if name := claimString(claims, "name"); name != "" {
			parts := strings.SplitN(name, " ", 2)
			if len(parts) > 1 {
				p.LastName = parts[1]
			}
		}
	}

	return p
}

// claimString returns the first non-empty string value found for the given
// claim keys, implementing the fallback chain.
func claimString(claims jwt.MapClaims, keys ...string) string {
	for _, key := range keys {
		if v, ok := claims[key]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}
