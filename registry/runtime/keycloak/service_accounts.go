package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
)

// ServiceAccountPolicy sets the base client configuration. The application
// supplies ownership, roles, claims, and any shorter token lifetime limit.
// Ownership keys for this profile must start with stego.owner. so application
// metadata cannot become a Keycloak protocol setting.
// This policy does not prove that role, scope, or mapper policy is complete.
type ServiceAccountPolicy struct {
	DisplayName                string
	AccessTokenLifetimeSeconds int
}

func serviceAccountConfiguration(b ClientBinding, p ServiceAccountPolicy) (ClientRepresentation, error) {
	desired, err := oidcClientConfiguration(b, p.DisplayName, p.AccessTokenLifetimeSeconds)
	if err != nil {
		return ClientRepresentation{}, err
	}
	desired.ServiceAccountsEnabled = true
	return desired, nil
}

// CreateDisabledServiceAccount uses a stable ID from application state. Save
// that ID before this call so a later reconciliation can inspect an uncertain
// result. A conflict never causes adoption, deletion, or an automatic retry.
// Keycloak assigns the secret. This method does not accept or return a secret.
func (c *Client) CreateDisabledServiceAccount(ctx context.Context, b ClientBinding, p ServiceAccountPolicy) (ClientRepresentation, error) {
	desired, err := serviceAccountConfiguration(b, p)
	if err != nil {
		return ClientRepresentation{}, err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return ClientRepresentation{}, err
	}
	defer done()
	return c.createDisabledClient(work, b, desired, serviceAccountConfigurationMatches, false)
}

// InspectDisabledServiceAccount checks the base client policy. It does not
// permit enablement or replace checks of effective roles and token claims.
func (c *Client) InspectDisabledServiceAccount(ctx context.Context, b ClientBinding, p ServiceAccountPolicy) (ClientRepresentation, error) {
	desired, err := serviceAccountConfiguration(b, p)
	if err != nil {
		return ClientRepresentation{}, err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return ClientRepresentation{}, err
	}
	defer done()
	return c.inspectDisabledServiceAccount(work, b, desired)
}
func (c *Client) inspectDisabledServiceAccount(ctx context.Context, b ClientBinding, desired ClientRepresentation) (ClientRepresentation, error) {
	return c.inspectDisabledClient(ctx, b, desired, serviceAccountConfigurationMatches)
}

// ConfigureDisabledServiceAccount repairs base settings only after ownership
// and explicit disablement are confirmed. It leaves roles, scopes, mappers,
// and credentials in place. Scope drift can still cause the final check to
// fail; the caller must repair that drift before the client can be enabled.
func (c *Client) ConfigureDisabledServiceAccount(ctx context.Context, b ClientBinding, p ServiceAccountPolicy) error {
	desired, err := serviceAccountConfiguration(b, p)
	if err != nil {
		return err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	return c.configureDisabledClient(work, b, desired, serviceAccountConfigurationMatches, false)
}

func serviceAccountConfigurationMatches(value ClientRepresentation, raw []byte, desired ClientRepresentation) bool {
	return serviceAccountConfigurationMatchesState(value, raw, desired, false)
}
func serviceAccountConfigurationMatchesState(value ClientRepresentation, raw []byte, desired ClientRepresentation, enabled bool) bool {
	if !clientFlowBindingsMatch(value, raw) {
		return false
	}
	if value.ID != desired.ID || value.ClientID != desired.ClientID || value.Name != desired.Name || value.Protocol != "openid-connect" || value.ClientAuthenticatorType != "client-secret" {
		return false
	}
	// Full representations contain these booleans even when false. A missing
	// field must not become an implicit false through Go's zero value.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	for key, expected := range map[string]string{"enabled": strconv.FormatBool(enabled), "publicClient": "false", "bearerOnly": "false", "consentRequired": "false", "serviceAccountsEnabled": "true", "standardFlowEnabled": "false", "implicitFlowEnabled": "false", "directAccessGrantsEnabled": "false", "fullScopeAllowed": "false"} {
		if string(bytes.TrimSpace(fields[key])) != expected {
			return false
		}
	}
	// Keycloak omits this field when no authorization resource server exists.
	if flag, exists := fields["authorizationServicesEnabled"]; exists && string(bytes.TrimSpace(flag)) != "false" {
		return false
	}
	if value.RedirectURIs == nil || len(value.RedirectURIs) != 0 || value.WebOrigins == nil || len(value.WebOrigins) != 0 || value.OptionalClientScopes == nil || len(value.OptionalClientScopes) != 0 {
		return false
	}
	// Keycloak can attach its built-in service_account scope at creation.
	// Its effective mappings still require the separate role and claim checks.
	if value.DefaultClientScopes == nil || !(len(value.DefaultClientScopes) == 0 || (len(value.DefaultClientScopes) == 1 && value.DefaultClientScopes[0] == "service_account")) {
		return false
	}
	for key, expected := range desired.Attributes {
		if value.Attributes[key] != expected {
			return false
		}
	}
	return true
}
