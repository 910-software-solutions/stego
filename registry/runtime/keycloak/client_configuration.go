package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// Keycloak sets this metadata when it creates a confidential client secret.
// It is not an application policy input. Preserve its canonical timestamp.
const clientSecretCreationTime = "client.secret.creation.time"

func validSecretCreationTime(value string) bool {
	timestamp, err := strconv.ParseInt(value, 10, 64)
	return err == nil && timestamp > 0 && strconv.FormatInt(timestamp, 10) == value
}

var ErrClientConfiguration = errors.New("Keycloak client configuration is not confirmed")

func oidcClientConfiguration(b ClientBinding, name string, lifetime int) (ClientRepresentation, error) {
	if err := b.validate(); err != nil {
		return ClientRepresentation{}, err
	}
	if (name != "" && !textValue(name, 255)) || lifetime < 1 || lifetime > 3600 {
		return ClientRepresentation{}, errors.New("invalid Keycloak client policy")
	}
	attributes := map[string]string{
		"access.token.lifespan":                     strconv.Itoa(lifetime),
		"client_credentials.use_refresh_token":      "false",
		"oauth2.device.authorization.grant.enabled": "false",
		"oidc.ciba.grant.enabled":                   "false",
		"standard.token.exchange.enabled":           "false",
		"oauth2.jwt.authorization.grant.enabled":    "false",
		"external.token.enabled":                    "false",
	}
	for key, value := range b.Attributes {
		if !strings.HasPrefix(key, "stego.owner.") || len(key) == len("stego.owner.") {
			return ClientRepresentation{}, errors.New("client ownership attributes require the stego.owner. prefix")
		}
		attributes[key] = value
	}
	return ClientRepresentation{ID: b.ID, ClientID: b.ClientID, Name: name, Protocol: "openid-connect", ClientAuthenticatorType: "client-secret",
		AuthenticationFlowBindingOverrides: map[string]string{}, RedirectURIs: []string{}, WebOrigins: []string{}, DefaultClientScopes: []string{}, OptionalClientScopes: []string{}, Attributes: attributes}, nil
}

type clientConfigurationCheck func(ClientRepresentation, []byte, ClientRepresentation) bool

func (c *Client) createDisabledClient(ctx context.Context, b ClientBinding, desired ClientRepresentation, check clientConfigurationCheck, replaceAttributes bool) (ClientRepresentation, error) {
	body, err := json.Marshal(desired)
	if err != nil {
		return ClientRepresentation{}, ErrResponse
	}
	response, err := c.admin(ctx, http.MethodPost, "/clients", body)
	if err != nil {
		return ClientRepresentation{}, err
	}
	if response.StatusCode != http.StatusCreated {
		return ClientRepresentation{}, statusError(response.StatusCode)
	}
	// Ignore Location. Keycloak can apply creation defaults after it reads the
	// requested attributes. Confirm ownership and disablement before applying
	// the complete base policy, then confirm the stored result.
	if err = c.configureDisabledClient(ctx, b, desired, check, replaceAttributes); err != nil {
		return ClientRepresentation{}, err
	}
	return c.inspectDisabledClient(ctx, b, desired, check)
}
func (c *Client) inspectDisabledClient(ctx context.Context, b ClientBinding, desired ClientRepresentation, check clientConfigurationCheck) (ClientRepresentation, error) {
	value, raw, err := c.boundClient(ctx, b)
	if err != nil {
		return ClientRepresentation{}, err
	}
	if !check(value, raw, desired) {
		return ClientRepresentation{}, ErrClientConfiguration
	}
	return value, nil
}
func (c *Client) configureDisabledClient(ctx context.Context, b ClientBinding, desired ClientRepresentation, check clientConfigurationCheck, replaceAttributes bool) error {
	value, raw, err := c.boundClient(ctx, b)
	if err != nil {
		return err
	}
	if !explicitFlag(raw, "enabled", false) {
		return ErrClientConfiguration
	}
	if check(value, raw, desired) {
		return nil
	}
	body, err := json.Marshal(desired)
	if err != nil {
		return ErrResponse
	}
	var update map[string]json.RawMessage
	if json.Unmarshal(body, &update) != nil {
		return ErrResponse
	}
	// Scope assignments have separate endpoints. An empty name clears the old
	// display name. No secret, role, or mapper value is sent in this update.
	delete(update, "defaultClientScopes")
	delete(update, "optionalClientScopes")
	update["name"], err = json.Marshal(desired.Name)
	if err != nil {
		return ErrResponse
	}
	// Keycloak treats this map as a patch. Omitted bindings remain unchanged.
	// Send an explicit empty value for each old binding to remove it.
	if len(value.AuthenticationFlowBindingOverrides) > 64 {
		return ErrResponse
	}
	clearFlows := map[string]string{}
	for key, flow := range value.AuthenticationFlowBindingOverrides {
		if !textValue(key, 128) || (flow != "" && !textValue(flow, 255)) {
			return ErrResponse
		}
		clearFlows[key] = ""
	}
	update["authenticationFlowBindingOverrides"], err = json.Marshal(clearFlows)
	if err != nil {
		return ErrResponse
	}
	// Interactive profiles own the complete attribute set. Keycloak also patches
	// this map, so omitted settings require explicit empty removal entries.
	if replaceAttributes {
		if len(value.Attributes) > 128 {
			return ErrResponse
		}
		attributes := map[string]string{}
		for key := range value.Attributes {
			if !textValue(key, 255) {
				return ErrResponse
			}
			if !desired.PublicClient && key == clientSecretCreationTime {
				// A public or bearer-only client has no secret. Keycloak supplies fresh
				// metadata when this update restores the confidential profile.
				if !value.PublicClient && !value.BearerOnly && !validSecretCreationTime(value.Attributes[key]) {
					return ErrResponse
				}
				continue
			}
			attributes[key] = ""
		}
		for key, want := range desired.Attributes {
			attributes[key] = want
		}
		update["attributes"], err = json.Marshal(attributes)
		if err != nil {
			return ErrResponse
		}
	}
	body, err = json.Marshal(update)
	if err != nil {
		return ErrResponse
	}
	response, err := c.admin(ctx, http.MethodPut, "/clients/"+b.ID, body)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusNoContent {
		return statusError(response.StatusCode)
	}
	_, err = c.inspectDisabledClient(ctx, b, desired, check)
	return err
}

// These profiles use the realm's authentication flow. They do not permit
// client-specific flow overrides or browser logout and management targets.
func clientFlowBindingsMatch(value ClientRepresentation, raw []byte) bool {
	return value.RootURL == "" && value.BaseURL == "" && value.AdminURL == "" &&
		explicitFlag(raw, "frontchannelLogout", false) && explicitFlag(raw, "surrogateAuthRequired", false) &&
		value.AuthenticationFlowBindingOverrides != nil && len(value.AuthenticationFlowBindingOverrides) == 0
}
