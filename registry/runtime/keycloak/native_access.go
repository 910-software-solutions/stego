package keycloak

import (
	"context"
	"errors"
)

// NativeAccessPolicy separates application values from provider sequencing.
// Roles are local leaf definitions. Scopes and Claims control token access.
// This operation does not grant users a role or infer application authorization.
type NativeAccessPolicy struct {
	Client NativeClientPolicy
	Roles  []string
	Scopes RolePolicy
	Claims TokenClaimsPolicy
}

func (p NativeAccessPolicy) configuration(b ClientBinding) (ClientRepresentation, error) {
	desired, err := nativeClientConfiguration(b, p.Client)
	if err != nil {
		return ClientRepresentation{}, err
	}
	if err = validateRoleNames(p.Roles); err != nil {
		return ClientRepresentation{}, err
	}
	if err = validateServiceAccountRoles(p.Scopes); err != nil {
		return ClientRepresentation{}, err
	}
	if err = p.Claims.validate(); err != nil {
		return ClientRepresentation{}, err
	}
	if len(p.Claims.AudienceClients)+len(p.Claims.CustomAudiences) == 0 {
		return ClientRepresentation{}, errors.New("native access requires an explicit token audience")
	}
	return desired, nil
}

// InspectNativeClientAccess requires the full policy and enabled state. It is
// read-only. It does not prove a user's authorization or an issued token.
func (c *Client) InspectNativeClientAccess(ctx context.Context, b ClientBinding, p NativeAccessPolicy) error {
	desired, err := p.configuration(b)
	if err != nil {
		return err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	return c.inspectNativeAccess(work, b, p, desired, true)
}

func (c *Client) inspectNativeAccess(ctx context.Context, b ClientBinding, p NativeAccessPolicy, desired ClientRepresentation, enabled bool) error {
	return c.inspectInteractiveAccess(ctx, b, p.Roles, p.Scopes, p.Claims, desired, enabled)
}
func (c *Client) inspectInteractiveAccess(ctx context.Context, b ClientBinding, rolesPolicy []string, scopes RolePolicy, claims TokenClaimsPolicy, desired ClientRepresentation, enabled bool) error {
	value, raw, err := c.boundClient(ctx, b)
	if err != nil {
		return err
	}
	if !interactiveClientConfigurationMatchesState(value, raw, desired, enabled) {
		return ErrClientConfiguration
	}
	roles, err := c.resolveRoles(ctx, b.ID, rolesPolicy)
	if err != nil {
		return err
	}
	if err = c.inspectClientScopePolicy(ctx, b, scopes); err != nil {
		return err
	}
	if err = c.inspectTokenMappers(ctx, b, claims); err != nil {
		return err
	}
	confirmed, err := c.resolveRoles(ctx, b.ID, rolesPolicy)
	if err != nil {
		return err
	}
	if !sameRoles(roles, confirmed) {
		return ErrRolePolicy
	}
	value, raw, err = c.boundClient(ctx, b)
	if err != nil {
		return err
	}
	if !interactiveClientConfigurationMatchesState(value, raw, desired, enabled) {
		return ErrClientConfiguration
	}
	return nil
}

// Base repair excludes scope assignments, which have separate endpoints.
// The complete scope policy is required before and after enablement.
func interactiveClientBaseMatches(value ClientRepresentation, raw []byte, desired ClientRepresentation) bool {
	value.DefaultClientScopes = []string{}
	value.OptionalClientScopes = []string{}
	return interactiveClientConfigurationMatchesState(value, raw, desired, false)
}

// ReconcileNativeClientAccess repairs an existing owned client and enables it
// only after the complete policy passes. CreateDisabledNativeClient remains a
// separate operation so the caller can save the stable binding before creation.
// A correct enabled client causes no writes. All repair runs while disabled.
// Use exclusive reconciliation: Keycloak has no atomic policy-and-enable API.
// The normal operation has one permit and a 15-second deadline. Failure cleanup
// retains that permit and has up to five more seconds, independent of caller
// cancellation. Closing the provider also stops cleanup.
func (c *Client) ReconcileNativeClientAccess(ctx context.Context, b ClientBinding, p NativeAccessPolicy) (err error) {
	desired, err := p.configuration(b)
	if err != nil {
		return err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	return c.reconcileInteractiveAccess(work, b, p.Roles, p.Scopes, p.Claims, desired)
}
func (c *Client) reconcileInteractiveAccess(work context.Context, b ClientBinding, roles []string, scopes RolePolicy, claims TokenClaimsPolicy, desired ClientRepresentation) error {
	return c.reconcileClientAccess(work, b, clientAccessPlan{
		inspect: func(ctx context.Context, enabled bool) error {
			return c.inspectInteractiveAccess(ctx, b, roles, scopes, claims, desired, enabled)
		},
		repair: func(ctx context.Context) error {
			if err := c.configureDisabledClient(ctx, b, desired, interactiveClientBaseMatches, true); err != nil {
				return err
			}
			if _, err := c.ensureClientRoles(ctx, b, roles); err != nil {
				return err
			}
			if err := c.reconcileClientScopes(ctx, b, scopes); err != nil {
				return err
			}
			return c.reconcileTokenMappers(ctx, b, claims)
		},
	})
}
