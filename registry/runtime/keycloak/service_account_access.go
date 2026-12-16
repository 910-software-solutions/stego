package keycloak

import (
	"context"
	"errors"
)

// ServiceAccountAccessPolicy describes one dedicated service account. Save its
// provider subject before reconciliation. Roles are its complete grants;
// Scopes restrict which grants can enter tokens. Claims select claim paths.
type ServiceAccountAccessPolicy struct {
	Client  ServiceAccountPolicy
	Subject string
	Roles   RolePolicy
	Scopes  RolePolicy
	Claims  TokenClaimsPolicy
}

func (p ServiceAccountAccessPolicy) configuration(b ClientBinding) (ClientRepresentation, ServiceAccountTokenPolicy, error) {
	desired, err := serviceAccountConfiguration(b, p.Client)
	if err != nil {
		return ClientRepresentation{}, ServiceAccountTokenPolicy{}, err
	}
	if !identifier.MatchString(p.Subject) {
		return ClientRepresentation{}, ServiceAccountTokenPolicy{}, errors.New("invalid saved service-account subject")
	}
	for _, policy := range []RolePolicy{p.Roles, p.Scopes} {
		if err = validateServiceAccountRoles(policy); err != nil {
			return ClientRepresentation{}, ServiceAccountTokenPolicy{}, err
		}
	}
	if err = p.Claims.validate(); err != nil {
		return ClientRepresentation{}, ServiceAccountTokenPolicy{}, err
	}
	desired.Attributes["realm_client"] = "false"
	desired.Attributes["backchannel.logout.session.required"] = "true"
	desired.Attributes["backchannel.logout.revoke.offline.tokens"] = "false"
	proof := ServiceAccountTokenPolicy{Subject: p.Subject, AccessTokenLifetimeSeconds: p.Client.AccessTokenLifetimeSeconds, RoleClaims: map[string][]string{}}
	for _, client := range p.Claims.AudienceClients {
		proof.Audiences = append(proof.Audiences, client.ClientID)
	}
	proof.Audiences = append(proof.Audiences, p.Claims.CustomAudiences...)
	intersect := func(grants, scopes []string) []string {
		allowed := map[string]bool{}
		for _, name := range scopes {
			allowed[name] = true
		}
		result := []string{}
		for _, name := range grants {
			if allowed[name] {
				result = append(result, name)
			}
		}
		return result
	}
	clientRoles := func(policy RolePolicy, id string) []string {
		for _, grant := range policy.Clients {
			if grant.Client.ID == id {
				return grant.Names
			}
		}
		return nil
	}
	for _, claim := range p.Claims.ClientRoles {
		proof.RoleClaims[claim.Claim] = intersect(clientRoles(p.Roles, claim.Client.ID), clientRoles(p.Scopes, claim.Client.ID))
	}
	if p.Claims.RealmRolesClaim != "" {
		proof.RoleClaims[p.Claims.RealmRolesClaim] = intersect(p.Roles.Realm, p.Scopes.Realm)
	}
	if err = proof.validate(); err != nil {
		return ClientRepresentation{}, ServiceAccountTokenPolicy{}, err
	}
	return desired, proof, nil
}

func serviceAccountAccessMatches(value ClientRepresentation, raw []byte, desired ClientRepresentation, enabled, scopes bool) bool {
	if scopes && (value.DefaultClientScopes == nil || len(value.DefaultClientScopes) != 0 || value.OptionalClientScopes == nil || len(value.OptionalClientScopes) != 0) {
		return false
	}
	value.DefaultClientScopes = []string{}
	value.OptionalClientScopes = []string{}
	if !serviceAccountConfigurationMatchesState(value, raw, desired, enabled) {
		return false
	}
	count := 0
	for key, actual := range value.Attributes {
		if key == clientSecretCreationTime {
			if !validSecretCreationTime(actual) {
				return false
			}
			continue
		}
		expected, exists := desired.Attributes[key]
		if !exists || expected != actual {
			return false
		}
		count++
	}
	expected := len(desired.Attributes)
	if _, exists := desired.Attributes[clientSecretCreationTime]; exists {
		expected--
	}
	return count == expected
}

func (c *Client) inspectServiceAccountRolePolicy(ctx context.Context, subject string, p RolePolicy) error {
	if err := c.requireUser(ctx, subject, true); err != nil {
		return err
	}
	desired, err := c.resolveRolePolicy(ctx, p)
	if err != nil {
		return err
	}
	groups, err := c.serviceAccountGroups(ctx, subject)
	if err != nil {
		return err
	}
	if len(groups) != 0 {
		return ErrRolePolicy
	}
	path := "/users/" + subject + "/role-mappings"
	current, err := c.readServiceAccountRoles(ctx, subject)
	if err != nil {
		return err
	}
	if !sameRoleSets(current, desired) {
		return ErrRolePolicy
	}
	effective, err := c.readEffectiveRoles(ctx, path, roleClientIDs(current, desired))
	if err != nil {
		return err
	}
	if !sameRoleSets(effective, desired) {
		return ErrRolePolicy
	}
	confirmed, err := c.resolveRolePolicy(ctx, p)
	if err != nil {
		return err
	}
	if !sameRoleSets(confirmed, desired) {
		return ErrRolePolicy
	}
	groups, err = c.serviceAccountGroups(ctx, subject)
	if err != nil {
		return err
	}
	if len(groups) != 0 {
		return ErrRolePolicy
	}
	return nil
}

func (c *Client) inspectServiceAccountAccess(ctx context.Context, b ClientBinding, p ServiceAccountAccessPolicy, desired ClientRepresentation, proof ServiceAccountTokenPolicy, enabled bool) error {
	guard := func() error {
		value, raw, err := c.boundClient(ctx, b)
		if err != nil {
			return err
		}
		if !serviceAccountAccessMatches(value, raw, desired, enabled, true) {
			return ErrClientConfiguration
		}
		return nil
	}
	if err := guard(); err != nil {
		return err
	}
	if !enabled {
		if err := c.boundServiceAccount(ctx, b, p.Subject); err != nil {
			return err
		}
	}
	if err := c.inspectServiceAccountRolePolicy(ctx, p.Subject, p.Roles); err != nil {
		return err
	}
	if err := c.inspectClientScopePolicy(ctx, b, p.Scopes); err != nil {
		return err
	}
	if err := c.inspectTokenMappers(ctx, b, p.Claims); err != nil {
		return err
	}
	if enabled {
		if err := c.verifyServiceAccountToken(ctx, b, proof); err != nil {
			return err
		}
	}
	return guard()
}

// InspectServiceAccountAccess checks the complete enabled policy and a fresh
// token. It issues no administrative writes and never returns a credential.
func (c *Client) InspectServiceAccountAccess(ctx context.Context, b ClientBinding, p ServiceAccountAccessPolicy) error {
	desired, proof, err := p.configuration(b)
	if err != nil {
		return err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	return c.inspectServiceAccountAccess(work, b, p, desired, proof, true)
}

// ReconcileServiceAccountAccess uses the common checked-enable lifecycle.
// Repair requires the saved dedicated subject and runs while disabled. A full
// check and signed token proof follow enablement. Failure requires confirmed
// disablement or returns ErrAccessDisablementUnconfirmed. A correct enabled
// client causes no administrative writes. The caller must retain exclusive
// reconciliation and the saved binding; remote policy updates are not atomic.
func (c *Client) ReconcileServiceAccountAccess(ctx context.Context, b ClientBinding, p ServiceAccountAccessPolicy) error {
	return c.reconcileServiceAccountAccess(ctx, b, p, false)
}

// ReconcileDisabledServiceAccountAccess repairs the complete policy while
// disabled. It never enables the client or requests a client credential or
// token. The caller must retain the same exclusive reconciliation and subject.
func (c *Client) ReconcileDisabledServiceAccountAccess(ctx context.Context, b ClientBinding, p ServiceAccountAccessPolicy) error {
	return c.reconcileServiceAccountAccess(ctx, b, p, true)
}
func (c *Client) reconcileServiceAccountAccess(ctx context.Context, b ClientBinding, p ServiceAccountAccessPolicy, disabled bool) error {
	desired, proof, err := p.configuration(b)
	if err != nil {
		return err
	}
	work, done, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	return c.reconcileClientAccess(work, b, clientAccessPlan{
		keepDisabled: disabled,
		inspect: func(ctx context.Context, enabled bool) error {
			return c.inspectServiceAccountAccess(ctx, b, p, desired, proof, enabled)
		},
		repair: func(ctx context.Context) error {
			if err := c.requireUser(ctx, p.Subject, true); err != nil {
				return err
			}
			if err := c.boundServiceAccount(ctx, b, p.Subject); err != nil {
				return err
			}
			// Retain the provider's valid operational timestamp when patching attributes.
			value, _, err := c.boundClient(ctx, b)
			if err != nil {
				return err
			}
			repair := desired
			repair.Attributes = map[string]string{}
			for key, v := range desired.Attributes {
				repair.Attributes[key] = v
			}
			if timestamp, exists := value.Attributes[clientSecretCreationTime]; exists {
				if !validSecretCreationTime(timestamp) {
					return ErrClientConfiguration
				}
				repair.Attributes[clientSecretCreationTime] = timestamp
			}
			check := func(value ClientRepresentation, raw []byte, want ClientRepresentation) bool {
				return serviceAccountAccessMatches(value, raw, want, false, false)
			}
			if err = c.configureDisabledClient(ctx, b, repair, check, true); err != nil {
				return err
			}
			if err = c.reconcileServiceAccountRoles(ctx, b, p.Subject, p.Roles); err != nil {
				return err
			}
			if err = c.reconcileClientScopes(ctx, b, p.Scopes); err != nil {
				return err
			}
			return c.reconcileTokenMappers(ctx, b, p.Claims)
		},
	})
}
