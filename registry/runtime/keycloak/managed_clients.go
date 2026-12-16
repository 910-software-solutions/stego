package keycloak

// ManagedClientBinding resolves the ownership binding of a managed client kind from its identity, which the
// generated identity helper of the kind composes from trusted application state, and a full provider read. A nil
// client, a foreign client name, mixed legacy and current attributes, or missing ownership keys reject the client
// with ErrOwnership. legacyClientID is the stored client name of a legacy audience, accepted only with the legacy
// attributes of the identity; pass "" for every other binding. Current ownership always requires identity.ClientID.
func ManagedClientBinding(identity ClientIdentity, live *ClientRepresentation, legacyClientID string) (ClientBinding, error) {
	if live == nil {
		return ClientBinding{}, ErrOwnership
	}
	clientID := identity.ClientID
	if identity.LegacyAttributes != nil && legacyClientID != "" {
		clientID = legacyClientID
	}
	if live.ClientID != clientID {
		return ClientBinding{}, ErrOwnership
	}
	attributes := identity.LegacyAttributes
	current := false
	for key := range identity.Ownership {
		if _, present := live.Attributes[key]; present {
			current = true
		}
	}
	if current {
		if clientID != identity.ClientID {
			return ClientBinding{}, ErrOwnership
		}
		for key := range identity.LegacyAttributes {
			if _, present := live.Attributes[key]; present {
				return ClientBinding{}, ErrOwnership
			}
		}
		attributes = identity.Ownership
	} else if attributes == nil {
		return ClientBinding{}, ErrOwnership
	}
	binding := ClientBinding{ID: live.ID, ClientID: clientID, Attributes: attributes}
	if err := binding.CheckOwnership(*live); err != nil {
		return ClientBinding{}, err
	}
	return binding, nil
}
