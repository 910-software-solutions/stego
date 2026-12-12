package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

func testLiveServiceAccountLifecycle(t *testing.T, c *Client, ctx context.Context, target ClientBinding) {
	t.Helper()
	for _, legacy := range []bool{false, true} {
		_, f := newAccountLifecycleFixture(t, legacy)
		identity := f.provider.identity
		identity.ClientID = "journal-account-created"
		if legacy {
			identity.ClientID = "journal-account-legacy"
		}
		f.key.ResourceID = identity.ClientID
		f.provider.identity = identity
		base := ServiceAccountPolicy{DisplayName: "Journal batch account", AccessTokenLifetimeSeconds: 300}
		expectedSubject := ""
		expectedProviderID := ""
		if legacy {
			value, err := serviceAccountConfiguration(identity.binding("journal-account-legacy-id"), base)
			if err != nil {
				t.Fatal(err)
			}
			value.Enabled = true
			for old, next := range identity.LegacyRenames {
				delete(value.Attributes, next)
				value.Attributes[old] = identity.LegacyAttributes[old]
			}
			body, _ := json.Marshal(value)
			response, err := c.admin(ctx, http.MethodPost, "/clients", body)
			if err != nil || response.StatusCode != http.StatusCreated {
				t.Fatal("legacy account creation failed", err)
			}
			user, err := c.ResolveServiceAccountUser(ctx, ClientBinding{ID: value.ID, ClientID: identity.ClientID, Attributes: identity.LegacyAttributes})
			if err != nil {
				t.Fatal("legacy subject resolution failed", err)
			}
			expectedSubject = user.ID
		}
		policy := func(ClientBinding) (ServiceAccountLifecyclePolicy, error) {
			roles := RolePolicy{Clients: []ClientRoleGrant{{Client: target, Names: []string{"read"}}}}
			return ServiceAccountLifecyclePolicy{Client: base, ExpectedSubject: expectedSubject, ExpectedProviderID: expectedProviderID, Roles: roles, Scopes: roles, Claims: TokenClaimsPolicy{AudienceClients: []ClientBinding{target}, ClientRoles: []ClientRoleClaim{{Client: target, Claim: "catalog.roles"}}}}, nil
		}
		restart := func() *ServiceAccountClientLifecycle {
			t.Helper()
			l, err := NewServiceAccountClientLifecycle(c, f.restart().journal, identity)
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		// The subject save commits, but its acknowledgement does not arrive.
		f.failSave = 3
		if legacy {
			f.failSave = 4
		}
		f.lostSave = true
		if _, err := restart().Reconcile(ctx, policy); err == nil {
			t.Fatal("lost account journal acknowledgement was accepted")
		}
		saved := f.read()
		value, err := c.InspectClient(ctx, saved.Binding)
		if err != nil || value.Enabled || saved.Subject == "" {
			t.Fatal("unconfirmed subject save enabled account", err)
		}
		if legacy && saved.Subject != expectedSubject {
			t.Fatal("migration replaced the saved subject")
		}
		f.failSave = 0
		expectedProviderID = saved.Binding.ID
		account, err := restart().Reconcile(ctx, policy)
		if err != nil {
			t.Fatal("service-account lifecycle recovery failed", err)
		}
		desired, _ := policy(account.Client)
		if err = c.InspectServiceAccountAccess(ctx, account.Client, desired.access(account.Subject)); err != nil {
			t.Fatal("service-account lifecycle policy is incomplete", err)
		}
		version := f.record.Version
		if _, err = restart().Reconcile(ctx, policy); err != nil || version != f.record.Version {
			t.Fatal("converged account changed its journal", err)
		}

		disabled := func(b ClientBinding) (ServiceAccountLifecyclePolicy, error) {
			p, err := policy(b)
			p.Disabled = true
			return p, err
		}
		if _, err = restart().Reconcile(ctx, disabled); err != nil {
			t.Fatal("disabled account reconciliation failed", err)
		}
		value, err = c.InspectClient(ctx, account.Client)
		if err != nil || value.Enabled || version != f.record.Version {
			t.Fatal("disabled account changed its identity or stayed enabled", err)
		}
		if _, err = restart().Reconcile(ctx, policy); err != nil {
			t.Fatal("account resume failed", err)
		}
		if err = restart().PrepareCloseExisting(ctx, account.Client.ID); err != nil {
			t.Fatal("service-account closure preparation failed", err)
		}
		closed := f.read()
		if !closed.Closed || closed.Subject != account.Subject || closed.Binding.ID != account.Client.ID {
			t.Fatal("prepared closure lost the saved account identity")
		}
		value, err = c.InspectClient(ctx, account.Client)
		if err != nil || !value.Enabled {
			t.Fatal("closure preparation changed provider access", err)
		}
		version = f.record.Version
		if err = restart().PrepareCloseExisting(ctx, account.Client.ID); err != nil || f.record.Version != version {
			t.Fatal("repeated closure preparation changed the journal", err)
		}
		if _, err = restart().Reconcile(ctx, policy); !errors.Is(err, ErrClientClosed) {
			t.Fatal("prepared account closure was reopened", err)
		}
		if err = restart().CloseExisting(ctx, account.Client.ID); err != nil {
			t.Fatal("service-account lifecycle cleanup failed", err)
		}
		if _, err = c.GetClient(ctx, account.Client.ID); !errors.Is(err, ErrNotFound) {
			t.Fatal("closed account remains", err)
		}
		// Reproduce an earlier create that arrives after the first cleanup.
		if _, err = c.CreateDisabledServiceAccount(ctx, account.Client, base); err != nil {
			t.Fatal("late create fixture failed", err)
		}
		if err = restart().CloseExisting(ctx, account.Client.ID); err != nil {
			t.Fatal("retained account cleanup failed", err)
		}
		if _, err = c.GetClient(ctx, account.Client.ID); !errors.Is(err, ErrNotFound) {
			t.Fatal("late account remains", err)
		}
		if _, err = restart().Reconcile(ctx, policy); !errors.Is(err, ErrClientClosed) {
			t.Fatal("closed account was reopened", err)
		}
	}
	testLiveObservedServiceAccountClosure(t, c, ctx)
	t.Log("Real service-account lifecycle passed creation, legacy migration, saved subject, lost journal acknowledgement, restart, signed token policy, disabled repair, resume, prepared closure, and late-create cleanup")
}

// Check clients from inventory with no saved account journal. Both ownership
// formats are configured, but a mixed format must keep cleanup blocked.
func testLiveObservedServiceAccountClosure(t *testing.T, c *Client, ctx context.Context) {
	t.Helper()
	if !t.Run("ST-SUP-RC13-OC29-T05 A real Keycloak closure deletes a current or legacy client by its saved ID and refuses mixed ownership", func(t *testing.T) {
		for _, mode := range []string{"current", "legacy", "mixed"} {
			_, f := newAccountLifecycleFixture(t, true)
			identity := f.provider.identity
			identity.ClientID = "observed-account-" + mode
			f.key.ResourceID = identity.ClientID
			f.provider.identity = identity
			binding := identity.binding(identity.ClientID + "-id")
			value, err := serviceAccountConfiguration(binding, ServiceAccountPolicy{DisplayName: "Observed account", AccessTokenLifetimeSeconds: 300})
			if err != nil {
				t.Fatal(err)
			}
			value.Enabled = true
			if mode == "legacy" {
				value.Attributes = identity.LegacyAttributes
				binding.Attributes = identity.LegacyAttributes
			}
			if mode == "mixed" {
				for key, v := range identity.LegacyAttributes {
					value.Attributes[key] = v
				}
			}
			body, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			response, err := c.admin(ctx, http.MethodPost, "/clients", body)
			if err != nil || response.StatusCode != http.StatusCreated {
				t.Fatal("observed account creation failed", err)
			}
			restart := func() *ServiceAccountClientLifecycle {
				l, err := NewServiceAccountClientLifecycle(c, f.restart().journal, identity)
				if err != nil {
					t.Fatal(err)
				}
				return l
			}
			if err = restart().PrepareCloseExisting(ctx, binding.ID); err != nil {
				t.Fatal(err)
			}
			before, err := c.GetClient(ctx, binding.ID)
			if err != nil || !before.Enabled {
				t.Fatal("closure preparation changed the observed account", err)
			}
			err = restart().CloseExisting(ctx, binding.ID)
			if mode == "mixed" {
				if !errors.Is(err, ErrOwnership) {
					t.Fatal("mixed ownership was accepted", err)
				}
				after, readErr := c.GetClient(ctx, binding.ID)
				if readErr != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("rejected ownership changed the provider", readErr)
				}
				if err = c.DeleteClient(ctx, binding); err != nil {
					t.Fatal("mixed fixture cleanup failed", err)
				}
				continue
			}
			if err != nil {
				t.Fatal("observed account cleanup failed", mode, err)
			}
			if _, err = c.GetClient(ctx, binding.ID); !errors.Is(err, ErrNotFound) {
				t.Fatal("observed account remains", mode, err)
			}
			if !f.read().Closed || f.read().Binding.ID != binding.ID {
				t.Fatal("closure lost the provider identity")
			}
			if err = restart().Close(ctx); err != nil {
				t.Fatal("observed closure retry failed", err)
			}
		}
		t.Log("Real inventory closure passed current and legacy ownership, restart, confirmed absence, and mixed ownership rejection")
	}) {
		t.FailNow()
	}
}
