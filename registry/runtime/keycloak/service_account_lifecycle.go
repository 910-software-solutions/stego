package keycloak

import (
	"context"
	"errors"
	"fmt"
	runtime "github.com/910-software-solutions/stego/registry/runtime/controller"
)

// ServiceAccountLifecyclePolicy selects complete access for one dedicated
// account. ExpectedSubject is optional for a new account. Supply the saved
// subject when adopting an existing application account. ExpectedProviderID
// also requires the stored provider ID and forbids a new allocation.
type ServiceAccountLifecyclePolicy struct {
	Client             ServiceAccountPolicy
	Disabled           bool
	ExpectedSubject    string
	ExpectedProviderID string
	Roles              RolePolicy
	Scopes             RolePolicy
	Claims             TokenClaimsPolicy
}

func (p ServiceAccountLifecyclePolicy) access(subject string) ServiceAccountAccessPolicy {
	return ServiceAccountAccessPolicy{Client: p.Client, Subject: subject, Roles: p.Roles, Scopes: p.Scopes, Claims: p.Claims}
}

// ServiceAccountIdentity contains no credential. The subject and client binding
// are saved before access is enabled. Credential delivery remains a separate
// authorized operation with the application's one-time response policy.
type ServiceAccountIdentity struct {
	Client  ClientBinding
	Subject string
}

func (ServiceAccountIdentity) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[protected service-account identity]"))
}
func (ServiceAccountIdentity) MarshalJSON() ([]byte, error) { return nil, ErrClientLifecycle }

type serviceAccountLifecycleProvider interface {
	clientLifecycleProvider
	CreateDisabledServiceAccount(context.Context, ClientBinding, ServiceAccountPolicy) (ClientRepresentation, error)
	ResolveServiceAccountUser(context.Context, ClientBinding) (UserRepresentation, error)
	ReconcileServiceAccountAccess(context.Context, ClientBinding, ServiceAccountAccessPolicy) error
	ReconcileDisabledServiceAccountAccess(context.Context, ClientBinding, ServiceAccountAccessPolicy) error
}

// ServiceAccountClientLifecycle uses the same saved creation, migration, and
// closure boundaries as NativeClientLifecycle. It also saves the provider
// subject before access repair. Supply a separately scoped journal and retain
// exclusive reconciliation across processes. No credential enters the journal.
type ServiceAccountClientLifecycle struct {
	*clientLifecycle
	account serviceAccountLifecycleProvider
}

func NewServiceAccountClientLifecycle(client *Client, journal *runtime.StateJournal, identity ClientIdentity) (*ServiceAccountClientLifecycle, error) {
	if client == nil {
		return nil, ErrClientLifecycle
	}
	base, err := newClientLifecycle(client, journal, identity, "service-account")
	if err != nil {
		return nil, err
	}
	return &ServiceAccountClientLifecycle{clientLifecycle: base, account: client}, nil
}

// Reconcile validates the read-only policy callback before provider effects.
// A saved subject cannot change. A lost save result stops before access repair;
// the next call must authenticate the journal again. Bound clients are never
// replaced through public-name discovery. This method returns no credential.
func (l *ServiceAccountClientLifecycle) Reconcile(ctx context.Context, policy func(ClientBinding) (ServiceAccountLifecyclePolicy, error)) (ServiceAccountIdentity, error) {
	if l == nil || l.clientLifecycle == nil || l.journal == nil || policy == nil || ctx == nil {
		return ServiceAccountIdentity{}, ErrClientLifecycle
	}
	work, done, err := l.begin(ctx)
	if err != nil {
		return ServiceAccountIdentity{}, err
	}
	defer done()
	ctx = work
	var desired ServiceAccountLifecyclePolicy
	snapshot, record, err := l.prepare(ctx, func(record clientLifecycleRecord) error {
		binding := l.identity.binding(record.Binding.ID)
		var err error
		desired, err = policy(l.identity.binding(binding.ID))
		if err != nil {
			return err
		}
		if desired.ExpectedProviderID != "" && (!identifier.MatchString(desired.ExpectedProviderID) || record.Binding.ID != desired.ExpectedProviderID || record.Phase == "allocated") {
			return ErrClientLifecycle
		}
		if desired.ExpectedSubject != "" && !identifier.MatchString(desired.ExpectedSubject) {
			return ErrClientLifecycle
		}
		if record.Subject != "" && desired.ExpectedSubject != "" && record.Subject != desired.ExpectedSubject {
			return ErrClientLifecycle
		}
		// Validate all policy before a subject can be created by the provider GET.
		_, _, err = desired.access("pending-subject").configuration(binding)
		return err
	}, func(ctx context.Context, b ClientBinding) error {
		_, err := l.account.CreateDisabledServiceAccount(ctx, b, desired.Client)
		return err
	})
	if err != nil {
		return ServiceAccountIdentity{}, err
	}
	if record.Subject == "" {
		if err = l.provider.DisableClient(ctx, record.Binding); err != nil {
			return ServiceAccountIdentity{}, err
		}
		user, err := l.account.ResolveServiceAccountUser(ctx, record.Binding)
		if err != nil {
			return ServiceAccountIdentity{}, err
		}
		if !identifier.MatchString(user.ID) || (user.ServiceAccountClientID != "" && user.ServiceAccountClientID != record.Binding.ClientID) {
			return ServiceAccountIdentity{}, ErrResponse
		}
		if desired.ExpectedSubject != "" && user.ID != desired.ExpectedSubject {
			return ServiceAccountIdentity{}, errors.New("saved service-account subject does not match")
		}
		record.Subject = user.ID
		if _, err = l.save(ctx, snapshot, record); err != nil {
			return ServiceAccountIdentity{}, err
		}
	}
	if desired.Disabled {
		err = l.account.ReconcileDisabledServiceAccountAccess(ctx, record.Binding, desired.access(record.Subject))
	} else {
		err = l.account.ReconcileServiceAccountAccess(ctx, record.Binding, desired.access(record.Subject))
	}
	if err != nil {
		return ServiceAccountIdentity{}, err
	}
	return ServiceAccountIdentity{Client: record.Binding, Subject: record.Subject}, nil
}

// Close retains cleanup intent, identity, and subject without issuing a token.
func (l *ServiceAccountClientLifecycle) Close(ctx context.Context) error {
	if l == nil || l.clientLifecycle == nil {
		return ErrClientLifecycle
	}
	return l.clientLifecycle.Close(ctx)
}

// CloseExisting requires the application's saved provider ID before closure.
// With no journal, the ID is recorded with declared legacy ownership, or with
// current ownership if no legacy keys exist. Public-name discovery is not used.
func (l *ServiceAccountClientLifecycle) CloseExisting(ctx context.Context, providerID string) error {
	if l == nil || l.clientLifecycle == nil || !identifier.MatchString(providerID) {
		return ErrClientLifecycle
	}
	return l.clientLifecycle.close(ctx, providerID)
}

// PrepareCloseExisting saves irreversible closure intent for a known provider ID.
// It does not read or change the provider. The caller must first verify ownership
// and must retain exclusive reconciliation across processes. Close or
// CloseExisting must finish deletion. A successful save does not disable access.
func (l *ServiceAccountClientLifecycle) PrepareCloseExisting(ctx context.Context, providerID string) error {
	if l == nil || l.clientLifecycle == nil || l.journal == nil || ctx == nil || !identifier.MatchString(providerID) {
		return ErrClientLifecycle
	}
	work, done, err := l.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	_, _, err = l.prepareClose(work, providerID)
	return err
}
