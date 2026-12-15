package keycloak

import (
	"context"
	runtime "github.com/910-software-solutions/stego/registry/runtime/controller"
)

// NativeClientIdentity retains the existing native-client API.
type NativeClientIdentity = ClientIdentity

type nativeLifecycleProvider interface {
	clientLifecycleProvider
	CreateDisabledNativeClient(context.Context, ClientBinding, NativeClientPolicy) (ClientRepresentation, error)
	ReconcileNativeClientAccess(context.Context, ClientBinding, NativeAccessPolicy) error
}

// NativeClientLifecycle joins provider effects to the common protected journal.
// Supply a journal bound to the current resource observation. The caller must
// serialize reconciliation for this client across processes. Storage CAS does
// not make Keycloak writes atomic. Stop legacy writers before first adoption.
// Never remove closed records: an earlier uncertain create can arrive late.
type NativeClientLifecycle struct {
	*clientLifecycle
	native nativeLifecycleProvider
}

func NewNativeClientLifecycle(client *Client, journal *runtime.StateJournal, identity NativeClientIdentity) (*NativeClientLifecycle, error) {
	if client == nil {
		return nil, ErrClientLifecycle
	}
	base, err := newClientLifecycle(client, journal, identity, "")
	if err != nil {
		return nil, err
	}
	return &NativeClientLifecycle{clientLifecycle: base, native: client}, nil
}

// Reconcile saves each recovery boundary before the next provider effect.
// The policy callback supplies application roles, claims, and native callbacks.
// It must be read-only. It is validated before creation or ownership migration.
// A failed call is not retried here; a later call reloads the protected record.
func (l *NativeClientLifecycle) Reconcile(ctx context.Context, policy func(ClientBinding) (NativeAccessPolicy, error)) (ClientBinding, error) {
	if l == nil || l.clientLifecycle == nil || l.journal == nil || policy == nil || ctx == nil {
		return ClientBinding{}, ErrClientLifecycle
	}
	work, done, err := l.begin(ctx)
	if err != nil {
		return ClientBinding{}, err
	}
	defer done()
	ctx = work
	var desired NativeAccessPolicy
	_, record, err := l.prepare(ctx, func(record clientLifecycleRecord) error {
		binding := l.identity.binding(record.Binding.ID)
		var err error
		desired, err = policy(l.identity.binding(binding.ID))
		if err != nil {
			return err
		}
		_, err = desired.configuration(binding)
		return err
	}, func(ctx context.Context, b ClientBinding) error {
		_, err := l.native.CreateDisabledNativeClient(ctx, b, desired.Client)
		return err
	})
	if err != nil {
		return ClientBinding{}, err
	}
	if err = l.native.ReconcileNativeClientAccess(ctx, record.Binding, desired); err != nil {
		return ClientBinding{}, err
	}
	return record.Binding, nil
}

// Close retains irreversible cleanup intent and checks the saved provider ID.
func (l *NativeClientLifecycle) Close(ctx context.Context) error {
	if l == nil || l.clientLifecycle == nil {
		return ErrClientLifecycle
	}
	return l.clientLifecycle.Close(ctx)
}
