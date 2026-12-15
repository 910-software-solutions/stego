package keycloak

import (
	"bytes"
	"context"
	runtime "github.com/910-software-solutions/stego/registry/runtime/controller"
	"time"
)

type browserLifecycleProvider interface {
	clientLifecycleProvider
	CreateDisabledBrowserClient(context.Context, ClientBinding, BrowserClientPolicy) (ClientRepresentation, error)
	ReconcileBrowserClientAccess(context.Context, ClientBinding, BrowserAccessPolicy) error
	InspectBrowserClientAccess(context.Context, ClientBinding, BrowserAccessPolicy) error
	GetClientSecret(context.Context, ClientBinding) (Secret, error)
}

// BrowserClientLifecycle uses the common protected journal and ownership rules.
// The caller must serialize effects for this identity across processes. Retain
// closed records so recovery can remove a late result from an uncertain create.
type BrowserClientLifecycle struct {
	*clientLifecycle
	browser browserLifecycleProvider
}

func NewBrowserClientLifecycle(client *Client, journal *runtime.StateJournal, identity ClientIdentity) (*BrowserClientLifecycle, error) {
	if client == nil {
		return nil, ErrClientLifecycle
	}
	base, err := newClientLifecycle(client, journal, identity, "browser")
	if err != nil {
		return nil, err
	}
	return &BrowserClientLifecycle{clientLifecycle: base, browser: client}, nil
}

// Reconcile validates application policy before provider effects. A failed
// call is not retried here. A later call reloads the protected recovery record.
func (l *BrowserClientLifecycle) Reconcile(ctx context.Context, policy func(ClientBinding) (BrowserAccessPolicy, error)) (ClientBinding, error) {
	if l == nil || l.clientLifecycle == nil || l.journal == nil || policy == nil || ctx == nil {
		return ClientBinding{}, ErrClientLifecycle
	}
	work, done, err := l.begin(ctx)
	if err != nil {
		return ClientBinding{}, err
	}
	defer done()
	ctx = work
	var desired BrowserAccessPolicy
	_, record, err := l.prepare(ctx, func(record clientLifecycleRecord) error {
		var err error
		desired, err = policy(l.identity.binding(record.Binding.ID))
		if err != nil {
			return err
		}
		_, err = desired.configuration(l.identity.binding(record.Binding.ID))
		return err
	}, func(ctx context.Context, b ClientBinding) error {
		_, err := l.browser.CreateDisabledBrowserClient(ctx, b, desired.Client)
		return err
	})
	if err != nil {
		return ClientBinding{}, err
	}
	if err = l.browser.ReconcileBrowserClientAccess(ctx, record.Binding, desired); err != nil {
		return ClientBinding{}, err
	}
	return record.Binding, nil
}
func (l *BrowserClientLifecycle) Close(ctx context.Context) error {
	if l == nil || l.clientLifecycle == nil {
		return ErrClientLifecycle
	}
	return l.clientLifecycle.Close(ctx)
}

// Credentials reads an existing, enabled client through its protected journal.
// It does not discover, create, repair, or reopen a client. The caller must
// authorize delivery and recheck the resource observation before using it.
// One writer per identity is still required: provider reads are not atomic.
func (l *BrowserClientLifecycle) Credentials(ctx context.Context, policy func(ClientBinding) (BrowserAccessPolicy, error)) (ClientBinding, Secret, error) {
	if l == nil || l.clientLifecycle == nil || l.journal == nil || policy == nil || ctx == nil {
		return ClientBinding{}, Secret{}, ErrClientLifecycle
	}
	work, done, err := l.begin(ctx)
	if err != nil {
		return ClientBinding{}, Secret{}, err
	}
	defer done()
	before, record, err := l.load(work)
	if err != nil {
		return ClientBinding{}, Secret{}, err
	}
	if before.Version() == 0 || record.Closed || record.Phase != "bound" || record.Migration != "" {
		return ClientBinding{}, Secret{}, ErrClientLifecycle
	}
	desired, err := policy(l.identity.binding(record.Binding.ID))
	if err != nil {
		return ClientBinding{}, Secret{}, err
	}
	if _, err = desired.configuration(record.Binding); err != nil {
		return ClientBinding{}, Secret{}, err
	}
	if err = l.browser.InspectBrowserClientAccess(work, record.Binding, desired); err != nil {
		return ClientBinding{}, Secret{}, err
	}
	credential, err := l.browser.GetClientSecret(work, record.Binding)
	if err != nil {
		return ClientBinding{}, Secret{}, err
	}
	if !credentialValue(credential.Reveal()) {
		return ClientBinding{}, Secret{}, ErrResponse
	}
	if err = l.browser.InspectBrowserClientAccess(work, record.Binding, desired); err != nil {
		return ClientBinding{}, Secret{}, err
	}
	after, _, err := l.load(work)
	if err != nil {
		return ClientBinding{}, Secret{}, err
	}
	first, last := before.Reveal(), after.Reveal()
	defer clear(first)
	defer clear(last)
	if before.Version() != after.Version() || !bytes.Equal(first, last) {
		return ClientBinding{}, Secret{}, ErrClientLifecycle
	}
	if err = work.Err(); err != nil {
		return ClientBinding{}, Secret{}, err
	}
	if end, ok := work.Deadline(); ok && !time.Now().Before(end) {
		return ClientBinding{}, Secret{}, context.DeadlineExceeded
	}
	return record.Binding, credential, nil
}
