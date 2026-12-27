// Package accounttest gives the tests of a service people with accounts, with no database. It is for test files only.

package accounttest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// SignIn gives the ID that Source gives to the sign-in itself, as ID gives its account.
func SignIn(issuer, subject string) string { return ID("sign-in "+issuer, subject) }

// ID gives the account that Source gives to the sign-in of issuer and subject: always the same one for one sign-in, and
// another one for each other sign-in.
func ID(issuer, subject string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d:%s%s", len(issuer), issuer, subject))
	sum[6], sum[8] = sum[6]&0x0f|0x80, sum[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

type source struct{}

// Source gives the accounts for authn.Settings.Accounts of a verifier in a test: each sign-in has the account ID.
func Source(tb testing.TB) authn.Accounts {
	tb.Helper()
	return source{}
}

func (source) With(_ context.Context, identity authn.Identity) (authn.Identity, error) {
	issuer, subject := identity.Issuer(), identity.UserID()
	return identity.WithAccount(seal.NewAccount(issuer, subject, ID(issuer, subject), SignIn(issuer, subject)))
}

// Verified gives the identity that verifier puts in the context of a request with token, which has its account.
func Verified(tb testing.TB, verifier *authn.Verifier, token string) (authn.Identity, error) {
	tb.Helper()
	ctx, err := verifier.Authenticate(context.Background(), "Bearer "+token)
	if err != nil {
		return authn.Identity{}, err
	}
	identity, _ := authn.FromContext(ctx)
	return identity, nil
}
