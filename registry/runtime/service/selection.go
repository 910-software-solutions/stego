package service

import (
	"context"
	"errors"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// claimSelected refuses a request that names, with the header Stego-Tenant or the metadata key stego-tenant, another
// tenant than the one of its verified claim, more than one, or none that a tenant can have (ST-SUP-RC27-OC11). A client
// that names a tenant expects its request there: served in the tenant of the claim, a write would land in the wrong
// tenant and answer success. This occurs while a service moves from a claim to another source of its tenants, when a
// process of the release before serves the request, and after a rollback. A request that names no tenant is as before.
func claimSelected(ctx context.Context, selected []string) error {
	if len(selected) == 0 {
		return nil
	}
	identity, ok := authn.FromContext(ctx)
	if !ok {
		return errors.New("service: the request has no verified identity")
	}
	claimed, ok := identity.TenantClaim()
	if id, err := tenant.SelectionOf(selected); err != nil || !ok || id != claimed {
		return errNotProvisioned
	}
	return nil
}

// admitHTTP checks the tenant of r: the one that r names, and then the one of its claim against the tenant list.
func (tp *tenantProvisioning) admitHTTP(r *http.Request) error {
	if err := claimSelected(r.Context(), r.Header.Values(tenant.Header)); err != nil {
		return err
	}
	return tp.admit(r.Context())
}

// claimGated serves next only for a request that names no other tenant than the one of its claim, for a service with no
// tenant list, which has no other tenant check. A request that router matches to no route gets the answer of the router.
func (svc *Service) claimGated(router *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if values := r.Header.Values(tenant.Header); len(values) > 0 && !unrouted(router, r) {
			switch err := claimSelected(r.Context(), values); {
			case errors.Is(err, errNotProvisioned):
				refuseTenant(w, r, http.StatusForbidden, svc.parts.ProblemType, tenant.ErrNotProvisionedCode)
				return
			case err != nil:
				refuseTenant(w, r, http.StatusInternalServerError, svc.parts.ProblemType, command.ErrorCodeInternal)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// admitRPC checks the tenant of the gRPC call of ctx, unary or a stream, as admitHTTP and claimGated check a request.
func (svc *Service) admitRPC(ctx context.Context) error {
	if err := claimSelected(ctx, metadata.ValueFromIncomingContext(ctx, tenant.MetadataKey)); err != nil || svc.tenants == nil {
		return err
	}
	return svc.tenants.admit(ctx)
}

// notProvisionedRPC is the status of a refused tenant.
func notProvisionedRPC() error {
	return status.Error(codes.PermissionDenied, tenant.ErrNotProvisionedCode)
}
