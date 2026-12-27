package command

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// AwaitRevocation waits, before a command decides its permission, for the revocation of a write of the caller's
// tenant that the HTTP request names in Authz-Revocation-After, by its identity or by the path of
// Authz-Revocation-Location (ST-SUP-RP10-LC47): the caller's own write, or the write of another principal of the
// tenant that gave the caller its revocation (decision ST-SUP-Q206 (a), recommended). It waits through authz
// WaitInTenant with its waiter limits of tenant t and principal p, at most the wait of Prefer: wait=N when the request
// gives one, at most the wait cap and at most half of the time that the deadline of the request leaves. It sets no
// response header: Authz-Revocation of a command names the revocation of the command's own write. A revocation of
// another tenant, and one still pending at the end of the wait, is no error: the command then decides as it does
// with no wait. A call over a waiter limit whose revocation is still pending at its one read is ErrRevocationPending:
// the command does not run (decision ST-SUP-Q238 (b)). A value that is not an identity, and more than one value, is
// ErrBadRequest. A request with no such header waits for nothing.
func (rt *Runtime) AwaitRevocation(r *http.Request, t tenant.Tenant, p authz.Principal) error {
	_, _, err := rt.awaitRevocation(r.Context(), t, p, r.Header.Values(authz.RevocationAfterHeader), r.Header.Values("Prefer"))
	return err
}

// AwaitRevocationOn is AwaitRevocation that also answers the preference of the wait on w: when the request gives
// Prefer: wait=N and the command waited for the revocation, it sets Preference-Applied to wait= and the whole seconds
// that the wait allowed, as the status route of a revocation does (RFC 7240; walkthrough 23, small items). It sets no
// other header, and none for a request with no Prefer: wait, for a revocation of another tenant and for a failed wait.
//
// A call over a waiter limit whose revocation was still pending at its one read gives ErrRevocationPending, and sets
// on w Retry-After: 1 and Authz-Revocation: pending, or unknown for a revocation that the caller did not make, so the
// handler answers 503 with the code ErrorCodeRevocationPending (decision ST-SUP-Q238 (b)).
func (rt *Runtime) AwaitRevocationOn(w http.ResponseWriter, r *http.Request, t tenant.Tenant, p authz.Principal) error {
	allowed, own, err := rt.awaitRevocation(r.Context(), t, p, r.Header.Values(authz.RevocationAfterHeader), r.Header.Values("Prefer"))
	if errors.Is(err, ErrRevocationPending) && w != nil {
		state := "unknown"
		if own {
			state = string(authz.RevocationPending)
		}
		w.Header().Set(authz.RevocationHeader, state)
		w.Header().Set("Retry-After", authz.RevocationPendingRetryAfter)
	}
	if err == nil && allowed > 0 && w != nil {
		if _, asked := authz.PreferWait(r.Header); asked {
			w.Header().Set("Preference-Applied", "wait="+strconv.Itoa(int(allowed/time.Second)))
		}
	}
	return err
}

// AwaitRevocationRPC is AwaitRevocation for a gRPC call (ST-SUP-RP10-LC47): the revocation comes from the request
// metadata authz-revocation-after and the wait preference from the request metadata prefer. It sends no header
// metadata: authz-revocation of a command names the revocation of the command's own write (ST-SUP-RP10-LC40).
func (rt *Runtime) AwaitRevocationRPC(ctx context.Context, t tenant.Tenant, p authz.Principal) error {
	md, _ := metadata.FromIncomingContext(ctx)
	_, _, err := rt.awaitRevocation(ctx, t, p, md.Get(authz.RevocationAfterMetadata), md.Get(authz.PreferMetadata))
	return err
}

// awaitRevocation is the wait of AwaitRevocation and AwaitRevocationRPC for the values of the revocation and of the
// wait preference that the request gives. It gives the wait that it allowed, zero when it did not wait, and whether
// p made the revocation. A call over a waiter limit whose revocation was still pending at its one read gives
// ErrRevocationPending (decision ST-SUP-Q238 (b)).
func (rt *Runtime) awaitRevocation(ctx context.Context, t tenant.Tenant, p authz.Principal, values, prefer []string) (time.Duration, bool, error) {
	if len(values) == 0 || len(values) == 1 && values[0] == "" {
		return 0, false, nil
	}
	if len(values) != 1 {
		return 0, false, fmt.Errorf("%w: more than one %s value", ErrBadRequest, authz.RevocationAfterHeader)
	}
	text := strings.TrimPrefix(values[0], authz.RevocationPath)
	id, err := uuid.Parse(text)
	if err != nil || id.String() != text {
		return 0, false, fmt.Errorf("%w: %s is not the identity of a revocation", ErrBadRequest, authz.RevocationAfterHeader)
	}
	if rt == nil || rt.cfg.Authz == nil {
		return 0, false, errors.New("command: no authorization runtime to wait for a revocation")
	}
	wait, ok := authz.PreferWait(http.Header{"Prefer": prefer})
	if !ok {
		wait = math.MaxInt64
	}
	if deadline, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(deadline)/2)
	}
	// Any principal of the tenant that holds the revocation, such as a second user to whom the maker of a row gave
	// it, waits for it; the wait gives the command nothing but time (decision ST-SUP-Q206 (a), recommended;
	// walkthrough 22, P3-A).
	status, own, allowed, err := rt.cfg.Authz.WaitInTenant(ctx, t, p, id, wait)
	if errors.Is(err, authz.ErrRevocationNotFound) {
		return 0, false, ctx.Err()
	}
	if err != nil {
		return 0, false, err
	}
	if status.OverLimit && status.State == authz.RevocationPending {
		// Over a waiter limit with the revocation still pending: the command would decide before the tuples of the
		// write exist, so it does not run (decision ST-SUP-Q238 (b)).
		return 0, own, ErrRevocationPending
	}
	return allowed, own, ctx.Err()
}

// awaitOwnWrites is the wait of Serve and ServeRPC of a command that declares waits_for_own_writes
// (ST-SUP-RP10-LC60, decision ST-SUP-Q256 (a)): before Run decides the permission, it waits through authz
// WaitForOwn for the pending revocations of the own writes of principal p in tenant t, as if the request had named
// each of them in Authz-Revocation-After, at most the wait cap and at most half of the time that the deadline of
// the request leaves. It reads only the revocations of p in t and gives the command nothing but time; a revocation
// still pending at the end of the wait is no error, and the command then decides as it does with no wait. A command
// that does not declare it waits for nothing and reads nothing. A wait over a waiter limit whose one read found a
// revocation still pending gives ErrRevocationPending: the command does not run (decision ST-SUP-Q238 (b)).
func (rt *Runtime) awaitOwnWrites(ctx context.Context, waits bool, t tenant.Tenant, p authz.Principal) error {
	if !waits {
		return nil
	}
	wait := time.Duration(math.MaxInt64)
	if deadline, ok := ctx.Deadline(); ok {
		wait = time.Until(deadline) / 2
	}
	if err := rt.cfg.Authz.WaitForOwn(ctx, t, p, wait); err != nil {
		return err
	}
	return ctx.Err()
}

// awaitOwnWritesOn is awaitOwnWrites that, for ErrRevocationPending, also sets on w Authz-Revocation: pending, as
// AwaitRevocationOn does for the caller's own revocation; the handler answers 503 with the code
// ErrorCodeRevocationPending, whose problem sets Retry-After: 1.
func (rt *Runtime) awaitOwnWritesOn(w http.ResponseWriter, r *http.Request, waits bool, t tenant.Tenant, p authz.Principal) error {
	err := rt.awaitOwnWrites(r.Context(), waits, t, p)
	if errors.Is(err, ErrRevocationPending) {
		w.Header().Set(authz.RevocationHeader, string(authz.RevocationPending))
	}
	return err
}

// AwaitOwnWritesAfterConflict is the wait of a generated upsert whose insert met a unique key (ST-SUP-RP10-LC61):
// err is the error of Run of the command that looked for the row of the key, found none and tried to insert it. A row
// that the caller wrote a moment ago is hidden from that lookup until the relay wrote its relationships, but it holds
// the key already. For a unique violation, the call waits for the pending revocations of the own writes of principal
// p in tenant t, as awaitOwnWrites does for a command that declares waits_for_own_writes, and gives again true: the
// caller runs the command once more, and that run decides on its own at the provider. Again is true also when no
// write was pending, because the relay can have written the relationships between the lookup and the insert. For
// each other error, and for nil, it waits for nothing, reads nothing and gives false.
//
// The wait gives the command nothing but time: neither the caller nor the command learns which row holds the key, or
// who wrote it. A write that is still pending at the end of the wait is no error. A wait over a waiter limit with a
// write still pending gives ErrRevocationPending as waitErr and sets on w Retry-After: 1 and Authz-Revocation:
// pending, as AwaitRevocationOn does, so the handler answers 503 with the code ErrorCodeRevocationPending.
func (rt *Runtime) AwaitOwnWritesAfterConflict(w http.ResponseWriter, r *http.Request, t tenant.Tenant, p authz.Principal, err error) (again bool, waitErr error) {
	if !uniqueConflict(err) {
		return false, nil
	}
	if waitErr = rt.awaitOwnWritesOn(w, r, true, t, p); waitErr != nil {
		if errors.Is(waitErr, ErrRevocationPending) {
			w.Header().Set("Retry-After", authz.RevocationPendingRetryAfter)
		}
		return false, waitErr
	}
	return true, nil
}

// ErrRevocationPending is the error of AwaitRevocation, AwaitRevocationOn and AwaitRevocationRPC for a call over a
// waiter limit whose revocation was still pending at its one read: the command did not run, and the handler answers
// 503 with the code ErrorCodeRevocationPending and Retry-After: 1, or Unavailable over gRPC (decision ST-SUP-Q238
// (b)). It is authz.ErrRevocationPending, the same value as query.ErrRevocationPending.
var ErrRevocationPending = authz.ErrRevocationPending

// ErrorCodeRevocationPending is the fixed code of the answer of ErrRevocationPending.
const ErrorCodeRevocationPending = authz.RevocationPendingCode

// awaitAnswer is the answer of an error of AwaitRevocation (ST-SUP-RP10-LC47): 400 for a bad value, 503 unavailable
// for a database that cannot serve the wait now, and 500 internal for every other error. ok is false for a client
// that went away or a deadline that passed during the wait, which gets no answer and no internal code.
func awaitAnswer(ctx context.Context, err error) (httpStatus int, code string, ok bool) {
	switch {
	case errors.Is(err, ErrBadRequest):
		return http.StatusBadRequest, "", true
	case ctx.Err() != nil:
		return 0, "", false
	case errors.Is(err, ErrRevocationPending):
		otel.SetErrorCode(ctx, ErrorCodeRevocationPending)
		return http.StatusServiceUnavailable, ErrorCodeRevocationPending, true
	case statementUnavailable(ctx, err):
		// A database that cannot serve the wait now, also a read of it that the database ended with SQLSTATE 57014.
		otel.SetErrorCode(ctx, ErrorCodeUnavailable)
		return http.StatusServiceUnavailable, ErrorCodeUnavailable, true
	}
	otel.SetErrorCode(ctx, ErrorCodeInternal)
	return http.StatusInternalServerError, ErrorCodeInternal, true
}

// awaitStatus is the gRPC status of an error of AwaitRevocationRPC: InvalidArgument bad_request, the status of the
// context for a call that its client cancelled or whose deadline passed, Unavailable unavailable or Internal internal.
func awaitStatus(ctx context.Context, err error) error {
	httpStatus, code, ok := awaitAnswer(ctx, err)
	switch {
	case !ok:
		return status.FromContextError(ctx.Err()).Err()
	case httpStatus == http.StatusBadRequest:
		return status.Error(codes.InvalidArgument, "bad_request")
	}
	return status.Error(RPCCode(httpStatus), code)
}
