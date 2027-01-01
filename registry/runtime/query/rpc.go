package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// RPC is what the generated code gives ServeRPC for one query that a unary gRPC method serves: only what varies with
// the declaration and with the method's messages (ST-SUP-RP11-LC19, ST-STD-RUNTIME-R05). Fill, Next, Encode and
// Refusal are the values of the query's HTTP handler, so both transports run the same query.
type RPC[In any, Out proto.Message, Req, Res, P any] struct {
	// Query is the query declaration.
	Query *Query
	// Bind gives the verified tenant and principal of the call, its probe call and its request ID, as BindRPC
	// gives them. An error is answered Unauthenticated.
	Bind func(ctx context.Context) (Bound[P], error)
	// Cursor gives the text form of the list cursor that the request message holds, empty for the start of the
	// list. It is nil for a query that is not a list.
	Cursor func(in In) string
	// Decode reads the request of the query from the request message; after is the cursor that Cursor gave, the
	// zero cursor when there is none. An error is answered InvalidArgument.
	Decode func(in In, after Cursor) (Req, error)
	// Fill is the query fill, as the HTTP handler calls it.
	Fill Fill[Req, Res, P]
	// Next gives the cursor of the next page of a list response, or the zero cursor at the end. It is nil for a
	// query that is not a list.
	Next func(res Res) Cursor
	// Encode writes the response as the JSON body of the HTTP handler: res, and next, the text form of the next
	// cursor, empty at the end.
	Encode func(res Res, next string) ([]byte, error)
	// NewResponse gives an empty response message, into which ServeRPC reads the JSON body with protojson.
	NewResponse func() Out
	// Refusal is the refusal lookup of the query, as for HTTP. Nil knows no refusal.
	Refusal func(err error) (status int, code string, ok bool)
}

// ServeRPC returns the unary gRPC handler of the query that s declares (ST-SUP-RP11-LC19): the steps of Serve with
// the request message in place of the HTTP request. It binds the verified identity of the call's context, which the
// transport put there with authn.Authenticate, reads the cursor of a list with ParseCursor before any transaction,
// decodes the request, runs the query with Run, and reads the JSON body that Encode writes into a new response
// message with protojson, which drops a member that the message does not declare. It answers a failed bind
// Unauthenticated, a bad cursor or request InvalidArgument, a row that is not there or is denied NotFound, a read
// that could not be decided Unavailable, a declared refusal with the gRPC code of its status, and every other error
// Internal. The message of each error status is a fixed code or text: no error text, no data of a row. It refuses a
// list declaration when the runtime has no cursor key.
func ServeRPC[In any, Out proto.Message, Req, Res, P any](rt *Runtime, s RPC[In, Out, Req, Res, P]) (func(context.Context, In) (Out, error), error) {
	switch {
	case rt == nil:
		return nil, errors.New("query: no runtime")
	case s.Query == nil || s.Bind == nil || s.Decode == nil || s.Fill == nil || s.Encode == nil || s.NewResponse == nil:
		return nil, errors.New("query: ServeRPC needs the query, Bind, Decode, Fill, Encode and NewResponse")
	case (s.Next == nil) != (s.Cursor == nil):
		return nil, errors.New("query: a list needs both Cursor and Next, and another query neither")
	case s.Next != nil && rt.cursorAEAD == nil:
		return nil, ErrNoCursorKey
	}
	return func(ctx context.Context, in In) (Out, error) {
		var none Out
		b, err := s.Bind(ctx)
		if err != nil {
			return none, status.Error(codes.Unauthenticated, "unauthenticated")
		}
		// The probe call ends here when no Run takes it.
		ran := false
		defer func() {
			if !ran && b.Call != nil {
				b.Call.Returned()
				b.Call.Rollback()
			}
		}()
		var after Cursor
		if s.Cursor != nil {
			if after, err = rt.ParseCursor(s.Query, b.Tenant, b.Principal, s.Cursor(in)); err != nil {
				return none, status.Error(codes.InvalidArgument, "bad_request")
			}
		}
		req, err := s.Decode(in, after)
		if err != nil {
			return none, status.Error(codes.InvalidArgument, "bad_request")
		}
		// A query after the caller's own write waits for its revocation before the read (ST-SUP-RP11-LC22).
		if err := rt.AwaitWriteRPC(ctx, b.Tenant, b.Principal); err != nil {
			return none, awaitError(ctx, err)
		}
		ran = true
		res, err := Run(ctx, rt, s.Query, b, req, s.Fill)
		if err != nil {
			return none, rpcError(ctx, err, s.Refusal)
		}
		next := ""
		if s.Next != nil {
			if next, err = rt.CursorText(s.Query, b.Tenant, b.Principal, s.Next(res)); err != nil {
				return none, internal(ctx)
			}
		}
		body, err := s.Encode(res, next)
		if err != nil {
			return none, internal(ctx)
		}
		out := s.NewResponse()
		if err := decodeMessage(body, out); err != nil {
			return none, internal(ctx)
		}
		return out, nil
	}, nil
}

// StreamRPC is what the generated code gives ServeStream for one query that a server stream serves
// (ST-SUP-RP11-LC19): only what varies with the declaration and with the method's messages.
type StreamRPC[In any, Out proto.Message, Req, T, P any] struct {
	// Bind gives the verified tenant and principal of the stream, as BindRPC gives them. An error is answered
	// Unauthenticated.
	Bind func(ctx context.Context) (Bound[P], error)
	// Decode reads the request of the query from the request message. An error is answered InvalidArgument.
	Decode func(in In) (Req, error)
	// Stream runs the query with its fill through RunStream, as the generated Stream function of the query does.
	Stream func(ctx context.Context, b Bound[P], req Req, send func(T) error) (uint64, error)
	// NewMessage gives an empty stream message, into which ServeStream reads the JSON form of each sent value.
	NewMessage func() Out
	// Refusal is the refusal lookup of the query. Nil knows no refusal.
	Refusal func(err error) (status int, code string, ok bool)
	// Runtime is the query runtime, whose AwaitWriteRPC the stream calls when the request metadata names the
	// caller's revocation (ST-SUP-RP11-LC22). A stream with no runtime answers such a call Internal.
	Runtime *Runtime
}

// awaitStream is AwaitWriteRPC of the runtime rt of a stream; with no runtime, a call that names a revocation is an
// error, and one that names none waits for nothing.
func awaitStream[P any](ctx context.Context, rt *Runtime, b Bound[P]) error {
	if rt == nil {
		md, _ := metadata.FromIncomingContext(ctx)
		if len(md.Get(authz.RevocationAfterMetadata)) == 0 {
			return nil
		}
		return errors.New("query: the stream has no runtime to wait for a revocation")
	}
	return rt.AwaitWriteRPC(ctx, b.Tenant, b.Principal)
}

// awaitError is the gRPC status of an error of AwaitWriteRPC: InvalidArgument bad_request for a bad value, the status
// of the context for a call that its client cancelled or whose deadline passed, with no internal code (review of PR
// #428, L1), Unavailable for a database that cannot serve now, and Internal for every other error.
func awaitError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, ErrBadRequest):
		return status.Error(codes.InvalidArgument, "bad_request")
	case ctx.Err() != nil:
		return status.FromContextError(ctx.Err()).Err()
	case errors.Is(err, ErrRevocationPending):
		// Over a waiter limit with the revocation still pending: the client calls again (decision ST-SUP-Q238 (b)).
		otel.SetErrorCode(ctx, ErrorCodeRevocationPending)
		return status.Error(codes.Unavailable, ErrorCodeRevocationPending)
	case tenant.Unavailable(err):
		// The database could not serve a read of the wait now: the client may try again (security review of PR
		// #434, I4).
		otel.SetErrorCode(ctx, ErrorCodeUnavailable)
		return status.Error(codes.Unavailable, ErrorCodeUnavailable)
	}
	return internal(ctx)
}

// ServeStream returns the server stream handler of the query that s declares (ST-SUP-RP11-LC19): it binds the
// verified identity of the stream's context, decodes the request, and runs Stream once, which sends each value that
// Send allows, as the JSON form of the value read into a new stream message with protojson, with send. The stream
// ends when the fill returns or the context ends, such as at the stream lifetime or at the token's expiry that the
// transport sets. It answers its errors as ServeRPC does. The count of the values that a deny dropped never reaches
// the client.
func ServeStream[In any, Out proto.Message, Req, T, P any](s StreamRPC[In, Out, Req, T, P]) (func(ctx context.Context, in In, send func(Out) error) error, error) {
	if s.Bind == nil || s.Decode == nil || s.Stream == nil || s.NewMessage == nil {
		return nil, errors.New("query: ServeStream needs Bind, Decode, Stream and NewMessage")
	}
	return func(ctx context.Context, in In, send func(Out) error) error {
		if send == nil {
			return internal(ctx)
		}
		b, err := s.Bind(ctx)
		if err != nil {
			return status.Error(codes.Unauthenticated, "unauthenticated")
		}
		req, err := s.Decode(in)
		if err != nil {
			if b.Call != nil {
				b.Call.Returned()
				b.Call.Rollback()
			}
			return status.Error(codes.InvalidArgument, "bad_request")
		}
		// A stream after the caller's own write waits for its revocation before the read (ST-SUP-RP11-LC22).
		if err := awaitStream(ctx, s.Runtime, b); err != nil {
			if b.Call != nil {
				b.Call.Returned()
				b.Call.Rollback()
			}
			return awaitError(ctx, err)
		}
		var sendErr error
		_, err = s.Stream(ctx, b, req, func(value T) error {
			body, err := json.Marshal(value)
			if err != nil {
				return err
			}
			message := s.NewMessage()
			if err := decodeMessage(body, message); err != nil {
				return err
			}
			if err := send(message); err != nil {
				// A failed send is the transport's: the client went away or the stream ended. It ends the fill.
				sendErr = err
				return err
			}
			return nil
		})
		if err != nil {
			if sendErr != nil && errors.Is(err, sendErr) {
				if code := status.Code(sendErr); code != codes.Unknown {
					return status.Error(code, code.String())
				}
				return status.FromContextError(ctx.Err()).Err()
			}
			if ctx.Err() != nil {
				return status.FromContextError(ctx.Err()).Err()
			}
			return rpcError(ctx, err, s.Refusal)
		}
		return nil
	}, nil
}

// BindRPC gives the Bind of RPC and StreamRPC for the query q: BindContext of the call's context, with a new request
// ID that the server makes. Request metadata of the client, such as x-request-id, is not read, so it never reaches
// an audit row (ST-SUP-RP11-LC19).
func BindRPC[P any](probes Probes, subjectType string, q *Query, newProbe func(*probe.Probe) P) func(ctx context.Context) (Bound[P], error) {
	return func(ctx context.Context) (Bound[P], error) {
		return BindContext(ctx, probes, subjectType, q, newProbe, NewRequestID())
	}
}

// decodeMessage reads the JSON body into the message with protojson; a member that the message does not declare is
// dropped.
func decodeMessage(body []byte, out proto.Message) error {
	return protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(body, out)
}

// internal is the Internal status of a query that failed with an error that is not a declared refusal, whose code it
// gives the completion log.
func internal(ctx context.Context) error {
	otel.SetErrorCode(ctx, ErrorCodeInternal)
	return status.Error(codes.Internal, ErrorCodeInternal)
}

// rpcError maps an error of Run or RunStream to its gRPC status, as Serve maps it to an HTTP status: a declared
// refusal to the code of its status with its fixed code as the message, and the completion log gets the fixed code. An
// error whose caller went away (CallerGone) is Canceled, never Internal (ST-SUP-Q260).
func rpcError(ctx context.Context, err error, refusal func(error) (int, string, bool)) error {
	httpStatus, code := answerOf(ctx, err, refusal)
	otel.SetErrorCode(ctx, code)
	message := code
	if message == "" {
		message = rpcMessages[httpStatus]
	}
	answer := status.New(rpcCode(httpStatus), message)
	if code == ErrorCodeSearchBusy {
		// The time to wait, as the rate limits give it (ST-SUP-RP14-LC19).
		seconds, _ := strconv.Atoi(RetryAfter())
		if timed, err := answer.WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(seconds) * time.Second)}); err == nil {
			answer = timed
		}
	}
	return answer.Err()
}

// rpcMessages are the fixed messages of the statuses that carry no code.
var rpcMessages = map[int]string{
	http.StatusBadRequest:         "bad_request",
	http.StatusNotFound:           "not_found",
	http.StatusServiceUnavailable: "undecided",
}

// rpcCode is the gRPC status code of an HTTP status of a query answer.
func rpcCode(httpStatus int) codes.Code {
	switch httpStatus {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return codes.InvalidArgument
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusNotFound:
		return codes.NotFound
	case http.StatusConflict:
		return codes.Aborted
	case http.StatusPreconditionFailed:
		return codes.FailedPrecondition
	case http.StatusTooManyRequests:
		return codes.ResourceExhausted
	case http.StatusServiceUnavailable:
		return codes.Unavailable
	case StatusClientClosedRequest:
		return codes.Canceled
	}
	return codes.Internal
}

// AwaitWriteRPC is AwaitWrite for a gRPC call (ST-SUP-RP11-LC22, ST-SUP-Q163): it waits for the revocation of a
// write of the caller's tenant that the request metadata authz-revocation-after names, the caller's own or one that
// another principal gave it (decision ST-SUP-Q206 (a), recommended), by its identity or by the path of
// authz-revocation-location, before the read opens its transaction. It waits through authz WaitInTenant at most the wait
// of the request metadata prefer (wait=N) when the call gives one, at most the wait cap, and at most half the time
// that the deadline of the call leaves, so the read itself still has time. It sends the state that it read last in
// the header metadata authz-revocation, and unknown for a revocation that is not one of tenant t and principal p,
// also after it waited for it. A call with no such metadata waits for nothing. A value that is not an identity, and more than one value, is
// ErrBadRequest; a call that its client cancelled ends with the error of its context.
func (rt *Runtime) AwaitWriteRPC(ctx context.Context, t tenant.Tenant, p authz.Principal) error {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get(authz.RevocationAfterMetadata)
	if len(values) == 0 {
		return nil
	}
	if len(values) != 1 {
		return fmt.Errorf("%w: more than one %s value", ErrBadRequest, authz.RevocationAfterMetadata)
	}
	text := strings.TrimPrefix(values[0], authz.RevocationPath)
	id, err := uuid.Parse(text)
	if err != nil || id.String() != text {
		return fmt.Errorf("%w: %s is not the identity of a revocation", ErrBadRequest, authz.RevocationAfterMetadata)
	}
	if rt.authz == nil {
		return errors.New("query: no authorization runtime to wait for a revocation")
	}
	wait, ok := authz.PreferWait(http.Header{"Prefer": md.Get(authz.PreferMetadata)})
	if !ok {
		wait = math.MaxInt64
	}
	if deadline, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(deadline)/2)
	}
	// Any principal of the tenant that holds the revocation waits for it, and only its maker reads its state
	// (decision ST-SUP-Q206 (a), recommended; walkthrough 22, P3-A).
	state := RevocationUnknown
	status, own, _, err := rt.authz.WaitInTenant(ctx, t, p, id, wait)
	switch {
	case errors.Is(err, authz.ErrRevocationNotFound):
	case err != nil:
		return timedOutNow(ctx, err)
	case own:
		state = string(status.State)
	}
	_ = grpc.SetHeader(ctx, metadata.Pairs(authz.RevocationMetadata, state))
	if err == nil && status.OverLimit && status.State == authz.RevocationPending {
		// Over a waiter limit with the revocation still pending: the read does not run (decision ST-SUP-Q238 (b)).
		return ErrRevocationPending
	}
	return nil
}
