package command

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime/multipart"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	spb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/apiversion"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/rowversion"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// MaxRequestBody is the most bytes of a request body that Serve reads.
const MaxRequestBody = 1 << 20

// RPCKeyMetadata is the gRPC request metadata that holds the idempotency key (ST-SUP-RC07-OC19).
const RPCKeyMetadata = "idempotency-key"

// ErrorCodeDenied is the fixed code of a command that the principal may not run, or whose resource is missing.
const ErrorCodeDenied = "denied"

// ErrBadRequest is the error that a generated Path wraps for a request that does not decode into the request
// message or whose path parameter differs from its body. Serve answers it with 400.
var ErrBadRequest = errors.New("command: the request does not decode into the request message")

// OutcomeTimeout bounds the write of the audit row of a denied or failed command.
const OutcomeTimeout = 5 * time.Second

// Refusal is one refusal that a command declares (ST-SUP-RC32-OC09): the command, its name, its HTTP status and its
// fixed code. Its fields are unexported: the generated contract makes each declared value once with NewRefusal, and
// Serve knows only the values of the spec, so a refusal that a fill makes itself is answered 500 internal.
type Refusal struct {
	command, name, code string
	status              int
}

// NewRefusal makes the refusal name of the command named command, with its HTTP status and its fixed code. The
// generated contract calls it once for each declared refusal.
func NewRefusal(command, name string, status int, code string) *Refusal {
	return &Refusal{command: command, name: name, status: status, code: code}
}

// Error names the command and the refusal, and no value of a request or a row.
func (r *Refusal) Error() string { return "command " + r.command + ": refused: " + r.name }

// Is makes a refusal a declared refusal, which RunConsumer parks (ST-SUP-RP10-LC26).
func (r *Refusal) Is(target error) bool { return target == errDeclaredRefusal }

// Command is the command that declares the refusal, Name its declared name, Status its HTTP status and Code its
// fixed code.
func (r *Refusal) Command() string { return r.command }
func (r *Refusal) Name() string    { return r.name }
func (r *Refusal) Status() int     { return r.status }
func (r *Refusal) Code() string    { return r.code }

// ServeSpec is what varies with the declaration of one command, which the generated code gives Serve and ServeRPC
// (ST-SUP-RP10-LC33, ST-STD-RUNTIME-R05).
type ServeSpec[Req, Res proto.Message, P any] struct {
	// Command is the checked command declaration, and ResourceType the resource type of its audit rows.
	Command      *Command[P]
	ResourceType string
	// SubjectType is the subject type of the schema that a verified identity maps to, such as user.
	SubjectType string
	// Status is the HTTP status of a committed command, such as 201 for a create.
	Status int
	// NewRequest and NewResponse give an empty request and response message.
	NewRequest  func() Req
	NewResponse func() Res
	// Path sets the request fields of the path parameters of r; nil for a command with none. A field that the body
	// sets to another value is ErrBadRequest.
	Path func(r *http.Request, request Req) error
	// Resource gives the ID of the resource that the request names, on which Run decides the permission.
	Resource func(request Req) string
	// Fill is the one fill of the command.
	Fill func(ctx context.Context, request Req, h *Handle[P]) (Res, error)
	// Refusals are the declared refusals of the command.
	Refusals []*Refusal
	// KeyRequired is true when the declaration requires the Idempotency-Key header; without it, a request with no
	// key runs without the idempotency wrapper (ST-SUP-RP10-LC11).
	KeyRequired bool
	// Retention is how long a completed idempotency key is kept; zero is the runtime's default.
	Retention time.Duration
	// Files is the declaration of a command that takes files with its request, or nil (ST-SUP-RC20-OC66). Its request
	// is multipart/form-data, and its fill gets each file with Handle.File. Such a command has no gRPC form.
	Files *RequestFiles[Req]
}

func (s ServeSpec[Req, Res, P]) check(rt *Runtime) error {
	if rt == nil || s.Command == nil || s.Fill == nil || s.NewRequest == nil || s.NewResponse == nil ||
		s.Resource == nil || s.SubjectType == "" || s.Status < 200 || s.Status > 299 {
		return errors.New("command: Serve needs the runtime, the command, the subject type, a 2xx status, the messages, the resource and the fill")
	}
	if err := s.Files.check(rt, s.Command.spec.Name); err != nil {
		return err
	}
	// A message member that the proto marks debug_redact is a secret: without the key ring, keyed would store its
	// fingerprint and its answer in clear (ST-SUP-RP14-LC12, security review of PR #460, L4).
	if rt.cfg.Ring == nil && (holdsSecret(s.NewRequest().ProtoReflect().Descriptor(), map[protoreflect.FullName]bool{}) ||
		holdsSecret(s.NewResponse().ProtoReflect().Descriptor(), map[protoreflect.FullName]bool{})) {
		return fmt.Errorf("command: the command %s has a message member marked debug_redact, and the runtime has no key ring", s.Command.spec.Name)
	}
	return nil
}

// holdsSecret tells whether the message m, or a message of one of its members at any depth, has a member that its
// proto file marks with the standard field option debug_redact = true (ST-SUP-RP14-LC12).
func holdsSecret(m protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) bool {
	if seen[m.FullName()] {
		return false
	}
	seen[m.FullName()] = true
	fields := m.Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		if options, ok := f.Options().(*descriptorpb.FieldOptions); ok && options.GetDebugRedact() {
			return true
		}
		// The message of a map member is its entry message, whose member value holds the value message.
		if f.Message() != nil && holdsSecret(f.Message(), seen) {
			return true
		}
	}
	return false
}

// Outcome is how a command handler answers an error of Run (ST-SUP-RP10-LC34): the HTTP status, the fixed code and
// the audit outcome. It holds no error text.
type Outcome struct {
	Status int
	Code   string
	Audit  audit.Outcome
	// Field and Reason are, for ErrInvalid, the declared field that the refusal names and its fixed reason, and Field
	// is, for a conflict of a unique key, the declared fields of the key (ST-SUP-RP10-LC48); they hold no value of the
	// request.
	Field, Reason string
	// Taken is, for ErrorCodeTaken, the refusal with each row whose value is taken, by its ID and the declared fields
	// (ST-SUP-RP10-LC74), and nil otherwise. The problem gives its rows as the member rows.
	Taken *TakenError
}

// ReasonUnique is the fixed reason of a conflict of a unique key: another row has the same value of the fields of the
// key, which the conflict names (ST-SUP-RP10-LC48).
const ReasonUnique = "another row has the same value of the unique key"

// ErrUndecided is the error of a command whose permission the decision port could not decide now, such as for some
// seconds after a schema write; OutcomeOf answers it 503 undecided, with Retry-After (ST-SUP-Q140).
var ErrUndecided = errors.New("command: the permission of the command could not be decided now")

// ErrorCodeInvalid is the fixed code of a command that ErrInvalid refused.
const ErrorCodeInvalid = "invalid"

// ErrorCodeTooLarge is the fixed code of a command whose change is larger than its audit record can hold, which
// OutcomeOf answers 413.
const ErrorCodeTooLarge = "too_large"

// ReasonTooLarge is the fixed reason of ErrorCodeTooLarge: it names the limit, audit.MaxSinkMessage.
var ReasonTooLarge = fmt.Sprintf("the audit record of the change holds the new value twice and the old one once, and at most %d bytes",
	audit.MaxSinkMessage)

// ErrorCodeUnavailable is the fixed code of a command that ErrUnavailable ended: the database could not serve now.
const ErrorCodeUnavailable = "unavailable"

// ErrorCodeInUse is the fixed code of a command that deletes a row that other rows refer to (ErrInUse).
const ErrorCodeInUse = "reference.in_use"

// ErrorCodeNotFound is the fixed code of a command whose fill returned ErrNotFound, the error of its handle for a row
// that is not there or that the caller may not read (ST-SUP-RP10-LC51).
const ErrorCodeNotFound = "not_found"

// fillFault is the error of a fill that failed with no log line of ST-SUP-RP10-LC39 that names its cause: the
// command's name and the error, which OutcomeOf logs with its fixed cause class when it answers 500
// (ST-SUP-RP10-LC51). It unwraps to the error, so each match of OutcomeOf sees the error of the fill.
type fillFault struct {
	err    error
	action string
}

func (f *fillFault) Error() string { return f.err.Error() }
func (f *fillFault) Unwrap() error { return f.err }

// The fixed cause classes of the log line command.fill.failed (ST-SUP-RP10-LC51).
const (
	fillCauseError    = "fill_error"
	fillCauseClosed   = "closed"
	fillCauseInternal = "internal"
	fillCauseSealed   = "sealed"
	fillCausePanic    = "panic"
	fillCauseDeadline = "deadline"
)

// fillCause gives the fixed cause class of the error of a fill that ends with 500, and never its text.
func fillCause(err error) string {
	switch {
	case errors.Is(err, errPanic):
		return fillCausePanic
	case errors.Is(err, errDeadline) || errors.Is(err, context.DeadlineExceeded):
		return fillCauseDeadline
	case sealedFault(err):
		return fillCauseSealed
	case errors.Is(err, ErrClosed):
		return fillCauseClosed
	case errors.Is(err, ErrInternal):
		return fillCauseInternal
	}
	return fillCauseError
}

// fillLog holds back the line command.fill.failed to one line for each command and cause class in each
// authz.LogEvery, with the number of lines that it held back.
var fillLog = authz.NewCauseLog(nil)

// log writes the one error line command.fill.failed of a fill that ends with 500: the command's name and the fixed
// cause class, and no error text and no value of a row or of the request (ST-SUP-RP10-LC51).
func (f *fillFault) log() {
	cause := fillCause(f.err)
	if ok, held := fillLog.Allow(f.action + "/" + cause); ok {
		slog.Error("command.fill.failed", "action", f.action, "cause", cause, "held_back", held)
	}
}

// OutcomeOf maps an error of Run to its answer (ST-SUP-RP10-LC33, ST-SUP-RP10-LC34): a declared refusal among
// refusals is its status and code; ErrDenied is 404 denied, the same answer as a missing row of a read
// (ST-SUP-RP11-LC06); ErrNotFound that a fill returns is 404 not_found with the audit outcome failed, the same for a
// row that is not there and one that the caller may not read (ST-SUP-RP10-LC51); ErrInvalid is 400 invalid with the
// field it names (ST-SUP-Q118), or 413 too_large for a change that its audit record cannot hold; a refusal of a tree is
// 409 with its own code (ErrTreeCircle, ErrTreeDepth, ErrTreeNotEmpty); a change that names
// no version of its row is 428 row.version_required, and one that names another version 412 row.version_changed
// (ST-SUP-RP35-LC02); a conflict after the last attempt is 409 conflict; a refusal for the marks of a row is 409 with its
// own code (ErrArchived, ErrNotArchived, ErrNotInTrash, ErrTreeTooLarge and a TakenError, which names its rows); ErrInUse,
// a delete of a row that other rows
// refer to, is 409 reference.in_use (ST-SUP-RP10-LC69); a decision that the provider could
// not make now (authz.Transient) is 503 undecided, which the handler answers with Retry-After (ST-SUP-Q140);
// ErrUnavailable, a database that cannot serve now, is 503 unavailable with Retry-After. ErrDenied or ErrNotFound
// that also holds one of these two causes is that 503, so that the caller tries again. A COMMIT whose outcome is
// not known and every other error are 500 internal, the first with the audit code commit_outcome_unknown. A refusal
// that is not one of refusals is an other error. A 500 of a fill whose cause no log line names writes the line
// command.fill.failed with its cause class (ST-SUP-RP10-LC51). No error text reaches the answer, the audit row or the
// log. Serve uses it, and so does a handler that decodes its own body, such as the handlers of generated CRUD.
func OutcomeOf(err error, refusals ...*Refusal) Outcome {
	var refused *Refusal
	if errors.As(err, &refused) {
		for _, r := range refusals {
			if r != nil && r == refused {
				return Outcome{Status: r.status, Code: r.code, Audit: audit.OutcomeFailed}
			}
		}
	}
	if errors.Is(err, ErrDenied) && !unavailableNow(err) {
		// A denial that also holds a cause of a 503 answer is 503, the same answer as ErrNotFound with that cause
		// (security review of PR 449, INFO-1).
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeDenied, Audit: audit.OutcomeDenied}
	}
	if errors.Is(err, ErrNotFound) && !errors.Is(err, ErrInternal) && !errors.Is(err, ErrConflict) && !unavailableNow(err) {
		// A fill that returns the not-found error of its handle: a row that is not there and a row that the caller
		// may not read give the same answer (ST-SUP-RP10-LC13, ST-SUP-RP10-LC51).
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeNotFound, Audit: audit.OutcomeFailed}
	}
	var refusedFile *FileError
	if errors.As(err, &refusedFile) {
		return refusedFile.outcome()
	}
	var full *FullError
	if errors.As(err, &full) {
		return full.outcome()
	}
	var large *tooLargeError
	if errors.As(err, &large) {
		return Outcome{Status: http.StatusRequestEntityTooLarge, Code: ErrorCodeTooLarge, Audit: audit.OutcomeFailed,
			Field: large.field, Reason: ReasonTooLarge}
	}
	if status, code, ok := rowversion.Status(err); ok && !unavailableNow(err) {
		// A change that names no version of its row, or another one than the stored row has (ST-SUP-RP35-LC01).
		return Outcome{Status: status, Code: code, Audit: audit.OutcomeFailed}
	}
	var invalid *invalidError
	if errors.As(err, &invalid) {
		return Outcome{Status: http.StatusBadRequest, Code: ErrorCodeInvalid, Audit: audit.OutcomeFailed,
			Field: invalid.field, Reason: invalid.reason}
	}
	if code := treeCode(err); code != "" {
		// The state of the tree refuses the write, and no other write raced it (ST-SUP-RP10-LC66, ST-SUP-RP10-LC67).
		return Outcome{Status: http.StatusConflict, Code: code, Audit: audit.OutcomeFailed}
	}
	if o, ok := markOutcome(err); ok {
		return o
	}
	code := ErrorCode(err)
	if code == audit.ErrorCodeConflict {
		// A unique violation of a declared key names the fields of the key, never a value (ST-SUP-RP10-LC48).
		o := Outcome{Status: http.StatusConflict, Code: code, Audit: audit.OutcomeFailed, Field: UniqueKey(err)}
		if o.Field != "" {
			o.Reason = ReasonUnique
		}
		return o
	}
	if code == ErrorCodeInUse {
		return Outcome{Status: http.StatusConflict, Code: code, Audit: audit.OutcomeFailed}
	}
	if code == ErrorCodeInternal && (errors.Is(err, ErrUndecided) || authz.Transient(err)) {
		// A decision that the provider could not make now, such as for some seconds after a schema write, is 503
		// with Retry-After, never a bare 500 (walkthrough 3, G4; ST-SUP-Q140).
		return Outcome{Status: http.StatusServiceUnavailable, Code: audit.ErrorCodeUndecided, Audit: audit.OutcomeFailed}
	}
	if code == ErrorCodeInternal && errors.Is(err, ErrUnavailable) {
		// A database that cannot serve now, such as in an outage, is 503 with Retry-After, never a bare 500
		// (walkthrough 10, B7).
		return Outcome{Status: http.StatusServiceUnavailable, Code: ErrorCodeUnavailable, Audit: audit.OutcomeFailed}
	}
	var fault *fillFault
	if code == ErrorCodeInternal && errors.As(err, &fault) {
		fault.log()
	}
	return Outcome{Status: http.StatusInternalServerError, Code: code, Audit: audit.OutcomeFailed}
}

// unavailableNow tells whether the error holds a cause of a 503 answer of OutcomeOf: a decision that the provider could
// not make now, or a database that cannot serve now. An error that holds such a cause and ErrNotFound or ErrDenied
// too is answered 503, so that the caller tries again, and not 404 (security review of PR 448, I2; of PR 449,
// INFO-1).
func unavailableNow(err error) bool {
	return ErrorCode(err) == ErrorCodeInternal && (errors.Is(err, ErrUndecided) || authz.Transient(err) || errors.Is(err, ErrUnavailable))
}

// RPCStatus is the gRPC status of the outcome: the code of its HTTP status, and its fixed code as the message. An
// invalid value also names its declared field and fixed reason in a google.rpc.BadRequest detail, as the field of
// the HTTP problem does (walkthrough 10, B4); the detail holds no value of the request. A row that is in use is
// FailedPrecondition and not Aborted, since the same call gives the same answer until the other rows are gone
// (ST-SUP-RP10-LC69).
func (o Outcome) RPCStatus() error {
	st := &spb.Status{Code: int32(RPCCode(o.Status)), Message: o.AnswerCode()}
	switch o.Code {
	case ErrorCodeInUse, ErrorCodeTreeCircle, ErrorCodeTreeDepth, ErrorCodeTreeNotEmpty, ErrorCodeTreeTooLarge,
		ErrorCodeArchived, ErrorCodeNotArchived, ErrorCodeNotInTrash, ErrorCodeTaken:
		// This 409 is no conflict of two writes: Aborted would tell the client to send the same call again.
		st.Code = int32(codes.FailedPrecondition)
	case rowversion.CodeChanged:
		// The client reads the row again and sends the change again, which is what ABORTED tells it (google.rpc.Code).
		st.Code = int32(codes.Aborted)
	}
	if o.Field != "" || o.Code == ErrorCodeTooLarge {
		st.Details = []*anypb.Any{badRequest(o.Field, o.Reason)}
	}
	if o.Taken != nil {
		var violations [][2]string
		for _, row := range o.Taken.Rows {
			violations = append(violations, [2]string{"rows." + row.ID, row.Fields + ": " + ReasonUnique})
		}
		st.Details = []*anypb.Any{violationsOf(violations...)}
	}
	return status.ErrorProto(st)
}

// badRequest is the google.rpc.BadRequest detail of one field violation, the field and the description, in the wire
// form of its message: field_violations (1) of a FieldViolation with field (1) and description (2). It is written here
// so the command runtime imports no more of the generated messages of googleapis than grpc does.
func badRequest(field, description string) *anypb.Any {
	return violationsOf([2]string{field, description})
}

// violationsOf is badRequest for many violations, each the field and the description.
func violationsOf(all ...[2]string) *anypb.Any {
	var message []byte
	for _, one := range all {
		var violation []byte
		violation = protowire.AppendTag(violation, 1, protowire.BytesType)
		violation = protowire.AppendString(violation, one[0])
		violation = protowire.AppendTag(violation, 2, protowire.BytesType)
		violation = protowire.AppendString(violation, one[1])
		message = protowire.AppendTag(message, 1, protowire.BytesType)
		message = protowire.AppendBytes(message, violation)
	}
	return &anypb.Any{TypeUrl: "type.googleapis.com/google.rpc.BadRequest", Value: message}
}

// AnswerCode is the code of the answer to the client: the audit code commit_outcome_unknown is internal to a client.
func (o Outcome) AnswerCode() string {
	if o.Code == audit.ErrorCodeCommitOutcomeUnknown {
		return ErrorCodeInternal
	}
	return o.Code
}

// Bound is the verified tenant and principal of a request.
type Bound struct {
	Tenant    tenant.Tenant
	Principal authz.Principal
	// NoAccount is true for a caller whose sign-in has no account (BindCaller): the principal is then of nobody
	// (authz.Newcomer), and only the opening of a first tenant may allow it.
	NoAccount bool
}

// BindIdentity maps the verified identity of ctx to its principal of subjectType, and takes the tenant that the tenant
// check of the service proved as a membership or a share of that principal (authz.OfRequest; ST-SUP-RC32-OC04,
// ST-SUP-RP10-LC34). A context with no verified identity, or one that passed no tenant check, is not bound. A handler binds before it opens any transaction, and answers 401 when it cannot.
func BindIdentity(ctx context.Context, subjectType string) (Bound, error) {
	identity, ok := authn.FromContext(ctx)
	if !ok {
		return Bound{}, errors.New("command: no verified identity")
	}
	t, p, err := authz.OfRequest(ctx, subjectType, identity)
	if err != nil {
		return Bound{}, err
	}
	return Bound{Tenant: t, Principal: p}, nil
}

// BindCaller maps the verified identity of ctx to its principal of subjectType, and gives no tenant: for a route that
// the tenant check lets through, whose caller may belong to no tenant, such as an operator, or a person who opens their first one (ST-SUP-RC27-OC11). A header that names a tenant changes
// nothing there. A caller whose sign-in has no account yet is bound as nobody, with NoAccount. A context with no verified identity is not bound.
func BindCaller(ctx context.Context, subjectType string) (Bound, error) {
	identity, ok := authn.FromContext(ctx)
	if !ok {
		return Bound{}, errors.New("command: no verified identity")
	}
	p, err := authz.Person(subjectType, identity)
	if errors.Is(err, authz.ErrNoAccount) {
		p, err = authz.Newcomer(subjectType)
		return Bound{Principal: p, NoAccount: true}, err
	}
	if err != nil {
		return Bound{}, err
	}
	return Bound{Principal: p}, nil
}

// RecordFailure writes the outcome audit row of a request whose Run ended in an error, with the action, the resource
// type, the request's resource and the outcome and fixed code of o (ST-SUP-RC32-OC07, ST-SUP-RP10-LC34). It runs in
// its own short transaction within OutcomeTimeout, which the end of ctx does not cancel, so the row is written also
// when the request was cancelled or ran past its deadline. It gives the fixed code to the completion log of ctx
// (ST-SUP-RP03-LC12), and writes the INFO line command.refused for an answer of status 400 to 499, such as a
// declared refusal (decision on ST-SUP-Q210).
func (rt *Runtime) RecordFailure(ctx context.Context, req Request, action, resourceType string, o Outcome) error {
	otel.SetErrorCode(ctx, o.AnswerCode())
	logRefused(ctx, action, resourceType, o)
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), OutcomeTimeout)
	defer cancel()
	return rt.RecordOutcome(recordCtx, req, action, resourceType, req.Resource, o.Audit, o.Code)
}

// RefusedEvent is the event name of the INFO line of a command whose answer has a status of 400 to 499, such as a
// declared refusal, a denial or an invalid request (decision on ST-SUP-Q210).
const RefusedEvent = "command.refused"

// logRefused writes the line RefusedEvent of the outcome o of a command with a status of 400 to 499: the action, the
// resource type, the status, the fixed code and, when the outcome names one, the declared field. It holds no
// tenant, principal, resource ID, request value or error text. An outcome of status 500 or higher has lines of its
// own, such as command.fill.failed.
func logRefused(ctx context.Context, action, resourceType string, o Outcome) {
	if o.Status < 400 || o.Status > 499 {
		return
	}
	attrs := []any{otel.SlogEventKey, RefusedEvent, "action", action, "resource_type", resourceType,
		"status", o.Status, "code", o.AnswerCode()}
	if o.Field != "" {
		attrs = append(attrs, "field", o.Field)
	}
	slog.InfoContext(ctx, "the command was refused", attrs...)
}

// serveRun runs the command in Run and, when it ends in an error, writes the command's audit row in its own short
// transaction with the outcome denied or failed and its fixed code, and gives the code to the completion log.
func serveRun[Req, Res proto.Message, P any](ctx context.Context, rt *Runtime, s ServeSpec[Req, Res, P], req Request,
	decode func([]byte) (Req, error)) (Result, *Outcome) {
	result, err := Run(ctx, rt, s.Command, req, decode, func(ctx context.Context, request Req, h *Handle[P]) (idempotency.Response, error) {
		response, err := s.Fill(ctx, request, h)
		if err != nil {
			return idempotency.Response{}, err
		}
		if !response.ProtoReflect().IsValid() {
			return idempotency.Response{}, errors.New("the fill returned no response message")
		}
		body, err := protojson.Marshal(response)
		if err != nil {
			return idempotency.Response{}, err
		}
		return idempotency.Response{Status: s.Status, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}, nil
	})
	if err == nil {
		return result, nil
	}
	o := OutcomeOf(err, s.Refusals...)
	_ = rt.RecordFailure(ctx, req, s.Command.spec.Name, s.ResourceType, o)
	return result, &o
}

// errDecided ends the run of decideFirst, which writes nothing, once the permission is decided.
var errDecided = errors.New("command: the permission is decided")

// decideFirst decides the permission of a command with files before a byte of a file is read, in a transaction of its
// own that rolls back, and gives the outcome of a refusal, with its audit row, or nil. The run of the command decides
// again. A command that declares no permission has nothing to decide.
func decideFirst[Req, Res proto.Message, P any](ctx context.Context, rt *Runtime, s ServeSpec[Req, Res, P], req Request) *Outcome {
	if s.Command.spec.Resource == nil {
		return nil
	}
	first := req
	first.Key, first.Body = "", nil
	_, err := Run(ctx, rt, s.Command, first, func([]byte) (struct{}, error) { return struct{}{}, nil },
		func(context.Context, struct{}, *Handle[P]) (idempotency.Response, error) {
			return idempotency.Response{}, errDecided
		})
	if errors.Is(err, errDecided) {
		return nil
	}
	o := OutcomeOf(err, s.Refusals...)
	_ = rt.RecordFailure(ctx, req, s.Command.spec.Name, s.ResourceType, o)
	return &o
}

// Serve gives the HTTP handler of one command (ST-SUP-RP10-LC33). It binds the verified tenant and principal before
// any transaction (401 when it cannot), reads the Idempotency-Key header (400 when it is required and missing or
// malformed) and marks each later answer to a request with a key Idempotency-Kept: 1 (ST-SUP-RC32-OC27), decodes the
// body with protojson and the path parameters into the request message (400), and runs the one fill through Run, which decides the permission before the fill. It answers ErrDenied with 404, a declared
// refusal with its status and code, ErrConflict with 409 conflict, and ErrCommitUnknown and any other error with 500
// internal; it writes the outcome audit row of a denied or failed command, and a problem response with a fixed
// title, the status and the fixed code only.
func Serve[Req, Res proto.Message, P any](rt *Runtime, s ServeSpec[Req, Res, P]) (http.Handler, error) {
	if err := s.check(rt); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
			w.Header().Set("Allow", "POST, PUT, PATCH, DELETE")
			rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := BindIdentity(r.Context(), s.SubjectType)
		if err != nil {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		key, err := idempotency.KeyFrom(r.Header, s.KeyRequired)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, rt.problemType(idempotency.Problem(err)), "")
			return
		}
		if key != "" {
			// The command keeps the key (ST-SUP-RP10-LC11): each answer from here on tells it, also a problem and a
			// 5xx answer, so a client of another release knows that a second request with the key is safe
			// (ST-SUP-RC32-OC27).
			w.Header().Set(idempotency.KeptHeader, idempotency.KeptValue)
		}
		// member is the member of the body that the request message does not take, when the decode fails on one;
		// the problem names it as a collection write does (walkthrough 20, U-D).
		var member string
		decode := func(body []byte) (Req, error) {
			request := s.NewRequest()
			if len(body) > 0 {
				if err := (protojson.UnmarshalOptions{}).Unmarshal(body, request); err != nil {
					member = unknownMember(body, request.ProtoReflect().Descriptor(), "", 0)
					return request, ErrBadRequest
				}
			}
			if s.Path != nil {
				if err := s.Path(r, request); err != nil {
					return request, ErrBadRequest
				}
			}
			return request, nil
		}
		var body, covered []byte
		var request Req
		var waits map[string]bool
		var parts *multipart.Reader
		if s.Files == nil {
			if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBody)); err != nil {
				rt.writeProblem(w, http.StatusBadRequest, "", "")
				return
			}
			covered = body
			request, err = decode(body)
		} else {
			// The JSON part comes in the time of an ordinary request and names the resource, so the permission is
			// decided before the files, below.
			body, request, waits, parts, err = s.Files.readRequest(w, r, decode)
			var refused *FileError
			if errors.As(err, &refused) {
				rt.writeOutcome(w, OutcomeOf(err))
				return
			}
		}
		if err != nil {
			rt.writeFieldProblem(w, http.StatusBadRequest, "", "", member)
			return
		}
		// A command after the caller's own write waits for its revocation before its decision (ST-SUP-RP10-LC47).
		if err := rt.AwaitRevocationOn(w, r, b.Tenant, b.Principal); err != nil {
			if httpStatus, code, ok := awaitAnswer(r.Context(), err); ok {
				rt.writeProblem(w, httpStatus, "", code)
			}
			return
		}
		// A command that declares waits_for_own_writes waits for the caller's own pending writes before its decision
		// (ST-SUP-RP10-LC60, decision ST-SUP-Q256 (a)).
		if err := rt.awaitOwnWritesOn(w, r, s.Command.spec.WaitsForOwnWrites, b.Tenant, b.Principal); err != nil {
			if httpStatus, code, ok := awaitAnswer(r.Context(), err); ok {
				rt.writeProblem(w, httpStatus, "", code)
			}
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, Key: key, Body: body,
			Resource: s.Resource(request), Match: rowversion.Read(r.Header), RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr),
			UserAgent: r.UserAgent(), Retention: s.Retention}
		if s.Files != nil {
			if refused := decideFirst(r.Context(), rt, s, req); refused != nil {
				refuseUnread(w)
				rt.writeOutcome(w, *refused)
				return
			}
			// The files stay in memory until the end of the request, so it takes the places of a transfer
			// (ST-SUP-RC20-OC65), and only after the decision, so a caller with no permission takes none.
			most := s.Files.most()
			if r.ContentLength >= 0 {
				most = r.ContentLength
			}
			if err := rt.filesWait(r.Context()); err != nil {
				refuseUnread(w)
				rt.writeOutcome(w, OutcomeOf(err))
				return
			}
			release := rt.transfers.Take(r.Context(), b.Tenant.ID(), b.Principal.Subject().String(), most)
			if release == nil {
				refuseUnread(w)
				rt.writeOutcome(w, errFileBusy.outcome())
				return
			}
			defer release()
			ctx, cancel := context.WithDeadline(r.Context(), files.Extend(w, most))
			defer cancel()
			r = r.WithContext(ctx)
			if req.Files, covered, err = s.Files.readFiles(rt, parts, b.Tenant.ID(), body, waits); err != nil {
				rt.writeOutcome(w, OutcomeOf(err))
				return
			}
		}
		if req.Fingerprint, err = idempotency.Fingerprint(r.Method, apiversion.Path(r), covered); err != nil {
			rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		result, failed := serveRun(r.Context(), rt, s, req, decode)
		switch {
		case failed != nil:
			rt.writeOutcome(w, *failed)
		case result.Problem != "":
			rt.writeProblem(w, result.Response.Status, rt.problemType(result.Problem), "")
		default:
			for name, values := range result.Response.Header {
				w.Header()[name] = values
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(result.Response.Body)))
			w.WriteHeader(result.Response.Status)
			_, _ = w.Write(result.Response.Body)
		}
	}), nil
}

// ServeRPC gives the gRPC handler of one command (ST-SUP-RP10-LC33): the same bind, idempotency, Run, outcomes and
// audit as Serve, with the idempotency key from the RPCKeyMetadata request metadata, and the answer as a gRPC status
// whose message is the fixed code alone. The binding needs a context that holds the verified identity, as
// authn.Authenticate gives it.
func ServeRPC[Req, Res proto.Message, P any](rt *Runtime, s ServeSpec[Req, Res, P]) (func(context.Context, Req) (Res, error), error) {
	if err := s.check(rt); err != nil {
		return nil, err
	}
	if s.Files != nil {
		return nil, fmt.Errorf("command: the command %s takes files with its request, so it has no gRPC form", s.Command.spec.Name)
	}
	return func(ctx context.Context, request Req) (Res, error) {
		var none Res
		b, err := BindIdentity(ctx, s.SubjectType)
		if err != nil {
			return none, status.Error(codes.Unauthenticated, "unauthenticated")
		}
		md, _ := metadata.FromIncomingContext(ctx)
		key, err := idempotency.KeyFrom(http.Header{idempotency.KeyHeader: md.Get(RPCKeyMetadata)}, s.KeyRequired)
		if err != nil {
			return none, status.Error(codes.InvalidArgument, idempotency.Problem(err))
		}
		// The body that Run decodes is the deterministic binary form of the message, and the fingerprint is over the
		// canonical JSON form of protojson, which Fingerprint makes, so one message gives one fingerprint.
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
		if err != nil {
			return none, status.Error(codes.InvalidArgument, "bad_request")
		}
		text, err := protojson.Marshal(request)
		if err != nil {
			return none, status.Error(codes.InvalidArgument, "bad_request")
		}
		fingerprint, err := idempotency.Fingerprint("RPC", s.Command.spec.Name, text)
		if err != nil {
			return none, status.Error(codes.InvalidArgument, "bad_request")
		}
		decode := func(body []byte) (Req, error) {
			request := s.NewRequest()
			if err := proto.Unmarshal(body, request); err != nil {
				return request, ErrBadRequest
			}
			return request, nil
		}
		// A command after the caller's own write waits for its revocation before its decision (ST-SUP-RP10-LC47).
		if err := rt.AwaitRevocationRPC(ctx, b.Tenant, b.Principal); err != nil {
			return none, awaitStatus(ctx, err)
		}
		// A command that declares waits_for_own_writes waits for the caller's own pending writes before its decision
		// (ST-SUP-RP10-LC60, decision ST-SUP-Q256 (a)).
		if err := rt.awaitOwnWrites(ctx, s.Command.spec.WaitsForOwnWrites, b.Tenant, b.Principal); err != nil {
			return none, awaitStatus(ctx, err)
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, Key: key, Fingerprint: fingerprint, Body: body,
			Resource: s.Resource(request), Match: rowversion.Of(md.Get(rowversion.Metadata)), RequestID: NewID(), Retention: s.Retention}
		result, failed := serveRun(ctx, rt, s, req, decode)
		switch {
		case failed != nil:
			return none, failed.RPCStatus()
		case result.Problem == idempotency.ProblemInProgress:
			return none, status.Error(codes.Aborted, result.Problem)
		case result.Problem != "":
			return none, status.Error(codes.FailedPrecondition, result.Problem)
		case result.Replayed && result.Response.Status == http.StatusGone:
			// A delete closed the stored answer: the request ran, and its answer is no longer kept
			// (ST-SUP-RP07-LC14).
			return none, status.Error(codes.FailedPrecondition, idempotency.ProblemErased)
		}
		response := s.NewResponse()
		if err := protojson.Unmarshal(result.Response.Body, response); err != nil {
			return none, status.Error(codes.Internal, ErrorCodeInternal)
		}
		sendRevocation(ctx, result.Response.Header)
		if tag := result.Response.Header.Get(rowversion.TagHeader); tag != "" {
			_ = grpc.SetHeader(ctx, metadata.Pairs(rowversion.TagMetadata, tag))
		}
		return response, nil
	}, nil
}

// sendRevocation sends the revocation of a committed command, which Run set in the headers Authz-Revocation and
// Authz-Revocation-Location of the stored response, as the header metadata authz-revocation and
// authz-revocation-location of the gRPC answer, so a replay sends the same values (ST-SUP-RP10-LC40, ST-SUP-Q163). A
// response with no revocation sends neither. A context with no gRPC stream, such as of a direct call, sends nothing.
func sendRevocation(ctx context.Context, header http.Header) {
	state, location := header.Get(authz.RevocationHeader), header.Get(authz.RevocationLocationHeader)
	if state == "" || location == "" {
		return
	}
	_ = grpc.SetHeader(ctx, metadata.Pairs(authz.RevocationMetadata, state, authz.RevocationLocationMetadata, location))
}

// ServeRevocationStatus gives the handler of the revocation status route, GET /authz/revocations/{id}
// (ST-SUP-RP10-LC35, ST-SUP-RC29-OC17, ST-SUP-RC29-OC19). It binds the verified tenant and principal of subjectType
// and answers 401 when it cannot. It reads the revocation only for that tenant and principal, with no decision call,
// and answers 404, the same answer, to an identity that is not a revocation of theirs or is not an identity
// (ST-SUP-RC29-OC18). It honors Prefer: wait=N through authz WaitFor, which holds no transaction and no pooled
// connection while it waits, and sends Preference-Applied with the seconds it allowed. It answers 200 with the
// identity and the state, and no token, with Cache-Control: no-store. A wait over a waiter limit whose revocation
// was still pending at its one read also sends Retry-After: 1, so the client asks again soon (ST-SUP-RP06-LC26).
func ServeRevocationStatus(rt *Runtime, subjectType string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := BindIdentity(r.Context(), subjectType)
		if err != nil {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		text := r.PathValue("id")
		if text == "" {
			text = strings.TrimPrefix(r.URL.Path, authz.RevocationPath)
		}
		id, err := uuid.Parse(text)
		if err != nil || id.String() != text {
			rt.writeProblem(w, http.StatusNotFound, "", ErrorCodeDenied)
			return
		}
		wait, _ := authz.PreferWait(r.Header)
		status, allowed, err := rt.cfg.Authz.WaitFor(r.Context(), b.Tenant, b.Principal, id, wait)
		switch {
		case errors.Is(err, authz.ErrRevocationNotFound):
			rt.writeProblem(w, http.StatusNotFound, "", ErrorCodeDenied)
			return
		case err != nil && r.Context().Err() != nil:
			// The client went away during the wait: no one reads the answer, and it is no internal error of the
			// service (review of PR #428, L1).
			return
		case err != nil:
			rt.writeProblem(w, http.StatusInternalServerError, "", ErrorCodeInternal)
			return
		}
		if status.OverLimit && status.State == authz.RevocationPending {
			// Over a waiter limit the route did not wait: the client asks again after Retry-After (decision ST-SUP-Q238).
			w.Header().Set("Retry-After", authz.RevocationPendingRetryAfter)
		}
		if allowed > 0 {
			w.Header().Set("Preference-Applied", "wait="+strconv.Itoa(int(allowed/time.Second)))
		}
		// The body holds no token of the provider: a token tells the write count of the provider's datastore, which
		// all tenants share, and a client sends only the identity of its revocation (ST-SUP-Q119).
		body := map[string]string{"id": status.ID.String(), "state": string(status.State)}
		data, err := json.Marshal(body)
		if err != nil {
			rt.writeProblem(w, http.StatusInternalServerError, "", ErrorCodeInternal)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(authz.RevocationHeader, string(status.State))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
}

// RPCCode is the gRPC status code of an HTTP status of a command answer.
func RPCCode(httpStatus int) codes.Code {
	switch httpStatus {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge,
		http.StatusPreconditionRequired:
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
	case http.StatusServiceUnavailable:
		// A decision that the provider could not make now, or a database that cannot serve now: the client may try
		// again (walkthrough 10, B5 and B7).
		return codes.Unavailable
	}
	return codes.Internal
}

// maxMemberName is the most bytes of a member name that a problem repeats, as a collection write repeats it.
const maxMemberName = 128

// unknownMember gives the first member of a JSON body that the message md does not take, with the path of the
// members of the messages that hold it, such as address.zip, or "" when the body has no such member or is not a JSON
// object. A member matches a field by its JSON name or by its proto name, as protojson reads it. It looks into the
// value of a member of a message type, except a well-known type, such as google.protobuf.Struct, which takes any
// member, at most 32 levels deep. It gives at most maxMemberName bytes of the name, cut on a character boundary,
// and never a value of the body. Serve names it in the field of its 400 problem (walkthrough 20, U-D).
func unknownMember(body []byte, md protoreflect.MessageDescriptor, prefix string, depth int) string {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return ""
	}
	fields := md.Fields()
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return ""
		}
		name, _ := token.(string)
		field := fields.ByJSONName(name)
		if field == nil {
			field = fields.ByTextName(name)
		}
		if field == nil {
			member := prefix + name
			if len(member) > maxMemberName {
				cut := maxMemberName
				for cut > 0 && !utf8.RuneStart(member[cut]) {
					cut--
				}
				member = member[:cut]
			}
			return member
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return ""
		}
		if field.Kind() == protoreflect.MessageKind && !field.IsList() && !field.IsMap() && depth < 32 &&
			!strings.HasPrefix(string(field.Message().FullName()), "google.protobuf.") && len(value) > 0 && value[0] == '{' {
			if member := unknownMember(value, field.Message(), prefix+name+".", depth+1); member != "" {
				return member
			}
		}
	}
	return ""
}

// SetPath sets a request field from its path parameter. An empty parameter, and a body that gives the field
// another value, is ErrBadRequest.
func SetPath(field *string, value string) error {
	if value == "" || (*field != "" && *field != value) {
		return ErrBadRequest
	}
	*field = value
	return nil
}

// The fixed titles of the problem responses.
var titles = map[int]string{
	http.StatusBadRequest:           "the request is not valid",
	http.StatusUnauthorized:         "the request is not authenticated",
	http.StatusForbidden:            "the request is not allowed",
	http.StatusNotFound:             "the resource is not found",
	http.StatusMethodNotAllowed:     "the method is not allowed",
	http.StatusConflict:             "the request conflicts with the state of the resource",
	http.StatusPreconditionFailed:   "a precondition of the request does not hold",
	http.StatusPreconditionRequired: "the request names no version of the resource",
	http.StatusUnprocessableEntity:  "the request cannot be carried out",
	http.StatusInternalServerError:  "the command failed",
}

// writeProblem writes a problem response (RFC 9457) with a fixed title, the status, the problem type, and the fixed
// code when there is one. An empty problem type is the type of the code under the declared problem base
// (ST-SUP-RC32-OC19). It holds no error text and no value of a row. A nil runtime has no problem base.
func (rt *Runtime) writeProblem(w http.ResponseWriter, httpStatus int, problemType, code string) {
	rt.writeFieldProblem(w, httpStatus, problemType, code, "")
}

// writeFieldProblem is writeProblem with the declared field that an ErrInvalid names, when field is not empty.
func (rt *Runtime) writeFieldProblem(w http.ResponseWriter, httpStatus int, problemType, code, field string) {
	rt.writeProblemDetail(w, httpStatus, problemType, code, field, "", nil)
}

// writeOutcome writes the problem of an outcome. The refusal of a file tells its limits in the detail
// (ST-SUP-RC20-OC65).
func (rt *Runtime) writeOutcome(w http.ResponseWriter, o Outcome) {
	detail := ""
	if strings.HasPrefix(o.Code, "file.") || o.Code == CodeReferenceFull {
		detail = o.Reason
	}
	rt.writeProblemDetail(w, o.Status, "", o.AnswerCode(), o.Field, detail, o.Taken)
}

// writeProblemDetail is writeFieldProblem with a detail, a fixed text that can hold limits and counts and never a value
// of the request or of a row, and with the rows of taken, when it is not nil.
func (rt *Runtime) writeProblemDetail(w http.ResponseWriter, httpStatus int, problemType, code, field, detail string, taken *TakenError) {
	switch {
	case httpStatus == http.StatusServiceUnavailable && code == ErrorCodeRevocationPending:
		// The revocation that the command waits for was still pending: the client sends it again after a second
		// (decision ST-SUP-Q238 (b)).
		w.Header().Set("Retry-After", authz.RevocationPendingRetryAfter)
	case httpStatus == http.StatusServiceUnavailable && code == ErrorCodeOpenBusy:
		// The handler states when the hour has room again (ST-SUP-RC27-OC19).
	case httpStatus == http.StatusServiceUnavailable:
		// A 503 is a decision that the provider could not make now; the client may try again (ST-SUP-Q140).
		w.Header().Set("Retry-After", authz.RetryAfter())
	}
	if problemType == "" {
		base := ""
		if rt != nil {
			base = rt.cfg.ProblemBase
		}
		problemType = authn.ProblemTypeOf(base, httpStatus, code)
	}
	title := titles[httpStatus]
	if code == ErrorCodeTooLarge {
		title = ReasonTooLarge
	}
	if title == "" {
		title = http.StatusText(httpStatus)
	}
	body := problemBody(httpStatus, title, problemType, code, field, detail, taken)
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(httpStatus)
	_, _ = io.WriteString(w, body)
}

// problemBody is the body of a problem response. The member rows names each row of taken.
func problemBody(httpStatus int, title, problemType, code, field, detail string, taken *TakenError) string {
	var b strings.Builder
	b.WriteString("{\"type\":" + jsonString(problemType) + ",\"title\":" + jsonString(title) + ",\"status\":" + strconv.Itoa(httpStatus))
	if code != "" {
		b.WriteString(",\"code\":" + jsonString(code))
	}
	if detail != "" {
		b.WriteString(",\"detail\":" + jsonString(detail))
	}
	if field != "" {
		b.WriteString(",\"field\":" + jsonString(field))
	}
	if taken != nil {
		// A TakenRow holds two texts, so it always encodes.
		rows, _ := json.Marshal(taken.Rows)
		b.WriteString(",\"rows\":" + string(rows))
	}
	b.WriteString("}")
	return b.String()
}

// jsonString gives s as a JSON string. strconv.Quote is not JSON: it writes Go escapes, such as \x1b, \a and
// \U000e0001, which a JSON parser refuses, and the field of a problem holds a member name that the client chose
// (security review of PR #480, L1).
func jsonString(s string) string {
	out, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(out)
}

// remoteIP is the host part of a remote address.
func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

// NewID gives a new random UUID in its text form: the key of a new row and the ID of a request.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// The sizes of a token that NewToken gives, in bytes: at least 128 bits, so that no one can guess it, and at most 512.
const (
	MinTokenSize = 16
	MaxTokenSize = 64
)

// NewToken gives size new random bytes from crypto/rand, for a secret that a command or a worker fill issues, such
// as an API key or a one-time code (ST-SUP-RP10-LC56). The fill allow list keeps crypto/rand out, so NewToken and
// NewID are the only sources of randomness of a fill. It refuses a size under MinTokenSize or over MaxTokenSize with
// an error and no bytes. The fill encodes the bytes, such as with encoding/base64, and gives the secret only in a
// member of the response message that the proto file marks debug_redact (ST-SUP-Q192).
func NewToken(size int) ([]byte, error) {
	if size < MinTokenSize || size > MaxTokenSize {
		return nil, fmt.Errorf("a token has %d to %d bytes, not %d", MinTokenSize, MaxTokenSize, size)
	}
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b, nil
}

// MaxStructDepth is the most levels of nested objects and lists that NewStruct takes. A deeper value, such as a map
// that holds itself, is refused with an error, so a fill cannot make the conversion recurse until the process stops.
const MaxStructDepth = 64

// MaxStructNodes is the most values, of objects, lists and their members at all levels, that NewStruct takes. A
// value with more, such as maps that hold one shared map two times at each level, whose walk doubles at each level,
// is refused before the conversion walks it (security review of PR #475, I2).
const MaxStructNodes = 100000

// NewStruct gives a google.protobuf.Struct of fields, for a member of type google.protobuf.Struct of a command or
// worker message that a fill makes (ST-SUP-RP10-LC57; walkthrough 19, W19-P1). The fill allow list keeps
// google.golang.org/protobuf out of a fill, and the contract reaches this package, so a fill makes such a member
// only through NewStruct. Each value is nil, a bool, a number of a Go number type, a json.Number, a string (valid
// UTF-8), a []byte (as base64 text), a map[string]any or a []any, as structpb.NewValue takes it; a number becomes a
// JSON number (float64), so an integer above 2^53 loses its exact value: give it as a string. NewStruct refuses any
// other value, a key or a string that is not valid UTF-8, a value nested more than MaxStructDepth levels and a value
// of more than MaxStructNodes values, with an error and no Struct. A member of type google.protobuf.Value or ListValue is a value of the Fields of such a Struct.
func NewStruct(fields map[string]any) (*structpb.Struct, error) {
	nodes := 0
	if err := structDepth(fields, 1, &nodes); err != nil {
		return nil, err
	}
	return structpb.NewStruct(fields)
}

// structDepth refuses a value whose objects and lists nest more than MaxStructDepth levels, or that holds more than
// MaxStructNodes values in all, which nodes counts as the walk visits them, so a shared map is counted at each place
// that holds it, as the conversion walks it.
func structDepth(value any, depth int, nodes *int) error {
	*nodes++
	if *nodes > MaxStructNodes {
		return fmt.Errorf("a Struct holds at most %d values", MaxStructNodes)
	}
	switch v := value.(type) {
	case map[string]any:
		if depth > MaxStructDepth {
			return fmt.Errorf("a Struct nests at most %d levels of objects and lists", MaxStructDepth)
		}
		for _, item := range v {
			if err := structDepth(item, depth+1, nodes); err != nil {
				return err
			}
		}
	case []any:
		if depth > MaxStructDepth {
			return fmt.Errorf("a Struct nests at most %d levels of objects and lists", MaxStructDepth)
		}
		for _, item := range v {
			if err := structDepth(item, depth+1, nodes); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidUUID tells whether id is a UUID in its text form, the key type of every entity.
func ValidUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// MinLength reports whether value has at least n characters (Unicode code points), the declared min_length of a
// field (walkthrough 10, B4).
func MinLength(value string, n int) bool { return utf8.RuneCountInString(value) >= n }

// MaxLength reports whether value has at most n characters (Unicode code points), the declared max_length of a field.
func MaxLength(value string, n int) bool { return utf8.RuneCountInString(value) <= n }

// Finite reports whether value is a finite number: not NaN and not an infinity. A float field with a declared min or
// max must be finite, as the CHECK of its table holds.
func Finite(value float64) bool { return !math.IsNaN(value) && !math.IsInf(value, 0) }

// OneOf reports whether value is one of the declared values of an enum field.
func OneOf(value string, values ...string) bool { return slices.Contains(values, value) }

// FileName reports whether value is a safe name of a file, for a field with the format file_name (files.SafeName).
func FileName(value string) bool { _, ok := files.SafeName(value); return ok }

// MustPattern compiles the declared pattern of a field, an RE2 expression that matches anywhere in the value as a
// JSON Schema pattern does, and fails as Must does when it does not compile. The generated code calls it once for each
// pattern, in a package-level variable; the generator compiled the pattern first.
func MustPattern(pattern string) *regexp.Regexp {
	compiled, err := regexp.Compile(pattern)
	return Must(compiled, fault.Declared("pattern", "", "", err))
}

// Must gives v: for a declaration that the generator checked, such as one of NewEntity, NewCommand or
// authz.ParseRelation. The generated code calls it in the package initialisation, before main can report a failure: there
// an error writes the failure record of the process with its reason, and no Go stack, and ends the process with the exit
// code 1. Outside the package initialisation Must panics on an error.
func Must[T any](v T, err error) T { return fault.Must(v, err) }

// ClonePointer gives a copy of the value that p points to, or nil.
func ClonePointer[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// StateOf gives the value that p points to for an audit state, or nil when p is nil.
func StateOf[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

// EqualPointer tells whether two pointers point to equal values or are both nil.
func EqualPointer[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
