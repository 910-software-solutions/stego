package authn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/apiversion"
	"github.com/910-software-solutions/stego/registry/runtime/internal/unavailable"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

type contextKey struct{}

// FromContext gives the verified Identity that Middleware or Authenticate put in the context, and false when the
// context holds none. It makes no Identity: only Middleware and Authenticate, after Verify passes, put one in a
// context, under a key that no other package can name.
func FromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return Identity{}, false
	}
	id, ok := ctx.Value(contextKey{}).(Identity)
	return id, ok
}

// Authenticate verifies the credential that a transport other than HTTP read, such as a gRPC metadata value, with
// the credential rules of Middleware and Verify, and gives a context that holds the verified Identity
// (ST-SUP-RP13-LC20). The credential is "Bearer <token>", or the bare token when the settings opt the header in. For a
// token that Verify refuses it writes the line of Middleware (RefusedEvent), under the same limit: the answer of the
// transport does not tell the reason (ST-SUP-RP13-LC24).
func (v *Verifier) Authenticate(ctx context.Context, credential string) (context.Context, error) {
	return v.GatedAuthenticate(ctx, credential, nil)
}

// GatedAuthenticate is Authenticate with a step between the checks of the token and the read of the account of its
// sign-in, such as a limit that must refuse a caller with no read (ST-SUP-RP14-LC25). gate gets the verified identity
// with no account, and gives the context to go on with, or an error, which GatedAuthenticate gives as it is. A nil gate
// is no step.
func (v *Verifier) GatedAuthenticate(ctx context.Context, credential string, gate func(context.Context, Identity) (context.Context, error)) (context.Context, error) {
	if !v.ready() {
		return nil, errNotReady
	}
	if ctx == nil {
		return nil, errContext
	}
	raw, challenge := v.token(credential)
	if challenge != "" {
		return nil, errCredential
	}
	id, err := v.Verify(ctx, raw)
	if err != nil {
		v.logRefusal(ctx, err)
		return nil, err
	}
	if gate != nil {
		if ctx, err = gate(ctx, id); err != nil {
			return nil, err
		}
	}
	if id, err = v.withAccount(ctx, id); err != nil {
		return nil, err
	}
	return context.WithValue(ctx, contextKey{}, id), nil
}

// withAccount gives id with the account of its sign-in. Each error wraps ErrAccounts and its cause.
func (v *Verifier) withAccount(ctx context.Context, id Identity) (Identity, error) {
	if v.accounts == nil {
		return id, nil
	}
	of, err := v.accounts.With(ctx, id)
	if err != nil {
		if ok, held := v.unread.allow(reasonAccounts, v.now()); ok && ctx.Err() == nil {
			slog.WarnContext(ctx, "authn: the account of a sign-in could not be read", otel.SlogEventKey, AccountsEvent,
				"unavailable", unavailable.Is(err), "held_back", held)
		}
		return Identity{}, fmt.Errorf("%w: %w", ErrAccounts, err)
	}
	return of, nil
}

// Middleware verifies the one credential of the configured header and serves the request with the verified Identity
// in its context, which has the account of its sign-in. It answers a request whose account the database cannot give now
// with 503 and Retry-After, and so a token whose provider has no keys now (ErrKeysAway), and never with 401
// (ST-SUP-RP33-LC03, ST-SUP-RP13-LC10). It answers every other request with 401, Cache-Control no-store, a WWW-Authenticate header and the
// problem document of ST-SUP-RP13-LC17, which holds no token (ST-SUP-RP13-LC14). A nil or zero Verifier denies
// every request.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return v.GatedMiddleware(nil, next)
}

// GatedMiddleware is Middleware with the step of GatedAuthenticate. gate gives the request to go on with, or nil when it
// has answered.
func (v *Verifier) GatedMiddleware(gate func(http.ResponseWriter, *http.Request, Identity) *http.Request, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !v.ready() || next == nil {
			v.deny(w, r, challengeNone)
			return
		}
		values := r.Header.Values(v.header)
		if len(values) == 0 {
			v.deny(w, r, challengeNone)
			return
		}
		if len(values) != 1 {
			v.deny(w, r, challengeRequest)
			return
		}
		raw, challenge := v.token(values[0])
		if challenge != "" {
			v.deny(w, r, challenge)
			return
		}
		id, err := v.Verify(r.Context(), raw)
		if err != nil {
			v.logRefusal(r.Context(), err)
		}
		if err == errDeclaredKeyID {
			// The one refusal that the 401 names: a token of the key whose kid is not the declared key ID
			// (ST-SUP-RP13-LC19).
			v.denyWith(w, r, challengeKeyID, detailKeyID)
			return
		}
		if errors.Is(err, ErrKeysAway) {
			v.away(w, r, true)
			return
		}
		if err != nil {
			v.deny(w, r, challengeToken)
			return
		}
		if gate != nil {
			if r = gate(w, r, id); r == nil {
				return
			}
		}
		if id, err = v.withAccount(r.Context(), id); err != nil {
			v.away(w, r, unavailable.Is(err))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, id)))
	})
}

// The WWW-Authenticate challenges of RFC 6750: no Bearer credential, a malformed request, a refused token.
const (
	challengeNone    = `Bearer`
	challengeRequest = `Bearer error="invalid_request"`
	challengeToken   = `Bearer error="invalid_token"`
	// challengeKeyID and detailKeyID name the cause of a refused key ID, a fixed text that holds no key ID
	// (ST-SUP-RP13-LC19, LC12).
	challengeKeyID = `Bearer error="invalid_token", error_description="the key ID of the token is not the declared key ID"`
	detailKeyID    = "The key ID (kid) of the token is not the key ID that the service declares."
)

// RefusedEvent is the event name of the line of a token that Middleware or Authenticate refused. docs/operations.md
// describes it.
const RefusedEvent = "authn.token.refused"

// AccountsEvent is the event name of the line of a good token whose account could not be read, at most one in each
// RefusedLogEvery. docs/operations.md describes it.
const AccountsEvent = "authn.account.unreadable"

// reasonAccounts is the one key of the lines of AccountsEvent.
const reasonAccounts = refusal("account")

// RefusedLogEvery is the shortest time between two lines of RefusedEvent of one reason. A caller with no valid token
// can cause such a line, so it is longer than the 10 s of the lines that only a service can cause: a flood of bad
// tokens writes at most one line for each fixed reason in each minute.
const RefusedLogEvery = time.Minute

// reasonUnknown is the reason of an error that is no refusal of this package. Verify gives none.
const reasonUnknown = refusal("unknown")

// refusalLog holds back the lines of one reason and counts them. Its keys are the fixed reasons of this package, so
// no token makes it grow. The zero value is ready.
type refusalLog struct {
	mu      sync.Mutex
	reasons map[refusal]refusalLines
}

// refusalLines are the time of the last line of one reason, and the refusals since then that wrote no line.
type refusalLines struct {
	last time.Time
	held int
}

// allow reports whether a line of the reason may be written at now, and the count of the refusals of that reason that
// wrote no line since the last one.
func (l *refusalLog) allow(reason refusal, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines, seen := l.reasons[reason]
	if seen && now.Sub(lines.last) < RefusedLogEvery {
		lines.held++
		l.reasons[reason] = lines
		return false, 0
	}
	if l.reasons == nil {
		l.reasons = map[refusal]refusalLines{}
	}
	l.reasons[reason] = refusalLines{last: now}
	return true, lines.held
}

// logRefusal writes one warn line with the fixed reason of the refusal, so an operator can see why a token gets 401, or
// UNAUTHENTICATED on gRPC, which the answer does not tell (ST-SUP-RP13-LC17, LC19). The line holds the reason and a
// count, and no token, claim, key ID or other value of the request (ST-SUP-RP13-LC24, LC12).
func (v *Verifier) logRefusal(ctx context.Context, err error) {
	reason, ok := err.(refusal)
	if !ok {
		reason = reasonUnknown
	}
	if ok, held := v.refused.allow(reason, v.now()); ok {
		slog.WarnContext(ctx, "authn: a token was refused", otel.SlogEventKey, RefusedEvent, "reason", string(reason), "held_back", held)
	}
}

// token gives the token of one credential value: "Bearer <token>", or a bare token when the header is opted in. For
// no value or another scheme it gives the plain challenge, and for a value that is not exactly one credential the
// invalid_request challenge.
func (v *Verifier) token(value string) (string, string) {
	if value == "" {
		return "", challengeNone
	}
	if len(value) > MaxTokenBytes+len("Bearer ") {
		return "", challengeRequest
	}
	credential := value
	if scheme, rest, found := strings.Cut(value, " "); found {
		if !strings.EqualFold(scheme, "Bearer") {
			return "", challengeNone
		}
		credential = rest
	} else if !v.bare {
		if strings.EqualFold(value, "Bearer") {
			return "", challengeRequest
		}
		return "", challengeNone
	}
	if credential == "" || !tokenText(credential) {
		return "", challengeRequest
	}
	return credential, ""
}

// ProblemTypeOf gives the type of a problem response of a service whose declared error type base is base, the
// one form of every problem of the service (ST-SUP-RC32-OC19, ST-SUP-RC33-OC12, ST-SUP-RC27-OC17; ST-SUP-Q171 (a)):
// base and a path fixed for each code, the code in lower case with each '.' and '_' as '-', such as
// tenant-not-provisioned for tenant.not_provisioned; for a problem with no code, the name of its status as the CRUD
// problems use it, such as not-found, or status-<n> for another status. A 503 has the one type service-unavailable
// whatever its code, unavailable or undecided, as the CRUD problems give it, so a client reads one type for each
// answer that it may try again; the code tells the cause (walkthrough 26, U-503). With no base it is about:blank.
func ProblemTypeOf(base string, status int, code string) string {
	if base == "" {
		return "about:blank"
	}
	if code != "" && status != http.StatusServiceUnavailable {
		return base + strings.NewReplacer(".", "-", "_", "-").Replace(strings.ToLower(code))
	}
	if name, ok := statusNames[status]; ok {
		return base + name
	}
	return base + "status-" + strconv.Itoa(status)
}

// statusNames are the paths of the problems with no code, by status, as the CRUD problems name them.
var statusNames = map[int]string{
	http.StatusBadRequest:            "bad-request",
	http.StatusUnauthorized:          "unauthorized",
	http.StatusForbidden:             "forbidden",
	http.StatusNotFound:              "not-found",
	http.StatusMethodNotAllowed:      "method-not-allowed",
	http.StatusConflict:              "conflict",
	http.StatusPreconditionFailed:    "precondition-failed",
	http.StatusPreconditionRequired:  "precondition-required",
	http.StatusUnprocessableEntity:   "unprocessable-content",
	http.StatusRequestEntityTooLarge: "content-too-large",
	http.StatusInternalServerError:   "internal",
	http.StatusServiceUnavailable:    "service-unavailable",
}

// problem is the problem document of a refusal (ST-SUP-RC20-OC01, OC03, OC04).
type problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail"`
	Code      string `json:"code"`
	Instance  string `json:"instance"`
	Timestamp string `json:"timestamp"`
}

// deny writes the 401 answer with the challenge and the problem document of the settings. The document holds the
// request path and the time, and no token, claim or key data.
func (v *Verifier) deny(w http.ResponseWriter, r *http.Request, challenge string) {
	v.denyWith(w, r, challenge, "The request is not authenticated.")
}

// denyWith writes the 401 answer of deny with a fixed detail.
func (v *Verifier) denyWith(w http.ResponseWriter, r *http.Request, challenge, detail string) {
	body := problem{Type: "about:blank", Title: "Unauthorized", Status: http.StatusUnauthorized,
		Detail: detail, Code: "AUT-001", Instance: apiversion.Path(r),
		Timestamp: time.Now().UTC().Format(time.RFC3339)}
	if v != nil && v.code != "" {
		body.Type, body.Code = v.problem, v.code
	}
	// The fixed code of the problem goes to the access line of the request: the 401 comes before the router, so the
	// line has no route, and the code tells an operator why. It is the code of the settings, never a token, a claim or
	// a key (erp-demo production run, ST-SUP-Q210).
	otel.SetErrorCode(r.Context(), body.Code)
	writeUnauthorized(w, challenge, body)
}

// writeUnauthorized writes a 401 answer with the challenge and the problem document.
func writeUnauthorized(w http.ResponseWriter, challenge string, body problem) {
	data, err := json.Marshal(body)
	if err != nil {
		data = []byte(`{"type":"about:blank","title":"Unauthorized","status":401}`)
	}
	header := w.Header()
	header.Set("WWW-Authenticate", challenge)
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/problem+json")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write(append(data, '\n'))
}

// away writes the answer to a token that the service cannot decide on now, because the keys of its provider are away or
// the account of its sign-in could not be read: 503 with Retry-After and the code unavailable when a later try can pass,
// and else 500 with the code internal. It holds no value of the request.
func (v *Verifier) away(w http.ResponseWriter, r *http.Request, again bool) {
	body := problem{Status: http.StatusInternalServerError, Code: "internal", Detail: "The request failed.",
		Instance: apiversion.Path(r), Timestamp: time.Now().UTC().Format(time.RFC3339)}
	header := w.Header()
	if again {
		body.Status, body.Code, body.Detail = http.StatusServiceUnavailable, "unavailable", "The service cannot serve the request now."
		header.Set("Retry-After", strconv.Itoa(1+rand.IntN(3)))
	}
	body.Type, body.Title = ProblemTypeOf(v.base, body.Status, body.Code), http.StatusText(body.Status)
	otel.SetErrorCode(r.Context(), body.Code)
	data, err := json.Marshal(body)
	if err != nil {
		data = []byte(`{"type":"about:blank"}`)
	}
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/problem+json")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(body.Status)
	_, _ = w.Write(append(data, '\n'))
}
