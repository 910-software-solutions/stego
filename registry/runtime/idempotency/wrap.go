package idempotency

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// The header names and the problem types of the Idempotency-Key header draft. The problem types are slugs: the
// service joins each to its declared problem base and writes the problem body in its own form.
const (
	// KeyHeader is the request header that carries the inbound key as a structured string (RFC 9651).
	KeyHeader = "Idempotency-Key"
	// ReplayedHeader is the response header that marks a replay of a stored response.
	ReplayedHeader = "Idempotent-Replayed"
	// KeptHeader is the response header that the service puts, with the value KeptValue, on each answer to a request
	// whose key it keeps: a success, a stored answer given again, a problem and a 5xx answer. A client of another
	// release than the service thus knows from the answer that a second request with the same key is safe
	// (ST-SUP-RC30-OC08, ST-SUP-RC32-OC27).
	KeptHeader = "Idempotency-Kept"
	// KeptValue is the value of KeptHeader.
	KeptValue = "1"
	// ProblemMissing is the problem type of a 400 for an absent key.
	ProblemMissing = "idempotency-key-missing"
	// ProblemInvalid is the problem type of a 400 for a key header that is not one structured string of 1 to 255
	// characters, so that a client tells it apart from an absent key (ST-SUP-RC30-OC02, decision ST-SUP-Q202 (a)).
	ProblemInvalid = "idempotency-key-invalid"
	// ProblemInProgress is the problem type of a 409 for a duplicate of a request that is not complete.
	ProblemInProgress = "idempotency-key-in-progress"
	// ProblemReused is the problem type of a 422 for a used key with another fingerprint.
	ProblemReused = "idempotency-key-reused"
	// MaxKeyLength is the longest key in characters that the key table keeps (ST-SUP-RP07-LC01).
	MaxKeyLength = 255
	// ConflictCode is the fixed code of the 409 that the command runtime answers after its last conflict
	// (ST-SUP-RC32-OC10). Wrap stores no response with this code.
	ConflictCode = "conflict"
)

// The errors of KeyFrom. Each one is a 400 with the problem type that Problem gives.
var (
	// ErrKeyMissing is the error for a request with no Idempotency-Key to an operation that requires the key.
	ErrKeyMissing = errors.New("idempotency: the request has no Idempotency-Key header")
	// ErrKeyMalformed is the error for an Idempotency-Key header that is not one structured string of 1 to 255
	// characters.
	ErrKeyMalformed = errors.New("idempotency: the Idempotency-Key header is not a structured string of 1 to 255 characters")
)

// Tx is the part of the store's open write transaction that Wrap uses. SQLTx adapts a *sql.Tx to it; a caller that
// must run something before each statement, such as SET LOCAL lock_timeout (ST-SUP-RP10-LC28), wraps it. Rollback
// is in the interface so that only a transaction satisfies it, never a pool or a connection. Wrap does not call
// Rollback: the caller ends the transaction as Result.Commit says.
//
// The caller opens the transaction with the tenant set, at the isolation level READ COMMITTED, and sets lock_timeout
// in it before it calls Wrap (ST-SUP-RP10-LC28). Wrap expects READ COMMITTED: its SELECT ... FOR UPDATE NOWAIT must
// see a key row that another transaction committed after this one began.
type Tx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) Row
	Rollback() error
}

// Row is the result of Tx.QueryRowContext. *sql.Row satisfies it.
type Row interface {
	Scan(dest ...any) error
}

// SQLTx adapts a database/sql transaction to Tx.
func SQLTx(tx *sql.Tx) Tx { return sqlTx{tx} }

type sqlTx struct{ tx *sql.Tx }

func (t sqlTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(ctx, query, args...)
}

func (t sqlTx) QueryRowContext(ctx context.Context, query string, args ...any) Row {
	return t.tx.QueryRowContext(ctx, query, args...)
}

func (t sqlTx) Rollback() error { return t.tx.Rollback() }

// Request is what Wrap knows of one inbound request: the scope of the key, the key, and the request's
// Fingerprint.
type Request struct {
	Tenant      string
	Principal   string
	Key         string
	Fingerprint string
	// Matches, when it is not nil, tells whether a stored fingerprint is the fingerprint of this request, such as a
	// keyed fingerprint of an earlier key of a key ring (ST-SUP-RP16-LC05); nil compares the two texts.
	Matches func(stored string) bool
	// Sealer, when it is not nil, seals the headers and the body of a completed answer, and the stored fingerprint
	// gets SealedPrefix (ST-SUP-RP07-LC13); nil keeps them in clear.
	Sealer Sealer
	// Retention is how long a completed key is kept; zero is DefaultRetention.
	Retention time.Duration
	// Clock gives the current time; nil is time.Now.
	Clock func() time.Time
	// Schema is the schema of the key table, a lower-case SQL name that needs no quotes; empty is KeySchema. Each
	// statement names the table with it, so no table of the same name earlier on the search path stands in for it.
	Schema string
	// Erased, when it is not nil, is asked after the handler: when it gives true, Wrap stores the answer that it gives in
	// place of the handler's, since the handler deleted a row that its answer can hold (ST-SUP-RP07-LC14). The caller
	// still gets the handler's answer, once.
	Erased func() (Response, bool)
}

// Response is a response that a handler gives and that Wrap stores and replays.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	// Code is the fixed error code of a problem response, such as ConflictCode, or empty.
	Code string
}

// Result is the outcome of Wrap.
type Result struct {
	// Response is the response to send. When Problem is not empty, only its Status is set, and the caller writes
	// the problem body of that type in the service's own form.
	Response Response
	// Problem is ProblemInProgress or ProblemReused when Wrap answered without the handler, or empty.
	Problem string
	// Replayed is true when Response is a stored response; its header then holds Idempotent-Replayed: true.
	Replayed bool
	// Commit is true only when the handler ran and Wrap stored its response: the caller then commits the
	// transaction. Otherwise the caller rolls it back, so the key row and every write of the handler go.
	Commit bool
}

// Handler runs the guarded write in the transaction that the caller gave Wrap, and gives its response. An error
// from it comes back from Wrap as it is, and the caller rolls back.
type Handler func(ctx context.Context) (Response, error)

// StatementError is the error of a statement of Wrap itself that is not a lock failure or a cancel. It is an
// internal error, and never a conflict: it keeps the database error in Err but does not unwrap to it, so the
// command runtime does not see its SQLSTATE and does not run the request again (ST-SUP-RP10-LC25).
type StatementError struct {
	Step string
	Err  error
}

func (e *StatementError) Error() string {
	return fmt.Sprintf("idempotency: the %s statement failed: %v", e.Step, e.Err)
}

// The statements of Wrap, each with {schema} for the schema of the key table.
const (
	lockSQL   = `SELECT pg_try_advisory_xact_lock($1::bigint # '{schema}.idempotency_keys'::pg_catalog.regclass::oid::bigint)`
	insertSQL = `INSERT INTO {schema}.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
VALUES ($1, $2, $3, $4, 'in_progress', $5, $6)
ON CONFLICT DO NOTHING
RETURNING key`
	selectSQL = `SELECT fingerprint, status, response_code, response_headers, response_body
FROM {schema}.idempotency_keys
WHERE tenant_id = $1 AND principal_id = $2 AND key = $3
FOR UPDATE NOWAIT`
	heldSQL     = `SELECT EXISTS (SELECT 1 FROM {schema}.idempotency_keys WHERE tenant_id = $1 AND principal_id = $2 AND key = $3)`
	completeSQL = `UPDATE {schema}.idempotency_keys
SET status = 'completed', response_code = $4, response_headers = $5, response_body = $6, expires_at = $7
WHERE tenant_id = $1 AND principal_id = $2 AND key = $3 AND status = 'in_progress'`
)

// Wrap runs handler once for the key of req, inside the caller's write transaction tx (ST-SUP-RP07-LC02,
// ST-SUP-RP07-LC03, ST-SUP-RP07-LC04).
//
// Before the handler runs, Wrap takes a transaction-scoped advisory lock on the key with no wait, and inserts the
// key row with status in_progress with INSERT ... ON CONFLICT DO NOTHING RETURNING. When the handler's response is
// not transient, Wrap writes status completed, the response and expires_at in the same transaction. A transient
// response (5xx, 429, or 409 with the code conflict) is not stored, and Commit is false, so the key row goes with
// the rollback.
//
// When the insert returns nothing, Wrap reads the row with SELECT ... FOR UPDATE NOWAIT and does not run the
// handler: a duplicate that holds the lock, a row that cannot be locked or a row in progress gets 409
// ProblemInProgress, another fingerprint gets 422 ProblemReused, and otherwise the stored response is replayed byte
// for byte with Idempotent-Replayed: true. An answer that a delete closed is replayed as the 410 problem that it
// holds, also without the handler (ST-SUP-RP07-LC14). A lock timeout (SQLSTATE 55P03) or a cancel during a statement of Wrap
// is also 409 ProblemInProgress, and any other database error of Wrap is a *StatementError.
func Wrap(ctx context.Context, tx Tx, req Request, handler Handler) (Result, error) {
	if err := req.check(); err != nil {
		return Result{}, err
	}
	clock := req.Clock
	if clock == nil {
		clock = time.Now
	}
	retention := req.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}

	var locked bool
	if err := tx.QueryRowContext(ctx, req.statement(lockSQL), req.lockID()).Scan(&locked); err != nil {
		return failure(ctx, "lock", err)
	}
	if !locked {
		return inProgress(), nil
	}

	start := clock()
	var inserted string
	err := tx.QueryRowContext(ctx, req.statement(insertSQL), req.Tenant, req.Principal, req.Key, req.storedFingerprint(), start,
		start.Add(retention)).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return existing(ctx, tx, req)
	}
	if err != nil {
		return failure(ctx, "insert", err)
	}

	resp, err := handler(ctx)
	if err != nil {
		return Result{}, err
	}
	if transient(resp) {
		return Result{Response: resp}, nil
	}
	kept := resp
	if req.Erased != nil {
		if closed, ok := req.Erased(); ok {
			kept = closed
		}
	}
	body := kept.Body
	if body == nil {
		body = []byte{}
	}
	header, stored, err := req.sealAnswer(encodeHeader(kept.Header), body)
	if err != nil {
		return Result{}, &StatementError{Step: "complete", Err: err}
	}
	done := clock()
	res, err := tx.ExecContext(ctx, req.statement(completeSQL), req.Tenant, req.Principal, req.Key, kept.Status,
		header, stored, done.Add(retention))
	if err != nil {
		return failure(ctx, "complete", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return Result{}, &StatementError{Step: "complete", Err: fmt.Errorf("%d rows changed, not 1 (%v)", n, err)}
	}
	return Result{Response: resp, Commit: true}, nil
}

// Replay answers a request again from its key row, with no handler and no new key row, inside the caller's
// transaction tx: it takes the key's transaction-scoped advisory lock with no wait and reads the row as Wrap reads a
// key that exists. It gives found false when the table holds no row of the key. Otherwise the result is the stored
// response, byte for byte with Idempotent-Replayed: true, for a completed row of the same fingerprint; 422
// ProblemReused for another fingerprint; and 409 ProblemInProgress for a row in progress, a row or a lock that it
// cannot take. A change that finds its work done already, such as a Provision whose tenant the tenant list holds,
// calls it, so a client that sends its request again gets the answer of the first (ST-SUP-RP07-LC03).
func Replay(ctx context.Context, tx Tx, req Request) (result Result, found bool, err error) {
	if err := req.check(); err != nil {
		return Result{}, false, err
	}
	var locked bool
	if err := tx.QueryRowContext(ctx, req.statement(lockSQL), req.lockID()).Scan(&locked); err != nil {
		result, err := failure(ctx, "lock", err)
		return result, err == nil, err
	}
	if !locked {
		return inProgress(), true, nil
	}
	var held bool
	if err := tx.QueryRowContext(ctx, req.statement(heldSQL), req.Tenant, req.Principal, req.Key).Scan(&held); err != nil {
		result, err := failure(ctx, "select", err)
		return result, err == nil, err
	}
	if !held {
		return Result{}, false, nil
	}
	result, err = existing(ctx, tx, req)
	return result, err == nil, err
}

// existing answers a request whose key row exists already.
func existing(ctx context.Context, tx Tx, req Request) (Result, error) {
	var (
		fingerprint, status string
		code                sql.NullInt64
		header              []byte
		body                []byte
	)
	err := tx.QueryRowContext(ctx, req.statement(selectSQL), req.Tenant, req.Principal, req.Key).
		Scan(&fingerprint, &status, &code, &header, &body)
	if errors.Is(err, sql.ErrNoRows) {
		// The row went after the insert saw it, as when Purge removed it: the client can send the request again.
		return inProgress(), nil
	}
	if err != nil {
		return failure(ctx, "select", err)
	}
	if status != "completed" {
		return inProgress(), nil
	}
	if !req.sameFingerprint(fingerprint) {
		return Result{Response: Response{Status: http.StatusUnprocessableEntity}, Problem: ProblemReused}, nil
	}
	if header, body, err = req.openAnswer(header, body); err != nil {
		// A sealed answer that does not open, such as of a key that the ring no longer holds, cannot be replayed: the
		// client sends the request again with a new key (security review of PR #443, L3). The operator sees a key
		// removed too early or a changed row; the log holds no key, principal or value (re-review N3).
		slog.WarnContext(otel.Security(ctx), "idempotency: a stored answer does not open; the request is answered as a reused key", otel.SlogEventKey, "idempotency.answer.unopened", "step", "select")
		return Result{Response: Response{Status: http.StatusUnprocessableEntity}, Problem: ProblemReused}, nil
	}
	h, err := decodeHeader(header)
	if err != nil {
		return Result{}, &StatementError{Step: "select", Err: err}
	}
	if body == nil {
		body = []byte{}
	}
	h.Set(ReplayedHeader, "true")
	return Result{Response: Response{Status: int(code.Int64), Header: h, Body: body}, Replayed: true}, nil
}

// failure maps an error of a statement of Wrap: a lock failure or a cancel is 409 ProblemInProgress, and anything
// else is a *StatementError.
func failure(ctx context.Context, step string, err error) (Result, error) {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		sqlState(err) == "55P03" {
		return inProgress(), nil
	}
	return Result{}, &StatementError{Step: step, Err: err}
}

func inProgress() Result {
	return Result{Response: Response{Status: http.StatusConflict}, Problem: ProblemInProgress}
}

// transient reports a response that Wrap must not store (ST-SUP-RP07-LC04).
func transient(resp Response) bool {
	return resp.Status >= 500 || resp.Status == http.StatusTooManyRequests ||
		(resp.Status == http.StatusConflict && resp.Code == ConflictCode)
}

// sqlState returns the SQLSTATE of a database error, as the PostgreSQL drivers give it, or empty.
func sqlState(err error) string {
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		return coded.SQLState()
	}
	return ""
}

// sameFingerprint tells whether a stored fingerprint is the fingerprint of the request.
func (req Request) sameFingerprint(stored string) bool {
	stored, ok := req.unsealed(stored)
	if !ok {
		return false
	}
	if req.Matches != nil {
		return req.Matches(stored)
	}
	return stored == req.Fingerprint
}

func (req Request) check() error {
	switch {
	case req.Tenant == "":
		return errors.New("idempotency: the request has no tenant")
	case req.Principal == "":
		return errors.New("idempotency: the request has no principal")
	case req.Key == "" || len(req.Key) > MaxKeyLength:
		return ErrKeyMalformed
	case req.Fingerprint == "":
		return errors.New("idempotency: the request has no fingerprint")
	case req.Schema != "" && !rolePattern.MatchString(req.Schema):
		return errors.New("idempotency: the schema of the key table is not a lower-case SQL name")
	}
	return nil
}

// statement gives one statement of Wrap with the schema of the key table.
func (req Request) statement(text string) string { return withSchema(text, req.Schema) }

// withSchema puts schema, or KeySchema when it is empty, in place of {schema} in text.
func withSchema(text, schema string) string {
	if schema == "" {
		schema = KeySchema
	}
	return strings.ReplaceAll(text, "{schema}", schema)
}

// lockID is the advisory lock key of the request's key scope: the first 8 bytes of a SHA-256 over a fixed name and
// the tenant, the principal and the key, each prefixed by its length. lockSQL mixes in the OID of the key table of
// the schema, so two schemas or services in one database never share a lock.
func (req Request) lockID() int64 {
	sum, err := sumParts([]byte("github.com/910-software-solutions/stego/registry/runtime/idempotency"), []byte(req.Tenant), []byte(req.Principal),
		[]byte(req.Key))
	if err != nil {
		panic(err) // check keeps every part short.
	}
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

// KeyFrom reads the inbound key from the request header (ST-SUP-RP07-LC04). The header must be one RFC 9651
// structured string, such as "abc" with its quotes, of 1 to 255 characters, with no parameters. With no header,
// KeyFrom returns ErrKeyMissing when required is true and an empty key otherwise; a header that is not such a string
// is ErrKeyMalformed. The service answers either error with 400 and the problem type that Problem gives.
func KeyFrom(header http.Header, required bool) (string, error) {
	values := header.Values(KeyHeader)
	if len(values) == 0 {
		if required {
			return "", ErrKeyMissing
		}
		return "", nil
	}
	if len(values) > 1 {
		return "", ErrKeyMalformed
	}
	key, ok := parseString(strings.Trim(values[0], " \t"))
	if !ok || key == "" || len(key) > MaxKeyLength {
		return "", ErrKeyMalformed
	}
	return key, nil
}

// parseString parses an RFC 9651 sf-string that fills all of s.
func parseString(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' {
		return "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			i++
			if i >= len(s) || (s[i] != '"' && s[i] != '\\') {
				return "", false
			}
			b.WriteByte(s[i])
		case c == '"':
			if i != len(s)-1 {
				return "", false
			}
			return b.String(), true
		case c < 0x20 || c > 0x7e:
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return "", false
}

// encodeHeader writes h losslessly as bytes: the count of names, and for each name in sorted order the name and the
// count of its values, then each value. Each count and each string has a 4-byte big-endian length prefix, so any
// byte, obs-text and NUL included, comes back as it was.
func encodeHeader(h http.Header) []byte {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	var out bytes.Buffer
	putUint32(&out, len(names))
	for _, name := range names {
		putString(&out, name)
		putUint32(&out, len(h[name]))
		for _, v := range h[name] {
			putString(&out, v)
		}
	}
	return out.Bytes()
}

func putUint32(out *bytes.Buffer, n int) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	out.Write(b[:])
}

func putString(out *bytes.Buffer, s string) {
	putUint32(out, len(s))
	out.WriteString(s)
}

// decodeHeader reads the bytes that encodeHeader writes. No bytes is no header.
func decodeHeader(data []byte) (http.Header, error) {
	h := http.Header{}
	if len(data) == 0 {
		return h, nil
	}
	r := headerReader{data: data}
	names := r.uint32()
	for i := uint32(0); i < names && r.err == nil; i++ {
		name := r.string()
		count := r.uint32()
		if r.err == nil && uint64(count)*4 > uint64(len(r.data)) {
			r.err = errors.New("a value count is longer than the data")
		}
		values := make([]string, 0, count)
		for j := uint32(0); j < count && r.err == nil; j++ {
			values = append(values, r.string())
		}
		h[name] = values
	}
	if r.err == nil && len(r.data) != 0 {
		r.err = errors.New("bytes are left after the last header")
	}
	if r.err != nil {
		return nil, fmt.Errorf("the stored headers are not valid: %w", r.err)
	}
	return h, nil
}

type headerReader struct {
	data []byte
	err  error
}

func (r *headerReader) uint32() uint32 {
	if r.err != nil {
		return 0
	}
	if len(r.data) < 4 {
		r.err = errors.New("the data ends inside a length")
		return 0
	}
	n := binary.BigEndian.Uint32(r.data)
	r.data = r.data[4:]
	return n
}

func (r *headerReader) string() string {
	n := r.uint32()
	if r.err != nil {
		return ""
	}
	if uint64(n) > uint64(len(r.data)) {
		r.err = errors.New("the data ends inside a string")
		return ""
	}
	s := string(r.data[:n])
	r.data = r.data[n:]
	return s
}

// Problem gives the problem type slug of a 400 for an error of KeyFrom: ProblemInvalid for ErrKeyMalformed, and
// ProblemMissing for ErrKeyMissing and each other error (ST-SUP-RP07-LC04, decision ST-SUP-Q202 (a)).
func Problem(err error) string {
	if errors.Is(err, ErrKeyMalformed) {
		return ProblemInvalid
	}
	return ProblemMissing
}
