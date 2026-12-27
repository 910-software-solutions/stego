package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// ReprDigestHeader is the header of RFC 9530 with the hash of the bytes of a file.
const ReprDigestHeader = "Repr-Digest"

// abandonTime bounds the removal of an upload that did not become a file.
const abandonTime = 5 * time.Second

// UploadReruns is how often the generated upload command runs again after a conflict, such as of two uploads to one row
// in two pods.
const UploadReruns = 5

// fileRefusals are the refusals of an upload that is not complete.
var (
	errFileBusy = &FileError{Status: http.StatusServiceUnavailable, Code: CodeFileBusy,
		Reason: "too many files are on their way now; try again after Retry-After"}
	errFileLength = &FileError{Status: http.StatusLengthRequired, Code: CodeFileLength,
		Reason: "the request states no Content-Length"}
	errFileCut = &FileError{Status: http.StatusBadRequest, Code: CodeFileCut,
		Reason: "the request ended before the last byte of the file, or took longer than a transfer of its size may take"}
	errFilePart = &FileError{Status: http.StatusBadRequest, Code: CodeFileCut,
		Reason: "the request states a part or a coding of a file; send the whole file, as its bytes are"}
	errFileDigest = &FileError{Status: http.StatusBadRequest, Code: CodeFileDigest,
		Reason: "the bytes of the file do not have the hash of " + ReprDigestHeader}
)

// UploadSpec is what varies with the declaration of the upload route of one file field.
type UploadSpec[T any] struct {
	// Command is the checked declaration of the upload: it writes Entity, and its permission on the row is the
	// permission upload.
	Command *Command[struct{}]
	Entity  *Entity[T]
	// Field is the name of the file field, and SubjectType the subject type that a verified identity maps to.
	Field, SubjectType string
	// ID gives the ID of the row that the path names.
	ID func(r *http.Request) string
	// Check refuses, with ErrNotFound, a decided row that is not one of the collection that the path names, or is nil
	// for a path that names no more than the row (ST-SUP-RC20-OC24).
	Check func(ctx context.Context, r *http.Request, h *Handle[struct{}], value T) error
}

// upload is one upload route.
type upload[T any] struct {
	rt    *Runtime
	spec  UploadSpec[T]
	field FileField[T]
}

// turns gives the uploads to one row in this pod, also to two of its fields, their turn, one at a time, for their last
// transaction. Each such transaction holds the row FOR SHARE from its decision on and then writes it, so two of them at
// one time would stop each other until the database ends one. The uploads in two pods can still meet: UploadReruns is
// for these.
type turns struct {
	mu   sync.Mutex
	rows map[string]*turn
}

type turn struct {
	free  chan struct{}
	users int
}

// take waits for the turn of row and gives the function that ends it, or nil when ctx ends first.
func (t *turns) take(ctx context.Context, row string) func() {
	t.mu.Lock()
	if t.rows == nil {
		t.rows = map[string]*turn{}
	}
	one := t.rows[row]
	if one == nil {
		one = &turn{free: make(chan struct{}, 1)}
		t.rows[row] = one
	}
	one.users++
	t.mu.Unlock()
	leave := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if one.users--; one.users == 0 {
			delete(t.rows, row)
		}
	}
	select {
	case one.free <- struct{}{}:
		return func() { <-one.free; leave() }
	case <-ctx.Done():
		leave()
		return nil
	}
}

// ServeUpload gives the handler of PUT <collection path>/{id}/<field> (ST-SUP-RC20-OC63). It proves the identity,
// refuses a request whose headers cannot pass (411, 413, 415), and waits for the caller's own pending writes. The first
// transaction decides the permission before a byte is read. Only then the transfer takes its place, or the answer is
// 503, so a caller with no permission takes no place from the others. A file of at most files.SmallBytes stays in
// memory. Each piece of a larger one is sealed and stored in a short transaction of its own, so a slow client holds no
// transaction and no pooled connection. The last transaction locks the row, decides again and makes the file visible. A file is written once: the same
// bytes again give 200 and other bytes 409. In a field that keeps its versions other bytes are the next version, and the
// request names in If-Match the version that it replaces, by its hash: 428 when it names none, and 412 when another one
// is there (ST-SUP-RC20-OC74). An upload that ends in an error leaves nothing; the cleaning removes what a stopped pod
// leaves.
func ServeUpload[T any](rt *Runtime, spec UploadSpec[T]) (http.Handler, error) {
	if rt == nil || rt.files == nil || spec.Command == nil || spec.Entity == nil || spec.ID == nil || spec.SubjectType == "" ||
		spec.Command.spec.Permission == "" || !spec.Command.writes[spec.Entity] {
		return nil, errors.New("command: an upload route needs the runtime with a key ring, the command with its permission, the entity that it writes, the subject type and the ID of the row")
	}
	i := slices.IndexFunc(spec.Entity.spec.Files, func(f FileField[T]) bool { return f.Name == spec.Field })
	if i < 0 {
		return nil, fmt.Errorf("command: %s has no file field %s", spec.Entity.spec.Name, spec.Field)
	}
	if spec.Command.spec.RetryOnConflict == 0 {
		// Of two uploads to one row at one time in two pods the database can stop one, which then finds what the other one wrote.
		return nil, fmt.Errorf("command: the upload of %s.%s needs a command that runs again after a conflict", spec.Entity.spec.Name, spec.Field)
	}
	u := &upload[T]{rt: rt, spec: spec, field: spec.Entity.spec.Files[i]}
	return http.HandlerFunc(u.serve), nil
}

func (u *upload[T]) serve(w http.ResponseWriter, r *http.Request) {
	rt := u.rt
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
		return
	}
	b, err := BindIdentity(r.Context(), u.spec.SubjectType)
	if err != nil {
		rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	digest, err := u.checkHeaders(r)
	if err != nil {
		rt.writeOutcome(w, OutcomeOf(err))
		return
	}
	for _, wait := range []func() error{
		func() error { return rt.AwaitRevocationOn(w, r, b.Tenant, b.Principal) },
		func() error { return rt.awaitOwnWritesOn(w, r, true, b.Tenant, b.Principal) },
	} {
		if err := wait(); err != nil {
			if httpStatus, code, ok := awaitAnswer(r.Context(), err); ok {
				rt.writeProblem(w, httpStatus, "", code)
			}
			return
		}
	}
	replaces := named(r.Header)
	req := Request{Tenant: b.Tenant, Principal: b.Principal, Resource: u.spec.ID(r), RequestID: NewID(),
		ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	there, err := u.decide(r.Context(), r, req)
	var result Result
	if err == nil {
		release := rt.transfers.Take(r.Context(), b.Tenant.ID(), b.Principal.Subject().String(), min(r.ContentLength, files.SmallBytes))
		if release == nil {
			refuseUnread(w)
			rt.writeOutcome(w, errFileBusy.outcome())
			return
		}
		defer release()
		ctx, cancel := context.WithDeadline(r.Context(), files.Extend(w, r.ContentLength))
		defer cancel()
		switch {
		case u.takes(replaces, there) != nil:
			result, err = u.compare(r, there, digest, u.takes(replaces, there))
		case r.ContentLength <= files.SmallBytes:
			result, err = u.small(ctx, r, req, digest, replaces)
		default:
			result, err = u.large(ctx, r, req, digest, replaces)
		}
	} else {
		refuseUnread(w)
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) && !unavailableNow(err) && !errors.Is(err, ErrInternal) && !errors.Is(err, ErrConflict) {
			// A row that is not there and one that the caller may not read or change give one answer.
			err = ErrDenied
		}
		o := OutcomeOf(err)
		_ = rt.RecordFailure(r.Context(), req, u.spec.Command.spec.Name, u.spec.Entity.auditType(), o)
		rt.writeOutcome(w, o)
		return
	}
	for name, values := range result.Response.Header {
		w.Header()[name] = values
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(result.Response.Body)))
	w.WriteHeader(result.Response.Status)
	_, _ = w.Write(result.Response.Body)
}

// refuseUnread makes the answer to a request whose body is not read end the connection. The server otherwise waits for
// the rest of a small body before it sends the answer, and a proxy before the service would wait with it.
func refuseUnread(w http.ResponseWriter) { w.Header().Set("Connection", "close") }

// checkHeaders refuses a request that cannot give a file of the field, before its first byte and with no statement, so
// its answer tells nothing of the row. It gives the hash that the client states, or nil.
func (u *upload[T]) checkHeaders(r *http.Request) ([]byte, error) {
	named := func(e *FileError) *FileError {
		c := *e
		c.Field = u.field.Name
		return &c
	}
	coding := r.Header.Get("Content-Encoding")
	switch {
	case r.ContentLength < 0, r.ContentLength == 0 && r.Header.Get("Content-Length") == "":
		return nil, named(errFileLength)
	case r.ContentLength > u.field.MaxBytes:
		return nil, fileTooLarge(u.field.Name, u.field.MaxBytes)
	case r.Header.Get("Content-Range") != "", coding != "" && !strings.EqualFold(coding, "identity"):
		return nil, named(errFilePart)
	case !files.Stated(u.field.MediaTypes, r.Header.Get("Content-Type")):
		return nil, fileType(u.field.Name)
	}
	digest, ok := reprDigest(r.Header)
	if !ok {
		return nil, named(errFileDigest)
	}
	return digest, nil
}

// reprDigest gives the sha-256 value of Repr-Digest, or nil when the request states none; ok is false for one that is
// not a SHA-256. Another algorithm says nothing here (RFC 9530, section 2).
func reprDigest(header http.Header) (sum []byte, ok bool) {
	for _, value := range header.Values(ReprDigestHeader) {
		for _, member := range strings.Split(value, ",") {
			name, text, _ := strings.Cut(strings.TrimSpace(member), "=")
			if name != "sha-256" {
				continue
			}
			inner, fits := strings.CutPrefix(text, ":")
			inner, end := strings.CutSuffix(inner, ":")
			got, err := base64.StdEncoding.DecodeString(inner)
			if !fits || !end || err != nil || len(got) != sha256.Size || sum != nil && !bytes.Equal(sum, got) {
				return nil, false
			}
			sum = got
		}
	}
	return sum, true
}

// fits tells whether the file has the hash that the client states, or the client states none.
func (u *upload[T]) fits(f files.File, digest []byte) error {
	if digest != nil && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest)), []byte(f.SHA256())) != 1 {
		c := *errFileDigest
		c.Field = u.field.Name
		return &c
	}
	return nil
}

// cut is the refusal of a body that did not come whole.
func (u *upload[T]) cut() error {
	c := *errFileCut
	c.Field = u.field.Name
	return &c
}

// decide decides the permission on the row, in a transaction of its own that ends before a byte of the file is read, and
// gives the file that the row has already.
func (u *upload[T]) decide(ctx context.Context, r *http.Request, req Request) (there files.File, err error) {
	_, err = u.run(ctx, req, func(ctx context.Context, h *Handle[struct{}], repo *Repository[T]) (idempotency.Response, error) {
		row, err := repo.Get(ctx, req.Resource)
		if err != nil {
			return idempotency.Response{}, err
		}
		if err := u.check(ctx, r, h, row.Value()); err != nil {
			return idempotency.Response{}, err
		}
		// An archived row takes no file, also not the same one again, and the client learns it before it sends a byte.
		if row.Marks().InArchive() {
			return idempotency.Response{}, fmt.Errorf("%w: %s", ErrArchived, u.spec.Entity.spec.Name)
		}
		there = u.field.Get(row.Value())
		return idempotency.Response{Status: http.StatusOK}, nil
	})
	return there, err
}

// small receives a file that stays in memory: one transaction decides again, stores and shows it.
func (u *upload[T]) small(ctx context.Context, r *http.Request, req Request, digest []byte, replaces version) (Result, error) {
	data, err := files.ReadPiece(r.Body, make([]byte, r.ContentLength), r.ContentLength)
	if err != nil {
		return Result{}, u.cut()
	}
	f, err := u.rt.files.Prepare(req.Tenant.ID(), r.Header.Get("Content-Type"), data)
	if err != nil {
		return Result{}, internalf("a file of %s does not seal", u.spec.Entity.spec.Name)
	}
	if err := u.fits(f, digest); err != nil {
		return Result{}, err
	}
	return u.show(ctx, r, req, f, replaces)
}

// check runs the check of the spec on the decided row.
func (u *upload[T]) check(ctx context.Context, r *http.Request, h *Handle[struct{}], value T) error {
	if u.spec.Check == nil {
		return nil
	}
	return u.spec.Check(ctx, r, h, value)
}

// large receives a file piece by piece.
func (u *upload[T]) large(ctx context.Context, r *http.Request, req Request, digest []byte, replaces version) (Result, error) {
	buffer := make([]byte, files.PieceBytes)
	size := r.ContentLength
	piece, err := files.ReadPiece(r.Body, buffer, size)
	if err != nil {
		return Result{}, u.cut()
	}
	mediaType, accepted := files.Accept(u.field.MediaTypes, r.Header.Get("Content-Type"), piece[:min(len(piece), files.SniffBytes)])
	if !accepted {
		return Result{}, fileType(u.field.Name)
	}
	var staged *files.Upload
	shown := false
	defer func() {
		if staged != nil && !shown {
			u.abandon(ctx, req.Tenant, staged)
		}
	}()
	// The write of the row gives the file the number of its version.
	at := files.Owner{EntityID: u.field.EntityID, Row: req.Resource, FieldID: u.field.ID, Version: 1}
	if err := u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) (err error) {
		if staged, err = u.rt.files.Stage(ctx, tx, req.Tenant.ID(), at, mediaType, size, u.rt.fileSpace()); err != nil {
			return err
		}
		return staged.Append(ctx, tx, piece)
	}); err != nil {
		return Result{}, u.stored(ctx, err)
	}
	for left := size - int64(len(piece)); left > 0; left -= int64(len(piece)) {
		if piece, err = files.ReadPiece(r.Body, buffer, left); err != nil {
			return Result{}, u.cut()
		}
		if err := u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) error { return staged.Append(ctx, tx, piece) }); err != nil {
			return Result{}, u.stored(ctx, err)
		}
	}
	f, err := staged.Done()
	if err != nil {
		return Result{}, u.stored(ctx, err)
	}
	if err := u.fits(f, digest); err != nil {
		return Result{}, err
	}
	result, err := u.show(ctx, r, req, f, replaces)
	shown = err == nil && result.Response.Status == http.StatusCreated
	return result, err
}

// version is the version that If-Match names, by the hash of its bytes: one strong entity tag, as an upload and a
// download give it. stated is true for a request with the header, and tag is empty for one that names no version.
type version struct {
	stated bool
	tag    string
}

func named(header http.Header) version {
	values := header.Values("If-Match")
	v := version{stated: len(values) > 0}
	if len(values) != 1 {
		return v
	}
	inner, fits := strings.CutPrefix(strings.TrimSpace(values[0]), `"`)
	if inner, end := strings.CutSuffix(inner, `"`); fits && end {
		v.tag = inner
	}
	return v
}

// takes gives nil when the row, whose file is there, takes other bytes from a request that names the version replaces, and
// the refusal of the other bytes otherwise.
func (u *upload[T]) takes(replaces version, there files.File) error {
	switch {
	case !u.field.Keep && there.IsZero():
		return nil
	case !u.field.Keep:
		return fileExists(u.field.Name)
	case !replaces.stated && there.IsZero():
		return nil
	case !replaces.stated:
		return fileUnnamed(u.field.Name)
	case there.IsZero(), replaces.tag != there.SHA256():
		return fileChanged(u.field.Name)
	}
	return nil
}

// compare reads the bytes for a row that does not take other ones, and gives refused for them: the same ones are no
// change, so a client that lost the answer sends the file again with no key.
func (u *upload[T]) compare(r *http.Request, there files.File, digest []byte, refused error) (Result, error) {
	if there.IsZero() || there.Bytes() != r.ContentLength {
		return Result{}, refused
	}
	sum, buffer := sha256.New(), make([]byte, files.PieceBytes)
	for left := r.ContentLength; left > 0; {
		piece, err := files.ReadPiece(r.Body, buffer, left)
		if err != nil {
			return Result{}, u.cut()
		}
		sum.Write(piece)
		left -= int64(len(piece))
	}
	got := sum.Sum(nil)
	if digest != nil && !bytes.Equal(digest, got) {
		c := *errFileDigest
		c.Field = u.field.Name
		return Result{}, &c
	}
	if hex.EncodeToString(got) != there.SHA256() {
		return Result{}, refused
	}
	response, err := fileResponse(http.StatusOK, there)
	return Result{Response: response}, err
}

// show sets the file on its row in one command, which locks the row, decides the permission again, and writes the
// audit record and the change event.
func (u *upload[T]) show(ctx context.Context, r *http.Request, req Request, f files.File, replaces version) (Result, error) {
	done := u.rt.uploads.take(ctx, req.Tenant.ID()+"\x00"+u.field.EntityID+"\x00"+req.Resource)
	if done == nil {
		return Result{}, u.cut()
	}
	defer done()
	return u.run(ctx, req, func(ctx context.Context, h *Handle[struct{}], repo *Repository[T]) (idempotency.Response, error) {
		row, err := repo.GetForUpdate(ctx, req.Resource)
		if err != nil {
			return idempotency.Response{}, err
		}
		if err := u.check(ctx, r, h, row.Value()); err != nil {
			return idempotency.Response{}, err
		}
		value := row.Value()
		there := u.field.Get(value)
		if !there.IsZero() && there.Same(f) {
			return fileResponse(http.StatusOK, there)
		}
		if err := u.takes(replaces, there); err != nil {
			return idempotency.Response{}, err
		}
		u.field.Set(&value, f)
		after, err := repo.Update(ctx, row, value)
		if err != nil {
			return idempotency.Response{}, err
		}
		return fileResponse(http.StatusCreated, u.field.Get(after.Value()))
	})
}

// run runs fill in the command of the upload, which decides its permission on the row first.
func (u *upload[T]) run(ctx context.Context, req Request, fill func(context.Context, *Handle[struct{}], *Repository[T]) (idempotency.Response, error)) (Result, error) {
	return Run(ctx, u.rt, u.spec.Command, req, func([]byte) (struct{}, error) { return struct{}{}, nil },
		func(ctx context.Context, _ struct{}, h *Handle[struct{}]) (idempotency.Response, error) {
			repo, err := Repo(h, u.spec.Entity)
			if err != nil {
				return idempotency.Response{}, err
			}
			return fill(ctx, h, repo)
		})
}

// stored gives the error of a step that stores a piece of an upload.
func (u *upload[T]) stored(ctx context.Context, err error) error {
	if refused := spaceRefusal(err); refused != nil {
		return refused
	}
	switch {
	case errors.Is(err, files.ErrGone), errors.Is(err, files.ErrIncomplete), ctx.Err() != nil:
		return u.cut()
	case isConflict(ctx, err):
		return &conflictError{text: "a piece of a file was not stored"}
	case statementUnavailable(ctx, err):
		logUnavailable(ctx, u.spec.Command.spec.Name, "store a piece of a file", err)
		return unavailablef("a piece of a file was not stored")
	}
	slog.ErrorContext(ctx, "a piece of a file was not stored", "entity", u.spec.Entity.spec.Name, "sqlstate_class", sqlStateClass(err))
	return internalf("a piece of a file was not stored")
}

// abandon removes an upload that did not become a file. When it fails, the cleaning removes the upload later.
func (u *upload[T]) abandon(ctx context.Context, t tenant.Tenant, staged *files.Upload) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonTime)
	defer cancel()
	if err := u.rt.inTenant(ctx, t, func(tx files.Tx) error { return staged.Abandon(ctx, tx) }); err != nil {
		slog.WarnContext(ctx, "an upload that ended early was not removed; the cleaning removes it", "entity", u.spec.Entity.spec.Name,
			"sqlstate_class", sqlStateClass(err))
	}
}

// inTenant runs do in a short transaction of its own in the tenant t.
func (rt *Runtime) inTenant(ctx context.Context, t tenant.Tenant, do func(tx files.Tx) error) error {
	tx, err := tenant.Begin(ctx, rt.cfg.DB, t, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_catalog.set_config('lock_timeout', $1, true)`, strconv.FormatInt(DefaultLockTimeout.Milliseconds(), 10)); err != nil {
		return err
	}
	if err := do(tx); err != nil {
		return err
	}
	return tenant.Commit(ctx, tx, t)
}

// fileResponse is the answer of an upload: the file as the row of the API shows it, and its hash as the entity tag.
func fileResponse(status int, f files.File) (idempotency.Response, error) {
	body, err := json.Marshal(f)
	return idempotency.Response{Status: status, Body: body, Header: http.Header{"Content-Type": {"application/json"},
		"Etag": {`"` + f.SHA256() + `"`}}}, err
}
