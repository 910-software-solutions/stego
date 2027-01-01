package query

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The fixed codes of a download: no free place among the transfers of the pod, a range that is not in the file, a file
// whose bytes the store outside the database does not have any more, such as after a restore of the database, and a
// store that does not answer or that this release does not know.
const (
	ErrorCodeFileBusy        = "file.busy"
	ErrorCodeFileRange       = "file.range"
	ErrorCodeFileGone        = "file.gone"
	ErrorCodeFileUnavailable = "file.unavailable"
)

// The operations of the read audit rows of a download route (ST-SUP-RC20-OC64). OperationDownload is of a request that
// sends the file, and OperationDownloadCheck of one that asks for a personal file and gets no byte of it, such as a HEAD
// and one that ends in 304.
const (
	OperationDownload      = "download"
	OperationDownloadCheck = "download-check"
)

// DownloadSpec is what varies with the declaration of the download route of one file field.
type DownloadSpec[T any] struct {
	// Query is the declaration of the download, which reads Entity; its name is the one of its probe.
	Query  *Query
	Entity *Entity[T]
	// File gives the file of the field of a row, and Name the file name of its row (name_from), or nil for none.
	File func(value T) files.File
	Name func(value T) string
	// Personal is true for a file that is personal data: a request that gets no byte of it writes a read audit row too, and
	// no cache keeps the file.
	Personal bool
	// Ranges is true for a service that declares object storage: a request can then ask for one part of the file
	// (ST-SUP-RC20-OC67).
	Ranges bool
	// Preview is true for a field that states counts_as_view: false. A download of it is no view of the row, and only one
	// of a personal file writes an audit row.
	Preview bool
	// Viewed is true for an entity whose viewers a collection of the service serves: a download that sends a file that is
	// no preview counts as a view of the row by the person, and is kept in the viewers as a download (ST-SUP-RP11-LC28).
	Viewed bool
	// Probes binds the probe call, and SubjectType is the subject type that a verified identity maps to.
	Probes      Probes
	SubjectType string
	// ID gives the ID of the row that the path names.
	ID func(r *http.Request) string
	// Check refuses, with ErrNotFound, a decided row that is not one of the collection that the path names, or is nil
	// for a path that names no more than the row (ST-SUP-RC20-OC24).
	Check func(ctx context.Context, r *http.Request, h *Handle[struct{}], value T) error
	// Of holds the permanent IDs of the entity and of the field, only for a field that keeps its versions
	// (ST-SUP-RC20-OC74), and Number gives the number of the version that the path names. Number is nil for a download of the file that is
	// there now.
	Of     files.Owner
	Number func(r *http.Request) string
	// View also gives the file of a row in the trash (Repository.With), for the export of a person's data, and is zero
	// for a route of a collection, where such a row is not there (ST-SUP-RP10-LC72, LC75). The file of an archived row is
	// given with no view.
	View View
}

// ServeDownload gives the handler of GET and HEAD <collection path>/{id}/<field> (ST-SUP-RC20-OC64). Each request is
// decided as a read of the row at the floor, also one that ends in 304. One that sends the file writes its read audit
// row before the first byte, which names the field and the version; no row, no byte. Only a preview that is no personal
// data writes none. A deny, a missing row, a row with no file, and a file that is checked or refused give the same 404.
// The answer is never a page that a browser runs. Each piece is read in a short transaction of its own and opened
// before it is sent, so a slow client holds no transaction and no pooled connection. A piece that does not open ends the
// connection, so that no client takes a part for the whole file.
func ServeDownload[T any](rt *Runtime, s DownloadSpec[T]) (http.Handler, error) {
	switch {
	case rt == nil || rt.files == nil || rt.transfers == nil:
		return nil, errors.New("query: a download route needs the runtime with the file store and the places for transfers")
	case s.Query == nil || s.Entity == nil || s.File == nil || s.ID == nil || s.Probes == nil || s.SubjectType == "":
		return nil, errors.New("query: a download route needs its query, its entity, its file, the probes, the subject type and the ID of the row")
	case s.Number != nil && (s.Of.EntityID == "" || s.Of.FieldID == ""):
		return nil, errors.New("query: a download of a version needs the permanent IDs of the entity and of the field")
	case rt.audit == nil:
		return nil, fmt.Errorf("query: the download %s needs the audit, which records who got the file", s.Query.name)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveDownload(rt, s, w, r) }), nil
}

// version reads the text of a number of a version, from 1, and gives zero for a text that is none.
func version(text string) int {
	n, err := strconv.ParseInt(text, 10, 32)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != text {
		return 0
	}
	return int(n)
}

// found is what the fill of a download reads.
type found struct {
	file     files.File
	name, id string
	entity   *entity
}

func serveDownload[T any](rt *Runtime, s DownloadSpec[T], w http.ResponseWriter, r *http.Request) {
	read := func(ctx context.Context, tx *sql.Tx, tenantID string, row Loaded[T]) (found, error) {
		at := found{file: s.File(row.Value()), id: row.ID(), entity: s.Entity.info()}
		if s.Number != nil {
			of := s.Of
			of.Row, of.Version = row.ID(), version(s.Number(r))
			if of.Version == 0 {
				return found{}, ErrNotFound
			}
			one, err := files.Version(ctx, tx, tenantID, of)
			if errors.Is(err, files.ErrNotFound) {
				return found{}, ErrNotFound
			}
			if err != nil {
				return found{}, fmt.Errorf("query: read a version of a file: %w", err)
			}
			at.file = one.OfField(at.file)
		}
		if at.file.State() != files.Ready {
			return found{}, ErrNotFound
		}
		if s.Name != nil {
			at.name = s.Name(row.Value())
		}
		return at, nil
	}
	b, at, refuse, again, ok := readRowOf(rt, s, w, r, "GET, HEAD", true, read)
	if !ok {
		return
	}
	header := w.Header()
	// record writes the audit row of the request, before its answer. With no row the answer is the error.
	record := func(operation string, state map[string]any) bool {
		event := rt.readEvent(b.Principal, b.RequestID, operation, at.entity, at.id)
		err := event.SetStates(rt.settings, nil, state, state)
		if err == nil {
			_, err = rt.audit.RecordReads(r.Context(), rt.auditDB, b.Tenant, []audit.Event{event})
		}
		if err == nil {
			return true
		}
		header.Del("Etag")
		header.Set("Cache-Control", "no-store")
		err = timedOutNow(r.Context(), fmt.Errorf("%w: the row of %s: %w", errAudit, at.entity.spec.Name, err))
		logFillFailure(r.Context(), s.Query.name, err)
		refuse(err)
		return false
	}
	// checked is record for a request that gets no byte of the file.
	checked := func() bool { return !s.Personal || record(OperationDownloadCheck, nil) }
	tag := `"` + at.file.SHA256() + `"`
	header.Set("Etag", tag)
	header.Set("X-Content-Type-Options", "nosniff")
	if !s.Personal {
		// A cache of the client may keep the file and asks for each use, which is decided again.
		header.Set("Cache-Control", "private, no-cache")
	}
	if holdsTag(r.Header.Values("If-None-Match"), tag) {
		if !checked() {
			return
		}
		w.WriteHeader(http.StatusNotModified)
		return
	}
	part := span{0, at.file.Bytes()}
	partial := false
	if s.Ranges {
		header.Set("Accept-Ranges", "bytes")
		if r.Method == http.MethodGet && holdsRange(r.Header, tag) {
			var fits bool
			if part, partial, fits = rangeOf(r.Header.Values("Range"), at.file.Bytes()); !fits {
				if !checked() {
					return
				}
				header.Set("Content-Range", "bytes */"+strconv.FormatInt(at.file.Bytes(), 10))
				otel.SetErrorCode(r.Context(), ErrorCodeFileRange)
				rt.writeCodedProblem(w, http.StatusRequestedRangeNotSatisfiable, ErrorCodeFileRange)
				return
			}
		}
	}
	// The place comes after the decision, so a caller with no permission takes none from the others.
	busy := func() {
		if !checked() {
			return
		}
		header.Del("Etag")
		header.Del("Accept-Ranges")
		header.Set("Cache-Control", "no-store")
		otel.SetErrorCode(r.Context(), ErrorCodeFileBusy)
		rt.writeCodedProblem(w, http.StatusServiceUnavailable, ErrorCodeFileBusy)
	}
	// A large file takes one place of its own kind, and its time counts for each 8 MiB, so that a client that stands still
	// keeps no place for hours.
	large := at.file.Bytes() > largeBytes
	tenantID, principal := b.Tenant.ID(), b.Principal.Subject().String()
	var release func()
	if large {
		release = rt.transfers.TakeLarge(r.Context(), tenantID, principal)
	} else {
		release = rt.transfers.Take(r.Context(), tenantID, principal, files.PieceBytes)
	}
	if release == nil {
		busy()
		return
	}
	// The view waits until the client has the file, or went away with a part of it, and until the place is free again.
	sent := false
	defer func() {
		if sent && s.Viewed && !s.Preview {
			rt.countView(r.Context(), b.Tenant, b.Principal, at.entity, at.id, true)
		}
	}()
	defer release()
	ctx := r.Context()
	if large {
		files.Extend(w, files.GroupBytes)
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, files.Extend(w, part.end-part.start))
		defer cancel()
	}
	ctx, stop := files.Watch(ctx, func() { _ = http.NewResponseController(w).SetWriteDeadline(time.Now()) }, decideEvery, func(ctx context.Context) error {
		now, err := again(ctx)
		if err == nil && now.file.ID() != at.file.ID() && s.Of.EntityID == "" {
			// In a field that keeps its versions, the file of this download stays when the next version comes.
			err = ErrNotFound
		}
		if errors.Is(err, ErrNotFound) && !Transient(err) {
			return files.Denied(err)
		}
		return err
	})
	defer stop()
	in := func(ctx context.Context, read func(ctx context.Context, tx files.Tx) error) error {
		return rt.readFile(ctx, b.Tenant, func(tx *sql.Tx) error { return read(ctx, tx) })
	}
	number := int(part.start / files.PieceBytes)
	var reader *files.Reader
	var first []byte
	err := in(ctx, func(ctx context.Context, tx files.Tx) (err error) {
		if reader, err = rt.files.Open(ctx, tx, b.Tenant.ID(), at.file.ID()); err != nil || r.Method == http.MethodHead || !reader.InDatabase() {
			return err
		}
		first, err = reader.Piece(ctx, tx, number)
		return err
	})
	if reader != nil {
		defer reader.Close()
	}
	if err == nil && r.Method == http.MethodGet && !reader.InDatabase() {
		if !large {
			// The store outside can take long, or give no answer: such reads have places of their own, so that they leave
			// places for the uploads and the files in the database.
			release := rt.transfers.TakeOutside(tenantID, principal)
			if release == nil {
				busy()
				return
			}
			defer release()
		}
		first, err = reader.Read(ctx, in, number)
	}
	if err != nil {
		if !checked() {
			return
		}
		header.Del("Etag")
		header.Del("Accept-Ranges")
		header.Set("Cache-Control", "no-store")
		if errors.Is(err, files.ErrNotFound) {
			// The row and its file went after the read of the row.
			refuse(ErrNotFound)
			return
		}
		logFile(ctx, s.Query.name, err)
		status, code := 0, ""
		switch {
		case ctx.Err() != nil:
		case errors.Is(err, files.ErrLost):
			status, code = http.StatusGone, ErrorCodeFileGone
		case errors.Is(err, files.ErrOtherStore), errors.Is(err, files.ErrUnreachable):
			status, code = http.StatusServiceUnavailable, ErrorCodeFileUnavailable
		}
		if status != 0 {
			otel.SetErrorCode(r.Context(), code)
			rt.writeCodedProblem(w, status, code)
			return
		}
		refuse(timedOutNow(ctx, err))
		return
	}
	if r.Method == http.MethodHead {
		if !checked() {
			return
		}
	} else if of := reader.Of(); (s.Personal || !s.Preview) && !record(OperationDownload, map[string]any{"field_id": of.FieldID, "version": of.Version}) {
		return
	}
	header.Set("Content-Type", at.file.MediaType())
	header.Set("Content-Length", strconv.FormatInt(part.end-part.start, 10))
	header.Set("Content-Disposition", files.Disposition(files.DownloadName(at.file, at.name)))
	header.Set("Content-Security-Policy", "sandbox")
	status := http.StatusOK
	if partial {
		status = http.StatusPartialContent
		header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", part.start, part.end-1, at.file.Bytes()))
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	sent = true
	for piece := first; ; {
		begin := int64(number) * files.PieceBytes
		if large && begin%files.GroupBytes == 0 {
			files.Extend(w, files.GroupBytes)
		}
		if _, err := w.Write(piece[max(0, part.start-begin):min(int64(len(piece)), part.end-begin)]); err != nil {
			// The client went away, or took longer than a transfer of this size may take.
			return
		}
		if number++; int64(number)*files.PieceBytes >= part.end {
			if s.Viewed {
				_ = http.NewResponseController(w).Flush()
			}
			return
		}
		if err = ctx.Err(); err == nil {
			piece, err = reader.Read(ctx, in, number)
		}
		if err != nil {
			if ctx.Err() == nil {
				logFile(ctx, s.Query.name, err)
			}
			panic(http.ErrAbortHandler)
		}
	}
}

// readRowOf answers the parts of a request on the file of a row that come before its answer: the methods in methods, the
// identity, the wait for the caller's own writes, and the read of the row, which it decides at the floor and checks
// against the path. bytes tells that the call gives the bytes of the file; a call that gives none is a read of the row in
// the audit. read then gives the result from the decided row in the same transaction. ok is false when the request has
// its answer, refuse answers a later error, and again decides and reads one more time.
func readRowOf[T, R any](rt *Runtime, s DownloadSpec[T], w http.ResponseWriter, r *http.Request, methods string, bytes bool,
	read func(ctx context.Context, tx *sql.Tx, tenantID string, row Loaded[T]) (R, error)) (b Bound[struct{}], result R, refuse func(error), again func(ctx context.Context) (R, error), ok bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && (r.Method != http.MethodHead || !strings.Contains(methods, http.MethodHead)) {
		w.Header().Set("Allow", methods)
		rt.writeProblem(w, http.StatusMethodNotAllowed)
		return b, result, nil, nil, false
	}
	b, err := BindContext(r.Context(), s.Probes, s.SubjectType, s.Query, func(*probe.Probe) struct{} { return struct{}{} }, "")
	if err != nil {
		rt.writeProblem(w, http.StatusUnauthorized)
		return b, result, nil, nil, false
	}
	ran := false
	defer func() {
		if !ran {
			b.Call.Returned()
			b.Call.Rollback()
		}
	}()
	refuse = func(err error) {
		status, code := answerOf(r.Context(), err, nil)
		if errors.Is(err, ErrRevocationPending) {
			status, code = http.StatusServiceUnavailable, ErrorCodeRevocationPending
		}
		otel.SetErrorCode(r.Context(), code)
		rt.writeCodedProblem(w, status, code)
	}
	if err := rt.AwaitWrite(w, r, b.Tenant, b.Principal); err != nil {
		refuse(err)
		return b, result, nil, nil, false
	}
	ran = true
	if b.RequestID == "" {
		b.RequestID = NewRequestID()
	}
	look := func(ctx context.Context, id string, h *Handle[struct{}]) (R, error) {
		var none R
		repo, err := Repo(h, s.Entity)
		if err != nil {
			return none, err
		}
		if bytes {
			repo.core.download, repo.core.personalFile = repo.entity.info(), s.Personal
		}
		row, err := repo.With(s.View).Get(ctx, id)
		if err != nil {
			return none, err
		}
		if s.Check != nil {
			if err := s.Check(ctx, r, h, row.Value()); err != nil {
				return none, err
			}
		}
		return read(ctx, repo.core.tx, b.Tenant.ID(), row)
	}
	result, err = Run(r.Context(), rt, s.Query, b, s.ID(r), look)
	if err != nil {
		refuse(err)
		return b, result, nil, nil, false
	}
	return b, result, refuse, func(ctx context.Context) (R, error) {
		b, err := BindContext(ctx, s.Probes, s.SubjectType, s.Query, func(*probe.Probe) struct{} { return struct{}{} }, "")
		if err != nil {
			var none R
			return none, err
		}
		return Run(ctx, rt, s.Query, b, s.ID(r), look)
	}, true
}

// versionPage reads the parameters of the list of the versions: the most items of a page, 100 for a request that states
// none, and the version that the page comes after. ok is false for another parameter, and for a value that is not valid.
func versionPage(r *http.Request) (most, before int, ok bool) {
	parameters, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return 0, 0, false
	}
	most = 100
	for name, values := range parameters {
		n := version(values[0])
		if len(values) != 1 || n == 0 {
			return 0, 0, false
		}
		switch name {
		case "pageSize":
			most = min(n, MaxLimit)
		case CursorParameter:
			before = n
		default:
			return 0, 0, false
		}
	}
	return most, before, true
}

// kept is one item of the list of the versions of a file.
type kept struct {
	files.View
	CreatedTime time.Time `json:"created_time"`
}

// ServeVersions gives the handler of GET <collection path>/{id}/<field>/versions (ST-SUP-RC20-OC74): the versions of the
// file of a row, the last one first, with no byte of them, in pages of pageSize items after cursor, the number of the last
// version of the page before. It decides the read of the row as a download does. kind is the kind of the page, or empty for
// a service that answers a list with a bare array. A row with no file has no version.
func ServeVersions[T any](rt *Runtime, s DownloadSpec[T], kind string) (http.Handler, error) {
	s.Number = func(*http.Request) string { return "" }
	if _, err := ServeDownload(rt, s); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		most, before, ok := versionPage(r)
		if !ok {
			w.Header().Set("Cache-Control", "no-store")
			rt.writeProblem(w, http.StatusBadRequest)
			return
		}
		_, page, _, _, ok := readRowOf(rt, s, w, r, http.MethodGet, false, func(ctx context.Context, tx *sql.Tx, tenantID string, row Loaded[T]) ([]files.Kept, error) {
			of := s.Of
			of.Row, of.Version = row.ID(), before
			// One more version than the page tells whether there is a next one.
			all, err := files.Versions(ctx, tx, tenantID, of, most+1)
			if err != nil {
				return nil, fmt.Errorf("query: read the versions of a file: %w", err)
			}
			for i := range all {
				all[i].File = all[i].OfField(s.File(row.Value()))
			}
			return all, nil
		})
		if !ok {
			return
		}
		next := ""
		if len(page) > most {
			page = page[:most]
			next = strconv.Itoa(page[most-1].Version())
		}
		items := make([]kept, len(page))
		for i, v := range page {
			items[i] = kept{View: v.View(), CreatedTime: v.Created.UTC()}
		}
		var body any = items
		if kind != "" {
			list := map[string]any{"kind": kind, "size": len(items), "items": items}
			if next != "" {
				list["next"] = next
			}
			body = list
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}), nil
}

// largeBytes is files.LargeBytes, and decideEvery files.DecideEvery; a test sets other ones.
var (
	largeBytes  int64 = files.LargeBytes
	decideEvery       = files.DecideEvery
)

// span is a part of a file, from start to before end.
type span struct{ start, end int64 }

// holdsRange tells whether the request asks for a part of the file with the entity tag: If-Range, when it is there,
// must be that tag. A date names no file here (RFC 9110, section 13.1.5).
func holdsRange(header http.Header, tag string) bool {
	condition := header.Values("If-Range")
	return len(condition) == 0 || len(condition) == 1 && strings.TrimSpace(condition[0]) == tag
}

// rangeOf reads Range for a file of size bytes. A request with no range, with more than one, or with a value that is no
// range of bytes gets the whole file, as RFC 9110, section 14.2, allows; fits is false for a range that is not in the
// file.
func rangeOf(values []string, size int64) (part span, partial, fits bool) {
	whole := span{0, size}
	if len(values) != 1 {
		return whole, false, true
	}
	unit, text, _ := strings.Cut(values[0], "=")
	from, to, dash := strings.Cut(strings.TrimSpace(text), "-")
	if !strings.EqualFold(strings.TrimSpace(unit), "bytes") || !dash {
		return whole, false, true
	}
	first, hasFirst := bytePlace(from)
	last, hasLast := bytePlace(to)
	switch {
	case from != "" && !hasFirst, to != "" && !hasLast, !hasFirst && !hasLast, hasFirst && hasLast && last < first:
		return whole, false, true
	case !hasFirst:
		part = span{max(0, size-last), size}
	case !hasLast:
		part = span{first, size}
	default:
		part = span{first, min(last, size-1) + 1}
	}
	return part, true, part.start < part.end && part.start < size
}

// bytePlace reads one position of a range: digits only. One that is larger than each file is the largest number.
func bytePlace(text string) (int64, bool) {
	if text == "" || strings.Trim(text, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		n = math.MaxInt64 - 1
	}
	return n, true
}

// logFile logs that a file could not be read, with a fixed cause and no value of a row.
func logFile(ctx context.Context, name string, err error) {
	cause := "database"
	switch {
	case errors.Is(err, files.ErrOpen):
		cause = "a piece does not open"
	case errors.Is(err, files.ErrOtherStore):
		cause = "the file is in a store that this release does not know"
	case errors.Is(err, files.ErrNotFound):
		cause = "a piece is not there"
	case errors.Is(err, files.ErrLost):
		cause = "the object of the file is not in its store"
	case errors.Is(err, files.ErrUnreachable):
		cause = "the store outside the database does not answer"
	}
	slog.ErrorContext(ctx, "a file was not read", otel.SlogEventKey, "query.file.failed", "query", name, "cause", cause)
}

// readFile runs read in a short read-only transaction of its own in the tenant t.
func (rt *Runtime) readFile(ctx context.Context, t tenant.Tenant, read func(tx *sql.Tx) error) error {
	tx, err := tenant.Begin(ctx, rt.db, t, txOptions)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, statementTimeoutSQL); err != nil {
		return err
	}
	if err := read(tx); err != nil {
		return err
	}
	return tenant.Commit(ctx, tx, t)
}

// holdsTag tells whether If-None-Match names the entity tag, or each one with *. The comparison is the weak one of RFC
// 9110, section 13.1.2.
func holdsTag(values []string, tag string) bool {
	for _, value := range values {
		for _, member := range strings.Split(value, ",") {
			member = strings.TrimSpace(member)
			if member == "*" || strings.TrimPrefix(member, "W/") == tag {
				return true
			}
		}
	}
	return false
}
