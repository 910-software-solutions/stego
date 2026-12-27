package query

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// ErrorCodeFileBusy is the fixed code of a download that found no free place among the transfers of the pod.
const ErrorCodeFileBusy = "file.busy"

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
	case rt.audit == nil:
		return nil, fmt.Errorf("query: the download %s needs the audit, which records who got the file", s.Query.name)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveDownload(rt, s, w, r) }), nil
}

// found is what the fill of a download reads.
type found struct {
	file     files.File
	name, id string
	entity   *entity
}

func serveDownload[T any](rt *Runtime, s DownloadSpec[T], w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		rt.writeProblem(w, http.StatusMethodNotAllowed)
		return
	}
	b, err := BindContext(r.Context(), s.Probes, s.SubjectType, s.Query, func(*probe.Probe) struct{} { return struct{}{} }, "")
	if err != nil {
		rt.writeProblem(w, http.StatusUnauthorized)
		return
	}
	ran := false
	defer func() {
		if !ran {
			b.Call.Returned()
			b.Call.Rollback()
		}
	}()
	refuse := func(err error) {
		status, code := answerOf(r.Context(), err, nil)
		if errors.Is(err, ErrRevocationPending) {
			status, code = http.StatusServiceUnavailable, ErrorCodeRevocationPending
		}
		otel.SetErrorCode(r.Context(), code)
		rt.writeCodedProblem(w, status, code)
	}
	if err := rt.AwaitWrite(w, r, b.Tenant, b.Principal); err != nil {
		refuse(err)
		return
	}
	ran = true
	if b.RequestID == "" {
		b.RequestID = NewRequestID()
	}
	at, err := Run(r.Context(), rt, s.Query, b, s.ID(r), func(ctx context.Context, id string, h *Handle[struct{}]) (found, error) {
		repo, err := Repo(h, s.Entity)
		if err != nil {
			return found{}, err
		}
		repo.core.download, repo.core.personalFile = repo.entity.info(), s.Personal
		row, err := repo.Get(ctx, id)
		if err != nil {
			return found{}, err
		}
		if s.Check != nil {
			if err := s.Check(ctx, r, h, row.Value()); err != nil {
				return found{}, err
			}
		}
		at := found{file: s.File(row.Value()), id: row.ID(), entity: repo.entity.info()}
		if at.file.State() != files.Ready {
			return found{}, ErrNotFound
		}
		if s.Name != nil {
			at.name = s.Name(row.Value())
		}
		return at, nil
	})
	if err != nil {
		refuse(err)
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
	// The place comes after the decision, so a caller with no permission takes none from the others.
	release := rt.transfers.Take(b.Tenant.ID(), b.Principal.Subject().String(), files.PieceBytes)
	if release == nil {
		if !checked() {
			return
		}
		header.Del("Etag")
		header.Set("Cache-Control", "no-store")
		otel.SetErrorCode(r.Context(), ErrorCodeFileBusy)
		rt.writeCodedProblem(w, http.StatusServiceUnavailable, ErrorCodeFileBusy)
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
	ctx, cancel := context.WithDeadline(r.Context(), files.Extend(w, at.file.Bytes()))
	defer cancel()
	var reader *files.Reader
	var first []byte
	err = rt.readFile(ctx, b.Tenant, func(tx *sql.Tx) (err error) {
		if reader, err = rt.files.Open(ctx, tx, b.Tenant.ID(), at.file.ID()); err != nil || r.Method == http.MethodHead {
			return err
		}
		first, err = reader.Piece(ctx, tx, 0)
		return err
	})
	if reader != nil {
		defer reader.Close()
	}
	if err != nil {
		if !checked() {
			return
		}
		header.Del("Etag")
		header.Set("Cache-Control", "no-store")
		if errors.Is(err, files.ErrNotFound) {
			// The row and its file went after the read of the row.
			err = ErrNotFound
		} else {
			logFile(ctx, s.Query.name, err)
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
	header.Set("Content-Length", strconv.FormatInt(at.file.Bytes(), 10))
	header.Set("Content-Disposition", files.Disposition(at.name))
	header.Set("Content-Security-Policy", "sandbox")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	sent = true
	for number, piece := 0, first; ; {
		if _, err := w.Write(piece); err != nil {
			// The client went away, or took longer than a transfer of this size may take.
			return
		}
		if number++; number == reader.Pieces() {
			if s.Viewed {
				_ = http.NewResponseController(w).Flush()
			}
			return
		}
		err := rt.readFile(ctx, b.Tenant, func(tx *sql.Tx) (err error) {
			piece, err = reader.Piece(ctx, tx, number)
			return err
		})
		if err != nil {
			if ctx.Err() == nil {
				logFile(ctx, s.Query.name, err)
			}
			panic(http.ErrAbortHandler)
		}
	}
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
