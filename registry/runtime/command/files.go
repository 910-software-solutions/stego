package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/files/filesoutbox"
)

// The files of a row (ST-SUP-RP31, ST-SUP-Q320). The Go value of a file field is a files.File, which holds no byte.
// A create, and an update of a row that has no file in the field yet, takes a new file: one that Handle.NewFile made,
// one of the request (Handle.File), or an upload that ended. The runtime stores it in the transaction of the write,
// sets the space of the tenant once at the end of the attempt, and removes it with its row.

// MaxMadeBytes is the most bytes of the files that one call makes with NewFile: they stay in memory until it ends.
const MaxMadeBytes = 4 << 20

// MaxRows is the most rows that one CreateAll writes or one DeleteAll deletes (ST-SUP-RP10-LC64).
const MaxRows = 1000

// FileField is one declared file field of an entity.
type FileField[T any] struct {
	// EntityID and ID are the permanent IDs of the entity and of the field in the declaration, which the record of each
	// file holds. Name is the name of the field in the API, MediaTypes its declared media types, or files.Any alone, and
	// MaxBytes the most bytes of its file.
	EntityID, ID, Name string
	MediaTypes         []string
	MaxBytes           int64
	// Keep is true for a field that keeps its versions: a new file with other bytes becomes the next version, and each
	// version before it stays as it is until the row goes (ST-SUP-RC20-OC74).
	Keep bool
	// Scan is true for a field that declares a scan: each new file of it waits for the answer before anyone reads it
	// (ST-SUP-RP31-LC06).
	Scan bool
	// LargeVideo is true for a field with a scan that declares too_large: accept_video_not_scanned. A file of more than
	// files.ScanBytes is then taken when it is a video in its form, and carries the mark files.ScanTooLarge.
	LargeVideo bool
	// Get and Set read and write the field of a value.
	Get func(value T) files.File
	Set func(value *T, file files.File)
}

// FileError is a refusal of a file, which OutcomeOf answers with its status and its fixed code: the most bytes, the
// media type, the space of the tenant, or a row whose file is there already. Reason holds the limits of the
// refusal, and no value of the request or of a row.
type FileError struct {
	Status              int
	Code, Field, Reason string
}

func (e *FileError) Error() string { return "command: the file is refused: " + e.Code }

// Is makes a refused file match ErrInvalid: a rerun cannot change it, so no attempt and no worker runs the fill again.
func (e *FileError) Is(target error) bool { return target == ErrInvalid }

// The fixed codes of a FileError.
const (
	CodeFileExists   = "file.exists"
	CodeFileSpace    = "file.space"
	CodeFileTooLarge = "file.too_large"
	CodeFileType     = "file.type"
	CodeFileLength   = "file.length_required"
	CodeFileCut      = "file.incomplete"
	CodeFileDigest   = "file.digest"
	CodeFileParts    = "file.parts"
	CodeFileBusy     = "file.busy"
	CodeFileWaiting  = "file.waiting"
	// CodeFileNotScannable refuses a file that is larger than the scanner takes and no video that the field permits, and
	// CodeFileStore answers while the object storage does not take a large file.
	CodeFileNotScannable = "file.not_scannable"
	CodeFileStore        = "file.unavailable"
	// CodeFileChanged and CodeFileUnnamed are of an upload to a field that keeps its versions: another version is there
	// than the one that If-Match names, and If-Match names none.
	CodeFileChanged = "file.version_changed"
	CodeFileUnnamed = "file.version_required"
)

func fileExists(field string) *FileError {
	return &FileError{Status: http.StatusConflict, Code: CodeFileExists, Field: field,
		Reason: "the row has a file with other bytes in this field, and a file is written once"}
}

func fileChanged(field string) *FileError {
	return &FileError{Status: http.StatusPreconditionFailed, Code: CodeFileChanged, Field: field,
		Reason: "If-Match does not name the version of the file that is there now; read the row again"}
}

func fileUnnamed(field string) *FileError {
	return &FileError{Status: http.StatusPreconditionRequired, Code: CodeFileUnnamed, Field: field,
		Reason: "the row has a file with other bytes; name the version that the upload replaces, by its hash, in If-Match"}
}

func fileTooLarge(field string, most int64) *FileError {
	return &FileError{Status: http.StatusRequestEntityTooLarge, Code: CodeFileTooLarge, Field: field,
		Reason: fmt.Sprintf("the file holds more than %d bytes", most)}
}

func fileNotScannable(field string, videos []string) *FileError {
	reason := fmt.Sprintf("the scanner takes files of at most %d bytes", int64(files.ScanBytes))
	if len(videos) > 0 {
		reason += ", and only a video can be larger: " + strings.Join(videos, " or ")
	}
	return &FileError{Status: http.StatusRequestEntityTooLarge, Code: CodeFileNotScannable, Field: field, Reason: reason}
}

func fileType(field string) *FileError {
	return &FileError{Status: http.StatusUnsupportedMediaType, Code: CodeFileType, Field: field,
		Reason: "the media type is not one of the field, or the first bytes of the file do not fit it"}
}

// NewFile makes a new file of data in memory, for a file field of a row that the fill creates or that has no file yet
// (ST-SUP-Q320), such as a PDF that the service writes. mediaType is the media type that the fill states; the runtime
// checks it against the first bytes when a write takes the file. A file holds at most files.SmallBytes, and the files
// of one call at most MaxMadeBytes.
func (h *Handle[P]) NewFile(mediaType string, data []byte) (files.File, error) {
	s := h.st
	if err := s.enter(); err != nil {
		return files.File{}, err
	}
	defer s.leave()
	if s.rt.files == nil {
		return files.File{}, s.breakWith(internalf("%s makes a file, and no entity of the service has a file field", s.action))
	}
	if len(data) > files.SmallBytes {
		return files.File{}, s.breakWith(fileTooLarge("", files.SmallBytes))
	}
	if s.madeBytes += int64(len(data)); s.madeBytes > MaxMadeBytes {
		return files.File{}, s.breakWith(internalf("%s makes files of more than %d bytes in one call", s.action, MaxMadeBytes))
	}
	f, err := s.rt.files.Prepare(s.tenant.ID(), mediaType, data)
	if err != nil {
		return files.File{}, s.breakWith(internalf("a file of %s does not seal", s.action))
	}
	return f, nil
}

// File gives the file of the request whose part has the name name, which the JSON of the request names
// (ST-SUP-RC20-OC66), for a file field of one row. A name that the request does not hold is an internal error: Serve
// refused a request whose JSON and parts do not fit before the fill.
func (h *Handle[P]) File(name string) (files.File, error) {
	s := h.st
	if err := s.enter(); err != nil {
		return files.File{}, err
	}
	defer s.leave()
	f, ok := s.request.Files[name]
	if !ok {
		return files.File{}, s.breakWith(internalf("%s asks for a file that its request does not hold", s.action))
	}
	return f, nil
}

// ErrFileNotReady is the error of a read of a file whose scan did not end, or that the scan refused. A fill sees the
// state of a file before it reads it.
var ErrFileNotReady = errors.New("command: the file is not ready to be read")

// ReadFile writes the bytes of the file f, of a row that the fill of a worker read, to to, piece by piece, from the
// store that holds them now (ST-SUP-RP31-LC04, ST-SUP-RP31-LC06). It keeps one piece in memory, so a fill that needs
// no whole file gives a writer that keeps none. The transaction of the run stays open while it reads, so only a worker
// reads a file: a client gets it from the download route, which holds no transaction. A store that does not answer is a
// failure that passes, and the run, or its message, is tried again.
func (h *Handle[P]) ReadFile(ctx context.Context, f files.File, to io.Writer) error {
	s := h.st
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	const step = "read a file"
	switch {
	case s.permission == "":
		return s.breakWith(internalf("%s is no worker, and only a worker reads the bytes of a file", s.action))
	case s.rt.files == nil || f.IsZero() || f.IsNew() || to == nil:
		return s.breakWith(internalf("%s reads a file that no row holds", s.action))
	case f.State() != files.Ready:
		return ErrFileNotReady
	}
	in := func(ctx context.Context, read func(ctx context.Context, tx files.Tx) error) error {
		return read(ctx, filesTx{rowsTx{s}})
	}
	var reader *files.Reader
	err := in(ctx, func(ctx context.Context, tx files.Tx) (err error) {
		reader, err = s.rt.files.Open(ctx, tx, s.tenant.ID(), f.ID())
		return err
	})
	if err != nil {
		return s.fileFailed(ctx, step, err)
	}
	defer reader.Close()
	for n := range reader.Pieces() {
		piece, err := reader.Read(ctx, in, n)
		if err != nil {
			return s.fileFailed(ctx, step, err)
		}
		if _, err := to.Write(piece); err != nil {
			return err
		}
	}
	return nil
}

// fileFailed gives the error of a read of a file.
func (s *state) fileFailed(ctx context.Context, step string, err error) error {
	switch {
	case errors.Is(err, files.ErrUnreachable), errors.Is(err, files.ErrOtherStore):
		return s.breakWith(unavailablef("a file was not read: its store does not answer, or this release does not know it"))
	case errors.Is(err, files.ErrNotFound), errors.Is(err, files.ErrLost), errors.Is(err, files.ErrOpen):
		return s.breakWith(internalf("a file was not read: %v", err))
	}
	return s.fail(ctx, step, err)
}

// checkFileFields refuses a file field that lacks a part or gives no limits.
func checkFileFields[T any](entity string, fields []FileField[T]) error {
	for i, f := range fields {
		if f.EntityID == "" || f.ID == "" || f.Name == "" || f.Get == nil || f.Set == nil || len(f.MediaTypes) == 0 || f.MaxBytes < 1 || f.MaxBytes > files.MaxLargeBytes ||
			f.LargeVideo != (f.Scan && f.MaxBytes > files.ScanBytes) {
			return fmt.Errorf("command: a file field of %s needs the IDs of its entity and of itself, its name, its reader and writer, its media types and its most bytes, from 1 to %d, with LargeVideo for one that takes more than its scanner", entity, int64(files.MaxLargeBytes))
		}
		if slices.ContainsFunc(fields[:i], func(o FileField[T]) bool { return o.Name == f.Name || o.ID == f.ID }) {
			return fmt.Errorf("command: %s has the file field %s two times", entity, f.Name)
		}
	}
	return nil
}

// newFiles gives the new files that a write of value over from stores, from nil for a create, by their field, and
// the value to write. A file is written once (ST-SUP-RC20-OC63): a new file with the bytes of the one that is there
// changes nothing, and one with other bytes is refused with CodeFileExists, or becomes the next version of a field that
// keeps its versions: the fill holds the row at the version that it read, so it replaces the file that it saw. A fill cannot take a file off its row,
// give the file of one row to another one, or change what a value says of its file: each is an internal error.
func (r *Repository[T]) newFiles(ctx context.Context, from *T, row string, value T) (T, []files.New, error) {
	s, e := r.st, r.entity
	var out []files.New
	for _, field := range e.spec.Files {
		var before files.File
		if from != nil {
			before = field.Get(*from)
		}
		after := field.Get(value)
		if !after.IsNew() {
			if after != before {
				return value, nil, s.breakWith(internalf("a write of %s takes off, copies or changes the file of the field %s; a write only adds a new file, and a file goes with its row", e.spec.Name, field.Name))
			}
			continue
		}
		switch {
		case !after.Accepted(field.MediaTypes):
			return value, nil, s.breakWith(fileType(field.Name))
		case after.Bytes() > field.MaxBytes:
			return value, nil, s.breakWith(fileTooLarge(field.Name, field.MaxBytes))
		case !before.IsZero() && before.Same(after):
			field.Set(&value, before)
			continue
		case !before.IsZero() && !field.Keep:
			return value, nil, s.breakWith(fileExists(field.Name))
		case s.usedFiles[after.ID()]:
			return value, nil, s.breakWith(internalf("a write of %s takes a file that the call gave to a row before; a file belongs to one row", e.spec.Name))
		}
		if s.usedFiles == nil {
			s.usedFiles = map[string]bool{}
		}
		s.usedFiles[after.ID()] = true
		of := files.Owner{EntityID: field.EntityID, Row: row, FieldID: field.ID, Version: 1}
		if field.Keep {
			if !before.IsZero() {
				var err error
				if of.Version, err = files.Next(ctx, filesTx{rowsTx{s}}, s.tenant.ID(), of); err != nil {
					return value, nil, s.fail(ctx, "number a version of a file", err)
				}
			}
			after = after.OfVersion(of.Version)
			field.Set(&value, after)
		}
		if field.Scan {
			after = after.ToCheck()
			field.Set(&value, after)
		}
		out = append(out, files.New{Owner: of, File: after})
	}
	return value, out, nil
}

// storeFiles stores the new files of the written rows of the entity in the bound transaction, and counts their bytes for the space
// of the tenant, which settleSpace takes at the end of the attempt.
func (r *Repository[T]) storeFiles(ctx context.Context, all []files.New) error {
	s := r.st
	if len(all) == 0 {
		return nil
	}
	const step = "store the files"
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	s.rt.stepped("store files", s.tx)
	added, err := s.rt.files.Put(ctx, filesTx{rowsTx{s}}, s.tenant.ID(), all)
	if errors.Is(err, files.ErrGone) {
		// The record holds the permanent ID of the field, and the client knows its name.
		i := slices.IndexFunc(r.entity.spec.Files, func(f FileField[T]) bool { return f.ID == all[0].Owner.FieldID })
		return s.breakWith(&FileError{Status: http.StatusConflict, Code: CodeFileCut, Field: r.entity.spec.Files[i].Name,
			Reason: "the upload is not there any more: it stopped for too long, or its row went"})
	}
	if err != nil {
		return s.fail(ctx, step, err)
	}
	s.fileBytes += added
	return nil
}

// ownFiles sets the row id on the new files of one written row.
func ownFiles(all []files.New, id string) []files.New {
	for i := range all {
		all[i].Owner.Row = id
	}
	return all
}

// deleteFiles deletes the files of deleted rows, each version of them, with their keys and their pieces in the
// transaction of the delete (ST-SUP-RP31-LC03, ST-SUP-RP10-LC62), and counts the bytes that they free.
func (r *Repository[T]) deleteFiles(ctx context.Context, rows ...view[T]) error {
	s := r.st
	all := r.entity.spec.Files
	if len(all) == 0 {
		return nil
	}
	var ids []string
	for _, row := range rows {
		if slices.ContainsFunc(all, func(field FileField[T]) bool { return !field.Get(row.value).IsZero() }) {
			ids = append(ids, row.meta.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	const step = "delete the files"
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	s.rt.stepped("delete files", s.tx)
	gone, err := files.DeleteOf(ctx, filesTx{rowsTx{s}}, s.tenant.ID(), all[0].EntityID, ids)
	if err != nil {
		return s.fail(ctx, step, err)
	}
	if len(gone.Outside) > 0 && !s.rt.files.Outsides() {
		// A release that knows no store outside the database cannot remove the bytes there, such as after a rollback.
		return s.breakWith(internalf("a deleted file of %s is in a store that this release does not know", r.entity.spec.Name))
	}
	left, err := filesoutbox.Messages(gone.Outside)
	if err != nil {
		return s.fail(ctx, step, err)
	}
	s.staged = append(s.staged, left...)
	s.fileBytes -= gone.Bytes
	return nil
}

// settleSpace takes, or gives back, the space of the files that the attempt stored and deleted. It locks the one row
// of the space of the tenant until the commit, so it runs once, after each other lock of the attempt but the chain
// lock of the audit record. Files that do not fit are refused with CodeFileSpace, which names the used bytes and the
// limit (ST-SUP-RC20-OC65), and the attempt changes nothing.
func (s *state) settleSpace(ctx context.Context) error {
	if s.fileBytes == 0 {
		return nil
	}
	const step = "count the files of the tenant"
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	s.rt.stepped("file space", s.tx)
	var err error
	if s.fileBytes < 0 {
		err = files.Release(ctx, filesTx{rowsTx{s}}, s.tenant.ID(), -s.fileBytes)
	} else {
		err = files.Reserve(ctx, filesTx{rowsTx{s}}, s.tenant.ID(), s.fileBytes, s.rt.fileSpace())
	}
	if refused := spaceRefusal(err); refused != nil {
		return s.breakWith(refused)
	}
	if err != nil {
		return s.fail(ctx, step, err)
	}
	return nil
}

// spaceRefusal gives the refusal of a files.SpaceError, or nil.
func spaceRefusal(err error) error {
	var full *files.SpaceError
	if !errors.As(err, &full) {
		return nil
	}
	return &FileError{Status: http.StatusRequestEntityTooLarge, Code: CodeFileSpace,
		Reason: fmt.Sprintf("the files of the tenant use %d of %d bytes, and the new file does not fit", full.Used, full.Limit)}
}

// filesWait refuses a request with new files while too many bytes wait in the database for the store outside it
// (ST-SUP-RP31-LC04). It holds no connection when it returns.
func (rt *Runtime) filesWait(ctx context.Context) error {
	if !rt.cfg.FilesLeave {
		return nil
	}
	limit := rt.cfg.FilesWaiting
	if limit == 0 {
		limit = files.WaitingBytes
	}
	err := files.Full(ctx, rt.cfg.DB, limit)
	switch {
	case errors.Is(err, files.ErrWaiting):
		return &FileError{Status: http.StatusServiceUnavailable, Code: CodeFileWaiting,
			Reason: "too many files wait for the store outside the database; try again after Retry-After"}
	case err != nil && statementUnavailable(ctx, err):
		return unavailablef("the waiting files were not counted")
	case err != nil:
		return internalf("the waiting files were not counted")
	}
	return nil
}

// fileSpace is the most bytes of the files of a tenant that has no limit of its own.
func (rt *Runtime) fileSpace() int64 {
	if rt.cfg.FileSpace > 0 {
		return rt.cfg.FileSpace
	}
	return files.DefaultTenantBytes
}

// filesTx is the transaction that the runtime gives the file store: it cannot end it.
type filesTx struct{ rowsTx }

func (f filesTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return f.s.queryRow(ctx, query, args...)
}

// outcome gives the outcome of the refusal of a file.
func (e *FileError) outcome() Outcome {
	return Outcome{Status: e.Status, Code: e.Code, Audit: audit.OutcomeFailed, Field: e.Field, Reason: e.Reason}
}
