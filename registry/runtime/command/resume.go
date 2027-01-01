package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/rowversion"
)

// The headers and the media type of an upload that can continue, as draft-ietf-httpbis-resumable-upload-16 (2026-11-23)
// states them (ST-SUP-RC20-OC67). A later version of that document that changes them needs a change here.
const (
	UploadCompleteHeader = "Upload-Complete"
	UploadOffsetHeader   = "Upload-Offset"
	UploadLengthHeader   = "Upload-Length"
	UploadLimitHeader    = "Upload-Limit"
	PartialUploadType    = "application/partial-upload"
)

// The fixed codes of the refusal of a request that continues an upload.
const (
	CodeFileOffset = "file.offset"
	CodeFileUpload = "file.upload"
)

// keepTime bounds the store of the last bytes of a client that went away.
const keepTime = 5 * time.Second

// errUploadHeaders is the refusal of a request whose headers do not say what an upload in parts needs.
var errUploadHeaders = &FileError{Status: http.StatusBadRequest, Code: CodeFileUpload,
	Reason: "the request needs Upload-Complete with ?0 or ?1, Upload-Length at the start of an upload and Upload-Offset to continue one, and no header can state another size than the others"}

// ServeResumableUpload gives the handler of PUT <collection path>/{id}/<field> of ServeUpload that also begins an upload
// that its client can continue, and the handler of the address of such an upload, <collection path>/{id}/<field>/uploads/
// {upload}, whose ID uploadID gives (ST-SUP-RC20-OC67).
//
// A PUT with Upload-Complete: ?0 and Upload-Length takes the space of the file, stores the bytes that it brings, if
// any, and answers 201 with the address. HEAD there tells how many bytes are stored, PATCH stores the bytes after them,
// and DELETE ends the upload. The PATCH that ends it with Upload-Complete: ?1 can carry Repr-Digest, sets the file on its
// row as an upload in one request does, and can be sent again with no bytes when its answer was lost. Each request
// decides the permission on the row, and the end decides it again. In a field that keeps its versions the PUT names in
// If-Match the version that the upload replaces, and the end is refused with 412 when another version came meanwhile
// (ST-SUP-RC20-OC74). No informational answer is sent.
func ServeResumableUpload[T any](rt *Runtime, spec UploadSpec[T], uploadID func(r *http.Request) string) (put, address http.Handler, err error) {
	plain, err := ServeUpload(rt, spec)
	if err != nil {
		return nil, nil, err
	}
	if uploadID == nil {
		return nil, nil, errors.New("command: the address of an upload needs its ID")
	}
	u := &upload[T]{rt: rt, spec: spec}
	for _, f := range spec.Entity.spec.Files {
		if f.Name == spec.Field {
			u.field = f
		}
	}
	put = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.Header.Get(UploadCompleteHeader) == "" {
			plain.ServeHTTP(w, r)
			return
		}
		u.begin(w, r)
	})
	address = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { u.onUpload(w, r, uploadID(r)) })
	return put, address, nil
}

// begin serves the first request of an upload that its client can continue, or a whole upload that says so.
func (u *upload[T]) begin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var size int64
	complete, ok := uploadComplete(r.Header)
	if ok && complete {
		// The whole file is in this request. It needs no address: the client gets the answer or sends the file again.
		if size, ok = uploadNumber(r.Header, UploadLengthHeader); ok && size != r.ContentLength {
			u.rt.writeOutcome(w, u.shown(r, u.named(errUploadHeaders).outcome()))
			return
		}
		u.serve(&completing{ResponseWriter: w}, r)
		return
	}
	w.Header().Set(UploadCompleteHeader, "?0")
	u.handle(w, r, func(context.Context, Request) (int64, error) { return size, nil }, func() error {
		var sized bool
		if size, sized = uploadNumber(r.Header, UploadLengthHeader); !ok || !sized || r.ContentLength > size {
			return u.named(errUploadHeaders)
		}
		if size > u.field.MaxBytes {
			return fileTooLarge(u.field.Name, u.field.MaxBytes)
		}
		if _, err := u.checkHeaders(r); err != nil {
			return err
		}
		return u.checkScan(r, size)
	}, func(ctx context.Context, req Request, there files.File) (Result, error) {
		if err := u.takes(rowversion.Read(r.Header), there); err != nil {
			return Result{}, err
		}
		c, err := u.stage(ctx, r, req, there, size)
		if err != nil {
			return Result{}, err
		}
		// The address is relative to the one of the request, so it is right behind a gateway that adds a prefix too.
		header := http.Header{"Location": {path.Base(r.URL.Path) + "/uploads/" + c.ID()}, UploadLimitHeader: {u.limits()}}
		if err := u.receive(ctx, w, r, req, c); err != nil {
			return Result{}, err
		}
		header.Set(UploadOffsetHeader, strconv.FormatInt(c.Received(), 10))
		return Result{Response: idempotency.Response{Status: http.StatusCreated, Header: header}}, nil
	})
}

// stage writes the record of an upload of size bytes that its client can continue, and that replaces there, the file of the
// decided row.
func (u *upload[T]) stage(ctx context.Context, r *http.Request, req Request, there files.File, size int64) (c *files.Continued, err error) {
	of := u.owner(req)
	if u.field.Keep {
		var refused error
		if err := u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) (err error) {
			of.Version, refused, err = u.nextAfter(ctx, tx, req, there)
			return err
		}); err != nil {
			return nil, u.stored(ctx, err)
		}
		if refused != nil {
			return nil, refused
		}
	}
	if size > largeBytes {
		return u.stageLarge(ctx, r, req, of, size, true)
	}
	if err := u.rt.filesWait(ctx); err != nil {
		return nil, err
	}
	if err := u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) (err error) {
		c, err = u.rt.files.StageContinued(ctx, tx, req.Tenant.ID(), of, r.Header.Get("Content-Type"), size, u.rt.fileSpace(), u.rt.leaveObjects)
		return err
	}); err != nil {
		return nil, u.stored(ctx, err)
	}
	return c, nil
}

// ofUpload gives the size of the file of the upload id.
func (u *upload[T]) ofUpload(id string) transferOf {
	return func(ctx context.Context, req Request) (size int64, err error) {
		err = u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) (err error) {
			size, err = files.UploadBytes(ctx, tx, req.Tenant.ID(), u.owner(req), id)
			return err
		})
		if err != nil {
			return 0, u.stored(ctx, err)
		}
		return size, nil
	}
}

// completing adds to a good answer that the upload is complete.
type completing struct{ http.ResponseWriter }

func (c *completing) WriteHeader(status int) {
	if status < 300 {
		c.Header().Set(UploadCompleteHeader, "?1")
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *completing) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// onUpload serves the address of one upload.
func (u *upload[T]) onUpload(w http.ResponseWriter, r *http.Request, id string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(UploadCompleteHeader, "?0")
	none := func() error { return nil }
	switch r.Method {
	case http.MethodHead:
		u.handle(w, r, nil, none, func(ctx context.Context, req Request, there files.File) (Result, error) {
			return u.place(ctx, req, there, id)
		})
	case http.MethodDelete:
		u.handle(w, r, nil, none, func(ctx context.Context, req Request, there files.File) (Result, error) {
			return u.cancel(ctx, req, there, id)
		})
	case http.MethodPatch:
		var offset int64
		var complete bool
		var digest []byte
		u.handle(w, r, u.ofUpload(id), func() error {
			var sized, stated, hashed bool
			offset, sized = uploadNumber(r.Header, UploadOffsetHeader)
			complete, stated = uploadComplete(r.Header)
			digest, hashed = reprDigest(r.Header)
			coding := r.Header.Get("Content-Encoding")
			switch {
			case r.ContentLength < 0, r.ContentLength == 0 && r.Header.Get("Content-Length") == "":
				return u.named(errFileLength)
			case r.Header.Get("Content-Type") != PartialUploadType:
				return &FileError{Status: http.StatusUnsupportedMediaType, Code: CodeFileUpload, Field: u.field.Name,
					Reason: "bytes that continue an upload have the media type " + PartialUploadType}
			case !sized || !stated:
				return u.named(errUploadHeaders)
			case r.Header.Get("Content-Range") != "", coding != "" && !strings.EqualFold(coding, "identity"):
				return u.named(errFilePart)
			case !hashed:
				return u.named(errFileDigest)
			}
			return nil
		}, func(ctx context.Context, req Request, there files.File) (Result, error) {
			return u.proceed(ctx, w, r, req, there, id, offset, complete, digest)
		})
	default:
		w.Header().Del(UploadCompleteHeader)
		w.Header().Set("Allow", "HEAD, PATCH, DELETE")
		u.rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
	}
}

// limits is the value of Upload-Limit: the most bytes of a file, and the seconds that the upload waits for its client.
func (u *upload[T]) limits() string {
	return fmt.Sprintf("max-size=%d, max-age=%d", u.field.MaxBytes, int64(files.ResumableFor/time.Second))
}

// nextAfter gives the number of the version after there, the file of the decided row, or the refusal of an upload that
// replaces it while another version came meanwhile. The record of the upload keeps the number until its end, which can
// be a day later and in another pod: an upload whose number is not the next one any more is refused then.
func (u *upload[T]) nextAfter(ctx context.Context, tx files.Tx, req Request, there files.File) (next int, refused, err error) {
	of := u.owner(req)
	if next, err = files.Next(ctx, tx, req.Tenant.ID(), of); err != nil {
		return 0, nil, err
	}
	var last files.File
	if of.Version = next - 1; of.Version > 0 {
		if last, err = files.Version(ctx, tx, req.Tenant.ID(), of); err != nil {
			return 0, nil, err
		}
	}
	if last.ID() != there.ID() {
		return 0, fileChanged(u.field.Name), nil
	}
	return next, nil, nil
}

// find reads the upload id, whose turn this request takes. there is the file of the row, from the decision of the
// request. became is the file that an upload that ended is now: the one of the row, or an earlier version of a field that
// keeps its versions.
func (u *upload[T]) find(ctx context.Context, req Request, there files.File, id string) (c *files.Continued, became files.File, err error) {
	err = u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) (err error) {
		if c, err = u.rt.files.Continue(ctx, tx, req.Tenant.ID(), u.owner(req), id); err != nil || !c.Ended() {
			return err
		}
		if became = there; there.ID() == c.ID() {
			return nil
		}
		if !u.field.Keep {
			// The row holds no such file any more.
			return files.ErrNotFound
		}
		became, err = files.Version(ctx, tx, req.Tenant.ID(), c.Owner())
		became = became.OfField(there)
		return err
	})
	switch {
	case errors.Is(err, files.ErrNotFound):
		return nil, files.File{}, ErrDenied
	case err != nil:
		return nil, files.File{}, u.stored(ctx, err)
	}
	return c, became, nil
}

// place answers how many bytes of the upload are stored.
func (u *upload[T]) place(ctx context.Context, req Request, there files.File, id string) (Result, error) {
	c, _, err := u.find(ctx, req, there, id)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{UploadOffsetHeader: {strconv.FormatInt(c.Received(), 10)}, UploadLengthHeader: {strconv.FormatInt(c.Bytes(), 10)},
		UploadLimitHeader: {u.limits()}}
	if c.Ended() {
		header.Set(UploadCompleteHeader, "?1")
	}
	return Result{Response: idempotency.Response{Status: http.StatusNoContent, Header: header}}, nil
}

// cancel removes the upload with its bytes.
func (u *upload[T]) cancel(ctx context.Context, req Request, there files.File, id string) (Result, error) {
	c, _, err := u.find(ctx, req, there, id)
	if err != nil {
		return Result{}, err
	}
	if c.Ended() {
		return Result{}, fileExists(u.field.Name)
	}
	if err := u.rt.inTenant(ctx, req.Tenant, func(tx files.Tx) error { return c.Abandon(ctx, tx, u.rt.leaveObjects) }); err != nil {
		return Result{}, u.stored(ctx, err)
	}
	return Result{Response: idempotency.Response{Status: http.StatusNoContent}}, nil
}

// proceed stores the bytes of a request that continues the upload id, and ends the upload when complete says so.
func (u *upload[T]) proceed(ctx context.Context, w http.ResponseWriter, r *http.Request, req Request, there files.File, id string, offset int64, complete bool, digest []byte) (Result, error) {
	c, became, err := u.find(ctx, req, there, id)
	if err != nil {
		return Result{}, err
	}
	if offset != c.Received() {
		return Result{}, u.elsewhere(w, c.Received())
	}
	left := c.Bytes() - offset
	if r.ContentLength > left || complete && r.ContentLength != left {
		// The size of the file was stated at the start, so one of the two is wrong, and the upload cannot end right.
		if !c.Ended() {
			u.abandon(ctx, req.Tenant, c)
		}
		return Result{}, u.named(errUploadHeaders)
	}
	if c.Ended() {
		if err := u.fits(became, digest); err != nil {
			return Result{}, err
		}
		response, err := fileResponse(http.StatusOK, became)
		if err != nil {
			return Result{}, err
		}
		response.Header.Set(UploadCompleteHeader, "?1")
		return Result{Response: response}, nil
	}
	if err := u.receive(ctx, w, r, req, c); err != nil {
		return Result{}, err
	}
	if !complete {
		return Result{Response: idempotency.Response{Status: http.StatusNoContent,
			Header: http.Header{UploadOffsetHeader: {strconv.FormatInt(c.Received(), 10)}}}}, nil
	}
	f, err := c.Done(u.field.MediaTypes)
	if errors.Is(err, files.ErrType) {
		u.abandon(ctx, req.Tenant, c)
		return Result{}, fileType(u.field.Name)
	}
	if err != nil {
		return Result{}, u.stored(ctx, err)
	}
	if err := u.fits(f, digest); err != nil {
		// Bytes that are stored and wrong cannot be sent again.
		u.abandon(ctx, req.Tenant, c)
		return Result{}, err
	}
	result, err := u.show(ctx, r, req, f, func(ctx context.Context, repo *Repository[T], there files.File) error {
		if !u.field.Keep {
			return u.takes(rowversion.Match{}, there)
		}
		next, err := files.Next(ctx, filesTx{rowsTx{repo.st}}, req.Tenant.ID(), u.owner(req))
		if err != nil {
			return repo.st.fail(ctx, "number a version of a file", err)
		}
		if next != c.Owner().Version {
			return fileChanged(u.field.Name)
		}
		return nil
	})
	var refused *FileError
	if err == nil && result.Response.Status != http.StatusCreated || errors.As(err, &refused) && (refused.Code == CodeFileExists || refused.Code == CodeFileChanged) {
		u.abandon(ctx, req.Tenant, c)
	}
	if err != nil {
		return Result{}, err
	}
	result.Response.Header = result.Response.Header.Clone()
	result.Response.Header.Set(UploadCompleteHeader, "?1")
	return result, nil
}

// elsewhere is the refusal of bytes that do not begin where the stored ones end.
func (u *upload[T]) elsewhere(w http.ResponseWriter, received int64) error {
	w.Header().Set(UploadOffsetHeader, strconv.FormatInt(received, 10))
	return &FileError{Status: http.StatusConflict, Code: CodeFileOffset, Field: u.field.Name,
		Reason: "the bytes do not begin where the stored ones end, which " + UploadOffsetHeader + " tells"}
}

// receive stores the bytes of the request, piece by piece, each in a short transaction of its own. When the client goes
// away, it stores what came, so the client goes on from there.
func (u *upload[T]) receive(ctx context.Context, w http.ResponseWriter, r *http.Request, req Request, c *files.Continued) error {
	if c.Large() {
		err := u.receiveLarge(ctx, w, r, req, c, true)
		var refused *FileError
		if errors.As(err, &refused) && refused.Code == CodeFileType {
			u.abandon(ctx, req.Tenant, c)
		}
		return err
	}
	buffer := make([]byte, min(files.PieceBytes, r.ContentLength))
	for left := r.ContentLength; left > 0; {
		n, cut := io.ReadFull(r.Body, buffer[:min(int64(len(buffer)), left, c.Room())])
		left -= int64(n)
		keep, cancel := ctx, context.CancelFunc(func() {})
		if cut != nil {
			if refusedAgain(ctx) != nil {
				return u.cut()
			}
			keep, cancel = context.WithTimeout(context.WithoutCancel(ctx), keepTime)
		}
		err := u.rt.inTenant(keep, req.Tenant, func(tx files.Tx) error { return c.Append(keep, tx, u.field.MediaTypes, buffer[:n]) })
		cancel()
		var offset *files.OffsetError
		switch {
		case errors.Is(err, files.ErrNotFound):
			return ErrDenied
		case errors.Is(err, files.ErrType):
			u.abandon(ctx, req.Tenant, c)
			return fileType(u.field.Name)
		case errors.As(err, &offset):
			return u.elsewhere(w, offset.Received)
		case err != nil:
			return u.stored(ctx, err)
		case cut != nil:
			return u.cut()
		}
	}
	return nil
}

// uploadComplete reads Upload-Complete, a boolean of a structured field; ok is false for another value or none.
func uploadComplete(header http.Header) (complete, ok bool) {
	value := item(header, UploadCompleteHeader)
	return value == "?1", value == "?1" || value == "?0"
}

// uploadNumber reads a header that holds an integer of a structured field that is not negative.
func uploadNumber(header http.Header, name string) (int64, bool) {
	value := item(header, name)
	n, err := strconv.ParseUint(value, 10, 63)
	return int64(n), err == nil && len(value) <= 15
}

// item gives the bare item of a structured field that comes once, without its parameters.
func item(header http.Header, name string) string {
	values := header.Values(name)
	if len(values) != 1 {
		return ""
	}
	value, _, _ := strings.Cut(values[0], ";")
	return strings.Trim(value, " ")
}
