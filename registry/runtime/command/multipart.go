package command

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// The bounds of a request with files (ST-SUP-RC20-OC66). MaxRequestFiles and MaxRequestFileBytes are the most that a
// declaration may state; partOverhead is the room for the boundary and the headers of one part.
const (
	MaxRequestFiles     = 1000
	MaxRequestFileBytes = 16 << 20
	partOverhead        = 1 << 10
)

// RequestPart is the name of the part of a multipart request that holds the JSON of the request. It is the first part,
// so each file that follows is known by its name before a byte of it is read.
const RequestPart = "request"

// RequestFiles is the declaration that a command takes files with its request.
type RequestFiles[Req proto.Message] struct {
	// Count is the most files of one request, and Bytes the most bytes of them together.
	Count int
	Bytes int64
	// Names gives the names of the parts that the request names, in any order. An empty name is no file.
	Names func(request Req) []string
}

func (f *RequestFiles[Req]) check(rt *Runtime, name string) error {
	switch {
	case f == nil:
		return nil
	case f.Names == nil || f.Count < 1 || f.Count > MaxRequestFiles || f.Bytes < 1 || f.Bytes > MaxRequestFileBytes:
		return fmt.Errorf("command: the command %s takes files and does not state 1 to %d files and 1 to %d bytes, and the members that name them", name, MaxRequestFiles, MaxRequestFileBytes)
	case rt.files == nil:
		return fmt.Errorf("command: the command %s takes files, and the runtime has no key ring", name)
	}
	return nil
}

// most is the most bytes of a whole request.
func (f *RequestFiles[Req]) most() int64 {
	return f.Bytes + MaxRequestBody + int64(f.Count+1)*partOverhead
}

func fileParts(status int, reason string) *FileError {
	return &FileError{Status: status, Code: CodeFileParts, Reason: reason}
}

// readParts reads a multipart request: the JSON part first, which decode decodes, and then exactly the files that it
// names, each sealed as soon as it is read, so that no more than one of them is in memory in clear. It gives the JSON,
// the files by name, and the text that the fingerprint of the request covers: the JSON and the hash of each file, and
// nothing of the text between the parts.
func (f *RequestFiles[Req]) readParts(rt *Runtime, w http.ResponseWriter, r *http.Request, tenantID string,
	decode func([]byte) (Req, error)) (body []byte, request Req, stored map[string]files.File, covered []byte, err error) {
	r.Body = http.MaxBytesReader(w, r.Body, f.most())
	parts, err := r.MultipartReader()
	if err != nil {
		return nil, request, nil, nil, fileParts(http.StatusUnsupportedMediaType, "the command takes files: send multipart/form-data")
	}
	part, err := parts.NextRawPart()
	if err != nil {
		return nil, request, nil, nil, f.cut(err)
	}
	if part.FormName() != RequestPart {
		return nil, request, nil, nil, fileParts(http.StatusBadRequest, "the first part of the request is not the JSON part "+RequestPart)
	}
	if body, err = readPart(part, MaxRequestBody); err != nil {
		return nil, request, nil, nil, f.cut(err)
	}
	if request, err = decode(body); err != nil {
		return nil, request, nil, nil, err
	}
	names := slices.DeleteFunc(slices.Clone(f.Names(request)), func(name string) bool { return name == "" })
	if len(names) > f.Count {
		return nil, request, nil, nil, f.tooMuch()
	}
	stored = make(map[string]files.File, len(names))
	waits := make(map[string]bool, len(names))
	for _, name := range names {
		if waits[name] {
			return nil, request, nil, nil, fileParts(http.StatusBadRequest, "the request names one file two times, and a file belongs to one row")
		}
		waits[name] = true
	}
	hashes := make(map[string]string, len(names))
	total := int64(0)
	for {
		part, err := parts.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, request, nil, nil, f.cut(err)
		}
		name := part.FormName()
		if !waits[name] {
			return nil, request, nil, nil, fileParts(http.StatusBadRequest, "the request holds a part that its JSON does not name, or one name two times")
		}
		delete(waits, name)
		data, err := readPart(part, min(files.SmallBytes, f.Bytes-total))
		if err != nil {
			return nil, request, nil, nil, f.cut(err)
		}
		total += int64(len(data))
		file, err := rt.files.Prepare(tenantID, part.Header.Get("Content-Type"), data)
		if err != nil {
			return nil, request, nil, nil, internalf("a file of a request does not seal")
		}
		stored[name], hashes[name] = file, file.SHA256()
	}
	if len(waits) > 0 {
		return nil, request, nil, nil, fileParts(http.StatusBadRequest, "the request does not hold each file that its JSON names")
	}
	if len(body) == 0 {
		body = []byte("{}")
	}
	covered, err = json.Marshal(map[string]any{"request": json.RawMessage(body), "files": hashes})
	return body, request, stored, covered, err
}

// errPartLarge is the error of a part over its size.
var errPartLarge = errors.New("command: a part of the request is too large")

func readPart(part *multipart.Part, most int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(part, most+1))
	if err == nil && int64(len(data)) > most {
		err = errPartLarge
	}
	return data, err
}

func (f *RequestFiles[Req]) tooMuch() error {
	return &FileError{Status: http.StatusRequestEntityTooLarge, Code: CodeFileTooLarge,
		Reason: fmt.Sprintf("the request takes at most %d files, each of at most %d bytes, and %d bytes together", f.Count, files.SmallBytes, f.Bytes)}
}

// cut gives the refusal of a request that is too large, or that ended early or is no multipart text.
func (f *RequestFiles[Req]) cut(err error) error {
	var large *http.MaxBytesError
	if errors.Is(err, errPartLarge) || errors.As(err, &large) {
		return f.tooMuch()
	}
	c := *errFileCut
	c.Reason = "the request is not complete multipart/form-data, or took longer than a request of its size may take"
	return &c
}
