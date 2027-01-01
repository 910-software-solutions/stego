// Package rowversion is the version of a stored row as a client sees it and names it (optimistic concurrency): the
// entity tag of a row, the If-Match precondition of a change, and the two refusals of a change that names no version
// or another one than the stored row has. Each stored row has a version that each write raises by one.
//
// A change MUST name the version that it was made on. The tag is strong and holds the decimal version, such as "7".
// The rules are those of RFC 9110 (section 13.1.1) and RFC 6585 (section 3), but that * names no version: it would let
// a change pass that nobody made on the row as it is.
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): generated code calls its functions, and it calls back into
// no generated code.
package rowversion

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// Header and TagHeader are the header of a request that names the version of a change, and the header of an answer
// that gives the version of its row. Metadata and TagMetadata are their keys in the metadata of a gRPC call and answer.
const (
	Header    = "If-Match"
	TagHeader = "ETag"
	Metadata  = "if-match"

	TagMetadata = "etag"

	// AbsentHeader is the header of an upsert that is to make a new row only: its value is * (RFC 9110, section 13.1.2).
	AbsentHeader = "If-None-Match"
)

// The fixed codes of the refusals.
const (
	CodeRequired = "row.version_required"
	CodeChanged  = "row.version_changed"
	CodeExists   = "row.exists"
)

var (
	// ErrRequired is the error of a change that names no version: 428.
	ErrRequired = errors.New("rowversion: the change names no version of the row")
	// ErrChanged is the error of a change that names another version than the stored row has: 412.
	ErrChanged = errors.New("rowversion: the row has another version than the change names")
	// ErrExists is the error of an upsert that is to make a new row only, when the row is there: 412.
	ErrExists = errors.New("rowversion: the row is there already")
)

// Status gives the HTTP status and the fixed code of ErrRequired, ErrChanged and ErrExists, and false for each other error.
func Status(err error) (status int, code string, ok bool) {
	switch {
	case errors.Is(err, ErrRequired):
		return http.StatusPreconditionRequired, CodeRequired, true
	case errors.Is(err, ErrChanged):
		return http.StatusPreconditionFailed, CodeChanged, true
	case errors.Is(err, ErrExists):
		return http.StatusPreconditionFailed, CodeExists, true
	}
	return 0, "", false
}

// TagOf gives the strong entity tag of the version of a row, such as "7" with its double quotes.
func TagOf(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// SetTag writes the version of the row of an answer into its header.
func SetTag(h http.Header, version int64) { h.Set(TagHeader, TagOf(version)) }

// AbsentOnly tells whether the headers of an upsert ask for a new row only, with If-None-Match: *. Another value names
// versions, which an upsert does not take here: it is as a request with no If-None-Match, so a stored row still needs
// its version. When it is true and the row of the key is stored, the upsert gives ErrExists, after the caller's
// permission on the row, as Check does.
func AbsentOnly(h http.Header) bool {
	return strings.TrimSpace(strings.Join(h.Values(AbsentHeader), ",")) == "*"
}

// Match is what a request names in If-Match. The zero Match names nothing.
type Match struct {
	stated bool
	tags   []string
}

// Read gives what the headers of a request name.
func Read(h http.Header) Match { return Of(h.Values(Header)) }

// Of gives what the values of If-Match name, or of its key in the metadata of a gRPC call. A value that is no list of
// entity tags names a version that no row has, so its change is refused and not made.
func Of(values []string) Match {
	list := strings.TrimSpace(strings.Join(values, ","))
	if strings.Trim(list, ", \t") == "" || list == "*" {
		return Match{}
	}
	m := Match{stated: true}
	for {
		list = strings.TrimLeft(list, ", \t")
		if list == "" {
			return m
		}
		weak := strings.HasPrefix(list, "W/")
		list = strings.TrimPrefix(list, "W/")
		if list == "" || list[0] != '"' {
			return Match{stated: true}
		}
		end := strings.IndexByte(list[1:], '"')
		if end < 0 {
			return Match{stated: true}
		}
		tag := list[:end+2]
		list = strings.TrimLeft(list[end+2:], " \t")
		if list != "" && list[0] != ',' {
			return Match{stated: true}
		}
		// A weak tag never matches in If-Match (RFC 9110, section 13.1.1).
		if !weak {
			m.tags = append(m.tags, tag)
		}
	}
}

// Stated tells whether the request names a version. An outside protocol whose clients send none, such as SCIM,
// checks a version only then.
func (m Match) Stated() bool { return m.stated }

// Required gives ErrRequired when the request names no version, and nil otherwise. A handler calls it before it reads
// the row, so the answer is the same for a row that is there and one that is not.
func (m Match) Required() error {
	if !m.stated {
		return ErrRequired
	}
	return nil
}

// Check gives nil when the request names version, ErrRequired when it names none, and ErrChanged otherwise. Call it on
// the locked row, after the caller's permission on it, so that no answer tells of a row that the caller may not change.
func (m Match) Check(version int64) error { return m.CheckTag(TagOf(version)) }

// CheckTag is Check for a thing whose strong tag is another text, such as the hash of the bytes of a file.
func (m Match) CheckTag(tag string) error {
	if !m.stated {
		return ErrRequired
	}
	for _, named := range m.tags {
		if named == tag {
			return nil
		}
	}
	return ErrChanged
}
