package command

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// The refusals of a request that must name the version of the row that it changes (ST-SUP-RC20-OC75). Once a handle meets
// one, every later method returns it.
var (
	// ErrVersionRequired is the error of a request that names no version: 428.
	ErrVersionRequired = errors.New("command: the request names no version of the row")
	// ErrVersionChanged is the error of a request that names another version than the one that the row has now, or
	// anything that is no version: 412.
	ErrVersionChanged = errors.New("command: the row has another version than the request names")
)

// The fixed codes of these refusals.
const (
	ErrorCodeVersionRequired = "version.required"
	ErrorCodeVersionChanged  = "version.changed"
)

// IfMatch is the version of a row that a request names. The zero value names none.
type IfMatch struct{ version int64 }

// Version names the version n of a row, as a gRPC request gives it in a field, where 0 is none.
func Version(n int64) IfMatch { return IfMatch{version: n} }

// ParseIfMatch reads the values of the header If-Match: one strong entity tag with the version of the row, such as "7", as
// the ETag of an answer gives it. No value is ErrVersionRequired. A weak tag, a list, * and any other text is
// ErrVersionChanged, because it names no version that a row can have. The answer of both is the same for each row, so
// it tells nothing of one.
//
// It and CheckVersion are the one place of STEGO that says how a request names the version of a row.
func ParseIfMatch(header []string) (IfMatch, error) {
	if len(header) == 0 {
		return IfMatch{}, ErrVersionRequired
	}
	if len(header) > 1 {
		return IfMatch{}, ErrVersionChanged
	}
	tag := strings.TrimSpace(header[0])
	inner, opens := strings.CutPrefix(tag, `"`)
	inner, closes := strings.CutSuffix(inner, `"`)
	version, err := strconv.ParseInt(inner, 10, 64)
	if !opens || !closes || err != nil || version < 1 || strconv.FormatInt(version, 10) != inner {
		return IfMatch{}, ErrVersionChanged
	}
	return IfMatch{version: version}, nil
}

// CheckVersion refuses the call when the row of from, a loaded value of the handle, does not have the version that the
// request names. The caller has locked the row, so the version stays until the commit, and the read decided it, so a
// caller who may not read the row gets the answer of a missing row and not this one.
func CheckVersion[P any](_ context.Context, h *Handle[P], from Ref, want IfMatch) error {
	if h == nil || h.st == nil {
		return ErrClosed
	}
	s := h.st
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	r := refOf(from)
	if r.st != s {
		return s.breakWith(internalf("the version of a row is checked on a loaded value of this handle"))
	}
	switch {
	case want.version == 0:
		return s.breakWith(ErrVersionRequired)
	case want.version != r.version:
		return s.breakWith(ErrVersionChanged)
	}
	return nil
}
