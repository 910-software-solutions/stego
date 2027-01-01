package rowversion

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

func TestMatch(t *testing.T) {
	t.Run("ST-SUP-RP35-LC01-T01 A change passes only when it names the version of the row", func(t *testing.T) {
		for _, c := range []struct {
			values []string
			want   error
		}{
			{nil, ErrRequired}, {[]string{""}, ErrRequired}, {[]string{" , "}, ErrRequired}, {[]string{"*"}, ErrRequired}, {[]string{" * "}, ErrRequired},
			{[]string{`"7"`}, nil}, {[]string{` "7" `}, nil}, {[]string{`"6", "7"`}, nil}, {[]string{`"6"`, `"7"`}, nil}, {[]string{`"a,b","7"`}, nil},
			{[]string{`"6"`}, ErrChanged}, {[]string{`"8"`}, ErrChanged}, {[]string{`W/"7"`}, ErrChanged}, {[]string{"7"}, ErrChanged}, {[]string{`"07"`}, ErrChanged},
			{[]string{`"+7"`}, ErrChanged}, {[]string{`"7`}, ErrChanged}, {[]string{`"7" x`}, ErrChanged}, {[]string{`"7""8"`}, ErrChanged}, {[]string{`"7", *`}, ErrChanged},
			{[]string{`""`}, ErrChanged}, {[]string{`"7", junk`}, ErrChanged},
		} {
			m := Read(http.Header{Header: c.values})
			if err := m.Check(7); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Errorf("If-Match %q on version 7 gives %v, want %v", c.values, err, c.want)
			}
			if stated := !errors.Is(c.want, ErrRequired); m.Stated() != stated || (m.Required() == nil) != stated {
				t.Errorf("If-Match %q: stated %t, required %v", c.values, m.Stated(), m.Required())
			}
		}
		if err := Of([]string{`"0f3a"`}).CheckTag(`"0f3a"`); err != nil {
			t.Errorf("the tag of a file: %v", err)
		}
	})
	t.Run("ST-SUP-RP35-LC03-T01 Only If-None-Match with the value * asks for a new row only", func(t *testing.T) {
		for _, c := range []struct {
			values []string
			want   bool
		}{{[]string{"*"}, true}, {[]string{" * "}, true}, {nil, false}, {[]string{""}, false}, {[]string{`"*"`}, false}, {[]string{`"7"`}, false}, {[]string{`"7"`, "*"}, false}} {
			if got := AbsentOnly(http.Header{AbsentHeader: c.values}); got != c.want {
				t.Errorf("If-None-Match %q asks for a new row only: %t, want %t", c.values, got, c.want)
			}
		}
	})
	t.Run("ST-SUP-RP35-LC02-T01 The tag of an answer is the one that the next change names, and each refusal has its status and code", func(t *testing.T) {
		h := http.Header{}
		SetTag(h, 41)
		if h.Get("ETag") != `"41"` || Of(h.Values(TagHeader)).Check(41) != nil {
			t.Errorf("the tag %q does not name its version", h.Get("ETag"))
		}
		for err, want := range map[error]int{ErrRequired: 428, ErrChanged: 412, ErrExists: 412, errors.New("other"): 0, nil: 0} {
			if err != nil {
				err = fmt.Errorf("the fill: %w", err)
			}
			if status, code, ok := Status(err); status != want || ok != (want != 0) || (code == "") == ok {
				t.Errorf("%v gives %d %q", err, status, code)
			}
		}
	})
}
