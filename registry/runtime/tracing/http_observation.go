package tracing

import (
	"github.com/felixge/httpsnoop"
	"io"
	"net/http"
)

// ObserveHTTP preserves optional response interfaces and returns the first final
// response status. Status 101 is final; other informational responses are not.
// Handler uses this observation for its trace, log, and metric status.
func ObserveHTTP(next http.Handler, w http.ResponseWriter, r *http.Request) int {
	code := 0
	final := func(status int) {
		if code == 0 && (status == http.StatusSwitchingProtocols || status >= 200) {
			code = status
		}
	}
	wrapped := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) { next(status); final(status) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(data []byte) (int, error) { final(200); return next(data) }
		},
		WriteString: func(next httpsnoop.WriteStringFunc) httpsnoop.WriteStringFunc {
			return func(data string) (int, error) { final(200); return next(data) }
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(reader io.Reader) (int64, error) {
				count, err := next(reader)
				if count > 0 {
					final(200)
				}
				return count, err
			}
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc { return func() { final(200); next() } },
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error { final(200); return next() }
		},
	})
	next.ServeHTTP(wrapped, r)
	if code == 0 {
		return http.StatusOK
	}
	return code
}
