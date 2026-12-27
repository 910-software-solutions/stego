package health

import (
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

// startingReason is the fixed answer of the readiness while the service starts. It names no part, host or setting,
// as each network caller can read it; the log line WaitEvent names the part that is away.
const startingReason = "not ready: the service starts\n"

// startingProblem is the fixed answer of each route of the service while it starts.
const startingProblem = `{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"the service starts"}` + "\n"

// Gate is the handler of the HTTP server of a process from its first moment. Until Open it answers alone: /livez
// 200, as the process lives and no dependency decides its liveness, /readyz and /readyz/modes 503, and each other
// path 503 with Retry-After, with no handler of the service reached. After Open the handler of the service answers
// each request. The zero Gate is ready to use.
type Gate struct{ handler atomic.Pointer[http.Handler] }

// Open gives each later request to handler.
func (g *Gate) Open(handler http.Handler) { g.handler.Store(&handler) }

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if handler := g.handler.Load(); handler != nil {
		(*handler).ServeHTTP(w, r)
		return
	}
	switch r.URL.Path {
	case "/livez":
		respond(w, r, true)
	case "/readyz", "/readyz/modes":
		answer(w, r, "text/plain; charset=utf-8", startingReason)
	default:
		w.Header().Set("Retry-After", strconv.Itoa(int(WaitLimit/time.Second)))
		answer(w, r, "application/problem+json", startingProblem)
	}
}

// answer writes a 503 that no cache keeps, with no body for HEAD.
func answer(w http.ResponseWriter, r *http.Request, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}
