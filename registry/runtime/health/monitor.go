package health

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// CheckTimeout is the one deadline of the checks of a sample, CheckInterval the wait between two samples,
// MaxObservationAge the age after which a sample no longer makes the service ready, from its start, and MaxChecks the
// most checks that a monitor takes.
const (
	CheckTimeout      = 500 * time.Millisecond
	CheckInterval     = time.Second
	MaxObservationAge = 2 * time.Second
	MaxChecks         = 16
)

// Check must honor cancellation. Checks run in order, with one shared deadline.
// A check must be read-only and must not retain private data in its result.
type Check func(context.Context) error

type observation struct {
	validUntil time.Time
	ctx        context.Context
	ready      bool
}

// Monitor samples dependencies independently of probe requests. It must not be
// copied. Its Run method can be called once. Create a new monitor after shutdown.
type Monitor struct {
	parent  context.Context
	checks  []Check
	started atomic.Bool
	state   atomic.Pointer[observation]
}

// NewMonitor returns the monitor of checks under parent, whose end makes the service not ready. It refuses a nil
// parent, a nil check and more than MaxChecks checks.
func NewMonitor(parent context.Context, checks ...Check) (*Monitor, error) {
	if parent == nil || len(checks) > MaxChecks {
		return nil, errors.New("invalid health monitor context or check count")
	}
	for _, check := range checks {
		if check == nil {
			return nil, errors.New("health check must not be nil")
		}
	}
	return &Monitor{parent: parent, checks: append([]Check(nil), checks...)}, nil
}

// NewDatabaseMonitor observes the shared connection pool. A successful ping
// proves connectivity only; it does not prove schema or external provider state.
func NewDatabaseMonitor(parent context.Context, db *sql.DB) (*Monitor, error) {
	if db == nil {
		return nil, errors.New("health monitor requires a database")
	}
	return NewMonitor(parent, db.PingContext)
}

// Run samples the checks until parent or the context of the monitor ends, and then clears the sample. It refuses a
// nil parent and a second call.
func (m *Monitor) Run(parent context.Context) error {
	if parent == nil {
		return errors.New("health monitor requires a run context")
	}
	if !m.started.CompareAndSwap(false, true) {
		return errors.New("health monitor can run only once")
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(m.parent, cancel)
	defer stop()
	defer cancel()
	defer m.state.Store(nil)
	for ctx.Err() == nil && m.parent.Err() == nil {
		started := time.Now()
		operation, end := context.WithTimeout(ctx, CheckTimeout)
		ready := true
		for _, check := range m.checks {
			if operation.Err() != nil || check(operation) != nil {
				ready = false
				break
			}
		}
		if operation.Err() != nil {
			ready = false
		}
		end()
		if ctx.Err() != nil || m.parent.Err() != nil {
			return nil
		}
		// Age starts before the checks. A late result cannot renew old evidence.
		m.state.Store(&observation{validUntil: started.Add(MaxObservationAge), ctx: ctx, ready: ready})
		timer := time.NewTimer(CheckInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

// Live reports that the HTTP process responds. Dependencies do not affect it.
func (m *Monitor) Live(w http.ResponseWriter, r *http.Request) { respond(w, r, true) }

// Ready fails before the first successful sample, after cancellation, and when
// evidence expires. It never starts a dependency call.
func (m *Monitor) Ready(w http.ResponseWriter, r *http.Request) {
	state := m.state.Load()
	ready := state != nil && state.ready && m.parent.Err() == nil && state.ctx.Err() == nil && time.Now().Before(state.validUntil)
	respond(w, r, ready)
}

// respond answers a probe: 200 ok or 503 unavailable, no-store, with no body for HEAD, and 405 with Allow for any
// method other than GET and HEAD.
func respond(w http.ResponseWriter, r *http.Request, ready bool) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	code, body := http.StatusOK, "ok\n"
	if !ready {
		code, body = http.StatusServiceUnavailable, "unavailable\n"
	}
	w.WriteHeader(code)
	if r.Method != "HEAD" {
		_, _ = io.WriteString(w, body)
	}
}
