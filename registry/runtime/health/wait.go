package health

import (
	"context"
	"crypto/x509"
	"database/sql/driver"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// This file is the wait of a start for a part that is away, such as the database or SpiceDB. The rule is one line:
// stop when only a person can repair it, and wait, alive and not ready, when it repairs itself. Await runs a step of
// the start until it passes, and tries again only after an error that Transient knows as an outage that ends by
// itself. So an error that it does not know stops the start.

// The bounds of the wait. The wait before a try is a random time from zero to a limit (full jitter), so the replicas
// of a service do not all ask a part that comes back at one moment. The limit starts at WaitFirst and doubles to
// WaitLimit: a part that restarts is found at once, and after a long outage a process is ready at most WaitLimit and
// one try after the part. TryTimeout ends a try whose part answers nothing, such as a host that drops each packet;
// it is above ReachTimeout of the service runtime and the 15 s of the slowest step of a browser service. It is the
// limit of one step of a try: a try of more than one step tells each step that passed (Progress), so a database that
// is slow and sound never makes a start build again without end.
const (
	WaitFirst  = 250 * time.Millisecond
	WaitLimit  = 5 * time.Second
	TryTimeout = 30 * time.Second
	// WaitLogEvery is the least time between two lines of one reason of a wait.
	WaitLogEvery = time.Minute
)

// The events of a wait: a try that failed (WARN) and the end of a wait (INFO).
const (
	WaitEvent    = "service.start.waiting"
	WaitEndEvent = "service.start.wait_ended"
)

// ErrStopped is the error of a wait that the end of its context stopped, as when the process gets SIGTERM. It is no
// fault: the process ends with the exit code 0.
var ErrStopped = errors.New("health: the process was told to stop while its start waited")

// errTryTimeout is a try that did not end within TryTimeout.
type errTryTimeout struct{ err error }

func (e *errTryTimeout) Error() string {
	return "health: the try did not end in time: " + e.err.Error()
}
func (e *errTryTimeout) Unwrap() error      { return e.err }
func (e *errTryTimeout) Transient() bool    { return true }
func (e *errTryTimeout) CauseClass() string { return "timeout" }

// FaultRemedy gives the remedy of the part that did not answer, when its error names one.
func (e *errTryTimeout) FaultRemedy() string {
	var remedied interface{ FaultRemedy() string }
	if errors.As(e.err, &remedied) && remedied.FaultRemedy() != "" {
		return remedied.FaultRemedy()
	}
	return "one step of the start did not end within its time limit; the process waits, not ready, and tries again. When it does not pass, look at the load and the network of the database, SpiceDB and the sign-in provider"
}

// Transient tells whether err is an outage that ends by itself, so the same call with the same settings can pass
// later. An error that says it itself, with a method Transient() bool, decides. Else it is true only for a cause of
// this list: a connection that was refused, reset, aborted or closed, a host or a network that is not reachable, a
// host name that does not resolve, a time limit that passed, and a SQLSTATE of a server that cannot serve now
// (transientState). It is false for a certificate that is refused, whatever else the chain holds, for each other
// SQLSTATE, such as a wrong password, and for each error that it does not know. tenant.Unavailable, which tells a
// request that the database cannot serve it, takes more: a start that tries again must not hide a fault that stays.
func Transient(err error) bool {
	_, transient := outage(err)
	return transient
}

// CauseClass gives the fixed class of the cause of err, in the words of the failure record of a process, or empty for
// a cause that has none. It holds no text of err.
func CauseClass(err error) string {
	class, _ := outage(err)
	return class
}

// outage gives the fixed class of the cause of err, in the words of the failure record of the process, and whether
// err is an outage that ends by itself. The class is empty for a cause that has none.
func outage(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	class, transient := cause(err)
	var marked interface{ Transient() bool }
	if !errors.As(err, &marked) {
		return class, transient
	}
	if class == "" {
		var classed interface{ CauseClass() string }
		if errors.As(err, &classed) {
			class = classed.CauseClass()
		}
	}
	return class, marked.Transient()
}

// cause reads the class and the kind of a cause of the database, the network or a certificate.
func cause(err error) (string, bool) {
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if errors.As(err, &authority) || errors.As(err, &invalid) || errors.As(err, &hostname) {
		return "certificate_refused", false
	}
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) && coded.SQLState() != "" {
		return transientState(coded.SQLState())
	}
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused", true
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE):
		return "connection_reset", true
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed), errors.Is(err, driver.ErrBadConn), closedSession(err):
		return "connection_closed", true
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTDOWN), errors.Is(err, syscall.ENETDOWN):
		return "network_unreachable", true
	case errors.As(err, &dns):
		// A name that does not exist now can exist soon: the record of a Service or of a database that an operator
		// makes comes after the pod that asks for it, and a resolver caches the answer that there is none.
		return "name_not_resolved", true
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT),
		errors.As(err, &network) && network.Timeout():
		return "timeout", true
	}
	return "", false
}

// closedSession tells whether err is that of a call on a PostgreSQL session that ended before the call, as when the
// database goes away between two calls. The driver gives an error of an unexported type for it, which tells that
// nothing was sent and has a fixed text. Its other texts, such as "conn busy", are faults of the program.
func closedSession(err error) bool {
	var unsent interface {
		error
		SafeToRetry() bool
	}
	return errors.As(err, &unsent) && unsent.SafeToRetry() && unsent.Error() == "conn closed"
}

// transientState gives the class of a SQLSTATE and whether it ends by itself: a connection that failed (08, but not
// 08P01, a protocol violation, which the same call gives again), a server that starts, stops or restarts (57P01,
// 57P02, 57P03, 57P05), a server with no free connection, disk or memory (53), and a statement that another session
// or its time limit ended (55P03, 57014, 40001, 40P01), as while the migration job runs. A database that does not
// exist (3D000) and a refused login (28) are answers of a server that serves, so they stop the start.
func transientState(code string) (string, bool) {
	switch code {
	case "08P01":
		return "protocol_violation", false
	case "57P03":
		return "database_starting", true
	case "57P01":
		return "admin_shutdown", true
	case "57P02":
		return "crash_shutdown", true
	case "57P05":
		return "connection_closed", true
	case "53300":
		return "too_many_connections", true
	case "55P03":
		return "lock_timeout", true
	case "57014":
		return "statement_timeout", true
	case "40001":
		return "serialization_failure", true
	case "40P01":
		return "deadlock", true
	case "3D000":
		return "database_not_found", false
	}
	switch {
	case strings.HasPrefix(code, "08"):
		return "connection_failed", true
	case strings.HasPrefix(code, "53"):
		return "insufficient_resources", true
	case strings.HasPrefix(code, "28"):
		return "authentication_failed", false
	}
	return "database", false
}

// waiter holds the clock, the sleep and the jitter of a wait, which a test gives, and what the wait logged.
type waiter struct {
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration)
	jitter func(limit time.Duration) time.Duration
	limit  time.Duration
	try    time.Duration
	whole  bool // try is the limit of a whole try, and 0 is no limit
	logged map[string]time.Time
}

func newWaiter() *waiter {
	return &waiter{now: time.Now, try: TryTimeout, limit: WaitFirst, logged: map[string]time.Time{},
		jitter: func(limit time.Duration) time.Duration { return rand.N(limit + 1) },
		sleep: func(ctx context.Context, d time.Duration) {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
		}}
}

// Await runs try until it passes and gives its value. After an error that Transient knows it waits and tries again,
// without end; any other error it gives at once. stage gives the stage of an error for the log line of a try that
// failed, or empty. Each try must close what it opened when it fails; release closes a value that came after the
// time limit of its try. When ctx ends, Await gives ErrStopped at once after the try that runs.
//
// The context of a try ends with ctx, and with the time limit only while the try runs, so a value may keep it. The
// time limit is that of one step: a try of more than one step calls Progress after each step that passed.
func Await[T any](ctx context.Context, stage func(error) string, release func(T), try func(context.Context) (T, error)) (T, error) {
	return await(ctx, newWaiter(), stage, release, try)
}

// AwaitWhole is Await with limit as the time limit of a whole try, which Progress does not begin again; 0 is no
// limit. It is for a try that runs code of the application: the limit is then the promise of the process and not of
// that code. With a limit, the context of a try has it as its deadline and ends when the try returns, so a value must
// not keep it.
func AwaitWhole[T any](ctx context.Context, limit time.Duration, stage func(error) string, release func(T), try func(context.Context) (T, error)) (T, error) {
	w := newWaiter()
	w.try, w.whole = limit, true
	return await(ctx, w, stage, release, try)
}

func await[T any](ctx context.Context, w *waiter, stage func(error) string, release func(T), try func(context.Context) (T, error)) (T, error) {
	var none T
	began, tries := w.now(), 0
	for {
		if ctx.Err() != nil {
			return none, ErrStopped
		}
		tries++
		value, err := once(ctx, w, release, try)
		if err == nil {
			if tries > 1 {
				slog.InfoContext(ctx, "health: the start goes on, as the part that it waited for is back", otel.SlogEventKey, WaitEndEvent,
					"tries", tries, "waited_ms", w.now().Sub(began).Milliseconds())
			}
			return value, nil
		}
		if ctx.Err() != nil {
			return none, ErrStopped
		}
		if !Transient(err) {
			return none, err
		}
		wait := w.jitter(w.limit)
		w.limit = min(2*w.limit, WaitLimit)
		w.log(ctx, err, stage, tries, wait)
		w.sleep(ctx, wait)
	}
}

// Progress tells that a step of the try of ctx passed, so the time limit of the try begins again for the next step.
// It does nothing for a context that is not of a try of Await, and after the end of the try.
func Progress(ctx context.Context) {
	if limit, ok := ctx.Value(tryLimitKey{}).(*tryLimit); ok {
		limit.again()
	}
}

type tryLimitKey struct{}

// tryLimit is the time limit of one step of a try. It ends the context of the try once, and never after the try.
type tryLimit struct {
	mu       sync.Mutex
	limit    time.Duration
	timer    *time.Timer
	over     bool // the limit ended the try
	finished bool // the try ended first
}

func newTryLimit(limit time.Duration, cancel context.CancelFunc) *tryLimit {
	l := &tryLimit{limit: limit}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.timer = time.AfterFunc(limit, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !l.finished {
			l.over = true
			cancel()
		}
	})
	return l
}

func (l *tryLimit) again() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.finished && !l.over && l.timer.Stop() {
		l.timer.Reset(l.limit)
	}
}

// finish ends the limit and tells whether the try ended in time.
func (l *tryLimit) finish() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.timer.Stop()
	l.finished = true
	return !l.over
}

// once runs one try under its time limit.
func once[T any](ctx context.Context, w *waiter, release func(T), try func(context.Context) (T, error)) (T, error) {
	var none T
	if w.whole && w.try == 0 {
		value, err := try(ctx)
		if err != nil {
			return none, err
		}
		return value, nil
	}
	if w.whole {
		tryCtx, cancel := context.WithTimeout(ctx, w.try)
		defer cancel()
		value, err := try(tryCtx)
		return ended(tryCtx.Err() == nil || ctx.Err() != nil, value, err, release)
	}
	// The context outlives a try that passed, as its value can hold it; it ends with ctx.
	tryCtx, cancel := context.WithCancel(ctx)
	step := newTryLimit(w.try, cancel)
	value, err := try(context.WithValue(tryCtx, tryLimitKey{}, step))
	value, err = ended(step.finish() || ctx.Err() != nil, value, err, release)
	if err != nil {
		cancel()
	}
	return value, err
}

// ended gives the result of a try that returned value and err, in its time or after its time limit: then an answer
// that stays is the error, and everything else is an outage, whose late value release closes.
func ended[T any](inTime bool, value T, err error, release func(T)) (T, error) {
	var none T
	switch {
	case inTime && err == nil:
		return value, nil
	case inTime, refused(err):
		return none, err
	case err == nil:
		release(value)
		err = context.DeadlineExceeded
	}
	return none, &errTryTimeout{err: err}
}

// refused tells whether err, which came after the time limit of its try, is an answer that stays, such as a refused
// setting or a wrong password, and not only the end of the context. An error with no class of its own can be the end
// of the context in the words of a driver, so the start tries again.
func refused(err error) bool {
	if err == nil || Transient(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch class, _ := outage(err); class {
	case "", "canceled", "connection_failed":
		return false
	}
	return true
}

// log writes one line for a try that failed: the first of a reason, and then at most one in WaitLogEvery for each
// reason, so an outage of hours does not fill the log. The line names the stage, the fault class, the object, the
// remedy and the cause class, fixed names and texts with no value, and the time to the next try.
func (w *waiter) log(ctx context.Context, err error, stage func(error) string, tries int, wait time.Duration) {
	class, _ := outage(err)
	attrs := []any{otel.SlogEventKey, WaitEvent}
	add := func(key, value string) {
		if value != "" {
			attrs = append(attrs, key, value)
		}
	}
	if stage != nil {
		add("stage", stage(err))
	}
	var fault interface {
		FaultClass() string
		FaultObject() string
	}
	reason := class
	if errors.As(err, &fault) {
		add("fault", fault.FaultClass())
		add("object", fault.FaultObject())
		// A part that is away can fail in more than one way, such as a connection that is once refused and once reset:
		// the reason is the fault class of the part, and not the cause.
		reason = fault.FaultClass() + " " + fault.FaultObject()
	}
	var remedied interface{ FaultRemedy() string }
	if errors.As(err, &remedied) {
		add("remedy", remedied.FaultRemedy())
	}
	add("cause", class)
	now := w.now()
	if last, ok := w.logged[reason]; ok && now.Sub(last) < WaitLogEvery {
		return
	}
	w.logged[reason] = now
	attrs = append(attrs, "tries", tries, "next_try_ms", wait.Milliseconds())
	slog.WarnContext(ctx, "health: a part that the start needs is away; the process stays alive and not ready, and tries again", attrs...)
}
