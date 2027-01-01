package health

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// state is an error of the database with a SQLSTATE.
type state string

func (s state) Error() string    { return "SQLSTATE " + string(s) }
func (s state) SQLState() string { return string(s) }

// marked is an error that says itself whether it ends.
type marked bool

func (m marked) Error() string      { return "marked" }
func (m marked) Transient() bool    { return bool(m) }
func (m marked) CauseClass() string { return "marked_class" }

// fault is an outage with the parts of a failure record.
type fault struct {
	class, object string
	err           error
}

func (f *fault) Error() string       { return "CANARY" }
func (f *fault) Unwrap() error       { return f.err }
func (f *fault) FaultClass() string  { return f.class }
func (f *fault) FaultObject() string { return f.object }
func (f *fault) FaultRemedy() string { return "remedy of " + f.object }

func dialError(cause error) error {
	return fmt.Errorf("open: %w", &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", cause)})
}

func TestTransient(t *testing.T) {
	t.Run("ST-SUP-RP14-LC26-T03 Only an outage of the list ends by itself, and an error that the classification does not know stops the start", func(t *testing.T) {
		for _, c := range []struct {
			name      string
			err       error
			class     string
			transient bool
		}{
			{"a refused connection", dialError(syscall.ECONNREFUSED), "connection_refused", true},
			{"a reset connection", dialError(syscall.ECONNRESET), "connection_reset", true},
			{"a connection that ended in a message", fmt.Errorf("read: %w", io.ErrUnexpectedEOF), "connection_closed", true},
			{"a closed connection", io.EOF, "connection_closed", true},
			{"a bad connection of the pool", driver.ErrBadConn, "connection_closed", true},
			{"a call on a session that ended", fmt.Errorf("begin: %w", endedSession(t)), "connection_closed", true},
			{"a call on a session that was never open", new(pgconn.PgConn).Ping(t.Context()), "", false},
			{"a host that is not reachable", dialError(syscall.EHOSTUNREACH), "network_unreachable", true},
			{"a network that is not reachable", dialError(syscall.ENETUNREACH), "network_unreachable", true},
			{"a name that does not resolve", &net.DNSError{Err: "no such host", IsNotFound: true}, "name_not_resolved", true},
			{"a time limit", context.DeadlineExceeded, "timeout", true},
			{"a time limit of a socket", os.ErrDeadlineExceeded, "timeout", true},
			{"57P03", state("57P03"), "database_starting", true},
			{"57P01", state("57P01"), "admin_shutdown", true},
			{"57P02", state("57P02"), "crash_shutdown", true},
			{"53300", state("53300"), "too_many_connections", true},
			{"08006", state("08006"), "connection_failed", true},
			{"53100", state("53100"), "insufficient_resources", true},
			{"55P03", state("55P03"), "lock_timeout", true},
			{"08P01, a protocol violation", state("08P01"), "protocol_violation", false},
			{"28P01, a wrong password", state("28P01"), "authentication_failed", false},
			{"28000, a role that may not log in", state("28000"), "authentication_failed", false},
			{"3D000, no database of the name", state("3D000"), "database_not_found", false},
			{"42501, a grant that is missing", state("42501"), "database", false},
			{"25006, a server that only reads", state("25006"), "database", false},
			{"a refusal of the server after a refused address", errors.Join(dialError(syscall.ECONNREFUSED), state("28P01")), "authentication_failed", false},
			{"an unknown authority", fmt.Errorf("%w", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), "certificate_refused", false},
			{"an expired certificate in a closed connection", errors.Join(x509.CertificateInvalidError{Reason: x509.Expired}, io.EOF), "certificate_refused", false},
			{"a certificate of another host", x509.HostnameError{Certificate: &x509.Certificate{}}, "certificate_refused", false},
			{"a TLS alert of the server", &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, "", false},
			{"a port that no process may open", dialError(syscall.EACCES), "", false},
			{"an error that says that it ends", marked(true), "marked_class", true},
			{"an error that says that it stays, around an outage", fmt.Errorf("%w: %w", marked(false), io.EOF), "connection_closed", false},
			{"the end of a call", context.Canceled, "", false},
			{"any other error", errors.New("other"), "", false},
			{"no error", nil, "", false},
		} {
			class, transient := outage(c.err)
			if class != c.class || transient != c.transient || Transient(c.err) != c.transient {
				t.Errorf("%s gives %q, %v, want %q, %v", c.name, class, transient, c.class, c.transient)
			}
		}
	})
}

// endedSession gives the error of the driver for a call on a PostgreSQL session that ended.
func endedSession(t *testing.T) error {
	t.Helper()
	config, err := pgconn.ParseConfig("postgres://runtime@127.0.0.1/database?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	_ = server.Close()
	session, err := pgconn.Construct(&pgconn.HijackedConn{Conn: client, Config: config, Frontend: pgproto3.NewFrontend(client, client)})
	if err != nil {
		t.Fatal(err)
	}
	_ = session.Close(t.Context())
	return session.Ping(t.Context())
}

// waited is a waiter on a clock of its own, whose jitter gives the whole limit, with the limits that it drew.
func waited(limits *[]time.Duration) *waiter {
	w := newWaiter()
	clock := time.Unix(0, 0)
	w.now = func() time.Time { return clock }
	w.jitter = func(limit time.Duration) time.Duration { *limits = append(*limits, limit); return limit }
	w.sleep = func(_ context.Context, d time.Duration) { clock = clock.Add(d) }
	return w
}

// captured runs run with the runtime's JSON handler as the default of log/slog and gives the lines of the waits.
func captured(t *testing.T, run func()) []map[string]any {
	t.Helper()
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(otel.NewSlogHandler(&logs)))
	run()
	slog.SetDefault(before)
	if strings.Contains(logs.String(), "CANARY") {
		t.Errorf("a line holds the text of an error: %s", logs.String())
	}
	var lines []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var record struct {
			Event      string         `json:"event.name"`
			Attributes map[string]any `json:"attributes"`
		}
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the line is no JSON: %s", line)
		}
		if record.Event == WaitEvent {
			lines = append(lines, record.Attributes)
		}
	}
	return lines
}

func TestAwait(t *testing.T) {
	refusedPart := &fault{class: "spicedb.connection", object: "spicedb", err: syscall.ECONNREFUSED}
	none := func(int) {}

	t.Run("ST-SUP-RP14-LC26-T04 A start tries again without end after a wait that grows with full jitter to 5 s, and stops at once for an error that stays", func(t *testing.T) {
		var limits []time.Duration
		tries := 0
		value, err := await(context.Background(), waited(&limits), nil, none, func(context.Context) (int, error) {
			if tries++; tries <= 200 {
				return 0, refusedPart
			}
			return 7, nil
		})
		if err != nil || value != 7 || tries != 201 {
			t.Fatalf("the wait gave %d, %v after %d tries, want 7 after 201", value, err, tries)
		}
		want := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
		for i, limit := range want {
			if limits[i] != limit {
				t.Errorf("the limits of the waits are %v, want %v", limits[:len(want)], want)
				break
			}
		}
		// Full jitter: a wait is any time from zero to its limit.
		low, high := WaitLimit, time.Duration(0)
		jitter := newWaiter().jitter
		for range 2000 {
			d := jitter(WaitLimit)
			if d < 0 || d > WaitLimit {
				t.Fatalf("the jitter gave %v, want 0 to %v", d, WaitLimit)
			}
			low, high = min(low, d), max(high, d)
		}
		if low > WaitLimit/10 || high < WaitLimit*9/10 {
			t.Errorf("2000 waits are from %v to %v, want the whole range to %v", low, high, WaitLimit)
		}
		tries = 0
		stays := &fault{class: "database.authentication", object: "database", err: state("28P01")}
		if _, err := await(context.Background(), waited(&limits), nil, none, func(context.Context) (int, error) { tries++; return 0, stays }); err != stays || tries != 1 {
			t.Errorf("an error that stays gave %v after %d tries, want the error after 1", err, tries)
		}
	})

	t.Run("ST-SUP-RP14-LC26-T05 A wait logs the first try that failed, a new fault class, and then one line a minute for each", func(t *testing.T) {
		var limits []time.Duration
		w := waited(&limits)
		other := &fault{class: "database.connection", object: "database", err: state("57P03")}
		tries := 0
		lines := captured(t, func() {
			_, _ = await(context.Background(), w, func(error) string { return "service.start.spicedb" }, none, func(context.Context) (int, error) {
				tries++
				switch {
				case w.now().After(time.Unix(600, 0)):
					return 1, nil
				case tries%7 == 0:
					return 0, other
				}
				return 0, refusedPart
			})
		})
		// Ten minutes with two reasons that change all the time: at most 1 and 10 lines of each.
		if len(lines) < 18 || len(lines) > 22 {
			t.Errorf("a wait of ten minutes with two reasons wrote %d lines in %d tries, want about 20", len(lines), tries)
		}
		first := lines[0]
		for key, want := range map[string]any{"stego.stage": "service.start.spicedb", "stego.fault": "spicedb.connection", "stego.object": "spicedb",
			"stego.remedy": "remedy of spicedb", "stego.cause": "connection_refused", "stego.tries": float64(1), "stego.next_try_ms": float64(250)} {
			if first[key] != want {
				t.Errorf("the line of the first try has %s %v, want %v: %v", key, first[key], want, first)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC26-T06 A wait ends at once with ErrStopped when the process stops, also in a try and for an error that stays", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		began := time.Now()
		go func() { time.Sleep(50 * time.Millisecond); cancel() }()
		w := newWaiter()
		w.jitter = func(time.Duration) time.Duration { return time.Hour }
		if _, err := await(ctx, w, nil, none, func(context.Context) (int, error) { return 0, refusedPart }); err != ErrStopped || time.Since(began) > 5*time.Second {
			t.Errorf("a wait that the process stops gave %v after %v, want ErrStopped at once", err, time.Since(began))
		}
		ctx, cancel = context.WithCancel(context.Background())
		if _, err := Await(ctx, nil, none, func(ctx context.Context) (int, error) { cancel(); <-ctx.Done(); return 0, errors.New("other") }); err != ErrStopped {
			t.Errorf("a try that the process stops gave %v, want ErrStopped", err)
		}
		if _, err := Await(ctx, nil, none, func(context.Context) (int, error) { t.Error("a try ran after the process stopped"); return 0, nil }); err != ErrStopped {
			t.Errorf("a wait of a stopped process gave %v, want ErrStopped", err)
		}
	})

	t.Run("ST-SUP-RP14-LC26-T07 A try that does not end in time is an outage, its late value is released, and a value keeps its context", func(t *testing.T) {
		w := newWaiter()
		w.try = 20 * time.Millisecond
		w.jitter = func(time.Duration) time.Duration { return 0 }
		tries, released := 0, []int{}
		var kept context.Context
		var value int
		var err error
		lines := captured(t, func() {
			value, err = await(context.Background(), w, nil, func(v int) { released = append(released, v) }, func(ctx context.Context) (int, error) {
				tries++
				switch tries {
				case 1:
					<-ctx.Done()
					return 0, ctx.Err()
				case 2:
					<-ctx.Done()
					return 2, nil
				}
				kept = ctx
				return 3, nil
			})
		})
		if err != nil || value != 3 || len(released) != 1 || released[0] != 2 {
			t.Fatalf("the wait gave %d, %v and released %v, want 3 and the late value 2 released", value, err, released)
		}
		if len(lines) != 1 || lines[0]["stego.cause"] != "timeout" {
			t.Errorf("the lines of the tries that did not end are %v, want one with the cause timeout", lines)
		}
		time.Sleep(2 * w.try)
		if kept.Err() != nil {
			t.Error("the time limit of a try ended the context of its value")
		}
	})

	t.Run("ST-SUP-RP14-LC26-T11 The time limit is that of one step, so a slow start of many steps ends, and a refusal that comes after the limit stops the start", func(t *testing.T) {
		quick := func() *waiter {
			w := newWaiter()
			w.try, w.jitter = 200*time.Millisecond, func(time.Duration) time.Duration { return 0 }
			return w
		}
		tries := 0
		value, err := await(context.Background(), quick(), nil, none, func(ctx context.Context) (int, error) {
			tries++
			// The steps together take twice the limit, and some of them end at the same time.
			for range 8 {
				select {
				case <-time.After(50 * time.Millisecond):
				case <-ctx.Done():
					return 0, ctx.Err()
				}
				var steps sync.WaitGroup
				for range 4 {
					steps.Go(func() { Progress(ctx) })
				}
				steps.Wait()
			}
			return 5, nil
		})
		if err != nil || value != 5 || tries != 1 {
			t.Errorf("a start of eight steps gave %d, %v after %d tries, want 5 after 1", value, err, tries)
		}
		for _, stays := range []error{&fault{class: "database.authentication", object: "database", err: state("28P01")}, x509.UnknownAuthorityError{}} {
			tries = 0
			if _, err := await(context.Background(), quick(), nil, none, func(ctx context.Context) (int, error) {
				if tries++; tries > 3 {
					return 0, errors.New("the start tried again")
				}
				<-ctx.Done()
				return 0, stays
			}); err != stays || tries != 1 {
				t.Errorf("a refusal after the time limit gave %v after %d tries, want the refusal after 1", err, tries)
			}
		}
		// A context of no try, and a try that ended, take the call and do nothing.
		Progress(context.Background())
		var ended context.Context
		_, _ = await(context.Background(), quick(), nil, none, func(ctx context.Context) (int, error) { ended = ctx; return 1, nil })
		Progress(ended)
		time.Sleep(300 * time.Millisecond)
		if ended.Err() != nil {
			t.Error("a step that is told after the end of its try ended the context of the value")
		}
	})

	t.Run("ST-SUP-RP14-LC26-T08 A thousand tries leave no goroutine and no timer", func(t *testing.T) {
		before := runtime.NumGoroutine()
		var limits []time.Duration
		tries := 0
		_, _ = await(context.Background(), waited(&limits), nil, none, func(context.Context) (int, error) {
			if tries++; tries > 1000 {
				return 1, nil
			}
			return 0, refusedPart
		})
		if after := runtime.NumGoroutine(); after > before+2 {
			t.Errorf("%d goroutines after 1000 tries, %d before", after, before)
		}
	})
}

func TestGate(t *testing.T) {
	t.Run("ST-SUP-RP30-LC01-T01 The gate answers the probes and holds back each route until the service is built", func(t *testing.T) {
		gate := &Gate{}
		ask := func(method, path string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			gate.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader("{}")))
			return w
		}
		for _, method := range []string{"GET", "HEAD"} {
			if w := ask(method, "/livez"); w.Code != http.StatusOK || (method == "HEAD") != (w.Body.Len() == 0) {
				t.Errorf("%s /livez gave %d %q, want 200", method, w.Code, w.Body)
			}
			for _, path := range []string{"/readyz", "/readyz/modes"} {
				if w := ask(method, path); w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" ||
					method == "GET" && w.Body.String() != startingReason || method == "HEAD" && w.Body.Len() != 0 {
					t.Errorf("%s %s gave %d %q, want 503 with the fixed reason", method, path, w.Code, w.Body)
				}
			}
		}
		for _, c := range [][2]string{{"GET", "/api/v1/orders"}, {"POST", "/api/v1/orders"}, {"DELETE", "/"}, {"GET", "/livez/x"}, {"GET", "/readyz/"}} {
			w := ask(c[0], c[1])
			var problem struct{ Status int }
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "5" || w.Header().Get("Content-Type") != "application/problem+json" ||
				json.Unmarshal(w.Body.Bytes(), &problem) != nil || problem.Status != http.StatusServiceUnavailable {
				t.Errorf("%s %s gave %d, %v, %q, want a 503 problem with Retry-After", c[0], c[1], w.Code, w.Header(), w.Body)
			}
		}
		gate.Open(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
		for _, path := range []string{"/livez", "/readyz", "/api/v1/orders"} {
			if w := ask("GET", path); w.Code != http.StatusTeapot {
				t.Errorf("after Open, %s gave %d, want the answer of the service", path, w.Code)
			}
		}
	})
}
