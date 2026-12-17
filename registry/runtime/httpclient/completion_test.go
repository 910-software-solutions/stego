package httpclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type completionTransport func(*http.Request) (*http.Response, error)

func (f completionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cancellationBody struct {
	cancel context.CancelFunc
	closed atomic.Bool
}

func (b *cancellationBody) Read(p []byte) (int, error) {
	b.cancel()
	return copy(p, "private-provider-body"), io.EOF
}
func (b *cancellationBody) Close() error { b.closed.Store(true); return nil }

func TestResponseCompletionRejectsCanceledContext(t *testing.T) {
	t.Run("ST-SUP-RC10-OC08-T01 The runtime HTTPS client returns no data when the caller cancels during the response read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		body := &cancellationBody{cancel: cancel}
		c := &Client{
			lifetime: context.Background(),
			base:     &url.URL{Scheme: "https", Host: "provider.example"},
			permits:  make(chan struct{}, MaxConcurrentRequests),
			http: &http.Client{Transport: completionTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body}, nil
			})},
		}
		response, err := c.Do(ctx, "GET", "/record", nil, nil)
		if err == nil || response.StatusCode != 0 || len(response.Body) != 0 {
			t.Fatal("cancellation during response completion returned success or response data")
		}
		if !body.closed.Load() || len(c.permits) != 0 {
			t.Fatal("canceled completion retained the response body or request capacity")
		}
	})
}

// handClock is a caller context whose time limit ends only when the test calls expire. It gives the derived context of
// the client the end at once, in the goroutine that calls expire, through AfterFunc (the afterFuncer of package
// context), so the order of the end and the reads of the client is fixed.
type handClock struct {
	mu    sync.Mutex
	done  chan struct{}
	ended bool
	funcs []func()
}

func newHandClock() *handClock                   { return &handClock{done: make(chan struct{})} }
func (c *handClock) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *handClock) Done() <-chan struct{}       { return c.done }
func (c *handClock) Value(any) any               { return nil }
func (c *handClock) AfterFunc(f func()) (stop func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.funcs = append(c.funcs, f)
	return func() bool { return false }
}
func (c *handClock) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return context.DeadlineExceeded
	}
	return nil
}
func (c *handClock) expire() {
	c.mu.Lock()
	c.ended = true
	close(c.done)
	funcs := c.funcs
	c.mu.Unlock()
	for _, f := range funcs {
		f()
	}
}

// limitBody gives size bytes of 'x'. When the bytes read so far pass MaxResponseBytes, it ends the hand clock and
// still returns that read whole; with stall, its first read ends the clock and returns the error of an ended read.
type limitBody struct {
	clock  *handClock
	size   int
	stall  bool
	read   int
	reads  int
	closed atomic.Bool
}

func (b *limitBody) Read(p []byte) (int, error) {
	b.reads++
	if b.stall {
		b.clock.expire()
		return 0, context.DeadlineExceeded
	}
	if b.read >= b.size {
		return 0, io.EOF
	}
	n := min(len(p), b.size-b.read)
	for i := range n {
		p[i] = 'x'
	}
	b.read += n
	if b.read > MaxResponseBytes {
		b.clock.expire()
	}
	return n, nil
}
func (b *limitBody) Close() error { b.closed.Store(true); return nil }

func TestResponseLimitOutcome(t *testing.T) {
	t.Run("ST-SUP-RC10-OC02-T02 The runtime HTTPS client reports a response body above its limit as a response failure, not a deadline, when the time limit ends during or after its read", func(t *testing.T) {
		for _, item := range []struct {
			name      string
			length    int64
			stall     bool
			wantReads bool
		}{
			// The service declares a length above the limit and then sends its body slower than the time limit.
			{"declared", MaxResponseBytes + 1, true, false},
			// The service declares no length; the time limit ends just after the read that passes the limit.
			{"undeclared", -1, false, true},
		} {
			t.Run(item.name, func(t *testing.T) {
				clock := newHandClock()
				body := &limitBody{clock: clock, size: MaxResponseBytes + 1, stall: item.stall}
				var class string
				var status, finished int
				c := &Client{
					lifetime: context.Background(),
					base:     &url.URL{Scheme: "https", Host: "provider.example"},
					permits:  make(chan struct{}, MaxConcurrentRequests),
					trace: func(ctx context.Context, _ string) (context.Context, func(http.Header) http.Header, func(int, string)) {
						return ctx, func(h http.Header) http.Header { return h }, func(s int, k string) { status, class = s, k; finished++ }
					},
					http: &http.Client{Transport: completionTransport(func(*http.Request) (*http.Response, error) {
						return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: item.length, Body: body}, nil
					})},
				}
				response, err := c.Do(clock, "GET", "/record", nil, nil)
				if err == nil || errors.Is(err, ErrDeadline) || response.StatusCode != 0 || len(response.Body) != 0 {
					t.Fatalf("a body above the limit returned %v, status %d and %d bytes", err, response.StatusCode, len(response.Body))
				}
				if finished != 1 || class != "response" || status != 200 {
					t.Fatalf("the request ended %d times with class %q and status %d, not once with response and 200", finished, class, status)
				}
				if (body.reads > 0) != item.wantReads || !body.closed.Load() || len(c.permits) != 0 {
					t.Fatalf("%d body reads, body closed %v, %d permits held", body.reads, body.closed.Load(), len(c.permits))
				}
				if clock.Err() == nil && item.wantReads {
					t.Fatal("the hand clock did not end in the read")
				}
			})
		}
	})
}
