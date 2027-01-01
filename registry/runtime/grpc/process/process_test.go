package process

import (
	"context"
	"errors"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/grpc/transport"
	"github.com/910-software-solutions/stego/registry/runtime/internal/failure"
)

func TestSupervisorBoundaries(t *testing.T) {
	check := func(t *testing.T, modes []string) {
		for _, mode := range modes {
			t.Run(mode, func(t *testing.T) {
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				release := make(chan struct{})
				joined := make(chan struct{})
				work := func(ctx context.Context, _ *startLimit, ready, stopping chan struct{}) error {
					defer close(joined)
					switch mode {
					case "return":
						return nil
					case "panic":
						panic("private-process panic")
					case "goexit":
						runtime.Goexit()
					case "startup-timeout":
						<-release
						return nil
					case "cleanup-timeout":
						close(ready)
						close(stopping)
						<-release
						return nil
					case "cancel":
						close(ready)
						cancel()
						<-ctx.Done()
						close(stopping)
						return nil
					}
					return errStuck
				}
				started := time.Now()
				got := exitCode(superviseWork(parent, 30*time.Millisecond, 30*time.Millisecond, work))
				expected := 1
				if mode == "return" || mode == "cancel" {
					expected = 0
				}
				if got != expected || time.Since(started) > time.Second {
					t.Fatal("supervisor failed", mode, got)
				}
				close(release)
				{
					select {
					case <-joined:
					case <-time.After(time.Second):
						t.Fatal("work did not join")
					}
				}
			})
		}
	}
	t.Run("ST-SUP-RC08-OC03-T01 The runtime process supervisor bounds startup and cleanup", func(t *testing.T) {
		check(t, []string{"startup-timeout", "cleanup-timeout", "cancel"})
	})
	t.Run("ST-SUP-RC08-OC04-T01 The runtime process supervisor survives a failing callback", func(t *testing.T) {
		check(t, []string{"panic", "goexit"})
	})
	check(t, []string{"return"})
}

type stubApplication struct{}

func (stubApplication) Register(grpc.ServiceRegistrar) error { return nil }
func (stubApplication) Close() error                         { return nil }

func TestOpenWaits(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	options := Options{Service: "records", Authenticate: func() (transport.Authenticate, error) {
		return func(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }, nil
	}}
	address := func(t *testing.T) string {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.Addr().String()
	}
	status := func(address, path string) int {
		client := &http.Client{Timeout: time.Second}
		response, err := client.Get("http://" + address + path)
		if err != nil {
			return 0
		}
		response.Body.Close()
		return response.StatusCode
	}
	t.Run("ST-SUP-RC08-OC02-T04 A process whose Open meets an outage stays alive and not ready, opens again, and ends with 0 when it is told to stop", func(t *testing.T) {
		monitor := address(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		tries := make(chan bool, 100)
		open := func(ctx context.Context) (Application, error) {
			deadline, ok := ctx.Deadline()
			tries <- ok && time.Until(deadline) <= 10*time.Second
			return nil, refused
		}
		done := make(chan error, 1)
		go func() { done <- processCommand(ctx, nil, monitor, open, options) }()
		for range 3 {
			select {
			case bounded := <-tries:
				if !bounded {
					t.Fatal("a try has no deadline of ten seconds")
				}
			case err := <-done:
				t.Fatal("the process ended in an outage", err)
			case <-time.After(5 * time.Second):
				t.Fatal("no next try")
			}
			if live, ready := status(monitor, "/livez"), status(monitor, "/readyz"); live != 200 || ready != 503 {
				t.Fatal("wrong probes in an outage", live, ready)
			}
		}
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("a stop in an outage failed the process", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the process did not stop")
		}
	})
	t.Run("ST-SUP-RC08-OC02-T05 An error that stays ends the process after one try, and the record names the stage and no text", func(t *testing.T) {
		tries := 0
		open := func(context.Context) (Application, error) {
			tries++
			return nil, errors.New("private-process password")
		}
		err := processCommand(context.Background(), nil, address(t), open, options)
		line := string(failure.Line(failure.Record{Service: "records", Event: "rpc.process.failed", Message: "RPC process failed"}, err))
		if exitCode(err) != 1 || tries != 1 || !strings.Contains(line, `"stego.stage":"process.open"`) || strings.Contains(line, "private-process") {
			t.Fatal("wrong end", exitCode(err), tries, line)
		}
	})
	t.Run("ST-SUP-RC08-OC02-T06 The start limit does not count a wait between two tries, and an Open that never returns ends the process", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		var try atomic.Int32
		open := func(context.Context) (Application, error) {
			if try.Add(1) <= 3 {
				return nil, refused
			}
			<-release
			return nil, refused
		}
		began := time.Now()
		err := superviseWork(context.Background(), 20*time.Millisecond, 20*time.Millisecond, func(ctx context.Context, limit *startLimit, _, _ chan struct{}) error {
			_, err := openWaiting(ctx, open, limit)
			return err
		})
		line := string(failure.Line(failure.Record{}, err))
		if exitCode(err) != 1 || try.Load() != 4 || time.Since(began) > 5*time.Second || !strings.Contains(line, `"stego.stage":"process.open"`) {
			t.Fatal("wrong end", err, try.Load(), line)
		}
	})
	t.Run("ST-SUP-RC08-OC04-T06 The record of a callback that never returns names the callback that runs", func(t *testing.T) {
		for stage, c := range map[string]struct {
			open    Open
			options Options
		}{
			"process.authenticator": {func(context.Context) (Application, error) { return stubApplication{}, nil }, Options{Service: "records", Authenticate: func() (transport.Authenticate, error) { select {} }}},
			"process.open":          {func(context.Context) (Application, error) { select {} }, options},
			"process.register":      {func(context.Context) (Application, error) { return stuckApplication{}, nil }, options},
		} {
			err := superviseWork(context.Background(), 100*time.Millisecond, 20*time.Millisecond, func(ctx context.Context, limit *startLimit, ready, stopping chan struct{}) error {
				return run(ctx, c.open, c.options, limit, ready, stopping)
			})
			if line := string(failure.Line(failure.Record{}, err)); !strings.Contains(line, `"stego.stage":"`+stage+`"`) {
				t.Error("want the stage", stage, "in", line)
			}
		}
	})
	t.Run("ST-SUP-RC08-OC02-T07 An application that Open gives after its time is closed, and Open runs again", func(t *testing.T) {
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		late, kept := &countedApplication{}, &countedApplication{}
		try := 0
		got, err := openWaiting(context.Background(), func(ctx context.Context) (Application, error) {
			try++
			if try == 1 {
				<-ctx.Done()
				return late, nil
			}
			return kept, nil
		}, &startLimit{timer: timer, each: 20 * time.Millisecond})
		if err != nil || got != Application(kept) || late.closed != 1 || kept.closed != 0 {
			t.Fatal("wrong application", err, late.closed, kept.closed)
		}
	})
}

type stuckApplication struct{ stubApplication }

func (stuckApplication) Register(grpc.ServiceRegistrar) error { select {} }

type countedApplication struct {
	stubApplication
	closed int
}

func (a *countedApplication) Close() error { a.closed++; return nil }
