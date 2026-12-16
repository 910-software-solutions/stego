package process

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/grpc/transport"
	"github.com/910-software-solutions/stego/registry/runtime/tracing"
)

// Application owns domain resources. Register runs once before the listener
// opens. Close runs after RPC shutdown. Neither method may retain the registrar.
type Application interface {
	Register(grpc.ServiceRegistrar) error
	Close() error
}

// Open uses a bounded initialization context. It must close partial resources
// on error. A successful application transfers resource ownership to Main.
type Open func(context.Context) (Application, error)

// Options is what varies with the service: the generated process package of grpc-processes gives it.
type Options struct {
	// Service is the declared service name: the name of the telemetry and of the line rpc.process.failed.
	Service string
	// Authenticate gives the verifier of the service's auth component, read from its environment. Each call is
	// verified with it before it reaches the application.
	Authenticate func() (transport.Authenticate, error)
	// IdentityInfo reads only claims that the verifier has verified: the identity and its expiry, which bound a
	// stream.
	IdentityInfo func(context.Context) (string, time.Time)
}

// Main supplies the process boundary. Call it only from a generated main.
// Startup has ten seconds. Shutdown has twenty seconds, including domain cleanup
// and telemetry flush. A callback that does not stop cannot keep the process alive.
func Main(open Open, options Options) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	address := os.Getenv("STEGO_RPC_MONITOR_ADDR")
	if address == "" {
		address = "127.0.0.1:9082"
	}
	code := processCommand(ctx, os.Args[1:], address, open, options)
	stop()
	if code != 0 {
		written := make(chan struct{})
		// The one form of each line of the runtime (walkthrough 25, L-1).
		service := options.Service
		if service == "" {
			service = "unknown_service"
		}
		// The name as a JSON string (security review of PR #496, I4).
		name, _ := json.Marshal(service)
		line := "{\"timestamp\":\"" + time.Now().UTC().Format(time.RFC3339Nano) + "\",\"severity\":\"ERROR\",\"service.name\":" + string(name) + ",\"event.name\":\"rpc.process.failed\",\"message\":\"RPC process failed\"}\n"
		go func() { _, _ = io.WriteString(os.Stderr, line); close(written) }()
		select {
		case <-written:
		case <-time.After(100 * time.Millisecond):
		}
	}
	os.Exit(code)
}

func superviseWork(parent context.Context, startup, shutdown time.Duration, work func(context.Context, chan struct{}, chan struct{}) int) int {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ready, stopping := make(chan struct{}), make(chan struct{})
	done := make(chan int, 1)
	go func() {
		returned := false
		code := 1
		defer func() {
			if !returned {
				recover()
				code = 1
			}
			done <- code
		}()
		code = work(ctx, ready, stopping)
		returned = true
	}()
	timer := time.NewTimer(startup)
	defer timer.Stop()
	failed := false
	select {
	case code := <-done:
		return code
	case <-ready:
		timer.Stop()
		select {
		case code := <-done:
			return code
		case <-stopping:
		case <-parent.Done():
		}
	case <-stopping:
	case <-parent.Done():
	case <-timer.C:
		failed = true
	}
	cancel()
	stop := time.NewTimer(shutdown)
	defer stop.Stop()
	select {
	case code := <-done:
		if failed {
			return 1
		}
		return code
	case <-stop.C:
		return 1
	}
}

func run(ctx context.Context, open Open, options Options, startup time.Duration, ready, stopping chan struct{}) (code int) {
	code = 1
	var cleanup []func()
	var telemetry *tracing.Runtime
	defer func() {
		if telemetry != nil {
			if code != 0 {
				telemetry.LogServiceEvent(ctx, tracing.ServiceFailed)
			}
			telemetry.Close()
		}
	}()
	defer func() {
		close(stopping)
		if telemetry != nil {
			telemetry.LogServiceEvent(ctx, tracing.ServiceStopping)
		}
		// Separate defers preserve reverse cleanup order after panic or Goexit.
		for _, release := range cleanup {
			defer func() {
				completed := false
				defer func() {
					if !completed {
						code = 1
					}
				}()
				release()
				completed = true
			}()
		}
	}()
	var err error
	telemetry, err = tracing.NewTracingRuntime(options.Service)
	if err != nil {
		return 1
	}
	ctx = telemetry.Context(ctx)
	if options.Authenticate == nil {
		return 1
	}
	authenticate, err := options.Authenticate()
	if err != nil || authenticate == nil {
		return 1
	}
	initialization, cancel := context.WithTimeout(ctx, startup)
	defer cancel()
	application, err := open(initialization)
	if err != nil || application == nil {
		return 1
	}
	cleanup = append(cleanup, func() {
		if application.Close() != nil {
			code = 1
		}
	})
	if initialization.Err() != nil {
		return 1
	}
	runtime, err := transport.New(authenticate, application.Register, transport.Options{
		TraceRPC:     telemetry.TraceRPC,
		IdentityInfo: options.IdentityInfo,
	})
	if err != nil {
		return 1
	}
	cleanup = append(cleanup, runtime.Close)
	if initialization.Err() != nil {
		return 1
	}
	cancel()
	telemetry.LogServiceEvent(ctx, tracing.ServiceReady)
	close(ready)
	if runtime.Run(ctx) != nil {
		return 1
	}
	return 0
}
