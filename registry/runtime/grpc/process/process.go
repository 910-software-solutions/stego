package process

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/grpc/transport"
	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/internal/failure"
	"github.com/910-software-solutions/stego/registry/runtime/tracing"
)

// Application owns domain resources. Register runs once before the listener
// opens. Close runs after RPC shutdown. Neither method may retain the registrar.
type Application interface {
	Register(grpc.ServiceRegistrar) error
	Close() error
}

// Open makes the application. Its context has a deadline of ten seconds and ends when Open returns, so the application
// must not keep it. Open must close partial resources on error, because after an outage that ends by itself it runs again. To let the
// process wait, it returns the error of the database or the network as it is, or wraps it with %w. A successful
// application transfers resource ownership to Main.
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

// The stages of the process that the line rpc.process.failed names.
const (
	stageArguments     = "process.arguments"
	stageProbe         = "process.probe"
	stageMonitor       = "process.monitor"
	stageTelemetry     = "process.telemetry"
	stageAuthenticator = "process.authenticator"
	stageOpen          = "process.open"
	stageRegister      = "process.register"
	stageServe         = "process.serve"
	stageClose         = "process.close"
	stageStop          = "process.stop"
	// stageAbort is a panic or a goroutine exit of a callback. The record says nothing of its value.
	stageAbort = "process.abort"
)

// errUsage is a wrong argument or monitor address: the exit code 2.
var errUsage = errors.New("process: the arguments or the monitor address are wrong")

var (
	errAborted       = errors.New("process: a callback ended with a panic or ended its goroutine")
	errNoVerifier    = errors.New("process: the options give no verifier")
	errNoApplication = errors.New("process: Open gave no application and no error")
	errStuck         = errors.New("process: a callback did not return in its time")
)

// Main supplies the process boundary. Call it only from a generated main.
// Open has ten seconds and runs again after an outage that ends by itself, such
// as a database that restarts: the process is then alive and not ready (health.Await).
// Each other error ends the process. Shutdown has twenty seconds, including domain cleanup
// and telemetry flush. A callback that does not stop cannot keep the process alive.
func Main(open Open, options Options) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	address := os.Getenv("STEGO_RPC_MONITOR_ADDR")
	if address == "" {
		address = "127.0.0.1:9082"
	}
	err := processCommand(ctx, os.Args[1:], address, open, options)
	stop()
	if err != nil {
		failure.Report(os.Stderr, failure.Record{Service: options.Service, Event: "rpc.process.failed", Message: "RPC process failed"}, err)
	}
	os.Exit(exitCode(err))
}

func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		return 2
	}
	return 1
}

// startLimit bounds each callback of the start. Open can take it again for each try, and no time counts while the
// process waits between two tries.
type startLimit struct {
	timer *time.Timer
	each  time.Duration
	stage atomic.Pointer[string] // the callback that runs, for the record when it does not return
}

func (l *startLimit) begin(stage string, d time.Duration) {
	l.stage.Store(&stage)
	l.timer.Reset(d)
}
func (l *startLimit) end() { l.timer.Stop() }

// superviseWork runs work, which calls the callbacks of the domain, on a goroutine of its own, so a callback that
// panics, ends its goroutine or never returns does not keep the process.
func superviseWork(parent context.Context, startup, shutdown time.Duration, work func(context.Context, *startLimit, chan struct{}, chan struct{}) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ready, stopping := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	limit := &startLimit{timer: time.NewTimer(startup), each: startup}
	limit.begin(stageMonitor, startup)
	defer limit.end()
	go func() {
		returned := false
		var err error
		defer func() {
			if !returned {
				recover()
				err = failure.At(stageAbort, errAborted)
			}
			done <- err
		}()
		err = work(ctx, limit, ready, stopping)
		returned = true
	}()
	var failed error
	select {
	case err := <-done:
		return err
	case <-ready:
		limit.end()
		select {
		case err := <-done:
			return err
		case <-stopping:
		case <-parent.Done():
		}
	case <-stopping:
	case <-parent.Done():
	case <-limit.timer.C:
		failed = failure.At(*limit.stage.Load(), errStuck)
	}
	cancel()
	stop := time.NewTimer(shutdown)
	defer stop.Stop()
	select {
	case err := <-done:
		if failed != nil {
			return failed
		}
		return err
	case <-stop.C:
		if failed != nil {
			return failed
		}
		return failure.At(stageStop, errStuck)
	}
}

func run(ctx context.Context, open Open, options Options, limit *startLimit, ready, stopping chan struct{}) (result error) {
	result = failure.At(stageAbort, errAborted)
	var cleanup []func()
	var telemetry *tracing.Runtime
	defer func() {
		if telemetry != nil {
			if result != nil {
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
					if !completed && result == nil {
						result = failure.At(stageAbort, errAborted)
					}
				}()
				release()
				completed = true
			}()
		}
	}()
	limit.begin(stageTelemetry, limit.each)
	telemetry, err := tracing.NewTracingRuntime(options.Service)
	if err != nil {
		return failure.At(stageTelemetry, err)
	}
	ctx = telemetry.Context(ctx)
	if options.Authenticate == nil {
		return failure.At(stageAuthenticator, errNoVerifier)
	}
	limit.begin(stageAuthenticator, limit.each)
	authenticate, err := options.Authenticate()
	if err == nil && authenticate == nil {
		err = errNoVerifier
	}
	if err != nil {
		return failure.At(stageAuthenticator, err)
	}
	application, err := openWaiting(ctx, open, limit)
	if errors.Is(err, health.ErrStopped) {
		return nil
	}
	if err != nil {
		return failure.At(stageOpen, err)
	}
	cleanup = append(cleanup, func() {
		if err := application.Close(); err != nil && result == nil {
			result = failure.At(stageClose, err)
		}
	})
	limit.begin(stageRegister, limit.each)
	runtime, err := transport.New(authenticate, application.Register, transport.Options{
		TraceRPC:     telemetry.TraceRPC,
		IdentityInfo: options.IdentityInfo,
	})
	if err != nil {
		return failure.At(stageRegister, err)
	}
	cleanup = append(cleanup, runtime.Close)
	telemetry.LogServiceEvent(ctx, tracing.ServiceReady)
	close(ready)
	if err := runtime.Run(ctx); err != nil {
		return failure.At(stageServe, err)
	}
	return nil
}

// openWaiting calls open until it gives the application, as the start of a service does: after an outage that ends
// by itself it tries again without end, and it gives each other error at once. Each try has limit.each. An open that
// does not return in as much time again after the end of its context fails the process, as nobody else can end it.
func openWaiting(ctx context.Context, open Open, limit *startLimit) (Application, error) {
	stage := func(error) string { return stageOpen }
	release := func(application Application) { _ = application.Close() }
	return health.AwaitWhole(ctx, limit.each, stage, release, func(ctx context.Context) (Application, error) {
		limit.begin(stageOpen, 2*limit.each)
		defer limit.end()
		application, err := open(ctx)
		if err == nil && application == nil {
			err = errNoApplication
		}
		return application, err
	})
}
