package controller

import (
	"context"
	"errors"
	"os"

	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/internal/failure"
)

// WaitAtStart gives run as a callback of Monitor that waits for a part that is away at the start of the process, as
// the start of a service does (health.Await): while no queue of the collector was ready yet, an error of run that is
// an outage that ends by itself (health.Transient) runs run again after a wait, without end, and the process stays
// alive and not ready. Each other error ends the callback at once, and so does each error after a queue was ready
// once, unchanged. The end of the context during a wait gives no error. run must release what it opened before it
// returns, as at the end of the process. A nil collector tells nothing of the readiness, so its error ends at once.
func WaitAtStart(run func(context.Context, *Metrics) error) func(context.Context, *Metrics) error {
	return func(ctx context.Context, metrics *Metrics) error {
		if metrics == nil {
			return run(ctx, metrics)
		}
		var last error
		_, err := health.AwaitWhole(ctx, 0, nil, func(struct{}) {}, func(ctx context.Context) (struct{}, error) {
			last = run(ctx, metrics)
			if last != nil && metrics.wasReady() {
				return struct{}{}, &final{last}
			}
			return struct{}{}, last
		})
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, health.ErrStopped):
			return last
		case metrics.wasReady(), last != nil && !errors.Is(last, context.Canceled) && !health.Transient(last):
			// The process was told to stop, and the callback failed for a reason of its own.
			return last
		}
		return nil
	}
}

// final is an error of a callback after its start, which no wait takes.
type final struct{ err error }

func (e *final) Error() string   { return e.err.Error() }
func (e *final) Unwrap() error   { return e.err }
func (e *final) Transient() bool { return false }

// ReportFailure writes the line controller.process.failed of a controller process that ends with an error to the
// standard error: the stage and, when err names them, the fault class, the object, the remedy and the cause class.
// It writes no text of err, and an output that blocks does not keep the process (ST-SUP-RC05-OC13, OC14).
func ReportFailure(service, stage string, err error) {
	failure.Report(os.Stderr, failure.Record{Service: service, Event: "controller.process.failed", Message: "Controller process failed"}, failure.At(stage, err))
}
