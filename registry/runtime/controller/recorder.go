package controller

import (
	"context"
	"sync/atomic"
)

// Outcome is the fixed result of one controller operation that a Recorder records. Err is the error of the
// operation, which a Recorder must not format into any signal; Retry tells that the controller schedules the work
// again; Pending tells that a reconcile asked for a recheck.
type Outcome struct {
	Err            error
	Retry, Pending bool
}

// Recorder records the telemetry of the controller work of a process through a telemetry runtime that the service
// owns, such as the otel-tracing package that STEGO generates for a service. The functions of this package use it
// only for a context that carries no Telemetry owner of this package (NewTelemetry, Monitor), and only after the
// service's own code passed it to UseRecorder (ST-STD-RUNTIME-R01).
type Recorder interface {
	// Start takes one use of the process's telemetry and returns a context that carries it, with the function that
	// gives the use back. The release function must be safe to call more than once.
	Start(ctx context.Context) (context.Context, func(), error)
	// Begin starts one operation (reconcile, scan, watch or cleanup) when ctx carries the telemetry of Start, and
	// reports with ok whether it did. result marks a reconcile whose callback gives a ReconcileResult. helper marks
	// a standalone helper pass, such as Scan or RunObservation, which must record nothing when ctx is already inside
	// an operation that Begin started. The returned function records the outcome once.
	Begin(ctx context.Context, operation string, result, helper bool) (_ context.Context, end func(Outcome), ok bool)
	// Attach registers the queue of one controller with the telemetry that ctx carries until the returned function
	// runs. It returns ErrTelemetryInUse when the telemetry holds no more queues.
	Attach(ctx context.Context, queue func() QueueMetrics) (detach func(), err error)
	// Notice records one fixed runtime event, such as reconnect or watch_started.
	Notice(ctx context.Context, phase string)
	// ServiceFailed records the fixed failure event of the process. It holds no error text.
	ServiceFailed(ctx context.Context)
}

// recorderBox holds the recorder of the process, so that a nil interface can be stored.
type recorderBox struct{ recorder Recorder }

var processRecorder atomic.Pointer[recorderBox]

// UseRecorder sets the recorder of the process. Call it once, from the generated Main, before any controller work
// starts. It is safe for concurrent use, but a controller that runs while the recorder changes can record with either
// one. A nil recorder, or none, records nothing, as a service with no otel-tracing component does. A Telemetry owner
// that a context carries comes first.
func UseRecorder(recorder Recorder) {
	processRecorder.Store(&recorderBox{recorder: recorder})
}

// currentRecorder gives the recorder of the process, or nil.
func currentRecorder() Recorder {
	if box := processRecorder.Load(); box != nil {
		return box.recorder
	}
	return nil
}
