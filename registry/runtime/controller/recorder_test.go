package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// recordingRecorder is a Recorder that keeps what the runtime gives it. Its Start marks the context, and Begin starts
// an operation only in a marked context, as a recorder over a telemetry runtime does.
type recordingRecorder struct {
	mu       sync.Mutex
	begins   []recordedBegin
	outcomes []Outcome
	notices  []string
	failed   int
}

type recordedBegin struct {
	operation      string
	result, helper bool
}

type recordingKey struct{}

func (r *recordingRecorder) Start(ctx context.Context) (context.Context, func(), error) {
	return context.WithValue(ctx, recordingKey{}, true), func() {}, nil
}

func (r *recordingRecorder) Begin(ctx context.Context, operation string, result, helper bool) (context.Context, func(Outcome), bool) {
	if ctx.Value(recordingKey{}) == nil {
		return ctx, func(Outcome) {}, false
	}
	r.mu.Lock()
	r.begins = append(r.begins, recordedBegin{operation, result, helper})
	r.mu.Unlock()
	return ctx, func(o Outcome) { r.mu.Lock(); r.outcomes = append(r.outcomes, o); r.mu.Unlock() }, true
}

func (r *recordingRecorder) Attach(context.Context, func() QueueMetrics) (func(), error) {
	return func() {}, nil
}

func (r *recordingRecorder) Notice(_ context.Context, phase string) {
	r.mu.Lock()
	r.notices = append(r.notices, phase)
	r.mu.Unlock()
}

func (r *recordingRecorder) ServiceFailed(context.Context) { r.mu.Lock(); r.failed++; r.mu.Unlock() }

type privateResultError struct{}

func (privateResultError) Error() string { return "private-process" }

// TestResultWorkGivesTheRecorderTheFailure runs the runtime's reconcile with a result through a recording Recorder: a
// reconcile that asks for a recheck and fails keeps its failure, drops its result and gives the recorder a failure
// that is not pending; a reconcile that succeeds gives a pending outcome. The generated controller's telemetry test
// (ST-SUP-RC05-OC16-T03) proves that the recorder over the service's tracing package logs these outcomes.
func TestResultWorkGivesTheRecorderTheFailure(t *testing.T) {
	t.Run("ST-SUP-RP02-LC07-T04 A reconcile with a result gives the recorder one fixed outcome that keeps its failure", func(t *testing.T) {
		recorder := &recordingRecorder{}
		UseRecorder(recorder)
		defer UseRecorder(nil)
		ctx, release, err := startControllerTelemetry(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		failures := []error{nil, privateResultError{}, context.DeadlineExceeded, context.Canceled}
		for _, failure := range failures {
			result, got, finish := controllerResultWork(ctx, func(context.Context) (ReconcileResult, error) {
				return ReconcileResult{RecheckAfter: time.Second}, failure
			})
			if got != failure || (got != nil && result != (ReconcileResult{})) {
				t.Fatal("result hid the callback failure")
			}
			finish(got != nil)
		}
		if len(recorder.begins) != len(failures) || len(recorder.outcomes) != len(failures) {
			t.Fatalf("recorded %d begins and %d outcomes, want %d each", len(recorder.begins), len(recorder.outcomes), len(failures))
		}
		for i, failure := range failures {
			if recorder.begins[i] != (recordedBegin{operation: "reconcile", result: true}) {
				t.Fatal("reconcile with a result began as", recorder.begins[i])
			}
			want := Outcome{Err: failure, Retry: failure != nil, Pending: failure == nil}
			if got := recorder.outcomes[i]; !errors.Is(got.Err, failure) || got.Err != failure || got.Retry != want.Retry || got.Pending != want.Pending {
				t.Fatalf("outcome %d is %+v, want %+v", i, got, want)
			}
		}
	})
}

// TestRecorderIsUsedOnlyAfterUseRecorder checks that the runtime records nothing with no recorder, and that a
// standalone helper inside an operation that the recorder began records nothing more.
func TestRecorderIsUsedOnlyAfterUseRecorder(t *testing.T) {
	t.Run("ST-SUP-RP02-LC07-T05 The recorder records nothing before UseRecorder and a helper inside an operation records no second operation", func(t *testing.T) {
		UseRecorder(nil)
		ctx, release, err := startControllerTelemetry(context.Background())
		if err != nil || ctx.Value(recordingKey{}) != nil {
			t.Fatal("telemetry started with no recorder", err)
		}
		release()
		recorder := &recordingRecorder{}
		UseRecorder(recorder)
		defer UseRecorder(nil)
		ctx, release, err = startControllerTelemetry(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		err, finish := controllerWork(ctx, "scan", func(ctx context.Context) error {
			return controllerHelperWork(ctx, "scan", func(context.Context) error { return nil })
		})
		finish(false)
		if err != nil || len(recorder.begins) != 1 || recorder.begins[0] != (recordedBegin{operation: "scan"}) {
			t.Fatal("nested helper recorded again", recorder.begins)
		}
		if err := controllerHelperWork(ctx, "scan", func(context.Context) error { return nil }); err != nil || len(recorder.begins) != 2 || recorder.begins[1] != (recordedBegin{operation: "scan", helper: true}) {
			t.Fatal("standalone helper did not record", recorder.begins)
		}
	})
}
