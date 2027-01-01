package service

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// StartStageEvent is the event name of the line that New logs for each stage of the start, with the name of the
// stage (attribute stage), its duration in milliseconds (attribute duration_ms) and the time from the start of New
// to its begin in milliseconds (attribute start_ms), which shows the stages that ran at the same time;
// StartTotalEvent is the event name
// of the line with the duration of New from its first stage to the service it gives.
const (
	StartStageEvent = "service.start.stage"
	StartTotalEvent = "service.start.runtime"
)

// The stages of New that StartStageEvent names.
const (
	StageMainPool        = "runtime.database.main"
	StageMigrationLedger = "runtime.migration_ledger"
	StageReleaseReport   = "runtime.release_report"
	StageSchemaManifest  = "runtime.schema_manifest"
	StageAuditPool       = "runtime.database.audit"
	StageChargesPool     = "runtime.database.charges"
	StageSpiceDB         = "runtime.spicedb"
	StageKeySet          = "runtime.authn"
	// StageDiscovery and StageKeyDocument are the loads of the key set, which run in its stage StageKeySet.
	StageDiscovery   = "runtime.authn." + authn.LoadDiscovery
	StageKeyDocument = "runtime.authn." + authn.LoadKeyDocument
)

// startStages times the stages of one start.
type startStages struct {
	started time.Time
	now     func() time.Time
}

func newStartStages() *startStages { return &startStages{started: time.Now(), now: time.Now} }

// startStage is one stage that began.
type startStage struct {
	name  string
	began time.Time
	took  time.Duration
}

func (s *startStages) begin(name string) *startStage { return &startStage{name: name, began: s.now()} }

// end logs the duration of the stage from its begin. The time limit of a start that waits then begins again for the
// next stage (health.Progress).
func (s *startStages) end(ctx context.Context, stage *startStage) {
	health.Progress(ctx)
	stage.took = s.now().Sub(stage.began)
	s.log(ctx, stage)
}

func (s *startStages) log(ctx context.Context, stage *startStage) {
	slog.InfoContext(ctx, "service: a stage of the start completed", otel.SlogEventKey, StartStageEvent,
		"stage", stage.name, "duration_ms", milliseconds(stage.took), "start_ms", milliseconds(stage.began.Sub(s.started)))
}

// timed gives the function that logs each load of the key set as a stage of its own (authn.KeySource.Timed).
func (s *startStages) timed(ctx context.Context) func(string, time.Duration) {
	return func(load string, took time.Duration) {
		s.log(ctx, &startStage{name: "runtime.authn." + load, began: s.now().Add(-took), took: took})
	}
}

// total logs the duration of New.
func (s *startStages) total(ctx context.Context) {
	slog.InfoContext(ctx, "service: the runtime of the service started", otel.SlogEventKey, StartTotalEvent,
		"duration_ms", milliseconds(s.now().Sub(s.started)))
}

// milliseconds gives d in milliseconds with one decimal.
func milliseconds(d time.Duration) float64 { return float64(d.Microseconds()/100) / 10 }

// abandoner is a step that runs at the same time as others, whose result New does not take when an earlier step
// fails.
type abandoner interface{ abandon() }

// step is a step of New that runs in a goroutine of its own. take gives its result and logs its stage; abandon waits
// for it and releases what it opened when New does not take it.
type step[T any] struct {
	cancel context.CancelFunc
	stages *startStages
	stage  *startStage
	done   chan struct{}
	value  T
	err    error
	free   func(T)
	once   sync.Once
	taken  bool
}

// runStep starts run in a goroutine as the stage name, with a context of ctx that abandon ends; free releases a
// value of run that New does not take.
func runStep[T any](ctx context.Context, stages *startStages, name string, run func(context.Context) (T, error), free func(T)) *step[T] {
	ctx, cancel := context.WithCancel(ctx)
	st := &step[T]{cancel: cancel, stages: stages, stage: stages.begin(name), done: make(chan struct{}), free: free}
	go func() {
		defer close(st.done)
		if st.value, st.err = run(ctx); st.err == nil {
			health.Progress(ctx)
		}
		st.stage.took = stages.now().Sub(st.stage.began)
	}()
	return st
}

// take waits for the step and gives its value and error, which New holds from then on, also with the error. It
// logs the stage of a step that passed.
func (st *step[T]) take(ctx context.Context) (T, error) {
	<-st.done
	st.taken = true
	if st.err == nil {
		st.stages.log(ctx, st.stage)
	}
	return st.value, st.err
}

// abandon ends the context of a step that New did not take, waits for it and releases what it opened.
func (st *step[T]) abandon() {
	st.once.Do(func() {
		if st.taken {
			return
		}
		st.cancel()
		<-st.done
		var zero T
		if st.free != nil && any(st.value) != any(zero) {
			st.free(st.value)
		}
	})
}
