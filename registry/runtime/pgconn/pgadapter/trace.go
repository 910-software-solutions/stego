package pgadapter

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// tracer reports each connect, query, prepare, batch and copy of a connection to trace, the Trace of Options, with
// the outcome success, failure, deadline or canceled.
type tracer struct {
	trace func(ctx context.Context, call string) (context.Context, func(outcome string))
}

// callKey is the context key of the call that a tracer began.
type callKey struct{}

// call is the end of a call that a tracer began.
type call struct{ finish func(string) }

func (t tracer) begin(ctx context.Context, name string) context.Context {
	ctx, finish := t.trace(ctx, name)
	return context.WithValue(ctx, callKey{}, call{finish: finish})
}

func (tracer) end(ctx context.Context, err error) {
	state, ok := ctx.Value(callKey{}).(call)
	if !ok {
		return
	}
	outcome := "success"
	if err != nil {
		outcome = "failure"
		if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
			outcome = "deadline"
		} else if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled {
			outcome = "canceled"
		}
	}
	state.finish(outcome)
}

func (t tracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return t.begin(ctx, "query")
}
func (t tracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	t.end(ctx, data.Err)
}
func (t tracer) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	return t.begin(ctx, "connect")
}
func (t tracer) TraceConnectEnd(ctx context.Context, data pgx.TraceConnectEndData) {
	t.end(ctx, data.Err)
}
func (t tracer) TracePrepareStart(ctx context.Context, _ *pgx.Conn, _ pgx.TracePrepareStartData) context.Context {
	return t.begin(ctx, "prepare")
}
func (t tracer) TracePrepareEnd(ctx context.Context, _ *pgx.Conn, data pgx.TracePrepareEndData) {
	t.end(ctx, data.Err)
}
func (t tracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return t.begin(ctx, "batch")
}
func (tracer) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (t tracer) TraceBatchEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchEndData) {
	t.end(ctx, data.Err)
}
func (t tracer) TraceCopyFromStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceCopyFromStartData) context.Context {
	return t.begin(ctx, "copy")
}
func (t tracer) TraceCopyFromEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceCopyFromEndData) {
	t.end(ctx, data.Err)
}
