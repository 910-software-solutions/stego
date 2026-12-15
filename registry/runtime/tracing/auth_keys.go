package tracing

import (
	"context"
	"errors"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

func (r *Runtime) initAuthKeySignals() error {
	if r.provider != nil {
		r.authKeys.tracer = r.provider.Tracer("stego/auth-keys")
	}
	if r.signals.logs != nil {
		r.authKeys.logger = r.signals.logs.Logger("stego/auth-keys")
	}
	if r.signals.meter != nil {
		meter := r.signals.meter.Meter("stego/auth-keys")
		var err error
		r.authKeys.duration, err = meter.Float64Histogram("stego.auth.keys.refresh.duration", metric.WithUnit("s"))
		if err != nil {
			return errors.New("cannot create authentication key metric")
		}
		r.authKeys.active, err = meter.Int64UpDownCounter("stego.auth.keys.refresh.active", metric.WithUnit("{refresh}"))
		if err != nil {
			return errors.New("cannot create authentication key metric")
		}
	}
	return nil
}

// TraceAuthKeyRefresh accepts only a source class and a fixed outcome. It does
// not accept source addresses, key data, token data, or provider errors.
// The caller retains ownership of the runtime. Completion is idempotent.
func TraceAuthKeyRefresh(ctx context.Context, source string) (context.Context, func(string)) {
	if ctx == nil {
		return ctx, func(string) {}
	}
	r, _ := ctx.Value(runtimeContextKey{}).(*Runtime)
	if r == nil || r.closed.Load() {
		return ctx, func(string) {}
	}
	switch source {
	case "file", "https":
	default:
		source = "_OTHER"
	}
	start := time.Now()
	var span trace.Span
	if r.authKeys.tracer != nil {
		ctx, span = r.authKeys.tracer.Start(ctx, "auth.keys.refresh", trace.WithSpanKind(trace.SpanKindClient), trace.WithTimestamp(start))
	}
	if r.authKeys.active != nil {
		r.authKeys.active.Add(ctx, 1)
	}
	var once sync.Once
	return ctx, func(outcome string) {
		once.Do(func() {
			end := time.Now()
			switch outcome {
			case "success", "failure", "canceled", "deadline", "aborted":
			default:
				outcome = "failure"
			}
			attrs := []attribute.KeyValue{attribute.String("stego.auth.keys.source", source), attribute.String("outcome", outcome)}
			failed := outcome != "success" && outcome != "canceled"
			severity, text := otellog.SeverityInfo, "INFO"
			if failed {
				attrs = append(attrs, attribute.String("error.type", outcome))
				severity, text = otellog.SeverityError, "ERROR"
			}
			duration := end.Sub(start).Seconds()
			if r.authKeys.duration != nil {
				r.authKeys.duration.Record(ctx, duration, metric.WithAttributes(attrs...))
			}
			if r.authKeys.active != nil {
				r.authKeys.active.Add(ctx, -1)
			}
			r.service.mu.Lock()
			if !r.closed.Load() {
				sc := trace.SpanContextFromContext(ctx)
				local := localRecord{Time: end, Service: r.service.service, Instance: r.instance, Severity: text, Event: "auth.keys.refresh.completed", Message: "Authentication key refresh completed", Operation: source, Outcome: outcome, DurationSeconds: &duration}
				if failed {
					local.ErrorType = outcome
				}
				if sc.IsValid() {
					local.TraceID = sc.TraceID().String()
					local.SpanID = sc.SpanID().String()
				}
				if r.service.local != nil {
					r.service.local.enqueue(local)
				}
				if r.authKeys.logger != nil {
					var record otellog.Record
					record.SetTimestamp(end)
					record.SetEventName(local.Event)
					record.SetBody(attribute.StringValue(local.Message))
					record.SetSeverity(severity)
					record.SetSeverityText(text)
					record.AddAttributes(attrs...)
					record.AddAttributes(attribute.Float64("duration_seconds", duration))
					r.authKeys.logger.Emit(ctx, record)
				}
			}
			r.service.mu.Unlock()
			if span != nil {
				span.SetAttributes(attrs...)
				if failed {
					span.SetStatus(codes.Error, "")
				}
				span.End(trace.WithTimestamp(end))
			}
		})
	}
}
