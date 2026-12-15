package tracing

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

type databaseSignals struct {
	poolRegistration metric.Registration
	databaseCallSignals
	provision databaseCallSignals
}
type databaseCallSignals struct {
	tracer     trace.Tracer
	logger     otellog.Logger
	duration   metric.Float64Histogram
	active     metric.Int64UpDownCounter
	connection metric.Float64Histogram
}

func (r *Runtime) initDatabaseSignals() error {
	if r.provider != nil {
		r.database.tracer = r.provider.Tracer("stego/database")
	}
	if r.signals.logs != nil {
		r.database.logger = r.signals.logs.Logger("stego/database")
	}
	if r.signals.meter != nil {
		meter := r.signals.meter.Meter("stego/database")
		var err error
		r.database.duration, err = meter.Float64Histogram("db.client.operation.duration", metric.WithUnit("s"), metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300))
		if err != nil {
			return errors.New("cannot create database call metric")
		}
		r.database.connection, err = meter.Float64Histogram("stego.db.connection.duration", metric.WithUnit("s"))
		if err != nil {
			return errors.New("cannot create database connection metric")
		}
		r.database.active, err = meter.Int64UpDownCounter("stego.db.active_calls", metric.WithUnit("{call}"))
		if err != nil {
			return errors.New("cannot create database call metric")
		}
	}
	if r.provider != nil {
		r.database.provision.tracer = r.provider.Tracer("stego/postgres-client")
	}
	if r.signals.logs != nil {
		r.database.provision.logger = r.signals.logs.Logger("stego/postgres-client")
	}
	if r.signals.meter != nil {
		meter := r.signals.meter.Meter("stego/postgres-client")
		var err error
		r.database.provision.duration, err = meter.Float64Histogram("stego.postgres.database.duration", metric.WithUnit("s"))
		if err != nil {
			return errors.New("cannot create PostgreSQL operation metric")
		}
		r.database.provision.active, err = meter.Int64UpDownCounter("stego.postgres.database.active", metric.WithUnit("{operation}"))
		if err != nil {
			return errors.New("cannot create PostgreSQL operation metric")
		}
	}
	return nil
}

// TraceDatabase records a PostgreSQL driver call. SQL, arguments, connection
// configuration, and errors are not accepted by this boundary. The returned
// completion function accepts fixed outcomes and is idempotent.
func TraceDatabase(ctx context.Context, call string) (context.Context, func(string)) {
	switch call {
	case "query", "connect", "prepare", "batch", "copy":
	default:
		call = "_OTHER"
	}
	return traceDatabaseCall(ctx, call, false)
}

// TracePostgresOperation observes one bounded PostgreSQL client operation.
// The runtime accepts only fixed operation and outcome values, never SQL or errors.
func TracePostgresOperation(ctx context.Context, operation string) (context.Context, func(string)) {
	switch operation {
	case "read", "server-identity", "prepare", "ensure", "delete", "quarantine", "schema":
	default:
		operation = "_OTHER"
	}
	return traceDatabaseCall(ctx, operation, true)
}

func traceDatabaseCall(ctx context.Context, call string, provision bool) (context.Context, func(string)) {
	if ctx == nil {
		return ctx, func(string) {}
	}
	r, _ := ctx.Value(runtimeContextKey{}).(*Runtime)
	if r == nil || r.closed.Load() {
		return ctx, func(string) {}
	}
	signals := &r.database.databaseCallSignals
	spanName, event, message, attributeName := "postgresql "+call, "db.client.operation.completed", "Database call completed", "stego.db.call"
	if provision {
		signals = &r.database.provision
		spanName = "postgres.database." + call
		event = "postgres.database.completed"
		message = "PostgreSQL database operation completed"
		attributeName = "operation"
	}

	ctx = r.Context(ctx)
	start := time.Now()
	var span trace.Span
	if signals.tracer != nil {
		ctx, span = signals.tracer.Start(ctx, spanName, trace.WithSpanKind(trace.SpanKindClient), trace.WithTimestamp(start))
	}
	if signals.active != nil {
		signals.active.Add(ctx, 1)
	}
	var once sync.Once
	return ctx, func(outcome string) {
		once.Do(func() {
			end := time.Now()
			switch outcome {
			case "success", "failure", "canceled", "deadline", "aborted":
			default:
				if !provision || outcome != "busy" {
					outcome = "failure"
				}
			}
			attrs := []attribute.KeyValue{attribute.String("db.system.name", "postgresql"), attribute.String(attributeName, call), attribute.String("outcome", outcome)}
			failed := outcome != "success" && outcome != "canceled"
			severity := otellog.SeverityInfo
			text := "INFO"
			if !provision {
				// A database call that does not fail is DEBUG: a request makes several, and its access line
				// is INFO (decision on ST-SUP-Q210).
				severity, text = otellog.SeverityDebug, "DEBUG"
			}
			if failed {
				attrs = append(attrs, attribute.String("error.type", outcome))
				severity = otellog.SeverityError
				text = "ERROR"
			}
			duration := end.Sub(start).Seconds()
			if signals.duration != nil {
				if !provision && call == "connect" {
					signals.connection.Record(ctx, duration, metric.WithAttributes(attrs...))
				} else {
					signals.duration.Record(ctx, duration, metric.WithAttributes(attrs...))
				}
				signals.active.Add(ctx, -1)
			}
			r.service.mu.Lock()
			if !r.closed.Load() {
				sc := trace.SpanContextFromContext(ctx)
				local := localRecord{Time: end, Service: r.service.service, Instance: r.instance, Severity: text, Event: event, Message: message, Outcome: outcome, DurationSeconds: &duration}
				if provision {
					local.Operation = call
				} else {
					local.DatabaseCall = call
				}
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
				if signals.logger != nil {
					var record otellog.Record
					record.SetTimestamp(end)
					record.SetEventName(local.Event)
					record.SetBody(attribute.StringValue(local.Message))
					record.SetSeverity(severity)
					record.SetSeverityText(text)
					record.AddAttributes(attrs...)
					record.AddAttributes(attribute.Float64("duration_seconds", duration))
					signals.logger.Emit(ctx, record)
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

// observeDatabasePool reads one process-owned pool when the SDK collects metrics.
// It does not open connections, run SQL, or take ownership of pool closure.
func (r *Runtime) observeDatabasePool(pool *sql.DB) error {
	if r.signals.meter == nil {
		return nil
	}
	meter := r.signals.meter.Meter("stego/database")
	connections, err := meter.Int64ObservableGauge("stego.db.pool.connections", metric.WithUnit("{connection}"))
	if err != nil {
		return errors.New("cannot create database pool metric")
	}
	limit, err := meter.Int64ObservableGauge("stego.db.pool.limit", metric.WithUnit("{connection}"))
	if err != nil {
		return errors.New("cannot create database pool metric")
	}
	waits, err := meter.Int64ObservableCounter("stego.db.pool.waits", metric.WithUnit("{wait}"))
	if err != nil {
		return errors.New("cannot create database pool metric")
	}
	duration, err := meter.Float64ObservableCounter("stego.db.pool.wait.duration", metric.WithUnit("s"))
	if err != nil {
		return errors.New("cannot create database pool metric")
	}
	closed, err := meter.Int64ObservableCounter("stego.db.pool.connections.closed", metric.WithUnit("{connection}"))
	if err != nil {
		return errors.New("cannot create database pool metric")
	}
	registration, err := meter.RegisterCallback(func(ctx context.Context, observer metric.Observer) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		stats := pool.Stats()
		observer.ObserveInt64(connections, int64(stats.InUse), metric.WithAttributes(attribute.String("state", "used")))
		observer.ObserveInt64(connections, int64(stats.Idle), metric.WithAttributes(attribute.String("state", "idle")))
		observer.ObserveInt64(limit, int64(stats.MaxOpenConnections))
		observer.ObserveInt64(waits, stats.WaitCount)
		observer.ObserveFloat64(duration, stats.WaitDuration.Seconds())
		observer.ObserveInt64(closed, stats.MaxIdleClosed, metric.WithAttributes(attribute.String("reason", "idle_limit")))
		observer.ObserveInt64(closed, stats.MaxIdleTimeClosed, metric.WithAttributes(attribute.String("reason", "idle_time")))
		observer.ObserveInt64(closed, stats.MaxLifetimeClosed, metric.WithAttributes(attribute.String("reason", "lifetime")))
		return nil
	}, connections, limit, waits, duration, closed)
	if err != nil {
		return errors.New("cannot observe database pool")
	}
	r.database.poolRegistration = registration
	return nil
}
