// Package tracing is the telemetry runtime of the otel-tracing component (ST-SUP-RC17): the bounded HTTP, gRPC,
// client, command, database, controller, startup, outbox and browser-relay signals of a service, their OTLP export
// over verified TLS, and the local service and access lines. It is the same for every service; the one part that
// varies with the declaration, the declared service name, is an argument of NewRuntime, NewCommandRuntime and
// NewTracingRuntime (ST-STD-RUNTIME-R05).
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): generated code calls its functions and types, and the
// package calls back into no generated code, owns no main loop and sets no global OpenTelemetry provider.
package tracing
