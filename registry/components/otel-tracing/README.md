This component gives a service HTTP and gRPC request spans, metrics, and OpenTelemetry
request logs through one shared runtime. The runtime is the runtime library's package
`github.com/910-software-solutions/stego/registry/runtime/tracing`, at the version
that the archetype pins. Since version 2.0.0 the component emits only `runtime.go`:
the declared service name `Service` and `NewTracingRuntime`, which the compiler wires
into the process and which calls `NewTracingRuntime` of the runtime package with the
declared name. Code of the service that uses the telemetry (`Runtime`,
`TraceClientHTTP`, `TraceDatabase`, `ExportEnvironment` and the others) imports the
runtime package, and gives `NewRuntime` the declared service name. See
[Move an otel-tracing fill to the runtime library](../../../docs/upgrade.md#move-an-otel-tracing-fill-to-the-runtime-library).
Export is enabled when
`OTEL_EXPORTER_OTLP_ENDPOINT` names an HTTPS collector. The collector certificate
must be trusted. Configuration errors prevent startup; collector failure does
not prevent application requests.

Version 1.10.0 adds fixed PostgreSQL driver signals through the same runtime.
The storage peer supplies the driver callbacks. SQL and connection data do not
enter the signal API. See the database telemetry contract (a retired record, in git history).

Version 1.13.0 adds automatic metrics for the process database pool. The compiler
supplies the existing pool; no database is created for telemetry alone. The
runtime reports connection use, the configured limit, cumulative waits and
wait duration, and connection retirement. These are eight fixed series with
the runtime's service and instance identity. See the
pool metric contract (a retired record, in git history).

The runtime records methods, registered routes when available, status, duration,
and active requests. Request logs correlate with spans. Metrics and logs also
cover unsampled requests. Raw URLs, bodies, credentials, and identity fields are
excluded. Queues, metric series, export time, and shutdown time have fixed limits.

See the request observability contract (a retired record, in git history)
for settings, privacy rules, evidence, and remaining observability requirements.
Complete service, controller, database, and outbound instrumentation remains open.

Version 1.3.0 also emits fixed runtime lifecycle events as local JSON and OTLP
logs. Local service logs remain available without a collector. See the
service logging contract (a retired record, in git history) for the declared
event API, queue limits, shutdown behavior, and remaining process logging work.

Shared controller telemetry (a retired record, in git history) now
records keyed actions, scans, watch sessions, retries, and aggregate queue state.
The generated runtime owns logging, metrics, spans, and provider lifetime.

Version 1.5.0 adds a random `service.instance.id` shared by all signals and local
logs in one runtime. Replacements get a new identity. See the
instance identity contract (a retired record, in git history).

Version 1.6.0 supplies the generated HTTP server's diagnostic logger. It discards
raw panic and server error text, then queues a fixed local and OTLP service
event. See HTTP diagnostics (a retired record, in git history) for ownership,
queue limits, request correlation, and remaining work.

RPC client observability (a retired record, in git history) adds
common outbound signals through the active runtime. Generated clients select
method names from compiled contracts and preserve the complete stream lifetime.

Generated HTTPS clients use the telemetry runtime in their call context.
The HTTP client contract (a retired record, in git history) defines
completion, propagation, privacy, and resource bounds. The generated CLI now owns its runtime; see the
CLI contract (a retired record, in git history).

`ExportEnvironment(service, directory)` captures the current collector settings
and returns validated environment values and files for another generated process.
The caller selects the service name and its private mount directory. Certificate
and token source paths do not enter the returned environment. The helper uses
fixed file names, `otel-ca.pem` and `otel-token`. Store these files only in the
process's protected mount. Each call reads current files, so reconciliation can
change a configuration digest when credentials rotate.

`STEGO_OTEL_TOKEN_FILE` enables bearer authentication for all three OTLP signals.
The runtime reads that file for each export call and requires TLS. The token file
must be a bounded regular file with no world access, group write, or execute
permission. Group read is allowed for Kubernetes Secret mounts. The file can be
replaced during rotation. Token values never belong in browser configuration.

Version 1.20.0 writes one local access line for each HTTP request and each
gRPC call, with and without a collector: `http.server.request.completed` with
the method, the route template, the status and the duration, and
`rpc.server.call.completed` with the method and the status code. INFO is a
normal answer, WARN is a client error and ERROR is a server error. The line
holds no path value, query, header, body or error text. A database call that
does not fail is now a DEBUG line. `STEGO_LOG_LEVEL` (debug, info, warn or
error; info when it has no value) sets the lowest local line; the service
events are always written, and the export to the collector does not change.
The runtime refuses another value. See docs/operations.md, "Read the logs".

Runtime and deployment settings use the same validation. Collector endpoints
require HTTPS and the gRPC protocol. CA files can contain certificate PEM only.
Unsupported OTEL settings fail validation, including when export is disabled.
A configured certificate or token requires a collector endpoint. Missing
collector configuration still permits local service logging.
