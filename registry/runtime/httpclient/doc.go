// Package httpclient is the common HTTPS client runtime of the generated services and command line programs: bounded
// requests and newline-delimited streams to one verified TLS 1.3 origin and path prefix, with no redirect and no proxy
// from the environment, separate permits for requests and streams, the Idempotency-Key policy of the caller and the
// private credential file read. It is the same for every service, so it lives in the runtime library
// (ST-STD-RUNTIME-R05); it moved from the client that the http-application and cli-application generators emitted.
// What varies is an option of the caller: the link policy of a CA file, the key policy, and the Tracer, such as
// TraceClientHTTP of the telemetry runtime. It is a library, not a framework: the application calls its functions,
// and it calls back only into the Tracer and the callbacks that the caller gives.
package httpclient
