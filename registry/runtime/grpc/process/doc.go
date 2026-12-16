// Package process is the RPC process runtime of the grpc-processes component: the process boundary that Main of a
// generated main program enters, with signal handling, a bounded startup and shutdown, the supervision that survives
// a panic or a goroutine exit of the application, the telemetry of the process, the gRPC server of the transport
// runtime registry/runtime/grpc/transport, the loopback health monitor with its liveness and readiness paths, the
// bounded probe command and the line rpc.process.failed. It is the same for every service, so it lives in the
// runtime library (ST-STD-RUNTIME-R05). What varies stays generated: the process package of grpc-processes gives
// Main the declared service name and the verifier and identity of the auth component in Options. It is a library,
// not a framework: the generated main calls Main, and it calls back only into the Open, the application and the
// Options that the caller gives.
package process
