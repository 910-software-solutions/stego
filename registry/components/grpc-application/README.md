This component serves the gRPC methods that the declared commands and
queries name (ST-SUP-RC07-OC19). It needs the command and the query
components, and a service with data access. A service with no entity, no
command and no query is refused: use grpc-processes for an RPC process.
It takes the setting proto_files only. A proto file of the command component's proto_files keeps
the Go package of the command contract, so a command takes one request
message over HTTP and gRPC. Each declared method is served by the generated
handler of its command or query, with the same verification, transaction,
permission, audit and idempotency as over HTTP; a method that no declaration
names answers Unimplemented. A get query reads its resource member from a
string field of the request message; a list query reads the fields cursor
and limit, and its response message has the fields items and next. The
service serves gRPC in the api mode only, at STEGO_GRPC_ADDR with the TLS
certificate STEGO_GRPC_TLS_CERT and its key STEGO_GRPC_TLS_KEY.

A command over gRPC takes its idempotency key from the metadata
idempotency-key. The answer header Idempotency-Kept is for HTTP only: a gRPC
answer has no such metadata (ST-SUP-Q199 (d)). After a failure, send the
command again with the same key only: the service gives the stored answer,
or runs the command once.

Version 2.0.0 removes the bridge that bound a hand-written factory to the
GORM store, and its settings factory_package, watch_events, processes and
response_mappings: STEGO no longer generates the GORM store
(ST-SUP-RC20-OC39). The runtime supplies TLS, verified identity, request and
stream limits, and shutdown.

Version 2.7.0 removes the hooks of the 1.x registration factory from the
emitted transport runtime: PrepareRegistrar, OnClose,
SetCleanupObservations, ResourceVersion, SetResourceVersion,
RetainedResourceRead and SetResourceState. No emitted code called them,
because only the generated servers register (ST-SUP-RC07-OC18). The
transport runtime of grpc-processes keeps them for its hand-written
application.

Version 2.8.0 names command, query, worker and domain-probe under
`hands_work_to`: they took over the work of the registration factory. The
registry does not load this version while it does not hold all four
(ST-SUP-INV21). The emitted code does not change.

Version 3.0.0 (breaking) emits no transport package: the transport runtime
is the runtime library's package `registry/runtime/grpc/transport`
(ST-STD-RUNTIME-R05), which the generated server imports. Code of the service
that imported `out/grpcapi/transport` imports the runtime package;
docs/upgrade.md gives the steps.
