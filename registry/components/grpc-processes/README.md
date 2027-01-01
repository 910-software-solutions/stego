This component generates RPC contracts and separate executables without API
storage. It requires a JWT verifier and telemetry. Its protobuf compiler and
clients are shared with `grpc-application`. The transport runtime and the
process runtime are the runtime library's packages
`registry/runtime/grpc/transport` and `registry/runtime/grpc/process`
(version 1.11.0, breaking, ST-STD-RUNTIME-R05). A factory or a fill imports
the transport package for the registration hooks (`PrepareRegistrar`,
`OnClose`, the resource-version and cleanup metadata) and for
`RequireStreamHeaders`; docs/upgrade.md gives the steps for code that
imported `out/grpcapi/transport` or called `RequireStreamHeaders` of
`out/grpcapi/client`.

Declare `proto_files` and `processes`, and optional `response_mappings`. Do
not declare a primary API factory or watch-event storage. See RPC processes (a
retired record, in git history).

Version 1.5.0 accepts the `response_mappings` that its configuration declares,
with prepared `inputs`. A mapping reads a model of a model provider and fills
a protobuf message; it keeps the wire contract, owns its output and refuses an
invalid value with no partial message (ST-SUP-RC07-OC12, ST-SUP-RC07-OC15).
grpc-application 2.0.0 no longer takes response mappings.

`Open` has ten seconds for each try. When it gives the error of an outage that ends
by itself, such as a refused connection or a database that restarts, the process
stays alive and not ready and calls `Open` again. So give the error of the database
or the network as it is, or wrap it with `%w`, and close what `Open` opened. Each
other error ends the process with code 1 and the line `rpc.process.failed`, which
names the stage and the fault. See
[A start that waits and a start that stops](../../../docs/delivery.md#a-start-that-waits-and-a-start-that-stops).

The transport runtime provides checked required and optional timestamp
conversion. Invalid values return no timestamp and a fixed error. A nil
optional input stays absent; a present zero Go time stays present. See
the conversion contract (a retired record, in git history).
