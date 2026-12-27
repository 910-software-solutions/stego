# Go SDK

This component generates typed Go clients from OpenAPI 3.0 contracts.

To get the client of the service's own API, bind the mixin `go-sdk` in the
service declaration, such as `mixins: [go-sdk]`. The rest-crud archetype
lists it, and an rpc-service can bind it too. With no `document` setting, the
client is made from the OpenAPI document that the rest-api component writes
for the service in the same run (`out/internal/api/openapi.json`). A service
with no rest-api component, such as an rpc-service, has the document of its
command and query routes, which the command component writes
(`out/commands/openapi.json`). Thus it has a method for each collection
route, each command and each get or list query, and it never differs from the
service. The package is `out/sdk`. To make a client of another API, set
`document` under `overrides.go-sdk` to the root contract in the project, and
list its other files in `references`.

A command, and a create of a service with the idempotency component, require
the header `Idempotency-Key`. Each other create and each patch take it, not
required: the service keeps the key and gives the stored answer to a second
request with the same key and body. Give it in the parameters of the method,
such as `DischargePatientParams{IdempotencyKey: key}` or
`CreateApplicantsParams{IdempotencyKey: &key}`.

Each operation requires the header `Stego-Tenant`. Give the tenant in the parameters too, as `StegoTenant`.
The SDK does not keep it for the next request, so no write goes to the tenant
of an earlier call. `ListMyTenantsWithResponse` gives the tenants of the
caller.

The SDK sends the key exactly as you give it: it does not add the double
quotes. The header holds a structured-field string (RFC 9651), which is the
text in double quotes, so give the quotes in the value:

```go
key := strconv.Quote(uuid.NewString()) // a quoted UUID, such as "0f8e..." with the quotes
params := sdk.DischargePatientParams{IdempotencyKey: key}
```

A key with no quotes, such as `k-1`, gets 400 with the problem type
`idempotency-key-invalid`, and the write changes nothing. Between the
quotes, give 1 to 255 printable ASCII characters (a space is one), with
`\"` for a double quote and `\\` for a backslash. `strconv.Quote` gives such a
key for printable ASCII text, such as a UUID; it escapes other characters in
a way that the service refuses.
The SDK never sends a request again. To send a write again after an unknown
outcome, send it with the same key.

A change of a stored row names the version of the row that was read. Give it in
the parameters with `sdk.IfMatch`, such as
`PatchOrdersParams{IfMatch: sdk.IfMatch(order.Version)}`. An upsert takes a
pointer, because a new key has no version. `sdk.VersionChanged(status)` tells
the answer 412 of a row that changed after that read: read it again and decide
again (see [The version of a row](../../../docs/row-versions.md)).

`RateLimited(status, header, body)` tells whether an answer is the 429 of a rate
limit of the service, and gives the time after which to send the same request
again, with the same key. Another 429, such as of a proxy, is not that answer.

A secret member of a request, such as a PIN, is never in an answer. When the
request requires it, it is a plain field, such as `PortalPin string`; when the
request does not require it, such as on an update that keeps the stored value,
it is a pointer.
The methods `String`, `GoString` and `LogValue` of a request type with a
secret member print `[redacted]` in place of its value, so `fmt` and
`log/slog` do not show it. The JSON body that the SDK sends holds the value.
Other ways to print a value, such as a copy into a map, show the secret: do
not log request structs.

STEGO supplies a bounded HTTPS transport. Select `otel-tracing` to include shared
logs, metrics, and traces. The application supplies no client transport code.
Call `sdk.NewClient` with a base URL, bearer token, and optional CA file and
request timeout. Call `Close` to release the client.

See the input and runtime contract (a retired record, in git history) for limits,
unsupported features, response handling, and acceptance requirements.

Version 2 preserves omitted fields, explicit JSON null, and values for nullable
properties. Nullable model fields use `nullable.Nullable[T]`. Use `Set`,
`SetNull`, and `SetUnspecified` to select the state. This replaces pointer
fields from version 1 and requires caller source changes.

An upload takes a `FileUpload`: a reader, the exact number of its bytes and its
media type. A download takes a writer, and writes to it only for an answer 200.
After an error, the writer can hold a part of the file. `DownloadName` gives the
safe name of the file from the headers of the answer. A command with files has a
second method, such as `AddClipsWithFiles`, which takes a `CommandFile` for each
name that the body gives. The transfers have 16 places and connections of their
own, and end after 40 seconds and 1 second for each 64 KiB. See
[Files](../../../docs/files.md).
