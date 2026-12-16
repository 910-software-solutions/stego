The endpoint transport and the HTTPS client that this page describes are the
runtime library's packages `registry/runtime/httptransport` and
`registry/runtime/httpclient` (version 2.6.0, ST-STD-RUNTIME-R05). The component
emits only the bridge, the response mappings and the package `body` with
`JSONBody`, which needs reflection that the runtime library does not use.
Import the runtime packages, and `body` for `JSONBody`, in a factory or a fill; docs/upgrade.md gives the steps for code that imported
`out/application/transport` or `out/application/client`. The client traces a
request only when `Options.Trace` is set, such as to `TraceClientHTTP` of
`registry/runtime/tracing`.

This component generates an HTTP client for one HTTPS origin. It verifies TLS,
sets request and connection limits, and rejects redirects. The application
supplies its CA file and endpoint. Each request has a five-second deadline.

`Stream` reads newline-delimited frames through a GET request. It uses the same
origin, TLS, header, and connection controls as `Do`. A stream has a five-minute
deadline, a 4 MiB frame limit, and a 64 MiB total limit. Requests and streams share
16 request slots. The callback receives frames in order. Frame data is valid
only until the callback returns. The callback must honor its context.

A stream can fail after it delivered frames. The application protocol must
retain a cursor if it needs to resume. The client does not retry requests.
`Close` cancels active requests and streams and prevents new requests.

The generated transport also supplies `FieldProjector` for list responses.
Construct it with a `FieldSchema` of public JSON names. A nil child is an atomic
value; a nonempty child declares fields in an object or in object array elements.
Construction copies the schema. The schema has at most eight levels and 1024
fields in total. A schema name has at most 128 ASCII bytes: a letter or underscore
first, then letters, digits, underscores, or hyphens.

`Parse` accepts comma-separated field paths. A final `*` selects all declared
children. Empty input selects all declared fields. There are at most 64 paths,
eight segments per path, and 4096 input bytes. Unknown paths, duplicate paths,
empty terms, and invalid wildcards return `ErrRequest`. Validation does not
depend on whether the result contains rows. Selecting an object selects its
declared children; overlapping parent and child paths produce the same result
regardless of order.

`FieldSelection.ProjectList` takes an already authorized and presented response
and the name of its item array. It preserves the envelope, item order, exact JSON
numbers, explicit nulls, and absent optional fields. It returns only selected
public fields in each item. A wildcard cannot expose an undeclared field.
The selection and projector can be shared between concurrent calls.

The encoded response limit is 8 MiB. Validation rejects duplicate JSON members,
invalid Unicode escapes, more than 32 JSON levels, more than 1024 object members,
more than 1000 array elements, and more than 100000 values in total. List items
must be objects. Invalid schemas, response shapes, and zero-value selections
return `ErrProjection`. Applications must map this contract error to a server
error, not a successful partial response. The source must bound the Go values
before encoding; these checks cannot limit arbitrary application callbacks.

Selection belongs after access checks and presentation. It does not select SQL
columns, authorize a resource, change counts, or recover omitted data. An atomic
schema field permits its complete JSON value; declare child fields when the
value needs further restrictions. The application retains responsibility for
its public field declarations and for private data in the list envelope.

Version 1.4.0 adds `ProjectListIfSelected`. Pass a nil selection when the client
did not request fields. The function returns the original public response to
the endpoint without encoding or projection work. An explicit selection uses
the checked projector. The endpoint still applies its normal encoding and
response-size checks in both cases. This adapter avoids the cost of projection
on ordinary requests; it does not replace the public response type or its access
checks with a field schema.

Generated HTTPS clients use the telemetry runtime in their call context.
The HTTP client contract (a retired record, in git history) defines
completion, propagation, privacy, and resource bounds. Independent CLI entry
points still need runtime integration.

Version 1.7 permits an empty HTTP 202 response when the endpoint response type is
`NoContent`. Structured HTTP 202 responses still require a value. Authorization
and domain errors prevent the success response. This supports durable deletion
requests without adding transport code to each application.

The generated HTTPS client accepts an optional `PeerCertificateSHA256` value.
Use it when a deployment probe must reach one exact leaf certificate. The
client still checks the CA chain, hostname, certificate purpose, and expiry.
A pin cannot replace CA trust. `New` copies the pin; a caller cannot change it
after the client starts. Recreate the client when the expected certificate
changes. The client refuses an all-zero pin.

The client gives `ErrUntrusted` when the TLS handshake refuses the
certificate of the service: a CA that does not sign the chain, another host
name, an expired certificate, or a leaf that differs from the pin. The request
was not sent. The client also gives `ErrUntrusted` for a handshake or
certificate alert from the service on a new connection, such as when the
service requires a client certificate that the client does not give: the
service refuses the TLS session before it reads the request. In these cases
the service did not do the request. Each other TLS alert, and each alert on a
connection that the client used before, gives `ErrTransport`, because it can
come after the service read the request. `ErrUntrusted` does not match
`ErrTransport`, so a caller that sends a write again after a transport failure
does not send it again.

Version 2.0.0 passes the application factory the verifier alone:
`New(verifier *auth.Verifier) (http.Handler, error)`. The factory gets no
repository, no transactor, no resource locker and no database handle, so
hand-written code reaches storage only through command and query fills
(ST-SUP-RC10-OC31). The bridge no longer binds the storage contract of the
GORM store, which STEGO no longer generates (ST-SUP-RC20-OC39). The order
parser of the transport returns its own `OrderByField`. The factory itself
goes away with ST-SUP-RC10-OC35.

Version 2.4.0 names command and query under `hands_work_to`: they took
over the storage work of the factory at 2.0.0. The registry does not load
this version while it does not hold both (ST-SUP-INV21). The emitted code
does not change.
