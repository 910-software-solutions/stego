From version 2.0.0 the client is the runtime library's package
`registry/runtime/kubernetes` (ST-STD-RUNTIME-R05), and the component emits no
code. Import the runtime package in a fill. Give `Options.Trace` the
`TraceClientHTTP` of `registry/runtime/tracing` to get the client signals that
the generated client of a service with otel-tracing gave. docs/upgrade.md gives
the steps for code that imported `out/kubernetes`.

This component generates a Kubernetes resource client. Add `kubernetes-client`
to an application archetype. Bind its `application-http` requirement to
`http-application`. The client uses the generated HTTP client for verified HTTPS,
request deadlines, response limits, and connection limits.

The application supplies the API URL, CA file, and private token file. The client
reads the token for each request to permit token rotation. It does not follow
redirects or include response bodies in status errors.

`Ensure` creates an absent resource or updates an owned resource with a JSON
merge patch. The application selects the required ownership labels. All labels
must match before an update or deletion. A patch uses the observed UID and
resource version. A delete uses both values as preconditions. A conflict returns
an error; the application must read the resource again before it retries.

The client preserves caller input. It retains JSON numbers as `json.Number` to
prevent loss of integer precision. The application must check conversion errors
when it reads integer fields. `Contains` ignores extra map fields, but preserves
array order and length. Number comparisons use their exact JSON text.

`NestedMap` reads a map at an explicit object path. It accepts both maps from
JSON decoding and the generated `Object` type. Missing values and wrong types
return nil. Like `Nested`, it returns a view of the object. It does not copy data
or verify identity or ownership. Do not change the input during validation.
The workload adapter can consume this view and then own the decoded byte slices.

`DeleteOwned` reports completion only after the resource is absent. An accepted
deletion does not mean that Kubernetes has removed the resource.

The application supplies resource definitions, placement rules, ownership labels,
readiness checks, retry policy, and RBAC. This component does not install resources
or supply a controller loop. The independent Widget test covers the common client
without Hypershell types. The Hypershell database workflow tests its use against
a Kubernetes API server.

`Observe` reads a bounded list, then watches from its resource version. It emits
`RESET` before a new list and `REPLACE` only after all pages pass validation.
Applications must stop cache-based writes after `RESET` until `REPLACE` arrives.
Changes arrive in order through one callback. The callback must return promptly.
A callback error stops observation. Normal disconnects retain the last cursor.
Expired watch history causes a new list. Access denial stops observation.
Reconnects read the token again and use a bounded delay with random variation.
HTTP rate limits can extend the delay through `Retry-After`, up to one hour plus
20 percent random variation. Resource writes are never retried by this client.

A snapshot can contain at most 10,000 objects, 64 MiB of encoded object data, and
1,000 pages. Each page can contain at most 100 objects. Each response or stream
frame is limited to 4 MiB. Each stream is limited to 64 MiB and five minutes.
The application must bound its own cache and handle observation errors.
`APIError` exposes the HTTP status and retry delay without response data.

These rules follow the Kubernetes list and watch protocol. See the
[Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/).
The Widget tests cover page consistency, reconnects, token rotation, expired
history, access denial, invalid paths, and callback failure.

`PatchOwned` applies changes computed from an earlier owned resource read. It
uses the UID and resource version from that exact observation. It does not read
a newer version, retry a conflict, or skip a write based on partial map equality.
This is required when an application changes one member of a shared list. After
a conflict, read the resource again and recompute the complete change. System
fields and ownership labels cannot be changed through this method. The method
preserves both input objects and reports a missing resource as an error.

Create, replace, and patch requests require `fieldValidation=Strict`. Existing
query options are preserved, but callers cannot select weaker validation.
Malformed queries fail before I/O. This prevents a supporting Kubernetes API
from silently discarding unknown fields. It does not replace the installed
resource schema or certify an external API that ignores this option. Schemas
can explicitly preserve unknown fields. See the
[Kubernetes validation contract](https://kubernetes.io/docs/reference/using-api/api-concepts/#field-validation).

`VerifyClientTLSSecret` checks an owned client certificate Secret against explicit
operator trust and an expected DNS SAN identity. It shares the server verifier's
object, size, key-pair, chain, and expiry checks. A server-only certificate fails
client verification. Neither verifier makes a network call or proves revocation
status or live connectivity.

Both verifiers require canonical base64 data and one complete private-key PEM
block. Extra certificates, keys, headers, or text in the private-key field are
rejected. Only checked certificate bytes are returned. The application selects
the identity and trust roots; the Secret cannot supply its own trust anchors.

`EnsureOpaqueSecretSet` creates or updates a bounded set of owned configuration
Secrets. It validates every desired Secret before it writes to Kubernetes.
Each response must contain exactly the desired data. Extra data causes an error;
the operation does not silently preserve or remove it. It then reads every
Secret again and checks its UID, resource version, and data before it returns
the configuration digest for a rollout. A conflict requires a new observation.
This operation does not provide a transaction across Secrets. The caller must
retain the desired values across retries.

`EnsurePassthroughRoute` creates or updates one owned OpenShift Route. It checks
the selected host, Service, port, and router admission before it calls the
application probe. It then reads the Route again. A changed UID or resource
version requires a new observation. The probe must check TLS and application
behavior through the supplied address and must obey its context deadline.
`Ensure` rejects a stored object with a different name or declared namespace
before it can send a patch.
