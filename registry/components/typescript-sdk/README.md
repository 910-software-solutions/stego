# TypeScript browser SDK

This component generates a browser client from captured OpenAPI 3.0 contracts.

To get the client of the service's own API, bind the mixin `typescript-sdk` in
the service declaration, such as `mixins: [typescript-sdk]`. The rest-crud
archetype lists it, and an rpc-service can bind it too. With no `document`
setting, the client is made from the OpenAPI document of the service in the
same run: the document that the rest-api component writes, or, with no
rest-api component, the document of the command and query routes that the
command component writes. The output is `out/tssdk`. To make a client of
another API, set `document` under `overrides.typescript-sdk` to the root
contract, and list its other files in `references`.

The client sends each request to the current browser origin, so a browser
service whose API proxy forwards the API prefix of the service serves it, as
the staff portal of a browser-service does. Give that prefix to the browser
backend (its `apis` setting) with the origin of the service.

The output contains an ES module, TypeScript declarations, and package metadata.
It has no npm runtime dependency. Import `createBrowserClient` from the output.
The client uses the current HTTPS origin and the separate STEGO browser backend.
The browser supplies cookies. Application code does not supply OAuth tokens.

Methods use the contract's `operationId`. Each method accepts an input object
with path and query fields and, where declared, `body`. A header parameter
of the operation is a field too, in lower camel case: `idempotencyKey`,
`ifMatch`, `ifNoneMatch`, `authzRevocationAfter`, `prefer` and `stegoTenant`.
These are the headers that the API proxy of the browser backend forwards; a
document with another header parameter is refused. Each value is at most 1024
visible ASCII characters. Each operation requires `stegoTenant`,
except those of the caller alone: `listMyTenants`, `openMyTenant`, `getMyAccount`,
`addMySignIn`, `detachMySignIn` and `acceptTenantInvitation`. A command requires `idempotencyKey`, such as
`{idempotencyKey: JSON.stringify(crypto.randomUUID())}`. A change of a stored
row takes the row that was read as `read`, in place of `ifMatch`, and the
client sends its version: `client.patchOrders({id, read: order, body})`. When
the row changed after that read, the error has `versionChanged: true`: read the
row again and decide again (see [The version of a
row](../../../docs/row-versions.md)). The client never makes
a key and never sends a request again: to send a write again after an unknown
outcome, send it with the same key. The optional second
argument supplies an abort signal and trace context. Results contain `status`,
`body`, `etag`, and these response headers, each a string or `null`:

- `authzRevocation`: the state of the revocation of the write, such as
  `pending` or `complete` (`Authz-Revocation`).
- `authzRevocationLocation`: the path of the revocation of the write
  (`Authz-Revocation-Location`).
- `preferenceApplied`: the wait that the service took from `prefer`, such as
  `wait=5` (`Preference-Applied`).
- `idempotentReplayed`: `true` when the answer is the stored answer of an
  earlier request with the same key (`Idempotent-Replayed: true`), and
  `false` else, such as for a first write (typescript-sdk 1.6.0; before, a
  text `"true"` or `null`).

A value that is longer than 1024 characters or that is not visible ASCII is
`null`. `SDKError.retryAfter` gives the seconds of `Retry-After` of an error
answer, such as a 503, at most 3600, or `undefined` for no value or for a
value that is not a number of seconds, such as a date.

A create answers `authzRevocation: "pending"` until the service has written
the permissions of the new row, often for less than one second. Until then, a
write that the service decides on the new row, such as a command on it or the
create of a child, gets 404. To send such a write at once, give it the
location of the create:

```ts
const bid = await client.createBids({body, idempotencyKey: JSON.stringify(crypto.randomUUID())});
await client.submitBid({id: bid.body.id, idempotencyKey: JSON.stringify(crypto.randomUUID()),
  authzRevocationAfter: bid.authzRevocationLocation ?? undefined});
```

Give `prefer: "wait=N"` too for a shorter wait. A result with no location
needs no `authzRevocationAfter`.
`RequestSchemas` contains request models. `Schemas` contains response models.
Runtime checks enforce the supported schema constraints in each direction.
The client takes a string member with a `pattern`, such as a field that
declares one, but it does not check the pattern: the service checks it and
answers 400 for a value that does not match. Thus the browser never runs a
pattern of the document, and a pattern that takes a long time on some values
cannot stop the page (typescript-sdk 1.7.0; before, the client of such a
document was refused).

Call `session()` for public session data. Call `logout()` for console sign-out.
Use the backend's `/auth/logout` page for the provider sign-out confirmation.
The client gets a fresh session CSRF token before each mutation.
Call `login()` to navigate to the same-origin login route. The client retains
a bounded local return path. It does not navigate after an API error unless
the application calls this method.

Declare `error_codes` for public API error codes that the UI needs. Use at most
64 unique names with lowercase letters, digits, underscores, and dots. Each name
starts with a letter and has at most 128 characters. Thus you can list the code
of a declared refusal of a command, such as `shipment.not_draft`:

```yaml
overrides:
  typescript-sdk:
    error_codes: [shipment.not_draft, shipment.not_found]
```

`SDKError.apiCode` contains only a declared code, or a code that each service
can give: `revocation_pending`, `reference.in_use`, `rate.caller_limited`,
`rate.tenant_limited` and `rate.search_limited`. For the last three, the status is 429, and
`SDKError.retryAfter` gives the seconds after which to send the same request
again. The client reads the member
`code` of an error answer of the media type `application/json` or
`application/problem+json`, as a command refusal gives it. Error bodies and
private diagnostic fields stay hidden. A service with several people in one
tenant gives codes of its own, such as `tenant.required`, `member.last_admin` and
`invitation.not_valid`; the client names them with no setting.

A `401` has two causes, and `SDKError.code` tells them apart:

- `reauth_required`: the session ended. Call `client.login()`.
- `sign_in_not_recent`: the session is good, but the operation asks for a recent
  sign-in, such as an invitation. Tell the person, keep what they typed, and call
  `client.login(error.loginUrl)`: the person signs in again and comes back to the
  same page. Then compare `user.sub` of `client.session()` with the one of before,
  and send the request again only for the same person. When the service refuses
  again, show it and do not sign in again by itself.

When the deployment has a list of sign-in providers with `browser`, three calls use
it. Each comes back to the page that is open:

- `client.signInProviders()` gives the names of the providers beside the main one.
- `client.login({provider: name})` signs the person in there.
- `client.addSignIn(name)` adds a sign-in of that provider to the account of the
  signed-in person. The page comes back with `sign_in=<code>`. For the codes, see
  [Add a sign-in in the browser](../../../docs/tenant-members.md#add-a-sign-in-in-the-browser).
  A service worker of the app must leave `/auth/` alone, or this fails.

See the contract and test record (a retired record, in git history) for limits
and open work. Browser telemetry and the full Hypershell UI migration remain
open. The generated Go backend supplies its existing server telemetry.

For a traced operation, pass `{traceparent}` in the method's request options.
The client captures it before the operation starts. It also applies to the
operation's CSRF session request. Reused clients do not retain trace context.
The value must use W3C version `00`, nonzero lowercase trace and span IDs, and
flags `00` or `01`. Invalid values fail before a network request. The client
does not accept arbitrary headers, `tracestate`, or `baggage`. A trace context
does not grant API access.

An operation with a file takes and gives a `Blob`. An upload has the members
`file` and `mediaType` in its input. With no `mediaType`, the client sends the
type of the `Blob`. A download gives the bytes in `body` and the name of the file
in `fileName`, or `null` when the answer gives no safe name. A command with files
takes `files`, an object with a `Blob` for each name that the body gives. The
largest size comes from the document, and a file that does not fit makes no
request. These operations end after 40 seconds and 1 second for each 64 KiB. See
[Files](../../../docs/files.md).
