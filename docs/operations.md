# Day-2 operations

This guide tells an operator how to rotate the secrets and the keys of a
running STEGO service, how to restore it from a backup, which older release
can run on a newer database, and how to read its logs. Each procedure gives its steps in order
and the reason for the order. To move a service to a newer release, see [the
upgrade guide](upgrade.md).

A process of the service reads each Secret once, at start. A new value of a
Secret reaches a process only when its pod restarts, also with the Component
`secret-files` (see [Secrets as files](delivery.md#secrets-as-files)).

## Read the logs

Each process of a service writes one JSON object on each line. The telemetry
runtime and the failure record of the process write on standard error. The
probe runtime and the console of the log provider write on standard output.
`kubectl logs` shows both.

From runtime v0.195.0 (rest-crud 3.261.0, rpc-service and browser-service
1.261.0), each line of the runtime has one form. A query that reads one
member reads it on each line.
During the rollout to this release, the pods of the old release still write
the old shapes: the fields of an access line at the top level, the fields of
a worker event under `fields` with no prefix, and a timestamp with the offset
of the local zone, such as `-05:00`. Until the last pod of the old release
stops, make each query read both shapes, such as `attributes."http.route"`
or `http.route`, and `attributes."stego.worker"` or `fields.worker`. Compare
the times as instants, not as text. After the old release stops, remove the
old shape from the query.

A line holds these members, in this order:

| Member | Value | On each line |
|---|---|---|
| `timestamp` | The time in UTC, in RFC 3339 with nanoseconds, such as `2026-11-22T07:29:43.822602285Z`. | Yes |
| `severity` | `DEBUG`, `INFO`, `WARN`, `ERROR` or `FATAL`. | Yes |
| `service.name` | The name of the service: the declared name. On the lines of the runtime and of the HTTP telemetry, `OTEL_SERVICE_NAME` takes its place when it is set. A line before the start knows the name gives `unknown_service`. | Yes |
| `service.instance.id` | The identity of the process, a random UUID v4. Each line of one process that has it shows the same identity: the runtime of the service takes the identity of the HTTP telemetry (runtime v0.196.0, rest-crud 3.262.0). The failure record has none. | No |
| `event.name` | The name of the event, such as `worker.run.failed`. | Yes |
| `message` | A fixed text. | Yes |
| `trace_id`, `span_id` | The trace and the span of the line, when it has them. | No |
| `attributes` | The fields of the event, when it has fields. | No |

Each key under `attributes` has the prefix `stego.`, such as
`stego.worker`, or it is a name of the OpenTelemetry semantic conventions for
HTTP and RPC: `http.request.method`, `http.route`,
`http.response.status_code`, `rpc.method`, `rpc.response.status_code` and
`error.type`. A value is a string, a number or a bool. A list, such as the
modes of a failure record, is one string with its names joined by commas.

A line of other code, such as of a fill, has the event name `stego.log`, so
that it cannot pass as an event of the runtime. Each line of the runtime has
an event name of its own.

A sample of each kind of line:

```json
{"timestamp":"2026-11-22T07:54:43.322614534Z","severity":"WARN","service.name":"companies","service.instance.id":"e3dd9d43-92f9-41df-b603-3e1f0f44fc6a","event.name":"http.server.request.completed","message":"HTTP request completed","trace_id":"7ce09775ddd4461b3c5bc81023e6b6ff","span_id":"4ea5b0b83ebc6dcc","attributes":{"http.request.method":"GET","http.route":"/companies/{id}","http.response.status_code":404,"stego.duration_seconds":0.000057969}}
{"timestamp":"2026-11-22T07:54:44.100000000Z","severity":"WARN","service.name":"companies","service.instance.id":"e3dd9d43-92f9-41df-b603-3e1f0f44fc6a","event.name":"rpc.server.call.completed","message":"RPC call completed","attributes":{"rpc.method":"/companies.v1.Companies/Get","rpc.response.status_code":"NOT_FOUND","stego.duration_seconds":0.0012}}
{"timestamp":"2026-11-22T07:55:43.000000000Z","severity":"WARN","service.name":"companies","service.instance.id":"e3dd9d43-92f9-41df-b603-3e1f0f44fc6a","event.name":"http.server.request.completed","message":"the local log dropped lines of this route or method and status in the last window","attributes":{"http.route":"/companies","http.response.status_code":401,"stego.dropped":140}}
{"timestamp":"2026-11-22T07:29:43.822602285Z","severity":"ERROR","service.name":"procurement","service.instance.id":"bf92e4a3-cf54-426b-85c5-f53949eea54f","event.name":"worker.run.failed","message":"A worker run did not commit","attributes":{"stego.worker":"record-jobs","stego.outcome":"rolled_back","stego.cause":"fill_error"}}
{"timestamp":"2026-11-22T07:29:43.823000000Z","severity":"WARN","service.name":"procurement","service.instance.id":"bf92e4a3-cf54-426b-85c5-f53949eea54f","event.name":"command.consumer.run_failed","message":"a consuming worker's run did not commit: record-jobs rolled_back fill_error","attributes":{"stego.worker":"record-jobs","stego.destination":"procurement","stego.event_id":"0190a1b2-0000-7000-8000-000000000001","stego.attempt":3,"stego.outcome":"rolled_back","stego.cause":"fill_error"}}
{"timestamp":"2026-11-22T07:27:14.240366648Z","severity":"INFO","service.name":"procurement","service.instance.id":"bf92e4a3-cf54-426b-85c5-f53949eea54f","event.name":"migrate.step.completed","message":"the step of the migration job completed","attributes":{"stego.step":"tables","stego.outcome":"ok","stego.duration_seconds":0.41}}
{"timestamp":"2026-11-22T07:27:13.205904421Z","severity":"INFO","service.name":"procurement","service.instance.id":"bf92e4a3-cf54-426b-85c5-f53949eea54f","event.name":"service.listening","message":"the server listens","attributes":{"stego.server":"http","stego.address":"[::]:8080"}}
{"timestamp":"2026-11-22T07:20:01.000000000Z","severity":"ERROR","service.name":"procurement","event.name":"service.failed","message":"Service failed","attributes":{"stego.stage":"service.start.database","stego.modes":"api","stego.fault":"database.authentication","stego.object":"database","stego.remedy":"...","stego.cause":"authentication_failed","stego.sqlstate":"28P01"}}
{"timestamp":"2026-11-22T07:29:50.000000000Z","severity":"INFO","service.name":"procurement","service.instance.id":"bf92e4a3-cf54-426b-85c5-f53949eea54f","event.name":"stego.log","message":"a line of a fill"}
```

The lines in order: an access line, the line of a gRPC call, the count line
of dropped access lines, a built-in worker event of the probe, a warning
record of the log provider, a line of the runtime through `log/slog`, the
line of a listener, the failure record of a process, and a line of a fill.

At the default level, `info`, a service writes these lines. The fields are
the keys under `attributes`:

| Event | When | Fields | Severity |
|---|---|---|---|
| `http.server.request.completed` | Each HTTP request, with or without a collector | `http.request.method`, `http.route` (the route template, such as `/orders/{id}`, or `/jobs/{job_id}/status:convert` for a declared command route), `http.response.status_code`, `stego.duration_seconds`, `error.type` for a status of 500 or more, and `stego.error_code`, the fixed code of the answer, for a status of 400 or more, such as `SVC-AUT-001` for a 401 of the authentication, `tenant.not_provisioned` for a 403 of the tenant check, `unavailable` or `internal` (from otel-tracing 1.26.0 and runtime v0.208.0; never a value of the request). The router sets `http.route`, so an answer that comes before the router has no `http.route`, also on a path that a route matches: a 401 of the authentication; a 403 `tenant.not_provisioned` and a 503 of the tenant check, such as when the database takes no connection; a 503 of a process that does not run the api mode; and a 400 or 413 of the request check of a collection body, such as a body that is not JSON, or a missing `Idempotency-Key` on a route that requires the key (walkthrough 27, R-ROUTE; walkthrough 28, R-ROUTE2). A path that no route matches has none too. To find why such a request was refused, read `stego.error_code`. To find such lines of one route, filter on the status and the method. | INFO for a normal status, WARN for 400 to 499, ERROR for 500 or more |
| `rpc.server.call.completed` | Each gRPC call | `rpc.method`, `rpc.response.status_code`, `stego.duration_seconds`, `error.type` for a server failure | INFO for OK, ERROR for a server failure, WARN for other codes |
| `command.refused` | A command that answers 400 to 499, such as a declared refusal | `stego.action`, `stego.resource_type`, `stego.status`, `stego.code` (such as `shipment.not_draft`, `denied` or `invalid`), `stego.field` when the refusal names one | INFO |
| `authn.token.refused` | An HTTP request whose token the verifier refused with 401, or a gRPC call whose token it refused with `UNAUTHENTICATED`, at most one line for each reason in one minute for both together (a gRPC call from runtime v0.266.1) | `stego.reason` (a fixed text, see [Find why a token gets 401](#find-why-a-token-gets-401)) and `stego.held_back`, the count of the refusals of that reason that wrote no line since the last one | WARN |
| `authn.account.unreadable` | A request whose token is good, but the account of its sign-in could not be read from the database: 503 or 500 over HTTP, `UNAVAILABLE` or `INTERNAL` over gRPC, never 401, at most one line in one minute | `stego.unavailable` (true when the database cannot serve now) and `stego.held_back` | WARN |
| `auth.auth_time_missing` | An operation needed a recent sign-in and the token holds no `auth_time` that is a whole number of seconds, so it was refused with 401 and the code `auth.sign_in_not_recent`, at most one line in one minute for each demand (see [Let the provider tell when a person signed in](#let-the-provider-tell-when-a-person-signed-in)) | `stego.held_back`, the count of such refusals that wrote no line since the last one | WARN |
| `account.sign_in.changed` | A person added a sign-in to their account or took one off. The row in `stego_sign_in_changes` is the record; the line is its copy outside of the database | `change` (`attached` or `detached`), `account` and `sign_in`, which are opaque IDs | INFO |
| `authn.provider.away` | The start of a service with a list of sign-in providers, when the keys of one of them did not load. The service serves the people of the others, and loads the keys when a token of that provider comes, at most one time in 30 s | `stego.provider` (the name in the list), `stego.error` (a fixed text) and `stego.remedy`, which tells a wrong issuer in the list (`discovery document issuer`) from a provider that is down (`discovery document` or `load`) | WARN |
| `migrate.provisioning.sign_in_taken_off` | The migration job, for a person in the list of the operators or the openers whose sign-in was taken off an account, by the person or by a recovery. The job makes a new account for it and gives that one the relation | `relation`, `place` (in the list) and `stego.remedy` | WARN |
| `migrate.provisioning.open_to_everyone` | The migration job, when the openers are `everyone` | `stego.setting` | WARN |
| `worker.run.completed` | A worker run that committed: the run of one tenant in a tick, or one consumed message | `stego.worker` | INFO |
| `worker.run.failed` | A worker run that did not commit | `stego.worker`, `stego.outcome`, `stego.cause` (a fixed class) | WARN for the cause `relations_pending`, ERROR for each other cause |
| `service.listening` | The HTTP or the gRPC server listens. The HTTP server listens from the first moment of the process and answers the probes; the service serves after `service.start.completed` | `stego.server` (`http` or `grpc`), `stego.address` | INFO |
| `service.start.waiting` | A try of the start failed, as a part that it needs is away: the first try of each fault class and object, and then at most one line in a minute (see [A start that waits and a start that stops](delivery.md#a-start-that-waits-and-a-start-that-stops)) | `stego.stage`, `stego.fault`, `stego.object`, `stego.remedy`, `stego.cause`, `stego.tries`, `stego.next_try_ms` | WARN |
| `service.start.wait_ended` | The part that the start waited for is back | `stego.tries`, `stego.waited_ms` | INFO |
| `service.start.stage` | A stage of the start ended. The service runtime writes one for each of its stages when the stage ends (`runtime.database.main`, `runtime.migration_ledger`, `runtime.release_report`, `runtime.schema_manifest`, `runtime.database.audit`, `runtime.database.charges`, `runtime.spicedb`, `runtime.authn`, `runtime.authn.discovery`, `runtime.authn.key_document`); main writes one for each of its stages when the service is built (`process.init`, from the start of the process to main, on Linux; `startup`; each `component.<name>.constructor[<n>]`; `http.handler`, `http.configure`, `http.listen`) (from runtime v0.224.0 and archetypes 3.312.0 / 1.312.0) | `stego.stage`, `stego.duration_ms`, and `stego.start_ms` (the time from the start of the service runtime to the start of the stage) on the lines of the runtime | INFO |
| `service.start.runtime` | The service runtime started | `stego.duration_ms` | INFO |
| `service.start.completed` | The service is built, and its handler takes the requests | `stego.duration_ms`, the time from the start of the process to that moment | INFO |
| `migrate.job.started` | The migration Job starts | none | INFO |
| `migrate.step.started` | A step of the migration Job starts | `stego.step` | INFO |
| `migrate.step.completed` | A step of the migration Job ends | `stego.step`, `stego.outcome` (`ok` or `failed`), `stego.duration_seconds`, `stego.cause` for a failed step that has a fixed class | INFO for `ok`, ERROR for `failed` |
| `migrate.job.completed` | The migration Job ends with no failure | `stego.outcome`, `stego.duration_seconds` | INFO |

A consuming run with the cause `relations_pending` waits for the relations
of a row that the relay did not write yet, such as the row that the message
before made. The outbox dispatches the message again, and a later run
commits, so the line is a WARN and not an alert. A run that waits past the
bound of the wait (10 attempts or 5 minutes) has another cause, such as
`fill_error`, and is an ERROR, as is each run whose message is parked.

The lines `service.start.stage` tell where the start of a pod spends its
time. The stages of the runtime that wait on the network run at the same time:
the key set (`runtime.authn` and its loads) runs beside the steps of the
database from the start, and the audit pool, the pool of the charges and
SpiceDB run together after the schema check. So their durations overlap: read
`stego.start_ms` with `stego.duration_ms`. The stage of main that holds a
component, such as `component.stego-runtime.constructor[0]`, holds each stage
of the runtime. The stage `http.handler` holds the wait for the document of the
validation middleware, which loads in the background from its constructor. `stego apply` refuses a document of the
middleware that does not load, validate or route. A document that still does
not load at the start, such as a changed binary, stops the process when main
builds the handler: after the service runtime started and reported its
release, and before the service serves.

A failed migration Job ends with the failure record of the process, which
names the step in `stego.stage`. A start line with no end line names the
step that waits, such as for a lock.

Each database call writes `db.client.operation.completed`. A call that does
not fail is DEBUG, so it shows only at the level `debug`. A call that fails is
ERROR. A request makes several database calls, so the access line of the
request is the INFO line.

### Find why a token gets 401

The 401 answer does not tell the caller why the verifier refused the token.
From runtime v0.264.0 (rest-crud 3.357.0, rpc-service and browser-service
1.357.0), the WARN line `authn.token.refused` tells the operator:
`stego.reason` is one fixed text for the first check that failed. A gRPC call
with a refused token gets `UNAUTHENTICATED` with the text `invalid access
token` for each reason, and writes the same line from runtime v0.266.1
(rest-crud 3.361.0, rpc-service and browser-service 1.361.0). The most frequent
reasons are:

| `stego.reason` | What to look at |
|---|---|
| `issuer` | The `iss` of the token is not the issuer of the service (the `issuer` of the declaration, `STEGO_AUTHN_ISSUER`, or an entry of [the list of providers](#let-one-service-trust-several-sign-in-providers-oidc-auth)), character for character. From rest-crud 3.364.0 (rpc-service and browser-service 1.364.0) this is the first check after the form of the token. |
| `audience` | The `aud` of the token does not hold the audience of the service; or, for an ID token, it holds another one too, or `azp` is not the audience. |
| `id token` | The token is marked as an ID token and `accept_id_token` is off, or it is a logout token or another kind of token. See [Accept an ID token as the bearer](#accept-an-id-token-as-the-bearer-oidc-auth). |
| `type` | The header `typ` is not `JWT`, `at+jwt` or `application/at+jwt`. |
| `algorithm` | The algorithm is not a declared one, or it is not the one of the key. |
| `the key set has no keys yet`, `the key set is out of date` | The service cannot load the keys of the provider, for the whole time since the start or for 15 minutes. From rest-crud 3.364.0 (rpc-service and browser-service 1.364.0) the answer is 503 with `Retry-After`, or `UNAVAILABLE` over gRPC, and not 401, so nobody is signed out. |
| `unknown key`, `signature` | The key set does not hold the key of the token. See [Rotate the OIDC signing key](#rotate-the-oidc-signing-key). |
| `expiry`, `issue time`, `not before` | The token expired, or the clock of the provider or of the pod is wrong. |
| `subject`, `role claim`, `profile claim` | The claim is missing or does not have the form that the service reads. |
| `sign-in time` | The token holds an `auth_time` that is in the future: the clock of the provider or of the pod is wrong. |
| `format` | The credential is not a JWT, such as an opaque access token. |

The line holds no token, claim, key ID, path, method or argument, so it does
not tell if the token came over HTTP or gRPC. When the service sends traces,
the `trace_id` of the line of an HTTP request is that of its access line. Any
caller can cause the line, so `stego.held_back` shows how many refusals had no
line of their own. A request or a call with no Bearer credential does not write
this line.

### Alert on a full disk or no memory of the database

When the database cannot serve a command now, the command answers 503 with
`Retry-After`, and the runtime writes one WARN line
`command.database.unavailable` for each action and step in 10 seconds. The
line has `stego.action`, `stego.step` and `stego.sqlstate_class`: the class
of the SQLSTATE only, never the full code and never the message. From runtime
v0.202.0 (rest-crud 3.269.0, rpc-service and browser-service 1.269.0):

The tenant gate of a service that declares provisioning reads the tenant
list before each command or query. When the database cannot serve it, such as
a pool that cannot connect for SQLSTATE 53300, the call gets 503 or
`Unavailable` before any command runs. From runtime v0.214.0 the gate
writes the same line, with `stego.action` `tenant-gate` and `stego.step`
`http` or `grpc`. Before, it wrote no line, so the page on class 53 did not
fire (walkthrough 29, SQL53-LOG).

| `stego.sqlstate_class` | Cause | Action |
|---|---|---|
| `53` | The server has no resources: a full disk (53100), no memory (53200) or too many connections (53300). | Page the database operator. A retry does not help until the operator adds disk or memory, or lowers the load. |
| `57` | The server shuts down or restarts, such as for a failover (57P01, 57P03). | Wait for the failover. Page when the lines continue past it. |
| `08` | A connection was lost or refused by the server. | Look at the network and at the server. |
| `55` | The database takes no new connection, such as after `ALTER DATABASE ... ALLOW_CONNECTIONS false`. | See the runbook line on an interrupted tenant-database delete below. |
| `none` | No SQLSTATE, such as a refused TCP connection or a lost socket. | Look at the network and at the server. |

Make an alert on `event.name` `command.database.unavailable` with
`attributes."stego.sqlstate_class"` `53` a page of its own. A disk or memory
fault does not end when the clients retry, and the 503 lines alone look like
an outage. The volume of the database and the memory of its host also need
alerts of their own in the database platform, so that the operator acts
before the class 53 lines start.

### An interrupted tenant-database delete

The delete of a tenant database (`DeleteDatabase` of `postgres-client`) sets
`ALLOW_CONNECTIONS false` on the database before it drops it. When the delete
stops between the two steps, such as for a lost connection or a stopped
process, the database stays, and it takes no new connection. Each client of
that database then gets 503 with `Retry-After`, with
`stego.sqlstate_class` `55` on the WARN line, until an operator acts. A retry
of the client does not help.

To end it, run the delete again: it reads its ledger, finds the state
`deleting` and continues. Do not set `ALLOW_CONNECTIONS true` by hand on a
database whose ledger row is `deleting`.

No line holds a value of a request: no path value, query, header, body,
token, tenant, principal, resource ID or error text. The route is the
template, never the path. The one exception is `request.over_limit`, which
names the tenant and the opaque ID of the caller that is over a rate limit. A line also holds no IP address and no user agent
of the client, because these are personal data. To find the source of a
request, such as of a flood of 401 answers, use the access log of the ingress
or the router in front of the service.

The access lines cannot push out the failure lines:

- The WARN access lines of one route and status, and in a budget of their
  own the ERROR access lines, write at most 10 lines in one minute. When the
  minute ends with lines dropped, one line of the same event with the route,
  the status and `stego.dropped`, the count of the dropped lines, follows at
  the end of the minute, also when no later request of that route and status
  comes (from runtime v0.195.0; before, the line came only with the next
  request of the same route and status). The same is true for the method and
  the status of a gRPC call, and for the WARN and ERROR lines of one event
  name on the console of the log provider and of the probe.
- The last 64 places of the local queue (of 256) take only the service events
  and the ERROR lines.
- `worker.run.completed` never takes the last 16 places of the queue of the
  built-in events (of 64), which stay for `worker.run.failed` and the
  service events.

A line that the queue drops is counted, and the line is not written.

### Lower or raise the volume

`STEGO_LOG_LEVEL` sets the lowest severity of the lines on standard output
and standard error: `debug`, `info`, `warn` or `error`. When it has no value,
the level is `info`. Give it in the ConfigMap `<service>-config`, as the other
optional settings. The service and the migration Job do not start with
another value, and the error does not show the value.

- `warn` keeps the access lines of the answers of 400 or more, the failed
  worker runs, the failed steps and each other warning and error. It removes
  the lines of the normal answers, of the refusals, of the worker runs that
  committed and of the steps that end ok.
- `error` keeps only the errors.
- `debug` adds the database calls that do not fail.

The service events, such as `service.ready` and `service.stopping`, are on
the console at each level. The lines of the security class are written at
each level too:

- `audit.sink.entry_conflict` (WARN, `auditsink: the default sink holds
  another entry under the ID of an entry`): a row of the default audit sink
  changed.
- `idempotency.answer.unopened` (WARN, `idempotency: a stored answer does not
  open`): a key of the key ring was removed too early, or a row changed.
- `command.authz.undecided` and `query.authz.undecided` (WARN, `command: the
  authorization provider could not decide` and `query: the authorization
  provider could not decide the read`).
- `query.fill.failed` (ERROR, `query: the fill failed`, from runtime
  v0.211.0): a query fill ended with an answer of 500. The line gives the
  query and the fixed cause class `fill_error`, `audit`, `closed`, `panic`,
  `deadline` or `canceled`, and `held_back`. It holds no error text, no value
  and no ID. A refusal, a missing row and a bad request write no line.
- `command.seal.pass` and `command.reseal.pass` (INFO): a pass of the seal or
  the re-seal of a secret column.

The limits of the requests write these:

- `service.start.rate_limits` (INFO): the mode at the start, whether the
  deployment changed it (`stego.mode_changed`), and the count of the limits that
  the deployment changed (`stego.limits_changed`), with no ID and no number.
- `request.over_limit` (WARN): a request over a limit, with the route, the limit
  (`caller` or `tenant`), the outcome (`refused` or `reported`), the tenant ID
  (`stego.tenant`) and the opaque ID of the caller (`stego.principal`). It comes at most
  one time a minute for one caller, route and limit, 3 times a minute for one
  caller, and 20 times a minute for a process; the next one gives the count held
  back. The counter
  `request.limited` counts each such request. Its outcome `untracked` is a
  request that was served and not counted, because the table of the limits was
  full.
- `database.share.busy` (WARN): a tenant held its part of the database
  connections, and another request of it waited 5 seconds and got 503.

 The export to an OpenTelemetry collector does not
change with the level: a collector filters the records by severity. Keep the
migration Job at `info`, so its log shows each step.

## Change the rate limits of a deployment

`STEGO_RATE_LIMITS` changes the [declared limits](commands-queries-workers.md#limit-requests)
of one deployment with no new build. Give it in the ConfigMap
`<service>-config` and restart the pods. It holds one JSON object, and each
member is optional:

```json
{"mode": "report",
 "caller": {"rate": "50/s", "burst": 500},
 "tenant": {"rate": "1000/s", "burst": 5000},
 "routes": {"commands.send-campaign": {"caller": {"rate": "20/h"}},
            "collections.invoices.list": {"tenant": {"rate": "100/s", "burst": 300}}},
 "tenants": {"acme": {"rate": "2000/s", "burst": 10000}},
 "callers": {"user:01a2b8dc-6edc-7b2d-9ae0-5f273e098b67": {"rate": "200/s", "burst": 2000},
             "https://sso.example.com import-service": {"rate": "50/s"}}}
```

- `mode` is `enforce` or `report`. When the limits refuse real people, set
  `{"mode":"report"}`: the service then refuses nobody and still counts.
- `caller` and `tenant` change the limits of the service.
- `routes` changes a number that the declaration gives a route. It cannot give
  a limit to a route that has none.
- `tenants` gives one tenant, by its ID, a number in place of the limit of the
  service. `callers` does the same for one caller. Neither changes the limit of
  a route.
- Name a person in `callers` by their account, with the text that the event
  `request.over_limit` shows, such as `user:01a2b8dc-…`. The number then holds
  for all sign-ins of the person together. Name a program that has no account
  by the issuer of its token, one space and the subject. The process does not
  start with a subject alone, because two providers can give one subject to two
  people.

It cannot remove a limit, and a service whose declaration states the mode
`none` refuses it. The process does not start with a value that it cannot read,
and the error names the setting and never shows the value.

## Where each secret is

Restart each workload that the table names for a key after you change the
key. `<service>` is the name of the Deployment of the api mode,
`<service>-worker` the Deployment of the worker and controller modes, and the
migration Job is `<service>-migrate-<release>`.

| Secret | Key | What it holds | Read by |
|---|---|---|---|
| `<service>-database` | `url` | the connection string of the runtime login | `<service>`, `<service>-worker` |
| `<service>-database` | `worker-url` | the connection string of the worker login | `<service>-worker` |
| `<service>-database-relay` | `url` | the connection string of the relay login | `<service>-worker` |
| `<service>-database-owner` | `url` | the connection string of the migration login | the migration Job |
| `<service>-kafka-client` | `password`, `ca-crt` | the SCRAM password of the Kafka user, and the CA of the brokers | `<service>-worker` |
| `<service>-query-cursor` | `key` | the key of the list cursors | `<service>` (the api mode only) |
| `<service>-spicedb` | `preshared-key` | the key of SpiceDB | `<service>`, `<service>-worker`, the migration Job |
| `<service>-secret-key-ring` | `key-ring` | the key ring of the secret fields, only for a service with a secret field | `<service>`, `<service>-worker` |

A browser service has one Deployment, `<service>`, which reads the key `url`
of `<service>-database`. Its migration Job reads `<service>-database-owner`.

## Give the database logins their passwords

The role migration (`out/internal/tenancy/migrations/roles.sql`) makes the
roles of a rest-crud or an rpc-service service with no login and no password.
No STEGO command sets a password. The database administrator gives a login to
four of the roles, one time, after the role migration and before the first
migration Job. For a browser service, use the SQL of the
[browser backend](../registry/components/browser-backend/README.md) in place
of this section.

| Role | Connection setting | What connects with it |
|---|---|---|
| `<service>_owner` | `STEGO_MIGRATION_DATABASE_URL` | the migration Job only |
| `<service>_runtime` | `DATABASE_URL` | each mode of the service |
| `<service>_worker` | `STEGO_WORKER_DATABASE_URL` | the worker mode |
| `<service>_relay` | `STEGO_RELAY_DATABASE_URL` | the worker mode, for the relationships that go to SpiceDB |

Each setting has a `_FILE` form, such as `DATABASE_URL_FILE`, which names a
file that holds the connection string. The table in [Where each secret
is](#where-each-secret-is) gives the Secret and the key of each one. Do not
give a login to `<service>_idempotency_purge` or `<service>_outbox_relay`:
they own functions, and the role migration refuses one that can log in.

In a role name, each `-` of the service name is a `_`. Do these steps on a
host that only the administrator uses:

1. Make a password for each role, in a file that only you can read. The
   password has only hexadecimal digits, so it needs no encoding in a
   connection string:

   ```sh
   (umask 077; for role in owner runtime worker relay; do openssl rand -hex 32 > "$role.password"; done)
   ```

2. Connect with `psql` as the database administrator. Make sure that the
   server keeps passwords as SCRAM: `SHOW password_encryption` must give
   `scram-sha-256`. If it gives `md5`, run `SET password_encryption =
   'scram-sha-256';` in the session first. Then set each password.
   `\password` asks for the password and sends only its SCRAM verifier. Thus
   the password is not in the SQL, the shell history or the list of
   processes, and the server log can hold only the verifier:

   ```psql
   SHOW password_encryption;
   \password <service>_owner
   \password <service>_runtime
   \password <service>_worker
   \password <service>_relay
   ```

3. In the same session, let the four roles log in:

   ```sql
   ALTER ROLE <service>_owner LOGIN;
   ALTER ROLE <service>_runtime LOGIN;
   ALTER ROLE <service>_worker LOGIN;
   ALTER ROLE <service>_relay LOGIN;
   ```

4. Write each connection string into a file. `printf` and `$(...)` with `cat`
   keep the password out of the list of processes, because `printf` is a part
   of the shell:

   ```sh
   (umask 077; for role in owner runtime worker relay; do
     printf 'postgres://%s:%s@%s/%s?sslmode=verify-full' "<service>_$role" "$(cat "$role.password")" '<host>:5432' '<database>' > "$role.url"
   done)
   ```

5. Put each connection string into the key of its Secret, with your secret
   operator. When you make a Secret with `kubectl`, use `--from-file`, such as
   `--from-file=url=runtime.url`. Do not use `--from-literal`, which puts the
   password on the command line.
6. Remove the files: `shred -u *.password *.url`.

You can run the role migration again at a later time, such as after an
upgrade. From tenancy 2.0.1, it keeps the logins and the passwords of these
four roles, and it resets each other attribute, such as `SUPERUSER`,
`CREATEDB` and `BYPASSRLS`. Before that version, it set `NOLOGIN` on the four
roles. The open connections stayed, and each new connection failed with
SQLSTATE 28000. After such a run, do step 3 again. The passwords are still
there.

## Rotate a database password

PostgreSQL holds one password for each login. Thus, when you change the
password of a login, each new connection with the old password fails with
SQLSTATE 28P01, and each connection that is open stays open. The service
keeps a pool of connections, and it opens a new connection when it needs
more. STEGO does not let a second login act as the runtime role: the
migration Job refuses a member of a role of the service that it did not
grant. So use the method "change, then roll". The method has a short window:
a request that needs a new connection between step 2 and the end of step 3
fails. The question ST-SUP-Q180 asks for a method with no window.

Do these steps for a login, in this order, with no pause between them:

1. Make a new secret value. Write the new connection string into the key of
   the Secret that holds it (see the table above), with your secret operator.
   The running pods continue with the old value.
2. As a database administrator, set the new password of the login in `psql`.
   `\password` sends only the SCRAM verifier:

   ```psql
   \password <service>_runtime
   ```

3. Restart each workload that reads the key. For the runtime login, these are
   both Deployments:

   ```sh
   kubectl rollout restart -n <namespace> deployment/<service> deployment/<service>-worker
   kubectl rollout status -n <namespace> deployment/<service>
   kubectl rollout status -n <namespace> deployment/<service>-worker
   ```

4. Look at the logs of the new pods. A failure record with the stage
   `service.start.database` and the cause `authentication_failed` shows a pod
   that has the old value.

Why this order:

- Step 1 is first, so that each pod that starts from now on gets the new
  value. A pod that starts between step 1 and step 2 fails with
  `authentication_failed` and restarts, and it starts after step 2.
- Step 3 must restart the worker Deployment too. It also holds the key `url`
  of `<service>-database`. A worker pod that keeps its open connections works
  until it restarts for another reason. Then it does not start, and no event
  goes out until it starts.

For the other logins:

- The worker login (`worker-url`) and the relay login: restart
  `<service>-worker` only.
- The migration login: change it when no migration Job runs. No pod holds it.
  The next migration Job reads the new value.
- The login of a browser service: restart `<service>`.

## Rotate the Kafka SCRAM password

Kafka holds one SCRAM password for each user and mechanism, and a session
that is open stays open. Thus "change, then roll" works as for PostgreSQL.
With two Kafka users, the rotation has no window. The worker Deployment is the
only workload that holds the Kafka credential.

The method of two users, with no window:

1. Make a second user for the service, such as `orders-b` for `orders`, with
   a new password. Do not put the password on the command line, where `ps` and
   the shell history show it. Write the setting into a file that only you can
   read, give the file to `kafka-configs.sh`, and then remove the file:

   ```sh
   (umask 077; printf 'SCRAM-SHA-512=[password=%s]\n' "$(cat <file of the new password>)" > scram.properties)
   kafka-configs.sh --bootstrap-server <broker> --command-config <admin properties> --alter \
     --add-config-file scram.properties --entity-type users --entity-name orders-b
   shred -u scram.properties
   ```

   With Strimzi, change the `KafkaUser` resource in place of this command.

2. Give the second user the same ACLs as the first. List them with
   `kafka-acls.sh --list --principal User:orders`, and add each one for
   `User:orders-b`: write on the topic of the service, and read on each source
   topic and on each consumer group of a subscription (see [Access to the
   topic](subscriptions.md#access-to-the-topic)).
3. Set `STEGO_KAFKA_USERNAME=orders-b` in the ConfigMap `<service>-config`, and
   write the new password into the key `password` of `<service>-kafka-client`.
4. Restart the worker Deployment, and wait until it is available:

   ```sh
   kubectl rollout restart -n <namespace> deployment/<service>-worker
   kubectl rollout status -n <namespace> deployment/<service>-worker
   ```

5. Remove each ACL of the first user with `kafka-acls.sh --remove` and the
   options that added it. Then remove its SCRAM credential:

   ```sh
   kafka-configs.sh --bootstrap-server <broker> --command-config <admin properties> --alter \
     --delete-config 'SCRAM-SHA-512' --entity-type users --entity-name orders
   ```

The next rotation moves back to the first user. The consumer group is a name
of the service, not of the user, so its offsets stay.

Why this order: in step 4, the old pods use the first user and the new pods use
the second user, and both users are valid. Only after the last old pod stopped
does step 5 remove the first user.

The method "change, then roll" with one user: set the new password with
`kafka-configs.sh --alter --add-config-file`, as in step 1, write it into the Secret, and restart
the worker Deployment at once. The running worker keeps its session. A worker
pod that starts with the old password cannot send or read events until it has
the new value.

## When a credential leaked

A rotation does not close the sessions that are open. PostgreSQL keeps each
connection that authenticated with the old password, and Kafka keeps each
session of the old password or the removed user. A person who has the leaked
credential and an open connection keeps it after the rotation, with no end
time. Thus, when a credential leaked, do these steps after the rotation:

1. When the rollout is complete, close each connection of the login that
   started before the rollout. As a database administrator:

   ```sql
   SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = '<login>' AND backend_start < '<time of the end of the rollout>';
   ```

   The service opens new connections with the new password. To stop each new
   connection of the login at once, run `ALTER ROLE <login> NOLOGIN` first, and
   `ALTER ROLE <login> LOGIN` after the rotation. `NOLOGIN` does not close a
   connection that is open; only the `pg_terminate_backend` above does.
2. For Kafka, make sure that each broker sets `connections.max.reauth.ms`, such
   as 3600000. Then a session must authenticate again within that time, and a
   session of a removed credential ends. If the brokers do not set it, do a
   rolling restart of the brokers after the rotation.

## Rotate the OIDC signing key

The API of a rest-crud or an rpc-service service verifies a token with the key
set of the issuer, from `STEGO_AUTHN_KEYS_URL`. Each pod keeps a copy of the
key set, and it loads the key set again in these cases:

- A token names a key ID (`kid`) that the copy does not hold. The pod loads the
  key set before it answers. It loads at most once in 30 seconds (the
  cooldown). A token of an unknown key in the cooldown gets 401.
- From runtime v0.134.0: the refresh age of the copy is the `max-age` of the
  `Cache-Control` header of the key set, bounded to 1 to 5 minutes, and 5
  minutes when the issuer sends none. From half the refresh age, a request
  starts a load in the background. At the refresh age, a token of a known key
  waits for the load. Thus a removed key stops within the refresh age, plus
  the load timeout of 5 seconds.
- Before runtime v0.134.0: when the copy is older than 5 minutes, the next
  request still uses the copy, and it starts a load in the background. When
  no load succeeded in 15 minutes, the pod refuses each token.

The runtime version of your service is in the line
`github.com/910-software-solutions/stego/registry/runtime` of its `go.mod`.

A browser service loads the key set of the issuer again when a token names an
unknown key ID.

Do the steps in this order (OpenID Connect Core 1.0, section 10.1.1, and RFC
7517):

1. Publish the new key in the key set of the issuer, beside the old key. Do
   not sign with it yet.
2. Wait until each replica and each cache of the issuer serves the new key
   set. Then wait the refresh age: from runtime v0.134.0, the `max-age` of
   the key set (5 minutes when the issuer sends none); before it, 6 minutes.
   Then each pod that gets requests has a copy with the new key, and no
   request waits for a load. A token of an unknown key, also one that a
   stranger sends, starts the cooldown, so do not wait less.
3. Sign the new tokens with the new key.
4. Keep the old key in the key set until each token that it signed has
   expired: the longest lifetime of an access token of the issuer, plus 60
   seconds of clock skew.
5. Remove the old key from the key set.

Why this order:

- A token of the new key that comes before the key set holds the key gets 401.
  It also starts the cooldown, so the pod refuses the new key for up to 30
  seconds after you publish it.
- A token of the old key that comes after you remove the key is refused.
  Step 4 makes sure that no valid token is of the old key.

A pod accepts a token of a removed key until its copy reaches the refresh age:
from runtime v0.134.0, at most the `max-age` of the key set plus 5 seconds;
before it, until the copy is 5 minutes old and a request loads the key set
again, and up to 15 minutes when the loads fail. Thus a removal is not a
revocation. When a key leaked:

1. When the leaked key is the key that signs now, publish a new key and sign
   with it at once (steps 1 to 3 with no wait), so that the removal does not
   stop the new tokens.
2. Remove the leaked key from the key set.
3. Restart each Deployment that verifies tokens, so that each pod loads the key
   set at start. The worker pods serve the same routes as the API pods, so
   restart them too:

   ```sh
   kubectl rollout restart -n <namespace> deployment/<service> deployment/<service>-worker
   ```

   A browser service loads the key set again only on an unknown key ID, so
   restart its Deployment `<service>` too.

When the service reads the key set from the file `STEGO_AUTHN_KEYS_FILE`, it
reads the file only at start. Restart the pods after step 1 and after step 5.

## Name the sign-in provider in the deployment (oidc-auth)

From rest-crud 3.364.0 (rpc-service and browser-service 1.364.0),
`oidc-auth` does not need the issuer and the audience in `service.yaml`. State neither when the repository is public, or
when one release runs in more than one environment:

```yaml
overrides:
  auth-provider: oidc-auth
  oidc-auth:
    algorithms: [ES256]
```

Then the deployment gives both, for example in the ConfigMap of the service:

```
STEGO_AUTHN_ISSUER=https://idm.example.com/oauth2/openid/tasks
STEGO_AUTHN_AUDIENCE=tasks
```

- The service finds the key set through the discovery document of the issuer,
  as with an issuer in the declaration.
- Without one of the two settings the service refuses to start. The failure
  record names the setting, such as
  `service.start.setting.oidc-auth.STEGO_AUTHN_ISSUER`.
- A value that the declaration states wins. A setting that differs from it
  refuses the start.
- The algorithms, the subject claim, the role claim and `accept_id_token` stay
  in the declaration.

**Who can change the ConfigMap can then name the provider whose people the
service lets in.** Give that right only to those who may deploy the service.
To close it, state the issuer in the declaration.

### Go from jwt-auth to oidc-auth

A service that uses `jwt-auth` only because its declaration names no provider
can go to `oidc-auth` in one release:

1. In `service.yaml`, change `auth-provider: jwt-auth` to
   `auth-provider: oidc-auth`, and move `algorithms`, `header` and
   `roles_claim` under `oidc-auth`. `oidc-auth` has no `public_key_file` and
   no `key_id`.
2. Remove `STEGO_AUTHN_KEYS_URL` or `STEGO_AUTHN_KEYS_FILE` from the
   deployment. The service refuses to start while one of them is set. Remove
   it in the same rollout, because the release before needs it.
3. Keep `STEGO_AUTHN_ISSUER` and `STEGO_AUTHN_AUDIENCE` as they are.

The issuer does not change, so each person keeps their grants. The pods must
reach the discovery document at `<issuer>/.well-known/openid-configuration`.

## Let one service trust several sign-in providers (oidc-auth)

From rest-crud 3.364.0 (rpc-service and browser-service 1.364.0),
one service can let in the people of 1 to 10
OpenID Connect providers, such as a company's directory and a public one. Say in
`service.yaml` that the deployment gives the list:

```yaml
overrides:
  auth-provider: oidc-auth
  oidc-auth:
    provider_list: true
```

The list is one YAML file, which `STEGO_SIGN_IN_PROVIDERS_FILE` names:

```yaml
- name: directory
  issuer: https://login.example.com/6d1f/v2.0
  audience: api://tasks
  subject_claim: oid
- name: public
  issuer: https://accounts.example.net
  audience: 1234.apps.example.net
  accept_id_token: true
```

| Field | Meaning |
|---|---|
| `name` | A label for the logs: 1 to 32 lower-case letters, digits and hyphens. You can change it. |
| `issuer`, `audience` | What each token of the provider must name. The issuer is the identity of the provider: another issuer is another provider. |
| `algorithms`, `subject_claim`, `roles_claim`, `accept_id_token`, `ca_file` | As the settings of oidc-auth with these names, for this provider only. An entry with no `roles_claim` gives nobody a role. |
| `company_domain` | What proves that a person belongs to a company with a domain of its own, in one of three forms: `{claim: hd}`, the claim in which the provider states the domain; `{email: email, verified: email_verified}`, an address with the claim that must be `true` beside it; `{only: corp.com}`, for a provider that signs in the people of one company only. An address with no proof is no form, because at some providers a person can write any address. With no `company_domain`, nobody of this provider joins a tenant by a domain. |
| `company` | The claim that tells the companies of the provider apart, such as `tid` or `hd`, when it signs in the people of more than one. A directory connection then holds for that company only. |
| `keys_url` or `keys_file` | Only for a provider with no discovery document. |
| `browser` | The client of the browser backend at this provider, with `client_id`, `client_secret_file` and `scopes`. The API does not use it, so one file serves both ([Add a sign-in in the browser](tenant-members.md#add-a-sign-in-in-the-browser)). |

- **Each provider speaks only for its own people.** The service reads the
  issuer of a token to choose the entry, and then checks the token with the
  keys, the audience and the algorithms of that entry only.
- **The same `sub` at two providers is two people.** Name an operator or a
  first administrator with the subject and the issuer. With more than one
  provider, a subject alone is refused.
- **Choose `subject_claim` on the first day.** Another claim makes each person
  a new one. Use only a claim that the provider never gives to a second person.
  `sub` and `oid` are such claims; an e-mail address is not, and is refused.
- **A provider that is away stops nobody else.** Its people get 503 until it is
  back, and the start writes the line `authn.provider.away`. The service refuses
  to start only when no provider in the list works.
- **Do not roll out while a provider is down.** A pod that runs has the keys of
  the provider for 15 minutes more, but a pod that starts has none. The people of
  that provider then get 503 from the new pod until the provider is back.
- **`everyone` as the openers means everyone of every provider.** When anybody can
  make an account at one of them, any stranger can then open a tenant. Name the
  openers when you do not want that. The migration job writes the line
  `migrate.provisioning.open_to_everyone`.
- To add or remove a provider, change the file and restart the pods. The people
  of a provider that you remove cannot come in. Their accounts stay, so they have
  what they had when you put it back.
- `STEGO_AUTHN_ISSUER`, `STEGO_AUTHN_AUDIENCE`, `STEGO_AUTHN_KEYS_URL`,
  `STEGO_AUTHN_KEYS_FILE` and `STEGO_AUTHN_CA_FILE` must have no value beside the
  list, and the declaration states none of the settings of one provider.
- No other user may read or write the file: mount it with the mode `0440`.
- When a list of operators or openers leaves out the issuer, the migration job
  needs the file too.

**To move people from one provider to another,** put both in the list. Each person
then [adds their new sign-in](tenant-members.md#let-a-person-change-how-they-sign-in)
to the account that they have. Take the old provider out of the list when they
have done so. A person who did not add a new sign-in in time has an account that
they cannot open; put the provider back to let them in.

**To go from one provider to a list,** write the issuer and the audience that the
service has now, character for character, as the first entry. Each person then
keeps their account. Who can change the file decides whose people the service
lets in, so give that right only to those who may deploy the service.

## Tell apps where to sign in

An installed app needs the address of the sign-in provider before it has a
token. From rest-crud 3.364.0 (rpc-service and browser-service 1.364.0),
a service can give it in a public
document, the protected resource metadata of
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html). So the app needs only
the address of the service.

Set `STEGO_PUBLIC_URL` to the URL of the service as apps see it: the host that
apps call and the base path, with no slash at its end.

```
STEGO_PUBLIC_URL=https://api.example.com/api/tasks/v1
```

The service then answers, with no token:

```
$ curl https://api.example.com/.well-known/oauth-protected-resource/api/tasks/v1
{"resource":"https://api.example.com/api/tasks/v1",
 "authorization_servers":["https://idm.example.com/oauth2/openid/tasks"],
 "bearer_methods_supported":["header"]}
```

- **The path starts with `/.well-known/`, before the base path.** An ingress
  that passes on only `/api/...` must also pass on
  `/.well-known/oauth-protected-resource`.
- The document names the issuer, or each issuer of a list of providers in its
  order, and no other setting. Each token and
  each sign-in page shows that address too. To keep the service silent, do not
  set `STEGO_PUBLIC_URL`: the path then answers 404.
- The service takes the URL only from the setting, never from the `Host` of a
  request. Each page may read the document, and a cache keeps it for up to
  5 minutes.
- A value that is not an HTTPS URL, or that has a user, a query, a fragment or
  a slash at its end, refuses the start at
  `service.start.setting.<auth provider>.STEGO_PUBLIC_URL`.
- A gRPC API has no such document.

What an app does:

1. It gets the document from the address of the service that it has, over
   HTTPS and with no redirect to another host.
2. It checks that `resource` is that address, character for character, and
   stops when it is not.
3. It gives `authorization_servers[0]`, or the one that the person chooses when
   there are more, to its OpenID Connect library as the issuer. It signs the
   person in through the browser of the system, where the person sees the address
   of the provider.

An app that a person points at a false service signs in at a false provider.
The document does not change that, so show the person which service the app
uses.

## Accept an ID token as the bearer (oidc-auth)

From runtime v0.204.0 (rest-crud 3.273.0, rpc-service and browser-service
1.273.0, oidc-auth 0.2.0), a service that signs in with `oidc-auth` can accept
an OpenID Connect ID token as the bearer token. By default the verifier
refuses each ID token: a token that holds `nonce`, `at_hash` or `c_hash` gets
401 (decision ST-SUP-Q218 (b)). To turn it on, state it in `service.yaml`:

```yaml
  auth-provider: oidc-auth
  oidc-auth:
    issuer: https://homelab-idp.example.ts.net
    audience: erp-web
    accept_id_token: true
```

`accept_id_token` is `true` or `false`, and `false` when you do not state it.
No environment variable turns it on, so the declaration alone shows if the
service accepts ID tokens.

### When to turn it on

Turn it on only for a backend-for-frontend:

- The web client and the API share one client ID at the provider, and the
  `audience` of the service is that client ID.
- The provider gives no JWT access token. For example, tsidp (the OpenID
  Connect provider of Tailscale) gives an opaque access token, and its only
  JWT is the ID token.

When the provider gives JWT access tokens, send the access token and keep the
setting off. Dex is an exception: it puts `at_hash` in its access token too, so
for Dex set `accept_id_token: true` and make the `audience` the Dex client ID
(from runtime v0.264.0; before, each Dex token got 401). See
[Set up Dex](#set-up-dex-oidc-auth).

### What the verifier accepts

With `accept_id_token: true`, the verifier checks a token as an ID token only
when the token is marked as an ID token: it holds `nonce`, `at_hash` or
`c_hash`, or the payload `typ` `ID` (a Keycloak ID token). The verifier
accepts a marked ID token only when all of these are true:

- `aud` is exactly the `audience`: a string that is equal to it, or an array
  of one member that is equal to it. An ID token of two or more audiences is
  refused.
- `azp`, when it is in the token, is equal to the `audience`.
- The payload `typ`, when it is in the token, is `Bearer` or `ID`.

A token with no marker is checked as an access token, with the opt-in or
without it: `aud` must hold the `audience`, as a string or as one member of an
array, and `azp` is not checked. Thus an ID token with no marker is accepted
when one of its audiences is the `audience`, also when the provider issued it
to another client as well. The backend-for-frontend MUST send a `nonce` in
every authorization request, so that each ID token holds it and gets the ID
token rules. tsidp, for example, puts `nonce` in the ID token only when the
client sends one, and `at_hash` is optional in the authorization code flow.

Each other check stays: the algorithms of the allow list and the algorithm of
the key, the header `typ` (`JWT`, `at+jwt` or `application/at+jwt`, or no
`typ`, which RFC 7519 lets a provider leave out), the refusal of `crit`,
`jku`, `jwk` and `x5u`, the issuer, the expiry, the issue time and the
not-before time with the clock skew, and the subject claim.
A logout token or another security event token (a token that
holds `events`) is always refused. The setting does not change how the
verifier checks an access token.

### The risk

An ID token is for the client that asked for it, not for an API (OpenID
Connect Core 1.0, section 2). The verifier refuses a marked ID token of
another client: an ID token with a `nonce`, `at_hash`, `c_hash` or the payload
`typ` `ID` must name the `audience` alone, and its `azp`, when present, must
be the `audience`. An ID token with no marker gets only the access token
checks (see above). Also:

- Keep the ID token on the server side of the backend-for-frontend: do not
  give it to JavaScript in the browser, and do not send it to another service.
  A service that accepts ID tokens cannot tell an ID token that a user copied
  from the web client from a request of the web client, so treat each ID token
  as a bearer credential of the user for its lifetime.
- RP-initiated logout with `id_token_hint` in the query of a GET request puts
  the ID token in the access logs of the provider and of each proxy, and in
  the browser history. Each copy works as a bearer token for the API until the
  token expires. Use POST for the logout request, or leave out
  `id_token_hint`.
- An ID token cannot be revoked, and a logout does not end it. It stays valid
  for the API until its `exp`.
- The provider sets the lifetime of an ID token for the client, not for an
  API. Keep the lifetime of the ID token short.
- The browser-backend that STEGO generates sends the access token to the API,
  not the ID token. The opt-in is for a backend-for-frontend that is not
  generated by STEGO, such as the web server of erp-demo.

## Set up Dex (oidc-auth)

From runtime v0.264.0 (rest-crud 3.357.0, rpc-service and browser-service
1.357.0), a service can sign in with [Dex](https://dexidp.io). This section is
from the source of Dex v2.41.1 and v2.46.0. Two settings of `service.yaml`
are different from those of other providers: `accept_id_token` and `audience`.

This declaration is for a Dex:

```yaml
kind: service
name: notes
archetype: rest-crud
language: go
base_path: /api/notes/v1
error_type_base: https://api.example.com/errors/

tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
audit:
  level: change
overrides:
  auth-provider: oidc-auth
  oidc-auth:
    issuer: https://dex.example.com
    audience: notes-web
    accept_id_token: true
  postgres-adapter:
    schema_generation: tables-v1
    writer_lease: "off"

entities:
  - name: Note
    resource_type: note
    permissions: {create: public, read: view, list: view, update: edit, delete: edit}
    public_reasons: {create: a new note has no resource to decide on before it exists}
    fields:
      - { name: title, type: string, min_length: 1, max_length: 255 }

collections:
  notes:
    entity: Note
    operations: [create, read, update, delete, list]
```

Its schema, `authz/schema.zed`:

```zed
definition user {}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}

definition note {
	relation owner: user
	permission view = owner
	permission edit = owner
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
```

The Dex configuration that agrees with it has these parts:

```yaml
issuer: https://dex.example.com
expiry:
  idTokens: 1h
staticClients:
  - id: notes-web
    # name, secret and redirectURIs of the web client
connectors:
  - id: acme
    # type, name and config of the identity provider of the organisation acme
```

### The issuer, the audience and accept_id_token

- `issuer` is the `issuer` of the Dex configuration, character for character.
  It must be an HTTPS URL. When a private authority signed the certificate of
  Dex, give its CA in `STEGO_AUTHN_CA_FILE`.
- `audience` is the `id` of the Dex client of the web client. Dex has no name
  for an API of its own: the `aud` of each token is the ID of the client that
  asked for it. A token that Dex issued for a peer client too has two
  audiences, and the verifier refuses it with the reason `audience`.
- `accept_id_token` must be `true`. Dex makes its access token as it makes its
  ID token, with `at_hash`, so with `false` each Dex token gets 401 with the
  reason `id token`. The verifier cannot tell the two tokens of Dex from each
  other. Read [The risk](#the-risk) first.
- The web client must send a `nonce` in each authorization request.
- Leave out `algorithms`: Dex signs with RS256 when its configuration names no
  other algorithm.
- `expiry.idTokens` of Dex is the lifetime of both tokens. Its default is 24
  hours, and a token cannot be revoked, so set a shorter time.

### The tenant

Dex names no tenant, and STEGO needs none from it: the service keeps the list of
who belongs to which tenant (see
[Let several people share one tenant](tenant-members.md)). `sub` of Dex is made
from the connector ID and the ID of the user at the connector, so a person who
signs in through two connectors has two accounts. An `id` of a connector that you
change gives each of its users a new account, with no tenant: do not change it, and
do not give an old `id` to another connector.

Limit each connector to the people that you want to let in, such as with `orgs`
of the GitHub connector, `hostedDomains` of the Google connector, or `tenant` of
the Microsoft connector. Without them, these connectors can let in any account of
that provider. Such a person belongs to no tenant, but can open one when
`STEGO_PROVISIONING_OPENERS` is `everyone`.

When a user of Dex gets 401, read [Find why a token gets
401](#find-why-a-token-gets-401).

## Let the provider tell when a person signed in

Some operations give lasting access to others, so they need a person who signed
in a short time ago. A thief who has an old token, or who can renew one, is then
refused. A service whose people invite each other asks for it when a person
invites, changes roles or removes a member (see
[The recent sign-in](tenant-members.md#the-recent-sign-in)). A service with no
`tenancy.members` needs nothing from this section.

The proof is the claim `auth_time` of the access token: the time when the person
last signed in actively. A renewed token should keep the first value (RFC 9470,
section 6.1), but the provider decides: read the limits below. When the sign-in
is too old, the service answers 401 with the code `auth.sign_in_not_recent` and
this challenge, in which `max_age` is the age that the operation takes, in
seconds:

```
WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="900"
```

The token is good, so do not end the session of the person. Send them to the
sign-in provider with `prompt=login` and `max_age`, and then send the request
again with the new token. The browser backend does this through its `login_url`.

**A token with no `auth_time` is never recent.** Each such request is refused,
also straight after a sign-in, and the service writes the WARN line
`auth.auth_time_missing`. The same is true for an `auth_time` that is not a whole
number of seconds, such as a text or a number of milliseconds. The other
operations take that token. Set the provider first. The weaker proof takes the age
of the token (`iat`) and works with each provider, but a thief who can renew a
token passes it, because each renewed token is young.

### What each provider needs

STEGO ran none of these. The table is from the pages of each provider, and for
Keycloak from its source too, read on 2026-12-27. "Not found" means that those pages do not tell it. So do the check
below before you depend on it.

| Provider | `auth_time` in the access token | A new sign-in on request |
|---|---|---|
| Keycloak | From version 25 a mapper of the client scope `basic` gives it. The scope is a default one of each new client, and an upgrade adds it to each client, but not in a realm that has a scope `basic` of its own. Its source makes the mapper with the access token on. | `prompt=login` shows the login page also to a person who is signed in, and `max_age` does so when the sign-in is older. When Keycloak passes the sign-in to another provider, read the limit below. |
| Kanidm | The source of its development version puts `auth_time` in the access token and in the ID token. Not found: the first release that has it. | `prompt=login` works, as its developers wrote on 2026-07-17. Not found: `max_age`. |
| Dex | From 2.46.0. It needs the sessions of Dex: `DEX_SESSIONS_ENABLED=true` in its environment, and the block `sessions` in its configuration. Not found: whether the access token holds the claim; Dex makes it as it makes the ID token. | `prompt=login` with the sessions on. With them off, each login goes to the connector: read the limit below. |
| Entra ID | An optional claim. In the app registration **of the API**, not of the web client, open "Token configuration" and add `auth_time` for the token type "Access". | `prompt=login` makes the person enter their credentials. Not found: `max_age`. |

**A limit of Dex 2.46.0:** an open report
([dexidp/dex#4962](https://github.com/dexidp/dex/pull/4962)) says that
`auth_time` is the last login of the person in any browser, and not that of this
session. A thief in an old session then looks recent when the person signs in
elsewhere. Do not depend on `auth_time` of Dex until that is closed.

**A limit of Keycloak:** its source keeps `auth_time` with the session of the
person at Keycloak, and not with the token. An active sign-in in that browser,
for any app, changes it, and each token that is renewed in that session then has
the new time. So a thief with a stolen refresh token of that session looks recent
when the person signs in again in that browser. An app that holds its own tokens
has this limit. The browser backend does not give its tokens to the browser, and
a new sign-in there ends the session of before.

**A limit of a provider behind a provider:** the time can be new although the
person typed nothing, and the check then passes. Keycloak writes the time of its
own clock when the other provider gives none, and also when "Pass max_age" is off
for that provider. Keycloak passes `prompt=login` on, unless the settings of that
provider have a prompt of their own. If the other provider takes no notice of it
and answers from its own session, nobody signed in actively. The same is true for
a connector of Dex that answers from its own session. Set "Pass max_age" on, and
do the check below with that provider.

**A direct grant of Keycloak** (the password grant) gives `auth_time` 0. That is
an old sign-in, and it is refused.

### Check the provider

1. Sign in, and read the payload of the **access** token, not of the ID token:

   ```sh
   cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null
   ```

   Paste the token when the command waits, and press Enter and Ctrl-D. Do not
   put a real token in a web page that decodes it. Look for `auth_time`.
2. Renew the token, and make sure that `auth_time` is the same.
3. Send the browser to the authorization address again with `prompt=login` and
   `max_age=900`. Make sure that the provider asks for the credentials, and that
   the new `auth_time` is now.

Sources: [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470.html);
[Keycloak 25](https://github.com/keycloak/keycloak/blob/main/docs/documentation/upgrading/topics/changes/changes-25_0_0.adoc)
and [its application guide](https://www.keycloak.org/docs/24.0.5/securing_apps/),
and its source: [the session](https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/services/managers/AuthenticationManager.java),
[the mapper](https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/protocol/oidc/OIDCLoginProtocolFactory.java)
and [the other provider](https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/broker/oidc/OIDCIdentityProvider.java);
[Kanidm](https://github.com/kanidm/kanidm/issues/3206) and
[its source](https://kanidm.github.io/kanidm/master/rustdoc/src/kanidmd_lib/idm/oauth2.rs.html);
[Dex 2.46.0](https://github.com/dexidp/dex/releases/tag/v2.46.0); Entra ID
[claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims)
and [sign-in](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow).

## Rotate the cursor key

A list gives a cursor for its next page. The cursor is sealed with the key of
`<service>-query-cursor`. A pod refuses a cursor that no key of the pod
opens, with 400 and the detail `the cursor is not valid`.

### From runtime v0.134.0: three rollouts, with no 400

The api mode also reads the optional variable
`STEGO_QUERY_CURSOR_EXTRA_KEY_FILE`: a file of a second key, which opens
cursors and seals none. It is a plain path variable with no secret source,
so mount the file yourself, for example from a second key of the same
Secret, and set the variable in the ConfigMap. Make each key as in step 1 of
the next section. Then do three rollouts of the api Deployment, and wait for
each one to complete:

1. Give the new key as the extra key. Each pod then opens the cursors of both
   keys and seals with the old key.
2. Give the new key as the key, and the old key as the extra key. Each pod
   seals with the new key and still opens the cursors of the old key.
3. When no client holds a cursor of the old key, for example one hour later,
   remove the extra key and its variable.

Why this order: in each rollout, the old pods and the new pods open the
cursors that the other pods seal, so no client gets 400.

### Before runtime v0.134.0: change, then roll

Each pod has one key. Do these steps:

1. Make a new key of at least 32 random bytes in a file that only you can
   read, write it into the key `key` of `<service>-query-cursor`, and remove
   the file:

   ```sh
   (umask 077; head -c 32 /dev/urandom > cursor-key)
   kubectl create secret generic -n <namespace> <service>-query-cursor --from-file=key=cursor-key \
     --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f -
   shred -u cursor-key
   ```

   When a secret operator makes the Secret, write the key into its source
   instead.
2. Restart the api Deployment, which reads the key:

   ```sh
   kubectl rollout restart -n <namespace> deployment/<service>
   ```

During the restart, a cursor of an old pod can go to a new pod, and the reverse.
The pod then answers 400. The client must start the list again, with no
cursor. Write each client so that it starts a list again when a cursor gets
400. A list is not a snapshot, so a client must also accept rows that change
between two pages.

From runtime v0.134.0, use the three rollouts above instead.

## Rotate and back up the key ring of the secret fields

From runtime v0.137.0, the service seals each readable secret field (a field
with `sensitivity: secret`) with AES-256-GCM before it writes the row. The
column holds the sealed bytes, never the value. A compare-only secret field
(`compare_only: true`) holds an Argon2id hash, which no key opens.

**If you lose every key of the key ring, you lose each readable secret
field. Nothing can bring the values back.** A backup of the database without
the key ring holds no secret that you can read. Keep the key ring in a
backup of its own, apart from the database backup.

### The key ring

The Secret `<service>-secret-key-ring` holds the key `key-ring`: a text file
with one key on each line, in the form `<key ID> <key>`. The key ID is a
number from 1 to 4294967295. The key is the base64 of exactly 32 random
bytes. Lines that start with `#` and empty lines are comments. The first key
seals each new value. Each key of the file opens a value that it sealed.

The api, worker and controller modes read the file at start, from
`STEGO_SECRET_KEY_RING_FILE`. They do not start without it. The migration Job
does not read it. Mount the file with the Component `secret-files`, which
gives it the mode 0400 (see [Secrets as files](delivery.md#secrets-as-files)).
A process refuses a file that others can read or that a group or others can
write. A file that the group can read, such as 0440 or 0640 for an `fsGroup`,
is accepted.

The key ring also keys the fingerprints of the idempotency keys of the
service, because a request body can hold a secret. The table
`idempotency_keys` holds an HMAC of each fingerprint with a key that is
derived from the first key, and no plain hash of the body. From runtime
v0.138.0 the key ring also seals the stored answers of the idempotency keys,
and a service with a `pii` field and no `secret` field needs a key ring too,
because an answer can hold the `pii` field. A service with a file field needs it
too: it seals the key of each file (see [Files](files.md)). Keep an earlier key in the ring
at least for the idempotency retention after it stops being first: a replay
of an answer that it sealed needs it.

Make the first key ring in a file that only you can read, write it into the
Secret, and remove the file:

```sh
(umask 077; printf '1 %s\n' "$(head -c 32 /dev/urandom | base64 -w0)" > key-ring)
kubectl create secret generic -n <namespace> <service>-secret-key-ring --from-file=key-ring=key-ring \
  --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f -
```

Then put a copy of `key-ring` in your secret store or your encrypted backup
before you remove it with `shred -u key-ring`.

### Back up the key ring

- Back up the key ring each time you change it, before the first rollout of
  the change. Keep each old copy until no backup of the database that needs
  it is left.
- Keep the key ring apart from the database backup: in a secret store, or in
  an encrypted backup with other access. If the same backup holds both, a
  person who gets the backup gets the secrets.
- At a restore of the database, give the service a key ring that holds each
  key of the rows of the restored dump. A ring of today holds them when no
  rotation removed a key after the time of the dump. Otherwise, add the old
  key from its backup copy, after the first key.

### Rotate the key ring

Rotate the key at least once a year, at once after a leak of the key ring,
and before one key seals about 4 billion values. Do the rotation in three
phases, in this order. In each phase, write the file into the Secret, back
it up, and restart both Deployments, which read the key ring:

```sh
kubectl rollout restart -n <namespace> deployment/<service> deployment/<service>-worker
```

Wait until both rollouts complete before you start the next phase.

1. Add the new key, with a new key ID, as the second key. Keep the old key
   first:

   ```text
   1 <old key>
   2 <new key>
   ```

   Each pod still seals with the old key, and each pod can now open the
   values of both keys.
2. Put the new key first:

   ```text
   2 <new key>
   1 <old key>
   ```

   Each new pod seals with the new key. An old pod that still runs during
   this rollout opens these values too, because it got the new key in phase
   1. The controller runs the re-seal job at start and then each 10 minutes.
   It seals each value of an earlier key again with the first key, in pages
   of 100 rows for each tenant. It does not change the version of a row, and
   it writes no audit row and no event. Each run logs one line for each
   secret column, with no value:

   ```text
   command: re-seal of a secret column entity=Order column=api_token moved=1200 left=0 failed=0 first_key=2
   ```

   `left` is the number of values that are still on an earlier key at the
   end of the run, from a count that takes no lock. A row that a command held
   locked while the run passed it, and a row that a pod of the old ring wrote
   during the run, count in `left` until a later run moves it. `failed` is
   the number of those values that do not open, for example of a key that the
   ring no longer holds. The run logs the first three such rows with their
   column and row, and then one count for the column and the tenant.
3. Remove the old key only when all three of these are true:
   - each column logged `left=0` in one complete run of runtime v0.207.0 or
     later that started after both rollouts of phase 2 completed. A run that
     started earlier can miss values that an old pod wrote. A run of a runtime
     before v0.207.0 passed over the active tenants alone, so its `left=0`
     does not count the values of a retired tenant, which stay on the old key
     (decision ST-SUP-Q219 (a)). After an upgrade from such a runtime, wait for
     one complete run of the new runtime before you remove a key;
   - the idempotency retention of the service (24 hours when the declaration
     gives none) has passed since phase 2. An idempotency key of that time
     holds a fingerprint of the old key, and a retry with that key needs the
     old key to match it;
   - for a service with a `pii` field, no message of an after slot from before
     the end of phase 2 is open. Such a message is sealed with the key of its
     time, and the re-seal job does not change it. It can wait or be parked for
     longer than the retention above. Without its key it never opens, so its
     slot never runs, and it holds back each later slot message of its row.
     This query gives no row then:

     ```sql
     -- Connected to the database <service>, as a database administrator. Give the time when the rollout of phase 2 was complete:
     SELECT id, tenant_id, resource_key, state, created_at FROM stego_outbox.messages WHERE private AND state NOT IN ('done', 'discarded') AND created_at < '<time>' ORDER BY created_at;
     ```

     A message in the state `parked` waits for a person: send it again or
     discard it (see [See and resolve the parked
     messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)).

   **Never remove a key while a run logs `left` above 0 for a column.** Each
   such value needs a key of the ring to open. Find why it stays: a value with
   `failed` above 0 needs its key back, or a write of a new value through the
   service.

Why this order: in each phase, each pod that runs opens each value that any
other pod seals, so no read fails during a rollout. The job moves each value
before you remove its key. If you remove a key too early, a read of a value of
that key fails with 500, and the job logs the column and the row that do not
open. Put the old key back to repair it.

A secret field cannot be retyped, because each sealed value is bound to its
column. Checking refuses such a schema change (ST-DECL-INV101). A new name that
keeps the `id` of the field keeps the column, so each sealed value still opens.

### When the key ring leaked

Rotate the key ring as above at once. Then think about which values a person
with the old key could read: each readable secret field that the old key
sealed, in each backup of the database since that key was first in the ring.
Change those secrets where they are used, for example the tokens of a
partner. A compare-only secret is a hash, and the key ring does not open it.

## Restore from a backup

### What the backup must hold

Back up two things. Keep them encrypted, as secrets, because they hold the
roles and the data of the service:

- The roles of the server, once and after each change of a role, with no
  password. A password in the file would bring back an old password at a
  restore, also one that you changed after a leak:

  ```sh
  (umask 077; pg_dumpall --roles-only --no-role-passwords --file=roles.sql)
  ```

  Encrypt the file at rest, for example with your backup tool or with `age` or
  `gpg`, and remove the clear file.

- The database of the service. Write down the time at which the dump starts.
  The dump holds the data of that time, `T0`:

  ```sh
  (umask 077; pg_dump --format=custom --file=<service>.dump <service>)
  ```

The custom archive holds the owner of each object, the grants, the owner of
the database and its grants. The roles are objects of the server, so the dump
of the database does not hold them.

### Restore

Do these steps in this order:

1. Stop the service: each process of each release, also of the release of the
   expand step of a seal. Pause the automatic sync of its Argo CD Application, if
   it has one, so that Argo CD does not start it again. Then:

   ```sh
   kubectl scale -n <namespace> deployment/<service> deployment/<service>-worker --replicas=0
   ```

2. Only when you restore on a new, empty server: make the roles first, and
   stop at the first error. Then give each login its password from its current
   Secret with `\password <login>` in `psql`, or do [Rotate a database
   password](#rotate-a-database-password) for each login:

   ```sh
   (umask 077; grep -v '^CREATE ROLE postgres;$' roles.sql > roles-new-server.sql)
   psql -v ON_ERROR_STOP=1 --file=roles-new-server.sql postgres
   ```

   `pg_dumpall` writes `CREATE ROLE` also for the role that it connects as,
   normally `postgres`, which the new server already has. The `grep` removes
   that line, so that the first statement does not stop the run. If you dump
   as another role, remove its `CREATE ROLE` line in the same way.

   Do not run `roles.sql` on a server that still runs: the roles are there, and
   the file would change their memberships back to the time of the backup.
3. Restore the archive with `--create`. On the same server, first move the
   damaged database aside. On a new server, the database is not there:

   ```sh
   psql -v ON_ERROR_STOP=1 -c 'ALTER DATABASE <service> RENAME TO <service>_damaged' postgres
   pg_restore --create --exit-on-error --dbname=postgres <service>.dump
   ```

   `--create` makes the database with its owner, its grants and its settings
   from the archive. Without it, the database gets the owner that makes it,
   such as `postgres`, and no grant. The service still starts, because its start
   check does not read the owner of the database.
4. Run the migration Job of the release that you start. It checks the roles,
   the grants and the schema again, and it refuses a database that does not
   satisfy the schema manifest. When the dump is of an older release, it also
   migrates the database to the release. When the dump is from before the
   contract step of a seal, the Job refuses at that step until the seal job of
   the release of its expand step completes a pass: see [Restore a database
   with an open or finished seal](schema-changes.md#restore-a-database-with-an-open-or-finished-seal).
   A dump from before the seal holds the field in clear. So when the dump is
   from before the expand step or the contract step of a seal, first run the
   release of the expand step: its migration Job and its worker Deployment,
   which runs the controller, for one pass of the seal job. The controller
   runs the seal job when it gets the controller lease, at its start, and then
   each 10 minutes. A run starts a pass only when the checkpoint row of the
   seal is 3 minutes old or older, and no process of a release before the
   step reported itself in its last three report intervals. Else the run
   seals nothing, and the next run is 10 minutes later. The age of the row is
   the time since the migration Job first applied the expand step on the
   database, or since the first run of the seal job saw the row on this
   database instance, whichever is later. The database instance is the
   database, the start of its server, and the table of the seal checkpoints.
   A restore keeps the row of the dump with its time, but not the database
   instance where the job saw it (runtime v0.168.0 or later):
   - When the dump is from after the expand step, the first run after the
     restore records that it saw the row, and waits. The pass runs at the next
     run, 10 minutes later, when no process of the release before reported
     itself in its last three report intervals. Before you start the worker
     Deployment, stop each process of the release before and make sure that
     its Deployments have no pods. With a runtime before v0.168.0, the
     3-minute wait does not apply after a restore, and the stop of the release
     before is the only guard.
   - A pass that completed before the dump does not count after the restore
     (runtime v0.172.0 and postgres-adapter 6.21.0 or later). The first run
     after the restore ends that pass and waits, and the next run does a new
     pass. Until the new pass completes, the migration Job of the contract
     step refuses with `the last pass of the seal job did not run in this
     database instance`. Thus each restore costs one more pass of the seal
     job.
   - A restore in place, with `pg_restore --clean` and no `--create`, keeps
     the database and the server. It makes the table of the seal checkpoints
     again, so it is a new database instance too, and gets the same wait and
     the same new pass (postgres-adapter 6.21.0 or later).
   - A restore of the data alone, such as `pg_restore --data-only` into the
     tables that are there, keeps the table of the seal checkpoints and its
     file node. So the rows of the dump can look as seen in this database
     instance. Before such a restore, run `TRUNCATE stego_schema.seals`, or
     restart the database server after it. Either one makes a new database
     instance, and the seal job does a new pass.
   - A restart of the database server also makes a new database instance. The
     first run after the restart waits, and the next run does a new pass, also
     when a pass completed before the restart. A `VACUUM FULL`, `CLUSTER` or
     `TRUNCATE` of `stego_schema.seals` has the same effect. When the server
     restarts more often than each 10 minutes, the seal job never starts a
     pass, because each run sees a new database instance and waits. A pass
     completes only when the server stays up for two runs of the seal job, at
     most 20 minutes, and then for the time of the pass.
   - When the dump is from before the expand step, the migration Job of that
     release makes a new row. Wait 3 minutes after the Job before you start
     the worker Deployment, or the first pass runs only 10 minutes later.

   A pass reads 100 rows at a time, with a pause of 50 ms after each batch,
   so its time grows with the number of rows. When the job logs `seal of a
   secret column` with `completed=true`, stop that release and run the
   migration Job of the release that you start again. Only then does that Job
   pass.
5. For each subscription of the service, set the offsets of its consumer group
   to one minute before `T0` (see below).
6. List the messages of the destination `authz` that are not done, and review
   each one before the service starts (see [The outbox](#the-outbox)).
7. For a browser service, delete the sessions, so that each user logs in
   again. The restored table holds the sessions of `T0`, also the sessions that
   a user logged out of, or that you ended, after `T0`:

   ```sql
   -- Connected to the database <service>, as the owner role:
   DELETE FROM public.stego_browser_sessions;
   ```

8. Deny each request to the worker pods, then start the worker Deployment
   only. Its relay sends the messages of step 6. When none of them is pending,
   remove each relationship that you wrote down in step 6 (see [The
   outbox](#the-outbox)). For a service with a `pii` field, delete again each
   row that a person deleted after `T0` (see [Delete again what was
   deleted](#delete-again-what-was-deleted)). Then remove the policy. The worker pods serve the
   same routes as the API pods, and no Service selects them, but a client on
   the pod network can reach them. The kubelet probes are not blocked by this
   policy on most network plugins; check yours:

   ```yaml
   apiVersion: networking.k8s.io/v1
   kind: NetworkPolicy
   metadata:
     name: <service>-worker-restore
     namespace: <namespace>
   spec:
     podSelector:
       matchLabels:
         app.kubernetes.io/name: <service>-worker
     policyTypes: [Ingress]
   ```

9. Start the api Deployment: scale it back, or start the sync of Argo CD again.
10. Do the checks below for the outbox, SpiceDB and the audit sink.

### Delete again what was deleted

A backup from before a delete brings the row back. Delete each such row again
before a client reaches the service:

1. Read in the audit sink each entry after `T0` with the outcome `ok`, a
   `before` and no `after`, **whatever its action**. Each one is a delete. The
   action of a delete through a collection is `delete`, and the action of a
   delete by a command is the name of that command, for example
   `forget-person`. So a search for the action `delete` misses people. Each
   entry names the tenant, the resource type and the ID of the row. The default
   sink is in the same database, so it lost these entries with it. **A service
   that promises erasure needs the HTTPS sink** (`STEGO_AUDIT_SINK_URL`).
2. Read also each entry after `T0` with the outcome `ok`, a `before` and an
   `after` whose `patch` names a `pii` field. The person may have removed that
   value and kept the row. The audit holds `[redacted]` for an empty value and
   for a new one, so it cannot tell the two apart. Check each such row at its
   source, for example with the person or in the system that sent the change,
   and send the change to the service again.
3. The delete removed the relationships of the row from SpiceDB, and SpiceDB
   did not go back to `T0`. So give yourself the relation that may delete it,
   such as `owner`, for each row:

   ```sh
   zed relationship touch '<resource type>:<base64url of the tenant ID>/<base64url of the row ID>' owner 'user:<your subject ID>'
   ```

   Your subject ID is the one that the relationships of your own rows hold.
   Wait 5 seconds (see [Write a grant in SpiceDB
   yourself](#write-a-grant-in-spicedb-yourself)).
4. The policy of step 8 denies each request, and `kubectl port-forward` still
   reaches a worker pod, which serves the same routes as the API. Send the
   delete of each row to it, with the API or the CLI of the service:

   ```sh
   kubectl port-forward -n <namespace> deployment/<service>-worker 8080:8080
   ```

   Use the delete of the service and no SQL. It removes the row, closes the
   stored answers of the dump that can hold it, empties its slot messages and
   writes its audit row.
5. Read each row again. The answer is 404.
6. For an entity with `viewers`, the backup also brings back who viewed a row.
   Send the command that erased a person again for each person that you erased
   after `T0`, or remove their entries again (see [When a person asks you to erase
   their data](#when-a-person-asks-you-to-erase-their-data)).

### Drill a restore beside the live database

A drill proves that the backup and the backup of the key ring open together.
It restores the dump into a second database of the same server, and it does
not stop the service.

1. Make the drill database, owned by the owner role, and restore the dump
   into it with no `--create`:

   ```sh
   psql -v ON_ERROR_STOP=1 -c 'CREATE DATABASE <service>_drill OWNER <service>_owner' postgres
   pg_restore --no-owner --role=<service>_owner --dbname=<service>_drill <service>.dump
   ```

2. Copy the environment of the worker Deployment. Change only the database
   name in `DATABASE_URL` and the other database URLs to `<service>_drill`,
   and set `STEGO_SECRET_KEY_RING_FILE` to the backup of the key ring.
3. Start one process of the release with `--mode=controller` alone, on a
   host or pod that no Service and no client reaches. Do not start
   `--mode=worker`: its relay would send the outbox of the dump to SpiceDB
   and Kafka of the live service.
4. Wait for the line `command.reseal.pass` of each secret column. The
   controller runs the re-seal job at start. The job opens each value that
   is not on the first key of the ring, and seals it again:
   - `failed=0` and `moved` plus `left` equal to the values on earlier keys:
     the ring opens the dump. When each value of the dump is on the first
     key, the job moves nothing. Then put the key of the dump second in a
     copy of the ring with a new first key, and run the drill again.
   - `failed` above 0, with `command.reseal.skipped` for each row that does
     not open (or `command.reseal.unopened` with the count after the first
     three): the ring does not hold the key of those values. The backup of the
     ring is not usable with this dump.

   For a negative proof, run the drill again with a ring that does not hold
   the key of the dump. Each value then counts in `failed`.
5. Stop the process, and drop the drill database:

   ```sh
   psql -v ON_ERROR_STOP=1 -c 'DROP DATABASE <service>_drill' postgres
   ```

The drill process logs `service.schema_manifest.fault` with the classes
`owner` and `trigger`, such as `function stego_outbox.claim has another
owner`. These faults are expected in the drill. `pg_restore --no-owner`
gives each object to the role of `--role`, but the schema manifest wants
some functions owned by other roles of the service, such as the relay role.
The process starts, and the migration Job would refuse that database. The
faults do not change the result of the re-seal job. Do not run the
migration Job on the drill database, and do not use a drill database as the
database of the service: for a real restore, use `--create` as in
[Restore](#restore).

### The offsets of a consumer group

Each subscription has a consumer group of its own, so reset the group of each
subscription of the service. The consumer group of a subscription committed its offsets after `T0`, but the
database lost the messages that the inbox wrote after `T0`. Thus, without a
reset, the service never applies the events after `T0`. With the worker
Deployment stopped, set the offsets of the group to one minute before `T0`, in
UTC:

```sh
kafka-consumer-groups.sh --bootstrap-server <broker> --command-config <client properties> \
  --group <service>.<subscription> --topic <source topic> \
  --reset-offsets --to-datetime 2026-11-18T05:27:00.000 --execute
```

The events of the minute before `T0` come again. The inbox makes the ID of a
message from the subscription, the tenant and the event ID, so it writes
nothing new for an event that it holds. The outbox keeps a done message for 7
days, so an overlap of one minute is safe.

### The outbox

- An event that was pending at `T0` and that the relay sent after `T0` goes
  again. A consumer of the event writes nothing new, for the reason above.
- A message of the destination `authz` that was pending at `T0` goes to
  SpiceDB again. Its write has no precondition. Thus, when a grant was pending
  at `T0`, the relay wrote it after `T0`, and a person then removed it, the
  message writes the grant again: the removal is lost, and an access that you
  removed comes back. Before the service starts (step 6), list these messages:

  ```sql
  -- Connected to the restored database <service>, as a database administrator:
  SELECT id, tenant_id, created_at, convert_from(payload, 'UTF8') AS change FROM stego_outbox.messages WHERE destination = 'authz' AND state <> 'done' ORDER BY sequence;
  ```

  Each `change` names the operation and the relationship. For each one,
  compare it with SpiceDB (`zed relationship read`) and with the audit sink,
  which holds the commands after `T0`. Write down each write (`touch`) of a
  grant that a command removed after `T0`. In step 8, after the relay sent the
  messages and before the API starts, remove each such relationship again with
  `zed relationship delete`, and check the result with `zed permission check`.
  The API is still stopped, and the policy of step 8 denies each request to
  the worker pods, so no request uses the grant in that time. STEGO
  has no tool that discards a pending message while the service is stopped;
  the question ST-SUP-Q181 asks for one.
- An event of a write after `T0` is in the topic, and the consumers applied
  it, but the source no longer holds the write. STEGO has no tool that finds
  these events. To find them, read the topic of the service from `T0`. The key
  of each record is `<tenant>\x1f<resource type>:<row ID>`. Compare each row ID
  with the database, and tell the owners of the consumers.

### SpiceDB

The tuples of SpiceDB do not go back to `T0`:

- The tuples of a row that the service made after `T0` stay in SpiceDB. The
  database does not hold the row, and the row ID is a new UUID, so the tuples
  give access to nothing. STEGO has no tool that removes them yet.
- A grant or a removal of a grant after `T0` stays in SpiceDB. The database
  does not hold a copy of the grants, so it does not disagree.
- The status of a revocation after `T0` is lost. Its tuple changes are in
  SpiceDB. A client that asks for the status of such a revocation gets 404.

To remove the tuples of a lost row, read them with `zed relationship read
<resource type>:<id>` and delete them with `zed relationship delete`. The
question ST-SUP-Q181 asks for a tool that finds the tuples and the events of
the lost rows.

### The audit sink

The audit rows after `T0` are lost in the database. The audit sink holds the
copies that it got. Keep them as the record of that time.

## What a delete leaves

A delete of a row of an entity with a `pii` field removes in one transaction the
row, the stored answers that can hold it, and the messages of its after slots.
If one of them fails, the delete fails and changes nothing. This is what is left:

| Copy | After the delete | Stays for |
|---|---|---|
| The row | Gone for each query | - |
| The stored answers of the idempotency keys | Replaced with a 410 with no value | - |
| The messages of after slots in the outbox | Sealed from the start. A message that waits or is parked is emptied. One whose attempt a worker runs is emptied when that attempt ends, and does not run again when it failed | Until that attempt ends |
| The messages that a fill stages itself, for a worker or a destination | The delete does not change them. They hold what the fill put in them, in clear | 7 days after they are done. No fixed end while one waits or is parked, or after a person discarded it |
| The events of another service that a subscription consumed | The delete does not change them. They hold the fields that the other service sends | 7 days after they are done. No fixed end while one waits or is parked, or after a person discarded it |
| The row of an emptied message in the outbox | The tenant, the type and the ID of the deleted row, the name of the slot, times, counts and a hash. It holds no value | No fixed end, so longer than the audit keeps the ID |
| The audit rows and the audit sink | The ID, and the marker of redaction for each `pii` field. They never held the value | 13 months by default (`audit.retention`) |
| Who viewed the row, for an entity with `viewers` | Gone | - |
| Who changed the row, for an entity with `activity` | A read of the audit rows. After the delete only a holder of the permission `activity_after_delete` sees it | As the audit rows |
| The change event of the delete | The ID, and `null` for each `pii` field | - |
| Earlier change events with a `pii` field that `events` lists, delivered | The payload in the outbox is emptied when the event is delivered. STEGO cannot reach the topic and its consumers | The retention of the topic, and as long as each consumer keeps its copy |
| Such change events that wait or are parked | The delete does not change them. They hold the value in clear in the outbox, and it goes to the topic | No fixed end: until the broker takes the event. A parked one waits for a person (see [The outbox](#the-outbox)) |
| The bytes of the row in the files of the database | No query reads them | Until a vacuum of the table |
| The WAL and its archive | They cannot be removed for one row | Until the server uses the file again, and the retention of the archive |
| Backups and snapshots of the disk | They cannot be removed for one row | Their retention, counted from the vacuum after the delete |
| Devices, exports, screenshots and mails | STEGO cannot reach them | No limit that STEGO can set |

So let a fill put the ID of the row in a message, and no personal value. The
worker reads the row then, and finds none after a delete.

A message that a delete emptied has the state `discarded` and the failure code
`row-deleted`. When the delete discards a message whose attempt a worker runs,
the worker writes no log line and no metric for it, because nothing is left to
do. When the message was parked before, its alert `outbox.parked` has no line
that ends it: look for the message in the list of the parked messages. When it
is not there and a query of `stego_outbox.messages` gives `row-deleted` for its
ID, close the alert.

**A message that a person discards keeps its content, with no end**, when it is
not sealed: no purge removes a discarded message, and a delete of the row does
not change it. That is so for the messages that a fill stages itself, for the
events of a subscription, and for each slot message that a release from before
these rules wrote. To discard one is not enough to say that the data is gone.
Empty it too:

```sql
-- Connected to the database <service>, as a database administrator:
UPDATE stego_outbox.messages SET payload = '{}'::bytea WHERE state = 'discarded' AND payload <> '{}'::bytea AND tenant_id = '<tenant ID>' AND resource_key = '<resource type>:<row ID>';
```

The statement changes the discarded messages of that one row and no other. The
key of the event of a subscription is the row of the service that sent it.

Keep the backups and the WAL archive for at most 30 days, and tell the people
that. For example: "Data that you delete is gone from the service at once. It
can stay in our backups for up to 30 days." After a restore, delete again what
was deleted: see [Delete again what was
deleted](#delete-again-what-was-deleted).

These rules hold for a delete through a collection, a command or a worker. A
delete in SQL by a person closes no copy.

### When a person asks you to erase their data

The deletes above remove the rows that are about the person. Their ID also stays
as the one who did something with the rows of others, and a directory may have
sent their name:

| Where | What to do | Why |
|---|---|---|
| Who viewed the rows, for an entity with `viewers` | Let the command that erases the person call `ForgetViewer` (see [When a person is erased](activity.md#when-a-person-is-erased)). The person is then off each list at once. Their entries stay for the auditors alone, until `audit.viewers_kept` after the last view, 90 days by default. To remove them at once, use the statement below | The list is a help for the users, and it does not need a person who is gone. The auditors can need to know who saw a row, for a limited time |
| The name and the addresses that the directory of a company sent, for a service with `join.directory` | Let the command that erases the person call `ForgetPerson`, which calls `ForgetViewer` too (see [What the service keeps](company-join.md#what-the-service-keeps)) | The runtime keeps them only while the directory manages the person |
| The audit rows and the audit sink, and so who changed the rows | Nothing. They stay until `audit.retention` ends, 13 months by default | They are the record of who changed what, and of who read personal data. Each row holds the hash of the row before it, so nobody can take one out and keep the proof that no other row was changed |

Do these steps when the person can no longer sign in. A read that they make later
makes an entry again.

To remove the entries too, and not only to hide them:

1. Take the ID of the person in SpiceDB, such as `aHR0cHM6...`, before you
   delete the row that holds it. It is the `id` of the `actor` in the answers of
   `viewers` and `activity`. When the `type` of the `actor` there is not `user`,
   write that type in place of `user` in the statement.
2. Run the statement for each tenant that the person was in, with `psql` and not
   in a transaction of your own. It removes at most 1,000 entries at a time, so
   no read of the service waits, and a delete of a row waits for a moment at most:

   ```sql
   -- Connected to the database <service>, as a database administrator:
   DO $$DECLARE n bigint; BEGIN
     LOOP
       PERFORM set_config('app.tenant', '<tenant ID>', true);
       DELETE FROM stego_viewers.entries WHERE tenant_id = '<tenant ID>' AND ctid = ANY (ARRAY(
         SELECT ctid FROM stego_viewers.entries WHERE tenant_id = '<tenant ID>' AND actor_id = 'user:<ID>' LIMIT 1000 FOR UPDATE SKIP LOCKED));
       GET DIAGNOSTICS n = ROW_COUNT;
       COMMIT;
       EXIT WHEN n = 0;
     END LOOP;
     PERFORM set_config('app.tenant', '<tenant ID>', true);
     SELECT count(*) INTO n FROM stego_viewers.entries WHERE tenant_id = '<tenant ID>' AND actor_id = 'user:<ID>';
     RAISE NOTICE '% entries left', n;
   END$$;
   ```
3. Read the last line, `NOTICE:  0 entries left`. When it gives more, a request
   held an entry at that moment. Do step 2 again.

You can run the statement again at any time. The ID in the audit rows names
nobody once your own list of people does not hold it, unless it holds an address
(see [Show who changed and who viewed a row](activity.md)).

### The audit sink, and the pods of the release before

An entry of the default audit sink goes when the retention of the audit rows
ends. The table `stego_audit_sink.entries` has one partition for each month, and
the controller drops a month as a whole. The worker role cannot delete an entry.
An anchor has no time in its ID, so the anchors are in one partition,
`entries_anchors`, and go one by one. The first migration of a release with
these partitions makes the former table one of them. Each role that could read
the former table reads the new one. A view or a publication of your own on the
table stays with the former one: make it again after the upgrade.

A pod of a release from before these rules does not take part in this. An answer
that it stored stays open until the retention of its key ends, 24 hours by
default, and a slot message that it wrote is not sealed. **A delete that such a
pod runs closes nothing**, also not the answers and the slot messages of the new
pods: those answers stay open for that time, and the slot still runs. So during
the rollout of the upgrade, and after a rollback, run no delete that a person
asked for. A second delete does not repair it, because the row is not there any
more. When one ran in that time, do these steps before you say that the data is
gone:

1. Discard the parked slot messages of the row, and empty them with the statement
   above.
2. Wait until no slot message of the row waits. One of the old release that ran
   holds its content in clear for 7 days more.
3. Wait for the retention of the keys, 24 hours by default.

## Provision or retire a tenant on more than one replica

Each API replica keeps the list of the tenants of a person for at most
5 seconds (`tenant.MaxMembersAge`). The replica that serves a Provision or
a Retire drops its own answers after the commit, so it acts on the change at
once. For each other replica:

- After a Provision, a replica whose answer lacks the new tenant reads the list
  again, so the tenant works at once. It does so at most 5 times in 5 seconds
  for one person: a client that asked more often for a tenant that was not there
  yet can get 403 `tenant.not_provisioned` for up to 5 seconds.
- After a Retire, another replica can admit a request of the retired tenant
  for up to 5 seconds. A request that it admitted runs to its end, with its
  writes: up to 10 seconds for an HTTP request or a unary gRPC call, and up
  to `STEGO_GRPC_STREAM_TIMEOUT` (5 minutes when it is not set) for a gRPC
  stream.

What to do:

- In a client or a setup script that sends its first requests just after a
  Provision, retry a 403 `tenant.not_provisioned` for up to 5 seconds, with a
  pause of 1 second or more between the attempts. Do not retry it after that
  time: then the person does not belong to the tenant.
- Before you tell a customer that a retire is done, wait 5 seconds plus the
  longest request time after the Retire answered: 15 seconds for a service
  with no gRPC stream, else 5 seconds plus `STEGO_GRPC_STREAM_TIMEOUT`
  (security review of PR #14, L4).

## Name the operators of a service in its deployment

An operator provisions, retires and lists the tenants of a service. The
migration job can give the operators their grant, so nobody needs the SpiceDB
preshared key on their own machine (ST-SUP-RP14-LC15).

1. Name the relation in the declaration, and release:

   ```yaml
   provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin, operator: operator}
   ```

2. Set the list in the ConfigMap `<service>-config`. `subject` is the `sub`
   claim of the person:

   ```yaml
   STEGO_PROVISIONING_OPERATORS: '[{"subject": "dora"}, {"subject": "sam"}]'
   ```

3. Run the migration job. Argo CD runs it at each sync. With plain
   `kubectl`, delete the finished Job and apply the base again. If your deploy
   tool skips the job when the [migration identity](migration-identity.md) is
   the same, make it run the job after each change of a list: the list is a
   setting, and the identity does not have it.

What to know:

- **The list is exact.** The job adds each person of the list and removes
  each other holder of the relation. The first run also removes the grants
  that somebody wrote with `zed`, so name them all.
- **No value changes nothing.** With no setting, the job reads and writes no
  such grant. To remove the last operator, use `zed`: a list of operators has
  at least one person.
- **The issuer.** A person gets the issuer of the service, from the
  declaration or `STEGO_AUTHN_ISSUER`. Before you move to a new issuer, add
  `{"subject": "dora", "issuer": "https://new.example"}` beside the entry of
  today. With no issuer from any of the three, the job stops and names the
  setting.
- **A file.** `STEGO_PROVISIONING_OPERATORS_FILE` names a file that holds the
  list, for a list that a mounted ConfigMap gives. Mount it with the mode
  0440.
- **A wrong list stops the job** before it changes the database or SpiceDB,
  and the release does not start. The failure record names the setting, and no
  person.
- **Who can set the list can manage each tenant.** Review a change of it as a
  change of the code. The job writes one line
  `migrate.provisioning.grants_set` for each relation, with the counts and no
  person: the history of the deployment is the record of who was named.
- **To remove a relation from the schema**, first remove its grants: set the
  openers to `none` and run the job, or delete the operators with `zed`.
  SpiceDB refuses a schema that drops a relation which somebody holds.
- A new or a removed grant can take up to 5 seconds to work (see
  [Write a grant in SpiceDB yourself](#write-a-grant-in-spicedb-yourself)).

A service needs no operator to start, or to let people open their own tenants.

## Let people open their own tenant, or stop it

A service that declares `self_service` in its tenant provisioning lets a
signed-in person open a tenant. You decide who. Name
the relation with `opener: opener` in the provisioning, then set
`STEGO_PROVISIONING_OPENERS` as the list of the operators above. It takes a
list of persons, or one of two words:

| Value | Who may open a tenant |
|---|---|
| `everyone` | Each person that the identity provider signs in for the service. The relation must admit the wildcard: `relation opener: user \| user:*`. |
| `none` | Nobody. The tenants that are open stay open. |
| no value | The grants stay as they are. |

To stop new tenants at once, delete the tuple. Then set the value `none`, or
the next run of the migration job writes the tuple again:

```bash
zed relationship delete service:<service name> opener "user:*"
```

The WARN line `command.provisioning.open_busy` tells that the service has as
many new tenants in the last hour as `per_hour` allows: look for an abuse of
sign-up, or raise `per_hour` in the declaration and release. See
[Let several people share one tenant](tenant-members.md).

## One SpiceDB for each service

Give each service a SpiceDB of its own, and each SpiceDB a database of its own
(decision ST-SUP-Q335 (b)). A schema write replaces the whole schema of
SpiceDB. Thus, in a shared SpiceDB, the migration Job of one service would
remove the definitions of the other one, also when the type names have a
prefix.

The SpiceDB servers can use one PostgreSQL server:

1. Make one database and one login for each SpiceDB, apart from the database
   of the service.
2. Start each SpiceDB with `--datastore-engine postgres`,
   `--datastore-conn-uri` for its own database, and a preshared key of its own.
   A key opens a whole SpiceDB, so never use one key for two services.
3. Put the address in `STEGO_SPICEDB_ENDPOINT` of the service and the key in
   its Secret `<service>-spicedb`.
4. Add the connections to `max_connections` of PostgreSQL. With its default
   settings one SpiceDB process holds about 30 connections: 20 to read and 10
   to write. For a small service, make the two pools smaller with the flags
   `--datastore-conn-pool-read-max-open`, `--datastore-conn-pool-read-min-open`,
   `--datastore-conn-pool-write-max-open` and
   `--datastore-conn-pool-write-min-open`.

One more SpiceDB process at rest used about 25 MiB of memory (measured on
SpiceDB 1.57.1, 2026-12-27, two processes on one PostgreSQL server).

### The migration Job refuses the SpiceDB of another service

The schema of each release holds one empty definition that names the service by
its permanent ID, such as `stego_service/sorders` for the service `orders`. The
ID is the `id` of the declaration, or the `name` when it has no `id` (see [Give
a field or an entity a new
name](schema-changes.md#give-a-field-or-an-entity-a-new-name)). Before each of
its two schema writes the migration Job reads the schema that SpiceDB serves
(ST-SUP-RP14-LC21):

| The served schema | The Job |
|---|---|
| is empty, or names this service | goes on |
| names another service | fails, and writes nothing to SpiceDB |
| names no service, and the migration Job of an earlier release came to its end on the database of the service | goes on, with one WARN line `migrate.schema.adopted`: this is the first upgrade to a release with the definition, and you do nothing |
| names no service, and no release came to its end on the database | fails, and writes nothing to SpiceDB |

A refused Job gives the fault `spicedb.schema_owner`. The line
`migrate.step.refused` before it gives the ID of the other service. Correct
`STEGO_SPICEDB_ENDPOINT` and the key, and run the Job again.

The Job cannot find each error. Two Jobs that start at the same time on one
empty SpiceDB can both pass the check, and a release from before the
definition checks nothing. Thus give each service its own SpiceDB from the
start. The definition holds the ID of the service only, so use a SpiceDB of
its own for each environment too.

### A new name of the service needs no step

Change the `name`, and write the first name as `id`. The ID stays, and the
schema holds no other name of the service, so it does not change. The migration
Job goes on with the same SpiceDB, and the running pods go on too.
The grants on the service-level resource, such as `service:orders`, the names
of the database roles and the names of the Kubernetes objects also hold the ID:
write no grant again, and make no new role.

### Take over a SpiceDB

Do this only when no other service uses the SpiceDB, such as for a SpiceDB that
a removed service left:

1. Read the value in the line `migrate.step.refused`: the ID of the other
   service, or `no_service` when the schema names none.
2. Set `STEGO_SPICEDB_TAKE_OVER` to that value in the ConfigMap
   `<service>-config`.
3. Run the migration Job again. It writes one WARN line
   `migrate.schema.taken_over`.
4. Remove `STEGO_SPICEDB_TAKE_OVER`. While it stays, the Job would take over
   the SpiceDB of that service again.

SpiceDB still refuses a schema that removes a definition or a relation that
has relationships. The take-over changes no relationship.

## Write a grant in SpiceDB yourself

Most grants come from the service: Provision, a command, or the owner of a new
row. Each of them goes through the outbox and the relay, and its write raises
the revocation floor, the token that each check of the service reads at least.
Thus a client that sends `Authz-Revocation-After` sees the grant at once.

An operator can also write a grant in SpiceDB with `zed relationship create`,
such as the relation `operator` on `outbox_destination:<base64url of the
tenant ID>/<base64url of the destination>`. Such a grant does not raise the
floor. A check reads at least the floor, and SpiceDB can answer from a
revision that is older than the grant. SpiceDB rounds the revision of a read
to its quantization window: the flag
`--datastore-revision-quantization-interval`, 5 seconds by default. Thus:

- The grant can take up to that interval to work. A request in that time gets
  403 or 404, as with no grant.
- A removal that you write in SpiceDB yourself can also take up to that
  interval to stop the access.

Wait for that interval after you write the grant, then try the request again.
To remove an access at once, use the command of the service that removes it:
its revocation raises the floor.

## Which older releases can run on a newer database

STEGO supports a rollback by one release: the pods of release N-1 on the
database that the migration Job of release N made. `stego compat` holds this
rule when you make release N: it refuses a change that cannot run beside its
base on a database with rows. Nothing checks a rollback of two or more
releases. Such a rollback can start, but a contract step of a later release
can remove what the older release uses.

`stego compat` exits 2 with a cause class, and never says `No fault`, when it cannot run the checks of `stego validate` for a cause other than the registry (see [stego compat](compat.md)).

At start, a pod reads the migration ledger. It accepts a ledger row of a
newer release only when the row is a schema step and the pod holds each
migration that the row needs:

- a step at expand needs no migration, so a pod of an older release accepts
  it;
- a step at contract needs the expand step of the same change, so a pod
  accepts it only when its release has that expand step.

Any other row of a newer release stops the pod at start.

When the newer release has a newer STEGO runtime, the runtime tables and
functions of the outbox, the audit and the authorization can differ. Then each
pod of the older release logs the error `the database does not satisfy the
schema manifest` once for each difference, with its class, such as
`class=owner`. The pod starts and serves. This is expected during a rollback.

A table or a column that the older release uses can be missing, for example
after a contract step of a later release dropped it. Then each statement on
that table fails. In this case the error line says `the service starts not
ready`, with the table or the column, and each mode of the pod answers
`/readyz/modes`, the readiness probe of each Deployment, with 503. The answer
names no table or column, because a caller of the network can read it: read
the log of the pod. The pod does not restart. A rollout of
the older release stops at its first pod, and the pods that serve stay. Roll
forward to the release that changed the database. There is one exception: the
release of the expand step of a seal goes on after the contract step drops
the clear column, so its pods are ready.

Do these steps for a rollback:

1. Deploy only the Deployments of the older release. Do not run its migration
   Job. Its check refuses the newer database, so you cannot deploy a schema
   change of the older release.
2. Roll forward again as soon as you can.
