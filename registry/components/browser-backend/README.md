# Browser backend

Use this component in a separate browser service. The `browser-service`
archetype adds the common database pool, health checks, and telemetry.
The application supplies its browser assets and its domain API.

Use PostgreSQL adapter 4.4.1 or later and the compiler's independent factory
selection. This supplies the shared verified-TLS policy, connection deadline,
and bounded pool even when the browser service has no entities. Configure its
pool with the same deployment settings (a retired record, in git history)
as the API. With telemetry 1.13.0, pool metrics are automatic. The browser and
API processes have separate pool budgets and runtime identities.

Declare `api_prefix`, `routes`, and `assets`. Each asset has a `source` path
relative to the service project and a public `path`. Public assets use
`/index.html` or `/assets/`. Routes must include `/`. A route can contain
`{id}`. An optional `roles_claim` selects a dotted identity claim path.
The compiler captures the declared asset files and checks their sizes.

The backend sends a request under `api_prefix` to the API with the same path:
it does not remove the prefix. Thus `api_prefix` must be equal to the base
path of the API, such as `/api/orders/v1` for a rest-crud service with
`base_path: /api/orders/v1`. Each `prefix` of `apis` must also be equal to the
base path of its API. A different prefix gives 404 from the API.

### More than one API

`api_prefix` goes to the API of `STEGO_BROWSER_API_URL`. To reach more APIs,
declare `apis` (version 4.8.0), a list of 1 to 15 entries (1 to 8 before
version 4.17.0):

```yaml
overrides:
  browser-backend:
    api_prefix: /api/orders/v1
    apis:
      - {name: fulfilment, prefix: /api/fulfilment/v1}
```

Then give the origin of each name in `STEGO_BROWSER_API_URLS`, a
comma-separated list of `name=origin`, such as
`fulfilment=https://fulfilment.example.com`. All APIs use the trust root of
`STEGO_BROWSER_API_CA_FILE`.

- A name is in lower case with hyphens, of at most 32 characters, and unique.
- A prefix follows the rules of `api_prefix`. No prefix can be equal to
  another, or be above or below another at a whole path segment, and no
  route can start with a prefix.
- The backend reads the list once at start. It does not start when the list
  does not give each declared name one time, gives a name that the
  declaration does not give, or gives an address that is not an HTTPS origin
  on another host than the console, or that is the origin of the issuer.
  From browser-backend 4.19.0 the failure record of such a start gives the
  fault `browser.settings`, the object `stego_browser_api_urls` and a
  remedy that says what the list must hold. The record never gives the list.
  A refused `STEGO_BROWSER_ORIGIN`, `STEGO_BROWSER_API_URL`,
  `STEGO_BROWSER_ISSUER` or TLS setting gives the same fault with its own
  variable and remedy.
- A request goes to the one origin of the API whose prefix its path is
  under. No header, query or path part of a request can choose another host.
  A path with an encoded slash gets 400. The router of the service sends a
  path with a `.` or `..` segment, or an empty segment, to its clean form
  with 307 before the backend reads it, so such a path reaches no API; the
  backend refuses it with 400 when it gets one. From version 4.11.0, an API
  path with a `;` in a segment (such as `..;`) or a `%` after the decode (a
  double encoding, such as `%252e`) or bytes that are not UTF-8 after the
  decode (such as the overlong dot `%C0%AE`) also gets 400, because a
  lenient API server can read such a path as another path.
- A `Location` of an answer must be under the prefix of the same API, with no
  `.` or `..` segment, plain or encoded, and no other encoded character.
- Each API has a bounded client of its own, and its own share of the 32
  requests and of the 4 waiting reads that the backend runs at one time, at
  least one of each. When an API uses all of its share, its next request gets
  503 with `Retry-After: 1`, and the other APIs keep their shares. The same access token goes to
  each API, so the identity provider must give a token whose `aud` holds the
  audience of each API.
- The limit of 15 entries comes from this pool, not from a header or the
  Content Security Policy. The policy stays `connect-src 'self'`, because
  each API is under the origin of the console. The 32 requests of the pool
  are for `api_prefix` and all entries of `apis` together, and each API keeps
  at least two. Thus more APIs give a smaller share to each API: with 1
  entry each API has 16 requests and 2 waiting reads, with 3 entries 8 and 1,
  with 7 entries 4 and 1, and with 10 to 15 entries 2 and 1. With a share of
  2, a third request to the same API at the same time gets 503 with
  `Retry-After: 1`. For more APIs, or for more requests to one API at one
  time, put an API gateway behind one entry.
- A local application cannot declare `apis`.

### More than one sign-in provider

A signed-in person can add a sign-in of another provider to their account. The
backend does it on its side, so no token reaches the page. It reads the list of
the providers of the API from `STEGO_SIGN_IN_PROVIDERS_FILE`; with no value the
routes answer 404.

| Route | What it does |
|---|---|
| `GET /auth/login?provider=<name>` | Signs the person in at that provider. With no `provider` it is the one of `STEGO_BROWSER_ISSUER`. |
| `GET /auth/providers` | Gives the names of the providers with `browser` in the list. It needs no session. |
| `POST /auth/attach?provider=<name>&return_to=<path>` | Starts the addition. It needs the session and `X-CSRF-Token`, and answers with `continue_url`. |
| `GET /auth/attach/start` | Goes on to the provider, one time. It takes only a navigation of the whole window, so no script of a page sees the address of the provider. |
| `GET /auth/callback/<name>` | The return from the provider. It ends at `return_to` with `sign_in=<code>`. |

The steps, the codes and the settings are in
[Add a sign-in in the browser](../../../docs/tenant-members.md#add-a-sign-in-in-the-browser).

- The pending addition waits for 5 minutes, sealed in a cookie of its own, and
  names the session that started it. A return with another state, provider,
  issuer or browser gets 400. A session that ended on the way gets
  `sign_in=signed_out`.
- The token goes to `<api_prefix>/stego/my-account/sign-ins` with the token of the
  session, and is then revoked. Declare `accounts_api: <a name of apis>` when
  another API has the accounts.
- The session keeps its provider: the renewal, the sign-out and a sign-in again go
  there. With `accept_id_token`, the API gets the identity token, and the session
  ends with it when a renewal brings no new one. The roles come from the
  `roles_claim` of the entry.
- `logout_scope: identity_provider` is for the main provider. A session of
  another one ends in the app, and its token is revoked.
- During an update, a pod of the release before asks a person of such a session to
  sign in again.
- The backend reads the document of such a provider at its first use, so one that
  is away stops neither the start nor a login.

### Files

The proxy takes at most 1 MiB for a request and 4 MiB for an answer. For an API
with file fields, or with commands that take files, give its OpenAPI document in
`file_documents`:

```yaml
overrides:
  browser-backend:
    api_prefix: /api/files/v1
    file_documents: [api/files.json]
```

The path is relative to the project. Copy the document that `stego apply` writes in the
project of the API (`out/internal/api/openapi.json`), and copy it again when a
file field changes. The backend takes the uploads, the downloads and the commands
with files from it, with the largest size of each. It passes them on piece by
piece and stores nothing.

- The backend checks the session, the CSRF value and the length before it reads
  the first byte. An upload with no length gets 411, and one that is too large
  413.
- The transfers have 16 places of their own, and one person has at most 4, with any
  number of sessions. The last free place goes only to a person with none. A command with files takes its
  place after its JSON part, so that a request that sends nothing holds none. A
  transfer with no place gets 503 with `Retry-After: 1`, and takes nothing from
  the other requests.
- A request with `Content-Range` or `Content-Encoding` gets 400, as from the API.
  `Repr-Digest` goes to the API, which compares the hash with the bytes.
- A download reaches the browser only as an attachment, never as a page of the
  console. The backend answers 502 for an answer of the API that is not an
  attachment of a declared type.
- For a service with object storage, the backend also passes the start, the parts,
  the state and the end of an upload that continues, and a part of a download
  (ST-SUP-RC02-OC66). Each part has the same checks as an upload.
- Each document must hold a route with a file under `api_prefix` or a prefix of
  `apis`. A local application cannot declare `file_documents`.

Run the service binary with the one argument `migrate` before service startup
(version 4.6.0). The Kubernetes base writes this migration Job with the Secret
`<service>-database-owner`, as for a rest-crud service. The mode migrate reads
the name of the runtime login from `STEGO_RUNTIME_DATABASE_ROLE` (from the
ConfigMap) and opens the owner connection of `STEGO_MIGRATION_DATABASE_URL`.
Only this mode reads the two, and the Job holds no credential of the runtime
login. When the migration login is not the database owner, it takes the owner
role, so the login must be a member of it. Then it runs
`browser/schema.Bootstrap` for the runtime login, which checks the owner, the
login, the table, the columns, the constraints, the indexes and the grants of
that login. It exits 0 only when Bootstrap passes. The start of the service runs
`browser/schema.Verify` as the runtime login.
You write no Go code or SQL to make the session table.

The database administrator makes these before the first migration job: a
NOLOGIN owner role that owns the database, a runtime login with only CONNECT on
the database and USAGE on the schema public, and a migration login that is a
member of the owner role. Revoke the default PUBLIC grants on the database and
on the schema public. The schema check refuses other attributes and grants, so
use this SQL as it is. Replace `<service>` with the service name, with each `-`
as `_`, also in the name of the database: a name with a `-` is not valid SQL
with no quotes, so `CREATE ROLE clinician-portal_owner` fails. For the service
`clinician-portal`, the roles are `clinician_portal_owner`,
`clinician_portal_runtime` and `clinician_portal_migrator`, and the database
is `clinician_portal`. Generation refuses a service name that gives a role
name longer than the 63 bytes of a PostgreSQL name, because PostgreSQL cuts a
longer name with no error.

```sql
-- As a database administrator, connected to any database of the server:
CREATE ROLE <service>_owner NOLOGIN NOINHERIT;
CREATE ROLE <service>_runtime LOGIN NOINHERIT;
CREATE ROLE <service>_migrator LOGIN IN ROLE <service>_owner;
CREATE DATABASE <service> OWNER <service>_owner;
REVOKE ALL ON DATABASE <service> FROM PUBLIC;
GRANT CONNECT ON DATABASE <service> TO <service>_runtime;
```

Then give each login a new secret in `psql`. First make sure that the server
keeps secrets as SCRAM: `SHOW password_encryption` must give `scram-sha-256`.
If it gives `md5`, do not go on; run `SET password_encryption =
'scram-sha-256';` in the session first. The `\password` command asks for the
secret and sends only its SCRAM verifier. The secret is then not in the SQL or
the shell history, and the server log can hold only its SCRAM verifier:

```psql
SHOW password_encryption;
\password <service>_runtime
\password <service>_migrator
```

PostgreSQL gives CONNECT on the databases `postgres` and `template1` to PUBLIC.
The block below revokes it, so that the runtime login cannot open them. It
changes the server for each login: before you run it, grant CONNECT on these
databases to each other login that uses them, such as a monitoring login or
the `auth_query` login of PgBouncer. A database of another application where
PUBLIC still has CONNECT stays open to the runtime login. The real limit is a
`pg_hba.conf` rule such as `host <service> <service>_runtime <cidr>
scram-sha-256`, with no other line that matches the role.

```sql
-- As a database administrator, after the grants to the other logins:
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
```

```sql
-- As a database administrator, connected to the database <service>:
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO <service>_runtime;
```

The check needs these details, which PostgreSQL does not give by default:

- The owner role and the runtime login are NOINHERIT. PostgreSQL makes a role
  INHERIT when you do not say so, and the check refuses that with `fault: owner`
  or `fault: login`.
- Only the owner and the runtime login hold a grant on the database. Do not
  grant CONNECT to the migration login: it connects through its membership of
  the owner role. A grant to it gives `fault: grant`.
- The migration login is INHERIT, the default, so that it can connect as a
  member of the owner role.
- The owner role has one member, the migration login, the migration login has
  no member, and the runtime login has no member (version 4.12.0 and later).
  Another member could take the role and read or drop the session table, so
  the check refuses it with `fault: owner` or `fault: login`. The check counts
  only a membership with INHERIT or SET. On PostgreSQL 16 and later, an
  administrator that is not a superuser, such as the master user of a managed
  server, gets a membership WITH ADMIN OPTION only in each role that it makes;
  the check accepts it, and you must not revoke it, because the administrator
  needs it to change a password. Such an administrator cannot make a database
  that a role owns unless it can take that role: run
  `GRANT <service>_owner TO <admin> WITH SET TRUE, INHERIT FALSE` before
  `CREATE DATABASE`, run the grants of the database and of the schema `public`
  after `SET ROLE <service>_owner` in one session, and then run
  `REVOKE <service>_owner FROM <admin>`.

The Job takes `STEGO_RUNTIME_DATABASE_ROLE=<service>_runtime`, and the owner
Secret holds the connection string of `<service>_migrator`.

When Verify refuses the database, at startup or in the mode migrate, the
failure record names the stage `database.schema`, the field `fault` (owner,
login, table, column, constraint, index or grant) and the field `object` (the
generated table, column, constraint or index), and a fixed text in the field
`remedy`. For the faults owner, login and grant (version 4.12.0 and later) it
names the section [Move a browser-service database to the owner and migrator
logins](../../../docs/upgrade.md#move-a-browser-service-database-to-the-owner-and-migrator-logins)
of the upgrade guide. It holds no value, password or database error text. The stage `database.access` is kept for a connection that
did not open, a login that could not be read, or a database that went away during
the check.

A start of the service waits, alive and not ready, for what comes back by
itself: the database, the session table that the migration Job makes, and the
discovery document of the identity provider (no connection, a time limit, a
host name that does not resolve, 429, and 5xx but 501). `/livez` answers 200,
`/readyz` 503, and each other route 503 with `Retry-After`, so no session
route answers before the backend is built. The line `service.start.waiting`
names the part, and comes at most one time in a minute for each part. The
backend clears the session keys of the file from memory before it waits. The
start stops at once for what a person must repair, and the failure record
names the fault, the object and a remedy: a table that differs, a role or a
grant that fails the check, a PostgreSQL version out of range, a certificate
that does not verify, or a discovery document that the backend refuses. The
faults are in
[A start that waits and a start that stops](../../../docs/delivery.md#a-start-that-waits-and-a-start-that-stops).

The generated `browser/schema.Bootstrap` function is also available to your own
code. Version 2 requires a separate schema owner and runtime login. An older deployment
that used the table owner as its runtime login must change its grants and table
ownership before it uses this version. Startup rejects unsafe permissions. A
database of a release before 4.6.0 has a LOGIN owner: move it with the steps of
the upgrade guide (see above) before the first migration Job.

With `postgres-client`, provision a database with `ManagedSchema: true`, then call
`WithDatabaseOwner`. In its callback, pass the connection and `identity.User` to
`browser/schema.Bootstrap`. Keep this operation in the controller. The generated
browser process uses only the limited runtime login. The schema package is a
separate Go package and does not include browser assets or the browser runtime.

Bootstrap installs the generated `browser/schema.sql` only in an empty public
namespace. It checks an existing schema without a repair. All DDL and grants use
one transaction. A retry retains the table and session data. The runtime verifies
the owner, login, table, columns, constraints, indexes, and grants before it opens
the session store. Unexpected triggers, rules, row policies, or grants stop
startup. The runtime has SELECT, INSERT, UPDATE, and DELETE. It has no schema
CREATE, database TEMPORARY, or table TRUNCATE permission.

This schema check supports PostgreSQL 16 through 18. It checks the enforcement
flag on PostgreSQL 18. PostgreSQL 18 also stores table NOT NULL constraints in
`pg_constraint`; earlier supported versions use `pg_attribute` for these checks.
See the [PostgreSQL constraint catalog](https://www.postgresql.org/docs/18/catalog-pg-constraint.html).
The focused CI schema test uses PostgreSQL 18. Do not treat this as live evidence
for other server versions.
Set these values in the service environment:

- `DATABASE_URL`: the database connection with verified TLS.
- `STEGO_HTTP_TLS_CERT` and `STEGO_HTTP_TLS_KEY`: the service certificate files.
- `STEGO_BROWSER_ORIGIN`: the public HTTPS origin without a path.
- `STEGO_BROWSER_API_URL`: the separate API HTTPS origin without a path.
- `STEGO_BROWSER_API_URLS`: the origin of each API of `apis`, as
  `name=origin` pairs separated by commas. Give it only with `apis`.
- `STEGO_BROWSER_API_CA_FILE`: the API trust root file, if required.
- `STEGO_BROWSER_ISSUER`: the OIDC issuer URL.
- `STEGO_BROWSER_ISSUER_CA_FILE`: the issuer trust root file, if required.
- `STEGO_BROWSER_CLIENT_ID`: the confidential OIDC client ID.
- `STEGO_BROWSER_CLIENT_SECRET_FILE`: the protected client secret file.
- `STEGO_BROWSER_SESSION_KEY_FILE`: a protected file with 32 random bytes
  encoded as standard base64 on one line, such as the output of
  `openssl rand -base64 32`. Do not write the raw bytes. A file that the
  backend refuses stops the start: the failure record names the stage
  `browser.session_keys`, the fault class (`file`, `size`, `encoding`,
  `document`, `count` or `duplicate`) and a remedy, and never a byte of the
  file.

Use different host names for the console, its API, and its identity provider.
The API and identity provider can share a host with each other. They must not
share the console host, even on another port. Use ASCII host names, including
punycode for international domain names. Cookies do not isolate ports on one
host, as described in [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265#section-8.5).

Register the exact `STEGO_BROWSER_ORIGIN` plus `/auth/callback` as the client
redirect URI. The identity provider must support authorization codes, S256
PKCE, and token revocation. Grant the access token the audience and roles
required by the domain API. ID tokens must identify the browser client.

The service exposes GET `/auth/login`, GET `/auth/callback`, GET
`/auth/session`, and GET and POST `/auth/logout`.

GET `/auth/login` answers 403 to a request that does not come from the
console. It accepts a request with the header `Sec-Fetch-Site: same-origin` or
`Sec-Fetch-Site: none`, or with an `Origin` header equal to
`STEGO_BROWSER_ORIGIN`. A browser sends `Sec-Fetch-Site` itself: `none` when
the user types the address, and `same-origin` for a link of the console. A
client that is not a browser, such as `curl` in a test, does not send it, so
it gets 403. Give it `-H 'Sec-Fetch-Site: none'`. The session response includes
`authenticated`, `expires_at`, `roles`, `user`, and `csrf_token` when signed
in. It does not include OAuth tokens. Mutations require the exact Origin and
`X-CSRF-Token` headers. The API prefix forwards the user's server-held access
token to the configured API. It does not accept bearer tokens from the browser.

A start of a login writes nothing to the database (version 4.25.0). The
backend keeps the pending login, for 5 minutes, only in the login cookie of
the browser. AES-256-GCM seals it with a key that the backend derives from the
session key for that one login. Thus no number of started logins stops the
login of another person. Before 4.25.0 the backend kept at most 1,000 pending
logins in the session table, and a program that started about 4 logins a
second stopped each new login of the service. The callback uses a login one
time: it writes a row to the session table before it sends the code to the
identity provider, so each instance refuses the same login a second time. When
the provider does not accept the code, the backend removes the row. Thus
made-up codes do not fill the table. These rows do not count against the limit
of 10,000 sessions.

The session table holds at most 10,000 sessions, and each session ends one
hour after its login. One person has at most 50 sessions at one time, by the
subject of the identity token; set `sessions_per_person` to 1 to 500 for
another number. A sign-in above it ends the oldest session of the person and
revokes its token at the identity provider. The sign-in does not wait for
that, and a provider that does not answer in 5 seconds revokes nothing: the
token then ends at its own time. An account that many people share loses its
oldest session at the 51st sign-in: give each person an account of their own,
or set a higher number. One sealed row for each person lists their sessions.
It does not count against the 10,000 sessions, and a reader of the database
cannot tell whose it is.

- The login cookie is at most about 4 KB. It holds the return path, so a long
  `return_to` makes it long; with a short one it is less than 1 KB. A proxy
  or an ingress in front of the service must accept response headers of 8 KB.
  For NGINX, set `proxy_buffer_size 8k`: its default can be 4 KB, and it then
  answers 502 to a login with a long `return_to`. A return path that does not
  fit in the cookie becomes `/`.
- A second login in the same browser, such as in another tab, replaces the
  first one, as before. The callback of the first one gets 400.
- A change of the session key keeps the pending logins while the old key stays
  in the key file, as it keeps the sessions.
- At most 8 callbacks exchange a code at one time in each instance. At most 32
  renewals of sessions have places of their own at the identity provider, so
  made-up codes do not sign people out, and renewals do not stop a login. A
  callback that finds no place gets 503 with `Retry-After: 1` and keeps the
  login: load the page again.
- The backend does not limit how many logins one address starts. A program can
  still send very many requests: limit the rate of `/auth/` for each client
  address at the ingress, which sees the true address.

The API prefix sends to the API only the browser request headers of this
list. It sends each one only when the browser gives it one time, and refuses
a request with two values of one with 400. It sends no other browser header,
such as `Cookie`, `Origin`, `X-CSRF-Token` or `traceparent`.

| Request header | Why the API needs it |
|---|---|
| `Accept`, `Content-Type` | The media type of the request and of the answer. |
| `If-Match`, `If-None-Match` | The version checks of a write and of a read. |
| `Idempotency-Key` | Each STEGO command requires it. Send one new key for each command, and the same key when you send the command again. |
| `Authz-Revocation-After` | A read or a write after your own write waits for the revocation that the write gave in `Authz-Revocation-Location`. Give that value as it is, such as on the create of a child at once after the create of its parent. |
| `Prefer` | `wait=<seconds>` sets the longest wait of that read. The API prefix sends only this one preference, and drops each other preference. |
| `Stego-Tenant` | It names the tenant of the request. The API proves that the signed-in person belongs to the tenant, and answers 400 `tenant.required` to a request without it. |

A read or a write with `Authz-Revocation-After` waits at most 4 seconds, one
second less than the request timeout of the API prefix: the API prefix sends
`wait=4` when the browser gives no wait or a longer one. At most 4 such
requests wait at one time for the whole service, shared among the APIs, so
that they never take the capacity of the other requests, and one session
waits for at most one revocation at one time. One person does not take each
waiting place of an API that has two or more, whatever number of sessions they
have. The requests of one session for
one revocation, such as the reads that a page sends at once after a create,
share one wait, at most 6 of them. A request past these limits is not sent
with `wait=0` while its revocation is pending, because its read would not show
the write yet, such as a 404 for the new object. The API prefix reads the
state of the revocation once and answers `503` with `Retry-After: 1`, the
problem code `revocation_pending` and `Authz-Revocation: pending`, or
`unknown` for a revocation that the session did not make. Send the request
again after `Retry-After`. A revocation that is complete goes on to the API
at once.

The API prefix returns to the browser only the API response headers
`Content-Type`, `ETag`, `Retry-After`, `Idempotent-Replayed`,
`Authz-Revocation` and `Preference-Applied`, a `Location` under the API
prefix, and an `Authz-Revocation-Location` only in the form
`/authz/revocations/<uuid>`. That value is not a path under the API prefix:
give it back in `Authz-Revocation-After`. It returns no `Set-Cookie` header of
the API.

The component does not supply domain pages, API authorization rules, identity
provider administration, ingress certificates, or production database setup.
See the runtime contract (a retired record, in git history) for limits and
acceptance evidence. A browser user interface and deployment still need their
own application checks.

GET `/auth/logout` displays a confirmation form. It does not remove the session
or revoke a token. The form requires the session CSRF value and an exact Origin
match. POST without a form still uses `X-CSRF-Token` and returns 204 after local
session removal and token revocation. Failed revocation returns an error; the
local session stays removed.

A client that is slow takes no place of the other users before it has a
session. The body of a POST to `/auth/logout` is at most 4 KB and must come in
5 seconds; without it, the request gets 400. An embedded asset or document
gives its place back before its bytes go out. An ingress in front of the
service must still limit the connections of each address.

An instance runs at most 32 requests at one time, and 8 more for its own routes
under `/auth` and the assets. A request above that gets 503 with
`Retry-After: 1`. A request holds at most its body of 1 MiB and the answer of
the API of 4 MiB in memory, so 32 requests hold at most 160 MiB of the 512 MiB
of the container. Before, an instance ran 16 requests.

One person, in all their sessions together, never takes each of the 32 requests
that an instance runs at one time, or each request of one API when it has two or
more. While other persons use the instance (in the last 5 minutes), one person
takes at most three quarters of them. A person who is alone takes 28 of the 32;
the others stay free for the next person. So a slow line, a slow API or a
program of one person does not shut out the others. A request above that gets
503 with `Retry-After: 1`, for a write before the backend reads its body. The backend
knows a person by the subject of the identity token. A busy instance leaves a
person who comes later fewer places, so run more instances for more users.

Set `logout_scope: identity_provider` to send a confirmed browser form to the
identity provider's discovered logout endpoint after local sign-out. The default
is `console`. Provider sign-out requires a separate HTTPS cookie host and an
endpoint without query parameters. Register the exact console origin plus
`/auth/logout` as a permitted post-logout redirect URI. The generated request
uses `client_id` and `post_logout_redirect_uri`. It does not send an ID token
through browser HTML or a URL. The provider must ask for confirmation without
an ID token hint, as specified by
[OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout).
The console confirmation page permits form navigation to this provider origin.
Other pages retain the same-origin form policy. A return to the console confirms
only local sign-out; it does not assert that the provider completed sign-out.

A confirmed sign-out ends also when the browser goes away, such as a tab that
closes: the backend still removes the session and revokes its token at the
provider, in the time limit of the request.

An invalid or rejected API session returns HTTP 401 with `error: reauth_required`,
`login_url: /auth/login`, and `statusCode: 401`. The browser can restart login
and set a permitted `return_to` route. Storage failure remains HTTP 503. API
permission denial remains HTTP 403 and does not remove a valid session.

An API can refuse a request because the person signed in too long ago. It then
answers 401 with the challenge
`Bearer error="insufficient_user_authentication", max_age="900"` (RFC 9470), as
the runtime library does. The session stays, because the token is good. The
browser gets HTTP 401 with `error: sign_in_not_recent`,
`login_url: /auth/login?max_age=900` and `statusCode: 401`. To go on:

1. Tell the person that they must sign in again, and let them start it. Open
   `login_url` in the page. Do not build the address of the login yourself: a
   login with no `max_age` can sign the person in silently with the old time,
   and the API then refuses again.
2. To come back to a route, add `return_to` to the query of `login_url`, such
   as with `URLSearchParams`. The address has a query already, so a text
   `?return_to=` at its end is wrong.
3. Send the request again after the return. The page was left, so keep what the
   person typed. If the API refuses again, show it and do not open `login_url`
   again by itself.

When another person signs in at that link, the browser comes to `/` and not to
`return_to`, with the session of that person. So set a `return_to` other than
`/`, send the kept request only on that route, and drop it on each other one.
Else the request that the first person prepared goes out in the name of the
second. When the session of the first person has already ended as the link opens,
the backend cannot tell that another person signed in, and that person comes to
`return_to` too. So compare `user.sub` of `GET /auth/session` with the person who
prepared the request before you send it.

That login sends `prompt=login` and `max_age` to the identity provider. When the
provider signs the person in silently all the same, its `auth_time` is older
than the start of the login: the callback answers 502 with
`error: sign_in_not_recent`, revokes the new tokens and keeps the session of
before, so there is no loop. The callback takes an identity token with no
`auth_time`, and the API decides. The session of before can still end at its next
renewal: when the provider gave the new tokens in the same session of its own, as
Keycloak does, to revoke them can end the older ones too. The person then signs in
again.

Two browser backends can share one session of the provider, such as two consoles
in one browser. An active sign-in in one gives that session a new `auth_time`. The
other backend ends its session at the next renewal, because a renewed identity
token with another `auth_time` is refused. The person signs in there again.

See "Let the provider tell when a person signed in" in `docs/operations.md` for
what each provider needs.

For a production browser build, run this command from the service project:

```sh
stego assets --directory build/client --output ui/assets.zip
```

Declare `asset_bundle: ui/assets.zip` instead of `assets`. Keep the bundle
outside generated output.
The command accepts `index.html` and supported files below `assets/`. It rejects
symbolic links, invalid paths, and files that exceed the limits. The archive
has stable file order and metadata. An invalid input cannot replace an existing
bundle.

Limits are 128 files, 4 MiB per expanded file, 16 MiB in total, and 4 MiB for
the captured ZIP. The compiler reads only captured input bytes. It does not
read a build directory during generation. The generated server permits exact
SHA-256 hashes for inline scripts in `index.html`. Other responses do not get
these script permissions. It does not permit `unsafe-inline` or `unsafe-eval`.

HTML and JavaScript inputs are trusted application code. The HTML checks find
unsupported constructs. They are not an HTML sanitizer. The application must
check its dependencies, rendered pages, accessibility, and browser behavior.

When `telemetry_service_name` is set, the compiler requires one explicit HTML
head element. It rejects an existing `stego-runtime-config` metadata element.
The backend inserts this metadata with the active runtime's public signal
settings. Collector addresses and credentials are not included. The metadata
is HTML-escaped data. It does not require an inline script or a change to the
script policy. The response ETag includes the settings.

Concurrent requests wait for an active token renewal across backend instances.
The wait has a two-second deadline and uses the caller's cancellation signal.
Only the request that claims the stored session can renew its token. A stalled
renewal returns temporary unavailability and keeps the session cookie. A
renewal that the identity provider did not take keeps the session too, and the
request gets 503 with `Retry-After: 1`: the backend has no free place for it,
no connection, no verified TLS or no readable client secret, or the provider or
a proxy in front of it answers 429, 502 or 503. Thus an identity provider that
cannot be reached, or whose proxy says so with 502 or 503, does not sign people
out. After a renewal that waited one second or more and got no answer about its
token, an instance sends none for one second, and then one at a time until the
provider answers, so a silent provider does not hold the places of the other
requests. A renewal that fails sooner, such as with a rate limit for one person,
holds back nobody else. Each of the two holds back the renewals of its own
person for two seconds, so one person cannot take each turn. The session still ends one hour after the login. A lost or uncertain renewal still requires a new login, and so does
a 500 or 504: the provider may have used the refresh token. Sign-out takes precedence.
A cancelled renewal releases its stored claim with a separate five-second
cleanup deadline. Known tokens that were not saved are revoked within that
budget. The cancelled request cannot prevent this cleanup.

The generated `sessionclient` directory supplies a browser JSON client for an
upstream API. It uses the same request, session, CSRF, cancellation, and input
limits as the generated TypeScript SDK. Its API prefix is fixed at generation.
It rejects requests outside that prefix, redirects, unsafe paths, and caller
credentials. Writes first read the current session. Cookies stay in the browser.
Sign-out opens the generated confirmation page.

The client returns an `unknown` JSON body. The application must validate its
own response shapes, or use an OpenAPI SDK for that validation. The session
client does not claim to validate the upstream application's domain contract.
