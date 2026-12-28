# Let several people share one tenant

A pooled service serves each request in one tenant. With `source: claim`, the
default, the token of the caller names the tenant. That is right when the
identity provider knows the organization of a person, or when each person has
a tenant of their own (see [Let people open their own tenant](sign-up.md)).

With `source: membership`, the service keeps a list of who belongs to which
tenant (ST-SUP-Q326). Several people can then share one tenant, such as a
company, and one person can belong to more than one. The identity provider
needs no organizations.

Each request names its tenant in the header `Stego-Tenant`. The header only
selects: the service serves the request only when its list says that the person
of the verified token belongs to that tenant. Row-level security and the
decisions in SpiceDB stay as they are.

## What this release has, and what it has not

- **Each member is an administrator.** The service gives each member the
  `admin` relation of the tenant. There is no other role yet.
- **Only the operator adds a person.** An administrator of a tenant cannot add
  or remove a person. The operator does it with the route below. There are no
  invitations yet.

## Declare it

```yaml
tenancy:
  kind: pooled
  key: tenant_id
  source: membership
  provisioning:
    resource_type: service
    provision: provision
    retire: retire
    admin: admin
    self_service: {permission: open_tenant, per_hour: 100, per_person: 1}
    operator: operator
    opener: opener
```

| Setting | Meaning |
|---|---|
| `source` | `membership`: the tenant of a request is one that the person belongs to. State no `claim` then. |
| `provisioning.admin` | The relation that each member gets on the resource of the tenant. It is required. |
| `self_service` | Lets a signed-in person open a tenant. Leave it out when only the operator makes tenants. |
| `self_service.per_person` | The most open tenants that one person may have opened, 1 to 10. The default is 1. A tenant that the operator retired does not count. |
| `self_service.per_hour` | The most new tenants of the whole service in one hour, 1 to 10,000. The default is 100. Each new tenant counts, also one that the operator adds, and openings at the same moment cannot pass the limit together. |
| `members_from` | Only for a service that moves from `claim: sub`. See below. |

rh-sso-auth takes the tenant from the claim `org_id` itself, so
`stego validate` refuses it with `source: membership`.

## The routes

| Route | Who | What it does |
|---|---|---|
| `GET <base path>/stego/my-tenants` | Each signed-in person | Gives the tenants of the caller: `{"items":[{"tenant_id":"…"}]}`, at most 100. |
| `GET <base path>/stego/my-account` | Each signed-in person | Gives the account of the caller and its sign-ins. See [below](#let-a-person-change-how-they-sign-in). |
| `POST <base path>/stego/my-account/sign-ins` | Each signed-in person | Adds one more sign-in to the account of the caller. |
| `POST <base path>/stego/my-account/sign-ins/{signInId}/detach` | Each signed-in person | Takes a sign-in off the account of the caller. |
| `POST <base path>/stego/my-tenants` | Who has the permission of `self_service` | Opens a new tenant. The service makes its ID, a random UUID. The caller is its first member and administrator. |
| `POST <base path>/stego/tenants` | The operator | Adds a tenant with an ID of your choice and its first administrators. |
| `POST <base path>/stego/tenants/{tenantId}/admins` | The operator | Sets the administrators of a tenant. |
| `POST <base path>/stego/tenants/{tenantId}/retire` | The operator | Retires a tenant. Nobody belongs to it from then on. |

These routes, and no others, take no `Stego-Tenant`. An administrator of a
tenant is not an operator: they get 404 on the routes of the operator, with or
without the header.

### Add or remove a person

Give the full list of the administrators that the tenant must have, 1 to 10
persons:

```bash
curl -X POST https://<host>/api/notes/v1/stego/tenants/$TENANT/admins \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Idempotency-Key: \"$(uuidgen)\"" \
  -d '{"admins":[{"subject":"ann"},{"subject":"bob"}]}'
```

- **A person in the list who was not a member** gets access when the relay has
  written the grant, as a rule in less than a second.
- **A person in the list who was a member** keeps their access without a
  break.
- **A member who is not in the list is taken out.** They get 403 on each
  request, on the replica that served the call at once and on the others within
  5 seconds. An open gRPC stream was checked when it started and can go on
  until its limit, `STEGO_GRPC_STREAM_TIMEOUT` (5 minutes when it is not set).
  The service deletes their `admin` relation. It does not delete
  their other relations in the tenant, such as the owner of a row that they
  made. Those give nothing without the membership. A person who comes back
  finds them again.

The list must hold at least one person, so a tenant always has an
administrator. When two calls run at the same time, the later one holds as a
whole.

## Call it from your app

1. After sign-in, read `GET <base path>/stego/my-tenants`.
2. With no tenant, let the person open one, or tell them to ask for access.
   With one, use it. With more than one, let the person choose.
3. Send the ID in `Stego-Tenant` with each other request:

```bash
curl https://<host>/api/notes/v1/notes \
  -H "Authorization: Bearer $TOKEN" -H "Stego-Tenant: $TENANT"
```

The service never picks a tenant for a request that names none, also when the
person has only one. Else a write could go to the wrong tenant on the day when
the person joins a second one.

| Answer | Meaning |
|---|---|
| 400 `tenant.required` | The request names no tenant, names it twice, or gives a value that is not 1 to 255 visible ASCII characters. A proxy that drops the header gives this answer too. |
| 403 `tenant.not_provisioned` | The person does not belong to an active tenant with this ID. The answer is the same when the tenant does not exist, so it tells nobody which tenants there are. |
| 409 `tenant.limit` | An opening: the person has opened as many tenants as `per_person` lets them. |
| 409 `member.limit` | A person of the call belongs to 100 tenants, the most that one person may. |

The generated clients take the tenant for you:

| Client | How it takes the tenant |
|---|---|
| TypeScript SDK | The required input `stegoTenant` of each operation. `listMyTenants` and `openMyTenant` take none. |
| Go SDK | The required parameter `StegoTenant` of each operation. |
| CLI | `--tenant ID`, or the tenant that `login --tenant ID` kept. With neither it sends nothing. |
| gRPC | The metadata key `stego-tenant`. |

**The browser backend** forwards the header only when you say that an API needs
it. Without the setting, each request gets 400 `tenant.required`:

```yaml
overrides:
  browser-backend:
    tenant_header: true
```

**A link cannot carry a header.** A browser sends no `Stego-Tenant` when a
person opens a link or when a page loads an image from the API. Fetch such an
answer with the client.

**A cache** keeps the answers of two tenants apart: each answer has
`Vary: Stego-Tenant`.

## Move a service from the claim `sub`

A service in which each person has their own tenant (`claim: sub`) can move
with no loss: each person becomes the one member of the tenant that they have.

1. **First release the service with this version of STEGO, and keep
   `claim: sub`.** Wait until each pod runs it. From this version on, a service
   with a claim refuses a request that names another tenant than the one of the
   token. An older pod does not look at the header: during the move it would
   write a request for a second tenant in the person's first tenant, and answer
   success. `stego compat` refuses the move while the base is older.
2. **Let the header through.** Set `tenant_header: true` in the browser backend
   and release it, and wait until each of its pods runs it. Do the same with
   each other proxy between a client and the service. A proxy that drops the
   header hides from the service that the client named a tenant, so the first
   step does not help. The browser backend of this version refuses the request
   when it does not send the header; an older one drops it.
3. Change each client to send `Stego-Tenant`, and release the clients. The
   tenant ID of a person is their `sub`, as before, and `my-tenants` gives it.
   A service with a claim takes the header too, so the clients work with both.
4. In the declaration, replace `claim: sub` with `source: membership`, and add
   `members_from: subject`.
5. Give the migration job the issuer, `STEGO_AUTHN_ISSUER`, when the
   declaration does not state it. Release. The job fills the list and writes
   one line, `migrate.members.filled`, with the count of the tenants that it
   filled and the count of those it left, and no ID.
6. In a later release, remove `members_from`.

- **While the two releases run, add no tenant and change no administrators.**
  A pod of the release before does not know the list. A tenant that you add
  there has no administrator in the list, so set its administrators again when
  each pod runs the new release. A person whom you take out of the tenant with
  their own `sub` still gets in on a pod of the release before.
- **For some time a person gets 403** for a tenant that they opened, when a pod
  of the release before takes the request. The client can send it again.
- **A tenant ID that no header can carry**, such as one with a space, stays
  with no member. The line then has the level WARN and the count in `left`.
  Nobody can select such a tenant.
- **A tenant that the operator added with `claim: sub`** gets the person whose
  `sub` equals its ID as its member. Check that no such ID is a name that
  somebody else could have as their `sub`.
- **Do not use `members_from` with another claim.** The first person of a
  company would not be found from `org_id`. For such a service, do the same
  steps with no `members_from`, and let the operator set the administrators of
  each tenant with the route above, after the release. Until then nobody belongs
  to the tenant.
- **To go back** to the release before, release it: it does not read the new
  tables. The tenants that people opened under the new release have a random
  ID, so nobody reaches them under `claim: sub`. And each person gets back into
  the tenant with their own `sub`, also one whom you took out of it: retire such
  a tenant before you go back, when that person must not see its rows.

## Let a person change how they sign in

From the next stego release, an account can have up to 10 sign-ins, at any of
the providers that the service trusts
([the list of providers](operations.md#let-one-service-trust-several-sign-in-providers-oidc-auth)).
Each of them opens the same account, with the same tenants, rows and rights.
A person moves from one provider to another in three steps:

1. The person signs in as before. Your app keeps this token.
2. Your app sends the person to the new provider and gets a second token. It
   adds that sign-in to the account of the first one:

   ```bash
   curl -X POST https://<host>/api/notes/v1/stego/my-account/sign-ins \
     -H "Authorization: Bearer $FIRST_TOKEN" -H "Content-Type: application/json" \
     -d "{\"token\":\"$SECOND_TOKEN\"}"
   ```

3. From then on, the person can use either one. To end the old one, take it
   off with the new one:
   `POST <base path>/stego/my-account/sign-ins/{signInId}/detach`.

Each answer gives the account as it is then:

```json
{"account":"5f0c…","sign_ins":[
  {"id":"91b2…","issuer":"https://login.example.com/6d1f/v2.0","name":"directory","attached_at":"2027-01-04T09:12:00Z","works":true,"this_one":true}]}
```

- **An email address joins nothing.** The person must sign in at both
  providers. The service never looks at the address, because a person can have
  an address at a provider that is not theirs.
- **Both sign-ins must be recent,** at most 15 minutes old. The service reads
  the claim `auth_time`. Send the person to the provider with `max_age=900`,
  and ask for `auth_time` when your provider gives it only on request. A
  provider that never signs `auth_time` cannot be used for a change.
- **Two accounts are never merged.** When the second sign-in opens another
  account that is in a tenant or holds a permission of the service, the answer
  is 409. The person then leaves the tenants of that account first, and adds
  the sign-in again. An account that has nothing gives its sign-in up.
- **The last sign-in that works stays.** A sign-in at a provider that you took
  out of the list does not count.
- A sign-in that was taken off opens nothing on the replica that served the
  call at once, and on the others within 5 seconds. An open gRPC stream can go
  on until its limit, as for a person who is taken out of a tenant.
- **An operator whom the deployment names** by a subject and an issuer must
  change that list too, before they take the old sign-in off. The migration job
  makes a new account for a sign-in in the list that opens none, and gives the
  relation to that account.
- **Ask before the second visit.** `GET <base path>/stego/my-account` also gives
  `change_until`, the time until which this sign-in may change the account, or
  null, and `sign_in_max_age`, in seconds. When it is null or near, send the
  person to sign in again first.
- **In an app with the browser backend,** the page has no token, so it cannot do
  step 2. The browser backend does the three steps itself: see
  [Add a sign-in in the browser](#add-a-sign-in-in-the-browser).

| Answer | Meaning |
|---|---|
| 401 `auth.sign_in_not_recent` | The sign-in of the request is too old. Send the person to sign in again. |
| 400 `account.sign_in_not_recent` | The sign-in of the second token is too old. |
| 400 `account.sign_in_refused` | The second token is not one that the service would accept. |
| 409 `account.sign_in_taken` | The sign-in opens another account that is in use. |
| 409 `account.none` | The first sign-in opens no account. The person may have used the wrong one. |
| 409 `account.sign_in_limit` | The account has 10 sign-ins. |
| 409 `account.last_sign_in` | No other sign-in of the account works. |

### Add a sign-in in the browser

From the next stego release, a page of a browser service can let a signed-in
person add a sign-in. No token reaches the page.

1. Give the browser service the list of providers that the API has, with
   `STEGO_SIGN_IN_PROVIDERS_FILE`. Add `browser` to each provider that a page can
   offer:

   ```yaml
   - name: public
     issuer: https://accounts.example.net
     audience: 1234.apps.example.net
     accept_id_token: true
     browser:
       client_id: 1234.apps.example.net
       client_secret_file: /etc/stego/sign-in/public-secret
       scopes: [email]
   ```

2. At the provider, register the address
   `https://<host of the app>/auth/callback/<name>`.
3. In the page, start with a POST and the CSRF value of `GET /auth/session`, and
   go to the address in the answer:

   ```js
   const answer = await fetch("/auth/attach?provider=public&return_to=/settings",
     { method: "POST", headers: { "X-CSRF-Token": session.csrf_token } });
   const body = await answer.json();
   if (answer.ok) location.assign(body.sign_in_url);
   else if (body.error === "sign_in_not_recent") location.assign(body.login_url + "&return_to=/settings");
   ```

4. The person signs in at the provider and comes back to
   `/settings?sign_in=attached`. The session is the one from before.

`GET /auth/providers` gives the names of the providers that a page can offer, with
no session.

| `sign_in` | Meaning |
|---|---|
| `attached`, `already_attached` | The account has the sign-in. |
| `cancelled` | The person stopped at the provider. |
| `sign_in_taken` | The sign-in opens another account that is in use. |
| `sign_in_limit` | The account has 10 sign-ins. |
| `sign_in_refused` | The provider or the API did not take the sign-in. |
| `sign_in_not_recent`, `second_sign_in_not_recent` | One of the two sign-ins is too old. Start again. |
| `no_account` | The session opens no account. |
| `signed_out` | The session that started ended on the way. |
| `unavailable` | The provider or the API did not answer. Start again. |

- **Anybody can write a link with such a code.** Show it as a message only, and
  read `GET <base path>/stego/my-account` for the sign-ins that the account has.
- **Only the page can start it, and only the same browser and session finish
  it.** So no other site can add a sign-in, neither theirs to this account nor
  this person's to theirs.
- The page cannot send a token to `POST …/stego/my-account/sign-ins` itself: the
  browser backend answers 403.
- The provider needs PKCE with S256 and a revocation address in its discovery
  document. `client_id` is the `audience` when `accept_id_token` is true.
- **To sign in with the added sign-in,** go to
  `/auth/login?provider=<name>&return_to=/`. With no `provider`, the login goes to
  the provider of `STEGO_BROWSER_ISSUER`, as before.
- A provider that is away gives 503, and stops nobody else. The browser service
  writes the line `browser.sign_in_provider.away`.
- The sign-in goes to the API of `api_prefix`. When another API has the accounts,
  name it in `service.yaml`: `accounts_api: <a name of apis>`.

## What the service keeps

Three more tables hold the accounts, their sign-ins and the changes of the
sign-ins. The runtime role cannot read them either. Each change writes one row
of `stego_sign_in_changes` in the same step, and the log line
`account.sign_in.changed`. Both hold IDs only. A person has no tenant of their
own, so this is in no audit record of a tenant.


Two new tables, `stego_members` and `stego_openings`, hold the ID of a person,
which is the issuer and the subject of their token, with the ID of a tenant.
They hold no name and no email address. The runtime role cannot read them: it
calls functions that each answer for one person. A service does not start on a
database without them, and says so: run the migration job first.

Each change of the members writes one audit row in the record of that tenant,
`provision-tenant`, `open-tenant`, `set-admins` or `retire-tenant`, with the
count and no person. An operator has no tenant, so a list of the tenants, and
a call that is refused, write a log line in place of an audit row. The line has
the principal, the action and the outcome.

A copy of an answer about a person stays in a replica for at most 5 seconds.
SpiceDB decides each request also in that time, and the `admin` relation of a
person who is taken out ends as soon as the relay has deleted it.
