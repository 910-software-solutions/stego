# Let several people share one tenant

A pooled service serves each request in one tenant, and keeps a list of who
belongs to which tenant (ST-SUP-Q326). Several people can share one tenant,
such as a company, and one person can belong to more than one. The list is the
only source of the tenant: no claim of the token names one, so the identity
provider needs no organizations.

Each request names its tenant in the header `Stego-Tenant`. The header only
selects: the service serves the request only when its list says that the person
of the verified token belongs to that tenant. Row-level security and the
decisions in SpiceDB stay as they are.

A person is an **account**: a random ID that the service makes when the person
first gets something, such as a membership. The issuer and the `sub` of the
token are the sign-in of that account. The list of members, the grants in
SpiceDB and the rows name the account, and never the sign-in.

## What this release has, and what it has not

- **Each member is an administrator.** The service gives each member the
  `admin` relation of the tenant. There is no other role yet.
- **Only the operator adds a person.** An administrator of a tenant cannot add
  or remove a person. The operator does it with the route below. There are no
  invitations yet.

## Declare it

A service that binds authorization and states no `tenancy` has all of this: a
signed-in person can open a tenant, and an operator can add one. State the
provisioning to change a name or a number:

```yaml
tenancy:
  kind: pooled
  key: tenant_id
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
| `provisioning.admin` | The relation that each member gets on the resource of the tenant. It is required. |
| `self_service` | Lets a signed-in person open a tenant. Leave it out when only the operator makes tenants. |
| `self_service.per_person` | The most open tenants that one person may have opened, 1 to 10. The default is 1. A tenant that the operator retired does not count. |
| `self_service.per_hour` | The most new tenants of the whole service in one hour, 1 to 10,000. The default is 100. Each new tenant counts, also one that the operator adds, and openings at the same moment cannot pass the limit together. |

`stego validate` refuses each other setting of the tenant, such as a `claim`
or a `source`.

## The routes

| Route | Who | What it does |
|---|---|---|
| `GET <base path>/stego/my-tenants` | Each signed-in person | Gives the account and the tenants of the caller: `{"account":"…","items":[{"tenant_id":"…"}]}`, at most 100 tenants. `account` is `null` for a person who has none yet. |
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

**The browser backend** forwards the header to each API, with no setting.

**A link cannot carry a header.** A browser sends no `Stego-Tenant` when a
person opens a link or when a page loads an image from the API. Fetch such an
answer with the client.

**A cache** keeps the answers of two tenants apart: each answer has
`Vary: Stego-Tenant`.

## A service of an earlier release

An earlier release took the tenant from a claim of the token. This release does
not, and it has no setting to keep that. The first release with it changes three
things at once:

- **The list of members starts empty.** The tenants and their rows stay, and
  nobody belongs to them. Let the operator set the administrators of each tenant
  with the route above, after the release. Until then each request gets 403
  `tenant.not_provisioned`.
- **A grant that names the issuer and the subject gives nothing.** SpiceDB knows
  a person by the account now. Write each such grant again, also those on single
  rows.
- **Each operation needs the header.** The check against the base refuses that,
  because a client of before stops working. List each operation under
  `api_breaks` with a reason, for that one release (see [stego
  compat](compat.md)).

## What the service keeps

The table `stego_accounts` holds the ID of each account, and `stego_sign_ins`
the issuer and the subject of each sign-in with its account. The tables
`stego_members` and `stego_openings` hold the ID of an account with the ID of a
tenant. None of them holds a name or an email address. The runtime role cannot
read them: it calls functions that each answer for one person. A service does
not start on a database without them, and says so: run the migration job first.

Each change of the members writes one audit row in the record of that tenant,
`provision-tenant`, `open-tenant`, `set-admins` or `retire-tenant`, with the
count and no person. An operator has no tenant, so a list of the tenants, and
a call that is refused, write a log line in place of an audit row. The line has
the principal, the action and the outcome.

A copy of an answer about a person stays in a replica for at most 5 seconds.
SpiceDB decides each request also in that time, and the `admin` relation of a
person who is taken out ends as soon as the relay has deleted it.
