# Let people open their own tenant

A pooled service serves only the tenants of its tenant list. By default an
operator adds each one (see
[Tenants and the first grant](../registry/archetypes/rpc-service/README.md#tenants-and-the-first-grant)).
A service that gives each person a tenant of their own can let a signed-in
person open it (ST-SUP-RC27-OC19). Then sign-up needs no operator, and no
program of yours holds a grant to provision tenants.

This page is about a tenant that belongs to one person. For a tenant that many
people share, such as a company, see
[Let several people share one tenant](tenant-members.md).

## Declare it

```yaml
tenancy:
  kind: pooled
  key: tenant_id
  claim: sub
  provisioning:
    resource_type: service
    provision: provision
    retire: retire
    admin: admin
    self_service: {permission: open_tenant, per_hour: 100}
    opener: opener
```

| Setting | Meaning |
|---|---|
| `claim` | The tenant claim must be the claim that names the person: `sub`, or `oid` when oidc-auth has `subject_claim: oid`. With another claim, such as `org_id`, the first person of a company would own the tenant of all of it. Thus `stego validate` refuses it. jwt-auth always takes the person from `sub`, and needs no setting for it. |
| `admin` | The relation that the person gets in the new tenant. It is required. |
| `self_service.permission` | The permission that decides who may open a tenant. |
| `self_service.per_hour` | The most new tenants of the whole service in one hour, 1 to 10,000. The default is 100. |
| `opener` | The relation of the people who may open a tenant. The migration job gives it to the people that the deployment names. Leave it out to write the grants with `zed` yourself. |

Add the permission to the resource type of the provisioning in
`authz/schema.zed`, with a relation of its own:

```text
definition service {
	relation operator: user
	relation opener: user | user:*
	relation admin: user
	permission provision = operator
	permission retire = operator
	permission open_tenant = opener
	permission create_note = admin
}
```

`stego validate` refuses a permission that is `public`, that another
operation checks, or that shares a relation with `provision`, `retire` or
`list_tenants` (ST-DECL-INV113). A grant to open a tenant is so never a grant
to manage the tenants of others.

## Turn it on

Nobody can open a tenant before the deployment says who. To let each signed-in
person open their own, set this in the ConfigMap `notes-config` and run the
migration job:

```yaml
STEGO_PROVISIONING_OPENERS: everyone
```

To let only some people do it, give a list of them, such as
`[{"subject": "ann"}]`. To stop new tenants, set `none`. See
[Let people open their own tenant, or stop it](operations.md#let-people-open-their-own-tenant-or-stop-it).

To stop new tenants at once, delete the tuple too. The tenants that are open
stay open:

```bash
zed relationship delete service:notes opener "user:*"
```

A change takes up to 5 seconds to work (see
[Write a grant in SpiceDB yourself](operations.md#write-a-grant-in-spicedb-yourself)).

The service needs no operator for this. An operator is needed only to retire
a tenant, to list the tenants, or to add a tenant for somebody else. See
[Name the operators of a service in its deployment](operations.md#name-the-operators-of-a-service-in-its-deployment).

## Call it from your app

Make the call one time, when a person has signed in and the service answers
403 with the code `tenant.not_provisioned`:

```bash
curl -X POST https://<host>/api/notes/v1/stego/my-tenants \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: \"$(uuidgen)\"" \
  -H 'Prefer: wait=10'
```

The request names no tenant and no person: the tenant is the one that the
token names, and the caller becomes its administrator. Send no body, or `{}`.

Make a new `Idempotency-Key` for each sign-up, and keep it only for the
retries of that call. The service gives the stored answer to a key that it
knows. Thus a fixed key could still answer 201 for a tenant that an operator
retired after the first call.

| Answer | Meaning | What the app does |
|---|---|---|
| 201 with `tenant_id` | The tenant is open. | Send the first request again. |
| 409 `tenant.provisioned` | The tenant was open already, such as from another browser tab. | Send the first request again. |
| 409 `tenant.retired` | An operator retired this tenant. It never opens again. | Show that the account is closed. |
| 409 with no `code` | A call with the same key runs still. | Send it again with the same key after a second. |
| 404 `denied` | This person may not open a tenant, or sign-up is off. | Show that sign-up is closed. |
| 503 `tenant.open_busy` | The service has `per_hour` new tenants in the last hour. | Try again after the seconds in `Retry-After`. |
| 503 with another code | The database or SpiceDB cannot serve now. | Try again after the seconds in `Retry-After`. |

With `Prefer: wait=10` the answer waits until the grant of the person is in
SpiceDB, for at most 10 seconds. Without it, the first command can get 404 for
a moment. When the answer has `Authz-Revocation: pending`, the grant was not
there at the end of the wait: retry a 404 of the first command for some
seconds.

The person can use each replica at once after the 201.

## What it does not stop

- **Many accounts.** A person who can make many accounts at the identity
  provider can open many tenants. `per_hour` bounds how many the whole service
  gets, so one abuser can also use up the hour of the others. Verify the email
  address, or limit sign-ups, at the identity provider. Openings that run at
  the same moment do not see each other, so a burst can pass the limit by the
  number of openings in progress.
- **A tenant that the operator retired.** It stays closed for its person too.

When the limit holds a person back, the service writes the WARN line
`command.provisioning.open_busy` with the limit, at most one in each 10
seconds. The line names no person. Each open tenant has one row `open-tenant`
in its audit record.

## Keep the issuer and the subject the same

The tenant is the `sub` of the person. The grants in SpiceDB name the issuer
and the `sub` together. Plan these before the first sign-up:

- **A new issuer.** A person with the same `sub` from another issuer reaches
  the same tenant, but has none of its grants. Kanidm puts the client ID in
  the issuer, `https://<host>/oauth2/openid/<client ID>`, so a new client ID
  is a new issuer. When it names the same people, state the issuer before as
  the known-as issuer, and each person keeps their grants: see
  [Move the sign-in provider to a new address](operations.md#move-the-sign-in-provider-to-a-new-address).
- **A new identity provider.** It gives other subjects, so each person gets a
  new, empty tenant.
- **A tenant ID that an operator chose.** With `claim: sub`, a person whose
  `sub` equals the ID of a tenant that an operator added for somebody else
  belongs to that tenant. Thus let the operator add only a tenant whose ID is
  the `sub` of its person, never a name such as `acme`.
- **One issuer for one service.** Never let a second issuer sign for the same
  service: its `alice` would be the `alice` of the first.
