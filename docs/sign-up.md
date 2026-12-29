# Let people open their own tenant

A pooled service serves only the tenants of its tenant list. A signed-in person
can open a new one (ST-SUP-RC27-OC19), and becomes its first member and its
administrator. So sign-up needs no operator, and no program of yours holds a
grant to provision tenants. A declaration that states no tenant provisioning has
this already.

For more people in one tenant, such as a company, see
[Let several people share one tenant](tenant-members.md).

## Declare it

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
    opener: opener
```

| Setting | Meaning |
|---|---|
| `admin` | The relation that the person gets in the new tenant. It is required. |
| `self_service.permission` | The permission that decides who may open a tenant. |
| `self_service.per_hour` | The most new tenants of the whole service in one hour, 1 to 10,000. The default is 100. |
| `self_service.per_person` | The most open tenants that one person may have opened, 1 to 10. The default is 1. |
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

After sign-in, read the tenants of the person with
`GET <base path>/stego/my-tenants`. Make this call when the list is empty:

```bash
curl -X POST https://<host>/api/notes/v1/stego/my-tenants \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: \"$(uuidgen)\"" \
  -H 'Prefer: wait=10'
```

The request names no tenant and no person. The service makes the ID of the
tenant, a random UUID, and the caller becomes its administrator. Send no body,
or `{}`. Send the ID in the header `Stego-Tenant` with each other request.

Make a new `Idempotency-Key` for each sign-up, and keep it for the retries of
that call: a second call with the same key gives the same tenant.

| Answer | Meaning | What the app does |
|---|---|---|
| 201 with `tenant_id` | The tenant is open. | Send the other requests with this ID. |
| 409 `tenant.limit` | The person has opened as many tenants as `per_person` lets them, such as from another browser tab. | Read `my-tenants` again. |
| 409 `member.limit` | The person belongs to 100 tenants. | Let the person choose one of them. |
| 409 `tenant.retired` | An operator retired the tenant of this key. It never opens again. | Show that this tenant is closed. |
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

- **Many sign-ins.** A person who can make many users at the identity provider
  can open many tenants. `per_hour` bounds how many the whole service gets, so
  one abuser can also use up the hour of the others. Verify the email address,
  or limit sign-ups, at the identity provider.
- **A new tenant after a retired one.** A tenant that the operator retired does
  not count for `per_person`, so its person can open another one.

When the limit holds a person back, the service writes the WARN line
`command.provisioning.open_busy` with the limit, at most one in each 10
seconds. The line names no person. Each open tenant has one row `open-tenant`
in its audit record.

## Keep the issuer and the subject the same

The account of a person belongs to one sign-in: the issuer and the `sub` of the
token. No route of the service gives an account a second sign-in yet. Plan these
before the first sign-up:

- **A new issuer.** A person with the same `sub` from another issuer is another
  account, with no tenant and no grant. Kanidm puts the client ID in the issuer,
  `https://<host>/oauth2/openid/<client ID>`, so a new client ID is a new
  issuer.
- **A new identity provider.** It gives other subjects, so each person gets a
  new account. The operator can make that account an administrator of the tenant
  (see [Add or remove a person](tenant-members.md#add-or-remove-a-person)).
