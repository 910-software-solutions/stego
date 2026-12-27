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

## Choose who manages the people of a tenant

- **The operator does.** Each member is then an administrator: the service gives
  each member the `admin` relation of the tenant, and there is no other role.
  Only the operator adds or removes a person. This is what you get with no
  setting `members`.
- **The people of the tenant do.** Declare `members`. An administrator then
  invites people, gives them roles of your own choice and removes them. See
  [Let the members invite each other](#let-the-members-invite-each-other).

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

## Let the members invite each other

Declare the roles of a tenant in the schema and in the service. This example has
an administrator, a manager who invites editors, and editors:

```zed
definition service {
	relation opener: user | user:*
	relation operator: user
	relation admin: user
	relation manager: user
	relation editor: user
	permission provision = operator
	permission retire = operator
	permission open_tenant = opener
	permission manage_admins = admin
	permission manage_members = admin + manager
	permission see_members = admin + manager + editor
	permission create_note = admin + manager + editor
}
```

```yaml
tenancy:
  source: membership
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
  members:
    permission: manage_members
    view: see_members
    admin_given_by: manage_admins
    roles:
      manager: {given_by: manage_admins, label: Manager}
      editor: {label: Can write}
```

| Setting | Meaning |
|---|---|
| `permission` | The permission of a person who manages people: who sees the open invitations, and who gives a role that names no `given_by`. |
| `view` | The permission of a person who sees the list of members. The default is `permission`. |
| `admin_given_by` | The permission of a person who gives the admin role to a member and takes it. Only the admin relation may reach it. |
| `roles` | 1 to 32 roles. The name is a relation of the resource type of the provisioning that admits the persons and nothing else. |
| `roles.<name>.given_by` | The permission of a person who gives this role and takes it. The default is `permission`. |
| `roles.<name>.label` | A name for people, which the answers give beside the role. |
| `recent_sign_in.within` | The most time since the sign-in of a person who invites, changes roles or removes, 1 minute to 24 hours. The default is 15 minutes. |
| `recent_sign_in.proof` | `auth_time`, the default, or `issued_at` with a `reason`. See [Let the provider tell when a person signed in](operations.md#let-the-provider-tell-when-a-person-signed-in). |
| `invitation_life` | The life of an invitation, 1 hour to 168 hours. The default is 168 hours, 7 days. |
| `open_invitations` | The most open invitations of one tenant, 1 to 1000. The default is 100. |
| `max_members` | The most members of one tenant, 1 to 10,000. The default is 1000. |
| `join.domain.roles` | The roles that a domain of a company may give, of those in `roles`. With none, the default, nobody joins by a domain. See [Let the people of a company join by its domain](#let-the-people-of-a-company-join-by-its-domain). |

**The name of a role is its permanent ID.** The rows and the tuples of the people
hold it, so never give it another meaning, and never use a name again. To change
the word that people see, change the `label`. When a release takes a role out of
the list, the people who have it keep it: take it from each person first.
`stego compat` warns.

**Nobody gives more than they have.** `stego validate` proves on the schema that
each person who may give a role has each permission that the role has, also
through the arrows of other types. It refuses the declaration when it finds a
permission that the giver lacks, and names it.

The service must use the runtime data path. The provider must tell the time of
the sign-in. Dex 2.46.0 gives no sound `auth_time`: do not count on it for this.

### The routes of the members

Each route but the acceptance takes `Stego-Tenant`. Each `POST` but the
acceptance takes an `Idempotency-Key`. No route is of the operator.

| Route | What it does | Recent sign-in |
|---|---|---|
| `POST <base path>/stego/invitations` | `{"roles": ["editor"]}` makes an invitation. The answer has its `secret`, this one time. | yes |
| `GET <base path>/stego/invitations` | Lists the open invitations, with no secret. | no |
| `POST <base path>/stego/invitations/{id}/withdraw` | Ends an open invitation. | no |
| `POST <base path>/stego/invitations/accept` | `{"secret": "stgi_..."}` makes the caller a member, and answers the `tenant_id`. | no |
| `GET <base path>/stego/members` | Lists the members: the ID, the roles, the time, the invitation, and `"me": true` for the caller. | no |
| `POST <base path>/stego/members/roles` | `{"person": "...", "roles": ["manager"]}` gives a member exactly these roles. | yes |
| `POST <base path>/stego/members/remove` | `{"person": "..."}` takes a member out. | yes |
| `POST <base path>/stego/members/leave` | Takes the caller out. | no |

| Answer | Meaning |
|---|---|
| 404 `denied` | The caller may not do this, or the person is no member. The two look the same. |
| 404 `invitation.not_valid` | The secret admits the caller to nothing. The answer does not tell why. |
| 409 `member.last_admin` | The tenant would have no administrator. |
| 409 `member.exists` | The caller is a member already. The invitation stays open for another person. |
| 409 `member.limit`, `invitation.limit` | The tenant or the person has as many as it may. |
| 401 `auth.sign_in_not_recent` | The sign-in of the caller is too old. |

### Build an invitation in your app

1. **Make the invitation** and keep nothing of the secret. The service stores only
   a digest, and a request that you send again with the same key gives
   `secret_shown: false`. Then withdraw that invitation and make a new one.
2. **Make a link of your own app with the secret after `#`**, such as
   `https://app.example/join#stgi_...`. A browser does not send the part after `#`
   to a server, so it is in no log. Never put the secret in a path or a query.
3. **Send the link yourself**, such as by email, or show it to be copied. STEGO
   sends no email and never asks for an address.
4. **On that page, let the person sign in.** The sign-in leaves the page: keep the
   secret in `sessionStorage` before it, and delete it after. Then send it in the
   body of the acceptance.
5. **Use the `tenant_id` of the answer** as `Stego-Tenant` from then on.

Who has the link and signs in is let in, one time. So send it to one person, and
look at the list of members: `invitation_id` tells which invitation a person
came with. An invitation never makes an administrator: raise the person after
they joined.

**Show names.** STEGO keeps the ID of a person and no name or address. Give your
app an entity for a profile that each person writes at their first sign-in, with
the relationship `owner` from `subject_source: caller` and `pii: true` on its
fields. Show its name beside the ID in the list of members.

### The recent sign-in

Three routes ask for a sign-in from the last 15 minutes. Else a person who finds
an open browser could let themselves in for good. A service behind the browser
backend answers 401 with `error: sign_in_not_recent` and a `login_url`:

1. Tell the person that they must sign in again, and keep what they typed.
2. With the TypeScript client, call `client.login(error.loginUrl)`. The person
   comes back to the same page. Without it, see
   [the browser backend](../registry/components/browser-backend/README.md).
3. **Send the request again only for the same person.** Compare `user.sub` of the
   session with the one of before. Another person can sign in at that link.
4. When the service refuses again, show it. Do not sign in again by itself.

### What ends, and what comes back

- **A removal ends the access** on the replica that served it at once, and on
  each other one within 5 seconds. The roles in SpiceDB end when the relay has
  deleted them, as a rule in less than a second.
- **The open invitations of a person end** when that person leaves, is taken out or
  loses a role.
- **Direct grants stay.** A person can be the owner of a row or its viewer. These
  tuples give nothing to a person who is no member, and the removal does not
  delete them, because a row whose only owner is deleted could be read by nobody.
  **When the person joins again, they have them again.** To prevent that, hand the
  rows over with your own commands, before or after the removal.
- **To invite a person again** is a decision of who invites. Tell them in your app
  that the person gets back what they had on single rows.
- **The last administrator cannot leave**, or give the role up. Raise another
  member first.
- **A leaving that you send again** gets 403 `tenant.not_provisioned`, because the
  person is out already.
- **The operator still sets the administrators** with the route above. A person who
  is no longer in that list loses the admin role, and stays a member when they
  have another role.

A service that is already live can add `members` later. Each member has the
admin role then, as before.

## Let the people of a company join by its domain

An invitation admits one person. A company of 200 people wants to say one time:
who signs in as one of us may come in. Declare which roles that may give:

```yaml
tenancy:
  members:
    # permission, admin_given_by and roles as above
    join:
      domain: {roles: [editor]}
```

And say in the deployment what proves the company of a sign-in. You know your
sign-in provider, and the administrator of a tenant does not, so a tenant
cannot change this:

| `STEGO_AUTHN_COMPANY_DOMAIN` | Take it when |
|---|---|
| `claim=hd` | The provider itself states the domain of the company in a claim. Google Workspace does so in `hd`. |
| `email=email,verified=email_verified` | The provider checks each address before it says that it is verified. The claim after `verified=` must be `true` in the same token. |
| `only=example.com` | The provider signs in the people of one company and nobody else, guests too. |

With no value nobody joins by a domain. **Never name a claim that a user, or the
administrator of any other company, can write.** Microsoft says of its claim
`email` that it is not proved: with a sign-in for many Entra directories, `email`
alone lets a stranger in. Take it only with a claim that proves the address, or
let the company connect its directory. A broker, such as Keycloak or Dex, is as
good as the weakest provider behind it.

The claims must be in the token that your API gets. When they are not, the list
of the tenants to join is empty.

### What the administrator does

1. `POST <base path>/stego/domains` with `{"domain": "example.com", "role":
   "editor", "title": "Example, Charlotte"}`. The answer gives a TXT record, such
   as `_docs-challenge.example.com` with `token=... expiry=never`.
2. They set the record where the company keeps its DNS. It is no secret, and
   **it must stay there**.
3. `POST <base path>/stego/domains/{id}/check` looks it up now. The answer says
   `"state": "proved"`, or in `sight` what the check saw: `missing`, or `unknown`
   when DNS gave no answer.

The person does this: after sign-in, your app reads `GET <base
path>/stego/joinable-tenants`, shows the `title` of each tenant, and calls `POST
<base path>/stego/join` with the `tenant_id` that the person picks. Nobody is
made a member by a sign-in or by a read.

| Route | Who | Recent sign-in |
|---|---|---|
| `GET <base path>/stego/domains` | An administrator | no |
| `POST <base path>/stego/domains` | An administrator | yes |
| `POST <base path>/stego/domains/{id}/check` | An administrator | no |
| `POST <base path>/stego/domains/{id}/set` | An administrator: another `role` or `title`, for who joins from then on | yes |
| `POST <base path>/stego/domains/{id}/end` | An administrator. The members who came by it stay | no |
| `GET <base path>/stego/joinable-tenants` | Each signed-in person, with no `Stego-Tenant` | no |
| `POST <base path>/stego/join` | The same | no |

| Answer | Meaning |
|---|---|
| 404 `join.not_open` | The tenant does not admit the caller. The answer does not tell why. |
| 409 `domain.exists` | The tenant has this domain already. |
| 409 `domain.limit` | The tenant has 20 domains, or the domain is proved for 10 tenants. |
| 409 `member.limit` | The tenant or the person has as many members or tenants as it may. |

### What you can count on

- **The domain finds no account.** It says that a new person may come in, and
  never who they are. STEGO does not store the address.
- **It never gives the admin role.** An administrator raises a person by hand.
- **`example.com` does not cover `eu.example.com`.** Add each one. A public
  suffix, such as `co.uk` or `github.io`, is refused.
- **The record is looked up again,** twice a day by the controller, and at a join
  when the last sight is older than one hour. When DNS says that it is gone,
  nobody joins until it is back. When DNS gives no answer, the last sight is good
  for 24 hours, or `STEGO_JOIN_DOMAIN_SIGHT`. After 7 days with no sight, or
  `STEGO_JOIN_DOMAIN_LAPSE`, the domain ends, and its token is dead for good. A later owner of the domain must add it again in
  their own tenant.
- **Members stay** when a domain ends. Remove whom you do not want.
- **A person whom an administrator removed cannot join again** by the domain, and
  no older invitation admits them. A new invitation does.
- **A domain that is sold directly to somebody else** can keep its old record. End
  it in each tenant before you give a domain away.

The service asks the DNS of its host. Use a resolver that checks DNSSEC.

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

## What the service keeps

Two new tables, `stego_members` and `stego_openings`, hold the ID of a person,
which is the issuer and the subject of their token, with the ID of a tenant.
They hold no name and no email address. With `members`, two more tables,
`stego_member_roles` and `stego_invitations`, hold the roles of each member and
the invitations: the digest of the secret, the roles, the times, and the IDs of
who made it and who accepted it. With `join.domain`, `stego_domains` holds each
domain with its record, `stego_joins` which domain a member came by, and
`stego_join_blocks` whom an administrator removed. The last two hold a digest of
the sign-in, and none holds an address. The runtime role cannot read them: it
calls functions that each answer for one person. A service does not start on a
database without them, and says so: run the migration job first.

Each change of the members writes one audit row in the record of that tenant,
`provision-tenant`, `open-tenant`, `set-admins` or `retire-tenant`, with the
count and no person. The changes of the members themselves, such as
`invite-member`, `accept-invitation` and `remove-member`, have the ID of the
person and the roles before and after. An operator has no tenant, so a list of the tenants, and
a call that is refused, write a log line in place of an audit row. The line has
the principal, the action and the outcome.

A copy of an answer about a person stays in a replica for at most 5 seconds.
SpiceDB decides each request also in that time, and the `admin` relation of a
person who is taken out ends as soon as the relay has deleted it.
