# Let several people share one tenant

A pooled service keeps the rows of its customers apart: each row belongs to a
tenant, such as a company, a family or one person. The service keeps a list of
who belongs to which tenant. Several people can share one tenant, and one
person can belong to more than one.

The sign-in says who a person is, and nothing about tenants. The list says
where they may work, and SpiceDB says what they may do there. So each identity
provider works, and it needs no organizations.

Each request names its tenant in the header `Stego-Tenant`. The header only
selects: the service serves the request only when its list says that the person
of the verified token belongs to that tenant. A claim of the token never gives a
tenant.

## What you get with no setting

A service with authorization is pooled when it states no `tenancy`. A
signed-in person can then open a tenant, is its first administrator, and can use
it at once. The schema needs these names, and `stego validate` names each one
that it lacks:

```text
definition service {
	relation operator: user
	relation opener: user | user:*
	relation admin: user
	permission open_tenant = opener
	permission provision = operator
	permission retire = operator
	permission create_note = admin
}
```

`provision` and `retire` are decided on the whole service, where nobody has the
relation `admin`. So nobody adds or retires a tenant for others until you name an
operator, see below.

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
| `admin` | The relation that an administrator gets on the resource of the tenant. It is required. |
| `self_service` | Lets a signed-in person open a tenant. Leave it out when only the operator makes tenants. |
| `self_service.permission` | The permission that decides who may open a tenant. `stego validate` refuses one that is `public`, that another operation checks, or that shares a relation with `provision`, `retire` or `list_tenants` (ST-DECL-INV113). |
| `self_service.per_person` | The most open tenants that one person may have opened, 1 to 10. The default is 1. A tenant that the operator retired does not count. |
| `self_service.per_hour` | The most new tenants of the whole service in one hour, 1 to 10,000. The default is 100. Each new tenant counts, also one that the operator adds, and openings at the same moment cannot pass the limit together. |
| `opener` | The relation of the people who may open a tenant. The migration job gives it to the people that the deployment names. |
| `operator` | The relation of the operators, who add and retire tenants for others. The migration job gives it to the people that the deployment names. |
| `members` | Lets the people of a tenant invite each other. See [Let the members invite each other](#let-the-members-invite-each-other). |

A service for one organization declares `kind: single` with a reason, and has no
tenants. It can have no SpiceDB authorization.

## Say who may open a tenant

Nobody can open a tenant before the deployment says who. Set this in the
ConfigMap, such as `notes-config`, and run the migration job:

```yaml
STEGO_PROVISIONING_OPENERS: everyone
```

- `everyone`: each person that the identity provider signs in for the service.
- A list, such as `[{"subject": "ann"}]`: only these people. For a small app with
  one tenant, name one person here. They open the tenant and invite the others.
- `none`: nobody from now on. The tenants that are open stay open.

See [Let people open their own tenant, or stop it](operations.md#let-people-open-their-own-tenant-or-stop-it).
A service needs no operator for this. An operator is needed only to retire a
tenant, to list the tenants, or to add a tenant for somebody else. See
[Name the operators of a service in its deployment](operations.md#name-the-operators-of-a-service-in-its-deployment).

## The routes

| Route | Who | What it does |
|---|---|---|
| `GET <base path>/stego/my-tenants` | Each signed-in person | Gives the account and the tenants of the caller: `{"account":"…","items":[{"tenant_id":"…"}]}`, at most 100. |
| `GET <base path>/stego/my-account` | Each signed-in person | Gives the account of the caller and its sign-ins. See [below](#let-a-person-change-how-they-sign-in). |
| `POST <base path>/stego/my-account/sign-ins` | Each signed-in person | Adds one more sign-in to the account of the caller. |
| `POST <base path>/stego/my-account/sign-ins/{signInId}/detach` | Each signed-in person | Takes a sign-in off the account of the caller. |
| `POST <base path>/stego/my-tenants` | Who has the permission of `self_service` | Opens a new tenant. The service makes its ID, a random UUID. The caller is its first member and administrator. |
| `POST <base path>/stego/tenants` | The operator | Adds a tenant with an ID of your choice and its first administrators. |
| `POST <base path>/stego/tenants/{tenantId}/admins` | The operator | Sets the administrators of a tenant. |
| `POST <base path>/stego/tenants/{tenantId}/retire` | The operator | Retires a tenant. Nobody belongs to it from then on. |
| `GET <base path>/stego/tenants` | The operator | Lists the tenants, when the schema has the permission `list_tenants`. |

These routes take no `Stego-Tenant`. An administrator of a tenant is not an
operator: they get 404 on the routes of the operator.

### Set the administrators as the operator

Give the full list of the administrators that the tenant must have, 1 to 10
persons:

```bash
curl -X POST https://<host>/api/notes/v1/stego/tenants/$TENANT/admins \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Idempotency-Key: \"$(uuidgen)\"" \
  -d '{"admins":[{"subject":"ann"},{"account":"7d0c1b9e-3f0a-4b57-9d6e-0a8f6f1c2b11"}]}'
```

Name a person by a sign-in, `{"subject": "…"}` with the `sub` of their token, or
by their `account`. A person who never signed in can be named by their sign-in.
When the service trusts more than one issuer, give the `issuer` too.

- **A person in the list who was not a member** gets access when the relay has
  written the grant, as a rule in less than a second.
- **A person in the list who was a member** keeps their access without a
  break.
- **An administrator who is not in the list** loses the admin role. When they have
  no other role, they are taken out: they get 403 on each request, on the replica
  that served the call at once and on the others within 5 seconds. An open gRPC
  stream was checked when it started and can go on until its limit,
  `STEGO_GRPC_STREAM_TIMEOUT` (5 minutes when it is not set). The service does
  not delete their other relations in the tenant, such as the owner of a row that
  they made. Those give nothing without the membership. A person who comes back
  finds them again.

The list must hold at least one person, so a tenant always has an
administrator. When two calls run at the same time, the later one holds as a
whole.

## Call it from your app

1. After sign-in, read `GET <base path>/stego/my-tenants`.
2. With no tenant, let the person open one, or tell them to ask for an invitation.
   With one, use it. With more than one, let the person choose.
3. Send the ID in `Stego-Tenant` with each other request:

```bash
curl https://<host>/api/notes/v1/notes \
  -H "Authorization: Bearer $TOKEN" -H "Stego-Tenant: $TENANT"
```

The service never picks a tenant for a request that names none, also when the
person has only one. Else a write could go to the wrong tenant on the day when
the person joins a second one.

**Put the tenant in the address of your pages**, such as
`https://app.example/t/<tenant ID>/notes`, and send it in the header. Two
browser tabs can then show two tenants, and a link that one person sends to
another opens in the right one. A browser sends no `Stego-Tenant` when a person
opens a link to the API or when a page loads an image from it: fetch such an
answer with the client.

To open a tenant:

```bash
curl -X POST https://<host>/api/notes/v1/stego/my-tenants \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: \"$(uuidgen)\"" \
  -H 'Prefer: wait=10'
```

Send no body, or `{}`: the caller names no tenant and no other person. Make a
new `Idempotency-Key` for each new tenant, and keep it for the retries of that
call: the same key gives the same tenant. With `Prefer: wait=10` the answer
waits until the grant of the person is in SpiceDB, for at most 10 seconds.
Without it, the first command can get 404 for a moment. When the answer has
`Authz-Revocation: pending`, the grant was not there at the end of the wait:
retry a 404 of the first command for some seconds.

| Answer | Meaning |
|---|---|
| 400 `tenant.required` | The request names no tenant, names it twice, or gives a value that is not 1 to 255 visible ASCII characters. A proxy that drops the header gives this answer too. |
| 403 `tenant.not_provisioned` | The person does not belong to an active tenant with this ID. The answer is the same when the tenant does not exist, so it tells nobody which tenants there are. |
| 404 `denied` | An opening: this person may not open a tenant, or it is off. |
| 409 `tenant.limit` | An opening: the person has opened as many tenants as `per_person` lets them. |
| 409 `tenant.retired` | An opening: the tenant that this key opened is retired. |
| 409 `member.limit` | A person of the call belongs to 100 tenants, the most that one person may. |
| 503 `tenant.open_busy` | An opening: the service has `per_hour` new tenants in the last hour. Try again after the seconds in `Retry-After`. |

The generated clients take the tenant for you:

| Client | How it takes the tenant |
|---|---|
| TypeScript SDK | The required input `stegoTenant` of each operation. `listMyTenants`, `openMyTenant` and `acceptTenantInvitation` take none. |
| Go SDK | The required parameter `StegoTenant` of each operation. |
| CLI | `--tenant ID`, or the tenant that `login --tenant ID` kept. With neither it sends nothing. |
| gRPC | The metadata key `stego-tenant`. |

The browser backend forwards the header. **A cache** keeps the answers of two
tenants apart: each answer has `Vary: Stego-Tenant`.

### A caller that is a program

A program with a token of its own is an account like a person. Let it open its
own tenant, or let an administrator or the operator put it in one, and give it
the ID of that tenant as a setting. A worker that the declaration names needs
none of this: the service runs it in each tenant.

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
| `recovery_wait` | How long a [recovery](#give-a-person-their-account-back) waits before it is good, `0s` to `720h`. The default is `0s`, no wait. |
| `open_invitations` | The most open invitations of one tenant, 1 to 1000. The default is 100. |
| `max_members` | The most members of one tenant, 1 to 10,000. The default is 1000. |
| `join.domain.roles` | The roles that a domain of a company may give, of those in `roles`. With none, the default, nobody joins by a domain. |
| `join.domain.admin_claim_wait` | How long a member waits who claims the admin role by a proof of the domain, 0 to 336 hours. The default is 0. |
| `join.directory.roles` | The roles that the directory of a company may give. With none, the default, no tenant connects a directory. |

**The name of a role is its permanent ID.** The rows and the tuples of the people
hold it, so never give it another meaning, and never use a name again. To change
the word that people see, change the `label`. When a release takes a role out of
the list, the people who have it keep it: take it from each person first.
`stego compat` warns.

**An open invitation keeps its roles** when a release changes `given_by` or gives
a role more in the schema. Withdraw the open invitations with that role first.

**Nobody gives more than they have.** `stego validate` proves on the schema that
each person who may give a role has each permission that the role has, also
through the arrows of other types. It refuses the declaration when it finds a
permission that the giver lacks, and names it.

When a relation takes a permission away, as in `editor - suspended`, or when a
person needs a second one, as in `editor & approver`, write the givers outside
it: `admin + manager + (editor - suspended)`. A person whom `suspended` holds
back could otherwise invite a second account of their own, which it does not.
A role with such a permission cannot give itself.

A relation whose grants can have a condition or an end time, as in
`user with expiration`, may not reach a permission that gives a role: a role has
neither, so a person could give for good what they have for a time. Give a
temporary right on the things themselves, not on giving roles.

The service must use the runtime data path. The provider must tell the time of
the sign-in. Dex 2.46.0 gives no sound `auth_time`: do not count on it for this.

### The routes of the members

Each route but the acceptance and the two of `my-account` takes `Stego-Tenant`. Each
`POST` but these three takes an `Idempotency-Key`. No route is of the operator.

| Route | What it does | Recent sign-in |
|---|---|---|
| `POST <base path>/stego/invitations` | `{"roles": ["editor"]}` makes an invitation. The answer has its `secret`, this one time. | yes |
| `GET <base path>/stego/invitations` | Lists the open invitations, with no secret. | no |
| `POST <base path>/stego/invitations/{id}/withdraw` | Ends an open invitation. | no |
| `POST <base path>/stego/invitations/accept` | `{"secret": "stgi_..."}` makes the caller a member, and answers the `tenant_id`. | no |
| `GET <base path>/stego/members` | Lists the members: the `account`, the roles, the time, the invitation, and `"me": true` for the caller. | no |
| `POST <base path>/stego/members/roles` | `{"account": "...", "roles": ["manager"]}` gives a member exactly these roles. | yes |
| `POST <base path>/stego/members/remove` | `{"account": "..."}` takes a member out. | yes |
| `POST <base path>/stego/members/leave` | Takes the caller out. | no |
| `POST <base path>/stego/members/recovery` | `{"account": "..."}` makes a [recovery](#give-a-person-their-account-back) for a member. Only an administrator may. | yes |
| `POST <base path>/stego/members/recovery/withdraw` | `{"account": "..."}` ends the recovery of a member that is not used. Only an administrator may. | no |
| `POST <base path>/stego/my-account/recover` | `{"secret": "stgr_..."}` makes the sign-in of the caller the one sign-in of the account of the recovery. | yes |
| `POST <base path>/stego/my-account/recovery/refuse` | Ends the recovery of the account of the caller that is not used. | yes |

| Answer | Meaning |
|---|---|
| 404 `denied` | The caller may not do this, or the person is no member. The two look the same. |
| 404 `invitation.not_valid` | The secret admits the caller to nothing. The answer does not tell why. |
| 409 `member.last_admin` | The tenant would have no administrator. |
| 409 `member.exists` | The caller is a member already. The invitation stays open for another person. |
| 409 `member.limit`, `invitation.limit` | The tenant or the person has as many as it may. |
| 401 `auth.sign_in_not_recent` | The sign-in of the caller is too old. |
| 429 `rate.caller_limited` | The caller gave more than 10 secrets in a minute. This limit holds in each mode of the rate limits. |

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
   body of the acceptance. `GET <base path>/stego/my-tenants` gives `"account": null`
   for a sign-in that the service does not know yet. Ask such a person first: do
   you have an account already? Then sign in with that one. Else they get a second
   account.
5. **Use the `tenant_id` of the answer** as `Stego-Tenant` from then on.

Who has the link and signs in is let in, one time. So send it to one person, and
look at the list of members: `invitation_id` tells which invitation a person
came with. An invitation never makes an administrator: raise the person after
they joined.

**Show names.** STEGO keeps the account of a person and no name or address. Give your
app an entity for a profile that each person writes at their first sign-in, with
the relationship `owner` from `subject_source: caller` and `pii: true` on its
fields. Show its name beside the account in the list of members.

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
  have another role. With no other role they are removed, and an invitation from
  before then admits them no more. Invite them again, or name them again.

A service that is already live can add `members` later. Each member has the
admin role then, as before.

## Let a whole company in

An invitation admits one person. To admit the people of a company by its domain,
or by its directory with SCIM, declare `join`. See
[Let the people of a company join](company-join.md).

## Accounts

A person is an account: a random UUID that the service makes. Each grant, each
membership and each audit row holds the account, and never the `sub` of a token.
A sign-in, the issuer and the `sub`, points to one account. So a person can keep
their tenants when a later release gives their account a second sign-in, such as
of another provider.

The service makes the account when a person first gets something: when they open
a tenant, accept an invitation, or are named by the operator or the deployment. A
stranger with a good token gets no account, and 403 for each tenant.

## What it does not stop

- **Many sign-ins.** A person who can make many sign-ins at the identity
  provider can open many tenants. `per_hour` bounds how many the whole service
  gets, so one abuser can also use up the hour of the others. Verify the email
  address, or limit sign-ups, at the identity provider. When the limit holds a
  person back, the service writes the WARN line
  `command.provisioning.open_busy` with the limit, at most one in each 10
  seconds. The line names no person.
- **A person who left the company.** The provider can close their sign-in, and an
  administrator can remove them. The one does not do the other.

## Let a person change how they sign in

From rest-crud 3.364.0 (rpc-service and browser-service 1.364.0),
an account can have up to 10 sign-ins, at any of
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
- **Your app ties the second sign-in to the person who started it,** with
  `state`, PKCE and a `nonce` in the same browser session or device. Else
  somebody could send a person a link that adds the person's new sign-in to a
  foreign account.
- **Both sign-ins must be recent:** as recent as `recent_sign_in` of `members`
  demands, or else at most 15 minutes old. The service reads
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
  on until its limit, `STEGO_GRPC_STREAM_TIMEOUT` (5 minutes when it is not set,
  30 minutes at most).
- An account adds at most 20 sign-ins in 24 hours. Taking one off has no limit.
- **To see what happened to an account,** the operator finds the change in
  `stego_sign_in_changes` as the owner role: the row names the account, the
  sign-in that did it and the time.
- **An operator whom the deployment names** by a subject and an issuer must
  change that list too, before they take the old sign-in off. The migration job
  makes a new account for a sign-in in the list that opens none, and gives the
  relation to that account, and writes the line
  `migrate.provisioning.sign_in_taken_off`.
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
| 429 `account.sign_in_changes_limit` | The account added 20 sign-ins in 24 hours. |
| 409 `account.last_sign_in` | No other sign-in of the account works. |

### Add a sign-in in the browser

From rest-crud 3.365.0 (rpc-service and browser-service 1.365.0),
a page of a browser service can let a signed-in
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
   send the whole window to the address in the answer. That address is one of your
   app, and it goes on to the provider. A request of a script or a frame gets 403
   there, so a harmful script in your page never sees the address of the provider:

   ```js
   const answer = await fetch("/auth/attach?provider=public&return_to=/settings",
     { method: "POST", headers: { "X-CSRF-Token": session.csrf_token } });
   const body = await answer.json();
   if (answer.ok) location.assign(body.continue_url);
   else if (body.error === "sign_in_not_recent") location.assign(body.login_url + "&return_to=/settings");
   ```

   With the TypeScript client, `await client.addSignIn("public")` does this step.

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
- **A service worker of your app must leave `/auth/` alone:** in its `fetch`
  handler, return with no `respondWith` for each address under `/auth/`. A request
  that the worker sends itself is no navigation of the window, so
  `/auth/attach/start` answers it with 403 and nobody can add a sign-in.
- A provider that is away gives 503, and stops nobody else. The browser service
  writes the line `browser.sign_in_provider.away`. It asks that provider again
  after 1 second, and then after a wait that grows to 30 seconds.
- The sign-in goes to the API of `api_prefix`. When another API has the accounts,
  name it in `service.yaml`: `accounts_api: <a name of apis>`.

### Give a person their account back

A person who can no longer sign in, because the company left a provider or they
lost it, asks an administrator of their tenant. The person keeps the account, the
roles and the work.

1. **The administrator makes a recovery** for the `account` from the list of
   members:

   ```sh
   curl -X POST https://<host>/api/notes/v1/stego/members/recovery \
     -H "Authorization: Bearer $TOKEN" -H "Stego-Tenant: $TENANT" \
     -H 'Idempotency-Key: "'$(uuidgen)'"' -H 'Content-Type: application/json' \
     -d '{"account": "'$ACCOUNT'"}'
   ```

   The answer has the `secret` this one time. Put it after `#` in a link of your
   app, as for an invitation. STEGO sends no mail.
2. **The administrator gives the link to that person alone,** by a way where they
   know who it is, such as in person or by a call to a known number. **Who has the
   secret becomes this person in the tenant.**
3. **The person signs in with the new sign-in,** and your app posts the secret to
   `POST <base path>/stego/my-account/recover`. The answer has the `account` and
   the `tenant_id`.

Rules:

- The secret is good for 24 hours and for one sign-in. With `recovery_wait: 72h`
  these 24 hours start after 72 hours, at `ready_at`, so the person has time to
  refuse. Without it the secret is good at once. A wait that you set later does not
  change a recovery that was made before: that one stays good for its 24 hours. So
  withdraw the open ones, when that matters.
- **The person can refuse it.** `GET <base path>/stego/my-account` shows an
  `open_recovery` to a person who still has a sign-in of the account. Show it in
  your app, and offer `POST <base path>/stego/my-account/recovery/refuse`. Somebody
  who stole that sign-in can refuse too; the audit log shows `refuse-recovery`.
  Then remove the member and invite the person again.
- **STEGO sends no message about a recovery.** An administrator can also make another
  one after each refusal. So a wait protects only a person who hears of it: let your
  app show the `open_recovery` at each visit, and send a message when your app makes
  a recovery.
- To take a wrong link back, withdraw it. A new recovery for the same person ends the
  one before too.
- **Each older sign-in of the account ends when the secret is used.** So nobody can
  be in the account beside the person. A person who finds their own sign-in closed
  sees why in `GET <base path>/stego/my-account`: `recovery` has the time of it,
  also after that sign-in opened a new account. Show that in your app. A person with more than one provider adds the others again.
- **Only for a person who is in this tenant alone.** With the secret, an
  administrator could open what that person sees in another company. Such a person,
  also a guest of one row there, and one who holds a permission of the whole service, gets 409
  `account.not_recoverable`.
- A member whom the domain or the directory of the company brought in gets 409
  `member.company_sign_in`: the company gives that sign-in back at its provider.
- The recovery ends when the person leaves the tenant, and when the one who made
  it loses the admin role.
- The audit log of the tenant shows who made it (`recover-member`), a
  withdrawal (`withdraw-recovery`), and each use of it (`recover-account`), also a
  refused one, with the ID of the sign-in and its provider.

| Answer | Meaning |
|---|---|
| 404 `recovery.not_valid` | The secret gives back no account. The answer does not tell why. |
| 409 `recovery.waits` | The secret is good from `ready_at` on. |
| 409 `account.not_recoverable` | The person is in another tenant too, also as a guest, or holds a permission of the whole service. |
| 409 `account.sign_in_taken` | The new sign-in opens another account that is in use. Accounts are never merged. |
| 409 `member.company_sign_in` | The domain or the directory of the company brought the person in. |
| 429 `rate.caller_limited` | The caller gave more than 10 secrets in a minute. |

## What the service keeps

Five tables, `stego_accounts`, `stego_sign_ins`, `stego_sign_in_changes`,
`stego_members` and `stego_openings`, hold the accounts, their sign-ins and the
changes of these, who belongs to which tenant and who opened it. They hold no name
and no email address. With `members`, five
more tables, `stego_member_roles`, `stego_invitations`, `stego_joins`,
`stego_join_blocks` and `stego_recoveries`, hold the roles of each member, the
invitations, how each person came in, who was removed and the recoveries. An invitation has the digest of its secret,
its roles, its times, and the accounts of who made it and who accepted it. The
runtime role cannot read these tables: it calls functions that each answer for
one person or one tenant. A service does not start on a database without them, and
says so: run the migration job first. With `join` there are more tables: see
[what the service keeps of a company](company-join.md#what-the-service-keeps).

Each change of a sign-in writes one row of `stego_sign_in_changes` in the same
step, and the log line `account.sign_in.changed`. Both hold IDs only. A person has
no tenant of their own, so this is in no audit record of a tenant.

Each change writes one audit row in the record of that tenant,
`provision-tenant`, `open-tenant`, `set-admins` or `retire-tenant`, with the
count and no person. The changes of the members themselves, such as
`invite-member`, `accept-invitation` and `remove-member`, have the account of the
person and the roles before and after. An operator has no tenant, so a list of the
tenants, and a call that is refused, write a log line in place of an audit row. The
line has the account of the caller, the action and the outcome.

A copy of an answer about a person stays in a replica for at most 5 seconds.
SpiceDB decides each request also in that time, and the relations of a person
who is taken out end as soon as the relay has deleted them.

## Move a service from the tenant claim

A service of an earlier release took the tenant from a claim of the token. Take
`claim` out of the declaration, and release. The rows and the tenants stay, and
nobody belongs to a tenant yet. Then:

1. Name an operator in the deployment, and run the migration job.
2. As the operator, set the administrators of each tenant with the route above.
3. Send `Stego-Tenant` from each client.

The old grants in SpiceDB name a person by the issuer and the `sub`. No request
uses them any more. Give the grants on single rows, such as an owner, again with
your own commands.
