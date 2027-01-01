# Let the people of a company join

An [invitation](tenant-members.md#let-the-members-invite-each-other) admits one
person. A company of 200 people wants to say one time: our people may come in.
There are two ways, and a service can have both:

| | By the domain | By the directory |
|---|---|---|
| Who comes in | Each person whose sign-in proves the domain of the company | Each person whom the directory of the company sends |
| With which role | The one role of the domain | The default role and the roles of their groups |
| When a person leaves the company | An administrator removes them | The directory takes them out, at once |
| What the company does | It sets one DNS record | It sets up SCIM 2.0 in Microsoft Entra, Okta or another directory |

Each tenant switches a way on for itself. **Nobody is ever found by an email
address.** A person comes in with a sign-in that the service verified, and gets
the account of that sign-in.

## Declare it

```yaml
tenancy:
  members:
    # permission, admin_given_by and roles as in tenant-members.md
    join:
      domain: {roles: [editor]}
      directory: {roles: [editor, manager]}
```

The roles are those that a way may give, of those in `members.roles`. The admin
role is not one of them: an administrator raises each person by hand. Without
`join`, the service has none of the routes and tables below.

## Say what proves a company

You know your sign-in provider, and the administrator of a tenant does not. So
only the deployment can say what proves the company of a sign-in:

| `STEGO_AUTHN_COMPANY_DOMAIN` | Take it when |
|---|---|
| `claim=hd` | The provider itself states the domain of the company in a claim. Google Workspace does so in `hd`. |
| `email=email,verified=email_verified` | The provider checks each address before it says that it is verified. The claim after `verified=` must be `true` in the same token. |
| `only=example.com` | The provider signs in the people of one company and nobody else, guests too. |

With no value nobody joins by a domain. **Never name a claim that a user, or the
administrator of another company, can write.** Microsoft says of its claim `email`
that it is not proved: with a sign-in for many Entra directories, `email` alone
lets a stranger in. A broker, such as Keycloak or Dex, is as good as the weakest
provider behind it.

`STEGO_AUTHN_COMPANY` names the claim that tells the companies of one provider
apart, such as `tid` for Entra or `hd` for Google. **Set it when your provider signs
in the people of more than one company**, or the directory of one company could let
in a person of another.

A service with [a list of providers](operations.md) says both in the entry of each
provider, as `company_domain` and `company`.

The claims must be in the token that your API gets. When they are not, the list of
the tenants to join is empty.

## What a person sees

After sign-in, your app reads `GET <base path>/stego/joinable-tenants`, shows the
`title` of each tenant, and calls `POST <base path>/stego/join` with the
`tenant_id` that the person picks. Both take no `Stego-Tenant`. Nobody is made a
member by a sign-in or by a read.

| Answer | Meaning |
|---|---|
| 404 `join.not_open` | The tenant does not admit the caller. The answer does not tell why. |
| 409 `member.limit` | The tenant or the person has as many members or tenants as it may. |
| 403 `tenant.company_sign_in` | On each route of a tenant: the person came by their company, and this sign-in is not the one of the company. |

Each route below takes `Stego-Tenant`, and each `POST` an `Idempotency-Key`. The
OpenAPI document and the clients have all of them.

## By the domain

1. `POST <base path>/stego/domains` with `{"domain": "example.com", "role":
   "editor", "title": "Example, Charlotte"}`. The answer gives a TXT record, such as
   `_docs-challenge.example.com` with `token=... expiry=never`.
2. The administrator sets the record where the company keeps its DNS. It is no
   secret, and **it must stay there**.
3. `POST <base path>/stego/domains/{id}/check` looks it up now. The answer says
   `"state": "proved"`, or in `sight` what the check saw: `missing`, or `unknown`
   when DNS gave no answer.

| Route | Who | Recent sign-in |
|---|---|---|
| `GET <base path>/stego/domains` | An administrator | no |
| `POST <base path>/stego/domains` | An administrator | yes |
| `POST <base path>/stego/domains/{id}/check` | An administrator | no |
| `POST <base path>/stego/domains/{id}/set` | An administrator: another `role` or `title`, for who joins from then on | yes |
| `POST <base path>/stego/domains/{id}/end` | An administrator. The members who came by it stay | no |

- **`example.com` does not cover `eu.example.com`.** Add each one. A public suffix,
  such as `co.uk` or `github.io`, is refused.
- **The record is looked up again,** twice a day by the controller, and at a join
  when the last sight is older than one hour. When DNS says that it is gone, nobody
  joins until it is back. When DNS gives no answer, the last sight is good for 24
  hours, or `STEGO_JOIN_DOMAIN_SIGHT`. After 7 days with no sight, or
  `STEGO_JOIN_DOMAIN_LAPSE`, the domain ends, and its token is dead for good. A
  later owner of the domain must add it again in their own tenant.
- **Members stay** when a domain ends. Remove whom you do not want.
- **A person whom an administrator removed cannot join again** by the domain, and no
  older invitation admits them. A new invitation does.
- **A domain that is sold directly to somebody else** can keep its old record. End
  it in each tenant before you give a domain away.

The service asks the DNS of its host. Use a resolver that checks DNSSEC.

## By the directory

The address is `<base path>/stego/scim/v2`, one for all companies. It takes SCIM 2.0
(RFC 7643 and RFC 7644) and only the secret of a connection, never the token of a
person. Your ingress must pass it on with `GET`, `POST`, `PUT`, `PATCH` and
`DELETE`. Set `STEGO_PUBLIC_URL`, so that the answers give its whole URL.

1. The administrator signs in **with the company's own sign-in** and calls `POST
   <base path>/stego/directory` with `{"default_role": "editor"}`. The service takes
   the provider and the company from that sign-in, so nobody types them. The answer
   gives the `address`.
2. `POST <base path>/stego/directory/secrets` gives a `secret`, one time. It lets its
   holder change who is in this tenant, so treat it as a password.
3. They enter the address and the secret at their directory, as below.
4. `GET <base path>/stego/directory/groups` lists the groups that came. `POST <base
   path>/stego/directory/groups/roles` with `{"group_id": "...", "roles":
   ["manager"]}` says what a group gives.

**The directory must send, as `externalId`, the same ID that the token holds as its
subject.** That is how the service knows that the person who signs in is the one of
the record. `GET <base path>/stego/directory` counts who is `waiting`, and
`matched_at` gives the first time that a person came in. When people sign in and
nobody comes in, this mapping is wrong.

### Microsoft Entra ID

1. In the service, take the claim `oid` as the subject from the first day:
   `subject_claim: oid`. The `sub` of Entra is another value for each app. **A later
   change makes each person a new one.**
2. In the Entra admin center, open the enterprise application of your app, and
   **Provisioning**. Pick the mode **Automatic**.
3. As **Tenant URL**, give the `address`. As
   **Secret token**, give the `secret`. Press **Test Connection**.
4. Under **Mappings**, open the users. Set the source of `externalId` to `objectId`.
   The default, `mailNickname`, does not work.
5. Assign the people and the groups, and start the provisioning. Entra sends the
   changes about each 40 minutes.

### Okta

1. In the Okta admin console, open your app. Under **General**, switch on **SCIM**
   provisioning.
2. Under **Provisioning**, then **Integration**, give the `address` as the base URL,
   `userName` as the unique identifier, and the authentication **HTTP Header** with
   the `secret`.
3. Switch on: create users, update user attributes, deactivate users.
4. Set the attribute `externalId` to `user.id`. The `sub` of an ID token of Okta is
   the same ID. In an access token of a custom authorization server `sub` can be the
   login name: take `subject_claim: uid` there.
5. Assign the people, and under **Push Groups** the groups.

Okta never deletes a person. It disables them, which takes them out too.

### Another directory

Any client of SCIM 2.0 works. One that wants OAuth 2.0 takes the client credentials
grant at the `token_address`, with the `client_id` and the `secret` of the answer.
Its token is good for one hour.

### What you can count on

- **A record makes no member.** The person comes in when they sign in and join. A
  member who was there before is taken over by their record: when the directory
  disables them, they go.
- **Disable and delete work the same.** The person loses each role, also one that was
  given by hand, and each open invitation. They are out at once on the replica that
  got the call, and within 5 seconds on each other one. What they made stays.
- **They do not come back** by the domain or an older invitation. When the directory
  enables them again, they are back at their next join, with the roles of the
  directory.
- **An administrator can remove a person faster than the directory.** The removal
  holds against the directory until an administrator invites the person again.
- **A group gives the admin role only when an administrator switches that on:** `POST
  <base path>/stego/directory/set` with `{"gives_admin": true}`. Then who runs the
  directory of the company decides who runs the tenant.
- **`{"domain_too": false}`** makes the directory the only way in: nobody joins by the
  domain any more.
- **To change a secret with no gap,** make a second one, enter it at the directory,
  and end the first with `POST <base path>/stego/directory/secrets/{id}/end`. A secret
  never runs out by itself, because the directory would then stop to take people out,
  and nobody would see it. `used_at` shows when it last worked.
- **To disconnect,** `POST <base path>/stego/directory/end` with `{"members": "keep"}`
  or `{"members": "remove"}`. Each name and secret goes.

| Answer | Meaning |
|---|---|
| 404 `directory.not_found` | The tenant has no directory, or not this secret or group. |
| 409 `directory.exists` | The tenant has a directory. End it first. |
| 409 `directory.sign_in` | The sign-in of the administrator is of no company, such as a private account at a provider of many companies. |
| 409 `directory.limit` | The connection has two secrets, or an end with `remove` would take out more than 1000 members. |
| 409 `directory.admin_role` | A group gives the admin role only with `gives_admin`. |
| 409 `member.last_admin` | The change would leave no administrator. |

## Which sign-in opens the tenant

**A person who came by their company opens the tenant only with the sign-in of the
company.** Else a person who linked a private sign-in to their account would keep a
door that the company cannot close. `my-tenants` lists such a tenant with `"open":
false` when the person used another sign-in. Members who came by an invitation, or
whom the operator named, open it with each sign-in of their account.

An administrator changes that with `POST <base path>/stego/company-sign-in` and
`{"any_sign_in": true}`. The way back to `false` needs the sign-in of the company, so
nobody locks themselves out by it.

## When nobody can get in

**The sign-in of the company is broken.** An administrator signs in with another
sign-in of their account, and proves the domain of the company by DNS:

1. `POST <base path>/stego/company-proof` with `{"tenant_id": "...", "domain":
   "example.com"}`, with no `Stego-Tenant`. The answer gives a TXT record.
2. They set it, and call `POST <base path>/stego/company-proof/{id}/check`. That
   sign-in then opens the tenant for 24 hours.

**The last administrator is gone.** A directory takes out also the last one, because
a person who left the company must not stay. So:

- **Name one or two backup persons** with `POST <base path>/stego/members/backups` and
  `{"accounts": ["..."]}`. They get no right by it. When the last administrator goes,
  the first of them who is a member becomes the administrator in the same moment.
- **Show the warnings.** `GET <base path>/stego/members/backups` tells
  `one_administrator`, `no_backup` and `no_administrator`. Show them to the
  administrators before it is too late.
- **With no backup person,** a member who was there before the loss proves the domain
  with the two calls above, and becomes the administrator. It needs a domain that the
  tenant proved before. `admin_claim_wait` in the declaration makes that wait, for
  instance `72h`: each member sees the claim in the meantime and can refuse it with
  `POST <base path>/stego/members/claims/{id}/refuse`. The default is no wait, so who
  controls the DNS of the company for an hour, and is a member, can take the role. A
  backup person closes this way while they are there.
- **Only the company itself can do that.** The member must be active in the directory
  that the tenant connected, and the domain must be the one that their own sign-in
  proves. When your provider proves no domain, as Entra does, it works only while the
  tenant has exactly one proved domain. A partner whose domain you proved too, to let
  its people in, never gets the role.
- **In each other case** the operator
  [names an administrator](tenant-members.md#set-the-administrators-as-the-operator).

### Tell the people

Nobody should become an administrator in silence. Show the members the `notices` of
`GET <base path>/stego/members/backups` and of `GET <base path>/stego/company-sign-in`.
They hold for 30 days who took the role, or used another sign-in, and when. An open
claim is in `claims`, with the warning `admin_claim`.

A service with the mixin `kafka-events` sends an event too, such as
`todo.tenant.admin_claimed` with
`{"entity":"Tenant","action":"admin_claimed","id":"<tenant ID>","account":"..."}`. Send
your mail from there: STEGO sends none.

| Action | What happened |
|---|---|
| `one_administrator_left`, `no_administrator_left` | A change left one administrator, or none. A change by the operator sends no event. |
| `backup_became_admin` | A backup person took over from the last administrator. |
| `admin_claim_asked`, `admin_claimed` | A member claims the admin role by the DNS of the company, or got it. |
| `sign_in_proved` | Another sign-in of an administrator opens the tenant for 24 hours. |

## What the service keeps

The runtime role cannot read any of these tables: it calls functions that each
answer for one tenant or one person.

- **Of a domain:** `stego_domains`, with its record and times. No table holds the
  address of a person who joined.
- **Of a directory:** `stego_directory_users` holds the user name, the ID, the name and
  the addresses of the emails that the directory sent, because the directory reads them
  back. Everything else that it sends, such as a phone number, is dropped. The
  application cannot read this table, only an administrator sees the user name and the
  name in the list, and no log holds them. A delete by the directory, the end of the
  connection, the retirement of the tenant and `ForgetPerson` delete the row.
- **Of a claim or another sign-in:** the account, the domain and the time, for 30 days.
- **Of a person who was taken out:** a digest of the sign-in, so that they stay out.
  It holds no name.
- **Of a secret:** its digest.

**When a person asks you to erase their data,** call `ForgetPerson` in the command that
erases them, in each tenant that they were in:

```go
err := h.ForgetPerson(ctx, person) // an authz.Subject, such as {Type: "user", ID: "<account>"}
```

It deletes what the directory sent of them, also when they never signed in, and does what
[`ForgetViewer`](activity.md#when-a-person-is-erased) does. Take them out of the tenant
first: for a member it gives `tenant.ErrStillMember` and changes nothing. The company takes
them out of the app in its directory too, or the directory sends them again.

A connection may send 25 requests in a second and 100 at one time to each replica. Above
that it gets 429 with `Retry-After`, and a directory waits and sends the request again.

A wrong secret gets 401. However many come, one replica has one database read open for
them at a time and writes one line `directory.secret.refused` in a minute, with the
count that it held back. The right secret of a directory is never refused for them. When
a request waits more than 5 seconds for the read, it gets 503 with `Retry-After`, and a
directory sends it again. The service sees only the address of the proxy in front of it,
so set a limit by address there.

Each change writes an audit row in the record of the tenant. Its actor is the
account of the caller, or the connection of the directory.
