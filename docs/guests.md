# Say what a guest of another company may see

A **guest** is a person who is not a member of a tenant and who reaches one row of it. A person of the tenant shares the
row by an invitation. The row stays in its tenant. The guest sees the row and the rows below it, and nothing else.
The example that the tests run is in `internal/compiler/testdata/guests/project`.

```yaml
tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
  guests:
    permission: see_guests   # lists all guests of the tenant, and may end each share
    max_guests: 1000         # the default; 1 to 10,000
    max_people: 20           # on one row, the default; 1 to 100
    recent_sign_in: {within: 15m}   # the default, to share a row and to end a share
    invitation_life: 168h    # the default; 1h to 168h
    open_invitations: 100    # in one tenant, the default; 1 to 1,000
    new_tenants: allowed     # the default; or not_allowed, so each new tenant starts with no guests
entities:
  - name: Engagement
    resource_type: engagement
    shares:
      partner: {given_by: manage}   # the relation, and the permission of the row that a person needs to give it
      reader: {given_by: manage}
```

```
definition guest {}
definition engagement {
	relation owner: user
	relation partner: user | guest
	relation reader: user | guest
	permission manage = owner
	permission contribute = owner + partner
	permission view = owner + partner + reader
}
definition note {
	relation engagement: engagement
	relation author: user | guest
	permission view = engagement->view
	permission edit = (author + engagement->manage) & engagement->contribute
}
```

A guest has the type `guest` and never the type of a member. So a right of a member, and a wildcard such as `user:*`,
never holds for a guest.

## The routes of the shares

These routes come with `guests`, also in a service with no `members`. Each one but the acceptance and `my-shares` takes
`Stego-Tenant`. Each `POST` but the acceptance takes an `Idempotency-Key`.

| Route, under `<base path>/stego` | What it does | Who may | Recent sign-in |
|---|---|---|---|
| `POST /share-invitations` | `{"entity": "Engagement", "id": "...", "as": "reader"}` makes an invitation to one row. The answer has its `secret`, this one time. | Who has the permission `given_by` on the row | yes |
| `POST /share-invitations/{id}/withdraw` | Ends an open invitation. | The same, or the permission of the guests | no |
| `POST /share-invitations/accept` | `{"secret": "stgs_..."}` gives the caller the share, and answers the `tenant_id` and the `share`. | Who has the secret and signs in | no |
| `GET /shares?entity=...&id=...` | Lists the people of one row, and on the first page its open invitations. | Who may give a share of the row, or the permission of the guests | no |
| `GET /shares` | Lists each share of the tenant. | The permission of the guests | no |
| `POST /shares/end` | `{"entity", "id", "as", "account"}` ends the share of a person. | `given_by` on the row, or the permission of the guests | yes |
| `POST /shares/leave` | `{"entity", "id", "as"}` ends a share of the caller. | Who has the share | no |
| `GET /my-shares` | Lists the shares of the caller in each tenant, by IDs only. | Each person | no |
| `GET /guest-sharing` | Tells whether the tenant allows guests, and an administrator how many it has. | Each member | no |
| `POST /guest-sharing` | `{"allowed": false}` stops the sharing with guests in the whole tenant, and `true` allows it again. | An administrator | yes |

`entity` is the permanent ID of the entity: its first name, which stays when you give the entity a new one.

| Answer | Meaning |
|---|---|
| 404 `denied` | The caller may not do this, the row is not there, or the person has no such share. They look the same. |
| 404 `invitation.not_valid` | The secret gives the caller nothing. The answer does not tell why. |
| 409 `share.guests_not_allowed` | The tenant allows no guests. Only a caller who may share the row gets this answer. |
| 409 `share.exists` | The caller has the share already. The invitation stays open for another person. |
| 409 `share.limit`, `invitation.limit` | The row, the tenant or the person has as many as it may. |
| 429 `rate.caller_limited` | The caller gave more than 10 secrets in a minute. |

Make the link and the page for it as for a member: see
[Build an invitation in your app](tenant-members.md#build-an-invitation-in-your-app). After the acceptance, use the
`tenant_id` of the answer as `Stego-Tenant`, and open the row of the `share`.

An invitation opens the row only while the person who made it may still share the row. So it ends when that person loses
the permission or leaves the tenant.

> **A share stays when the person who gave it leaves or loses the permission.** Only the open invitations of that person
> end.

To end a share that stayed:

1. List the people of the row with `GET /shares?entity=...&id=...`, or each share of the tenant with `GET /shares`. The
   first needs a permission that gives a share of the row, and both pass with the permission of the guests.
2. Send `entity`, `id`, `as` and `account` of the line to `POST /shares/end`. The person loses the row within a few seconds.

A person can have at most 100 shares in one tenant, and shares in at most 1,000 tenants. The settings
`STEGO_GUEST_SHARES_PER_TENANT` (1 to 1,000) and `STEGO_GUEST_TENANTS` (1 to 5,000) of the deployment change this.

Each change writes one audit row on the row that is shared, in the tenant of the row: `share-row`, `withdraw-share`,
`accept-share`, `end-share` and `leave-share`. A change of `guest-sharing` writes `set-guest-sharing` on the tenant.

## Let a company forbid guests

An administrator of a tenant says whether its people may share rows with guests. An administrator is who has the
permission `admin_given_by` of the [members](tenant-members.md), or the admin relation of the provisioning in a service
with no `members`. The permission of the guests is not enough: a person who looks after the guests cannot undo the
choice of the company.

1. Read the choice, to show the administrator how many people it is about:

   ```sh
   curl "$API/stego/guest-sharing" -H "Authorization: Bearer $ADMIN" -H "Stego-Tenant: $TENANT"
   ```

   ```json
   {"allowed": true, "guests": 12, "shares": 40, "open_invitations": 3, "changed_at": "2027-01-04T09:30:00Z"}
   ```

   `guests` counts the people who hold a share and are not members, and `shares` counts their shares. Another member gets
   `allowed` only, so your app can leave out its button to share.
2. Send `{"allowed": false}` to `POST /guest-sharing`, with an `Idempotency-Key` and a recent sign-in. The answer has the
   same numbers.

From that moment:

- Each guest is out. A request of a guest gets the answer of a tenant that is not theirs, 403 `tenant.not_provisioned`.
  In the first 5 seconds it can be 404 in place of 403. In that time a guest who sends a request again with a key that
  they already used can get their own earlier answer again, and nothing new. A list that STEGO sends to a guest at that
  moment sends no row more.
- Nobody makes an invitation to a row, and nobody accepts an older one.
- `GET /my-shares` of a guest leaves out the shares in this tenant.
- A member who holds a share keeps it.
- The administrator can still list and end shares, and withdraw invitations.

STEGO keeps the shares and the open invitations. `{"allowed": true}` gives back each one that nobody ended and, for an
invitation, whose time did not end. To take the access away for good, end the shares.

> **A message that a guest left for a worker does not come back.** When the worker takes it while the tenant allows no
> guests, the worker refuses it and parks it. To allow guests again does not send it again. An operator can: see
> [See and resolve the parked messages](commands-queries-workers.md#see-and-resolve-the-parked-messages).

> **Switch off after the rollout is done.** While a replica of a release before this one still runs, it does not ask for the
> choice when it decides. So it can serve a guest whom it already knows until it checks again whether they may come in. The
> choice is fully in force when each replica and each worker runs the new release.

`new_tenants: not_allowed` makes each new tenant start with no guests. STEGO stores the choice when a tenant opens, so a
later change of `new_tenants` changes only the tenants that open after it. The migration job gives a choice to each tenant
from before: `allowed` when the tenant has a share or an open invitation, and else the value of `new_tenants`.


## An example from start to end

A firm works for a client. The client has no tenant, and never had an account.

1. Somebody of the firm shares one engagement, with a recent sign-in:

   ```sh
   curl -X POST "$API/stego/share-invitations" -H "Authorization: Bearer $FIRM" -H "Stego-Tenant: $TENANT" \
     -H 'Idempotency-Key: "share-1"' -H 'Content-Type: application/json' \
     -d '{"entity": "Engagement", "id": "'$ROW'", "as": "partner"}'
   ```

   The answer has the `secret`. The app of the firm makes a link of it and sends the link.
2. The client opens the link, signs in, and the page sends the secret:

   ```sh
   curl -X POST "$API/stego/share-invitations/accept" -H "Authorization: Bearer $CLIENT" \
     -H 'Prefer: wait=20' -H 'Content-Type: application/json' -d '{"secret": "'$SECRET'"}'
   ```

   The service makes an account for the client and answers the `tenant_id` and the `share`. The client is a guest of the
   tenant, and no member.
3. The client reads the engagement with `Stego-Tenant: <tenant_id>`, and writes a note under it. Each other engagement
   answers 404, and each list leaves it out.
4. Later the client comes back. `GET /my-tenants` has no tenant for them. `GET /my-shares` has the engagement with its
   tenant, so the app shows both lists.
5. The work is done. The firm sends the line to `POST /shares/end`. The engagement and each note, those of the client
   too, stay with the firm.

## What a guest sees of other people

- The IDs of accounts, and no names and no addresses, also in a field with `value_from`. When you let a share reach the permission `activity` or `viewers`
  of the row, the guest reads the IDs of the members who changed or opened it.
- A field that you fill with a name or an e-mail address shows it to each guest who reads the row.
- The delete of a row ends its shares and its open invitations. When the delete takes other rows with it, as in a
  [tree](trees.md) or with [`follows`](follows.md), no guest reads one of them from that moment, and the worker ends
  their shares when it deletes them.
- A guest cannot move a row: a change of a reference through which rights come to the row answers 404.
- A list of a guest holds the rows that they may view and never tells how many others the tenant has. A guest who may view
  more than 10,000 rows of one entity, or about 20,000 rows of that entity in other tenants, gets 422
  `share.list_too_large` for each list of it, and still reads each row by its ID.
- One guest runs one long list at a time on each replica, so their lists do not slow down your people. A list that waited
  5 seconds answers 429 `rate.search_limited`.
- The list of a guest also fails while they hold shares of somebody else with that many rows under them. The guest can
  leave such a share.
- The answer of a command or a query of yours holds what its fill puts in it. STEGO refuses an answer in which no
  permission was decided, and it does not read the text. So put nothing of another row in it.

## See what each share opens

`stego validate --json` gives, under `settings`, each operation that a share opens. Read this list before you release:

```json
{"path": "entities[0].shares.reader.opens", "value": "list of Engagement, read of Engagement, list of Note, read of Note", "default": true}
```

`stego compat` warns when a release makes the list of a share longer. The guests who have the share get the new operation
with the release, and nobody shared that with them. If you do not want this, use a new share.

## What STEGO refuses, and the fix

| STEGO refuses | Because | Write |
|---|---|---|
| `view = author + engagement->view` on a note | A guest keeps their own notes after the share ended | `view = (author + engagement->view) & engagement->view` |
| An exclusion, `.all()`, a caveat or an expiration on the way of a guest | STEGO cannot prove what the guest sees | Unions, intersections and arrows with `->` |
| `given_by` with a permission that a guest reaches | A guest could share the row on | A permission of the owner |
| `given_by` with a permission that does not hold all that the share gives | A person could give more than they have | A permission whose holders have each permission of the share |
| A command or a query of a guest that reads an entity with no read permission | Its fill could show any row of the tenant | A read permission on that entity |
| A field, a command or a slot by which a guest puts a person in a relation | A guest could let another person in | An operation that no share opens |
| A command or a slot of a guest with `relationships_written` of a relation that an arrow uses | A guest could open their row to the people of a row that is not shared with them | A reference, which only the create sets, or a command that no share opens |
| A field that is unique in the whole tenant and that a guest writes | A conflict tells the guest that another row has the value | The reference to the shared row in the key |
| A `created_by` or `updated_by` with no `value_from` on an entity that a guest reads | Its old values can be the e-mail addresses of members | A field with `value_from`, which holds the ID of an account, and hide the old one: see [Name people by ID](upgrade.md#name-people-by-id) |

For a change of a row, ask for the permission to contribute on the row above, as `edit` does here. Then a person whose
share becomes smaller, from `partner` to `reader`, can no longer change their old notes.

## What the end of a share does not do

- **It does not withdraw the other open invitations to the row.** A person who has the secret of a second one comes back
  with it. `GET /shares?entity=...&id=...` lists them: withdraw each one that you do not want any more.
- **A request that runs at that moment goes on.** It was allowed when it began. The person can get its answer again with
  the same request and the same `Idempotency-Key`, until the key ends. Nobody else gets it. Each answer from before the end
  is closed: the key gives 410.
- **A socket of your own code stays open.** STEGO decides again for each message of a stream of a query, and for each part
  of a file. It does not know a WebSocket or another connection that your fill or your server opened: decide there again
  before each message, or close it after a short time.
- **A message that a command of the guest left for a worker** is decided again when the worker takes it. So it changes
  nothing when the guest may not do it any more.

When a guest becomes a member, they keep the shares and hold them as a member. The rows that they made as a guest keep the
guest as the author, so `author` gives them no right as a member. Write a command that gives the row a new author when they
must change old rows, or let a role of the members do it.

## Take a share away

Do this in two releases, so nobody keeps a share that no person can see or end:

1. Write `given_by: none`. Nobody gives the share any more. A person with the permission of the guests can end the
   shares that are left.
2. Leave the share out in the next release.
