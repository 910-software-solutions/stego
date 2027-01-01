# Show who changed and who viewed a row

A collection can serve two more reads of a row:

| Request | What it gives |
|---|---|
| `GET <path>/{id}/activity` | Who created, changed and deleted the row, the latest first |
| `GET <path>/{id}/viewers` | Who viewed the row, the latest view first, one entry for each person |

Both are off until you declare them. STEGO gives the API only: your client
shows it.

## Declare them

```yaml
audit:
  viewers_kept: 90 days        # optional, 1 to 400 days; 90 days when omitted

entities:
  - name: Document
    resource_type: document
    permissions: {create: public, read: view, list: view, update: edit, delete: edit, activity: see_history, viewers: see_viewers}
    activity_after_delete: see_deleted_history   # optional
    viewers_after_erasure: see_erased_viewers    # optional
    ...

collections:
  documents:
    entity: Document
    operations: [create, read, update, delete, list, activity, viewers]
```

Then give the permissions in the schema:

```zed
definition service {
	relation auditor: user
	permission see_deleted_history = auditor
	permission see_erased_viewers = auditor
}

definition document {
	relation owner: user
	relation viewer: user
	permission view = owner + viewer
	permission edit = owner
	permission see_history = owner
	permission see_viewers = owner
}
```

- `activity` and `viewers` each need a permission of their own in
  `permissions`. A caller who may read the row does not see them for that
  reason. To let each reader see them, name the permission of the read, such as
  `activity: view`. `public` is refused, because the answers name people.
- `activity_after_delete` names a permission of the resource type of
  `tenancy.provisioning`. A holder of it sees the activity of each deleted row
  of the entity in the tenant. With no such setting nobody sees it. The holder
  sees nothing more of a row that is still there. A permission that reaches a
  wildcard subject such as `user:*` is refused: everybody would see it. On a collection with a
  `scope`, the deleted row is found under the parent that it had, while that
  parent is there.
- `viewers_after_erasure` names a permission of the same resource type, under the
  same rules. A holder of it can read who viewed a row among the persons that the
  app erased since. With no such setting nobody can (see [When a person is
  erased](#when-a-person-is-erased)).
- `viewers` needs a collection over the entity that serves `read`.
- `stego validate` and `stego plan` give the warning `feed-wildcard` when the
  permission of `activity` or `viewers` reaches a wildcard subject such as
  `user:*`, because one relationship on a row then shows its people to each user
  of the tenant, also to one who may not read the row. They
  give the warning `scoped-access` when a collection with a `scope` serves
  `activity` or `viewers` and the permission does not need the read of the
  parent. A warning stops nothing.

## What the answers hold

```json
{"kind": "DocumentActivityList", "size": 2, "since": "2025-11-01T00:00:00Z", "next": "...",
 "items": [
  {"id": "0197...", "time": "2026-12-27T13:02:11Z", "action": "updated", "operation": "patch",
   "actor": {"type": "user", "id": "aHR0cHM6..."}, "fields": ["title", "due_on"]},
  {"id": "0197...", "time": "2026-12-20T09:14:40Z", "action": "created", "operation": "create",
   "actor": {"type": "service_account", "id": "importer"}, "on_behalf_of": {"type": "user", "id": "aHR0cHM6..."}}]}
```

```json
{"kind": "DocumentViewerList", "size": 1, "since": "2026-09-28T00:00:00Z",
 "items": [{"actor": {"type": "user", "id": "aHR0cHM6..."},
   "first_viewed": "2026-12-01T08:00:00Z", "last_viewed": "2026-12-27T12:40:00Z"}]}
```

- `pageSize` is 50 when omitted and at most 100. Send `next` as `cursor` for
  the next page. Another parameter gets 400. `pageSize=1` gives the last change
  or the last view.
- `since` is the time from which entries are kept. What came before is not in
  the list, so do not show "never viewed" when the list is empty.
- `fields` holds the names of the fields that an update changed, and no value.
  A change of a `secret` field is not named, so an update of only such a field
  has an empty list. The fields that STEGO fills by itself, such as
  `updated_time`, are not named. Nor is a field named `created_by` or
  `updated_by` that only keeps its old values.
- An attempt that was refused or that failed is not in the list. It is in the
  audit.
- A missing row and a missing permission give the same 404.

**The ID of an actor is personal data.** It is the ID that the subject has in
SpiceDB: the ID of the account, which STEGO made for the person. It holds no name
and no e-mail address, and it stays the same when the person changes the address
or adds another way to sign in. A field with `value_from` holds the same ID. A row
of the audit from before STEGO had accounts holds the earlier ID, an encoding of
the issuer and the `sub` claim of the token: when the sign-in provider used an
e-mail address as `sub`, that ID holds the address. STEGO keeps no names. Take the name from your own list of people,
and show a neutral text for an ID that you do not find there.

## What counts as a view

A read of one row by a person, through a collection of the entity, counts. These
do not: a list, a search, a write, a refused read, a read by a program, a
declared query, a command, and a read of `activity` or `viewers`.

A download of a [file](files.md#download) of the row counts too. The entry then
also has `last_downloaded`, the time of the latest download of any file of the
row, so the list tells a person who has the file from one who only saw the row.
Which file and which version is in the audit alone. A preview with
`counts_as_view: false` does not count, also when it is personal data, and
neither does a request that gets no byte, such as a `HEAD` or an answer 304. A
download that broke off counts, because the person got a part of the file.

- A person has one entry for each row. A second view less than 15 minutes after
  the last one changes nothing, so `last_viewed` can be 15 minutes early.
- STEGO writes the view after it sent the answer, and never makes a read fail or
  wait for a lock. A view that cannot be written in half a second is lost, and so
  is a view of a row that a delete holds at that moment. The metric
  `query.view.failed` counts them.
- The list tells who opened a row, and is not a proof that a person did not see
  it. A list and a search answer with the fields of each row, so a person who may
  list can read a row and not be in its viewers. Do not use the viewers to
  control people.
- A view is not in the audit. For a record of each read of personal data, mark
  the field `pii`: see the audit of reads.
- An entry goes when the last view is older than `audit.viewers_kept`, and when
  the row is deleted. The controller removes old entries each hour, so a service
  with `viewers` needs its controller.

Changes come from the audit rows, so the activity of a row starts as far back as
the audit goes, also for the time before you turned it on. It ends with
`audit.retention`.

## When a person is erased

The command of your app that erases a person names them once, in the tenant of
the command:

```go
err := h.ForgetViewer(ctx, person) // an authz.Subject, such as {Type: "user", ID: "aHR0cHM6..."}
```

- From the commit of the command, the person is on no list of `viewers`, for
  each caller. It takes one row, however many rows the person viewed. A command
  that runs again changes nothing that a caller sees.
- `person` is the `actor` of the entries. For the caller of the command it is
  `h.Principal().Subject()`, and for another person
  `authz.PersonSubject("user", issuer, sub)`. Name the person in each tenant that they were in.
- The entries stay as a record for the auditors, until `audit.viewers_kept` after
  the last view, 90 days when omitted. They hold the ID and the times, and no
  name. Only a holder of the permission `viewers_after_erasure` reads them, with
  `GET <path>/{id}/viewers?erased=true`. Each entry has the member `erased`, the
  time when the person was erased. A delete of the row removes them too.
- A view after that time counts again, and the list then shows no time from
  before. So erase a person when they can no longer sign in.
- A worker that consumes messages cannot do it: do it in the command that stages
  the message.

Keep these entries only when you need them, such as to look into a leak of data,
and tell the people for how long. When you do not need them, set a short
`audit.viewers_kept`, or remove the entries of the person with the statement of
[When a person asks you to erase their
data](operations.md#when-a-person-asks-you-to-erase-their-data).

## Before you turn it on

Tell the people who use your service that others can see what they viewed and
changed. In many countries you must tell them first, and in some an employer
needs an agreement for it. STEGO cannot check that.

The migration job of the release makes an index on the audit table, and for
`viewers` a table. See [Serve who changed and who viewed a
row](upgrade.md#serve-who-changed-and-who-viewed-a-row) for the time that takes
and for a rollback.
