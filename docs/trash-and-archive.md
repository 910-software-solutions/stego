# Trash and archive

A person can take a record away in two ways that they can undo:

- **Trash:** the row is gone for everybody at once, with all that is in it. It
  can come back. When you set a time, the service deletes it for good at the end.
- **Archive:** the row leaves the normal lists and is read-only for everybody. It
  stays readable, it keeps its name, and it has no end.

You turn on one, both or none for each entity. This guide is for the author of a
service, for the author of its client, and for its operator. STEGO makes no
screen: each screen uses the requests of this page. A service that declares
neither gets no column, route, member or job of them.

## Declare them

```yaml
entities:
  - name: Node
    resource_type: node
    trash: {keep_for: 30d}
    archive: true
    permissions: {create: public, read: view, list: view, update: edit, delete: erase, trash: edit, restore: edit, archive: manage, unarchive: manage}
collections:
  nodes:
    entity: Node
    operations: [create, read, list, update, delete, trash, restore, list_trash, archive, unarchive, list_archive]
```

| Setting | Value |
|---|---|
| `trash: {keep_for: 30d}` | The days that a row stays in the trash, from `1d` to `365d`. With `trash: {}` nothing is deleted by itself |
| `archive: true` | The rows of the entity can go to the archive |
| `permissions` | `trash` and `restore` for a trash, and `archive` and `unarchive` for an archive. Each names a permission of the schema and is never `public`. They are necessary also when no collection has the operation, because a command decides the same permission |
| `operations` of a collection | The requests that it serves. `list_trash` is decided on the permission of `restore`, and `list_archive` on the one of `list`, so `permissions` has no entry for them |

The entity needs a resource type and belongs to a tenant.

**Who may take a row to the trash can delete it.** With a `keep_for`, the service
deletes the row for good after the time, also when that person has no permission for
`delete`. Checking warns when the schema does not prove that who has the permission of
`trash` also has the one of `delete`. The example keeps the two apart on purpose: an
editor can take a row away, and only who has `erase` can delete it at once.

**A child entity** is an entity with no resource type that refers to the row, such as
the lines of an order. Its rows follow the row into the trash, back, and out of it for
good. A row in the trash writes nothing in them, so a unique rule of a child entity of
an entity with a trash must hold the reference to the row, as in `unique_composite:
[order_id, position]`. Checking refuses a rule that is wider.

**A child row with two parents** names a second row of an entity with a resource type,
such as the line of an order that names an item of a catalog. Two references to the same
entity count as two parents, and an optional one counts. Such a row is a part of both:

| One of the two parents | The child row |
|---|---|
| Goes to the trash | It is hidden with it, and it comes back with it |
| Goes to the archive | It is read-only until that parent leaves the archive |
| Is deleted, or its time in the trash ends | The parent is not deleted while the child row is there: a `DELETE` gets 409 `reference.in_use`, and the job leaves the parent in the trash |

So no line of an order is lost with an item. To delete the item, delete its lines first:
after a restore of the item, or in a command with [the view of the
trash](#in-a-command-a-query-or-a-worker). Checking warns about it when you set `keep_for`.

Such a row cannot have `follows`, because a right on one parent proves nothing for the
other. To let it go with each of its parents, give it a resource type whose permission
the schema proves for both: see [Rows with no resource
type](follows.md#rows-with-no-resource-type).

**A row that follows another one** has a reference with [`follows: true`](follows.md),
also when it has a resource type of its own, such as the tasks of a project. The trash
does with it what a delete does, at once and for any number of rows:

| The row that it names | The row that follows |
|---|---|
| Goes to the trash | Nobody finds it, also not a person with a share on it, and nobody makes a new one |
| Comes back | It comes back with it, unless it is in the trash by itself |
| Is deleted, or its time in the trash ends | It is deleted too |
| Goes to the archive | It stays as it is: archive it in the same command |

A row that follows two rows, such as a link between two tasks, goes with the first of
them. Checking refuses a trash when the schema does not prove that who may take the row
to the trash may also do it to each row that follows: with the permission of `trash`, or
of `delete` for an entity with no trash. It also refuses a unique rule of such rows that
does not hold the reference, because a row that nobody sees would keep its value.

In a tree, and in an entity that other rows follow, the rows of a child entity go with
the row when no other entity refers to them. When another reference can name them, a row
that holds such rows stays in the trash until they are gone. So does a folder that has
rows below it. Checking warns about it when you set `keep_for`.

**An entity that has rows** gets a setting through a schema change, and loses it
through one. See [Trash and archive steps](schema-changes.md#trash-and-archive-steps).

**Warning:** Give the operations to your users only when no pod of the release
before runs. A pod of that release does not know the marks: it still shows a row in
the trash, and it still changes a row in the archive.

## The requests

| Request | Answer |
|---|---|
| `POST {row}/trash` | 200, the row with `trash_time` and, with a `keep_for`, `purge_time` |
| `POST {row}/restore` | 200, the row |
| `GET {collection}/trash` | 200, a page of the rows in the trash, the last one first |
| `POST {row}/archive` | 200, the row with `archive_time` |
| `POST {row}/unarchive` | 200, the row |
| `GET {collection}/archive` | 200, a page of the rows in the archive, the last one first |
| `DELETE {row}` | As before. It also takes a row in the trash or in the archive, and it deletes for good |

Each POST and the DELETE name the version of the row in `If-Match` (see [The version
of a row](row-versions.md)). Each change raises the version, and the answer holds the
new one, so the answer of `trash` is all that an "undo" needs:

```
POST /api/v1/nodes/0192.../trash        If-Match: "7"    ->  200, ETag: "8"
POST /api/v1/nodes/0192.../restore      If-Match: "8"    ->  200, ETag: "9"
```

Each POST takes an `Idempotency-Key`, as a create does. It sends no body, or an empty
object; only a restore takes values.

The two lists take `pageSize`, `cursor`, `fields` and the search of the collection.
They take no `orderBy`: the order is the time of the mark.

### The members of a row

| Member | When the answer holds it |
|---|---|
| `trash_time` | The row is in the trash: the time at which it went there |
| `purge_time` | The row is in the trash and the entity has a `keep_for`: from this time the service deletes it |
| `archive_time` | The row, or a row above it in a tree, is in the archive |
| `archive_inherited` | `true` when the archive is that of a row above it. A client can then show that the person must unarchive that row |

A live row has none of them. They are in each answer that holds the row, also when a
list selects `fields`. A create or an update may send them back, and the service
ignores them, as it does `version`. So no field of the entity can have one of these
names.

### What each state means

| | In the trash | In the archive |
|---|---|---|
| A read by ID, a path, a size, a download | 404 | Gives the row |
| A list, a count, a search | Leaves it out | Leaves it out. A list below an archived folder gives the rows in it |
| A write | 404 | 409 `row.archived`, after the permission |
| A unique value and a `sum_limit` | Free for others | Still taken, still counted |
| The history and the viewers of the row | 404 | Gives them |
| The end | After `keep_for` | None |

A write of an archived row is an update, a patch, an upload, a move of it, into it or
out of it, a create inside it, a new reference to it, and a new share. Permitted are
a download, the end of a share, a trash, a delete and an unarchive.

An archived row can go to the trash, and comes back archived.

### The refusals

Each of them changes nothing. A caller that may not read the row gets the 404 of a
row that is not there.

| Answer | Code | Why |
|---|---|---|
| 428, 412 | `row.version_required`, `row.version_changed` | The request names no version, or an old one |
| 409 | `row.archived` | The row is in the archive, or a row above it is |
| 409 | `row.not_archived` | An unarchive of a row that is not in the archive. For a row below an archived one the code is `row.archived`: unarchive the row above it |
| 409 | `row.not_in_trash` | A restore of a row that is not in the trash |
| 409 | that of a create with a taken value | A restore: a live row has the value of a unique field now. The detail names the field |
| 409 | `row.taken` | A restore: values of rows below the row are taken. The member `rows` names them |
| 409 | `tree.not_empty` | A trash or an archive of a row with rows below it, when the schema does not prove the permission for these rows |
| 409 | `tree.too_large` | A trash of a row with more than 100,000 rows below it, when their unique values must be free too |

## A restore with new values

A row in the trash does not hold its unique values. When somebody took one, the
restore is refused. Ask the person for another value and send it:

```
POST /api/v1/nodes/0192.../restore
If-Match: "8"

{"number": "A-12"}
```

The body takes only the fields of a unique rule that a caller can write. It changes
no other field, and `restore` alone decides it.

In a tree, values of the rows below can be taken too. The answer then names them, at
most 100:

```json
{"status": 409, "code": "row.taken", "rows": [{"id": "0193...", "field": "number"}]}
```

Give each of them a new value in the same restore:

```json
{"rows": [{"id": "0193...", "number": "A-13"}]}
```

A restore brings back all or nothing. The service renames nothing by itself.

The slot `validate` of the collection runs for each new value, before the first write.
No other slot runs for a trash, a restore, an archive or an unarchive. To do more
in the same transaction, use a command.

## In a tree

A mark holds for each row below the marked one, and for the rows of a child entity (one
with no resource type). Only the marked row is in the list of the trash or of the
archive. To restore, to delete or to unarchive a row below it, take the marked row first:
a row below one in the trash gets 404. A
mark that a row has itself stays when the one above it goes.

The trash of a row writes one row only, with one exception: when a unique rule or a
`sum_limit` is wider than one parent, it also writes each row below, to free their
values. This takes about 0.5 s for 10,000 rows and about 5 s for 100,000. Checking
warns when your entity has such a rule.

Rows of another entity with a resource type of its own do not go with the row, unless
they [follow it](#declare-them). Mark them in the same command. A reference holds in the trash too: a delete of a row to
which another row refers is refused with 409 `reference.in_use`, also when one of the
two is in the trash.
The `at_most` of a reference counts a row in the trash too, so a restore is never over it.

## In a command, a query or a worker

A fill sees what a person sees: no row in the trash, and an archived row only by its
ID. These methods of the repository change a mark:

```go
row, err := nodes.GetForDelete(ctx, id)
// Trash, Archive and Unarchive take the locked row.
row, err = nodes.Trash(ctx, row)

// A restore reads the row with the view of the trash.
trashed := nodes.With(command.Trashed)
row, err = trashed.GetForDelete(ctx, id)
value := row.Value()
value.Number = "A-12"
row, err = trashed.Restore(ctx, row, value)
```

`With(command.Trashed)`, `With(command.Archived)` or both give a view that also reads
these rows. Each row still needs its permission, and `row.Marks()` tells its marks.
The query handle has the same view.

Through the view, a marked row takes a delete, and an update that only empties fields
that are declared `pii`. Each other write is refused, for a worker too.

**Warning:** An erasure of the data of a person must use the view of both. Without it,
the data in the trash and in the archive stays. Checking warns when an entity with a
trash has a `pii` or a `file` field.

## The change events

A service with change events (`kafka-producer`) sends one for each change of a mark,
beside the three of each entity:

| Event | When |
|---|---|
| `<service>.<entity>.trashed` | The row went to the trash |
| `<service>.<entity>.restored` | It came back |
| `<service>.<entity>.archived`, `.unarchived` | It went to the archive, or left it |
| `<service>.<entity>.deleted` | It was deleted for good, by a person or at the end of its time |

Only the marked row has an event of a mark. A reader that keeps a copy of the rows
below it must hide and show them with it. At a delete for good each row has its own
event, and so has each row of a child entity.

## The generated clients

The Go client and the TypeScript client have a method for each request. In TypeScript a
change takes the row that was read, as each change does, so a row from the list of the
trash can go to the restore as it is:

```ts
const {body: page} = await client.listTrashNodes();
const row = page.items![0];
await client.restoreNodes({id: row.id!, read: row, body: {number: "A-12"}});
```

The CLI has the commands `trash-nodes`, `restore-nodes`, `archive-nodes`,
`unarchive-nodes`, `list-trash-nodes` and `list-archive-nodes`. The four changes need
`--if-version`, with the `version` of the row that you saw. `restore-nodes` has a flag
for each unique field of the row. It cannot send `rows`: use the API for a restore that
needs new values for the rows below.

## Run a service with a trash

**The end of the time.** With a `keep_for`, the controller of the service runs the
job `trash-purge`. It deletes each row whose time has ended, as a `DELETE` does: with
its files, its shares, the rows below it, the rows that follow it and the rows of its
child entities. The audit row names `trash-purge` as the actor, and the person who put the row in the trash. You can change `keep_for` in any
release, and the new time holds for the rows that are in the trash already.

**A row that stays.** The job cannot delete a row to which another one still refers that
does not follow it: a row of an entity with a resource type of its own, or a child row
with [two parents](#declare-them). The row stays in the trash, hidden, and the job tries
again every 15 minutes. After 24 hours the job is degraded and names the entity.
Delete the rows that refer to it, or change them. No worker of the service can have the name `trash-purge`.

**Space.** The files of a row in the trash or in the archive count in the space of the
tenant until the row is deleted for good. Nobody can download a file of a row in the
trash.

**Shares.** A share does not open a row in the trash. It works again after a restore.
A share of an archived row stays; a new one is refused, and a person can end one.
An open [invitation](guests.md) to a row in the trash gets the answer of an invalid one,
and one to an archived row 409 `row.archived`. Each works again when the row is back.
