# Trees

The rows of an entity can be in a tree: folders in folders, tasks with
subtasks, or a chart of accounts. An entity that refers to itself declares
`tree`. STEGO then keeps the tree free of circles, lists one level at a time,
and takes the rows below a row with it when the row is deleted. This guide is
for the author of a service, for the author of its client, and for its
operator. STEGO makes no screen: each screen builds its tree from the requests of
this page.

A service that declares no tree gets no column, route or job of one.

## Declare a tree

This service keeps files in folders. A `Node` is a folder or a file, in a
`Space`:

```yaml
entities:
  - name: Node
    resource_type: node
    permissions: {create: public, read: view, list: view, update: edit, upload: edit, delete: remove}
    public_reasons: {create: a new node is decided on add of its space and of its parent through the references}
    tree: {parent: parent_id, max_depth: 20, max_rows: 10000, count_by: variant}
    references:
      space_id: {relation: space, permission: add}
      parent_id: {relation: parent, permission: add, within: space_id}
    fields:
      - {name: space_id, type: ref, to: Space}
      - {name: parent_id, type: ref, to: Node, optional: true}
      - {name: variant, type: enum, values: [folder, leaf]}
      - {name: name, type: string, min_length: 1, max_length: 255}
      - {name: made_by, type: string, value_from: caller_id}
      - {name: content, type: file, media_types: any, versions: keep, name_from: name}
collections:
  nodes:
    entity: Node
    scope: {space_id: Space}
    operations: [create, read, update, delete, list, children, path, size, shared]
    can: [edit, remove]
    shared: [viewer, editor]
```

| Setting of `tree` | Value |
|---|---|
| `parent` | The optional reference of the entity to itself. A row with no parent is on the top level |
| `max_depth` | The most levels: 2 to 40, and 20 with no value |
| `max_rows` | The most rows that `size` counts: 1 to 100,000, and 10,000 with no value |
| `count_by` | An enum field. The count of the children of a row is then given for each of its values too, such as the folders and the files |

| Setting of the collection | Value |
|---|---|
| `children`, `path`, `size`, `shared` in `operations` | The requests of the next section. The permission of `read` decides each of them, so `permissions` has no entry for them |
| `can` | At most 8 permissions of the resource type. Each item of `children` and `shared` tells which of them the caller holds, so a screen can hide a button |
| `shared` | The relations that count as a share, for the operation `shared` |

**Hold the parent in one container.** `within: space_id` keeps a row and its
parent in the same space, after a move too. A collection with a scope and one of
`children`, `path` and `size` must have it.

**Who made the row.** A field with `value_from: caller_id` gets the subject ID of
the caller at a create. One with `value_from: last_caller_id` gets that of each
later write too. No request can set or change them. See
[Who made and who changed a row](fills.md#who-made-and-who-changed-a-row).

### The permissions of a tree

A permission holds for the rows below a row only when the schema says so, with
an arrow of the parent relation to the same permission:

```zed
definition node {
	relation space: space
	relation parent: node
	relation viewer: user
	relation editor: user
	permission add = edit
	permission view = viewer + edit + space->view + parent->view
	permission edit = editor + remove + parent->edit
	permission remove = space->add + parent->remove
}
```

`stego validate` reads the schema and tells what it does not prove:

- **`read`, `size` and `count_by`:** when the permission of `read` does not hold
  below, a count could tell of rows that the caller may not read. Then `size` and
  `count_by` are refused, and an item of `children` has no count.
- **`delete`:** when the permission of `delete` does not hold below, or when
  another entity refers to the entity, a delete of a row with rows below it gets
  409. `stego validate` gives a warning.
- **`max_depth`:** each level costs steps in SpiceDB, which takes at most 50 for
  one decision. A tree that needs more is refused, with the largest `max_depth`
  that fits.

## Read a tree

`base` is the path of the collection, such as `/api/v1/spaces/<space>/nodes`.

| Request | Answer |
|---|---|
| `GET {base}/children` | The top level |
| `GET {base}/{id}/children` | The rows directly below a row |
| `GET {base}/{id}/path` | The rows above a row, from the highest one that the caller may read, down to the row. Use it for a breadcrumb |
| `GET {base}/{id}/size` | The number of all rows below a row, with `more: true` when there are more than `max_rows` |
| `GET {base}/shared` | The rows that another person gave to the caller, the last change first |

A tree view opens one level at a time: it asks for the children of a row when
the person opens the row. No answer holds a byte of a file.

`children` and `shared` take `pageSize`, `cursor`, `orderBy`, `search` and
`fields`, as a list does. Their order also takes `created_time` and
`updated_time`. For an order with no regard to case, give the text field an
[index step](schema-changes.md). One item is, for example:

```json
{
  "id": "0b0e5a0e-8c0b-4a43-9c57-3f7f0f0f8a11", "name": "Plans", "variant": "folder", "parent_id": null,
  "created_time": "2026-12-27T14:02:11Z", "updated_time": "2026-12-27T14:02:11Z",
  "can": {"edit": true, "remove": false},
  "children": {"count": 12, "more": false, "by": {"folder": 2, "leaf": 10}, "bytes": 734003}
}
```

The count of the children of a row stops at 1,000 and then says `more: true`.

### Files in a tree

A row of a tree can have a file (see [Files](files.md)). Then the tree gives more:

- `children` of an item, and `size`, hold `bytes`: the size of the files of the
  counted rows. Only the last version of each file counts. All file fields of
  the entity count, a preview picture too.
- `orderBy=content.bytes` and `orderBy=content.media_type` order a level by the
  size and by the type of the file `content`. The rows with no file, such as
  folders, come last in both directions. For folders first, order by `variant`
  before it: `orderBy=variant,content.bytes desc`.

### Rows that others shared

`shared` looks for the relations that the collection names, given to the caller
as a person. A right that comes from a team, a space or a folder above does not
make a row a shared one. The caller can have no permission on the space of the
path. The answer tells nothing of a folder that the caller may not read, except
its ID. A caller with more than 10,000 such grants gets 422
`tree.too_many_shared`.

Do not name a relation in `shared` that each create gives to its caller, such as
`owner`: then the list holds the rows that the person made. `stego validate`
warns about it.

## Change a tree

**Create a row in a folder.** Give the parent in the body. The caller needs the
permission that `references` names on the parent and on the container. The
permission on a new folder comes a moment after its create. A client that creates
a row in it at once sends the location of the folder in `Authz-Revocation-After`
(see [Write a child at once after its
parent](commands-queries-workers.md#write-a-child-at-once-after-its-parent)).

**Move a row.** Update it with another parent, or with no parent for the top
level. The rows below it move with it. The caller needs the permission of the
reference on the parent that the row leaves and on the new one. For the top
level, the container is the parent: the move needs the permission of `space_id`
on the space.

**Delete a row.** The rows below it go with it. From the answer of the delete,
the row and each row below it are not found, in each list, read, write and
download. A worker then deletes the rows below, in steps. Each one gets its own
audit row and its own change event, with the person who deleted the folder. A
unique value of a row below stays taken until the worker deleted that row.

Two writes that change one tree at one time wait for each other, for each tenant
and entity. Creates do not wait for creates.

### The refusals

| Answer | Meaning |
|---|---|
| 409 `tree.circle` | The move would put the row below itself |
| 409 `tree.depth` | A row would be on a level over `max_depth` |
| 409 `tree.not_empty` | The row has rows below it, and the declaration does not permit to delete them with it |
| 422 `tree.too_many_shared` | The caller holds more than 10,000 shares |
| 404 | The row or the parent is not there, the caller may not see it, or it is below a deleted row |

The generated Go client gives the code in the problem of the answer. The
TypeScript client gives only the codes that you list:

```yaml
overrides:
  typescript-sdk: {error_codes: [tree.circle, tree.depth, tree.not_empty, tree.too_many_shared]}
```

A fill can read and write the rows of a tree with the methods that it has for
each entity. The same rules hold for it.

## Run a service with a tree

The worker removes the rows below a deleted row through the outbox destination
`command.tree-removals`. One message deletes at most 200 rows and stages the
next one, so the removal of 100,000 rows takes some minutes and does not hold a
lock for long. The relationships of these rows go through the destination
`authz.cleanup`, so new rows do not wait for them (see [See and resolve the parked
messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)).

**When a removal cannot end.** Its message parks, as each message that must land
does: the service writes the log line `outbox.parked` and raises the metric
`outbox.parked`, both with the destination `command.tree-removals`. The rows stay
out of reach, but they are still in the database, with their files and their
personal data. So do this:

1. Read the failure code of the message, and correct the cause.
2. Resolve the message with `not_acted`. The removal goes on where it stopped (see
   [See and resolve the parked
   messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)).

**Warning:** Do not discard a message of this destination. No other job removes
these rows.

To see each removal that is open, read the marked rows as a role that reads the
tables of each tenant:

```sql
SELECT id, tree_removed_at FROM nodes WHERE tree_removed_at IS NOT NULL;
```

## Add a tree to an entity with rows

An entity whose table has rows becomes a tree with a step of the kind `tree` (see
[Tree steps](schema-changes.md#tree-steps)). The step refuses rows that are in a
circle or too deep, and tells how many they are.
